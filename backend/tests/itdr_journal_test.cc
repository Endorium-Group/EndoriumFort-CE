// ITDR on the persisted journal (#203): the engine reads the on-disk audit log
// from a cursor kept in the database, so a restart resumes without counting a
// line twice or missing one, and rule windows can span days.

#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "app_context.h"
#include "audit_query.h"
#include "pro/itdr_internal.h"
#include "routes.h"
#include "utils.h"

void register_itdr_routes(CrowApp &app, AppContext &ctx);

namespace {

namespace fs = std::filesystem;

bool expect(bool condition, const std::string &message) {
  if (!condition) std::cerr << "[FAIL] " << message << std::endl;
  return condition;
}

std::string iso(int64_t epoch) {
  std::time_t t = static_cast<std::time_t>(epoch);
  std::tm tm{};
  gmtime_r(&t, &tm);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buf;
}

// Append one line as the server writes it.
void append(const std::string &path, const std::string &type,
            const std::string &actor, int64_t at, const std::string &payload) {
  std::ofstream out(path, std::ios::binary | std::ios::app);
  out << "{\"id\":1,\"type\":\"" << type << "\",\"actor\":\"" << actor
      << "\",\"role\":\"operator\",\"createdAt\":\"" << iso(at)
      << "\",\"payload\":" << payload << ",\"prevHash\":\"GENESIS\",\"hash\":\""
      << std::string(64, 'a') << "\"}\n";
}

void configure(AppContext &ctx, const std::string &rule, bool enabled,
               int64_t threshold, int64_t window) {
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt = ctx.sqlite.prepare(
      "UPDATE itdr_rule_config SET enabled=?1, threshold=?2, "
      "window_seconds=?3 WHERE rule=?4;");
  stmt.bind_int(1, enabled ? 1 : 0);
  stmt.bind_int64(2, threshold);
  stmt.bind_int64(3, window);
  stmt.bind_text(4, rule);
  stmt.execute();
}

int detections(AppContext &ctx, const std::string &rule,
               const std::string &subject) {
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt = ctx.sqlite.prepare(
      "SELECT COUNT(*) FROM itdr_detections WHERE rule=?1 AND subject=?2;");
  stmt.bind_text(1, rule);
  stmt.bind_text(2, subject);
  return stmt.step() ? stmt.column_int(0) : -1;
}

int64_t hits(AppContext &ctx, const std::string &kind,
             const std::string &subject) {
  for (const auto &c : itdr::counts_since(ctx, kind, 0))
    if (c.subject == subject) return c.hits;
  return 0;
}

// A bastion on `db` and `log`, as after a (re)start.
struct Bastion {
  AppContext ctx;
  CrowApp app;
  Bastion(const std::string &db, const std::string &log) {
    ctx.init_database(db);
    ctx.audit_path = log;
    register_itdr_routes(app, ctx);
  }
};

}  // namespace

int main() {
  bool ok = true;
  const fs::path dir = fs::temp_directory_path() / "ef-itdr-journal-test";
  fs::remove_all(dir);
  fs::create_directories(dir);
  const std::string db = (dir / "bastion.db").string();
  const std::string log = (dir / "audit-log.jsonl").string();
  const int64_t now = now_epoch_seconds();
  const int64_t day = 86400;

  // ── observe(): what each audit event contributes ──
  {
    AuditRow row;
    row.type = "auth.login.failure";
    row.actor = "anonymous";
    row.createdAt = iso(now);
    row.payloadRaw = "{\"username\":\"bob\"}";
    row.payloadIsJson = true;
    auto o = itdr::observe(row);
    ok &= expect(
        o.size() == 1 && o[0].kind == "auth_failure" && o[0].subject == "bob",
        "observe: a failed login counts for the username");
    row.type = "auth.login.success";
    row.payloadRaw = "{\"username\":\"bob\",\"ip\":\"51.15.1.2\"}";
    o = itdr::observe(row);
    ok &= expect(o.size() == 3 && o[0].kind == "login" &&
                     o[0].ip == "51.15.1.2" && o[1].kind == "seen_net" &&
                     o[1].value == "FR (Paris)" && o[2].kind == "seen_account",
                 "observe: a successful login is kept with its IP and network");
    ok &=
        expect(itdr::network_of("192.0.2.77") == "192.0.2.0/24" &&
                   itdr::network_of("2001:db8:1:2:3::1") == "2001:db8:1:2::/64",
               "network_of: /24 and /64 when the geo dataset does not know");
    row.type = "resource.update";
    ok &= expect(itdr::observe(row).empty(),
                 "observe: other events contribute nothing");
  }

  // ── A slow burst: 5 failures spread over 3 days ──
  for (int i = 0; i < 5; ++i)
    append(log, "auth.login.failure", "anonymous",
           now - 3 * day + i * 15 * 3600, "{\"username\":\"bob\"}");
  // An event older than any window is read but not kept.
  append(log, "auth.login.failure", "anonymous", now - 40 * day,
         "{\"username\":\"old\"}");

  {
    Bastion b(db, log);
    configure(b.ctx, "auth_failure_burst", true, 5, 4 * day);
    itdr::scan(b.ctx);
    ok &= expect(hits(b.ctx, "auth_failure", "bob") == 5,
                 "multi-day: the five failures are counted");
    ok &= expect(detections(b.ctx, "auth_failure_burst", "bob") == 1,
                 "multi-day: a burst over three days is detected");
    ok &= expect(hits(b.ctx, "auth_failure", "old") == 0,
                 "an event older than every window is not kept");

    // The first scan journaled its own detection; once that line is read,
    // a further scan finds nothing new and counts nothing again.
    itdr::scan(b.ctx);
    const std::string summary = itdr::scan(b.ctx);
    ok &= expect(summary.rfind("0 journal lines", 0) == 0,
                 "rescan reads nothing new (" + summary + ")");
    ok &= expect(hits(b.ctx, "auth_failure", "bob") == 5,
                 "rescan counts nothing twice");
  }

  // ── Restart: a new process on the same database and journal ──
  append(log, "auth.login.failure", "anonymous", now - 60,
         "{\"username\":\"bob\"}");
  append(log, "auth.login.failure", "anonymous", now - 30,
         "{\"username\":\"carol\"}");
  {
    Bastion b(db, log);
    itdr::scan(b.ctx);
    ok &= expect(hits(b.ctx, "auth_failure", "bob") == 6,
                 "restart: resumes after the saved position, no duplicate");
    ok &= expect(hits(b.ctx, "auth_failure", "carol") == 1,
                 "restart: the line written meanwhile is not missed");
    ok &= expect(detections(b.ctx, "auth_failure_burst", "bob") == 1,
                 "restart: the open detection is not raised again");
  }

  // ── Impossible travel and off-hours access over long windows ──
  append(log, "auth.login.success", "dave", now - 7200,
         "{\"username\":\"dave\",\"ip\":\"51.15.4.4\"}");  // Paris
  append(log, "auth.login.success", "dave", now - 3600,
         "{\"username\":\"dave\",\"ip\":\"203.0.113.9\"}");  // Tokyo, 1 h later
  const int64_t three_am_yesterday = (now / day - 1) * day + 3 * 3600;
  append(log, "session.create", "erin", three_am_yesterday,
         "{\"sessionId\":9}");
  {
    Bastion b(db, log);
    configure(b.ctx, "off_hours_access", true, 1, 2 * day);
    itdr::scan(b.ctx);
    ok &= expect(detections(b.ctx, "impossible_travel", "dave") == 1,
                 "impossible travel between two logins an hour apart");
    ok &= expect(detections(b.ctx, "off_hours_access", "erin") == 1,
                 "off-hours session yesterday at 03:00 UTC");
  }

  // ── A saved position that no longer exists (purged archive) ──
  {
    Bastion b(db, log);
    itdr::reset_journal_state(b.ctx);
    {
      std::lock_guard<std::mutex> lock(b.ctx.sqlite.mutex);
      std::string err;
      b.ctx.sqlite.exec(
          "INSERT INTO itdr_state(name,value) VALUES"
          "('journal.position','0123456789abcdef:120');",
          err);
    }
    itdr::scan(b.ctx);
    ok &= expect(hits(b.ctx, "auth_failure", "bob") == 6,
                 "expired position: reading restarts at the oldest file");
    std::ifstream in(log);
    std::string text((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    ok &= expect(text.find("itdr.journal.restarted") != std::string::npos,
                 "expired position: the restart is journaled");
  }

  // ── Purge keeps only what the windows need ──
  {
    Bastion b(db, log);
    {
      std::lock_guard<std::mutex> lock(b.ctx.sqlite.mutex);
      std::string err;
      b.ctx.sqlite.exec(
          "INSERT INTO itdr_counters(kind,subject,bucket,hits) VALUES"
          "('auth_failure','ancient',1,3);",
          err);
    }
    itdr::purge_aggregates(b.ctx, 5 * day);
    ok &= expect(hits(b.ctx, "auth_failure", "ancient") == 0 &&
                     hits(b.ctx, "auth_failure", "bob") == 6,
                 "purge drops old buckets only");
  }

  // ── Baselines and slow attacks (#204), on a fresh bastion ──
  {
    const std::string db2 = (dir / "baselines.db").string();
    const std::string log2 = (dir / "baselines.jsonl").string();
    auto at_hour = [&](int days_ago, int hour) {
      return (now / day - days_ago) * day + hour * 3600;
    };
    // fanny: nine days of logins from Paris and sessions on resource 1 at 10h.
    for (int d = 10; d >= 2; --d) {
      append(log2, "auth.login.success", "fanny", at_hour(d, 9),
             "{\"username\":\"fanny\",\"ip\":\"51.15.7.7\"}");
      append(log2, "session.create", "fanny", at_hour(d, 10),
             "{\"sessionId\":1,\"resourceId\":1}");
    }
    // Today: Tokyo, at 03:00 UTC, and a first session on a sensitive resource.
    int64_t three_am = (now / day) * day + 3 * 3600;
    if (three_am > now) three_am -= day;
    append(log2, "auth.login.success", "fanny", now - 120,
           "{\"username\":\"fanny\",\"ip\":\"203.0.113.50\"}");
    append(log2, "session.create", "fanny", three_am,
           "{\"sessionId\":2,\"resourceId\":1}");
    append(log2, "session.create", "fanny", now - 60,
           "{\"sessionId\":3,\"resourceId\":5}");
    // gina: two days of history only, then a new network: still learning.
    append(log2, "auth.login.success", "gina", now - 2 * day,
           "{\"username\":\"gina\",\"ip\":\"51.15.8.8\"}");
    append(log2, "auth.login.success", "gina", now - 100,
           "{\"username\":\"gina\",\"ip\":\"200.160.1.1\"}");
    // hugo: back after 90 days.
    append(log2, "auth.login.success", "hugo", now - 90 * day,
           "{\"username\":\"hugo\",\"ip\":\"51.15.9.9\"}");
    append(log2, "auth.login.success", "hugo", now - 50,
           "{\"username\":\"hugo\",\"ip\":\"51.15.9.9\"}");
    // One source trying twelve accounts over three days.
    for (int i = 0; i < 12; ++i)
      append(log2, "auth.login.failure", "anonymous",
             now - 3 * day + i * 5 * 3600,
             "{\"username\":\"user" + std::to_string(i) +
                 "\",\"ip\":\"198.51.100.7\"}");
    // ivan downloads ~10 MiB a day, then 800 MiB today; jade's usual volume
    // is large, so her 600 MiB today is not unusual.
    const int64_t mib = 1024 * 1024;
    for (int d = 30; d >= 2; --d) {
      append(log2, "ssh.file.download", "ivan", at_hour(d, 11),
             "{\"size\":" + std::to_string(10 * mib) + "}");
      append(log2, "ssh.file.download", "jade", at_hour(d, 11),
             "{\"size\":" + std::to_string(300 * mib) + "}");
    }
    append(log2, "ssh.file.download", "ivan", now - 30,
           "{\"size\":" + std::to_string(800 * mib) + "}");
    append(log2, "rbi.transfer", "jade", now - 30,
           "{\"direction\":\"download\",\"size\":" + std::to_string(600 * mib) +
               ",\"allowed\":true}");

    Bastion b(db2, log2);
    {
      Resource safe;
      safe.id = 1;
      safe.name = "intranet";
      safe.riskLevel = "low";
      Resource prod;
      prod.id = 5;
      prod.name = "prod-db";
      prod.riskLevel = "high";
      std::lock_guard<std::mutex> lock(b.ctx.resource_mutex);
      b.ctx.resources[1] = safe;
      b.ctx.resources[5] = prod;
    }
    itdr::scan(b.ctx);
    ok &= expect(detections(b.ctx, "new_network", "fanny") == 1,
                 "new_network: Tokyo after nine days in Paris");
    ok &= expect(detections(b.ctx, "unusual_hour", "fanny") == 1,
                 "unusual_hour: 03h after nine days at 10h");
    ok &= expect(detections(b.ctx, "new_sensitive_resource", "fanny") == 1,
                 "new_sensitive_resource: first session on prod-db");
    ok &= expect(detections(b.ctx, "new_network", "gina") == 0,
                 "learning: two days of history judge nothing");
    ok &= expect(detections(b.ctx, "dormant_account", "hugo") == 1,
                 "dormant_account: back after 90 days");
    ok &= expect(detections(b.ctx, "slow_password_spray", "198.51.100.7") == 1,
                 "slow_password_spray: twelve accounts from one source");
    ok &= expect(detections(b.ctx, "file_exfiltration", "ivan") == 1,
                 "file_exfiltration: 800 MiB against ~10 MiB a day");
    ok &= expect(detections(b.ctx, "file_exfiltration", "jade") == 0,
                 "file_exfiltration: a large but usual volume is fine");

    // A restart neither re-learns nor re-reports.
    Bastion again(db2, log2);
    itdr::scan(again.ctx);
    ok &=
        expect(detections(again.ctx, "new_network", "fanny") == 1 &&
                   itdr::novelties_since(again.ctx, "novel_net", 0).size() == 1,
               "restart: the deviation is recorded once");
  }

  fs::remove_all(dir);
  if (ok) std::cout << "itdr journal tests passed" << std::endl;
  return ok ? 0 : 1;
}
