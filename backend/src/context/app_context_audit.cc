// ─── EndoriumFort — AppContext: hash-chained audit trail: append, rotation,
// chain verification ─── Split out of the former app_context.cc without any
// logic change; the shared include set lives in context_internal.h.

#include "context_internal.h"

// ── Audit ───────────────────────────────────────────────────────────────

namespace {
// Keyed when an HMAC key is configured (forgery-resistant), otherwise a plain
// SHA-256 chain (detects edits/truncation by anyone without the prior state).
std::string audit_mac(const std::string &key, const std::string &input) {
  return key.empty() ? crypto::sha256_hex(input)
                     : crypto::hmac_sha256_hex(key, input);
}
constexpr char kAuditPrevMarker[] = ",\"prevHash\":\"";
constexpr char kAuditHashMarker[] = "\"hash\":\"";
}  // namespace

// Counters derived from the audit trail, so every route that already journals
// an outcome feeds /api/metrics without its own instrumentation.
static void count_audit_event(const AuditEvent &event) {
  auto &registry = metrics::registry();
  if (const auto login =
          metrics::login_outcome(event.type, event.payloadJson)) {
    registry.inc(metrics::kLoginsTotal,
                 {{"method", login->first}, {"result", login->second}});
  } else if (event.type == "command_guard.block") {
    registry.inc(metrics::kSshGuardBlocked);
  } else if (event.type == "web.proxy_error") {
    registry.inc(metrics::kProxyUpstreamErrors);
  }
}

void AppContext::append_audit(const AuditEvent &event) {
  count_audit_event(event);
  {
    std::lock_guard<std::mutex> lock(audit_mutex);
    audit_events.push_back(event);
    if (audit_events.size() > 200) {
      audit_events.erase(audit_events.begin(), audit_events.begin() + 50);
    }

    // Canonical entry object: the exact bytes re-hashed on verification.
    std::ostringstream body;
    body << '{' << "\"id\":" << event.id << ',' << "\"type\":\""
         << json_escape(event.type) << "\","
         << "\"actor\":\"" << json_escape(event.actor) << "\","
         << "\"role\":\"" << json_escape(event.role) << "\","
         << "\"createdAt\":\"" << json_escape(event.createdAt) << "\","
         << "\"payload\":"
         << (event.payloadIsJson ? event.payloadJson
                                 : "\"" + json_escape(event.payloadJson) + "\"")
         << '}';
    const std::string canonical = body.str();
    const std::string prev = audit_chain_hash;
    const std::string hash = audit_mac(audit_hmac_key, prev + "|" + canonical);

    {
      std::ofstream out(audit_path, std::ios::app);
      if (out) {
        // Reopen the canonical object (drop its closing brace) and append the
        // chain fields last, so a verifier recovers `canonical` as a literal
        // substring.
        out << canonical.substr(0, canonical.size() - 1) << kAuditPrevMarker
            << prev << "\"," << kAuditHashMarker << hash << "\"}\n";
      }
    }
    audit_chain_hash = hash;
    maybe_rotate_audit_locked();  // seal + purge per retention policy
  }
  // Outside the lock: the SIEM forwarder (premium) only queues the event.
  if (siem_forward) siem_forward(event);
}

void AppContext::maybe_rotate_audit_locked() {
  if (audit_max_file_bytes <= 0) return;
  struct stat st{};
  if (stat(audit_path.c_str(), &st) != 0) return;
  if (st.st_size < static_cast<off_t>(audit_max_file_bytes)) return;

  // Seal the current log as a timestamped archive. The in-memory chain head
  // (audit_chain_hash) is unchanged, so the next entry written to the fresh log
  // links back to this archive's last hash — cross-file tamper-evidence.
  const std::string archive =
      audit_path + "." + std::to_string(now_epoch_seconds());
  std::rename(audit_path.c_str(), archive.c_str());

  if (audit_retention_days <= 0) return;  // keep archives forever
  namespace fs = std::filesystem;
  const fs::path logp(audit_path);
  const fs::path dir =
      logp.has_parent_path() ? logp.parent_path() : fs::path(".");
  const std::string prefix = logp.filename().string() + ".";
  const int64_t cutoff =
      now_epoch_seconds() - static_cast<int64_t>(audit_retention_days) * 86400;
  std::error_code ec;
  for (fs::directory_iterator it(dir, ec), end; it != end && !ec;
       it.increment(ec)) {
    const std::string name = it->path().filename().string();
    if (name.rfind(prefix, 0) != 0) continue;
    int64_t sealed = 0;
    try {
      sealed = std::stoll(name.substr(prefix.size()));
    } catch (...) {
      continue;  // not one of our epoch-suffixed archives
    }
    if (sealed < cutoff) {
      std::error_code rm_ec;
      fs::remove(it->path(), rm_ec);
    }
  }
}

void AppContext::init_audit_chain() {
  const char *k = std::getenv("ENDORIUMFORT_AUDIT_HMAC_KEY");
  if (k && *k) {
    std::string raw;
    // Accept either a hex-encoded key or a raw passphrase.
    if (crypto::hex_decode(k, raw) && !raw.empty()) {
      audit_hmac_key = raw;
    } else {
      audit_hmac_key.assign(k);
    }
  }

  std::lock_guard<std::mutex> lock(audit_mutex);
  audit_chain_hash = "GENESIS";
  std::ifstream in(audit_path, std::ios::binary);
  if (!in) return;
  std::string line, last_hash;
  const std::string marker = kAuditHashMarker;
  while (std::getline(in, line)) {
    const size_t p = line.rfind(marker);
    if (p == std::string::npos) continue;
    const size_t s = p + marker.size();
    const size_t e = line.find('"', s);
    if (e != std::string::npos) last_hash = line.substr(s, e - s);
  }
  if (!last_hash.empty()) audit_chain_hash = last_hash;
}

std::vector<std::string> AppContext::collect_audit_lines_for_actor(
    const std::string &actor, size_t max_lines) {
  std::vector<std::string> out;
  if (actor.empty()) return out;
  const std::string needle = "\"actor\":\"" + json_escape(actor) + "\"";
  std::lock_guard<std::mutex> lock(audit_mutex);
  std::ifstream in(audit_path, std::ios::binary);
  if (!in) return out;
  std::string line;
  while (std::getline(in, line)) {
    if (line.find(needle) != std::string::npos) out.push_back(line);
  }
  // Most recent first, capped.
  std::reverse(out.begin(), out.end());
  if (out.size() > max_lines) out.resize(max_lines);
  return out;
}

AppContext::AuditChainCheck AppContext::verify_audit_chain() {
  AuditChainCheck res;
  std::lock_guard<std::mutex> lock(audit_mutex);
  std::ifstream in(audit_path, std::ios::binary);
  if (!in) return res;  // no log yet → trivially intact

  std::string prev;
  bool first = true;
  std::string line;
  int64_t n = 0;
  const std::string pmark = kAuditPrevMarker;
  const std::string hmark = kAuditHashMarker;
  while (std::getline(in, line)) {
    if (line.empty()) continue;
    ++n;
    const size_t pp = line.rfind(pmark);
    const size_t hp = line.rfind(hmark);
    if (pp == std::string::npos || hp == std::string::npos || hp < pp) {
      // Before the first chained line: legacy log from an older version.
      // After it: a line slipped into the chain, which is tampering.
      if (first) {
        ++res.legacyLines;
      } else if (res.ok) {
        res.ok = false;
        res.firstBrokenLine = n;
      }
      continue;
    }
    const std::string canonical = line.substr(0, pp) + "}";
    const size_t pvs = pp + pmark.size();
    const size_t pve = line.find('"', pvs);
    const size_t hvs = hp + hmark.size();
    const size_t hve = line.find('"', hvs);
    if (pve == std::string::npos || hve == std::string::npos) {
      if (res.ok) {
        res.ok = false;
        res.firstBrokenLine = n;
      }
      continue;
    }
    const std::string line_prev = line.substr(pvs, pve - pvs);
    const std::string line_hash = line.substr(hvs, hve - hvs);
    // The first line's prevHash is the baseline (it links to the previous
    // archive after a rotation, or is GENESIS on a fresh log); we don't compare
    // it, only enforce linkage between consecutive lines in this file.
    if (first) {
      prev = line_prev;
      first = false;
    }
    const std::string expect =
        audit_mac(audit_hmac_key, line_prev + "|" + canonical);
    if (line_prev != prev || line_hash != expect) {
      if (res.ok) {
        res.ok = false;
        res.firstBrokenLine = n;
      }
    }
    prev = line_hash;
  }
  res.lines = n;
  return res;
}
