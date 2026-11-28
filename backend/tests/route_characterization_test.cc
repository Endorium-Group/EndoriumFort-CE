// ─── Route characterization test (refactor safety net) ──────────────────────
// Pins the CURRENT HTTP status of every route registered by src/routes/*.cc for
// four identities (anonymous, operator, auditor, admin), each cell on a fresh
// AppContext with no database. It does not say the behavior is right; it says
// a structural refactor of src/routes/ or src/context/ must not change it. In
// particular it locks down who gets 401/403 where (auth + RBAC surface).
//
// Regenerate after an INTENDED behavior change:
//   EF_PROBE=1 ./endoriumfort_backend_route_characterization_tests \
//     > tests/route_characterization_cases.inc
//
// Each line of the .inc is: {"<METHOD>", "<url>", {anon, operator, auditor,
// admin}}.
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unordered_map>

#include "app_context.h"
#include "crypto.h"
#include "route_common.h"
#include "routes.h"
#include "utils.h"

namespace {

struct Case {
  const char *method;
  const char *url;
  int expected[4];
};

const Case kCases[] = {
#include "route_characterization_cases.inc"
};

const char *kIdentityNames[4] = {"anonymous", "operator", "auditor", "admin"};
const char *kTokens[4] = {"", "tok-operator", "tok-auditor", "tok-admin"};

crow::HTTPMethod method_of(const std::string &m) {
  if (m == "GET") return crow::HTTPMethod::Get;
  if (m == "POST") return crow::HTTPMethod::Post;
  if (m == "PUT") return crow::HTTPMethod::Put;
  if (m == "DELETE") return crow::HTTPMethod::Delete;
  if (m == "PATCH") return crow::HTTPMethod::Patch;
  std::cerr << "unknown method " << m << std::endl;
  std::exit(2);
}

void seed_user(AppContext &ctx, int id, const std::string &name,
               const std::string &role) {
  UserAccount user;
  user.id = id;
  user.username = name;
  user.password = "test-password";
  user.role = role;
  user.createdAt = now_utc();
  user.updatedAt = user.createdAt;
  user.bootstrapPasswordChangeRequired = false;
  user.bootstrapMfaRequired = false;
  std::lock_guard<std::mutex> lock(ctx.user_mutex);
  ctx.users[user.id] = user;
}

void seed_auth(AppContext &ctx, int id, const std::string &name,
               const std::string &role, const std::string &token) {
  AuthSession session;
  session.userId = id;
  session.user = name;
  session.role = role;
  session.token = token;
  session.issuedAt = now_utc();
  session.expiresAt = "9999-12-31T23:59:59Z";
  std::lock_guard<std::mutex> lock(ctx.auth_mutex);
  ctx.auth_sessions[token] = session;
}

int dispatch(const Case &c, int identity) {
  AppContext ctx;
  ctx.audit_path = "";  // no journal on disk
  seed_user(ctx, 1, "admin", "admin");
  seed_user(ctx, 2, "alice", "operator");
  seed_user(ctx, 3, "carol", "auditor");
  ctx.next_user_id.store(10);
  seed_auth(ctx, 2, "alice", "operator", kTokens[1]);
  seed_auth(ctx, 3, "carol", "auditor", kTokens[2]);
  seed_auth(ctx, 1, "admin", "admin", kTokens[3]);

  CrowApp app;
  app.exception_handler(handle_route_exception);  // as in main.cc
  register_health_routes(app, ctx);
  register_auth_routes(app, ctx);
  register_totp_routes(app, ctx);
  register_device_routes(app, ctx);
  register_user_routes(app, ctx);
  register_resource_routes(app, ctx);
  register_session_routes(app, ctx);
  register_audit_routes(app, ctx);
  register_report_routes(app, ctx);
  register_stats_routes(app, ctx);
  app.validate();

  const std::string method = c.method;
  const std::string url = c.url;
  crow::request request;
  request.method = method_of(method);
  request.raw_url = url;
  const size_t q = url.find('?');
  request.url = q == std::string::npos ? url : url.substr(0, q);
  request.url_params = crow::query_string(url);
  request.http_ver_major = 1;
  request.http_ver_minor = 1;
  request.keep_alive = false;
  request.remote_ip_address = "127.0.0.1";
  if (method == "POST" || method == "PUT" || method == "PATCH") {
    request.body = "{}";
    request.add_header("Content-Type", "application/json");
  }
  if (identity > 0)
    request.add_header("Authorization",
                       std::string("Bearer ") + kTokens[identity]);

  crow::response response;
  app.handle_full(request, response);
  return response.code;
}

// ── Behavioral pins: login / logout / rate-limit / audit emission ──────────
struct Harness {
  AppContext ctx;
  CrowApp app;
  Harness() {
    ctx.audit_path = "";
    seed_user(ctx, 1, "admin", "admin");
    seed_user(ctx, 2, "alice", "operator");
    {
      std::lock_guard<std::mutex> lock(ctx.user_mutex);
      ctx.users[1].password = crypto::hash_password("correct-horse");
      ctx.users[2].password = crypto::hash_password("correct-horse");
      UserAccount svc;
      svc.id = 3;
      svc.username = "svc";
      svc.role = "operator";
      svc.password = crypto::hash_password("correct-horse");
      svc.serviceAccount = true;
      svc.createdAt = now_utc();
      svc.updatedAt = svc.createdAt;
      ctx.users[3] = svc;
    }
    ctx.next_user_id.store(10);
    app.exception_handler(handle_route_exception);
    register_health_routes(app, ctx);
    register_auth_routes(app, ctx);
    register_stats_routes(app, ctx);
    register_resource_routes(app, ctx);
    seed_auth(ctx, 1, "admin", "admin", "tok-admin");
    seed_auth(ctx, 2, "alice", "operator", "tok-operator");
    app.validate();
  }

  crow::response call(crow::HTTPMethod method, const std::string &url,
                      const std::string &body = "",
                      const std::string &token = "") {
    crow::request request;
    request.method = method;
    request.raw_url = url;
    request.url = url;
    request.http_ver_major = 1;
    request.http_ver_minor = 1;
    request.keep_alive = false;
    request.remote_ip_address = "127.0.0.1";
    request.body = body;
    if (!body.empty()) request.add_header("Content-Type", "application/json");
    if (!token.empty()) request.add_header("Authorization", "Bearer " + token);
    crow::response response;
    app.handle_full(request, response);
    return response;
  }

  int audit_count(const std::string &type) {
    std::lock_guard<std::mutex> lock(ctx.audit_mutex);
    int n = 0;
    for (const auto &e : ctx.audit_events)
      if (e.type == type) ++n;
    return n;
  }
  // True while only the sessions the harness seeded exist.
  bool sessions_unchanged() {
    std::lock_guard<std::mutex> lock(ctx.auth_mutex);
    return ctx.auth_sessions.size() == 2;
  }
  bool token_live(const std::string &token) {
    std::lock_guard<std::mutex> lock(ctx.auth_mutex);
    return ctx.auth_sessions.count(token) != 0;
  }
};

int g_behavior_failures = 0;
void check(bool ok, const std::string &what) {
  if (!ok) {
    std::cerr << "[FAIL] " << what << std::endl;
    ++g_behavior_failures;
  }
}

std::string login_body(const std::string &user, const std::string &pw) {
  return "{\"user\":\"" + user + "\",\"password\":\"" + pw + "\"}";
}

void run_behavior_tests() {
  using M = crow::HTTPMethod;
  unsetenv("ENDORIUMFORT_VAULT_KEY");  // vault-key refusal below assumes none
  {  // wrong password / unknown user: 401, audited, no session
    Harness h;
    auto r = h.call(M::Post, "/api/auth/login", login_body("alice", "nope"));
    check(r.code == 401, "wrong password -> 401");
    check(h.audit_count("auth.login.failure") == 1, "wrong password audited");
    check(h.audit_count("auth.login.success") == 0, "no success audit");
    check(h.sessions_unchanged(), "no session after failed login");
    r = h.call(M::Post, "/api/auth/login", login_body("ghost", "nope"));
    check(r.code == 401, "unknown user -> 401");
    check(h.audit_count("auth.login.failure") == 2, "unknown user audited");
  }
  {  // service accounts never sign in interactively
    Harness h;
    auto r =
        h.call(M::Post, "/api/auth/login", login_body("svc", "correct-horse"));
    check(r.code == 401, "service account login refused");
    check(h.sessions_unchanged(), "service account gets no session");
  }
  {  // success -> token, no-store, audited, usable; logout revokes it
    Harness h;
    auto r = h.call(M::Post, "/api/auth/login",
                    login_body("alice", "correct-horse"));
    check(r.code == 200, "valid login -> 200");
    auto body = crow::json::load(r.body);
    check(static_cast<bool>(body) && body.has("token") && body.has("role") &&
              body.has("expiresAt") && body.has("permissions"),
          "login payload has token/role/expiresAt/permissions");
    std::string token = body ? std::string(body["token"].s()) : "";
    check(!token.empty() && h.token_live(token), "session registered");
    check(r.get_header_value("Cache-Control") == "no-store",
          "login response is no-store");
    check(h.audit_count("auth.login.success") == 1, "success audited");
    check(h.call(M::Get, "/api/stats", "", token).code == 200,
          "issued token authenticates");
    check(h.call(M::Get, "/api/stats", "", token + "x").code == 401,
          "altered token rejected");
    r = h.call(M::Post, "/api/auth/logout", "", token);
    check(r.code == 200, "logout -> 200");
    check(h.audit_count("auth.logout") == 1, "logout audited");
    check(!h.token_live(token), "logout drops session");
    check(h.call(M::Get, "/api/stats", "", token).code == 401,
          "token dead after logout");
  }
  {  // brute force: rate limit trips, is audited, and blocks even good creds
    Harness h;
    int tripped_at = 0;
    for (int i = 1; i <= 60 && !tripped_at; ++i) {
      auto r = h.call(M::Post, "/api/auth/login", login_body("alice", "bad"));
      if (r.code == 429) tripped_at = i;
    }
    check(tripped_at > 1, "rate limit eventually returns 429");
    check(h.audit_count("auth.login.rate_limited") >= 1, "rate limit audited");
    auto r = h.call(M::Post, "/api/auth/login",
                    login_body("alice", "correct-horse"));
    check(r.code == 429, "good password still blocked while rate limited");
    check(h.sessions_unchanged(), "no session while rate limited");
    std::cout << "rate limit trips at attempt " << tripped_at << "\n";
  }
  {  // resource create / update / delete: validation, state, audit, RBAC
    Harness h;
    const std::string admin = "tok-admin", op = "tok-operator";
    auto post = [&](const std::string &b, const std::string &t = "tok-admin") {
      return h.call(M::Post, "/api/resources", b, t);
    };
    check(post("{}").code == 400, "create: empty body -> 400");
    check(
        post("{\"name\":1,\"target\":\"h\",\"protocol\":\"ssh\"}").code == 400,
        "create: non-string name -> 400");
    check(post("{\"name\":\"a\",\"target\":\"h\",\"protocol\":\"ssh\",\"port\":"
               "70000}")
                  .code == 400,
          "create: port out of range -> 400");
    check(post("{\"name\":\"a\",\"target\":\"h\",\"protocol\":\"ssh\","
               "\"credentialSource\":\"nope\"}")
                  .code == 400,
          "create: bad credentialSource -> 400");
    check(post("{\"name\":\"a\",\"target\":\"h\",\"protocol\":\"ssh\","
               "\"riskLevel\":\"nope\"}")
                  .code == 400,
          "create: bad riskLevel -> 400");
    check(post("{\"name\":\"a\",\"target\":\"h\",\"protocol\":\"ssh\","
               "\"sshPassword\":\"pw\"}")
                  .code == 400,
          "create: secret without vault key -> 400");
    check(post("{\"name\":\"a\",\"target\":\"h\",\"protocol\":\"ssh\"}", op)
                  .code == 403,
          "create: operator -> 403");
    check(h.ctx.resources.empty(), "refused creates leave no resource");

    auto r = post(
        "{\"name\":\"srv\",\"target\":\"10.0.0.5\",\"protocol\":\"ssh\","
        "\"port\":2222,\"tagsCsv\":\" a , b \"}");
    check(r.code == 200 || r.code == 201,
          "create: valid -> 2xx (got " + std::to_string(r.code) + ")");
    auto body = crow::json::load(r.body);
    int id = body && body.has("id") ? body["id"].i() : -1;
    check(id > 0 && h.ctx.resources.count(id) == 1, "create: resource stored");
    if (id > 0 && h.ctx.resources.count(id)) {
      const Resource &res = h.ctx.resources[id];
      check(res.name == "srv" && res.target == "10.0.0.5" && res.port == 2222,
            "create: fields stored");
      check(res.tagsCsv == "a,b", "create: tags normalized");
      check(res.credentialSource == "vaulted",
            "create: credentialSource defaults to vaulted");
    }
    check(h.audit_count("resource.create") == 1, "create audited");

    const std::string path = "/api/resources/" + std::to_string(id);
    check(
        h.call(M::Put, "/api/resources/9999",
               "{\"name\":\"x\",\"target\":\"h\",\"protocol\":\"ssh\"}", admin)
                .code == 404,
        "update: unknown id -> 404");
    check(h.call(M::Put, path, "{}", admin).code == 400,
          "update: empty body -> 400");
    check(h.call(M::Put, path,
                 "{\"name\":\"x\",\"target\":\"h\",\"protocol\":\"ssh\"}", op)
                  .code == 403,
          "update: operator -> 403");
    r = h.call(M::Put, path,
               "{\"name\":\"renamed\",\"target\":\"10.0.0.6\",\"protocol\":"
               "\"ssh\",\"port\":22}",
               admin);
    check(r.code == 200,
          "update: valid -> 200 (got " + std::to_string(r.code) + ")");
    check(h.ctx.resources.count(id) && h.ctx.resources[id].name == "renamed" &&
              h.ctx.resources[id].target == "10.0.0.6",
          "update: fields changed");
    check(h.audit_count("resource.update") == 1, "update audited");

    check(h.call(M::Delete, path, "", op).code == 403,
          "delete: operator -> 403");
    check(h.ctx.resources.count(id) == 1, "refused delete keeps resource");
    check(h.call(M::Delete, path, "", admin).code == 200,
          "delete: admin -> 200");
    check(h.ctx.resources.count(id) == 0, "delete: resource gone");
    check(h.audit_count("resource.delete") == 1, "delete audited");
    check(h.call(M::Delete, path, "", admin).code == 404,
          "delete: again -> 404");
  }
}

}  // namespace

int main() {
  const bool probe = std::getenv("EF_PROBE") != nullptr;
  int failures = 0;
  for (const Case &c : kCases) {
    int actual[4];
    for (int i = 0; i < 4; ++i) actual[i] = dispatch(c, i);
    if (probe) {
      std::cout << "    {\"" << c.method << "\", \"" << c.url << "\", {"
                << actual[0] << ", " << actual[1] << ", " << actual[2] << ", "
                << actual[3] << "}},\n";
      continue;
    }
    for (int i = 0; i < 4; ++i) {
      if (actual[i] != c.expected[i]) {
        std::cerr << "[FAIL] " << c.method << " " << c.url << " as "
                  << kIdentityNames[i] << ": expected " << c.expected[i]
                  << ", got " << actual[i] << std::endl;
        ++failures;
      }
    }
  }
  if (!probe) {
    run_behavior_tests();
    failures += g_behavior_failures;
    if (failures == 0)
      std::cout << "route characterization: all "
                << sizeof(kCases) / sizeof(kCases[0]) << " routes match\n";
    return failures == 0 ? 0 : 1;
  }
  return 0;
}
