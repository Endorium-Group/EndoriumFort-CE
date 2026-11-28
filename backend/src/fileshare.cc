// ─── EndoriumFort — File share resources (bastion side) ─────────────────────
// A "fileshare" resource opens a drive served by the separate file share
// service (fileshare/, its own container and volume). The bastion keeps what it
// already owns — who may open the resource, under which policy, for how long —
// and never touches a file: once POST /api/sessions has opened a session on
// the resource through the usual policy path, the owner of that session asks
// here for a short, single-use ticket signed with the key shared with the file
// service (ENDORIUMFORT_FILESHARE_SECRET). The browser trades it there for a
// session cookie scoped to that resource, and renews it here while the session
// stays active: ending the session cuts the drive within one renewal period.
//
// This is a CORE feature (shipped in Community Edition): no license gate.

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include "app_context.h"
#include "crypto.h"
#include "fileshare_target.h"
#include "http_proxy.h"
#include "relay_route.h"
#include "route_common.h"
#include "routes.h"
#include "utils.h"

namespace {

constexpr int kTicketTtlSeconds = 60;
// Without a policy duration, a drive session lasts a working day at most.
constexpr int64_t kDefaultSessionSeconds = 8 * 3600;
constexpr size_t kMinSecretLength = 32;

std::string trim_copy(std::string value) {
  const auto not_space = [](unsigned char c) { return !std::isspace(c); };
  value.erase(value.begin(),
              std::find_if(value.begin(), value.end(), not_space));
  value.erase(std::find_if(value.rbegin(), value.rend(), not_space).base(),
              value.end());
  return value;
}

// The ticket key, from the environment or a mounted secret file (read per
// call: rotating the key needs no restart, and the file is tiny).
std::string fileshare_secret() {
  const char *file = std::getenv("ENDORIUMFORT_FILESHARE_SECRET_FILE");
  if (file && *file) {
    std::ifstream in(file);
    std::stringstream buf;
    buf << in.rdbuf();
    return trim_copy(buf.str());
  }
  const char *env = std::getenv("ENDORIUMFORT_FILESHARE_SECRET");
  return env ? trim_copy(env) : std::string();
}

std::string base64url(const std::string &raw) {
  std::string out = base64_encode(raw);
  for (char &c : out) {
    if (c == '+')
      c = '-';
    else if (c == '/')
      c = '_';
  }
  while (!out.empty() && out.back() == '=') out.pop_back();
  return out;
}

// "<base64url(claims)>.<hex hmac>", the format the file share service checks.
std::string sign_claims(const std::string &secret,
                        const std::string &claims_json) {
  const std::string body = base64url(claims_json);
  return body + "." + crypto::hmac_sha256_hex(secret, body);
}

// Backend settings travel in the ticket ("bec" claim), which goes through the
// browser: they are sealed with AES-256-GCM under HMAC-SHA256(secret, label),
// with "<resourceId>|<backend>" as associated data. Mirror of
// openBackendConfig() in fileshare/backend_config.go. Empty on failure.
std::string seal_backend_config(const std::string &secret, int resource_id,
                                const std::string &backend,
                                const std::string &settings_json) {
  std::string key;
  if (!crypto::hex_decode(
          crypto::hmac_sha256_hex(secret,
                                  "endoriumfort-fileshare-backend-config/v1"),
          key) ||
      key.size() != 32)
    return {};
  unsigned char nonce[12];
  if (RAND_bytes(nonce, sizeof(nonce)) != 1) return {};
  const std::string aad = std::to_string(resource_id) + "|" + backend;

  std::string out(reinterpret_cast<const char *>(nonce), sizeof(nonce));
  std::string body(settings_json.size(), '\0');
  unsigned char tag[16];
  int len = 0;
  bool ok = false;
  EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
  if (cipher &&
      EVP_EncryptInit_ex(cipher, EVP_aes_256_gcm(), nullptr,
                         reinterpret_cast<const unsigned char *>(key.data()),
                         nonce) == 1 &&
      EVP_EncryptUpdate(cipher, nullptr, &len,
                        reinterpret_cast<const unsigned char *>(aad.data()),
                        static_cast<int>(aad.size())) == 1 &&
      EVP_EncryptUpdate(
          cipher, reinterpret_cast<unsigned char *>(body.data()), &len,
          reinterpret_cast<const unsigned char *>(settings_json.data()),
          static_cast<int>(settings_json.size())) == 1 &&
      EVP_EncryptFinal_ex(cipher, nullptr, &len) == 1 &&
      EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_GCM_GET_TAG, sizeof(tag), tag) ==
          1) {
    ok = true;
  }
  if (cipher) EVP_CIPHER_CTX_free(cipher);
  OPENSSL_cleanse(key.data(), key.size());
  if (!ok) return {};
  out += body;
  out.append(reinterpret_cast<const char *>(tag), sizeof(tag));
  return base64url(out);
}

// The ticket claims naming the storage backend of a resource: none for a
// drive on the service's volume, "be"+"bec" for a file server. The service
// account is the resource's vaulted HTTP credential ("DOMAIN\\user" or a UPN).
// False when the resource points at a file server it cannot describe.
bool backend_claims(const std::string &secret, const Resource &resource,
                    std::string &claims, const std::string &relay_json = "") {
  claims.clear();
  if (!is_smb_target(resource.target)) return true;
  const auto smb = parse_smb_target(resource.target);
  if (!smb) return false;
  std::string user = resource.httpUsername;
  std::string domain;
  if (const auto sep = user.find('\\'); sep != std::string::npos) {
    domain = user.substr(0, sep);
    user = user.substr(sep + 1);
  }
  const std::string settings =
      "{\"host\":\"" + json_escape(smb->host) +
      "\",\"port\":" + std::to_string(smb->port) + ",\"share\":\"" +
      json_escape(smb->share) + "\",\"path\":\"" + json_escape(smb->path) +
      "\",\"user\":\"" + json_escape(user) + "\",\"password\":\"" +
      json_escape(resource.httpPassword) + "\",\"domain\":\"" +
      json_escape(domain) + "\"" + relay_json + "}";
  const std::string sealed =
      seal_backend_config(secret, resource.id, "smb", settings);
  if (sealed.empty()) return false;
  claims = ",\"be\":\"smb\",\"bec\":\"" + sealed + "\"";
  return true;
}

// ENDORIUMFORT_FILESHARE_UPSTREAM ("http://host:port") → host, port.
bool parse_upstream(std::string url, std::string &host, int &port) {
  const std::string scheme = "http://";
  if (url.rfind(scheme, 0) != 0) return false;
  url = url.substr(scheme.size());
  while (!url.empty() && url.back() == '/') url.pop_back();
  if (url.empty() || url.find('/') != std::string::npos) return false;
  port = 80;
  const auto colon = url.rfind(':');
  if (colon != std::string::npos) {
    try {
      port = std::stoi(url.substr(colon + 1));
    } catch (...) {
      return false;
    }
    url = url.substr(0, colon);
  }
  host = url;
  return !host.empty() && port > 0 && port <= 65535;
}

void audit_purge(AppContext &ctx, const std::string &actor,
                 const std::string &role, int resource_id,
                 const std::string &outcome, const std::string &detail) {
  AuditEvent event;
  event.id = ctx.next_audit_id.fetch_add(1);
  event.type = "fileshare.purge";
  event.actor = actor;
  event.role = role;
  event.createdAt = now_utc();
  event.payloadJson = "{\"resourceId\":" + std::to_string(resource_id) +
                      ",\"outcome\":\"" + json_escape(outcome) + "\"" +
                      ",\"detail\":\"" + json_escape(detail) + "\"}";
  event.payloadIsJson = true;
  ctx.append_audit(event);
}

bool may_open_resource(AppContext &ctx, int user_id, const std::string &role,
                       int resource_id) {
  if (ctx.has_permission(user_id, role, "resources.manage")) return true;
  const auto allowed = ctx.get_resource_permissions(user_id);
  return std::find(allowed.begin(), allowed.end(), resource_id) !=
         allowed.end();
}

// Sessions that already received a ticket: renewals are not journaled again.
std::mutex g_ticketed_mutex;
std::unordered_set<int> g_ticketed_sessions;

}  // namespace

void fileshare_purge_space(AppContext &ctx, int resource_id,
                           const std::string &actor, const std::string &role) {
  const std::string secret = fileshare_secret();
  const char *upstream_env = std::getenv("ENDORIUMFORT_FILESHARE_UPSTREAM");
  std::string host;
  int port = 0;
  if (secret.size() < kMinSecretLength || !upstream_env ||
      !parse_upstream(upstream_env, host, port)) {
    audit_purge(
        ctx, actor, role, resource_id, "skipped",
        "file share service not configured; run `endoriumfort-files purge " +
            std::to_string(resource_id) + "` on the file service");
    return;
  }
  // In the background: deleting the resource must not wait on another service.
  std::thread([&ctx, resource_id, actor, role, secret, host, port]() {
    std::string last_error;
    for (int attempt = 0; attempt < 3; ++attempt) {
      if (attempt > 0)
        std::this_thread::sleep_for(std::chrono::seconds(attempt * 5));
      const int64_t now = now_epoch_seconds();
      std::ostringstream claims;
      claims << "{\"v\":1,\"typ\":\"purge\""
             << ",\"sub\":\"" << json_escape(actor) << "\""
             << ",\"rid\":" << resource_id << ",\"iat\":" << now
             << ",\"exp\":" << (now + kTicketTtlSeconds) << ",\"jti\":\""
             << ctx.generate_token() << "\"}";
      const std::string body =
          "{\"order\":\"" + sign_claims(secret, claims.str()) + "\"}";
      std::string error;
      const auto response = http_proxy_request(
          "POST", host, port,
          "/internal/spaces/" + std::to_string(resource_id) + "/purge", body,
          {{"Content-Type", "application/json"}}, error);
      if (error.empty() && response.status_code == 200) {
        audit_purge(ctx, actor, role, resource_id, "ok", "");
        return;
      }
      last_error = error.empty()
                       ? "HTTP " + std::to_string(response.status_code)
                       : error;
    }
    audit_purge(ctx, actor, role, resource_id, "failed",
                last_error + "; run `endoriumfort-files purge " +
                    std::to_string(resource_id) + "` on the file service");
  }).detach();
}

// Reads ?path=&owner=&from=&to=&limit= for a trace query. Dates are
// RFC 3339 or a plain YYYY-MM-DD (from = start of day, to = end of day, UTC).
bool fileshare_trace_query_from(const crow::request &request,
                                FileshareTraceQuery &query) {
  auto param = [&](const char *name) {
    const char *value = request.url_params.get(name);
    return value ? std::string(value) : std::string();
  };
  query.path = param("path");
  query.owner = param("owner");
  if (query.path.size() > 4096 || query.owner.size() > 255) return false;
  auto date = [](std::string value, bool end) -> std::pair<bool, std::string> {
    if (value.empty()) return {true, ""};
    if (value.size() == 10 && value[4] == '-' && value[7] == '-') {
      for (size_t i = 0; i < value.size(); ++i)
        if (i != 4 && i != 7 &&
            !std::isdigit(static_cast<unsigned char>(value[i])))
          return {false, ""};
      return {true, value + (end ? "T23:59:59.999999999Z" : "T00:00:00Z")};
    }
    if (value.size() < 20 || value.size() > 40 || value[10] != 'T')
      return {false, ""};
    for (char c : value)
      if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-' &&
          c != ':' && c != '.' && c != '+')
        return {false, ""};
    return {true, value};
  };
  auto from = date(param("from"), false);
  auto to = date(param("to"), true);
  if (!from.first || !to.first) return false;
  query.from = from.second;
  query.to = to.second;
  const std::string limit = param("limit");
  if (!limit.empty()) {
    if (limit.size() > 5 ||
        !std::all_of(limit.begin(), limit.end(), [](char c) {
          return std::isdigit(static_cast<unsigned char>(c));
        }))
      return false;
    query.limit = std::stoi(limit);
  }
  return true;
}

FileshareTrace fileshare_trace_query(AppContext &ctx, int resource_id,
                                     const std::string &actor,
                                     const FileshareTraceQuery &query) {
  FileshareTrace result;
  const std::string secret = fileshare_secret();
  const char *upstream_env = std::getenv("ENDORIUMFORT_FILESHARE_UPSTREAM");
  std::string host;
  int port = 0;
  if (secret.size() < kMinSecretLength || !upstream_env ||
      !parse_upstream(upstream_env, host, port)) {
    result.status = 503;
    result.error = "File share service is not configured";
    return result;
  }
  const int64_t now = now_epoch_seconds();
  std::ostringstream claims;
  claims << "{\"v\":1,\"typ\":\"audit\""
         << ",\"sub\":\"" << json_escape(actor) << "\""
         << ",\"rid\":" << resource_id << ",\"iat\":" << now
         << ",\"exp\":" << (now + kTicketTtlSeconds) << ",\"jti\":\""
         << ctx.generate_token() << "\"}";
  crow::json::wvalue body;
  body["order"] = sign_claims(secret, claims.str());
  body["path"] = query.path;
  body["owner"] = query.owner;
  // The service parses RFC 3339; an empty bound is sent as absent.
  if (!query.from.empty()) body["from"] = query.from;
  if (!query.to.empty()) body["to"] = query.to;
  body["limit"] = query.limit;
  std::string error;
  const auto response = http_proxy_request(
      "POST", host, port,
      "/internal/spaces/" + std::to_string(resource_id) + "/audit", body.dump(),
      {{"Content-Type", "application/json"}}, error);
  if (!error.empty()) {
    result.status = 502;
    result.error = "File share service unreachable";
    return result;
  }
  result.status = response.status_code;
  result.body = response.body;
  if (response.status_code != 200) result.error = "File share service error";
  return result;
}

// Issues a drive ticket for session_id to its owner; extra_claims are appended
// to the signed claims (",\"dav\":true" for the WebDAV ticket, EE). Shared by
// the core route below and pro/fileshare_dav.cc.
FileshareSessionTicket fileshare_session_ticket(
    AppContext &ctx, const crow::request &request, int session_id,
    const std::string &extra_claims) {
  auto auth = ctx.find_auth(request);
  if (!auth) {
    FileshareSessionTicket out;
    out.status = 401;
    out.error = "Unauthorized";
    return out;
  }
  return fileshare_session_ticket_as(ctx, auth->user, auth->userId, auth->role,
                                     session_id, extra_claims);
}

FileshareSessionTicket fileshare_session_ticket_as(
    AppContext &ctx, const std::string &auth_user, int auth_user_id,
    const std::string &auth_role, int session_id,
    const std::string &extra_claims) {
  FileshareSessionTicket out;
  auto fail = [&out](int status, const std::string &message) {
    out.status = status;
    out.error = message;
    return out;
  };
  struct {
    std::string user;
    int userId;
    std::string role;
  } who{auth_user, auth_user_id, auth_role};
  const auto *auth = &who;

  Session session;
  {
    std::lock_guard<std::mutex> lock(ctx.session_mutex);
    auto it = ctx.sessions.find(session_id);
    if (it == ctx.sessions.end()) return fail(404, "Session not found");
    session = it->second;
  }
  // Driving the drive is for whoever opened the session, admins
  // included: the files are opened under that person's name.
  if (!ctx.may_drive_session(auth->user, ctx.session_owner(session)))
    return fail(404, "Session not found");
  if (to_lower(session.protocol) != "fileshare")
    return fail(400, "Not a file share session");
  if (session.status != "active")
    return fail(409, "Session is no longer active");
  if (!may_open_resource(ctx, auth->userId, auth->role, session.resourceId))
    return fail(403, "Forbidden");

  Resource resource;
  {
    std::lock_guard<std::mutex> lock(ctx.resource_mutex);
    auto it = ctx.resources.find(session.resourceId);
    if (it == ctx.resources.end() ||
        to_lower(it->second.protocol) != "fileshare")
      return fail(404, "Resource not found");
    resource = it->second;
  }

  const std::string secret = fileshare_secret();
  if (secret.size() < kMinSecretLength)
    return fail(503, "File share service is not configured");

  const int64_t now = now_epoch_seconds();
  int64_t session_end = now + kDefaultSessionSeconds;
  if (session.maxDurationSeconds > 0) {
    if (const auto started = parse_utc_epoch_seconds(session.createdAt))
      session_end = *started + session.maxDurationSeconds;
  }
  if (session_end <= now) {
    ctx.terminate_session(session_id, "system", "system", "session.expire");
    return fail(409, "Session is no longer active");
  }

  // Behind a relay (#162): the file service reaches the file server
  // through the bastion's internal proxy; the route rides in the sealed
  // settings, never in clear in the ticket.
  std::string relay_json;
  if (relay_route::bound(ctx, resource.id)) {
    std::string proxy, token;
    if (!is_smb_target(resource.target) || !ctx.relay_proxy_route ||
        !ctx.relay_proxy_route(resource, session_id, proxy, token))
      return fail(503, relay_route::message("relay_unavailable"));
    relay_json = ",\"relay\":{\"a\":\"" + json_escape(proxy) + "\",\"t\":\"" +
                 json_escape(token) + "\"}";
  }
  std::string storage_claims;
  if (!backend_claims(secret, resource, storage_claims, relay_json))
    return fail(409,
                "The file server of this resource is not configured "
                "correctly");

  std::ostringstream claims;
  claims << "{\"v\":1"
         << ",\"sub\":\"" << json_escape(auth->user) << "\""
         << ",\"uid\":" << auth->userId << ",\"rid\":" << session.resourceId
         << ",\"sid\":" << session_id << ",\"iat\":" << now
         << ",\"exp\":" << (now + kTicketTtlSeconds)
         << ",\"sexp\":" << session_end << ",\"jti\":\"" << ctx.generate_token()
         << "\"" << storage_claims << extra_claims
         << (ctx.fileshare_ticket_claims
                 ? ctx.fileshare_ticket_claims(session, resource)
                 : std::string())
         << "}";
  out.status = 200;
  out.ticket = sign_claims(secret, claims.str());
  out.session = session;
  out.resource = resource;
  out.user = auth->user;
  out.role = auth->role;
  return out;
}

bool fileshare_internal_post(const std::string &path, const std::string &body,
                             int &status, std::string &response_body) {
  const char *upstream_env = std::getenv("ENDORIUMFORT_FILESHARE_UPSTREAM");
  std::string host;
  int port = 0;
  if (!upstream_env || !parse_upstream(upstream_env, host, port)) return false;
  std::string error;
  const auto response =
      http_proxy_request("POST", host, port, path, body,
                         {{"Content-Type", "application/json"}}, error);
  if (!error.empty()) return false;
  status = response.status_code;
  response_body = response.body;
  return true;
}

bool fileshare_service_request(
    const std::string &method, const std::string &path, const std::string &body,
    const std::unordered_map<std::string, std::string> &headers,
    HttpProxyResponse &out) {
  const char *upstream_env = std::getenv("ENDORIUMFORT_FILESHARE_UPSTREAM");
  std::string host;
  int port = 0;
  if (!upstream_env || !parse_upstream(upstream_env, host, port)) return false;
  std::string error;
  out = http_proxy_request(method, host, port, path, body, headers, error);
  return error.empty();
}

std::string fileshare_internal_base_url() {
  const char *upstream_env = std::getenv("ENDORIUMFORT_FILESHARE_UPSTREAM");
  std::string host;
  int port = 0;
  if (!upstream_env || !parse_upstream(upstream_env, host, port)) return "";
  return "http://" + host + ":" + std::to_string(port);
}

crow::response issue_fileshare_ticket(AppContext &ctx,
                                      const crow::request &request,
                                      int session_id,
                                      const std::string &extra_claims) {
  const auto issued =
      fileshare_session_ticket(ctx, request, session_id, extra_claims);
  if (issued.status != 200) return crow::response(issued.status, issued.error);

  bool first = false;
  {
    std::lock_guard<std::mutex> lock(g_ticketed_mutex);
    first = g_ticketed_sessions.insert(session_id).second;
  }
  if (first) {
    AuditEvent event;
    event.id = ctx.next_audit_id.fetch_add(1);
    event.type = "fileshare.open";
    event.actor = issued.user;
    event.role = issued.role;
    event.createdAt = now_utc();
    event.payloadJson =
        "{\"sessionId\":" + std::to_string(session_id) +
        ",\"resourceId\":" + std::to_string(issued.session.resourceId) +
        ",\"resource\":\"" + json_escape(issued.resource.name) + "\"}";
    event.payloadIsJson = true;
    ctx.append_audit(event);
  }

  crow::json::wvalue payload;
  payload["ticket"] = issued.ticket;
  payload["resourceId"] = issued.session.resourceId;
  payload["resourceName"] = issued.resource.name;
  payload["user"] = issued.user;
  payload["sessionId"] = session_id;
  payload["ticketTtlSeconds"] = kTicketTtlSeconds;
  return crow::response{payload};
}

void register_fileshare_routes(CrowApp &app, AppContext &ctx) {
  // POST /api/sessions/<id>/fileshare-ticket — for the session's owner only,
  // while the session is active.
  CROW_ROUTE(app, "/api/sessions/<int>/fileshare-ticket")
      .methods(crow::HTTPMethod::Post)(
          [&ctx](const crow::request &request, int session_id) {
            return issue_fileshare_ticket(ctx, request, session_id, "");
          });

  // GET /api/resources/<id>/fileshare/directory — the people a drive item can
  // be shared with: those who may open the same resource. Usernames only.
  CROW_ROUTE(app, "/api/resources/<int>/fileshare/directory")(
      [&ctx](const crow::request &request, int resource_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          auto it = ctx.resources.find(resource_id);
          if (it == ctx.resources.end() ||
              to_lower(it->second.protocol) != "fileshare")
            return crow::response(404, "Resource not found");
        }
        if (!may_open_resource(ctx, auth->userId, auth->role, resource_id))
          return crow::response(403, "Forbidden");

        std::vector<UserAccount> accounts;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          accounts.reserve(ctx.users.size());
          for (const auto &entry : ctx.users) accounts.push_back(entry.second);
        }
        std::vector<std::string> names;
        for (const auto &account : accounts) {
          if (account.username == auth->user) continue;
          if (may_open_resource(ctx, account.id, account.role, resource_id))
            names.push_back(account.username);
        }
        std::sort(names.begin(), names.end());

        crow::json::wvalue payload;
        payload["items"] = crow::json::wvalue::list();
        for (size_t i = 0; i < names.size(); ++i)
          payload["items"][static_cast<int>(i)]["username"] = names[i];
        return crow::response{payload};
      });
  // GET /api/resources/<id>/fileshare/audit?path=&owner=&from=&to=&limit= —
  // per-file / per-folder traceability (#107): the drive journal lines about
  // a path, wherever it was reached from (own drive, share), with the result
  // of the journal hash-chain check. Needs audit.read; the search itself is
  // journaled on both sides.
  CROW_ROUTE(app, "/api/resources/<int>/fileshare/audit")(
      [&ctx](const crow::request &request, int resource_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "audit.read"))
          return crow::response(403, "Forbidden");
        {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          auto it = ctx.resources.find(resource_id);
          if (it == ctx.resources.end() ||
              to_lower(it->second.protocol) != "fileshare")
            return crow::response(404, "Resource not found");
        }
        FileshareTraceQuery query;
        if (!fileshare_trace_query_from(request, query))
          return crow::response(400, "Invalid query");
        const auto trace =
            fileshare_trace_query(ctx, resource_id, auth->user, query);
        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "fileshare.trace";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = "{\"resourceId\":" + std::to_string(resource_id) +
                            ",\"path\":\"" + json_escape(query.path) + "\"" +
                            ",\"owner\":\"" + json_escape(query.owner) + "\"" +
                            ",\"status\":" + std::to_string(trace.status) + "}";
        event.payloadIsJson = true;
        ctx.append_audit(event);
        if (trace.status != 200) {
          crow::json::wvalue err;
          err["error"] = trace.error;
          crow::response response(trace.status == 401 ? 502 : trace.status,
                                  err.dump());
          response.set_header("Content-Type", "application/json");
          return response;
        }
        crow::response response(200, trace.body);
        response.set_header("Content-Type", "application/json");
        return response;
      });
}
