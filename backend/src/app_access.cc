// ─── EndoriumFort — Direct web access to published applications (#132) ─────
// A web resource in "direct" access mode is reached on its own subdomain
// (<appSubdomain>.<ENDORIUMFORT_APPS_DOMAIN>) through the application access
// gate (appgate/, its own container). The bastion keeps what it owns — who may
// open the resource, under which policy, for how long — and signs a short,
// single-use ticket the gate trades for a cookie on that subdomain only. The
// gate then asks here, every few seconds, whether the session is still active.
//
// This is a CORE feature (Community Edition): no license gate. Server-side
// sign-in (#134) is carried by the ticket when the Enterprise module hands a
// plan over (ctx.web_login_plan); DLP rules (#135) are Enterprise.

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cstdlib>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_set>

#include "app_access_internal.h"
#include "app_context.h"
#include "crypto.h"
#include "relay_route.h"
#include "route_common.h"
#include "routes.h"
#include "utils.h"
#include "web_dlp.h"
#include "webauthn.h"

namespace {

constexpr int kTicketTtlSeconds = 60;
constexpr int64_t kDefaultSessionSeconds = 8 * 3600;
constexpr size_t kMinSecretLength = 32;
constexpr int64_t kCheckClockSkew = 60;

std::string trimmed(std::string value) {
  while (!value.empty() &&
         std::isspace(static_cast<unsigned char>(value.back())))
    value.pop_back();
  size_t start = 0;
  while (start < value.size() &&
         std::isspace(static_cast<unsigned char>(value[start])))
    ++start;
  return value.substr(start);
}

// Same format as the file share tickets: base64url(JSON).hex(HMAC-SHA256).
std::string sign(const std::string &secret, const std::string &claims) {
  const std::string body = webauthn::base64url_encode(claims);
  return body + "." + crypto::hmac_sha256_hex(secret, body);
}

// The server-side sign-in (#134) rides the ticket sealed for the gate:
// AES-256-GCM under a key derived from the shared secret, bound to the
// session, resource and host. base64url(nonce | ciphertext | tag), "" on error.
std::string seal_login(const std::string &secret, const std::string &aad,
                       const std::string &plain) {
  std::string key;
  if (!crypto::hex_decode(
          crypto::hmac_sha256_hex(secret, "endoriumfort-appgate-login/v1"),
          key) ||
      key.size() != 32)
    return {};
  unsigned char nonce[12];
  if (RAND_bytes(nonce, sizeof nonce) != 1) return {};
  std::string body(plain.size(), '\0');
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
      EVP_EncryptUpdate(cipher, reinterpret_cast<unsigned char *>(body.data()),
                        &len,
                        reinterpret_cast<const unsigned char *>(plain.data()),
                        static_cast<int>(plain.size())) == 1 &&
      EVP_EncryptFinal_ex(cipher, nullptr, &len) == 1 &&
      EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_GCM_GET_TAG, sizeof tag, tag) == 1)
    ok = true;
  if (cipher) EVP_CIPHER_CTX_free(cipher);
  OPENSSL_cleanse(key.data(), key.size());
  if (!ok) return {};
  std::string out(reinterpret_cast<const char *>(nonce), sizeof nonce);
  out += body;
  out.append(reinterpret_cast<const char *>(tag), sizeof tag);
  OPENSSL_cleanse(body.data(), body.size());
  return webauthn::base64url_encode(out);
}

// Sessions that already received a ticket: renewals are not journaled again.
std::mutex g_opened_mutex;
std::unordered_set<int> g_opened_sessions;

}  // namespace

namespace app_access_detail {

std::string appgate_secret() {
  if (const char *file = std::getenv("ENDORIUMFORT_APPGATE_SECRET_FILE");
      file && *file) {
    std::ifstream in(file);
    std::stringstream buf;
    buf << in.rdbuf();
    return trimmed(buf.str());
  }
  const char *env = std::getenv("ENDORIUMFORT_APPGATE_SECRET");
  return env ? trimmed(env) : std::string();
}

// From Administration › Application access when set there, else the
// environment (env_string_value consults the settings store first).
std::string apps_domain() {
  std::string domain =
      to_lower(trimmed(env_string_value("ENDORIUMFORT_APPS_DOMAIN", "")));
  while (!domain.empty() && domain.back() == '.') domain.pop_back();
  return domain;
}

}  // namespace app_access_detail

using namespace app_access_detail;

std::string app_public_host(const Resource &resource) {
  const std::string domain = apps_domain();
  if (domain.empty() || resource.appSubdomain.empty()) return "";
  return resource.appSubdomain + "." + domain;
}

void register_app_access_routes(CrowApp &app, AppContext &ctx) {
  // POST /api/sessions/<id>/app-ticket — for the session's owner, while the
  // session is active: the URL that opens the application on its subdomain.
  CROW_ROUTE(app, "/api/sessions/<int>/app-ticket")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request,
                                              int session_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        Session session;
        {
          std::lock_guard<std::mutex> lock(ctx.session_mutex);
          auto it = ctx.sessions.find(session_id);
          if (it == ctx.sessions.end())
            return crow::response(404, "Session not found");
          session = it->second;
        }
        if (!ctx.may_drive_session(auth->user, ctx.session_owner(session)))
          return crow::response(404, "Session not found");
        if (session.status != "active")
          return crow::response(409, "Session is no longer active");
        Resource resource;
        {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          auto it = ctx.resources.find(session.resourceId);
          if (it == ctx.resources.end())
            return crow::response(404, "Resource not found");
          resource = it->second;
        }
        const std::string protocol = to_lower(resource.protocol);
        if ((protocol != "http" && protocol != "https") ||
            resource.webAccessMode != "direct")
          return crow::response(400,
                                "This resource does not open in direct access");
        const std::string risk = to_lower(resource.riskLevel);
        const char *allow_high =
            std::getenv("ENDORIUMFORT_APPS_ALLOW_HIGH_RISK");
        if ((risk == "high" || risk == "critical") &&
            !(allow_high && std::string(allow_high) == "1"))
          return crow::response(
              403, "High-risk resources open in the isolated browser only");
        const std::string host = app_public_host(resource);
        if (host.empty())
          return crow::response(
              409, "Direct access is not configured for this resource");
        const std::string secret = appgate_secret();
        if (secret.size() < kMinSecretLength)
          return crow::response(
              503, "The application access gate is not configured");

        const int64_t now = now_epoch_seconds();
        int64_t session_end = now + kDefaultSessionSeconds;
        if (session.maxDurationSeconds > 0) {
          if (const auto started = parse_utc_epoch_seconds(session.createdAt))
            session_end = *started + session.maxDurationSeconds;
        }
        if (session_end <= now) {
          ctx.terminate_session(session_id, "system", "system",
                                "session.expire");
          return crow::response(409, "Session is no longer active");
        }
        std::string target = protocol + "://" + resource.target;
        const bool default_port = (protocol == "http" && resource.port == 80) ||
                                  (protocol == "https" && resource.port == 443);
        if (resource.port > 0 && !default_port)
          target += ":" + std::to_string(resource.port);

        // Server-side sign-in (#134): the gate signs in and keeps the
        // application's cookies; the credential is sealed for it alone.
        std::string login_claim;
        WebLoginPlan plan;
        if (ctx.web_login_plan &&
            ctx.web_login_plan(resource, auth->user, "direct", plan) &&
            (plan.mode == "basic" || plan.mode == "form")) {
          std::string plain = "{\"m\":\"" + plan.mode + "\",\"url\":\"" +
                              json_escape(plan.url) + "\",\"us\":\"" +
                              json_escape(plan.userSelector) + "\",\"ps\":\"" +
                              json_escape(plan.passwordSelector) +
                              "\",\"ss\":\"" +
                              json_escape(plan.submitSelector) + "\",\"u\":\"" +
                              json_escape(plan.username) + "\",\"p\":\"" +
                              json_escape(plan.password) + "\"}";
          const std::string sealed =
              seal_login(secret,
                         "app-login|" + std::to_string(session_id) + "|" +
                             std::to_string(resource.id) + "|" + host,
                         plain);
          OPENSSL_cleanse(plain.data(), plain.size());
          OPENSSL_cleanse(plan.password.data(), plan.password.size());
          if (sealed.empty())
            return crow::response(500, "Failed to prepare the sign-in");
          login_claim = ",\"lg\":\"" + sealed + "\"";
        }

        // Transfer rules (#135): signed with the ticket, enforced by the gate.
        std::string dlp_claim;
        WebDlpPolicy policy;
        if (ctx.web_dlp_policy && ctx.web_dlp_policy(resource, policy) &&
            !policy.empty())
          dlp_claim = ",\"dlp\":" + web_dlp::to_json(policy);

        // Behind a relay (#160): the gate reaches the application through
        // the bastion's internal proxy with a token for this session.
        std::string relay_claim;
        if (relay_route::bound(ctx, resource.id)) {
          std::string proxy, token;
          if (!ctx.relay_proxy_route ||
              !ctx.relay_proxy_route(resource, session_id, proxy, token))
            return crow::response(503,
                                  relay_route::message("relay_unavailable"));
          relay_claim = ",\"rly\":{\"a\":\"" + json_escape(proxy) +
                        "\",\"t\":\"" + json_escape(token) + "\"}";
        }

        std::ostringstream claims;
        claims << "{\"v\":1,\"typ\":\"app\""
               << ",\"sub\":\"" << json_escape(auth->user) << "\""
               << ",\"uid\":" << auth->userId << ",\"rid\":" << resource.id
               << ",\"sid\":" << session_id << ",\"host\":\""
               << json_escape(host) << "\",\"target\":\"" << json_escape(target)
               << "\",\"iat\":" << now
               << ",\"exp\":" << (now + kTicketTtlSeconds)
               << ",\"sexp\":" << session_end << ",\"jti\":\""
               << ctx.generate_token() << "\"" << login_claim << dlp_claim
               << relay_claim << "}";
        const std::string ticket = sign(secret, claims.str());

        std::string scheme = "https";
        if (const char *s = std::getenv("ENDORIUMFORT_APPS_SCHEME");
            s && std::string(s) == "http")
          scheme = "http";
        std::string origin = scheme + "://" + host;
        if (const char *port = std::getenv("ENDORIUMFORT_APPS_PORT");
            port && *port)
          origin += std::string(":") + port;

        bool first = false;
        {
          std::lock_guard<std::mutex> lock(g_opened_mutex);
          first = g_opened_sessions.insert(session_id).second;
        }
        if (first) {
          AuditEvent event;
          event.id = ctx.next_audit_id.fetch_add(1);
          event.type = "webapp.open";
          event.actor = auth->user;
          event.role = auth->role;
          event.createdAt = now_utc();
          event.payloadJson = "{\"sessionId\":" + std::to_string(session_id) +
                              ",\"resourceId\":" + std::to_string(resource.id) +
                              ",\"host\":\"" + json_escape(host) + "\"}";
          event.payloadIsJson = true;
          ctx.append_audit(event);
        }

        crow::json::wvalue payload;
        payload["url"] = origin + "/__ef/enter?t=" + ticket;
        payload["host"] = host;
        payload["sessionId"] = session_id;
        payload["ticketTtlSeconds"] = kTicketTtlSeconds;
        crow::response response{payload};
        response.add_header("Cache-Control", "no-store");
        return response;
      });

  // GET /api/app-access/config — whether direct access is configured, and the
  // applications domain (for the resource form's preview).
  CROW_ROUTE(app, "/api/app-access/config")
  ([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    const std::string domain = apps_domain();
    crow::json::wvalue payload;
    payload["domain"] = domain;
    payload["enabled"] =
        !domain.empty() && appgate_secret().size() >= kMinSecretLength;
    return crow::response{payload};
  });

  // POST /internal/appgate/events — for the gate only: a transfer it blocked
  // under the resource's rules (#135). Signed over
  // "appgate-event|<time>|<sha256 of the body>". Journaled as
  // webapp.dlp.blocked, which the Enterprise security center raises.
  CROW_ROUTE(app, "/internal/appgate/events")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        const std::string secret = appgate_secret();
        if (secret.size() < kMinSecretLength)
          return crow::response(503, "Not configured");
        if (request.body.size() > 16 * 1024)
          return crow::response(413, "Too large");
        const std::string ts = request.get_header_value("X-EF-Appgate-Time");
        const std::string given =
            request.get_header_value("X-EF-Appgate-Signature");
        int64_t when = 0;
        try {
          when = std::stoll(ts);
        } catch (...) {
          return crow::response(401, "Unauthorized");
        }
        const int64_t now = now_epoch_seconds();
        if (when < now - kCheckClockSkew || when > now + kCheckClockSkew)
          return crow::response(401, "Unauthorized");
        const std::string expected = crypto::hmac_sha256_hex(
            secret,
            "appgate-event|" + ts + "|" + crypto::sha256_hex(request.body));
        if (!crypto::constant_time_equals(expected, given))
          return crow::response(401, "Unauthorized");
        auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object)
          return crow::response(400, "Invalid JSON body");
        auto str = [&](const char *k, size_t max) {
          std::string v = body.has(k) && body[k].t() == crow::json::type::String
                              ? std::string(body[k].s())
                              : std::string();
          return v.size() > max ? v.substr(0, max) : v;
        };
        auto num = [&](const char *k) {
          return body.has(k) && body[k].t() == crow::json::type::Number
                     ? static_cast<int64_t>(body[k].i())
                     : int64_t{0};
        };
        if (str("type", 32) != "dlp.blocked")
          return crow::response(400, "Unknown event");
        const std::string user = str("user", 128);
        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "webapp.dlp.blocked";
        event.actor = user.empty() ? "system" : user;
        event.role = "";
        event.createdAt = now_utc();
        event.payloadJson =
            "{\"sessionId\":" + std::to_string(num("sessionId")) +
            ",\"resourceId\":" + std::to_string(num("resourceId")) +
            ",\"host\":\"" + json_escape(str("host", 253)) +
            "\",\"direction\":\"" + json_escape(str("direction", 16)) +
            "\",\"method\":\"" + json_escape(str("method", 16)) +
            "\",\"path\":\"" + json_escape(str("path", 512)) +
            "\",\"name\":\"" + json_escape(str("name", 255)) +
            "\",\"size\":" + std::to_string(num("size")) + ",\"reason\":\"" +
            json_escape(str("reason", 200)) + "\",\"ip\":\"" +
            json_escape(str("ip", 64)) + "\"}";
        event.payloadIsJson = true;
        ctx.append_audit(event);
        return crow::response(204);
      });

  // GET /internal/appgate/sessions/<id> — for the gate only: is the session
  // still active? Signed with the shared secret over "appgate|<id>|<time>"
  // (X-EF-Appgate-Signature, X-EF-Appgate-Time). /internal/ is never exposed
  // by the bundled reverse proxy.
  CROW_ROUTE(app, "/internal/appgate/sessions/<int>")
  ([&ctx](const crow::request &request, int session_id) {
    const std::string secret = appgate_secret();
    if (secret.size() < kMinSecretLength)
      return crow::response(503, "Not configured");
    const std::string ts = request.get_header_value("X-EF-Appgate-Time");
    const std::string given =
        request.get_header_value("X-EF-Appgate-Signature");
    int64_t when = 0;
    try {
      when = std::stoll(ts);
    } catch (...) {
      return crow::response(401, "Unauthorized");
    }
    const int64_t now = now_epoch_seconds();
    if (when < now - kCheckClockSkew || when > now + kCheckClockSkew)
      return crow::response(401, "Unauthorized");
    const std::string expected = crypto::hmac_sha256_hex(
        secret, "appgate|" + std::to_string(session_id) + "|" + ts);
    if (!crypto::constant_time_equals(expected, given))
      return crow::response(401, "Unauthorized");
    bool active = false;
    {
      std::lock_guard<std::mutex> lock(ctx.session_mutex);
      auto it = ctx.sessions.find(session_id);
      if (it != ctx.sessions.end()) {
        active = it->second.status == "active";
        if (active && it->second.maxDurationSeconds > 0) {
          if (const auto started =
                  parse_utc_epoch_seconds(it->second.createdAt))
            active = now < *started + it->second.maxDurationSeconds;
        }
      }
    }
    crow::json::wvalue payload;
    payload["active"] = active;
    return crow::response{active ? 200 : 404, payload};
  });
}
