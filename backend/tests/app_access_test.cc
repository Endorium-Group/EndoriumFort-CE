// Direct web access (#132), bastion side: resource fields, the app ticket and
// the gate's signed session check.
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

#include "app_context.h"
#include "crypto.h"
#include "routes.h"
#include "settings.h"
#include "utils.h"
#include "webauthn.h"

namespace {

int failures = 0;
void expect(bool ok, const std::string &message) {
  if (!ok) {
    std::cerr << "[FAIL] " << message << std::endl;
    ++failures;
  }
}

const char *kSecret = "0123456789abcdef0123456789abcdef-appgate";

crow::response call(
    CrowApp &app, crow::HTTPMethod method, const std::string &url,
    const std::string &body, const std::string &token,
    const std::vector<std::pair<std::string, std::string>> &headers = {}) {
  crow::request request;
  request.method = method;
  request.raw_url = url;
  request.url = url;
  request.body = body;
  request.http_ver_major = 1;
  request.http_ver_minor = 1;
  request.remote_ip_address = "127.0.0.1";
  request.add_header("Content-Type", "application/json");
  if (!token.empty()) request.add_header("Authorization", "Bearer " + token);
  for (const auto &h : headers) request.add_header(h.first, h.second);
  crow::response response;
  app.handle_full(request, response);
  if (!response.is_completed()) response.end();
  return response;
}

void seed_user(AppContext &ctx, int id, const std::string &name,
               const std::string &role, const std::string &token) {
  UserAccount user;
  user.id = id;
  user.username = name;
  user.password = "unused";
  user.role = role;
  user.createdAt = now_utc();
  user.updatedAt = user.createdAt;
  {
    std::lock_guard<std::mutex> lock(ctx.user_mutex);
    ctx.users[id] = user;
  }
  AuthSession auth;
  auth.userId = id;
  auth.user = name;
  auth.role = role;
  auth.token = token;
  auth.issuedAt = now_utc();
  auth.expiresAt = "9999-12-31T23:59:59Z";
  std::lock_guard<std::mutex> lock(ctx.auth_mutex);
  ctx.auth_sessions[token] = auth;
}

int json_int(const crow::response &r, const char *key) {
  auto body = crow::json::load(r.body);
  return body && body.has(key) ? static_cast<int>(body[key].i()) : 0;
}

std::string resource_body(const std::string &name, const std::string &extra) {
  return "{\"name\":\"" + name +
         "\",\"target\":\"compta.cabinet.local\",\"protocol\":\"https\","
         "\"port\":8443" +
         extra + "}";
}

int open_session(CrowApp &app, int rid) {
  auto r = call(app, crow::HTTPMethod::Post, "/api/sessions",
                "{\"resourceId\":" + std::to_string(rid) +
                    ",\"target\":\"compta.cabinet.local\",\"protocol\":"
                    "\"https\",\"port\":8443,\"user\":\"marie\"}",
                "tok-marie");
  return json_int(r, "id");
}

crow::response check(CrowApp &app, int sid, int64_t when,
                     const std::string &secret = kSecret) {
  const std::string ts = std::to_string(when);
  return call(app, crow::HTTPMethod::Get,
              "/internal/appgate/sessions/" + std::to_string(sid), "", "",
              {{"X-EF-Appgate-Time", ts},
               {"X-EF-Appgate-Signature",
                crypto::hmac_sha256_hex(
                    secret, "appgate|" + std::to_string(sid) + "|" + ts)}});
}

// A self-signed certificate for `name` (a DNS SAN), with its key, as PEM.
struct Pem {
  std::string cert;
  std::string key;
};

Pem make_cert(const std::string &name, int days = 90) {
  EVP_PKEY *key = EVP_EC_gen("P-256");
  X509 *x = X509_new();
  ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
  X509_gmtime_adj(X509_getm_notBefore(x), 0);
  X509_gmtime_adj(X509_getm_notAfter(x), static_cast<long>(days) * 86400);
  X509_set_pubkey(x, key);
  X509_NAME *subject = X509_get_subject_name(x);
  X509_NAME_add_entry_by_txt(
      subject, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char *>(name.c_str()), -1, -1, 0);
  X509_set_issuer_name(x, subject);
  X509V3_CTX v3;
  X509V3_set_ctx_nodb(&v3);
  X509V3_set_ctx(&v3, x, x, nullptr, nullptr, 0);
  X509_EXTENSION *ext = X509V3_EXT_conf_nid(nullptr, &v3, NID_subject_alt_name,
                                            ("DNS:" + name).c_str());
  X509_add_ext(x, ext, -1);
  X509_EXTENSION_free(ext);
  X509_sign(x, key, EVP_sha256());
  Pem out;
  BIO *b = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(b, x);
  char *data = nullptr;
  long len = BIO_get_mem_data(b, &data);
  out.cert.assign(data, static_cast<size_t>(len));
  BIO_free(b);
  b = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(b, key, nullptr, nullptr, 0, nullptr, nullptr);
  len = BIO_get_mem_data(b, &data);
  out.key.assign(data, static_cast<size_t>(len));
  BIO_free(b);
  X509_free(x);
  EVP_PKEY_free(key);
  return out;
}

std::string cert_body(const Pem &cert, const std::string &key) {
  crow::json::wvalue body;
  body["certificate"] = cert.cert;
  body["privateKey"] = key;
  return body.dump();
}

crow::response from_ip(CrowApp &app, const std::string &url,
                       const std::string &ip) {
  crow::request request;
  request.method = crow::HTTPMethod::Get;
  request.raw_url = url;
  request.url = url;
  request.remote_ip_address = ip;
  crow::response response;
  app.handle_full(request, response);
  return response;
}

}  // namespace

int main() {
  setenv("ENDORIUMFORT_APPGATE_SECRET", kSecret, 1);
  setenv("ENDORIUMFORT_APPS_DOMAIN", "Apps.Cabinet.fr.", 1);
  AppContext ctx;
  ctx.init_database(":memory:");
  ctx.audit_path = "";
  CrowApp app;
  register_auth_routes(app, ctx);
  register_resource_routes(app, ctx);
  register_session_routes(app, ctx);
  register_app_access_routes(app, ctx);
  register_app_access_admin_routes(app, ctx);
  app.validate();
  const std::string state =
      (std::filesystem::temp_directory_path() / "ef-app-access-test").string();
  std::filesystem::remove_all(state);
  setenv("ENDORIUMFORT_APPS_STATE_DIR", state.c_str(), 1);
  setenv("ENDORIUMFORT_CONSOLE_CERT", (state + "/none.crt").c_str(), 1);
  seed_user(ctx, 1, "admin", "admin", "tok-admin");
  seed_user(ctx, 2, "marie", "operator", "tok-marie");

  // Resource fields: mode and subdomain validated, subdomains unique.
  auto r = call(app, crow::HTTPMethod::Post, "/api/resources",
                resource_body("Compta",
                              ",\"webAccessMode\":\"direct\","
                              "\"appSubdomain\":\"Compta\""),
                "tok-admin");
  const int rid = json_int(r, "id");
  auto created = crow::json::load(r.body);
  expect(r.code == 200 && created &&
             std::string(created["appSubdomain"].s()) == "compta" &&
             std::string(created["webAccessMode"].s()) == "direct",
         "direct resource created: " + r.body);
  expect(
      call(app, crow::HTTPMethod::Post, "/api/resources",
           resource_body("Paie", ",\"appSubdomain\":\"compta\""), "tok-admin")
              .code == 409,
      "duplicate subdomain refused");
  for (const char *bad : {"-x", "a.b", "a_b", "x-"})
    expect(call(app, crow::HTTPMethod::Post, "/api/resources",
                resource_body("Bad",
                              std::string(",\"appSubdomain\":\"") + bad + "\""),
                "tok-admin")
                   .code == 400,
           std::string("invalid subdomain refused: ") + bad);
  expect(call(app, crow::HTTPMethod::Post, "/api/resources",
              resource_body("Bad", ",\"webAccessMode\":\"proxy\""), "tok-admin")
                 .code == 400,
         "invalid mode refused");
  r = call(app, crow::HTTPMethod::Post, "/api/resources",
           resource_body("Isolated", ",\"appSubdomain\":\"rh\""), "tok-admin");
  const int rbi_rid = json_int(r, "id");
  std::string err;
  ctx.sqlite.exec(
      "INSERT INTO user_resource_permissions (user_id, "
      "resource_id, created_at) VALUES (2," +
          std::to_string(rid) + ",'x'), (2," + std::to_string(rbi_rid) +
          ",'x');",
      err);

  // The ticket: on the resource's subdomain, for its target.
  const int sid = open_session(app, rid);
  expect(sid > 0, "session opened");
  r = call(app, crow::HTTPMethod::Post,
           "/api/sessions/" + std::to_string(sid) + "/app-ticket", "",
           "tok-marie");
  auto ticket = crow::json::load(r.body);
  const std::string url = ticket ? std::string(ticket["url"].s()) : "";
  expect(r.code == 200 &&
             url.rfind("https://compta.apps.cabinet.fr/__ef/enter?t=", 0) == 0,
         "ticket url: " + r.body);
  const std::string tk = url.substr(url.find("t=") + 2);
  const std::string body = tk.substr(0, tk.find('.'));
  const auto claims = webauthn::base64url_decode(body);
  expect(
      claims && claims->find("\"typ\":\"app\"") != std::string::npos &&
          claims->find("\"target\":\"https://compta.cabinet.local:8443\"") !=
              std::string::npos &&
          claims->find("\"sid\":" + std::to_string(sid)) != std::string::npos,
      "claims: " + claims.value_or(""));
  expect(tk.substr(tk.find('.') + 1) == crypto::hmac_sha256_hex(kSecret, body),
         "ticket signed with the gate secret");
  expect(call(app, crow::HTTPMethod::Post,
              "/api/sessions/" + std::to_string(sid) + "/app-ticket", "",
              "tok-admin")
                 .code == 404,
         "someone else's session is 404");

  // RDP profile (#112): validated on the resource API, off by default.
  {
    const std::string rdp =
        "{\"name\":\"Poste "
        "compta\",\"target\":\"ts.cabinet.local\",\"protocol\":"
        "\"rdp\",\"port\":3389,\"rdpProfile\":";
    for (const char *bad :
         {"{\"program\":\"||compta;del\"}", "{\"program\":\"C:\\\\a,b.exe\"}",
          "{\"program\":\"||c\",\"args\":\"a\\r\\nb\"}",
          "{\"program\":\"||c\",\"args\":\"x,y\"}"})
      expect(call(app, crow::HTTPMethod::Post, "/api/resources",
                  rdp + bad + "}", "tok-admin")
                     .code == 400,
             std::string("rdpProfile refused: ") + bad);
    auto made =
        call(app, crow::HTTPMethod::Post, "/api/resources",
             rdp + "{\"program\":\"||compta\",\"args\":\"/dossier 2026\"}}",
             "tok-admin");
    auto mj = crow::json::load(made.body);
    expect(made.code == 200 && mj &&
               std::string(mj["rdpProfile"]["program"].s()) == "||compta" &&
               !mj["rdpProfile"]["clipboard"].b() &&
               !mj["rdpProfile"]["drives"].b(),
           "rdpProfile saved, redirections off: " + made.body);
    expect(mj && !mj["rdpProfile"]["browser"].b() &&
               std::string(mj["rdpProfile"]["certPolicy"].s()) == "strict",
           "browser RDP off and strict certificate check by default: " +
               made.body);

    // Browser RDP (#147): the certificate policy is checked; a fingerprint
    // copied with colons, as Windows shows it, is kept as plain hex.
    for (const char *bad :
         {"{\"certPolicy\":\"tofu\"}", "{\"certPolicy\":\"sha256:abc\"}",
          "{\"certPolicy\":\"sha256:zz\"}", "{\"jpegQuality\":10}",
          "{\"jpegQuality\":99}", "{\"maxFps\":60}", "{\"maxFps\":-1}"})
      expect(call(app, crow::HTTPMethod::Post, "/api/resources",
                  rdp + bad + "}", "tok-admin")
                     .code == 400,
             std::string("certPolicy refused: ") + bad);
    const std::string pin =
        "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:"
        "89:AB:CD:EF:01:23:45:67:89";
    auto web = call(app, crow::HTTPMethod::Post, "/api/resources",
                    rdp +
                        "{\"browser\":true,\"jpegQuality\":60,\"maxFps\":12,"
                        "\"certPolicy\":\"sha256:" +
                        pin + "\"}}",
                    "tok-admin");
    auto wj = crow::json::load(web.body);
    expect(web.code == 200 && wj && wj["rdpProfile"]["browser"].b() &&
               std::string(wj["rdpProfile"]["certPolicy"].s()) ==
                   "sha256:"
                   "abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234"
                   "56789",
           "browser RDP and pinned certificate saved: " + web.body);
    expect(wj && wj["rdpProfile"]["jpegQuality"].i() == 60 &&
               wj["rdpProfile"]["maxFps"].i() == 12,
           "image settings saved: " + web.body);
  }

  // Transfer rules (#135): validated, kept, and signed into the ticket only
  // when the Enterprise module hands them over.
  {
    const std::string rurl = "/api/resources/" + std::to_string(rid);
    // An update carries the resource's base fields.
    auto with_base = [](const std::string &json) {
      return "{\"name\":\"Compta\",\"target\":\"compta.cabinet.local\","
             "\"protocol\":\"https\",\"port\":8443,\"webAccessMode\":"
             "\"direct\","
             "\"appSubdomain\":\"compta\"," +
             json.substr(1);
    };
    for (const char *bad :
         {"{\"webDlp\":{\"download\":{\"mode\":\"maybe\"}}}",
          "{\"webDlp\":{\"upload\":{\"mode\":\"types\",\"types\":[]}}}",
          "{\"webDlp\":{\"upload\":{\"types\":[\"p.d.f\"]}}}",
          "{\"webDlp\":{\"download\":{\"maxMb\":-1}}}",
          "{\"webDlp\":{\"csp\":\"default-src 'self'\\r\\nX-Evil: 1\"}}"}) {
      auto refused =
          call(app, crow::HTTPMethod::Put, rurl, with_base(bad), "tok-admin");
      expect(refused.code == 400 &&
                 refused.body.find("Missing") == std::string::npos,
             std::string("webDlp refused: ") + bad + " → " + refused.body);
    }
    auto updated = call(
        app, crow::HTTPMethod::Put, rurl,
        with_base(
            "{\"webDlp\":{\"readOnly\":true,\"download\":{\"mode\":\"types\","
            "\"types\":[\".PDF\",\"csv\",\"pdf\"],\"maxMb\":20},\"upload\":{"
            "\"mode\":"
            "\"block\"},\"noCache\":true,\"csp\":\"default-src 'self'\"}}"),
        "tok-admin");
    auto uj = crow::json::load(updated.body);
    expect(updated.code == 200 && uj && uj["webDlp"]["readOnly"].b() &&
               uj["webDlp"]["download"]["types"].size() == 2 &&
               std::string(uj["webDlp"]["download"]["types"][0].s()) == "pdf" &&
               std::string(uj["webDlp"]["upload"]["mode"].s()) == "block" &&
               std::string(uj["webDlp"]["csp"].s()) == "default-src 'self'",
           "webDlp saved: " + updated.body);
    auto ticket_claims = [&]() {
      auto t = call(app, crow::HTTPMethod::Post,
                    "/api/sessions/" + std::to_string(sid) + "/app-ticket", "",
                    "tok-marie");
      auto tj = crow::json::load(t.body);
      const std::string u = tj ? std::string(tj["url"].s()) : "";
      const std::string k = u.substr(u.find("t=") + 2);
      return webauthn::base64url_decode(k.substr(0, k.find('.'))).value_or("");
    };
    expect(ticket_claims().find("\"dlp\"") == std::string::npos,
           "no rules in the ticket without the Enterprise module");
    ctx.web_dlp_policy = [](const Resource &res, WebDlpPolicy &p) {
      p = res.webDlp;
      return true;
    };
    const std::string with_rules = ticket_claims();
    auto cj = crow::json::load(with_rules);
    expect(cj && cj.has("dlp") && cj["dlp"]["readOnly"].b() &&
               std::string(cj["dlp"]["download"]["mode"].s()) == "types" &&
               cj["dlp"]["download"]["maxMb"].i() == 20,
           "rules signed into the ticket: " + with_rules);
    ctx.web_dlp_policy = nullptr;
    {
      std::lock_guard<std::mutex> lock(ctx.resource_mutex);
      expect(ctx.resources[rid].webDlp.download.types.size() == 2,
             "rules kept on the resource");
    }

    // The gate reports a blocked transfer, signed.
    auto event = [&](const std::string &payload, const std::string &ts,
                     const std::string &secret) {
      crow::request request;
      request.method = crow::HTTPMethod::Post;
      request.raw_url = request.url = "/internal/appgate/events";
      request.body = payload;
      request.http_ver_major = 1;
      request.http_ver_minor = 1;
      request.remote_ip_address = "172.20.0.5";
      request.add_header("X-EF-Appgate-Time", ts);
      request.add_header(
          "X-EF-Appgate-Signature",
          crypto::hmac_sha256_hex(secret, "appgate-event|" + ts + "|" +
                                              crypto::sha256_hex(payload)));
      crow::response response;
      app.handle_full(request, response);
      if (!response.is_completed()) response.end();
      return response.code;
    };
    const std::string payload =
        "{\"type\":\"dlp.blocked\",\"sessionId\":" + std::to_string(sid) +
        ",\"resourceId\":" + std::to_string(rid) +
        ",\"user\":\"marie\",\"host\":\"compta.apps.cabinet.fr\",\"direction\":"
        "\"download\",\"method\":\"GET\",\"path\":\"/export\",\"name\":"
        "\"clients.csv\",\"size\":24,\"reason\":\"downloads are not allowed\","
        "\"ip\":\"203.0.113.9\"}";
    const std::string now = std::to_string(now_epoch_seconds());
    expect(event(payload, now, "wrong-secret-wrong-secret-wrong-secret") == 401,
           "event with a bad signature refused");
    expect(event(payload, std::to_string(now_epoch_seconds() - 600), kSecret) ==
               401,
           "stale event refused");
    expect(event(payload, now, kSecret) == 204, "signed event accepted");
    bool journaled = false;
    {
      std::lock_guard<std::mutex> lock(ctx.audit_mutex);
      for (const auto &e : ctx.audit_events)
        if (e.type == "webapp.dlp.blocked" && e.actor == "marie" &&
            e.payloadJson.find("\"name\":\"clients.csv\"") !=
                std::string::npos &&
            e.payloadJson.find("\"direction\":\"download\"") !=
                std::string::npos)
          journaled = true;
    }
    expect(journaled, "blocked transfer journaled as webapp.dlp.blocked");
  }

  // An isolated-browser resource gets no ticket; a high-risk one neither.
  const int rbi_sid = open_session(app, rbi_rid);
  expect(call(app, crow::HTTPMethod::Post,
              "/api/sessions/" + std::to_string(rbi_sid) + "/app-ticket", "",
              "tok-marie")
                 .code == 400,
         "rbi resource refused");
  {
    std::lock_guard<std::mutex> lock(ctx.resource_mutex);
    ctx.resources[rid].riskLevel = "critical";
  }
  expect(call(app, crow::HTTPMethod::Post,
              "/api/sessions/" + std::to_string(sid) + "/app-ticket", "",
              "tok-marie")
                 .code == 403,
         "high risk refused");
  setenv("ENDORIUMFORT_APPS_ALLOW_HIGH_RISK", "1", 1);
  expect(call(app, crow::HTTPMethod::Post,
              "/api/sessions/" + std::to_string(sid) + "/app-ticket", "",
              "tok-marie")
                 .code == 200,
         "high risk allowed when configured");
  unsetenv("ENDORIUMFORT_APPS_DOMAIN");
  expect(call(app, crow::HTTPMethod::Post,
              "/api/sessions/" + std::to_string(sid) + "/app-ticket", "",
              "tok-marie")
                 .code == 409,
         "no domain configured is 409");

  // The gate's session check.
  const int64_t now = now_epoch_seconds();
  r = check(app, sid, now);
  expect(r.code == 200 && r.body.find("true") != std::string::npos,
         "active session: " + r.body);
  expect(check(app, sid, now, "wrong-secret-wrong-secret-wrong-secret").code ==
             401,
         "bad signature refused");
  expect(check(app, sid, now - 3600).code == 401, "stale time refused");
  call(app, crow::HTTPMethod::Post,
       "/api/sessions/" + std::to_string(sid) + "/terminate", "", "tok-marie");
  expect(check(app, sid, now).code == 404, "ended session reported");
  expect(check(app, 9999, now).code == 404, "unknown session reported");

  // ── Administration › Application access (#133) ──
  setenv("ENDORIUMFORT_APPS_DOMAIN", "apps.cabinet.fr", 1);
  std::string why;
  expect(
      !settings::check("ENDORIUMFORT_APPS_DOMAIN", "Apps_Cabinet", why) &&
          !settings::check("ENDORIUMFORT_APPS_DOMAIN", "localhost", why) &&
          settings::check("ENDORIUMFORT_APPS_DOMAIN", "apps.cabinet.fr", why),
      "domain setting validated");
  r = call(app, crow::HTTPMethod::Get, "/api/app-access/status", "",
           "tok-marie");
  expect(r.code == 403, "status is for admins");
  r = call(app, crow::HTTPMethod::Get, "/api/app-access/status", "",
           "tok-admin");
  auto status = crow::json::load(r.body);
  expect(
      r.code == 200 && status &&
          std::string(status["domain"].s()) == "apps.cabinet.fr" &&
          !status["certificate"]["present"].b() &&
          std::string(status["dns"]["record"].s()).find("*.apps.cabinet.fr.") ==
              0,
      "status before import: " + r.body);

  const Pem wildcard = make_cert("*.apps.cabinet.fr");
  const Pem other = make_cert("*.ailleurs.fr");
  const Pem expired = make_cert("*.apps.cabinet.fr", -1);
  const std::string cert_url = "/api/app-access/certificate";
  expect(call(app, crow::HTTPMethod::Put, cert_url,
              cert_body(wildcard, other.key), "tok-admin")
                 .code == 400,
         "mismatched key refused");
  expect(call(app, crow::HTTPMethod::Put, cert_url, cert_body(other, other.key),
              "tok-admin")
                 .code == 400,
         "certificate for another domain refused");
  expect(call(app, crow::HTTPMethod::Put, cert_url,
              cert_body(expired, expired.key), "tok-admin")
                 .code == 400,
         "expired certificate refused");
  expect(call(app, crow::HTTPMethod::Put, cert_url,
              cert_body(wildcard, wildcard.key), "tok-marie")
                 .code == 403,
         "import is for admins");
  r = call(app, crow::HTTPMethod::Put, cert_url,
           cert_body(wildcard, wildcard.key), "tok-admin");
  expect(r.code == 200, "wildcard imported: " + r.body);
  struct stat key_stat{};
  expect(::stat((state + "/tls.key").c_str(), &key_stat) == 0 &&
             (key_stat.st_mode & 0777) == 0600,
         "key stored 0600");
  r = call(app, crow::HTTPMethod::Get, "/api/app-access/status", "",
           "tok-admin");
  status = crow::json::load(r.body);
  bool app_covered = false;
  if (status)
    for (const auto &item : status["apps"])
      if (std::string(item["subdomain"].s()) == "compta")
        app_covered = item["covered"].b();
  expect(status &&
             std::string(status["certificate"]["source"].s()) == "imported" &&
             status["certificate"]["coversDomain"].b() &&
             status["certificate"]["daysLeft"].i() >= 88 && app_covered,
         "status after import: " + r.body);

  // The entrypoint's view, from the loopback only.
  r = from_ip(app, "/internal/app-access/nginx", "127.0.0.1");
  expect(r.code == 200 &&
             r.body.find("domain=apps.cabinet.fr\n") != std::string::npos &&
             r.body.find("/tls.crt\n") != std::string::npos &&
             r.body.find("version=") != std::string::npos,
         "nginx state: " + r.body);
  const std::string version_before = r.body.substr(r.body.find("version="));
  expect(from_ip(app, "/internal/app-access/nginx", "10.0.0.8").code == 404,
         "nginx state refused off the loopback");

  // The domain set in the console wins over the environment.
  expect(settings::set(ctx, "ENDORIUMFORT_APPS_DOMAIN", "apps.autre.fr",
                       "admin", why),
         "domain stored: " + why);
  r = from_ip(app, "/internal/app-access/nginx", "127.0.0.1");
  expect(r.body.find("domain=apps.autre.fr\n") != std::string::npos &&
             r.body.substr(r.body.find("version=")) != version_before,
         "stored domain served, new version: " + r.body);
  settings::clear(ctx, "ENDORIUMFORT_APPS_DOMAIN", "admin", why);

  expect(call(app, crow::HTTPMethod::Delete, cert_url, "", "tok-admin").code ==
                 200 &&
             !std::filesystem::exists(state + "/tls.crt") &&
             !std::filesystem::exists(state + "/tls.key"),
         "imported certificate removed");
  std::filesystem::remove_all(state);

  if (failures) return 1;
  std::cout << "app access: OK" << std::endl;
  return 0;
}
