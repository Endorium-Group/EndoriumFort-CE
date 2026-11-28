// ─── EndoriumFort — Direct web access: domain, DNS and certificate (#133) ──
// Administration › Application access. The applications domain is a setting
// (settings_catalog.cc, group "apps"); this file adds what the page shows and
// does around it:
//   GET    /api/app-access/status       domain, DNS check, certificate, apps
//   PUT    /api/app-access/certificate  import a wildcard certificate + key
//   DELETE /api/app-access/certificate  back to the console's certificate
//   GET    /internal/app-access/nginx   for the container entrypoint only
//                                       (loopback): what nginx must serve
// The bastion never reloads nginx itself: it writes the imported certificate
// under its data directory and answers the entrypoint, which regenerates the
// *.<domain> server block and reloads nginx when something changed. A daily
// check journals a certificate about to expire (security center alert in EE).
//
// CORE (Community Edition). Automatic certificates (ACME DNS-01) and DNS
// providers are Enterprise.

#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "app_access_internal.h"
#include "app_context.h"
#include "crypto.h"
#include "route_common.h"
#include "routes.h"
#include "utils.h"

using namespace app_access_detail;

namespace {

constexpr int kExpiryWarningDays = 21;
constexpr size_t kMaxPemBytes = 64 * 1024;

std::string state_dir() { return apps_state_dir(); }
std::string imported_cert_path() { return state_dir() + "/tls.crt"; }
std::string imported_key_path() { return state_dir() + "/tls.key"; }
// "acme" when the installed certificate was issued automatically (EE).
std::string source_marker_path() { return state_dir() + "/tls.source"; }
std::string console_cert_path() {
  const char *env = std::getenv("ENDORIUMFORT_CONSOLE_CERT");
  return env && *env ? std::string(env) : std::string("/etc/nginx/tls/tls.crt");
}

std::string read_file(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return "";
  std::stringstream buf;
  buf << in.rdbuf();
  return buf.str();
}

std::string tls_mode() {
  const std::string mode =
      env_string_value("ENDORIUMFORT_APPS_TLS_MODE", "bastion");
  return mode == "upstream" ? "upstream" : "bastion";
}

struct X509Free {
  void operator()(X509 *x) const { X509_free(x); }
};
struct PKeyFree {
  void operator()(EVP_PKEY *k) const { EVP_PKEY_free(k); }
};
struct BioFree {
  void operator()(BIO *b) const { BIO_free(b); }
};
using X509Ptr = std::unique_ptr<X509, X509Free>;

X509Ptr parse_first_cert(const std::string &pem) {
  std::unique_ptr<BIO, BioFree> bio(
      BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) return nullptr;
  return X509Ptr(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
}

std::string asn1_time_iso(const ASN1_TIME *t) {
  struct tm tm{};
  if (!t || ASN1_TIME_to_tm(t, &tm) != 1) return "";
  char buf[32];
  std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buf;
}

// What the page and the expiry check need to know about a certificate.
struct CertInfo {
  bool present = false;
  std::string source;  // "imported" | "console"
  std::string subject;
  std::vector<std::string> names;  // DNS subject alternative names
  std::string notAfter;
  int daysLeft = 0;
  bool coversDomain = false;  // valid for any <label>.<domain>
};

CertInfo describe(const std::string &pem, const std::string &source,
                  const std::string &domain) {
  CertInfo info;
  info.source = source;
  auto cert = parse_first_cert(pem);
  if (!cert) return info;
  info.present = true;
  char name[256] = {0};
  X509_NAME_oneline(X509_get_subject_name(cert.get()), name, sizeof name - 1);
  info.subject = name;
  if (auto *sans = static_cast<GENERAL_NAMES *>(X509_get_ext_d2i(
          cert.get(), NID_subject_alt_name, nullptr, nullptr))) {
    for (int i = 0; i < sk_GENERAL_NAME_num(sans); ++i) {
      const GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);
      if (gn->type != GEN_DNS) continue;
      const auto *data = ASN1_STRING_get0_data(gn->d.dNSName);
      info.names.emplace_back(reinterpret_cast<const char *>(data),
                              ASN1_STRING_length(gn->d.dNSName));
    }
    GENERAL_NAMES_free(sans);
  }
  const ASN1_TIME *not_after = X509_get0_notAfter(cert.get());
  info.notAfter = asn1_time_iso(not_after);
  int days = 0, secs = 0;
  if (ASN1_TIME_diff(&days, &secs, nullptr, not_after) == 1)
    info.daysLeft = days;
  if (!domain.empty()) {
    // A probe label stands for every application: only a wildcard (or a
    // certificate naming that very label, which nobody has) matches it.
    const std::string probe = "ef-probe." + domain;
    info.coversDomain = X509_check_host(cert.get(), probe.c_str(), probe.size(),
                                        0, nullptr) == 1;
  }
  return info;
}

// The certificate nginx serves for applications: the imported one if any,
// else the console's.
CertInfo current_certificate(const std::string &domain) {
  const std::string imported = read_file(imported_cert_path());
  if (!imported.empty())
    return describe(imported, app_certificate_source(), domain);
  return describe(read_file(console_cert_path()), "console", domain);
}

bool covers_host(const std::string &pem, const std::string &host) {
  auto cert = parse_first_cert(pem);
  return cert && X509_check_host(cert.get(), host.c_str(), host.size(), 0,
                                 nullptr) == 1;
}

std::set<std::string> resolve(const std::string &name) {
  std::set<std::string> out;
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *res = nullptr;
  if (getaddrinfo(name.c_str(), nullptr, &hints, &res) != 0) return out;
  for (addrinfo *p = res; p; p = p->ai_next) {
    char buf[INET6_ADDRSTRLEN] = {0};
    const void *addr =
        p->ai_family == AF_INET
            ? static_cast<const void *>(
                  &reinterpret_cast<sockaddr_in *>(p->ai_addr)->sin_addr)
            : static_cast<const void *>(
                  &reinterpret_cast<sockaddr_in6 *>(p->ai_addr)->sin6_addr);
    if (inet_ntop(p->ai_family, addr, buf, sizeof buf)) out.insert(buf);
  }
  freeaddrinfo(res);
  return out;
}

bool is_ip_literal(const std::string &host) {
  in6_addr v6{};
  in_addr v4{};
  return inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
         inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

// The console's host as the admin's browser reaches it (no port).
std::string console_host(const crow::request &request) {
  std::string host = request.get_header_value("Host");
  if (!host.empty() && host.front() == '[') {
    const size_t end = host.find(']');
    return end == std::string::npos ? host : host.substr(1, end - 1);
  }
  const size_t colon = host.find(':');
  if (colon != std::string::npos) host = host.substr(0, colon);
  return to_lower(host);
}

crow::json::wvalue cert_json(const CertInfo &info) {
  crow::json::wvalue c;
  c["present"] = info.present;
  c["source"] = info.source;
  c["subject"] = info.subject;
  c["names"] = crow::json::wvalue::list();
  for (size_t i = 0; i < info.names.size(); ++i)
    c["names"][static_cast<int>(i)] = info.names[i];
  c["notAfter"] = info.notAfter;
  c["daysLeft"] = info.daysLeft;
  c["coversDomain"] = info.coversDomain;
  return c;
}

void audit(AppContext &ctx, const std::string &type, const std::string &actor,
           const std::string &role, const std::string &payload) {
  AuditEvent event;
  event.id = ctx.next_audit_id.fetch_add(1);
  event.type = type;
  event.actor = actor;
  event.role = role;
  event.createdAt = now_utc();
  event.payloadJson = payload;
  event.payloadIsJson = true;
  ctx.append_audit(event);
}

// Daily: journal a certificate close to expiry (or expired) while direct
// access is on and the bastion serves the certificate.
struct ExpiryWatch {
  std::mutex mutex;
  std::condition_variable wake;
  bool stop = false;
  std::thread worker;
};

void expiry_check(AppContext &ctx) {
  const std::string domain = apps_domain();
  if (domain.empty() || tls_mode() != "bastion") return;
  const CertInfo cert = current_certificate(domain);
  if (!cert.present || cert.daysLeft > kExpiryWarningDays) return;
  audit(ctx,
        cert.daysLeft < 0 ? "apps.certificate.expired"
                          : "apps.certificate.expiring",
        "system", "system",
        "{\"domain\":\"" + json_escape(domain) + "\",\"source\":\"" +
            cert.source + "\",\"notAfter\":\"" + cert.notAfter +
            "\",\"daysLeft\":" + std::to_string(cert.daysLeft) + "}");
}

}  // namespace

namespace app_access_detail {

std::string apps_state_dir() {
  const char *env = std::getenv("ENDORIUMFORT_APPS_STATE_DIR");
  return env && *env ? std::string(env) : std::string("apps");
}

std::string app_certificate_source() {
  if (read_file(imported_cert_path()).empty()) return "console";
  std::string marker = read_file(source_marker_path());
  while (!marker.empty() &&
         std::isspace(static_cast<unsigned char>(marker.back())))
    marker.pop_back();
  return marker == "acme" ? "acme" : "imported";
}

int app_certificate_days_left(const std::string &domain) {
  const CertInfo info = current_certificate(domain);
  return info.present ? info.daysLeft : INT_MIN;
}

bool install_app_certificate(const std::string &cert_pem,
                             const std::string &key_pem,
                             const std::string &source, int &status,
                             std::string &error, std::string *not_after) {
  auto fail = [&](int code, const std::string &message) {
    status = code;
    error = message;
    return false;
  };
  if (cert_pem.size() > kMaxPemBytes || key_pem.size() > kMaxPemBytes)
    return fail(413, "Certificate too large");
  const std::string domain = apps_domain();
  if (domain.empty()) return fail(409, "Set the applications domain first");
  auto cert = parse_first_cert(cert_pem);
  if (!cert) return fail(400, "Unreadable certificate");
  std::unique_ptr<BIO, BioFree> kbio(
      BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size())));
  std::unique_ptr<EVP_PKEY, PKeyFree> key(
      kbio ? PEM_read_bio_PrivateKey(kbio.get(), nullptr, nullptr, nullptr)
           : nullptr);
  if (!key) return fail(400, "Unreadable private key");
  if (X509_check_private_key(cert.get(), key.get()) != 1)
    return fail(400, "The private key does not match the certificate");
  const CertInfo info = describe(cert_pem, source, domain);
  if (!info.coversDomain)
    return fail(400, "The certificate does not cover *." + domain);
  if (info.daysLeft < 0) return fail(400, "The certificate has expired");
  // Written like the console's: certificate readable, key 0600. One writer at
  // a time (an import and a renewal could race).
  static std::mutex write_mutex;
  std::lock_guard<std::mutex> lock(write_mutex);
  std::error_code ec;
  std::filesystem::create_directories(state_dir(), ec);
  const std::string tmp_key = imported_key_path() + ".tmp";
  const std::string tmp_cert = imported_cert_path() + ".tmp";
  {
    std::ofstream out(tmp_key, std::ios::binary | std::ios::trunc);
    out << key_pem;
    if (!out) return fail(500, "Failed to store the key");
  }
  ::chmod(tmp_key.c_str(), 0600);
  {
    std::ofstream out(tmp_cert, std::ios::binary | std::ios::trunc);
    out << cert_pem;
    if (!out) return fail(500, "Failed to store the certificate");
  }
  ::chmod(tmp_cert.c_str(), 0644);
  std::filesystem::rename(tmp_key, imported_key_path(), ec);
  if (!ec) std::filesystem::rename(tmp_cert, imported_cert_path(), ec);
  if (ec) return fail(500, "Failed to store the certificate");
  if (source == "acme") {
    std::ofstream(source_marker_path(), std::ios::trunc) << "acme\n";
  } else {
    std::filesystem::remove(source_marker_path(), ec);
  }
  if (not_after) *not_after = info.notAfter;
  return true;
}

}  // namespace app_access_detail

void register_app_access_admin_routes(CrowApp &app, AppContext &ctx) {
  // GET /api/app-access/status — what Administration › Application access
  // shows: the domain, the DNS check, the certificate and the published apps.
  CROW_ROUTE(app, "/api/app-access/status")
  ([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    if (!has_permission(ctx, *auth, "settings.manage"))
      return crow::response(403, "Forbidden");
    const std::string domain = apps_domain();
    crow::json::wvalue payload;
    payload["domain"] = domain;
    payload["tlsMode"] = tls_mode();
    payload["gateConfigured"] = appgate_secret().size() >= 32;

    // DNS: a random name under the wildcard must resolve, and to the
    // console's addresses (the record to create is a CNAME to the console).
    const std::string console = console_host(request);
    crow::json::wvalue dns;
    dns["consoleHost"] = console;
    if (!domain.empty()) {
      const std::string probe =
          "ef-check-" + ctx.generate_token().substr(4, 10) + "." + domain;
      const auto probe_addrs = resolve(probe);
      const auto console_addrs = is_ip_literal(console)
                                     ? std::set<std::string>{console}
                                     : resolve(console);
      bool shared = false;
      for (const auto &a : probe_addrs)
        if (console_addrs.count(a)) shared = true;
      dns["probe"] = probe;
      dns["resolves"] = !probe_addrs.empty();
      dns["pointsToConsole"] = shared;
      dns["addresses"] = crow::json::wvalue::list();
      int i = 0;
      for (const auto &a : probe_addrs) dns["addresses"][i++] = a;
      dns["record"] =
          is_ip_literal(console) || console.empty()
              ? "*." + domain + ". IN A " +
                    (console.empty() ? "<bastion address>" : console)
              : "*." + domain + ". IN CNAME " + console + ".";
    }
    payload["dns"] = std::move(dns);

    const CertInfo cert = current_certificate(domain);
    payload["certificate"] = cert_json(cert);

    // Published applications and whether each one is reachable over HTTPS.
    const std::string cert_pem = read_file(
        cert.source == "imported" ? imported_cert_path() : console_cert_path());
    std::vector<Resource> apps;
    {
      std::lock_guard<std::mutex> lock(ctx.resource_mutex);
      for (const auto &entry : ctx.resources)
        if (entry.second.webAccessMode == "direct")
          apps.push_back(entry.second);
    }
    std::sort(
        apps.begin(), apps.end(),
        [](const Resource &a, const Resource &b) { return a.name < b.name; });
    payload["apps"] = crow::json::wvalue::list();
    int i = 0;
    for (const auto &r : apps) {
      crow::json::wvalue item;
      const std::string host = app_public_host(r);
      item["resourceId"] = r.id;
      item["name"] = r.name;
      item["subdomain"] = r.appSubdomain;
      item["host"] = host;
      item["resolves"] = !host.empty() && !resolve(host).empty();
      item["covered"] = tls_mode() == "upstream" ||
                        (!host.empty() && covers_host(cert_pem, host));
      payload["apps"][i++] = std::move(item);
    }
    crow::response response{payload};
    response.add_header("Cache-Control", "no-store");
    return response;
  });

  // PUT /api/app-access/certificate {certificate, privateKey} (PEM) — an
  // imported wildcard certificate for the applications domain.
  CROW_ROUTE(app, "/api/app-access/certificate")
      .methods(crow::HTTPMethod::Put,
               crow::HTTPMethod::Delete)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "settings.manage"))
          return crow::response(403, "Forbidden");
        std::error_code ec;
        if (request.method == crow::HTTPMethod::Delete) {
          std::filesystem::remove(imported_cert_path(), ec);
          std::filesystem::remove(imported_key_path(), ec);
          std::filesystem::remove(source_marker_path(), ec);
          audit(ctx, "apps.certificate.removed", auth->user, auth->role, "{}");
          crow::json::wvalue ok;
          ok["status"] = "ok";
          return crow::response{ok};
        }
        auto body = crow::json::load(request.body);
        if (!body || !body.has("certificate") || !body.has("privateKey"))
          return crow::response(400, "Invalid JSON body");
        const std::string cert_pem = body["certificate"].s();
        const std::string key_pem = body["privateKey"].s();
        if (cert_pem.size() > kMaxPemBytes || key_pem.size() > kMaxPemBytes)
          return crow::response(413, "Certificate too large");
        int status = 0;
        std::string error, not_after;
        if (!install_app_certificate(cert_pem, key_pem, "imported", status,
                                     error, &not_after))
          return crow::response(status, error);
        const std::string domain = apps_domain();
        const CertInfo info = describe(cert_pem, "imported", domain);
        audit(ctx, "apps.certificate.imported", auth->user, auth->role,
              "{\"domain\":\"" + json_escape(domain) + "\",\"notAfter\":\"" +
                  info.notAfter + "\",\"subject\":\"" +
                  json_escape(info.subject) + "\"}");
        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["certificate"] = cert_json(info);
        return crow::response{payload};
      });

  // GET /internal/app-access/nginx — for the container entrypoint, from the
  // loopback only: the domain and the certificate nginx must serve. Plain
  // "key=value" lines; "version" changes whenever one of them does.
  CROW_ROUTE(app, "/internal/app-access/nginx")
  ([](const crow::request &request) {
    const std::string ip = request.remote_ip_address;
    if (ip != "127.0.0.1" && ip != "::1" && ip != "::ffff:127.0.0.1")
      return crow::response(404, "Not found");
    const std::string domain = apps_domain();
    const bool imported = !read_file(imported_cert_path()).empty() &&
                          !read_file(imported_key_path()).empty();
    std::error_code ec;
    const std::string cert =
        imported ? std::filesystem::absolute(imported_cert_path(), ec).string()
                 : "";
    const std::string key =
        imported ? std::filesystem::absolute(imported_key_path(), ec).string()
                 : "";
    const std::string fingerprint =
        imported ? crypto::sha256_hex(read_file(imported_cert_path())) : "";
    std::ostringstream out;
    out << "domain=" << domain << "\ncert=" << cert << "\nkey=" << key
        << "\nversion="
        << crypto::sha256_hex(domain + "|" + cert + "|" + fingerprint)
               .substr(0, 16)
        << "\n";
    crow::response response(200, out.str());
    response.set_header("Content-Type", "text/plain");
    return response;
  });

  // The daily expiry check.
  auto watch = std::make_shared<ExpiryWatch>();
  watch->worker = std::thread([&ctx, watch] {
    std::unique_lock<std::mutex> lock(watch->mutex);
    // First check a minute after start-up, then once a day.
    auto next = std::chrono::minutes(1);
    while (!watch->wake.wait_for(lock, next, [&] { return watch->stop; })) {
      lock.unlock();
      expiry_check(ctx);
      lock.lock();
      next = std::chrono::hours(24);
    }
  });
  ctx.register_shutdown_hook([watch] {
    {
      std::lock_guard<std::mutex> lock(watch->mutex);
      watch->stop = true;
    }
    watch->wake.notify_all();
    if (watch->worker.joinable()) watch->worker.join();
  });
}
