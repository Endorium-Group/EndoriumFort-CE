// File traceability (#107), bastion side: the core search route and the EE
// evidence pack, against a fake file share service that records the signed
// audit order it receives and answers with a canned journal extract.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

#include "app_context.h"
#include "crypto.h"
#include "route_common.h"
#include "routes.h"
#include "utils.h"
#include "webauthn.h"

void register_fileshare_evidence_routes(CrowApp &app, AppContext &ctx);
void register_fileshare_view_routes(CrowApp &app, AppContext &ctx);

namespace {

int failures = 0;
void check(bool ok, const std::string &what) {
  if (!ok) {
    ++failures;
    std::cerr << "FAIL: " << what << std::endl;
  }
}

const char *kJournal =
    "{\"events\":[{\"ts\":\"2026-11-16T10:00:00Z\",\"action\":\"download\","
    "\"user\":\"marie\",\"resourceId\":5,\"sessionId\":42,\"root\":\"share:"
    "ab\",\"path\":\"/bilan.pdf\",\"owner\":\"paul\",\"file\":\"/clients/"
    "bilan.pdf\",\"outcome\":\"ok\",\"ip\":\"10.0.0.8\",\"prev\":\"aa\","
    "\"line\":7,\"scope\":\"item\"}],\"truncated\":false,\"scanned\":9,"
    "\"chainIntact\":true,\"head\":\"beef\"}";

// One-request-at-a-time HTTP server on 127.0.0.1 that keeps the last request.
struct FakeService {
  int fd = -1;
  int port = 0;
  std::atomic<bool> stop{false};
  std::string last_request;
  std::thread worker;

  FakeService() {
    fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
    socklen_t len = sizeof(addr);
    getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len);
    port = ntohs(addr.sin_port);
    listen(fd, 8);
    worker = std::thread([this] {
      while (!stop) {
        int client = accept(fd, nullptr, nullptr);
        if (client < 0) break;
        std::string request;
        char buf[4096];
        size_t want = std::string::npos;
        while (true) {
          ssize_t n = recv(client, buf, sizeof(buf), 0);
          if (n <= 0) break;
          request.append(buf, static_cast<size_t>(n));
          const size_t head = request.find("\r\n\r\n");
          if (head != std::string::npos && want == std::string::npos) {
            const size_t cl = request.find("Content-Length: ");
            want = head + 4 +
                   (cl == std::string::npos ? 0
                                            : static_cast<size_t>(std::atoi(
                                                  request.c_str() + cl + 16)));
          }
          if (want != std::string::npos && request.size() >= want) break;
        }
        last_request = request;
        const bool view =
            request.find(" /internal/spaces/5/view ") != std::string::npos;
        const std::string body =
            view ? std::string(
                       "{\"id\":\"v1\",\"path\":\"/internal/view/"
                       "v1/\",\"kind\":\"pdf\",\"name\":\"bilan.pdf\"}")
                 : std::string(kJournal);
        const std::string reply =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Connection: close\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body;
        send(client, reply.data(), reply.size(), 0);
        close(client);
      }
    });
  }
  ~FakeService() {
    stop = true;
    shutdown(fd, SHUT_RDWR);
    close(fd);
    worker.join();
  }
};

void seed(AppContext &ctx) {
  ctx.audit_path = "";
  const char *users[][2] = {
      {"admin", "admin"}, {"alice", "operator"}, {"carol", "auditor"}};
  for (int i = 0; i < 3; ++i) {
    UserAccount user;
    user.id = i + 1;
    user.username = users[i][0];
    user.role = users[i][1];
    user.bootstrapPasswordChangeRequired = false;
    user.bootstrapMfaRequired = false;
    ctx.users[user.id] = user;
    AuthSession auth;
    auth.userId = user.id;
    auth.user = user.username;
    auth.role = user.role;
    auth.token = std::string("tok-") + users[i][0];
    auth.issuedAt = now_utc();
    auth.expiresAt = "9999-12-31T23:59:59Z";
    ctx.auth_sessions[auth.token] = auth;
  }
  Resource drive;
  drive.id = 5;
  drive.name = "Cabinet";
  drive.protocol = "fileshare";
  drive.target = "drive";
  ctx.resources[5] = drive;
  Resource ssh;
  ssh.id = 6;
  ssh.protocol = "ssh";
  ctx.resources[6] = ssh;
  Session session;
  session.id = 42;
  session.resourceId = 5;
  session.user = "marie";
  session.status = "terminated";
  session.createdAt = "2026-11-16T09:58:00Z";
  ctx.sessions[42] = session;
  Session drive_session;
  drive_session.id = 43;
  drive_session.resourceId = 5;
  drive_session.user = "admin";
  drive_session.protocol = "fileshare";
  drive_session.status = "active";
  drive_session.createdAt = now_utc();
  drive_session.accessGrantId = 1;  // session_owner() reads its subject
  ctx.sessions[43] = drive_session;
  std::string err;
  if (ctx.sqlite.open(":memory:", err))
    ctx.sqlite.exec(
        "CREATE TABLE access_grants (id INTEGER PRIMARY KEY, subject TEXT);"
        "INSERT INTO access_grants VALUES (1, 'admin');",
        err);
}

crow::response post(CrowApp &app, const std::string &url,
                    const std::string &token, const std::string &body) {
  crow::request request;
  request.method = crow::HTTPMethod::Post;
  request.raw_url = url;
  request.url = url;
  request.body = body;
  request.remote_ip_address = "127.0.0.1";
  request.add_header("Content-Type", "application/json");
  if (!token.empty()) request.add_header("Authorization", "Bearer " + token);
  crow::response response;
  app.handle_full(request, response);
  return response;
}

crow::response get(CrowApp &app, const std::string &url,
                   const std::string &token) {
  crow::request request;
  request.method = crow::HTTPMethod::Get;
  request.raw_url = url;
  const size_t q = url.find('?');
  request.url = q == std::string::npos ? url : url.substr(0, q);
  request.url_params = crow::query_string(url);
  request.remote_ip_address = "127.0.0.1";
  if (!token.empty()) request.add_header("Authorization", "Bearer " + token);
  crow::response response;
  app.handle_full(request, response);
  return response;
}

std::string decoded_claims(const std::string &request) {
  const size_t at = request.find("\"order\":\"");
  if (at == std::string::npos) return "";
  const size_t start = at + 9;
  const std::string order =
      request.substr(start, request.find('.', start) - start);
  const auto raw = webauthn::base64url_decode(order);
  return raw ? *raw : std::string();
}

}  // namespace

int main() {
  FakeService service;
  setenv("ENDORIUMFORT_FILESHARE_SECRET",
         "0123456789abcdef0123456789abcdef-trace", 1);
  setenv("ENDORIUMFORT_FILESHARE_UPSTREAM",
         ("http://127.0.0.1:" + std::to_string(service.port)).c_str(), 1);

  AppContext ctx;
  seed(ctx);
  CrowApp app;
  register_fileshare_routes(app, ctx);
  register_fileshare_evidence_routes(app, ctx);
  register_fileshare_view_routes(app, ctx);
  app.validate();

  const std::string search =
      "/api/resources/5/fileshare/audit?path=/clients/bilan.pdf&owner=paul"
      "&from=2026-11-01&to=2026-11-30";
  // RBAC and resource checks.
  check(get(app, search, "").code == 401, "anonymous search is 401");
  check(get(app, search, "tok-alice").code == 403, "operator search is 403");
  check(get(app, "/api/resources/6/fileshare/audit", "tok-carol").code == 404,
        "non-fileshare resource is 404");
  check(get(app, "/api/resources/5/fileshare/audit?from=yesterday", "tok-carol")
                .code == 400,
        "bad date is 400");

  // Auditor search: forwarded as a signed audit order, answer passed through.
  auto found = get(app, search, "tok-carol");
  check(found.code == 200, "auditor search is 200");
  check(found.body == kJournal, "journal answer passed through");
  const std::string &sent = service.last_request;
  check(sent.rfind("POST /internal/spaces/5/audit ", 0) == 0,
        "order sent to the space's audit endpoint");
  const std::string claims = decoded_claims(sent);
  check(claims.find("\"typ\":\"audit\"") != std::string::npos,
        "order typed audit");
  check(claims.find("\"sub\":\"carol\"") != std::string::npos &&
            claims.find("\"rid\":5") != std::string::npos,
        "order names the auditor and the resource");
  check(
      sent.find("\"path\":\"/clients/bilan.pdf\"") != std::string::npos &&
          sent.find("\"owner\":\"paul\"") != std::string::npos &&
          sent.find("\"from\":\"2026-11-01T00:00:00Z\"") != std::string::npos &&
          sent.find("\"to\":\"2026-11-30T23:59:59.999999999Z\"") !=
              std::string::npos,
      "filters forwarded, dates widened to whole days");

  // Evidence pack: signed over the canonical payload.
  auto pack =
      get(app, "/api/evidence-packs/fileshare/5?path=/clients/bilan.pdf",
          "tok-carol");
  check(pack.code == 200, "evidence pack is 200");
  auto doc = crow::json::load(pack.body);
  check(static_cast<bool>(doc), "evidence pack is JSON");
  if (doc) {
    check(doc["kind"].s() == "fileshare-trace", "pack kind");
    check(doc["journal"]["chainIntact"].b() &&
              doc["journal"]["head"].s() == "beef",
          "pack carries the chain check");
    check(doc["events"].size() == 1 &&
              doc["events"][0]["file"].s() == "/clients/bilan.pdf",
          "pack carries the events");
    check(doc["sessions"].size() == 1 && doc["sessions"][0]["id"].i() == 42 &&
              doc["sessions"][0]["user"].s() == "marie",
          "pack resolves the bastion sessions");
    const std::string digest = doc["digest"].s();
    const std::string signature = doc["signature"].s();
    check(digest.size() == 64 && signature.size() == 64 && digest != signature,
          "pack digest and HMAC signature");
    check(doc["signatureMethod"].s() == "hmac-sha256/server", "pack method");
    // The bastion journals the export with the same digest.
    bool journaled = false;
    for (const auto &event : ctx.audit_events)
      if (event.type == "evidence.fileshare.export" &&
          event.payloadJson.find(digest) != std::string::npos)
        journaled = true;
    check(journaled, "export journaled with its digest");
  }
  check(get(app, "/api/evidence-packs/fileshare/5", "tok-alice").code == 403,
        "operator pack is 403");

  // View-only document (#106): a signed view order, then a one-time token
  // the RBI redeems for this user only.
  const std::string open_url = "/api/fileshare-view/sessions/43/open";
  const std::string view_doc =
      "{\"root\":\"share:ab\",\"path\":\"/bilan.pdf\"}";
  check(post(app, open_url, "tok-alice", view_doc).code == 404,
        "another person's drive session is 404");
  auto opened = post(app, open_url, "tok-admin", view_doc);
  check(opened.code == 200, "view open is 200 (" + std::to_string(opened.code) +
                                " " + opened.body + ")");
  const std::string order = decoded_claims(service.last_request);
  check(service.last_request.rfind("POST /internal/spaces/5/view ", 0) == 0 &&
            order.find("\"typ\":\"view\"") != std::string::npos &&
            order.find("\"vpath\":\"/bilan.pdf\"") != std::string::npos &&
            order.find("\"vroot\":\"share:ab\"") != std::string::npos &&
            order.find("\"vlabel\":\"Cabinet\"") != std::string::npos &&
            order.find("\"sid\":43") != std::string::npos,
        "view order signed with the document and the drive session");
  auto view = crow::json::load(opened.body);
  check(view && view.has("kind") && view["kind"].s() == "pdf",
        "view kind passed through");
  if (view && view.has("viewToken")) {
    const std::string token = view["viewToken"].s();
    int sid = 0, rid = 0;
    std::string url;
    check(ctx.rbi_view_target &&
              !ctx.rbi_view_target(token, "alice", sid, rid, url),
          "view token refused to another user");
    // Refused for alice, and spent: a fresh one for carol.
    auto again =
        crow::json::load(post(app, open_url, "tok-admin", view_doc).body);
    const std::string token2 = again ? std::string(again["viewToken"].s()) : "";
    check(ctx.rbi_view_target(token2, "admin", sid, rid, url) && sid == 43 &&
              rid == 5 &&
              url == "http://127.0.0.1:" + std::to_string(service.port) +
                         "/internal/view/v1/",
          "view token redeemed by its owner");
    check(!ctx.rbi_view_target(token2, "admin", sid, rid, url),
          "view token single use");
  }
  check(post(app, open_url, "tok-admin", "{\"root\":\"home\"}").code == 400,
        "missing path is 400");

  // Service unreachable.
  setenv("ENDORIUMFORT_FILESHARE_UPSTREAM", "http://127.0.0.1:1", 1);
  check(get(app, search, "tok-carol").code == 502, "service down is 502");
  unsetenv("ENDORIUMFORT_FILESHARE_UPSTREAM");
  check(get(app, search, "tok-carol").code == 503, "not configured is 503");

  if (failures) return 1;
  std::cout << "fileshare trace: OK" << std::endl;
  return 0;
}
