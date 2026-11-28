// Known devices (#122): an office resource opens without friction only from a
// known device; from a new one a fresh MFA check is asked first (428), once;
// revoking the device brings the question back. Every decision is audited.
#include <cstdlib>
#include <iostream>
#include <string>

#include "app_context.h"
#include "routes.h"
#include "totp.h"
#include "utils.h"

namespace {

int failures = 0;
void expect(bool ok, const std::string &message) {
  if (!ok) {
    std::cerr << "[FAIL] " << message << std::endl;
    ++failures;
  }
}

crow::response call(CrowApp &app, crow::HTTPMethod method,
                    const std::string &url, const std::string &body,
                    const std::string &token, const std::string &device = "") {
  crow::request request;
  request.method = method;
  request.raw_url = url;
  request.url = url;
  request.body = body;
  request.http_ver_major = 1;
  request.http_ver_minor = 1;
  request.remote_ip_address = "127.0.0.1";
  request.add_header("Content-Type", "application/json");
  request.add_header("User-Agent",
                     "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0");
  if (!token.empty()) request.add_header("Authorization", "Bearer " + token);
  if (!device.empty())
    request.add_header("Cookie", "endoriumfort_device=" + device);
  crow::response response;
  app.handle_full(request, response);
  if (!response.is_completed()) response.end();
  return response;
}

std::string device_cookie(const crow::response &response) {
  for (const auto &header : response.headers) {
    if (header.first != "Set-Cookie") continue;
    const std::string prefix = "endoriumfort_device=";
    if (header.second.rfind(prefix, 0) != 0) continue;
    const size_t end = header.second.find(';');
    return header.second.substr(prefix.size(), end - prefix.size());
  }
  return "";
}

void sign_in(AppContext &ctx, const std::string &token) {
  AuthSession auth;
  auth.userId = 2;
  auth.user = "marie";
  auth.role = "workspace";
  auth.token = token;
  auth.issuedAt = now_utc();
  auth.expiresAt = "9999-12-31T23:59:59Z";
  std::lock_guard<std::mutex> lock(ctx.auth_mutex);
  ctx.auth_sessions[token] = auth;
}

int count_audit(AppContext &ctx, const std::string &type,
                const std::string &fragment = "") {
  int n = 0;
  std::lock_guard<std::mutex> lock(ctx.audit_mutex);
  for (const auto &e : ctx.audit_events)
    if (e.type == type && e.payloadJson.find(fragment) != std::string::npos)
      ++n;
  return n;
}

const char *kOpen =
    "{\"resourceId\":5,\"target\":\"drive\",\"protocol\":\"fileshare\","
    "\"port\":443,\"user\":\"marie\"}";

}  // namespace

int main() {
  setenv("ENDORIUMFORT_OFFICE_HOURS", "", 1);  // any time
  setenv("ENDORIUMFORT_OFFICE_DAYS", "any", 1);
  AppContext ctx;
  ctx.init_database(":memory:");
  ctx.audit_path = "";
  CrowApp app;
  register_auth_routes(app, ctx);
  register_session_routes(app, ctx);
  register_known_device_routes(app, ctx);
  app.validate();

  const std::string secret = "JBSWY3DPEHPK3PXP";
  {
    UserAccount user;
    user.id = 2;
    user.username = "marie";
    user.password = "unused";
    user.role = "workspace";
    user.totpEnabled = true;
    user.totpSecret = secret;
    user.createdAt = now_utc();
    user.updatedAt = user.createdAt;
    std::lock_guard<std::mutex> lock(ctx.user_mutex);
    ctx.users[2] = user;
  }
  {
    Resource drive;
    drive.id = 5;
    drive.name = "Compta";
    drive.target = "drive";
    drive.protocol = "fileshare";
    drive.port = 443;
    drive.accessProfile = "office";
    drive.createdAt = now_utc();
    drive.updatedAt = drive.createdAt;
    std::lock_guard<std::mutex> lock(ctx.resource_mutex);
    ctx.resources[5] = drive;
  }
  std::string err;
  ctx.sqlite.exec(
      "INSERT INTO user_resource_permissions (user_id, resource_id, "
      "created_at) VALUES (2, 5, 'x');",
      err);
  sign_in(ctx, "tok-1");

  // A new device: the first opening asks for MFA.
  auto r = call(app, crow::HTTPMethod::Post, "/api/sessions", kOpen, "tok-1");
  expect(r.code == 428 && r.body == "Device verification required",
         "unknown device asks for a check (" + std::to_string(r.code) + ")");
  expect(count_audit(ctx, "policy.decision.challenge", "unknown_device") == 1,
         "challenge audited");

  // A wrong code is refused and audited.
  r = call(app, crow::HTTPMethod::Post, "/api/auth/devices/verify",
           "{\"totpCode\":\"000000\"}", "tok-1");
  expect(r.code == 401, "wrong code refused");
  expect(count_audit(ctx, "auth.device.verify.failure") == 1,
         "failed check audited");

  // The right code registers the browser.
  const std::string code = totp::generate_code(secret);
  r = call(app, crow::HTTPMethod::Post, "/api/auth/devices/verify",
           "{\"totpCode\":\"" + code + "\"}", "tok-1");
  const std::string device = device_cookie(r);
  expect(r.code == 200 && !device.empty(), "check passes and sets the cookie");
  expect(count_audit(ctx, "auth.device.register") == 1 &&
             count_audit(ctx, "auth.device.verify") == 1,
         "registration audited");
  r = call(app, crow::HTTPMethod::Post, "/api/sessions", kOpen, "tok-1",
           device);
  expect(
      r.code == 200 || r.code == 201,
      "opens after the check (" + std::to_string(r.code) + " " + r.body + ")");

  // A later sign-in from the same browser: no question.
  sign_in(ctx, "tok-2");
  r = call(app, crow::HTTPMethod::Post, "/api/sessions", kOpen, "tok-2",
           device);
  expect(r.code == 200 || r.code == 201, "known device opens directly");
  // …but not from another browser.
  r = call(app, crow::HTTPMethod::Post, "/api/sessions", kOpen, "tok-2");
  expect(r.code == 428, "another browser is asked");

  // The account page lists it, flagged as the current one.
  r = call(app, crow::HTTPMethod::Get, "/api/auth/devices", "", "tok-2",
           device);
  auto list = crow::json::load(r.body);
  expect(list && list["items"].size() == 1 && list["items"][0]["current"].b() &&
             std::string(list["items"][0]["label"].s()) == "Firefox · Windows",
         "device listed: " + r.body);
  const int id = list ? static_cast<int>(list["items"][0]["id"].i()) : 0;

  // Revoking it brings the question back.
  r = call(app, crow::HTTPMethod::Delete,
           "/api/auth/devices/" + std::to_string(id), "", "tok-2");
  expect(r.code == 200, "revoked");
  expect(count_audit(ctx, "auth.device.revoke") == 1, "revocation audited");
  sign_in(ctx, "tok-3");
  r = call(app, crow::HTTPMethod::Post, "/api/sessions", kOpen, "tok-3",
           device);
  expect(r.code == 428, "revoked device is asked again");

  // Another user's device id cannot be revoked.
  r = call(app, crow::HTTPMethod::Delete, "/api/auth/devices/999", "", "tok-3");
  expect(r.code == 404, "unknown device id is 404");

  if (failures) return 1;
  std::cout << "known devices: OK" << std::endl;
  return 0;
}
