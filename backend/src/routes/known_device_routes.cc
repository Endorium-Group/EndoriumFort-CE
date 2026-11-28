// ─── EndoriumFort — API routes: known devices (#122) ───
// A browser becomes a known device of its user after a completed MFA check
// (at sign-in with "trust this browser", or here, when an office resource asks
// for one). Office resources open without friction only from a known device
// (session_policy.cc); users list and revoke theirs from the account page,
// admins from the user's page.

#include "routes_internal.h"

namespace {

constexpr const char *kDeviceCookie = "endoriumfort_device";
constexpr int kDeviceCookieMaxAge = 400 * 24 * 3600;  // browsers' ceiling

std::string device_cookie(const std::string &token, bool secure) {
  std::string value = std::string(kDeviceCookie) + "=" + token +
                      "; Path=/api; HttpOnly; SameSite=Strict; Max-Age=" +
                      std::to_string(kDeviceCookieMaxAge);
  if (secure) value += "; Secure";
  return value;
}

// "Firefox · Windows", from the User-Agent; a label, never a credential.
std::string device_label(const crow::request &request) {
  const std::string ua = request.get_header_value("User-Agent");
  auto has = [&ua](const char *needle) {
    return ua.find(needle) != std::string::npos;
  };
  std::string browser = "Browser";
  if (has("Edg/"))
    browser = "Edge";
  else if (has("Firefox/"))
    browser = "Firefox";
  else if (has("Chrome/") || has("Chromium/"))
    browser = "Chrome";
  else if (has("Safari/"))
    browser = "Safari";
  else if (has("endoriumfort-agent"))
    browser = "EndoriumFort agent";
  std::string os;
  if (has("Windows"))
    os = "Windows";
  else if (has("iPhone") || has("iPad"))
    os = "iOS";
  else if (has("Mac OS X") || has("Macintosh"))
    os = "macOS";
  else if (has("Android"))
    os = "Android";
  else if (has("Linux"))
    os = "Linux";
  return os.empty() ? browser : browser + " · " + os;
}

crow::json::wvalue device_json(const KnownDevice &d, int current_id) {
  crow::json::wvalue item;
  item["id"] = d.id;
  item["userId"] = d.userId;
  item["label"] = d.label;
  item["createdAt"] = d.createdAt;
  item["lastSeenAt"] = d.lastSeenAt;
  item["lastIp"] = d.lastIp;
  item["revoked"] = !d.revokedAt.empty();
  item["revokedAt"] = d.revokedAt;
  item["current"] = d.id == current_id;
  return item;
}

void audit_device(AppContext &ctx, const std::string &type,
                  const std::string &actor, const std::string &role,
                  const std::string &payload) {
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

// A TOTP code or a WebAuthn assertion (challenge purpose "device") for user.
bool verify_mfa_proof(AppContext &ctx, const crow::json::rvalue &body,
                      const UserAccount &user, std::string &method) {
  auto text = [&body](const char *key) {
    return body.has(key) && body[key].t() == crow::json::type::String
               ? std::string(body[key].s())
               : std::string();
  };
  const std::string code = text("totpCode");
  if (user.totpEnabled && !code.empty() &&
      totp::verify_code(user.totpSecret, code)) {
    method = "totp";
    return true;
  }
  const std::string request_id = text("webauthnRequestId");
  const std::string credential_id = text("webauthnCredentialId");
  const std::string client_json = text("webauthnClientDataJSON");
  const std::string authenticator = text("webauthnAuthenticatorData");
  const std::string signature = text("webauthnSignature");
  if (!user_has_webauthn_enabled(user) || request_id.empty() ||
      credential_id.empty() || client_json.empty() || authenticator.empty() ||
      signature.empty())
    return false;
  const auto challenge =
      ctx.consume_webauthn_challenge(request_id, user.id, "device");
  const auto credential =
      ctx.find_webauthn_credential_by_external_id(credential_id);
  const auto client_data = webauthn::parse_client_data(client_json);
  const auto auth_data = challenge ? webauthn::parse_authenticator_data(
                                         authenticator, challenge->rpId)
                                   : std::nullopt;
  if (!challenge || !credential || !client_data || !auth_data ||
      credential->userId != user.id || client_data->type != "webauthn.get" ||
      client_data->challenge !=
          webauthn::base64url_encode(challenge->challenge) ||
      client_data->origin != challenge->origin ||
      (auth_data->flags & 0x01) == 0 ||
      !webauthn::verify_assertion_signature(credential->publicKeySpki,
                                            auth_data->raw,
                                            client_data->rawJson, signature))
    return false;
  // A non-increasing counter is a cloned authenticator.
  if (credential->signCount > 0 && auth_data->signCount != 0 &&
      auth_data->signCount <= static_cast<uint32_t>(credential->signCount))
    return false;
  WebAuthnCredential updated = *credential;
  updated.signCount = static_cast<int>(auth_data->signCount);
  updated.lastUsedAt = now_utc();
  ctx.update_webauthn_credential(updated);
  method = "webauthn";
  return true;
}

}  // namespace

namespace routes_detail {

std::string device_token_from_request(const crow::request &request) {
  if (auto cookie = extract_cookie_value(request, kDeviceCookie))
    return *cookie;
  return request.get_header_value("X-EF-Device");
}

int remember_known_device(AppContext &ctx, const crow::request &request,
                          int user_id, const std::string &actor,
                          const std::string &role, crow::response &response) {
  const std::string ip = get_client_ip(request);
  if (auto known =
          ctx.match_known_device(user_id, device_token_from_request(request))) {
    ctx.touch_known_device(known->id, ip);
    return known->id;
  }
  std::string token;
  const std::string label = device_label(request);
  const int id = ctx.register_known_device(user_id, label, ip, token);
  if (id <= 0) return 0;
  response.add_header("Set-Cookie",
                      device_cookie(token, request_uses_https(request)));
  audit_device(ctx, "auth.device.register", actor, role,
               "{\"deviceId\":" + std::to_string(id) + ",\"label\":\"" +
                   json_escape(label) + "\",\"ip\":\"" + json_escape(ip) +
                   "\"}");
  return id;
}

}  // namespace routes_detail

void register_known_device_routes(CrowApp &app, AppContext &ctx) {
  // GET /api/auth/devices — the caller's known devices.
  CROW_ROUTE(app, "/api/auth/devices")
  ([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    const auto current = ctx.match_known_device(
        auth->userId, device_token_from_request(request));
    crow::json::wvalue payload;
    payload["items"] = crow::json::wvalue::list();
    int i = 0;
    for (const auto &d : ctx.list_known_devices(auth->userId))
      payload["items"][i++] = device_json(d, current ? current->id : 0);
    return crow::response{payload};
  });

  // DELETE /api/auth/devices/<id> — revoke one of the caller's devices.
  CROW_ROUTE(app, "/api/auth/devices/<int>")
      .methods(crow::HTTPMethod::Delete)([&ctx](const crow::request &request,
                                                int device_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!ctx.revoke_known_device(device_id, auth->userId))
          return crow::response(404, "Device not found");
        audit_device(ctx, "auth.device.revoke", auth->user, auth->role,
                     "{\"deviceId\":" + std::to_string(device_id) +
                         ",\"userId\":" + std::to_string(auth->userId) + "}");
        crow::json::wvalue payload;
        payload["status"] = "ok";
        return crow::response{payload};
      });

  // POST /api/auth/devices/verify/options — WebAuthn challenge for a device
  // check (passkey users); TOTP users need nothing first.
  CROW_ROUTE(app, "/api/auth/devices/verify/options")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        auto user = find_user_account_snapshot(ctx, auth->userId);
        if (!user) return crow::response(404, "User not found");
        crow::json::wvalue payload;
        payload["methods"] = crow::json::wvalue::list();
        int i = 0;
        if (user->totpEnabled) payload["methods"][i++] = "totp";
        if (user_has_webauthn_enabled(*user)) {
          payload["methods"][i++] = "webauthn";
          const std::string rp_id =
              webauthn::expected_rp_id(request, ctx.webauthn_rp_id_override);
          const std::string origin =
              webauthn::expected_origin(request, ctx.webauthn_origin_override);
          if (webauthn::is_valid_rp_id(rp_id) &&
              webauthn::is_valid_origin(origin)) {
            const auto challenge = ctx.create_webauthn_challenge(
                user->id, user->username, "device", rp_id, origin);
            auto options = ctx.get_user_webauthn_credentials(user->id);
            crow::json::wvalue webauthn_payload;
            webauthn_payload["requestId"] = challenge.requestId;
            webauthn_payload["challenge"] =
                webauthn::base64url_encode(challenge.challenge);
            webauthn_payload["rpId"] = challenge.rpId;
            webauthn_payload["timeout"] = 120000;
            webauthn_payload["userVerification"] = "preferred";
            webauthn_payload["allowCredentials"] = crow::json::wvalue::list();
            int c = 0;
            for (const auto &credential : options) {
              crow::json::wvalue item;
              item["type"] = "public-key";
              item["id"] = credential.credentialId;
              webauthn_payload["allowCredentials"][c++] = std::move(item);
            }
            payload["webauthn"] = std::move(webauthn_payload);
          }
        }
        return crow::response{payload};
      });

  // POST /api/auth/devices/verify {totpCode | webauthn…, remember}
  // — a fresh MFA check for this sign-in; with remember (default) the browser
  // becomes a known device.
  CROW_ROUTE(app, "/api/auth/devices/verify")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (auth->apiTokenId > 0)
          return crow::response(403, "Not available to API tokens");
        auto body = crow::json::load(request.body);
        if (!body) return crow::response(400, "Invalid JSON body");
        auto user = find_user_account_snapshot(ctx, auth->userId);
        if (!user) return crow::response(404, "User not found");
        if (!user->totpEnabled && !user_has_webauthn_enabled(*user))
          return crow::response(
              409, "Set up two-factor authentication to verify this device");
        const std::string throttle_key = "device_verify:" + auth->user;
        if (auto throttled = reauth_throttled(ctx, throttle_key))
          return std::move(*throttled);
        std::string method;
        const bool ok = verify_mfa_proof(ctx, body, *user, method);
        record_reauth_result(ctx, throttle_key, ok);
        const std::string ip = get_client_ip(request);
        if (!ok) {
          audit_device(ctx, "auth.device.verify.failure", auth->user,
                       auth->role,
                       "{\"userId\":" + std::to_string(auth->userId) +
                           ",\"ip\":\"" + json_escape(ip) + "\"}");
          return crow::response(401, "Invalid verification code");
        }
        auto token = extract_auth_token_from_request(request);
        if (token) ctx.mark_device_check(*token);
        const bool remember = !body.has("remember") ||
                              body["remember"].t() != crow::json::type::False;
        crow::json::wvalue payload;
        payload["status"] = "ok";
        crow::response response;
        int device_id = 0;
        if (remember)
          device_id = remember_known_device(ctx, request, auth->userId,
                                            auth->user, auth->role, response);
        audit_device(ctx, "auth.device.verify", auth->user, auth->role,
                     "{\"userId\":" + std::to_string(auth->userId) +
                         ",\"method\":\"" + method +
                         "\",\"deviceId\":" + std::to_string(device_id) +
                         ",\"ip\":\"" + json_escape(ip) + "\"}");
        payload["deviceId"] = device_id;
        response.code = 200;
        response.set_header("Content-Type", "application/json");
        response.add_header("Cache-Control", "no-store");
        response.write(payload.dump());
        return response;
      });

  // GET /api/users/<id>/known-devices — an account's devices (admins).
  CROW_ROUTE(app, "/api/users/<int>/known-devices")
  ([&ctx](const crow::request &request, int user_id) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    if (!has_permission(ctx, *auth, "users.read"))
      return crow::response(403, "Forbidden");
    crow::json::wvalue payload;
    payload["items"] = crow::json::wvalue::list();
    int i = 0;
    for (const auto &d : ctx.list_known_devices(user_id))
      if (d.userId == user_id) payload["items"][i++] = device_json(d, 0);
    return crow::response{payload};
  });

  // DELETE /api/users/<id>/known-devices/<deviceId> — revoke (admins).
  CROW_ROUTE(app, "/api/users/<int>/known-devices/<int>")
      .methods(crow::HTTPMethod::Delete)(
          [&ctx](const crow::request &request, int user_id, int device_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "users.manage"))
              return crow::response(403, "Forbidden");
            if (!ctx.revoke_known_device(device_id, user_id))
              return crow::response(404, "Device not found");
            audit_device(ctx, "auth.device.revoke", auth->user, auth->role,
                         "{\"deviceId\":" + std::to_string(device_id) +
                             ",\"userId\":" + std::to_string(user_id) +
                             ",\"byAdmin\":true}");
            crow::json::wvalue payload;
            payload["status"] = "ok";
            return crow::response{payload};
          });
}
