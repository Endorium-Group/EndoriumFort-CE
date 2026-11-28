// ─── EndoriumFort — API routes: auth (login / agent token / logout /
// change-password / bootstrap status) ─── Split out of the former routes.cc
// without any logic change; shared includes and cross-file helpers live in
// routes_internal.h.

#include "routes_internal.h"

namespace {
std::string auth_user_anomaly_key(const std::string &username) {
  return "anomaly:auth:user:" + to_lower(trim_copy(username));
}

std::string auth_ip_anomaly_key(const std::string &client_ip) {
  return "anomaly:auth:ip:" + trim_copy(client_ip);
}

void maybe_emit_auth_failure_burst_anomaly(AppContext &ctx,
                                           const std::string &username,
                                           const std::string &client_ip,
                                           const std::string &trigger_type) {
  const int window_seconds =
      env_int_value("ENDORIUMFORT_ALERT_AUTH_WINDOW_SECONDS", 180, 30, 3600);
  const int user_threshold =
      env_int_value("ENDORIUMFORT_ALERT_AUTH_FAILURE_THRESHOLD", 5, 2, 100);
  const int ip_threshold =
      env_int_value("ENDORIUMFORT_ALERT_AUTH_IP_THRESHOLD", 8, 2, 200);
  const int cooldown_seconds =
      env_int_value("ENDORIUMFORT_ALERT_AUTH_COOLDOWN_SECONDS", 90, 10, 3600);

  const std::string normalized_user = trim_copy(username);
  if (!normalized_user.empty()) {
    const std::string user_key = auth_user_anomaly_key(normalized_user);
    const int signal_count = ctx.record_anomaly_signal(
        user_key, std::chrono::seconds(window_seconds));
    if (signal_count >= user_threshold &&
        ctx.should_emit_anomaly_signal(
            user_key + ":emit", std::chrono::seconds(cooldown_seconds))) {
      append_behavior_anomaly_event(
          ctx, "behavior.anomaly.auth_failure_burst", normalized_user,
          "{\"scope\":\"username\",\"username\":\"" +
              json_escape(normalized_user) + "\",\"ip\":\"" +
              json_escape(client_ip) +
              "\",\"signalCount\":" + std::to_string(signal_count) +
              ",\"windowSeconds\":" + std::to_string(window_seconds) +
              ",\"trigger\":\"" + json_escape(trigger_type) + "\"}");
    }
  }

  const std::string normalized_ip = trim_copy(client_ip);
  if (!normalized_ip.empty()) {
    const std::string ip_key = auth_ip_anomaly_key(normalized_ip);
    const int signal_count =
        ctx.record_anomaly_signal(ip_key, std::chrono::seconds(window_seconds));
    if (signal_count >= ip_threshold &&
        ctx.should_emit_anomaly_signal(
            ip_key + ":emit", std::chrono::seconds(cooldown_seconds))) {
      append_behavior_anomaly_event(
          ctx, "behavior.anomaly.auth_failure_burst", normalized_user,
          "{\"scope\":\"ip\",\"username\":\"" + json_escape(normalized_user) +
              "\",\"ip\":\"" + json_escape(normalized_ip) +
              "\",\"signalCount\":" + std::to_string(signal_count) +
              ",\"windowSeconds\":" + std::to_string(window_seconds) +
              ",\"trigger\":\"" + json_escape(trigger_type) + "\"}");
    }
  }
}

// has_permission(ctx, auth, permission) is defined in route_common.cc so the
// pro/ route groups can share it (external linkage).

crow::json::wvalue build_webauthn_assertion_options(
    const WebAuthnChallenge &challenge,
    const std::vector<WebAuthnCredential> &credentials) {
  crow::json::wvalue payload;
  payload["requestId"] = challenge.requestId;
  payload["challenge"] = webauthn::base64url_encode(challenge.challenge);
  payload["rpId"] = challenge.rpId;
  payload["timeout"] =
      challenge.expiresAtEpoch > now_epoch_seconds()
          ? static_cast<int>((challenge.expiresAtEpoch - now_epoch_seconds()) *
                             1000)
          : 0;
  payload["userVerification"] = "preferred";
  payload["allowCredentials"] = crow::json::wvalue::list();
  int index = 0;
  for (const auto &credential : credentials) {
    crow::json::wvalue item;
    item["type"] = "public-key";
    item["id"] = credential.credentialId;
    payload["allowCredentials"][index++] = std::move(item);
  }
  return payload;
}
}  // namespace

// ══════════════════════════════════════════════════════════════════════
//  Auth (login / logout / change-password)
// ══════════════════════════════════════════════════════════════════════

namespace {

crow::response handle_login(AppContext &ctx, const crow::request &request) {
  auto body = crow::json::load(request.body);
  if (!body || body.t() != crow::json::type::Object)
    return crow::response(400, "Invalid JSON body");
  if (!json_fields_are_strings(
          body, {"user", "password", "totpCode", "webauthnRequestId",
                 "webauthnCredentialId", "webauthnClientDataJSON",
                 "webauthnAuthenticatorData", "webauthnSignature"}))
    return crow::response(400, "Invalid field type");
  if (!json_fields_are_bools(body, {"rememberDevice"}))
    return crow::response(400, "Invalid field type");
  // "Trust this browser" (#122): a sign-in completed with MFA registers it.
  const bool remember_device =
      body.has("rememberDevice") &&
      body["rememberDevice"].t() == crow::json::type::True;
  bool mfa_completed = false;
  std::string user = body["user"].s();
  std::string password = body["password"].s();
  if (user.empty() || password.empty())
    return crow::response(400, "Missing user or password");

  // Extract client IP for IP-based rate limiting
  std::string client_ip = get_client_ip(request);

  // IP first: a blocked address must not get to create one username
  // entry per name it tries (brute-force protection across usernames).
  if (!ctx.check_rate_limit("login_ip:" + client_ip)) {
    AuditEvent rl_evt;
    rl_evt.id = ctx.next_audit_id.fetch_add(1);
    rl_evt.type = "auth.login.rate_limited";
    rl_evt.actor = user;
    rl_evt.role = "";
    rl_evt.createdAt = now_utc();
    rl_evt.payloadJson = "{\"username\":\"" + json_escape(user) +
                         "\",\"reason\":\"ip_rate_limit\",\"ip\":\"" +
                         json_escape(client_ip) + "\"}";
    rl_evt.payloadIsJson = true;
    ctx.append_audit(rl_evt);
    maybe_emit_auth_failure_burst_anomaly(ctx, user, client_ip, rl_evt.type);
    return crow::response(
        429, "Too many login attempts from this IP. Try again later.");
  }

  // Check username-based rate limiting
  if (!ctx.check_rate_limit("login:" + user)) {
    AuditEvent rl_evt;
    rl_evt.id = ctx.next_audit_id.fetch_add(1);
    rl_evt.type = "auth.login.rate_limited";
    rl_evt.actor = user;
    rl_evt.role = "";
    rl_evt.createdAt = now_utc();
    rl_evt.payloadJson = "{\"username\":\"" + json_escape(user) +
                         "\",\"reason\":\"username_rate_limit\",\"ip\":\"" +
                         json_escape(client_ip) + "\"}";
    rl_evt.payloadIsJson = true;
    ctx.append_audit(rl_evt);
    maybe_emit_auth_failure_burst_anomaly(ctx, user, client_ip, rl_evt.type);
    return crow::response(429, "Too many login attempts. Try again later.");
  }

  // Optional MFA payloads for 2FA
  std::string totp_code;
  if (body.has("totpCode")) totp_code = body["totpCode"].s();
  std::string webauthn_request_id;
  std::string webauthn_credential_id;
  std::string webauthn_client_data;
  std::string webauthn_authenticator_data;
  std::string webauthn_signature;
  if (body.has("webauthnRequestId"))
    webauthn_request_id = body["webauthnRequestId"].s();
  if (body.has("webauthnCredentialId"))
    webauthn_credential_id = body["webauthnCredentialId"].s();
  if (body.has("webauthnClientDataJSON"))
    webauthn_client_data = body["webauthnClientDataJSON"].s();
  if (body.has("webauthnAuthenticatorData"))
    webauthn_authenticator_data = body["webauthnAuthenticatorData"].s();
  if (body.has("webauthnSignature"))
    webauthn_signature = body["webauthnSignature"].s();

  std::optional<UserAccount> matched;
  {
    std::lock_guard<std::mutex> lock(ctx.user_mutex);
    for (const auto &entry : ctx.users) {
      if (entry.second.username == user) {
        matched = entry.second;
        break;
      }
    }
  }

  const LdapRuntimeConfig ldap_cfg = load_ldap_runtime_config();
  bool ldap_authenticated = false;
  std::string ldap_directory_identity;
  LdapRoleResolution ldap_role_resolution;
  // A service account never signs in, whatever password or directory
  // entry is presented for it: it acts through API tokens only.
  const bool service_account = matched && matched->serviceAccount;
  bool local_password_ok = !service_account && matched &&
                           crypto::verify_password(password, matched->password);

  if (!local_password_ok) {
    const bool can_try_ldap =
        ldap_cfg.enabled && !service_account &&
        (!matched || is_ldap_shadow_password(matched->password));
    if (can_try_ldap) {
      std::string ldap_error;
      if (ldap_authenticate_user(ldap_cfg, user, password,
                                 ldap_directory_identity, ldap_error)) {
        ldap_role_resolution =
            resolve_ldap_role(ldap_cfg, user, ldap_directory_identity);
        bool ldap_created = false;
        bool ldap_role_updated = false;
        std::string provision_error;
        auto ldap_user = provision_ldap_shadow_user(
            ctx, user, ldap_cfg, ldap_role_resolution.role, ldap_created,
            ldap_role_updated, provision_error);
        if (!ldap_user) {
          AuditEvent ldap_evt;
          ldap_evt.id = ctx.next_audit_id.fetch_add(1);
          ldap_evt.type = "auth.login.ldap.failure";
          ldap_evt.actor = user;
          ldap_evt.role = "";
          ldap_evt.createdAt = now_utc();
          ldap_evt.payloadJson =
              "{\"reason\":\"provisioning_failed\",\"username\":\"" +
              json_escape(user) + "\",\"ip\":\"" + json_escape(client_ip) +
              "\",\"detail\":\"" + json_escape(provision_error) + "\"}";
          ldap_evt.payloadIsJson = true;
          ctx.append_audit(ldap_evt);
          return crow::response(500, "Failed to provision LDAP user");
        }

        matched = *ldap_user;
        local_password_ok = true;
        ldap_authenticated = true;

        AuditEvent ldap_evt;
        ldap_evt.id = ctx.next_audit_id.fetch_add(1);
        ldap_evt.type = "auth.login.ldap.success";
        ldap_evt.actor = matched->username;
        ldap_evt.role = matched->role;
        ldap_evt.createdAt = now_utc();
        ldap_evt.payloadJson =
            "{\"username\":\"" + json_escape(matched->username) +
            "\",\"ip\":\"" + json_escape(client_ip) +
            "\",\"directoryIdentity\":\"" +
            json_escape(ldap_directory_identity) +
            "\",\"created\":" + (ldap_created ? "true" : "false") +
            ",\"roleUpdated\":" + (ldap_role_updated ? "true" : "false") +
            ",\"mappedRole\":\"" + json_escape(ldap_role_resolution.role) +
            "\",\"mappingStrategy\":\"" +
            json_escape(ldap_role_resolution.strategy) +
            "\",\"matchedRule\":\"" +
            json_escape(ldap_role_resolution.matchedRule) + "\"}";
        ldap_evt.payloadIsJson = true;
        ctx.append_audit(ldap_evt);
      } else {
        AuditEvent ldap_evt;
        ldap_evt.id = ctx.next_audit_id.fetch_add(1);
        ldap_evt.type = "auth.login.ldap.failure";
        ldap_evt.actor = user;
        ldap_evt.role = "";
        ldap_evt.createdAt = now_utc();
        ldap_evt.payloadJson = "{\"reason\":\"bind_failed\",\"username\":\"" +
                               json_escape(user) + "\",\"ip\":\"" +
                               json_escape(client_ip) + "\",\"detail\":\"" +
                               json_escape(ldap_error) + "\"}";
        ldap_evt.payloadIsJson = true;
        ctx.append_audit(ldap_evt);
      }
    }
  }

  // Verify password (supports hashed and legacy plaintext) with optional
  // LDAP fallback for directory-managed users.
  if (!local_password_ok) {
    // Record failed attempt for exponential backoff
    ctx.record_failed_login_attempt("login:" + user);
    ctx.record_failed_login_attempt("login_ip:" + client_ip);

    // Audit: login failure
    AuditEvent evt;
    evt.id = ctx.next_audit_id.fetch_add(1);
    evt.type = "auth.login.failure";
    evt.actor = user;
    evt.role = "";
    evt.createdAt = now_utc();
    evt.payloadJson = "{\"reason\":\"invalid_credentials\",\"username\":\"" +
                      json_escape(user) + "\",\"ip\":\"" +
                      json_escape(client_ip) + "\"}";
    evt.payloadIsJson = true;
    ctx.append_audit(evt);
    maybe_emit_auth_failure_burst_anomaly(ctx, user, client_ip, evt.type);
    return crow::response(401, "Invalid credentials");
  }

  // Auto-migrate legacy password formats to the current scrypt scheme.
  if (!ldap_authenticated &&
      crypto::password_hash_needs_rehash(matched->password)) {
    std::string hashed = crypto::hash_password(password);
    ctx.update_user_password_hash(matched->id, hashed);
    matched->password = hashed;
  }

  const bool has_webauthn = user_has_webauthn_enabled(*matched);
  if (matched->totpEnabled || has_webauthn) {
    bool mfa_ok = false;
    mfa_completed = true;  // reached below only when mfa_ok

    if (matched->totpEnabled && !totp_code.empty() &&
        totp::verify_code(matched->totpSecret, totp_code)) {
      mfa_ok = true;
    }

    if (!mfa_ok && has_webauthn && !webauthn_request_id.empty() &&
        !webauthn_credential_id.empty() && !webauthn_client_data.empty() &&
        !webauthn_authenticator_data.empty() && !webauthn_signature.empty()) {
      const auto challenge = ctx.consume_webauthn_challenge(
          webauthn_request_id, matched->id, "login");
      const auto credential =
          ctx.find_webauthn_credential_by_external_id(webauthn_credential_id);
      const auto client_data =
          webauthn::parse_client_data(webauthn_client_data);
      const auto authenticator_data =
          challenge ? webauthn::parse_authenticator_data(
                          webauthn_authenticator_data, challenge->rpId)
                    : std::nullopt;

      if (challenge && credential && client_data && authenticator_data &&
          credential->userId == matched->id &&
          client_data->type == "webauthn.get" &&
          client_data->challenge ==
              webauthn::base64url_encode(challenge->challenge) &&
          client_data->origin == challenge->origin &&
          (authenticator_data->flags & 0x01) != 0 &&
          webauthn::verify_assertion_signature(
              credential->publicKeySpki, authenticator_data->raw,
              client_data->rawJson, webauthn_signature)) {
        if (!(credential->signCount > 0 &&
              authenticator_data->signCount <=
                  static_cast<uint32_t>(credential->signCount) &&
              authenticator_data->signCount != 0)) {
          WebAuthnCredential updated = *credential;
          updated.signCount = static_cast<int>(authenticator_data->signCount);
          updated.lastUsedAt = now_utc();
          ctx.update_webauthn_credential(updated);
          mfa_ok = true;
        }
      }
    }

    if (!mfa_ok) {
      if (matched->totpEnabled && !totp_code.empty() && !has_webauthn) {
        AuditEvent evt;
        evt.id = ctx.next_audit_id.fetch_add(1);
        evt.type = "auth.login.2fa_failure";
        evt.actor = user;
        evt.role = matched->role;
        evt.createdAt = now_utc();
        evt.payloadJson = "{\"userId\":" + std::to_string(matched->id) + "}";
        evt.payloadIsJson = true;
        ctx.append_audit(evt);
        return crow::response(401, "Invalid TOTP code");
      }

      crow::json::wvalue payload;
      payload["status"] = "mfa_required";
      payload["message"] = "A second factor is required to complete this login";
      payload["user"] = matched->username;
      apply_auth_mfa_payload(payload, *matched);
      payload["mfaMethods"] = crow::json::wvalue::list();
      int method_index = 0;
      const auto ordered_methods = ordered_mfa_methods_for_login(*matched);
      bool needs_webauthn_options = false;
      for (const auto &method : ordered_methods) {
        payload["mfaMethods"][method_index++] = method;
        if (method == "webauthn") needs_webauthn_options = true;
      }
      if (needs_webauthn_options) {
        const std::string rp_id =
            webauthn::expected_rp_id(request, ctx.webauthn_rp_id_override);
        const std::string origin =
            webauthn::expected_origin(request, ctx.webauthn_origin_override);
        if (!webauthn::is_valid_rp_id(rp_id) ||
            !webauthn::is_valid_origin(origin)) {
          return crow::response(
              400,
              "WebAuthn requires a valid domain. Configure "
              "ENDORIUMFORT_WEBAUTHN_RP_ID and "
              "ENDORIUMFORT_WEBAUTHN_ORIGIN "
              "(example: app.example.com / https://app.example.com), or "
              "use localhost in dev.");
        }
        const auto challenge = ctx.create_webauthn_challenge(
            matched->id, matched->username, "login", rp_id, origin);
        payload["webauthn"] = build_webauthn_assertion_options(
            challenge, ctx.get_user_webauthn_credentials(matched->id));
      }
      return crow::response{payload};
    }
  }

  // Cleanup expired tokens periodically
  ctx.cleanup_expired_tokens();

  AuthSession auth;
  auth.userId = matched->id;
  auth.user = matched->username;
  auth.role = matched->role;
  auth.issuedAt = now_utc();
  auth.expiresAt = ctx.compute_expiry(auth.role);
  auth.token = ctx.generate_token();

  {
    std::lock_guard<std::mutex> lock(ctx.auth_mutex);
    ctx.auth_sessions[auth.token] = auth;
  }

  // Clear rate limiting attempts on successful login
  ctx.clear_login_attempts("login:" + user);
  ctx.clear_login_attempts("login_ip:" + client_ip);
  ctx.clear_anomaly_signal(auth_user_anomaly_key(user));
  ctx.clear_anomaly_signal(auth_user_anomaly_key(user) + ":emit");
  ctx.clear_anomaly_signal(auth_ip_anomaly_key(client_ip));
  ctx.clear_anomaly_signal(auth_ip_anomaly_key(client_ip) + ":emit");

  // Audit: login success
  AuditEvent evt;
  evt.id = ctx.next_audit_id.fetch_add(1);
  evt.type = "auth.login.success";
  evt.actor = matched->username;
  evt.role = matched->role;
  evt.createdAt = now_utc();
  evt.payloadJson =
      "{\"userId\":" + std::to_string(matched->id) + ",\"username\":\"" +
      json_escape(matched->username) + "\",\"ip\":\"" + json_escape(client_ip) +
      "\",\"authSource\":\"" +
      std::string(ldap_authenticated ? "ldap" : "local") +
      "\",\"directoryRole\":\"" +
      json_escape(ldap_authenticated ? ldap_role_resolution.role
                                     : std::string("")) +
      "\",\"directoryRoleStrategy\":\"" +
      json_escape(ldap_authenticated ? ldap_role_resolution.strategy
                                     : std::string("")) +
      "\"}";
  evt.payloadIsJson = true;
  ctx.append_audit(evt);

  crow::json::wvalue payload;
  payload["token"] = auth.token;
  payload["user"] = auth.user;
  payload["role"] = auth.role;
  payload["permissions"] = crow::json::wvalue::list();
  int perm_index = 0;
  auto effective_permissions =
      ctx.get_effective_permissions(auth.userId, auth.role);
  for (const auto &permission : effective_permissions) {
    payload["permissions"][perm_index++] = permission;
  }
  payload["issuedAt"] = auth.issuedAt;
  payload["expiresAt"] = auth.expiresAt;
  payload["authSource"] = ldap_authenticated ? "ldap" : "local";
  if (ldap_authenticated) {
    payload["directoryRole"] = ldap_role_resolution.role;
    payload["directoryRoleStrategy"] = ldap_role_resolution.strategy;
    payload["directoryMatchedRule"] = ldap_role_resolution.matchedRule;
  }
  apply_auth_mfa_payload(payload, *matched);
  crow::response response{payload};
  response.add_header("Set-Cookie",
                      build_auth_cookie(auth.token, request_uses_https(request),
                                        ctx.token_ttl_seconds));
  response.add_header("Cache-Control", "no-store");
  if (mfa_completed && remember_device)
    remember_known_device(ctx, request, matched->id, matched->username,
                          matched->role, response);
  else if (auto known = ctx.match_known_device(
               matched->id, device_token_from_request(request)))
    ctx.touch_known_device(known->id, client_ip);
  return response;
}

}  // namespace

void register_auth_routes(CrowApp &app, AppContext &ctx) {
  // GET /api/auth/sso/oidc/start
  CROW_ROUTE(app, "/api/auth/login")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        return handle_login(ctx, request);
      });

  // POST /api/auth/agent-token
  // Mint a SHORT-LIVED session token for embedding in an `endoriumfort://` deep
  // link. Deep links leak (browser history, logs), so this token expires in a
  // couple of minutes — long enough for the agent to fetch resources + obtain a
  // tunnel ticket, after which it is useless. Same identity as the caller.
  // Optional body {"sessionId": N}: a session opened through POST
  // /api/sessions (so through the access policy) that the agent tunnels
  // started with this token are tied to. The tunnel routes refuse tokens
  // without one.
  CROW_ROUTE(app, "/api/auth/agent-token")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        int tunnel_session_id = 0;
        if (!request.body.empty()) {
          auto body = crow::json::load(request.body);
          if (!body) return crow::response(400, "Invalid JSON body");
          if (body.has("sessionId")) {
            if (body["sessionId"].t() != crow::json::type::Number) {
              return crow::response(400, "Invalid sessionId");
            }
            tunnel_session_id = static_cast<int>(body["sessionId"].i());
            int resource_id = 0;
            {
              std::lock_guard<std::mutex> lock(ctx.session_mutex);
              auto it = ctx.sessions.find(tunnel_session_id);
              if (it != ctx.sessions.end()) resource_id = it->second.resourceId;
            }
            const auto check = check_tunnel_session(
                ctx, auth->user, tunnel_session_id, resource_id);
            if (!check.ok) return crow::response(check.status, check.error);
          }
        }

        const int ttl_seconds = 180;  // 3 minutes
        AuthSession sess;
        sess.userId = auth->userId;
        sess.user = auth->user;
        sess.role = auth->role;
        sess.tunnelSessionId = tunnel_session_id;
        // The agent inherits the browser's device trust (#122): minted from a
        // known device or right after a device check, it may open office
        // resources for its few minutes of life without asking again.
        const bool device_trusted =
            ctx.match_known_device(auth->userId,
                                   device_token_from_request(request))
                .has_value() ||
            (auth->deviceCheckEpoch > 0 &&
             now_epoch_seconds() - auth->deviceCheckEpoch <= 600);
        if (device_trusted) sess.deviceCheckEpoch = now_epoch_seconds();
        sess.issuedAt = now_utc();
        sess.expiresAt =
            utc_from_epoch_seconds(now_epoch_seconds() + ttl_seconds);
        sess.token = ctx.generate_token();
        {
          std::lock_guard<std::mutex> lock(ctx.auth_mutex);
          ctx.auth_sessions[sess.token] = sess;
        }

        AuditEvent evt;
        evt.id = ctx.next_audit_id.fetch_add(1);
        evt.type = "auth.agent_token.issued";
        evt.actor = auth->user;
        evt.role = auth->role;
        evt.createdAt = now_utc();
        evt.payloadJson =
            "{\"userId\":" + std::to_string(auth->userId) +
            ",\"ttlSeconds\":" + std::to_string(ttl_seconds) +
            (tunnel_session_id > 0
                 ? ",\"sessionId\":" + std::to_string(tunnel_session_id)
                 : std::string()) +
            ",\"deviceTrusted\":" + (device_trusted ? "true" : "false") + "}";
        evt.payloadIsJson = true;
        ctx.append_audit(evt);

        crow::json::wvalue payload;
        payload["token"] = sess.token;
        payload["expiresAt"] = sess.expiresAt;
        payload["expiresInSeconds"] = ttl_seconds;
        crow::response response{payload};
        response.add_header("Cache-Control", "no-store");
        return response;
      });

  // POST /api/auth/logout
  CROW_ROUTE(app, "/api/auth/logout")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        // Audit: logout
        AuditEvent evt;
        evt.id = ctx.next_audit_id.fetch_add(1);
        evt.type = "auth.logout";
        evt.actor = auth->user;
        evt.role = auth->role;
        evt.createdAt = now_utc();
        evt.payloadJson = "{\"userId\":" + std::to_string(auth->userId) + "}";
        evt.payloadIsJson = true;
        ctx.append_audit(evt);

        ctx.invalidate_token(auth->token);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["message"] = "Logged out";
        crow::response response{payload};
        response.add_header("Set-Cookie", build_cleared_auth_cookie(
                                              request_uses_https(request)));
        response.add_header("Cache-Control", "no-store");
        return response;
      });

  // POST /api/auth/change-password
  CROW_ROUTE(app, "/api/auth/change-password")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object)
          return crow::response(400, "Invalid JSON body");
        if (!body.has("currentPassword") || !body.has("newPassword"))
          return crow::response(400, "Missing currentPassword or newPassword");
        if (!json_fields_are_strings(body,
                                     {"currentPassword", "newPassword"}) ||
            !json_fields_are_bools(body, {"keepCurrentSession"}))
          return crow::response(400, "Invalid field type");
        std::string current_password = body["currentPassword"].s();
        std::string new_password = body["newPassword"].s();
        bool keep_current_session =
            body.has("keepCurrentSession") && body["keepCurrentSession"].b();
        if (current_password.empty() || new_password.empty())
          return crow::response(400, "Missing currentPassword or newPassword");

        // Verify current password
        std::string stored;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it == ctx.users.end())
            return crow::response(404, "User not found");
          stored = it->second.password;
        }
        const std::string reauth_key =
            "reauth_password:" + std::to_string(auth->userId);
        if (auto throttled = reauth_throttled(ctx, reauth_key))
          return std::move(*throttled);
        const bool password_ok =
            crypto::verify_password(current_password, stored);
        record_reauth_result(ctx, reauth_key, password_ok);
        if (!password_ok)
          return crow::response(401, "Current password is incorrect");

        // Validate new password
        auto policy = crypto::validate_password(new_password);
        if (!policy.valid) return crow::response(400, policy.message);

        // Hash and store
        std::string hashed = crypto::hash_password(new_password);
        if (!ctx.update_user_password_hash(auth->userId, hashed))
          return crow::response(500, "Failed to update password");
        bool mfa_required = false;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it == ctx.users.end())
            return crow::response(404, "User not found");
          mfa_required = it->second.bootstrapMfaRequired;
        }
        if (!ctx.update_user_bootstrap_flags(auth->userId, false, mfa_required))
          return crow::response(500,
                                "Failed to update bootstrap security status");

        // Invalidate sessions, optionally preserving the current bootstrap
        // flow.
        if (keep_current_session) {
          ctx.invalidate_user_tokens_except(auth->userId, auth->token);
        } else {
          ctx.invalidate_user_tokens(auth->userId);
        }

        // Audit
        AuditEvent evt;
        evt.id = ctx.next_audit_id.fetch_add(1);
        evt.type = "user.password.change";
        evt.actor = auth->user;
        evt.role = auth->role;
        evt.createdAt = now_utc();
        evt.payloadJson = "{\"userId\":" + std::to_string(auth->userId) +
                          ",\"tokensInvalidated\":true}";
        evt.payloadIsJson = true;
        ctx.append_audit(evt);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end()) {
            apply_auth_mfa_payload(payload, it->second);
          }
        }
        payload["message"] = keep_current_session
                                 ? "Password changed successfully."
                                 : "Password changed. All sessions invalidated "
                                   "— please log in again.";
        crow::response response{payload};
        response.add_header(
            "Set-Cookie",
            keep_current_session
                ? build_auth_cookie(auth->token, request_uses_https(request),
                                    ctx.token_ttl_seconds)
                : build_cleared_auth_cookie(request_uses_https(request)));
        response.add_header("Cache-Control", "no-store");
        return response;
      });

  // GET /api/auth/bootstrap-status
  CROW_ROUTE(app, "/api/auth/bootstrap-status")
      .methods(crow::HTTPMethod::Get)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        std::lock_guard<std::mutex> lock(ctx.user_mutex);
        auto it = ctx.users.find(auth->userId);
        if (it == ctx.users.end()) return crow::response(404, "User not found");

        crow::json::wvalue payload;
        payload["status"] = "ok";
        apply_auth_mfa_payload(payload, it->second);
        return scim_json_response(payload);
      });
}
