// ─── EndoriumFort — API routes: TOTP / 2FA and WebAuthn credential management
// ─── Split out of the former routes.cc without any logic change; shared
// includes and cross-file helpers live in routes_internal.h.

#include "routes_internal.h"

namespace {
std::string build_webauthn_audit_payload(const WebAuthnCredential &credential) {
  std::ostringstream oss;
  oss << "{\"userId\":" << credential.userId
      << ",\"credentialRecordId\":" << credential.id << ",\"label\":\""
      << json_escape(credential.label) << "\"";
  if (!credential.transportsCsv.empty()) {
    oss << ",\"transports\":\"" << json_escape(credential.transportsCsv)
        << "\"";
  }
  oss << '}';
  return oss.str();
}
}  // namespace

// ══════════════════════════════════════════════════════════════════════
//  TOTP / 2FA
// ══════════════════════════════════════════════════════════════════════

void register_totp_routes(CrowApp &app, AppContext &ctx) {
  // POST /api/auth/setup-2fa — Generate a TOTP secret for the current user
  CROW_ROUTE(app, "/api/auth/setup-2fa")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        // Check if already enabled
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end() && it->second.totpEnabled)
            return crow::response(400, "2FA is already enabled");
        }

        // Generate a new TOTP secret
        std::string secret = totp::generate_secret();
        std::string uri =
            totp::build_otpauth_uri("EndoriumFort", auth->user, secret);

        // Store secret but don't enable yet (user must verify first)
        ctx.update_user_totp(auth->userId, false, secret);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["secret"] = secret;
        payload["otpauthUri"] = uri;
        payload["webauthnCompatible"] = true;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end()) {
            apply_auth_mfa_payload(payload, it->second);
          }
        }
        payload["message"] =
            "Import the secret or otpauth URI into your authenticator app, "
            "then call /api/auth/verify-2fa with a code to enable.";
        return crow::response{payload};
      });

  // POST /api/auth/verify-2fa — Verify a TOTP code and enable 2FA
  CROW_ROUTE(app, "/api/auth/verify-2fa")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object ||
            !json_fields_are_strings(body, {"code"}))
          return crow::response(400, "Invalid JSON body");
        std::string code;
        if (body.has("code")) code = body["code"].s();
        if (code.empty()) return crow::response(400, "Missing TOTP code");

        std::string secret;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it == ctx.users.end())
            return crow::response(404, "User not found");
          secret = it->second.totpSecret;
        }
        if (secret.empty())
          return crow::response(400, "Call /api/auth/setup-2fa first");

        const std::string reauth_key =
            "reauth_totp:" + std::to_string(auth->userId);
        if (auto throttled = reauth_throttled(ctx, reauth_key))
          return std::move(*throttled);
        const bool code_ok = totp::verify_code(secret, code);
        record_reauth_result(ctx, reauth_key, code_ok);
        if (!code_ok) return crow::response(401, "Invalid TOTP code");

        // Enable 2FA
        ctx.update_user_totp(auth->userId, true, secret);
        bool password_required = false;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end()) {
            password_required = it->second.bootstrapPasswordChangeRequired;
          }
        }
        ctx.update_user_bootstrap_flags(auth->userId, password_required, false);

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "user.2fa.enable";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = "{\"userId\":" + std::to_string(auth->userId) + "}";
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["message"] = "2FA has been enabled successfully";
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end()) {
            apply_auth_mfa_payload(payload, it->second);
          }
        }
        return crow::response{payload};
      });

  // POST /api/auth/disable-2fa — Disable 2FA (requires current TOTP code)
  CROW_ROUTE(app, "/api/auth/disable-2fa")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object ||
            !json_fields_are_strings(body, {"code"}))
          return crow::response(400, "Invalid JSON body");
        std::string code;
        if (body.has("code")) code = body["code"].s();
        if (code.empty()) return crow::response(400, "Missing TOTP code");

        std::string secret;
        bool enabled = false;
        std::string role;
        bool has_webauthn = false;
        UserAccount current_user;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it == ctx.users.end())
            return crow::response(404, "User not found");
          current_user = it->second;
          secret = it->second.totpSecret;
          enabled = it->second.totpEnabled;
          role = it->second.role;
          has_webauthn = user_has_webauthn_enabled(it->second);
        }
        if (!enabled) return crow::response(400, "2FA is not enabled");
        if (normalize_user_role(role) == "admin" &&
            !admin_can_disable_totp(current_user))
          return crow::response(403,
                                "Admin accounts need at least one MFA method "
                                "before TOTP can be disabled");

        const std::string reauth_key =
            "reauth_totp:" + std::to_string(auth->userId);
        if (auto throttled = reauth_throttled(ctx, reauth_key))
          return std::move(*throttled);
        const bool code_ok = totp::verify_code(secret, code);
        record_reauth_result(ctx, reauth_key, code_ok);
        if (!code_ok) return crow::response(401, "Invalid TOTP code");

        ctx.update_user_totp(auth->userId, false, "");
        bool prefer_totp = false;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          prefer_totp =
              it != ctx.users.end() && it->second.preferredMfaMethod == "totp";
        }
        if (prefer_totp) {
          ctx.update_user_mfa_preference(auth->userId,
                                         has_webauthn ? "webauthn" : "any");
        }

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "user.2fa.disable";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = "{\"userId\":" + std::to_string(auth->userId) + "}";
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["message"] = "2FA has been disabled";
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end()) {
            apply_auth_mfa_payload(payload, it->second);
          }
        }
        return crow::response{payload};
      });

  // GET /api/auth/2fa-status — Check the current 2FA status
  CROW_ROUTE(app, "/api/auth/2fa-status")([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");

    bool enabled = false;
    bool webauthn_enabled = false;
    std::string preferred_mfa_method = "any";
    {
      std::lock_guard<std::mutex> lock(ctx.user_mutex);
      auto it = ctx.users.find(auth->userId);
      if (it != ctx.users.end()) {
        enabled = it->second.totpEnabled;
        webauthn_enabled = it->second.webauthnCredentialCount > 0;
        preferred_mfa_method = it->second.preferredMfaMethod;
      }
    }

    crow::json::wvalue payload;
    payload["status"] = "ok";
    {
      std::lock_guard<std::mutex> lock(ctx.user_mutex);
      auto it = ctx.users.find(auth->userId);
      if (it != ctx.users.end()) {
        apply_auth_mfa_payload(payload, it->second);
      } else {
        payload["totpEnabled"] = enabled;
        payload["webauthnEnabled"] = webauthn_enabled;
        payload["preferredMfaMethod"] =
            normalize_mfa_preference(preferred_mfa_method);
      }
    }
    payload["credentials"] = crow::json::wvalue::list();
    int idx = 0;
    for (const auto &credential :
         ctx.get_user_webauthn_credentials(auth->userId)) {
      payload["credentials"][idx++] = webauthn::credential_to_json(credential);
    }
    return crow::response{payload};
  });

  // POST /api/auth/mfa-preference
  CROW_ROUTE(app, "/api/auth/mfa-preference")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object ||
            !json_fields_are_strings(body, {"method"}))
          return crow::response(400, "Invalid JSON body");

        const std::string method = body.has("method")
                                       ? std::string(body["method"].s())
                                       : std::string();
        const std::string normalized_method = normalize_mfa_preference(method);
        if (normalized_method != method && method != "ANY" &&
            method != "TOTP" && method != "WEBAUTHN") {
          return crow::response(400, "Invalid MFA preference");
        }

        bool totp_enabled = false;
        bool webauthn_enabled = false;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it == ctx.users.end())
            return crow::response(404, "User not found");
          totp_enabled = it->second.totpEnabled;
          webauthn_enabled = it->second.webauthnCredentialCount > 0;
        }
        if (normalized_method == "totp" && !totp_enabled) {
          return crow::response(400, "TOTP is not enabled for this account");
        }
        if (normalized_method == "webauthn" && !webauthn_enabled) {
          return crow::response(400,
                                "No passkey is registered for this account");
        }
        if (!ctx.update_user_mfa_preference(auth->userId, normalized_method)) {
          return crow::response(500, "Failed to save MFA preference");
        }

        crow::json::wvalue payload;
        payload["status"] = "ok";
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end()) {
            apply_auth_mfa_payload(payload, it->second);
          } else {
            payload["totpEnabled"] = totp_enabled;
            payload["webauthnEnabled"] = webauthn_enabled;
            payload["preferredMfaMethod"] = normalized_method;
          }
        }
        return crow::response{payload};
      });

  // POST /api/auth/webauthn/register/options
  CROW_ROUTE(app, "/api/auth/webauthn/register/options")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        auto body = crow::json::load(request.body);
        std::string label = body && body.has("label")
                                ? std::string(body["label"].s())
                                : std::string();

        const std::string rp_id =
            webauthn::expected_rp_id(request, ctx.webauthn_rp_id_override);
        const std::string origin =
            webauthn::expected_origin(request, ctx.webauthn_origin_override);
        if (!webauthn::is_valid_rp_id(rp_id) ||
            !webauthn::is_valid_origin(origin)) {
          return crow::response(
              400,
              "WebAuthn requires a valid domain. Configure "
              "ENDORIUMFORT_WEBAUTHN_RP_ID and ENDORIUMFORT_WEBAUTHN_ORIGIN "
              "(example: app.example.com / https://app.example.com), or use "
              "localhost in dev.");
        }

        auto challenge = ctx.create_webauthn_challenge(
            auth->userId, auth->user, "register", rp_id, origin);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["requestId"] = challenge.requestId;
        payload["publicKey"]["rp"]["name"] = "EndoriumFort";
        payload["publicKey"]["rp"]["id"] = challenge.rpId;
        payload["publicKey"]["user"]["id"] =
            webauthn::base64url_encode(std::to_string(auth->userId));
        payload["publicKey"]["user"]["name"] = auth->user;
        payload["publicKey"]["user"]["displayName"] = auth->user;
        payload["publicKey"]["challenge"] =
            webauthn::base64url_encode(challenge.challenge);
        payload["publicKey"]["timeout"] =
            ctx.webauthn_challenge_ttl_seconds * 1000;
        payload["publicKey"]["attestation"] = "none";
        payload["publicKey"]["userVerification"] = "preferred";
        payload["publicKey"]["authenticatorSelection"]["userVerification"] =
            "preferred";
        payload["publicKey"]["pubKeyCredParams"] = crow::json::wvalue::list();
        payload["publicKey"]["pubKeyCredParams"][0]["type"] = "public-key";
        payload["publicKey"]["pubKeyCredParams"][0]["alg"] = -7;
        payload["publicKey"]["pubKeyCredParams"][1]["type"] = "public-key";
        payload["publicKey"]["pubKeyCredParams"][1]["alg"] = -257;
        payload["publicKey"]["excludeCredentials"] = crow::json::wvalue::list();
        int index = 0;
        for (const auto &credential :
             ctx.get_user_webauthn_credentials(auth->userId)) {
          payload["publicKey"]["excludeCredentials"][index]["type"] =
              "public-key";
          payload["publicKey"]["excludeCredentials"][index]["id"] =
              credential.credentialId;
          ++index;
        }
        payload["labelHint"] = label;
        return crow::response{payload};
      });

  // POST /api/auth/webauthn/register/verify
  CROW_ROUTE(app, "/api/auth/webauthn/register/verify")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        auto body = crow::json::load(request.body);
        if (!body) return crow::response(400, "Invalid JSON body");

        const std::string request_id = body.has("requestId")
                                           ? std::string(body["requestId"].s())
                                           : std::string();
        const std::string credential_id =
            body.has("credentialId") ? std::string(body["credentialId"].s())
                                     : std::string();
        const std::string public_key = body.has("publicKey")
                                           ? std::string(body["publicKey"].s())
                                           : std::string();
        const std::string client_data_json =
            body.has("clientDataJSON") ? std::string(body["clientDataJSON"].s())
                                       : std::string();
        const std::string authenticator_data =
            body.has("authenticatorData")
                ? std::string(body["authenticatorData"].s())
                : std::string();
        const std::string label =
            body.has("label") ? std::string(body["label"].s()) : std::string();
        const int algorithm = body.has("algorithm") ? body["algorithm"].i() : 0;
        if (request_id.empty() || credential_id.empty() || public_key.empty() ||
            client_data_json.empty() || authenticator_data.empty()) {
          return crow::response(400, "Missing WebAuthn registration payload");
        }
        if (algorithm != -7 && algorithm != -257)
          return crow::response(
              400, "Only ES256 and RS256 passkeys are supported currently");

        const auto challenge = ctx.consume_webauthn_challenge(
            request_id, auth->userId, "register");
        const auto client_data = webauthn::parse_client_data(client_data_json);
        const auto parsed_auth_data =
            challenge ? webauthn::parse_authenticator_data(authenticator_data,
                                                           challenge->rpId)
                      : std::nullopt;
        if (!challenge || !client_data || !parsed_auth_data ||
            client_data->type != "webauthn.create" ||
            client_data->challenge !=
                webauthn::base64url_encode(challenge->challenge) ||
            client_data->origin != challenge->origin ||
            (parsed_auth_data->flags & 0x01) == 0) {
          // 400 (not 401): the session is valid — only the passkey attestation
          // failed. A 401 here would trip the frontend's global logout.
          return crow::response(400, "WebAuthn registration validation failed");
        }

        WebAuthnCredential credential;
        credential.id = ctx.next_webauthn_credential_id.fetch_add(1);
        credential.userId = auth->userId;
        credential.credentialId = credential_id;
        credential.publicKeySpki = public_key;
        credential.signCount = static_cast<int>(parsed_auth_data->signCount);
        credential.label = label.empty() ? "Security key" : label;
        credential.transportsCsv =
            body.has("transports")
                ? webauthn::transports_to_csv(body["transports"])
                : "";
        credential.createdAt = now_utc();

        if (!ctx.insert_webauthn_credential(credential))
          return crow::response(409, "This passkey is already registered");

        bool password_required = false;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end()) {
            password_required = it->second.bootstrapPasswordChangeRequired;
          }
        }
        ctx.update_user_bootstrap_flags(auth->userId, password_required, false);

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "user.webauthn.register";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = build_webauthn_audit_payload(credential);
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["message"] = "Passkey registered successfully";
        payload["credential"] = webauthn::credential_to_json(credential);
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(auth->userId);
          if (it != ctx.users.end()) {
            apply_auth_mfa_payload(payload, it->second);
          }
        }
        return crow::response{payload};
      });

  // DELETE /api/auth/webauthn/credentials/<int>
  CROW_ROUTE(app, "/api/auth/webauthn/credentials/<int>")
      .methods(crow::HTTPMethod::Delete)([&ctx](const crow::request &request,
                                                int credential_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        auto credentials = ctx.get_user_webauthn_credentials(auth->userId);
        auto it = std::find_if(credentials.begin(), credentials.end(),
                               [credential_id](const WebAuthnCredential &item) {
                                 return item.id == credential_id;
                               });
        if (it == credentials.end())
          return crow::response(404, "Passkey not found");

        bool totp_enabled = false;
        std::string role;
        UserAccount current_user;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto user_it = ctx.users.find(auth->userId);
          if (user_it == ctx.users.end())
            return crow::response(404, "User not found");
          current_user = user_it->second;
          totp_enabled = user_it->second.totpEnabled;
          role = user_it->second.role;
        }
        if (normalize_user_role(role) == "admin" &&
            !admin_can_remove_webauthn_credential(
                current_user, static_cast<int>(credentials.size()) - 1)) {
          return crow::response(
              403, "Admin accounts must keep at least one MFA method enabled");
        }
        if (!ctx.delete_webauthn_credential(credential_id))
          return crow::response(500, "Failed to remove passkey");

        const bool has_webauthn = ctx.user_has_webauthn(auth->userId);
        if (!totp_enabled) {
          ctx.update_user_bootstrap_flags(auth->userId, false, !has_webauthn);
        }
        bool prefer_webauthn = false;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto user_it = ctx.users.find(auth->userId);
          prefer_webauthn = user_it != ctx.users.end() &&
                            user_it->second.preferredMfaMethod == "webauthn" &&
                            !has_webauthn;
        }
        if (prefer_webauthn) {
          ctx.update_user_mfa_preference(auth->userId,
                                         totp_enabled ? "totp" : "any");
        }

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "user.webauthn.delete";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = build_webauthn_audit_payload(*it);
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["message"] = "Passkey removed";
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto user_it = ctx.users.find(auth->userId);
          if (user_it != ctx.users.end()) {
            apply_auth_mfa_payload(payload, user_it->second);
          }
        }
        payload["credentials"] = crow::json::wvalue::list();
        int idx = 0;
        for (const auto &credential :
             ctx.get_user_webauthn_credentials(auth->userId)) {
          payload["credentials"][idx++] =
              webauthn::credential_to_json(credential);
        }
        return crow::response{payload};
      });
}
