// ─── EndoriumFort — API routes: Dashboard stats, resource credential retrieval
// and ephemeral credential leases ─── Split out of the former routes.cc without
// any logic change; shared includes and cross-file helpers live in
// routes_internal.h.

#include "routes_internal.h"

namespace {
// kApprovedAccessTtlSeconds moved to route_common.h (shared with pro/).
constexpr int64_t kEphemeralLeaseTtlSeconds = 120;
}  // namespace

// ══════════════════════════════════════════════════════════════════════
//  Session Recordings
// ══════════════════════════════════════════════════════════════════════

// register_recording_routes moved to pro/recording.cc (premium / EE only).

// ══════════════════════════════════════════════════════════════════════
//  Stats / Dashboard
// ══════════════════════════════════════════════════════════════════════

void register_stats_routes(CrowApp &app, AppContext &ctx) {
  // GET /api/stats — Dashboard statistics
  CROW_ROUTE(app, "/api/stats")([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    if (!has_permission(ctx, *auth, "stats.read"))
      return crow::response(403, "Forbidden");

    int total_sessions = 0, active_sessions = 0, terminated_sessions = 0;
    {
      std::lock_guard<std::mutex> lock(ctx.session_mutex);
      total_sessions = static_cast<int>(ctx.sessions.size());
      for (const auto &entry : ctx.sessions) {
        if (entry.second.status == "active")
          ++active_sessions;
        else
          ++terminated_sessions;
      }
    }

    int total_resources = 0, ssh_resources = 0, http_resources = 0,
        rdp_resources = 0, vnc_resources = 0;
    {
      std::lock_guard<std::mutex> lock(ctx.resource_mutex);
      total_resources = static_cast<int>(ctx.resources.size());
      for (const auto &entry : ctx.resources) {
        if (entry.second.protocol == "ssh")
          ++ssh_resources;
        else if (entry.second.protocol == "http" ||
                 entry.second.protocol == "https")
          ++http_resources;
        else if (entry.second.protocol == "rdp")
          ++rdp_resources;
        else if (entry.second.protocol == "vnc")
          ++vnc_resources;
      }
    }

    int total_users = 0, admin_users = 0, admins_without_mfa = 0,
        admins_pending_bootstrap = 0;
    {
      std::lock_guard<std::mutex> lock(ctx.user_mutex);
      total_users = static_cast<int>(ctx.users.size());
      for (const auto &entry : ctx.users) {
        if (!is_user_role(entry.second.role, "admin")) continue;
        ++admin_users;
        if (!user_has_any_mfa_enabled(entry.second)) ++admins_without_mfa;
        if (entry.second.bootstrapPasswordChangeRequired ||
            entry.second.bootstrapMfaRequired) {
          ++admins_pending_bootstrap;
        }
      }
    }

    int total_recordings = 0;
    {
      std::lock_guard<std::mutex> lock(ctx.recording_mutex);
      total_recordings = static_cast<int>(ctx.recordings.size());
    }

    int total_audit = 0;
    {
      std::lock_guard<std::mutex> lock(ctx.audit_mutex);
      total_audit = static_cast<int>(ctx.audit_events.size());
    }

    int active_tokens = 0;
    {
      std::lock_guard<std::mutex> lock(ctx.auth_mutex);
      active_tokens = static_cast<int>(ctx.auth_sessions.size());
    }

    const std::string effective_rp_id =
        webauthn::expected_rp_id(request, ctx.webauthn_rp_id_override);
    const std::string effective_origin =
        webauthn::expected_origin(request, ctx.webauthn_origin_override);
    const bool rp_id_valid = webauthn::is_valid_rp_id(effective_rp_id);
    const bool origin_valid = webauthn::is_valid_origin(effective_origin);

    crow::json::wvalue payload;
    payload["status"] = "ok";
    payload["sessions"]["total"] = total_sessions;
    payload["sessions"]["active"] = active_sessions;
    payload["sessions"]["terminated"] = terminated_sessions;
    payload["resources"]["total"] = total_resources;
    payload["resources"]["ssh"] = ssh_resources;
    payload["resources"]["http"] = http_resources;
    payload["resources"]["rdp"] = rdp_resources;
    payload["resources"]["vnc"] = vnc_resources;
    payload["users"]["total"] = total_users;
    payload["users"]["admins"] = admin_users;
    payload["users"]["adminsWithoutMfa"] = admins_without_mfa;
    payload["users"]["adminsPendingBootstrap"] = admins_pending_bootstrap;
    payload["recordings"]["total"] = total_recordings;
    payload["audit"]["total"] = total_audit;
    payload["auth"]["activeTokens"] = active_tokens;
    payload["auth"]["runtime"]["port"] = ctx.listen_port;
    payload["auth"]["runtime"]["tokenTtlSeconds"] = ctx.token_ttl_seconds;
    payload["auth"]["runtime"]["webauthnChallengeTtlSeconds"] =
        ctx.webauthn_challenge_ttl_seconds;
    payload["auth"]["runtime"]["webauthnRpIdOverrideConfigured"] =
        !ctx.webauthn_rp_id_override.empty();
    payload["auth"]["runtime"]["webauthnOriginOverrideConfigured"] =
        !ctx.webauthn_origin_override.empty();
    payload["auth"]["webauthn"]["rpId"] = effective_rp_id;
    payload["auth"]["webauthn"]["origin"] = effective_origin;
    payload["auth"]["webauthn"]["rpIdValid"] = rp_id_valid;
    payload["auth"]["webauthn"]["originValid"] = origin_valid;
    payload["auth"]["webauthn"]["configured"] = rp_id_valid && origin_valid;
    payload["relay"]["runtime"]["enrollmentEnabled"] =
        !ctx.relay_enroll_secret.empty();
    payload["relay"]["runtime"]["certificateRequired"] =
        ctx.relay_certificate_required;
    payload["relay"]["runtime"]["certificateTtlSeconds"] =
        ctx.relay_certificate_ttl_seconds;
    payload["relay"]["runtime"]["enrollmentTokenTtlSeconds"] =
        ctx.relay_enrollment_token_ttl_seconds;
    payload["relay"]["runtime"]["tokenTtlSeconds"] =
        ctx.relay_token_ttl_seconds;
    payload["relay"]["runtime"]["heartbeatStaleSeconds"] =
        ctx.relay_heartbeat_stale_seconds;
    return crow::response{payload};
  });

  // GET /api/resources/<int>/credentials — Fetch stored SSH creds for
  // auto-inject
  CROW_ROUTE(app, "/api/resources/<int>/credentials")(
      [&ctx](const crow::request &request, int resource_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_any_permission(ctx, *auth,
                                {"credentials.ephemeral.consume",
                                 "credentials.ephemeral.issue"}))
          return crow::response(403, "Forbidden");

        // Permission check
        std::vector<int> allowed_ids;
        if (has_permission(ctx, *auth, "resources.manage")) {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          for (const auto &r : ctx.resources) allowed_ids.push_back(r.first);
        } else {
          allowed_ids = ctx.get_resource_permissions(auth->userId);
        }
        bool has_perm = false;
        for (int id : allowed_ids)
          if (id == resource_id) {
            has_perm = true;
            break;
          }
        if (!has_perm) return crow::response(403, "No access to this resource");

        Resource target_resource;
        {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          auto it = ctx.resources.find(resource_id);
          if (it == ctx.resources.end())
            return crow::response(404, "Resource not found");
          target_resource = it->second;
        }

        // Audit the credential access
        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "credential.access";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = "{\"resourceId\":" + std::to_string(resource_id) +
                            ",\"resourceName\":\"" +
                            json_escape(target_resource.name) + "\"}";
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["resourceId"] = resource_id;
        payload["sshUsername"] = target_resource.sshUsername;
        payload["sshPassword"] = target_resource.sshPassword;
        payload["hasCredentials"] = !target_resource.sshPassword.empty();
        return crow::response{payload};
      });

  // POST /api/resources/<int>/ephemeral-credentials — issue one-time lease
  CROW_ROUTE(app, "/api/resources/<int>/ephemeral-credentials")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request,
                                              int resource_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "credentials.ephemeral.issue")) {
          return crow::response(403, "Forbidden");
        }

        if (!has_permission(ctx, *auth, "resources.manage")) {
          auto allowed_ids = ctx.get_resource_permissions(auth->userId);
          if (std::find(allowed_ids.begin(), allowed_ids.end(), resource_id) ==
              allowed_ids.end()) {
            return crow::response(403, "No access to this resource");
          }
        }

        Resource target_resource;
        {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          auto it = ctx.resources.find(resource_id);
          if (it == ctx.resources.end()) {
            return crow::response(404, "Resource not found");
          }
          target_resource = it->second;
        }

        if (to_lower(target_resource.protocol) != "ssh") {
          return crow::response(
              400,
              "Ephemeral credential lease is only available for SSH resources");
        }
        if (target_resource.sshUsername.empty() ||
            target_resource.sshPassword.empty()) {
          return crow::response(
              400, "Resource has no vaulted SSH credentials to lease");
        }

        const int64_t now_epoch = now_epoch_seconds();
        EphemeralCredentialLease lease;
        lease.id = ctx.next_ephemeral_credential_id.fetch_add(1);
        lease.resourceId = resource_id;
        lease.requester = auth->user;
        lease.username = target_resource.sshUsername;
        lease.status = "issued";
        lease.issuedAt = now_utc();
        const auto lease_expires_at =
            checked_epoch_seconds_after(now_epoch, kEphemeralLeaseTtlSeconds);
        if (!lease_expires_at) {
          return crow::response(500, "Invalid ephemeral lease TTL");
        }
        lease.expiresAt = utc_from_epoch_seconds(*lease_expires_at);

        {
          std::lock_guard<std::mutex> lock(ctx.ephemeral_credential_mutex);
          ctx.ephemeral_credentials[lease.id] = lease;
        }
        if (!ctx.insert_ephemeral_credential(lease)) {
          return crow::response(500, "Failed to persist lease");
        }

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "credential.ephemeral.issue";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = "{\"leaseId\":" + std::to_string(lease.id) +
                            ",\"resourceId\":" + std::to_string(resource_id) +
                            ",\"expiresAt\":\"" + json_escape(lease.expiresAt) +
                            "\"}";
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["leaseId"] = lease.id;
        payload["resourceId"] = resource_id;
        payload["username"] = lease.username;
        payload["expiresAt"] = lease.expiresAt;
        payload["ttlSeconds"] = static_cast<int>(kEphemeralLeaseTtlSeconds);
        return crow::response{payload};
      });

  // POST /api/ephemeral-credentials/<int>/consume — one-time secret reveal
  CROW_ROUTE(app, "/api/ephemeral-credentials/<int>/consume")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request,
                                              int lease_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "credentials.ephemeral.consume")) {
          return crow::response(403, "Forbidden");
        }

        EphemeralCredentialLease lease;
        {
          std::lock_guard<std::mutex> lock(ctx.ephemeral_credential_mutex);
          auto it = ctx.ephemeral_credentials.find(lease_id);
          if (it == ctx.ephemeral_credentials.end()) {
            return crow::response(404, "Lease not found");
          }
          lease = it->second;
        }

        if (!has_permission(ctx, *auth, "resources.manage") &&
            lease.requester != auth->user) {
          return crow::response(403, "Lease requester mismatch");
        }
        if (lease.status != "issued") {
          return crow::response(403, "Lease is not consumable");
        }

        const int64_t now_epoch = now_epoch_seconds();
        const auto expiry_epoch = parse_utc_epoch_seconds(lease.expiresAt);
        if (expiry_epoch && now_epoch > *expiry_epoch) {
          lease.status = "expired";
          {
            std::lock_guard<std::mutex> lock(ctx.ephemeral_credential_mutex);
            auto it = ctx.ephemeral_credentials.find(lease_id);
            if (it != ctx.ephemeral_credentials.end()) it->second = lease;
          }
          ctx.update_ephemeral_credential(lease);
          return crow::response(403, "Lease has expired");
        }

        Resource target_resource;
        {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          auto it = ctx.resources.find(lease.resourceId);
          if (it == ctx.resources.end()) {
            return crow::response(404, "Resource not found");
          }
          target_resource = it->second;
        }

        if (target_resource.sshUsername.empty() ||
            target_resource.sshPassword.empty()) {
          return crow::response(
              400, "Resource has no vaulted SSH credentials to consume");
        }

        lease.status = "consumed";
        lease.usedAt = now_utc();
        {
          std::lock_guard<std::mutex> lock(ctx.ephemeral_credential_mutex);
          auto it = ctx.ephemeral_credentials.find(lease_id);
          if (it != ctx.ephemeral_credentials.end()) it->second = lease;
        }
        if (!ctx.update_ephemeral_credential(lease)) {
          return crow::response(500, "Failed to persist lease state");
        }

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "credential.ephemeral.consume";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson =
            "{\"leaseId\":" + std::to_string(lease.id) +
            ",\"resourceId\":" + std::to_string(lease.resourceId) + "}";
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["leaseId"] = lease.id;
        payload["resourceId"] = lease.resourceId;
        payload["sshUsername"] = target_resource.sshUsername;
        payload["sshPassword"] = target_resource.sshPassword;
        payload["expiresAt"] = lease.expiresAt;
        return crow::response{payload};
      });
}
