// ─── EndoriumFort — API routes: User administration and per-user resource /
// access-profile assignment ─── Split out of the former routes.cc without any
// logic change; shared includes and cross-file helpers live in
// routes_internal.h.

#include "routes_internal.h"

namespace {
std::vector<int> query_user_access_profile_ids(AppContext &ctx, int user_id) {
  std::vector<int> ids;
  if (!ctx.sqlite.is_open() || user_id <= 0) return ids;
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt = ctx.sqlite.prepare(
      "SELECT profile_id FROM user_access_profiles WHERE user_id=?1 "
      "ORDER BY profile_id ASC");
  if (!stmt) return ids;
  stmt.bind_int(1, user_id);
  while (stmt.step()) ids.push_back(stmt.column_int(0));
  return ids;
}

bool assign_access_profile_to_user(AppContext &ctx, int user_id,
                                   int profile_id) {
  if (!ctx.sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt = ctx.sqlite.prepare(
      "INSERT INTO user_access_profiles (user_id, profile_id, created_at) "
      "VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING");
  if (!stmt) return false;
  stmt.bind_int(1, user_id);
  stmt.bind_int(2, profile_id);
  stmt.bind_text(3, now_utc());
  return stmt.execute();
}

bool revoke_access_profile_from_user(AppContext &ctx, int user_id,
                                     int profile_id) {
  if (!ctx.sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt = ctx.sqlite.prepare(
      "DELETE FROM user_access_profiles WHERE user_id=?1 AND profile_id=?2");
  if (!stmt) return false;
  stmt.bind_int(1, user_id);
  stmt.bind_int(2, profile_id);
  return stmt.execute();
}
}  // namespace

// ══════════════════════════════════════════════════════════════════════
//  Users
// ══════════════════════════════════════════════════════════════════════

namespace {
// Number of admin accounts that can sign in (service accounts cannot, so they
// are no way back into the console); the caller holds ctx.user_mutex.
int count_admins_locked(const AppContext &ctx) {
  return static_cast<int>(
      std::count_if(ctx.users.begin(), ctx.users.end(), [](const auto &entry) {
        return entry.second.role == "admin" && !entry.second.serviceAccount;
      }));
}
}  // namespace

void register_user_routes(CrowApp &app, AppContext &ctx) {
  // GET /api/users
  CROW_ROUTE(app, "/api/users")
      .methods(crow::HTTPMethod::Get)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "users.read"))
          return crow::response(403, "Forbidden");

        std::vector<UserAccount> snapshot;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          snapshot.reserve(ctx.users.size());
          for (const auto &entry : ctx.users) snapshot.push_back(entry.second);
        }
        std::sort(snapshot.begin(), snapshot.end(),
                  [](const UserAccount &a, const UserAccount &b) {
                    return a.id < b.id;
                  });
        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["items"] = crow::json::wvalue::list();
        for (size_t i = 0; i < snapshot.size(); ++i)
          payload["items"][static_cast<int>(i)] = user_to_json(snapshot[i]);
        return scim_json_response(payload);
      });

  // POST /api/users
  CROW_ROUTE(app, "/api/users")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "users.manage"))
          return crow::response(403, "Forbidden");
        auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object)
          return crow::response(400, "Invalid JSON body");
        if (!json_fields_are_strings(body, {"username", "password", "role"}) ||
            !json_fields_are_bools(body,
                                   {"forcePasswordRotation", "serviceAccount"}))
          return crow::response(400, "Invalid field type");

        const bool service_account =
            body.has("serviceAccount") && body["serviceAccount"].b();
        std::string username = trim_copy(body["username"].s());
        // A service account never signs in: it gets an unguessable password
        // nobody knows, and the login route refuses it anyway.
        std::string password =
            service_account
                ? ctx.generate_token()
                : (body.has("password") ? std::string(body["password"].s())
                                        : std::string());
        std::string role = body["role"].s();
        bool force_password_rotation =
            !service_account && (body.has("forcePasswordRotation")
                                     ? body["forcePasswordRotation"].b()
                                     : normalize_user_role(role) == "admin");
        if (username.empty() || password.empty() || role.empty())
          return crow::response(400, "Missing username, password, or role");
        // Control characters forge lines in the audit trail and logs.
        if (username.size() > 128 ||
            std::any_of(username.begin(), username.end(),
                        [](unsigned char c) { return c < 0x20 || c == 0x7f; }))
          return crow::response(400, "Invalid username");
        if (!is_allowed_user_role(role, assignable_user_roles()))
          return crow::response(400, "Invalid role");

        // Validate password policy
        auto policy = crypto::validate_password(password);
        if (!service_account && !policy.valid)
          return crow::response(400, policy.message);

        UserAccount user;
        user.serviceAccount = service_account;
        user.username = username;
        user.password = crypto::hash_password(password);
        user.role = normalize_user_role(role);
        user.createdAt = now_utc();
        user.updatedAt = user.createdAt;
        user.bootstrapPasswordChangeRequired = force_password_rotation;
        user.bootstrapMfaRequired = user.role == "admin" && !service_account;

        {
          // Check and claim the name under one lock: two concurrent requests
          // must not both pass the check and both land in memory.
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          // Case-insensitive, so "Admin" cannot pose as "admin" in the
          // UI/audit.
          const std::string wanted = to_lower(username);
          for (const auto &entry : ctx.users) {
            if (to_lower(entry.second.username) == wanted)
              return crow::response(409, "User already exists");
          }
          user.id = ctx.next_user_id.fetch_add(1);
          ctx.users[user.id] = user;
        }
        if (!ctx.insert_user(user)) {
          // Not persisted: it must not stay able to sign in until the restart.
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          ctx.users.erase(user.id);
          return crow::response(500, "Failed to persist user");
        }

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "user.create";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = build_user_payload_json(user);
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload = user_to_json(user);
        return scim_json_response(payload);
      });

  // PUT /api/users/<int>
  CROW_ROUTE(app, "/api/users/<int>")
      .methods(crow::HTTPMethod::Put)([&ctx](const crow::request &request,
                                             int user_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "users.manage"))
          return crow::response(403, "Forbidden");
        auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object)
          return crow::response(400, "Invalid JSON body");
        if (!json_fields_are_strings(body, {"password", "role"}) ||
            !json_fields_are_bools(body, {"forcePasswordRotation"}))
          return crow::response(400, "Invalid field type");

        std::string password =
            body.has("password") ? std::string(body["password"].s()) : "";
        std::string role = body["role"].s();
        std::string normalized_role = normalize_user_role(role);
        bool service_account = false;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(user_id);
          service_account = it != ctx.users.end() && it->second.serviceAccount;
        }
        bool force_password_rotation =
            !service_account && (body.has("forcePasswordRotation")
                                     ? body["forcePasswordRotation"].b()
                                     : normalized_role == "admin");
        // A service account has no password to reset: only its role changes.
        if ((password.empty() && !service_account) || role.empty())
          return crow::response(400, "Missing password or role");
        if (!is_allowed_user_role(role, assignable_user_roles()))
          return crow::response(400, "Invalid role");

        // Validate password policy
        if (!service_account) {
          auto policy = crypto::validate_password(password);
          if (!policy.valid) return crow::response(400, policy.message);
        }

        UserAccount user;
        {
          std::lock_guard<std::mutex> lock(ctx.user_mutex);
          auto it = ctx.users.find(user_id);
          if (it == ctx.users.end())
            return crow::response(404, "User not found");
          user = it->second;
          if (user.role == "admin" && !user.serviceAccount &&
              normalized_role != "admin" && count_admins_locked(ctx) <= 1)
            return crow::response(409, "Cannot demote the last admin");
          if (!user.serviceAccount)
            user.password = crypto::hash_password(password);
          user.role = normalized_role;
          user.updatedAt = now_utc();
          user.bootstrapPasswordChangeRequired = force_password_rotation;
          user.bootstrapMfaRequired =
              user.role == "admin" && !user.serviceAccount &&
              !user.totpEnabled && user.webauthnCredentialCount == 0;
          it->second = user;
        }
        if (!ctx.update_user_db(user))
          return crow::response(500, "Failed to persist user");
        // The password was reset: sessions opened with the old one end,
        // except the caller's own when editing themselves.
        if (user_id == auth->userId)
          ctx.invalidate_user_tokens_except(user_id, auth->token);
        else
          ctx.invalidate_user_tokens(user_id);

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "user.update";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        event.payloadJson = build_user_payload_json(user);
        event.payloadIsJson = true;
        ctx.append_audit(event);

        crow::json::wvalue payload = user_to_json(user);
        return crow::response{payload};
      });

  // DELETE /api/users/<int>
  CROW_ROUTE(app, "/api/users/<int>")
      .methods(crow::HTTPMethod::Delete)(
          [&ctx](const crow::request &request, int user_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "users.manage"))
              return crow::response(403, "Forbidden");

            UserAccount user;
            {
              std::lock_guard<std::mutex> lock(ctx.user_mutex);
              auto it = ctx.users.find(user_id);
              if (it == ctx.users.end())
                return crow::response(404, "User not found");
              user = it->second;
              if (user_id == auth->userId)
                return crow::response(409, "Cannot delete your own account");
              if (user.role == "admin" && !user.serviceAccount &&
                  count_admins_locked(ctx) <= 1)
                return crow::response(409, "Cannot delete the last admin");
              ctx.users.erase(it);
            }
            if (!ctx.delete_user_db(user_id))
              return crow::response(500, "Failed to delete user");
            ctx.invalidate_user_tokens(user_id);

            AuditEvent event;
            event.id = ctx.next_audit_id.fetch_add(1);
            event.type = "user.delete";
            event.actor = auth->user;
            event.role = auth->role;
            event.createdAt = now_utc();
            event.payloadJson = build_user_payload_json(user);
            event.payloadIsJson = true;
            ctx.append_audit(event);

            crow::json::wvalue payload;
            payload["status"] = "deleted";
            payload["id"] = user_id;
            return crow::response{payload};
          });

  // GET /api/users/<int>/resources
  CROW_ROUTE(app, "/api/users/<int>/resources")
      .methods(crow::HTTPMethod::Get)(
          [&ctx](const crow::request &request, int user_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "resources.assign"))
              return crow::response(403, "Forbidden");

            auto allowed_ids = ctx.get_resource_permissions(user_id);
            crow::json::wvalue payload;
            payload["status"] = "ok";
            payload["userId"] = user_id;
            payload["resourceIds"] = crow::json::wvalue::list();
            for (size_t i = 0; i < allowed_ids.size(); ++i)
              payload["resourceIds"][static_cast<int>(i)] = allowed_ids[i];
            return crow::response{payload};
          });

  // POST /api/users/<int>/resources/<int>
  CROW_ROUTE(app, "/api/users/<int>/resources/<int>")
      .methods(crow::HTTPMethod::Post)(
          [&ctx](const crow::request &request, int user_id, int resource_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "resources.assign"))
              return crow::response(403, "Forbidden");
            // A grant for an id that does not exist yet would silently apply
            // to whichever account or resource is created with it later.
            {
              std::lock_guard<std::mutex> lock(ctx.user_mutex);
              if (!ctx.users.count(user_id))
                return crow::response(404, "User not found");
            }
            {
              std::lock_guard<std::mutex> lock(ctx.resource_mutex);
              if (!ctx.resources.count(resource_id))
                return crow::response(404, "Resource not found");
            }
            if (!ctx.grant_resource_permission(user_id, resource_id))
              return crow::response(500, "Failed to grant permission");

            crow::json::wvalue payload;
            payload["status"] = "ok";
            payload["message"] = "Permission granted";
            payload["userId"] = user_id;
            payload["resourceId"] = resource_id;
            return crow::response{payload};
          });

  // DELETE /api/users/<int>/resources/<int>
  CROW_ROUTE(app, "/api/users/<int>/resources/<int>")
      .methods(crow::HTTPMethod::Delete)(
          [&ctx](const crow::request &request, int user_id, int resource_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "resources.assign"))
              return crow::response(403, "Forbidden");
            if (!ctx.revoke_resource_permission(user_id, resource_id))
              return crow::response(500, "Failed to revoke permission");

            crow::json::wvalue payload;
            payload["status"] = "ok";
            payload["message"] = "Permission revoked";
            payload["userId"] = user_id;
            payload["resourceId"] = resource_id;
            return crow::response{payload};
          });

  // GET /api/users/<int>/access-profiles
  CROW_ROUTE(app, "/api/users/<int>/access-profiles")
      .methods(crow::HTTPMethod::Get)([&ctx](const crow::request &request,
                                             int user_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "resources.assign"))
          return crow::response(403, "Forbidden");

        const auto profile_ids = query_user_access_profile_ids(ctx, user_id);
        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["userId"] = user_id;
        payload["profileIds"] = crow::json::wvalue::list();
        for (size_t i = 0; i < profile_ids.size(); ++i) {
          payload["profileIds"][static_cast<int>(i)] = profile_ids[i];
        }
        return crow::response{payload};
      });

  // POST /api/users/<int>/access-profiles/<int>
  CROW_ROUTE(app, "/api/users/<int>/access-profiles/<int>")
      .methods(crow::HTTPMethod::Post)(
          [&ctx](const crow::request &request, int user_id, int profile_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "resources.assign"))
              return crow::response(403, "Forbidden");
            const auto profiles = query_access_profiles(ctx);
            if (std::none_of(profiles.begin(), profiles.end(),
                             [&](const AccessProfile &item) {
                               return item.id == profile_id;
                             })) {
              return crow::response(404, "Access profile not found");
            }
            {
              std::lock_guard<std::mutex> lock(ctx.user_mutex);
              if (!ctx.users.count(user_id))
                return crow::response(404, "User not found");
            }
            if (!assign_access_profile_to_user(ctx, user_id, profile_id))
              return crow::response(500, "Failed to assign access profile");

            crow::json::wvalue payload;
            payload["status"] = "ok";
            payload["userId"] = user_id;
            payload["profileId"] = profile_id;
            return crow::response{payload};
          });

  // DELETE /api/users/<int>/access-profiles/<int>
  CROW_ROUTE(app, "/api/users/<int>/access-profiles/<int>")
      .methods(crow::HTTPMethod::Delete)(
          [&ctx](const crow::request &request, int user_id, int profile_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "resources.assign"))
              return crow::response(403, "Forbidden");
            if (!revoke_access_profile_from_user(ctx, user_id, profile_id))
              return crow::response(500, "Failed to revoke access profile");

            crow::json::wvalue payload;
            payload["status"] = "ok";
            payload["userId"] = user_id;
            payload["profileId"] = profile_id;
            return crow::response{payload};
          });
}
