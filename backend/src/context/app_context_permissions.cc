// ─── EndoriumFort — AppContext: resource permissions and effective permissions
// ─── Split out of the former app_context.cc without any logic change; the
// shared include set lives in context_internal.h.

#include "context_internal.h"

// ── Permissions ─────────────────────────────────────────────────────────

std::vector<int> AppContext::get_resource_permissions(int user_id) {
  std::unordered_set<int> unique_ids;
  std::vector<AccessProfile> assigned_profiles;
  if (!sqlite.is_open()) return {};
  {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    auto direct = sqlite.prepare(
        "SELECT resource_id FROM user_resource_permissions WHERE user_id = ?1");
    if (!direct) {
      std::cerr << "SQLite perm select failed: " << sqlite.last_error() << '\n';
      return {};
    }
    direct.bind_int(1, user_id);
    while (direct.step()) unique_ids.insert(direct.column_int(0));

    auto profiles = sqlite.prepare(
        "SELECT p.id, p.name, p.description, p.resource_tags_csv, "
        "p.resource_ids_csv, p.policy_id, p.created_at, p.updated_at "
        "FROM access_profiles p "
        "INNER JOIN user_access_profiles up ON up.profile_id = p.id "
        "WHERE up.user_id = ?1");
    if (profiles) {
      profiles.bind_int(1, user_id);
      while (profiles.step()) {
        AccessProfile profile;
        profile.id = profiles.column_int(0);
        profiles.column_text_into(1, profile.name);
        profiles.column_text_into(2, profile.description);
        profiles.column_text_into(3, profile.resourceTagsCsv);
        profiles.column_text_into(4, profile.resourceIdsCsv);
        profile.policyId = profiles.column_int(5);
        profiles.column_text_into(6, profile.createdAt);
        profiles.column_text_into(7, profile.updatedAt);
        assigned_profiles.push_back(profile);
      }
    }
  }

  for (const auto &profile : assigned_profiles) {
    for (const auto &token : split_csv_compact(profile.resourceIdsCsv)) {
      try {
        const int id = std::stoi(token);
        if (id > 0) unique_ids.insert(id);
      } catch (...) {
      }
    }
  }

  if (!assigned_profiles.empty()) {
    std::lock_guard<std::mutex> lock(resource_mutex);
    for (const auto &profile : assigned_profiles) {
      if (profile.resourceTagsCsv.empty()) continue;
      for (const auto &entry : resources) {
        if (csv_intersects(profile.resourceTagsCsv, entry.second.tagsCsv)) {
          unique_ids.insert(entry.first);
        }
      }
    }
  }

  std::vector<int> ids(unique_ids.begin(), unique_ids.end());
  std::sort(ids.begin(), ids.end());
  return ids;
}

std::vector<int> AppContext::get_resource_assignees(int resource_id) {
  std::vector<int> ids;
  if (!sqlite.is_open()) return ids;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "SELECT user_id FROM user_resource_permissions WHERE resource_id = ?1 "
      "ORDER BY user_id");
  if (!stmt) {
    std::cerr << "SQLite assignee select failed: " << sqlite.last_error()
              << '\n';
    return ids;
  }
  stmt.bind_int(1, resource_id);
  while (stmt.step()) ids.push_back(stmt.column_int(0));
  return ids;
}

bool AppContext::grant_resource_permission(int user_id, int resource_id) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "INSERT INTO user_resource_permissions "
      "(user_id, resource_id, created_at) VALUES (?1, ?2, ?3) "
      "ON CONFLICT DO NOTHING");
  if (!stmt) {
    std::cerr << "SQLite perm insert failed: " << sqlite.last_error() << '\n';
    return false;
  }
  stmt.bind_int(1, user_id);
  stmt.bind_int(2, resource_id);
  stmt.bind_text(3, now_utc());
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite perm insert failed: " << sqlite.last_error() << '\n';
  return ok;
}

bool AppContext::revoke_resource_permission(int user_id, int resource_id) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "DELETE FROM user_resource_permissions WHERE user_id=?1 AND "
      "resource_id=?2");
  if (!stmt) {
    std::cerr << "SQLite perm delete failed: " << sqlite.last_error() << '\n';
    return false;
  }
  stmt.bind_int(1, user_id);
  stmt.bind_int(2, resource_id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite perm delete failed: " << sqlite.last_error() << '\n';
  return ok;
}

std::unordered_set<std::string> AppContext::get_effective_permissions(
    int user_id, const std::string &role) {
  (void)user_id;
  // Access decisions now follow a simpler role-policy model:
  // global capabilities come from the role, while concrete access scope is
  // enforced through per-resource assignments and resource-level controls.
  return default_permissions_for_role(role);
}

bool AppContext::has_permission(int user_id, const std::string &role,
                                const std::string &permission) {
  if (!is_known_permission(permission)) return false;
  const auto effective = get_effective_permissions(user_id, role);
  return permissions_contain(effective, permission);
}

bool AppContext::has_permission(const AuthSession &auth,
                                const std::string &permission) {
  if (auth.apiTokenId > 0 &&
      !api_tokens::scope_allows(auth.apiScopes, permission))
    return false;
  return has_permission(auth.userId, auth.role, permission);
}
