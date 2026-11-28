// ─── EndoriumFort — AppContext: user CRUD and password management ───
// Split out of the former app_context.cc without any logic change; the
// shared include set lives in context_internal.h.

#include "context_internal.h"

// ── User CRUD ───────────────────────────────────────────────────────────

void AppContext::load_users_from_db() {
  if (!sqlite.is_open()) return;
  std::lock_guard<std::mutex> db_lock(sqlite.mutex);
  const char *sql =
      "SELECT id, username, password, role, created_at, updated_at, "
      "bootstrap_password_change_required, bootstrap_mfa_required, "
      "totp_enabled, totp_secret, preferred_mfa_method, service_account FROM "
      "users";
  auto stmt = sqlite.prepare(sql);
  if (!stmt) {
    std::cerr << "SQLite user select failed: " << sqlite.last_error() << '\n';
    return;
  }
  int max_id = 0;
  {
    std::lock_guard<std::mutex> lock(user_mutex);
    while (stmt.step()) {
      UserAccount u;
      u.id = stmt.column_int(0);
      u.username = stmt.column_text(1);
      u.password = stmt.column_text(2);
      u.role = stmt.column_text(3);
      u.createdAt = stmt.column_text(4);
      u.updatedAt = stmt.column_text(5);
      u.bootstrapPasswordChangeRequired = stmt.column_int(6) != 0;
      u.bootstrapMfaRequired = stmt.column_int(7) != 0;
      u.totpEnabled = stmt.column_int(8) != 0;
      stmt.column_text_into(9, u.totpSecret);
      stmt.column_text_into(10, u.preferredMfaMethod);
      u.serviceAccount = stmt.column_int(11) != 0;
      users[u.id] = u;
      if (u.id > max_id) max_id = u.id;
    }
  }
  if (max_id > 0) next_user_id.store(max_id + 1);
}

bool AppContext::insert_user(const UserAccount &u) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "INSERT INTO users (id, username, password, role, created_at, "
      "updated_at, bootstrap_password_change_required, "
      "bootstrap_mfa_required, totp_enabled, totp_secret, "
      "preferred_mfa_method, "
      "service_account) "
      "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)");
  if (!stmt) {
    std::cerr << "SQLite user insert failed: " << sqlite.last_error() << '\n';
    return false;
  }
  stmt.bind_int(1, u.id);
  stmt.bind_text(2, u.username);
  stmt.bind_text(3, u.password);
  stmt.bind_text(4, u.role);
  stmt.bind_text(5, u.createdAt);
  stmt.bind_text(6, u.updatedAt);
  stmt.bind_int(7, u.bootstrapPasswordChangeRequired ? 1 : 0);
  stmt.bind_int(8, u.bootstrapMfaRequired ? 1 : 0);
  stmt.bind_int(9, u.totpEnabled ? 1 : 0);
  stmt.bind_text_or_null(10, u.totpSecret);
  stmt.bind_text(11, u.preferredMfaMethod);
  stmt.bind_int(12, u.serviceAccount ? 1 : 0);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite user insert failed: " << sqlite.last_error() << '\n';
  return ok;
}

bool AppContext::update_user_db(const UserAccount &u) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "UPDATE users SET password=?1, role=?2, updated_at=?3, "
      "bootstrap_password_change_required=?4, bootstrap_mfa_required=?5, "
      "totp_enabled=?6, totp_secret=?7, preferred_mfa_method=?8 WHERE id=?9");
  if (!stmt) {
    std::cerr << "SQLite user update failed: " << sqlite.last_error() << '\n';
    return false;
  }
  stmt.bind_text(1, u.password);
  stmt.bind_text(2, u.role);
  stmt.bind_text(3, u.updatedAt);
  stmt.bind_int(4, u.bootstrapPasswordChangeRequired ? 1 : 0);
  stmt.bind_int(5, u.bootstrapMfaRequired ? 1 : 0);
  stmt.bind_int(6, u.totpEnabled ? 1 : 0);
  stmt.bind_text_or_null(7, u.totpSecret);
  stmt.bind_text(8, u.preferredMfaMethod);
  stmt.bind_int(9, u.id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite user update failed: " << sqlite.last_error() << '\n';
  return ok;
}

bool AppContext::delete_user_db(int user_id) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  // Drop the passkeys first so none is orphaned if the user delete fails.
  auto cleanup = sqlite.prepare(
      "DELETE FROM user_webauthn_credentials WHERE user_id = ?1");
  if (cleanup) {
    cleanup.bind_int(1, user_id);
    cleanup.execute();
  }
  // Same for resource grants, access profiles and API tokens: a later account
  // reusing the id must not inherit them.
  for (const char *sql :
       {"DELETE FROM user_resource_permissions WHERE user_id = ?1",
        "DELETE FROM user_access_profiles WHERE user_id = ?1",
        "DELETE FROM api_tokens WHERE user_id = ?1"}) {
    auto dependent = sqlite.prepare(sql);
    if (dependent) {
      dependent.bind_int(1, user_id);
      dependent.execute();
    }
  }
  auto stmt = sqlite.prepare("DELETE FROM users WHERE id = ?1");
  if (!stmt) {
    std::cerr << "SQLite user delete failed: " << sqlite.last_error() << '\n';
    return false;
  }
  stmt.bind_int(1, user_id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite user delete failed: " << sqlite.last_error() << '\n';
  return ok;
}

// ── Password management ────────────────────────────────────────────────

bool AppContext::update_user_password_hash(int user_id,
                                           const std::string &hash) {
  {
    std::lock_guard<std::mutex> lock(user_mutex);
    auto it = users.find(user_id);
    if (it == users.end()) return false;
    it->second.password = hash;
    it->second.updatedAt = now_utc();
  }
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt =
      sqlite.prepare("UPDATE users SET password=?1, updated_at=?2 WHERE id=?3");
  if (!stmt) {
    std::cerr << "SQLite password update failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_text(1, hash);
  stmt.bind_text(2, now_utc());
  stmt.bind_int(3, user_id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite password update failed: " << sqlite.last_error()
              << '\n';
  return ok;
}

bool AppContext::update_user_bootstrap_flags(int user_id,
                                             bool password_change_required,
                                             bool mfa_required) {
  {
    std::lock_guard<std::mutex> lock(user_mutex);
    auto it = users.find(user_id);
    if (it == users.end()) return false;
    it->second.bootstrapPasswordChangeRequired = password_change_required;
    it->second.bootstrapMfaRequired = mfa_required;
    it->second.updatedAt = now_utc();
  }
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "UPDATE users SET bootstrap_password_change_required=?1, "
      "bootstrap_mfa_required=?2, updated_at=?3 WHERE id=?4");
  if (!stmt) {
    std::cerr << "SQLite bootstrap flag update failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_int(1, password_change_required ? 1 : 0);
  stmt.bind_int(2, mfa_required ? 1 : 0);
  stmt.bind_text(3, now_utc());
  stmt.bind_int(4, user_id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite bootstrap flag update failed: " << sqlite.last_error()
              << '\n';
  return ok;
}
