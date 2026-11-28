// ─── EndoriumFort — AppContext: known devices (#122) ───
// Trusted browsers: a random token in a long-lived HttpOnly cookie, of which
// only the SHA-256 is stored. Registered after a completed MFA check.

#include "context_internal.h"

namespace {

constexpr const char *kKnownDeviceColumns =
    "id, user_id, label, created_at, last_seen_at, last_ip, revoked_at";

KnownDevice read_known_device(const db::Statement &stmt) {
  KnownDevice d;
  d.id = stmt.column_int(0);
  d.userId = stmt.column_int(1);
  d.label = stmt.column_text(2);
  d.createdAt = stmt.column_text(3);
  d.lastSeenAt = stmt.column_text(4);
  d.lastIp = stmt.column_text(5);
  d.revokedAt = stmt.column_text(6);
  return d;
}

}  // namespace

int AppContext::register_known_device(int user_id, const std::string &label,
                                      const std::string &ip,
                                      std::string &plaintext) {
  // generate_token() yields "eft_" + 64 hex; devices carry their own prefix.
  plaintext = "efd_" + generate_token().substr(4);
  const std::string hash = crypto::sha256_hex(plaintext);
  const std::string now = now_utc();
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return -1;
  auto stmt = sqlite.prepare(
      "INSERT INTO known_devices (user_id, token_hash, label, created_at, "
      "last_seen_at, last_ip) VALUES (?1,?2,?3,?4,?5,?6);");
  if (!stmt) return -1;
  stmt.bind_int(1, user_id);
  stmt.bind_text(2, hash);
  stmt.bind_text(3, label.substr(0, 120));
  stmt.bind_text(4, now);
  stmt.bind_text(5, now);
  stmt.bind_text(6, ip);
  if (!stmt.execute()) return -1;
  auto idq =
      sqlite.prepare("SELECT id FROM known_devices WHERE token_hash=?1;");
  if (!idq) return -1;
  idq.bind_text(1, hash);
  if (!idq.step()) return -1;
  return idq.column_int(0);
}

std::optional<KnownDevice> AppContext::match_known_device(
    int user_id, const std::string &token) {
  if (token.empty() || token.size() > 200) return std::nullopt;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return std::nullopt;
  auto stmt = sqlite.prepare(
      std::string("SELECT ") + kKnownDeviceColumns +
      " FROM known_devices WHERE token_hash=?1 AND user_id=?2 AND "
      "(revoked_at IS NULL OR revoked_at='');");
  if (!stmt) return std::nullopt;
  stmt.bind_text(1, crypto::sha256_hex(token));
  stmt.bind_int(2, user_id);
  if (!stmt.step()) return std::nullopt;
  return read_known_device(stmt);
}

void AppContext::touch_known_device(int device_id, const std::string &ip) {
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return;
  auto stmt = sqlite.prepare(
      "UPDATE known_devices SET last_seen_at=?1, last_ip=?2 WHERE id=?3;");
  if (!stmt) return;
  stmt.bind_text(1, now_utc());
  stmt.bind_text(2, ip);
  stmt.bind_int(3, device_id);
  stmt.execute();
}

std::vector<KnownDevice> AppContext::list_known_devices(int user_id) {
  std::vector<KnownDevice> out;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return out;
  auto stmt = sqlite.prepare(
      std::string("SELECT ") + kKnownDeviceColumns + " FROM known_devices" +
      (user_id > 0 ? " WHERE user_id=?1" : "") + " ORDER BY id;");
  if (!stmt) return out;
  if (user_id > 0) stmt.bind_int(1, user_id);
  while (stmt.step()) out.push_back(read_known_device(stmt));
  return out;
}

bool AppContext::revoke_known_device(int device_id, int owner_user_id) {
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return false;
  auto stmt = sqlite.prepare(
      std::string("UPDATE known_devices SET revoked_at=?1 WHERE id=?2 AND "
                  "(revoked_at IS NULL OR revoked_at='')") +
      (owner_user_id > 0 ? " AND user_id=?3" : "") + ";");
  if (!stmt) return false;
  stmt.bind_text(1, now_utc());
  stmt.bind_int(2, device_id);
  if (owner_user_id > 0) stmt.bind_int(3, owner_user_id);
  if (!stmt.execute()) return false;
  return sqlite.changes() > 0;
}

void AppContext::mark_device_check(const std::string &auth_token) {
  std::lock_guard<std::mutex> lock(auth_mutex);
  auto it = auth_sessions.find(auth_token);
  if (it != auth_sessions.end())
    it->second.deviceCheckEpoch = now_epoch_seconds();
}
