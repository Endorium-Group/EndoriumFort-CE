// ─── EndoriumFort — AppContext: mobile device registration and signed
// approvals ─── Split out of the former app_context.cc without any logic
// change; the shared include set lives in context_internal.h.

#include "context_internal.h"

int AppContext::register_user_device(const UserDevice &device) {
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return -1;
  const std::string now = now_utc();

  // Upsert on (user_id, push_token): re-registering the same device refreshes
  // it rather than creating duplicates.
  auto stmt = sqlite.prepare(
      "INSERT INTO user_devices "
      "(user_id, platform, label, push_provider, push_token, public_key, "
      " created_at, last_seen_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?7) "
      "ON CONFLICT(user_id, push_token) DO UPDATE SET "
      "platform=excluded.platform, label=excluded.label, "
      "push_provider=excluded.push_provider, public_key=excluded.public_key, "
      "last_seen_at=excluded.last_seen_at;");
  if (!stmt) return -1;
  stmt.bind_int(1, device.userId);
  stmt.bind_text(2, device.platform);
  stmt.bind_text(3, device.label);
  stmt.bind_text(4, device.pushProvider);
  stmt.bind_text(5, device.pushToken);
  stmt.bind_text(6, device.publicKey);
  stmt.bind_text(7, now);
  if (!stmt.execute()) return -1;

  // Resolve the row id (works for both insert and upsert paths).
  auto idq = sqlite.prepare(
      "SELECT id FROM user_devices WHERE user_id=?1 AND push_token=?2;");
  if (!idq) return -1;
  idq.bind_int(1, device.userId);
  idq.bind_text(2, device.pushToken);
  if (!idq.step()) return -1;
  return idq.column_int(0);
}

std::vector<UserDevice> AppContext::list_user_devices(int user_id) {
  std::vector<UserDevice> out;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return out;
  auto stmt = sqlite.prepare(
      "SELECT id, user_id, platform, label, push_provider, push_token, "
      "public_key, created_at, last_seen_at FROM user_devices "
      "WHERE user_id=?1 ORDER BY id;");
  if (!stmt) return out;
  stmt.bind_int(1, user_id);
  while (stmt.step()) {
    UserDevice d;
    d.id = stmt.column_int(0);
    d.userId = stmt.column_int(1);
    d.platform = stmt.column_text(2);
    d.label = stmt.column_text(3);
    d.pushProvider = stmt.column_text(4);
    d.pushToken = stmt.column_text(5);
    d.publicKey = stmt.column_text(6);
    d.createdAt = stmt.column_text(7);
    d.lastSeenAt = stmt.column_text(8);
    out.push_back(std::move(d));
  }
  return out;
}

namespace {
// base64url (and base64) decode → raw bytes; empty on invalid input.
std::string b64url_decode(const std::string &in) {
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
  };
  std::string out;
  int buf = 0, bits = 0;
  for (char c : in) {
    if (c == '=' || c == '\n' || c == '\r') continue;
    const int v = val(c);
    if (v < 0) return {};
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((buf >> bits) & 0xFF));
    }
  }
  return out;
}
}  // namespace

bool AppContext::verify_device_signature(int user_id, int device_id,
                                         const std::string &message,
                                         const std::string &signature_b64url) {
  if (message.empty() || signature_b64url.empty()) return false;

  std::string pubkey_b64;
  {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    if (!sqlite.is_open()) return false;
    auto stmt = sqlite.prepare(
        "SELECT public_key FROM user_devices WHERE id=?1 AND user_id=?2;");
    if (stmt) {
      stmt.bind_int(1, device_id);
      stmt.bind_int(2, user_id);
      if (stmt.step()) pubkey_b64 = stmt.column_text(0);
    }
  }
  if (pubkey_b64.empty()) return false;

  const std::string spki = b64url_decode(pubkey_b64);
  const std::string sig = b64url_decode(signature_b64url);
  if (spki.empty() || sig.empty()) return false;

  const unsigned char *p = reinterpret_cast<const unsigned char *>(spki.data());
  EVP_PKEY *pkey = d2i_PUBKEY(nullptr, &p, static_cast<long>(spki.size()));
  if (!pkey) return false;

  bool ok = false;
  EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
  if (mdctx) {
    // Ed25519 verifies with a null digest; EC (ES256) / RSA use SHA-256.
    const EVP_MD *md =
        (EVP_PKEY_id(pkey) == EVP_PKEY_ED25519) ? nullptr : EVP_sha256();
    if (EVP_DigestVerifyInit(mdctx, nullptr, md, nullptr, pkey) == 1) {
      ok = EVP_DigestVerify(
               mdctx, reinterpret_cast<const unsigned char *>(sig.data()),
               sig.size(),
               reinterpret_cast<const unsigned char *>(message.data()),
               message.size()) == 1;
    }
    EVP_MD_CTX_free(mdctx);
  }
  EVP_PKEY_free(pkey);
  return ok;
}

bool AppContext::delete_user_device(int user_id, int device_id) {
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return false;
  // Scoped to the owner so one user cannot delete another's device.
  auto stmt =
      sqlite.prepare("DELETE FROM user_devices WHERE id=?1 AND user_id=?2;");
  if (!stmt) return false;
  stmt.bind_int(1, device_id);
  stmt.bind_int(2, user_id);
  const bool ok = stmt.execute();
  return ok && sqlite.changes() > 0;
}
