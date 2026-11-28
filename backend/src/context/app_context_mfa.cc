// ─── EndoriumFort — AppContext: TOTP, MFA preference and WebAuthn credentials
// / challenges ─── Split out of the former app_context.cc without any logic
// change; the shared include set lives in context_internal.h.

#include "context_internal.h"

// ── 2FA / TOTP ─────────────────────────────────────────────────────────

bool AppContext::update_user_totp(int user_id, bool enabled,
                                  const std::string &secret) {
  // Update in-memory
  {
    std::lock_guard<std::mutex> lock(user_mutex);
    auto it = users.find(user_id);
    if (it == users.end()) return false;
    it->second.totpEnabled = enabled;
    it->second.totpSecret = secret;
  }
  // Persist
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "UPDATE users SET totp_enabled=?1, totp_secret=?2 WHERE id=?3");
  if (!stmt) {
    std::cerr << "SQLite TOTP update failed: " << sqlite.last_error() << '\n';
    return false;
  }
  stmt.bind_int(1, enabled ? 1 : 0);
  stmt.bind_text_or_null(2, secret);
  stmt.bind_int(3, user_id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite TOTP update failed: " << sqlite.last_error() << '\n';
  return ok;
}

bool AppContext::update_user_mfa_preference(int user_id,
                                            const std::string &method) {
  {
    std::lock_guard<std::mutex> lock(user_mutex);
    auto it = users.find(user_id);
    if (it == users.end()) return false;
    it->second.preferredMfaMethod = method;
    it->second.updatedAt = now_utc();
  }
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "UPDATE users SET preferred_mfa_method=?1, updated_at=?2 WHERE id=?3");
  if (!stmt) {
    std::cerr << "SQLite MFA preference update failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_text(1, method);
  stmt.bind_text(2, now_utc());
  stmt.bind_int(3, user_id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite MFA preference update failed: " << sqlite.last_error()
              << '\n';
  return ok;
}

void AppContext::load_webauthn_credentials_from_db() {
  if (!sqlite.is_open()) return;
  std::lock_guard<std::mutex> db_lock(sqlite.mutex);
  const char *sql =
      "SELECT id, user_id, credential_id, public_key_spki, sign_count, label, "
      "transports_csv, created_at, last_used_at "
      "FROM user_webauthn_credentials";
  auto stmt = sqlite.prepare(sql);
  if (!stmt) {
    std::cerr << "SQLite WebAuthn select failed: " << sqlite.last_error()
              << '\n';
    return;
  }
  int max_id = 0;
  std::lock_guard<std::mutex> webauthn_lock(webauthn_mutex);
  std::lock_guard<std::mutex> user_lock(user_mutex);
  while (stmt.step()) {
    WebAuthnCredential credential;
    credential.id = stmt.column_int(0);
    credential.userId = stmt.column_int(1);
    credential.credentialId = stmt.column_text(2);
    credential.publicKeySpki = stmt.column_text(3);
    credential.signCount = stmt.column_int(4);
    stmt.column_text_into(5, credential.label);
    stmt.column_text_into(6, credential.transportsCsv);
    stmt.column_text_into(7, credential.createdAt);
    stmt.column_text_into(8, credential.lastUsedAt);

    webauthn_credentials[credential.id] = credential;
    webauthn_credential_by_external_id[credential.credentialId] = credential.id;
    auto user_it = users.find(credential.userId);
    if (user_it != users.end()) {
      user_it->second.webauthnCredentialCount += 1;
    }
    if (credential.id > max_id) max_id = credential.id;
  }
  if (max_id > 0) next_webauthn_credential_id.store(max_id + 1);
}

bool AppContext::insert_webauthn_credential(
    const WebAuthnCredential &credential) {
  {
    std::lock_guard<std::mutex> webauthn_lock(webauthn_mutex);
    if (webauthn_credential_by_external_id.count(credential.credentialId)) {
      return false;
    }
  }
  if (sqlite.is_open()) {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    auto stmt = sqlite.prepare(
        "INSERT INTO user_webauthn_credentials "
        "(id, user_id, credential_id, public_key_spki, sign_count, label, "
        "transports_csv, created_at, last_used_at) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)");
    if (!stmt) {
      std::cerr << "SQLite WebAuthn insert failed: " << sqlite.last_error()
                << '\n';
      return false;
    }
    stmt.bind_int(1, credential.id);
    stmt.bind_int(2, credential.userId);
    stmt.bind_text(3, credential.credentialId);
    stmt.bind_text(4, credential.publicKeySpki);
    stmt.bind_int(5, credential.signCount);
    stmt.bind_text_or_null(6, credential.label);
    stmt.bind_text_or_null(7, credential.transportsCsv);
    stmt.bind_text(8, credential.createdAt);
    stmt.bind_text_or_null(9, credential.lastUsedAt);
    const bool ok = stmt.execute();
    if (!ok)
      std::cerr << "SQLite WebAuthn insert failed: " << sqlite.last_error()
                << '\n';
    if (!ok) return false;
  }

  std::lock_guard<std::mutex> webauthn_lock(webauthn_mutex);
  std::lock_guard<std::mutex> user_lock(user_mutex);
  webauthn_credentials[credential.id] = credential;
  webauthn_credential_by_external_id[credential.credentialId] = credential.id;
  auto user_it = users.find(credential.userId);
  if (user_it != users.end()) {
    user_it->second.webauthnCredentialCount += 1;
  }
  return true;
}

bool AppContext::update_webauthn_credential(
    const WebAuthnCredential &credential) {
  if (sqlite.is_open()) {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    auto stmt = sqlite.prepare(
        "UPDATE user_webauthn_credentials SET sign_count=?1, label=?2, "
        "transports_csv=?3, last_used_at=?4 WHERE id=?5");
    if (!stmt) {
      std::cerr << "SQLite WebAuthn update failed: " << sqlite.last_error()
                << '\n';
      return false;
    }
    stmt.bind_int(1, credential.signCount);
    stmt.bind_text_or_null(2, credential.label);
    stmt.bind_text_or_null(3, credential.transportsCsv);
    stmt.bind_text_or_null(4, credential.lastUsedAt);
    stmt.bind_int(5, credential.id);
    const bool ok = stmt.execute();
    if (!ok)
      std::cerr << "SQLite WebAuthn update failed: " << sqlite.last_error()
                << '\n';
    if (!ok) return false;
  }

  std::lock_guard<std::mutex> lock(webauthn_mutex);
  auto it = webauthn_credentials.find(credential.id);
  if (it == webauthn_credentials.end()) return false;
  it->second = credential;
  return true;
}

bool AppContext::delete_webauthn_credential(int credential_id) {
  WebAuthnCredential existing;
  {
    std::lock_guard<std::mutex> lock(webauthn_mutex);
    auto it = webauthn_credentials.find(credential_id);
    if (it == webauthn_credentials.end()) return false;
    existing = it->second;
  }

  if (sqlite.is_open()) {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    auto stmt =
        sqlite.prepare("DELETE FROM user_webauthn_credentials WHERE id=?1");
    if (!stmt) {
      std::cerr << "SQLite WebAuthn delete failed: " << sqlite.last_error()
                << '\n';
      return false;
    }
    stmt.bind_int(1, credential_id);
    const bool ok = stmt.execute();
    if (!ok)
      std::cerr << "SQLite WebAuthn delete failed: " << sqlite.last_error()
                << '\n';
    if (!ok) return false;
  }

  std::lock_guard<std::mutex> webauthn_lock(webauthn_mutex);
  std::lock_guard<std::mutex> user_lock(user_mutex);
  webauthn_credentials.erase(credential_id);
  webauthn_credential_by_external_id.erase(existing.credentialId);
  auto user_it = users.find(existing.userId);
  if (user_it != users.end() && user_it->second.webauthnCredentialCount > 0) {
    user_it->second.webauthnCredentialCount -= 1;
  }
  return true;
}

std::vector<WebAuthnCredential> AppContext::get_user_webauthn_credentials(
    int user_id) {
  std::vector<WebAuthnCredential> result;
  std::lock_guard<std::mutex> lock(webauthn_mutex);
  for (const auto &entry : webauthn_credentials) {
    if (entry.second.userId == user_id) {
      result.push_back(entry.second);
    }
  }
  std::sort(result.begin(), result.end(),
            [](const WebAuthnCredential &a, const WebAuthnCredential &b) {
              return a.createdAt < b.createdAt;
            });
  return result;
}

std::optional<WebAuthnCredential>
AppContext::find_webauthn_credential_by_external_id(
    const std::string &credential_id) {
  std::lock_guard<std::mutex> lock(webauthn_mutex);
  auto map_it = webauthn_credential_by_external_id.find(credential_id);
  if (map_it == webauthn_credential_by_external_id.end()) return std::nullopt;
  auto cred_it = webauthn_credentials.find(map_it->second);
  if (cred_it == webauthn_credentials.end()) return std::nullopt;
  return cred_it->second;
}

bool AppContext::user_has_webauthn(int user_id) {
  std::lock_guard<std::mutex> lock(user_mutex);
  auto it = users.find(user_id);
  return it != users.end() && it->second.webauthnCredentialCount > 0;
}

WebAuthnChallenge AppContext::create_webauthn_challenge(
    int user_id, const std::string &username, const std::string &purpose,
    const std::string &rp_id, const std::string &origin) {
  cleanup_expired_webauthn_challenges();
  WebAuthnChallenge challenge;
  challenge.requestId = generate_token();
  challenge.userId = user_id;
  challenge.username = username;
  challenge.purpose = purpose;
  challenge.challenge = generate_token();
  challenge.rpId = rp_id;
  challenge.origin = origin;
  challenge.createdAt = now_utc();
  challenge.expiresAtEpoch =
      now_epoch_seconds() + webauthn_challenge_ttl_seconds;
  challenge.expiresAt = utc_from_epoch_seconds(challenge.expiresAtEpoch);
  std::lock_guard<std::mutex> lock(webauthn_mutex);
  webauthn_challenges[challenge.requestId] = challenge;
  return challenge;
}

std::optional<WebAuthnChallenge> AppContext::consume_webauthn_challenge(
    const std::string &request_id, int user_id, const std::string &purpose) {
  cleanup_expired_webauthn_challenges();
  std::lock_guard<std::mutex> lock(webauthn_mutex);
  auto it = webauthn_challenges.find(request_id);
  if (it == webauthn_challenges.end()) return std::nullopt;
  if (it->second.userId != user_id || it->second.purpose != purpose ||
      it->second.expiresAtEpoch < now_epoch_seconds()) {
    webauthn_challenges.erase(it);
    return std::nullopt;
  }
  auto challenge = it->second;
  webauthn_challenges.erase(it);
  return challenge;
}

void AppContext::cleanup_expired_webauthn_challenges() {
  const int64_t now = now_epoch_seconds();
  std::lock_guard<std::mutex> lock(webauthn_mutex);
  for (auto it = webauthn_challenges.begin();
       it != webauthn_challenges.end();) {
    if (it->second.expiresAtEpoch < now) {
      it = webauthn_challenges.erase(it);
    } else {
      ++it;
    }
  }
}
