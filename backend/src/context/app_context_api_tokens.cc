// ─── EndoriumFort — AppContext: personal API tokens ───
// Split out of the former app_context.cc without any logic change; the
// shared include set lives in context_internal.h.

#include "context_internal.h"

// ── Personal API tokens ─────────────────────────────────────────────────

namespace {

ApiToken read_api_token_row(const db::Statement &stmt) {
  ApiToken t;
  t.id = stmt.column_int(0);
  t.userId = stmt.column_int(1);
  t.name = stmt.column_text(2);
  t.tokenPrefix = stmt.column_text(3);
  t.scopes = api_tokens::split_csv(stmt.column_text(4));
  t.allowedCidrs = api_tokens::split_csv(stmt.column_text(5));
  t.createdAt = stmt.column_text(6);
  t.expiresAt = stmt.column_text(7);
  t.lastUsedAt = stmt.column_text(8);
  t.lastUsedIp = stmt.column_text(9);
  t.revokedAt = stmt.column_text(10);
  return t;
}

constexpr const char *kApiTokenColumns =
    "id, user_id, name, token_prefix, scopes, allowed_cidrs, created_at, "
    "expires_at, last_used_at, last_used_ip, revoked_at";

}  // namespace

bool AppContext::create_api_token(ApiToken &token, std::string &plaintext) {
  // generate_token() yields "eft_" + 64 hex; swap in the API token prefix.
  const std::string session_style = generate_token();
  plaintext = std::string(api_tokens::kPrefix) + session_style.substr(4);
  token.tokenPrefix = plaintext.substr(0, api_tokens::kDisplayPrefixLength);
  token.createdAt = now_utc();

  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return false;
  auto stmt = sqlite.prepare(
      "INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, "
      "scopes, "
      "allowed_cidrs, created_at, expires_at) VALUES "
      "(?1,?2,?3,?4,?5,?6,?7,?8);");
  if (!stmt) return false;
  const std::string hash = crypto::sha256_hex(plaintext);
  stmt.bind_int(1, token.userId);
  stmt.bind_text(2, token.name);
  stmt.bind_text(3, hash);
  stmt.bind_text(4, token.tokenPrefix);
  stmt.bind_text(5, api_tokens::join_csv(token.scopes));
  stmt.bind_text_or_null(6, api_tokens::join_csv(token.allowedCidrs));
  stmt.bind_text(7, token.createdAt);
  stmt.bind_text(8, token.expiresAt);
  if (!stmt.execute()) return false;

  auto idq = sqlite.prepare("SELECT id FROM api_tokens WHERE token_hash=?1;");
  if (!idq) return false;
  idq.bind_text(1, hash);
  if (!idq.step()) return false;
  token.id = idq.column_int(0);
  return true;
}

std::vector<ApiToken> AppContext::list_api_tokens(int user_id) {
  std::vector<ApiToken> out;
  {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    if (!sqlite.is_open()) return out;
    auto stmt = sqlite.prepare(
        std::string("SELECT ") + kApiTokenColumns + " FROM api_tokens" +
        (user_id > 0 ? " WHERE user_id=?1" : "") + " ORDER BY id;");
    if (!stmt) return out;
    if (user_id > 0) stmt.bind_int(1, user_id);
    while (stmt.step()) out.push_back(read_api_token_row(stmt));
  }
  std::lock_guard<std::mutex> lock(user_mutex);
  for (auto &t : out) {
    auto it = users.find(t.userId);
    if (it != users.end()) t.owner = it->second.username;
  }
  return out;
}

bool AppContext::revoke_api_token(int token_id, int owner_user_id) {
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return false;
  auto stmt = sqlite.prepare(
      std::string("UPDATE api_tokens SET revoked_at=?1 WHERE id=?2 AND "
                  "revoked_at IS NULL") +
      (owner_user_id > 0 ? " AND user_id=?3;" : ";"));
  if (!stmt) return false;
  stmt.bind_text(1, now_utc());
  stmt.bind_int(2, token_id);
  if (owner_user_id > 0) stmt.bind_int(3, owner_user_id);
  return stmt.execute() && sqlite.changes() > 0;
}

int AppContext::count_active_api_tokens(int user_id) {
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  if (!sqlite.is_open()) return 0;
  auto stmt = sqlite.prepare(
      "SELECT COUNT(*) FROM api_tokens WHERE user_id=?1 AND revoked_at IS NULL "
      "AND expires_at > ?2;");
  if (!stmt) return 0;
  stmt.bind_int(1, user_id);
  stmt.bind_text(2, now_utc());
  return stmt.step() ? stmt.column_int(0) : 0;
}

std::optional<AuthSession> AppContext::resolve_api_token(
    const std::string &token, const std::string &client_ip) {
  if (!api_tokens::looks_like_api_token(token)) return std::nullopt;
  ApiToken row;
  {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    if (!sqlite.is_open()) return std::nullopt;
    auto stmt = sqlite.prepare(std::string("SELECT ") + kApiTokenColumns +
                               " FROM api_tokens WHERE token_hash=?1;");
    if (!stmt) return std::nullopt;
    stmt.bind_text(1, crypto::sha256_hex(token));
    if (!stmt.step()) return std::nullopt;
    row = read_api_token_row(stmt);
  }
  if (!row.revokedAt.empty()) return std::nullopt;
  if (row.expiresAt <= now_utc()) return std::nullopt;
  if (!api_tokens::ip_allowed(client_ip, row.allowedCidrs)) return std::nullopt;

  // Like a session token, the identity is the account as it is now: a deleted
  // owner kills the token, a demotion applies at once, and an account still in
  // first-login setup cannot be driven through a token.
  AuthSession session;
  {
    std::lock_guard<std::mutex> lock(user_mutex);
    auto it = users.find(row.userId);
    if (it == users.end()) return std::nullopt;
    if (it->second.bootstrapPasswordChangeRequired ||
        it->second.bootstrapMfaRequired)
      return std::nullopt;
    session.userId = it->second.id;
    session.user = it->second.username;
    session.role = it->second.role;
  }
  session.issuedAt = row.createdAt;
  session.expiresAt = row.expiresAt;
  session.apiTokenId = row.id;
  session.apiScopes = row.scopes;

  // Record the use at most once a minute per token, and journal it at most
  // once an hour: a busy automation would otherwise flood both.
  const int64_t now = now_epoch_seconds();
  int64_t previous = 0;
  {
    std::lock_guard<std::mutex> lock(auth_mutex);
    auto it = api_token_last_touch.find(row.id);
    if (it != api_token_last_touch.end()) previous = it->second;
    if (now - previous >= 60) api_token_last_touch[row.id] = now;
  }
  if (now - previous >= 60) {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    auto stmt = sqlite.prepare(
        "UPDATE api_tokens SET last_used_at=?1, last_used_ip=?2 WHERE id=?3;");
    if (stmt) {
      stmt.bind_text(1, now_utc());
      stmt.bind_text(2, client_ip);
      stmt.bind_int(3, row.id);
      stmt.execute();
    }
  }
  if (now - previous >= 3600) {
    AuditEvent event;
    event.id = next_audit_id.fetch_add(1);
    event.type = "apitoken.use";
    event.actor = session.user;
    event.role = session.role;
    event.createdAt = now_utc();
    event.payloadJson = "{\"tokenId\":" + std::to_string(row.id) +
                        ",\"tokenPrefix\":\"" + json_escape(row.tokenPrefix) +
                        "\",\"ip\":\"" + json_escape(client_ip) + "\"}";
    event.payloadIsJson = true;
    append_audit(event);
  }
  return session;
}
