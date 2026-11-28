// ─── EndoriumFort — AppContext: token generation, session lookup and token
// lifecycle ─── Split out of the former app_context.cc without any logic
// change; the shared include set lives in context_internal.h.

#include "context_internal.h"
#include "office_hours.h"

namespace {
std::string build_token_from_bytes(const unsigned char *bytes, size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string token;
  token.reserve(4 + len * 2);
  token = "eft_";
  for (size_t i = 0; i < len; ++i) {
    const unsigned char b = bytes[i];
    token.push_back(kHex[(b >> 4) & 0x0F]);
    token.push_back(kHex[b & 0x0F]);
  }
  return token;
}
}  // namespace

// ── Secure token generation (using /dev/urandom on Linux/macOS) ─────────

std::string AppContext::generate_token() {
#ifndef _WIN32
  unsigned char bytes[32];
  std::ifstream urandom("/dev/urandom", std::ios::binary);
  if (urandom.good()) {
    urandom.read(reinterpret_cast<char *>(bytes), sizeof(bytes));
    if (urandom.gcount() == sizeof(bytes)) {
      return build_token_from_bytes(bytes, sizeof(bytes));
    }
  }
#endif
  // Fallback (Windows or /dev/urandom failure)
  std::random_device rd;
  unsigned char fbytes[32];
  for (size_t i = 0; i < sizeof(fbytes); i += 4) {
    uint32_t val = rd();
    memcpy(fbytes + i, &val, std::min(sizeof(val), sizeof(fbytes) - i));
  }
  return build_token_from_bytes(fbytes, sizeof(fbytes));
}

// ── Auth helpers ────────────────────────────────────────────────────────

std::optional<AuthSession> AppContext::find_auth(const crow::request &request) {
  // API tokens are accepted from the Authorization header only, never from the
  // session cookie, and only here: WebSocket and proxy upgrades authenticate
  // through find_auth_by_token, which does not know them.
  const auto bearer = extract_bearer_token(request);
  if (bearer && api_tokens::looks_like_api_token(*bearer))
    return resolve_api_token(*bearer, get_client_ip(request));

  auto token = extract_auth_token_from_request(request);

  if (!token) return std::nullopt;
  return find_auth_by_token(*token);
}

std::optional<AuthSession> AppContext::find_auth_by_token(
    const std::string &token) {
  if (token.empty()) return std::nullopt;
  AuthSession session;
  {
    std::lock_guard<std::mutex> lock(auth_mutex);
    auto it = auth_sessions.find(token);
    if (it == auth_sessions.end()) return std::nullopt;

    // Check expiration
    if (!it->second.expiresAt.empty() && it->second.expiresAt < now_utc()) {
      auth_sessions.erase(it);
      return std::nullopt;
    }
    session = it->second;
  }

  // The token only snapshots the identity at login: re-read the account so a
  // deleted user loses access and a role change (demotion) applies at once.
  // Checked after releasing auth_mutex so the two locks are never nested.
  std::optional<std::string> current_role;
  {
    std::lock_guard<std::mutex> lock(user_mutex);
    auto user_it = users.find(session.userId);
    if (user_it != users.end() && user_it->second.username == session.user) {
      current_role = user_it->second.role;
      session.securitySetupPending =
          user_it->second.bootstrapPasswordChangeRequired ||
          user_it->second.bootstrapMfaRequired;
    }
  }
  if (!current_role) {
    invalidate_token(token);
    return std::nullopt;
  }
  if (*current_role != session.role) {
    session.role = *current_role;
    std::lock_guard<std::mutex> lock(auth_mutex);
    auto it = auth_sessions.find(token);
    if (it != auth_sessions.end()) it->second.role = session.role;
  }
  return session;
}

// ── Token management ────────────────────────────────────────────────────

bool AppContext::invalidate_token(const std::string &token) {
  std::lock_guard<std::mutex> lock(auth_mutex);
  return auth_sessions.erase(token) > 0;
}

void AppContext::invalidate_user_tokens(int user_id) {
  {
    std::lock_guard<std::mutex> lock(auth_mutex);
    for (auto it = auth_sessions.begin(); it != auth_sessions.end();) {
      if (it->second.userId == user_id)
        it = auth_sessions.erase(it);
      else
        ++it;
    }
  }
  // Account disable / containment / password change must also kill the agent's
  // tunnel credentials, otherwise a live tunnel would outlive the revocation.
  // Done after releasing auth_mutex so the two locks are never nested.
  invalidate_user_tunnel_credentials(user_id);
}

void AppContext::invalidate_user_tunnel_credentials(int user_id) {
  std::lock_guard<std::mutex> lock(tunnel_credential_mutex);
  for (auto it = tunnel_credentials.begin(); it != tunnel_credentials.end();) {
    if (it->second.userId == user_id)
      it = tunnel_credentials.erase(it);
    else
      ++it;
  }
}

void AppContext::invalidate_user_tokens_except(int user_id,
                                               const std::string &token) {
  std::lock_guard<std::mutex> lock(auth_mutex);
  for (auto it = auth_sessions.begin(); it != auth_sessions.end();) {
    if (it->second.userId == user_id && it->first != token)
      it = auth_sessions.erase(it);
    else
      ++it;
  }
}

void AppContext::cleanup_expired_tokens() {
  std::string current = now_utc();
  std::lock_guard<std::mutex> lock(auth_mutex);
  for (auto it = auth_sessions.begin(); it != auth_sessions.end();) {
    if (!it->second.expiresAt.empty() && it->second.expiresAt < current)
      it = auth_sessions.erase(it);
    else
      ++it;
  }
}

std::string AppContext::compute_expiry() {
  auto now = std::chrono::system_clock::now();
  auto expiry = now + std::chrono::seconds(token_ttl_seconds);
  std::time_t exp_time = std::chrono::system_clock::to_time_t(expiry);
  std::tm utc_tm{};
#ifdef _WIN32
  gmtime_s(&utc_tm, &exp_time);
#else
  gmtime_r(&exp_time, &utc_tm);
#endif
  std::ostringstream oss;
  oss << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
  return oss.str();
}

std::string AppContext::compute_expiry(const std::string &role) {
  auto now = std::chrono::system_clock::now();
  auto expiry = now + std::chrono::seconds(
                          normalize_user_role(role) == "workspace"
                              ? std::max(token_ttl_seconds, workday_seconds())
                              : token_ttl_seconds);
  std::time_t exp_time = std::chrono::system_clock::to_time_t(expiry);
  std::tm utc_tm{};
#ifdef _WIN32
  gmtime_s(&utc_tm, &exp_time);
#else
  gmtime_r(&exp_time, &utc_tm);
#endif
  std::ostringstream oss;
  oss << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
  return oss.str();
}
