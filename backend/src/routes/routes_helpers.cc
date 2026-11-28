// ─── EndoriumFort — API routes: helpers shared by several route groups ───
// Moved verbatim out of the former routes.cc anonymous namespace; declared in
// routes_internal.h.

#include "routes_internal.h"

namespace routes_detail {

// True when every listed key that is present holds a JSON string: .s() on any
// other type throws, which Crow turns into a 500.
bool json_fields_are_strings(const crow::json::rvalue &body,
                             std::initializer_list<const char *> keys) {
  for (const char *key : keys) {
    if (body.has(key) && body[key].t() != crow::json::type::String)
      return false;
  }
  return true;
}

// Same for booleans: .b() on anything but true/false throws as well.
bool json_fields_are_bools(const crow::json::rvalue &body,
                           std::initializer_list<const char *> keys) {
  for (const char *key : keys) {
    if (body.has(key) && body[key].t() != crow::json::type::True &&
        body[key].t() != crow::json::type::False)
      return false;
  }
  return true;
}

// Re-authentication checks made with a valid token (current password, TOTP
// code) get the same throttling as the login form: a stolen token must not be
// enough to brute-force the 6-digit code or the password behind it. Keyed per
// account; 429 (body set) when the account is currently throttled.
std::optional<crow::response> reauth_throttled(AppContext &ctx,
                                               const std::string &key) {
  if (ctx.check_rate_limit(key)) return std::nullopt;
  return crow::response(429, "Too many attempts. Try again later.");
}

void record_reauth_result(AppContext &ctx, const std::string &key, bool ok) {
  if (ok)
    ctx.clear_login_attempts(key);
  else
    ctx.record_failed_login_attempt(key);
}

}  // namespace routes_detail
