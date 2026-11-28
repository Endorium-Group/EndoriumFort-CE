#pragma once
// ─── EndoriumFort — internal header of the route sources (src/routes/*.cc) ───
// NOT a public API: only the files in src/routes/ include it. It carries the
// include set the former single routes.cc had, and the helpers that more than
// one route group uses. Helpers used by a single group stay in that group's
// anonymous namespace.

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>

#include "app_context.h"
#include "audit_query.h"
#include "auth_mfa.h"
#include "crypto.h"
#include "http_proxy.h"
#include "iam_common.h"
#include "metrics.h"
#include "reporting.h"
#include "route_common.h"
#include "routes.h"
#include "scim_query.h"
#include "session_access.h"
#include "totp.h"
#include "utils.h"
#include "version.h"
#include "webauthn.h"

namespace routes_detail {

// True when every listed key that is present holds a JSON string: .s() on any
// other type throws, which Crow turns into a 500.
bool json_fields_are_strings(const crow::json::rvalue &body,
                             std::initializer_list<const char *> keys);
// Same for booleans: .b() on anything but true/false throws as well.
bool json_fields_are_bools(const crow::json::rvalue &body,
                           std::initializer_list<const char *> keys);
// Re-authentication checks made with a valid token (current password, TOTP
// code) get the same throttling as the login form: a stolen token must not be
// enough to brute-force the 6-digit code or the password behind it. Keyed per
// account; 429 (body set) when the account is currently throttled.
std::optional<crow::response> reauth_throttled(AppContext &ctx,
                                               const std::string &key);
void record_reauth_result(AppContext &ctx, const std::string &key, bool ok);

// Known devices (#122, known_device_routes.cc). The device token rides the
// HttpOnly "endoriumfort_device" cookie, or the X-EF-Device header (agent).
std::string device_token_from_request(const crow::request &request);
// Recognises or registers the caller's browser as a known device of user_id
// (after a completed MFA check) and adds the cookie to `response` when a new
// device was registered. Returns the device id, or 0 on failure.
int remember_known_device(AppContext &ctx, const crow::request &request,
                          int user_id, const std::string &actor,
                          const std::string &role, crow::response &response);

struct AccessDecision {
  bool requireJustification = false;
  bool ticketRequired = false;
  bool approvalRequired = false;
  bool purposeRequired = false;
  std::string mfaRequirement = "any";
  std::string routingConstraint = "any";
  int maxDurationSeconds = 3600;
  int selectedPolicyId = 0;
  int selectedProfileId = 0;
  std::vector<int> matchedPolicyIds;
  std::vector<std::string> matchedPolicyNames;
  std::vector<std::string> factors;
  // Set when a matching policy restricts access to a time window and the
  // request falls outside it: access must be refused.
  bool timeWindowDenied = false;
  std::string timeWindowPolicy;
  std::string timeWindow;
  // An office resource opened outside office hours (office_hours.h).
  bool officeHoursDenied = false;
  std::string officeHours;
};

// env_flag_enabled / env_string_value / env_int_value moved to route_common.cc
// (shared with the pro/ route groups).

std::optional<UserAccount> find_user_account_snapshot(AppContext &ctx,
                                                      int user_id);

bool user_meets_mfa_requirement(const UserAccount &user,
                                const std::string &requirement);

std::vector<AccessProfile> query_user_access_profiles(AppContext &ctx,
                                                      int user_id);

AccessDecision build_access_decision(
    AppContext &ctx, const AuthSession &auth, const UserAccount &account,
    const Resource &resource, const std::vector<AccessPolicy> &all_policies,
    const std::vector<AccessProfile> &user_profiles);

}  // namespace routes_detail
// Route handlers call these unqualified, exactly as when they lived in an
// anonymous namespace in the same translation unit.
using namespace routes_detail;
