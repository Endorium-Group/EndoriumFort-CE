#pragma once
// ─── EndoriumFort — shared route helpers ─────────────────────────────────────

// Small helpers used by both the core route groups (routes/*.cc) and the
// premium route groups extracted into the pro/ overlay. Kept in a dedicated TU
// (external linkage) so pro/*.cc can link them — the helpers private to one
// route file live in its anonymous namespace, and those shared between route
// files in routes/routes_internal.h; neither is visible to pro/.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "crow.h"
#include "models.h"

struct AppContext;
struct AuthSession;

// Convenience wrapper around AppContext::has_permission using the
// (ctx, auth, permission) call style used throughout the handlers.
bool has_permission(AppContext &ctx, const AuthSession &auth,
                    const std::string &permission);
bool has_any_permission(AppContext &ctx, const AuthSession &auth,
                        const std::vector<std::string> &permissions);

// Crow exception handler (installed in main.cc): a handler that reads a request
// body field that is missing or of the wrong type (crow::json throws) answers
// 400 instead of 500; anything else keeps Crow's default (500 + error log).
void handle_route_exception(crow::response &res);

// TTL after which an approved-but-unused access request is treated as expired.
inline constexpr int64_t kApprovedAccessTtlSeconds = 3600;

// Environment-driven feature/config helpers (shared by core routes and pro/).
bool env_flag_enabled(const char *name, bool fallback);
std::string env_string_value(const char *name, const std::string &fallback);
int env_int_value(const char *name, int fallback, int min_value, int max_value);

// Generic JSON response helpers (named scim_* for historical reasons but used
// by many route groups). Add hardened security headers + JSON content type.
void add_scim_security_headers(crow::response &response);
crow::response scim_json_response(crow::json::wvalue payload,
                                  int status_code = 200);

// Appends a behavior/anomaly audit event (shared by core + pro security
// center).
void append_behavior_anomaly_event(AppContext &ctx,
                                   const std::string &event_type,
                                   const std::string &actor,
                                   const std::string &payload_json);

// Access policy/profile read helpers (shared by core session resolution + pro).
int next_table_numeric_id(AppContext &ctx, const char *table_name);
std::vector<AccessPolicy> query_access_policies(AppContext &ctx);
std::optional<AccessPolicy> query_access_policy_by_id(AppContext &ctx,
                                                      int policy_id);
std::vector<AccessProfile> query_access_profiles(AppContext &ctx);

// ── URL parsing ────────────────────────────────────────────────────────────
// Split an absolute http(s) URL into the parts the raw HTTP client needs.
// Shared by the outbound integrations (SSO, ITSM, SIEM), which all accept a
// full URL from the environment rather than host/port/path triplets.
struct ParsedEndpointUrl {
  std::string scheme;
  std::string host;
  int port = 0;
  std::string target;
};

// std::nullopt when the URL is not an absolute http:// or https:// URL.
std::optional<ParsedEndpointUrl> parse_endpoint_url(const std::string &raw_url);
