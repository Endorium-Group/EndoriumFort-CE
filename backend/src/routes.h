#pragma once
// ─── EndoriumFort — API route registration ──────────────────────────────
// Each function registers a group of CROW_ROUTE entries.

#include <string>
#include <unordered_map>

#include "security_middleware.h"

struct AppContext;

void register_health_routes(CrowApp &app, AppContext &ctx);
void register_auth_routes(CrowApp &app, AppContext &ctx);
void register_totp_routes(CrowApp &app, AppContext &ctx);
void register_device_routes(CrowApp &app, AppContext &ctx);
// Known devices (#122): trusted browsers, device MFA re-check.
void register_known_device_routes(CrowApp &app, AppContext &ctx);
void register_user_routes(CrowApp &app, AppContext &ctx);
void register_resource_routes(CrowApp &app, AppContext &ctx);
void register_access_request_routes(CrowApp &app, AppContext &ctx);
void register_session_routes(CrowApp &app, AppContext &ctx);
void register_audit_routes(CrowApp &app, AppContext &ctx);
// Daily / monthly / quarterly / annual reports over the audit log (core / CE).
void register_report_routes(CrowApp &app, AppContext &ctx);
void register_recording_routes(CrowApp &app, AppContext &ctx);
void register_stats_routes(CrowApp &app, AppContext &ctx);
void register_relay_routes(CrowApp &app, AppContext &ctx);
void register_enterprise_routes(CrowApp &app, AppContext &ctx);
void register_license_routes(CrowApp &app, AppContext &ctx);
// Integration configuration from the admin console (settings.h). Core, so the
// Community build can configure LDAP and the RBI transfer policy too.
void register_settings_routes(CrowApp &app, AppContext &ctx);
void register_ssh_guard_routes(CrowApp &app, AppContext &ctx);
void register_api_token_routes(CrowApp &app, AppContext &ctx);
void register_metrics_routes(CrowApp &app, AppContext &ctx);
// Remote Browser Isolation (core / CE): server-side headless Chromium streamed
// to the operator over a WebSocket (CDP screencast). Not license-gated.
void register_rbi_routes(CrowApp &app, AppContext &ctx);
// File share resources (core / CE): signed tickets for the separate drive
// service (fileshare/) and the directory of people a drive can be shared with.
void register_fileshare_routes(CrowApp &app, AppContext &ctx);
// Direct web access (#132, core): tickets for the application access gate
// (appgate/) and its session check. app_public_host() is "" when the resource
// has no subdomain or ENDORIUMFORT_APPS_DOMAIN is unset.
void register_app_access_routes(CrowApp &app, AppContext &ctx);
std::string app_public_host(const Resource &resource);
// Administration › Application access (#133, core): status, DNS check,
// imported certificate, and the entrypoint's nginx state.
void register_app_access_admin_routes(CrowApp &app, AppContext &ctx);
// Drive ticket for the owner of an active fileshare session, with
// extra_claims appended to the signed claims (pro/fileshare_dav.cc adds the
// WebDAV one).
// The signed claims of a drive ticket for the caller's own active fileshare
// session, with extra_claims appended (",\"typ\":\"view\",..." for a view
// order, pro/fileshare_view.cc). status 200 on success, else the HTTP error.
struct FileshareSessionTicket {
  int status = 0;
  std::string error;
  std::string ticket;
  Session session;
  Resource resource;
  std::string user;
  std::string role;
};
FileshareSessionTicket fileshare_session_ticket(
    AppContext &ctx, const crow::request &request, int session_id,
    const std::string &extra_claims);
// Same, for an identity already authenticated elsewhere (the jump host's
// RBI WebSocket, #187): same session ownership, resource and expiry checks.
FileshareSessionTicket fileshare_session_ticket_as(
    AppContext &ctx, const std::string &user, int user_id,
    const std::string &role, int session_id, const std::string &extra_claims);
// Any request to the file share service (ENDORIUMFORT_FILESHARE_UPSTREAM),
// as a client of its public API (#187). False when not configured or
// unreachable; `out` holds the answer otherwise.
bool fileshare_service_request(
    const std::string &method, const std::string &path, const std::string &body,
    const std::unordered_map<std::string, std::string> &headers,
    HttpProxyResponse &out);
// POST to the file share service's internal API (ENDORIUMFORT_FILESHARE_
// UPSTREAM). False when it is not configured or unreachable.
bool fileshare_internal_post(const std::string &path, const std::string &body,
                             int &status, std::string &response_body);
// "http://host:port" of that service ("" when not configured).
std::string fileshare_internal_base_url();
crow::response issue_fileshare_ticket(AppContext &ctx,
                                      const crow::request &request,
                                      int session_id,
                                      const std::string &extra_claims);
// Asks the file share service to delete the space of a deleted fileshare
// resource (signed purge order, in the background; journaled either way).
void fileshare_purge_space(AppContext &ctx, int resource_id,
                           const std::string &actor, const std::string &role);
// Per-file traceability (#107): a signed audit order sent synchronously to
// the file share service, which answers with the journal lines about a path
// and the journal chain check (JSON body, see fileshare/trace.go). Shared by
// the core search route and the EE evidence pack (pro/fileshare_evidence.cc).
struct FileshareTraceQuery {
  std::string path;   // drive path, "" or "/" = the whole space
  std::string owner;  // drive owner, "" = any
  std::string from;   // RFC 3339, "" = unbounded
  std::string to;
  int limit = 0;  // 0 = service default
};
struct FileshareTrace {
  int status = 0;    // HTTP status (502/503 when the service is unavailable)
  std::string body;  // the service's JSON answer when status == 200
  std::string error;
};
bool fileshare_trace_query_from(const crow::request &request,
                                FileshareTraceQuery &query);
FileshareTrace fileshare_trace_query(AppContext &ctx, int resource_id,
                                     const std::string &actor,
                                     const FileshareTraceQuery &query);

// Open-core extension hook. Registers all premium (Enterprise) route groups.
// The Enterprise build defines it in src/pro/pro_features.cc; the Community
// build links a no-op from src/pro_stub.cc (premium code physically absent).
void register_pro_features(CrowApp &app, AppContext &ctx);

// Global license context, set once in main.cc; read by the middleware gate.
extern AppContext *g_license_ctx;

// Per-route license denial helper (403 machine-readable) for premium handlers
// that share a core URL prefix and can't be gated by the global prefix gate.
crow::response license_denied_response(AppContext &ctx,
                                       const std::string &feature);
