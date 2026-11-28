// ─── EndoriumFort — API routes: Audit log read / export / chain verification
// ─── Split out of the former routes.cc without any logic change; shared
// includes and cross-file helpers live in routes_internal.h.

#include "routes_internal.h"

// ══════════════════════════════════════════════════════════════════════
//  Enterprise Foundations (SSO / SCIM / Integrations)
// ══════════════════════════════════════════════════════════════════════

// ══════════════════════════════════════════════════════════════════════
//  Audit
// ══════════════════════════════════════════════════════════════════════

void register_audit_routes(CrowApp &app, AppContext &ctx) {
  // GET /api/security/alerts
  CROW_ROUTE(app, "/api/audit")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "audit.read"))
          return crow::response(403, "Forbidden");

        AuditEvent event;
        event.id = ctx.next_audit_id.fetch_add(1);
        event.type = "audit.custom";
        event.actor = auth->user;
        event.role = auth->role;
        event.createdAt = now_utc();
        auto body = crow::json::load(request.body);
        if (body) {
          event.payloadJson = request.body;
          event.payloadIsJson = true;
        } else {
          event.payloadJson = request.body;
          event.payloadIsJson = false;
        }
        ctx.append_audit(event);

        crow::json::wvalue payload;
        payload["status"] = "accepted";
        payload["id"] = event.id;
        return crow::response{payload};
      });

  // GET /api/audit — search the on-disk log (active file + archives), newest
  // first. Query: limit (1-500, default 50), cursor (from the previous page's
  // "next"), actor, family, category (failure|admin), from, to, q, session,
  // facets=1 (every actor and family in the log, for the filter menus).
  CROW_ROUTE(app, "/api/audit")([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    if (!has_permission(ctx, *auth, "audit.read"))
      return crow::response(403, "Forbidden");

    const auto &params = request.url_params;
    AuditQuery query;
    std::string error;
    if (!parse_audit_query(
            params.get("limit"), params.get("cursor"), params.get("actor"),
            params.get("family"), params.get("category"), params.get("from"),
            params.get("to"), params.get("q"), params.get("session"),
            params.get("facets"), query, error))
      return crow::response(400, error);

    // Freeze what to read while holding the lock (a line being appended is
    // left out), then search without blocking writers.
    std::vector<std::string> files;
    std::optional<uint64_t> active_size;
    {
      std::lock_guard<std::mutex> lock(ctx.audit_mutex);
      files = audit_log_files(ctx.audit_path);
      std::error_code ec;
      const auto size = std::filesystem::file_size(ctx.audit_path, ec);
      if (!ec) active_size = static_cast<uint64_t>(size);
    }
    if (!files.empty() && files.front() != ctx.audit_path) active_size.reset();
    const AuditPage page = query_audit_files(files, active_size, query);
    if (page.cursorExpired)
      return crow::response(
          410, "This page of the audit log is no longer available");

    crow::json::wvalue payload;
    payload["status"] = "ok";
    payload["items"] = crow::json::wvalue::list();
    int index = 0;
    for (const auto &row : page.items) {
      auto &item = payload["items"][index++];
      item["key"] = row.key;
      item["id"] = row.id;
      item["type"] = row.type;
      item["actor"] = row.actor;
      item["role"] = row.role;
      item["createdAt"] = row.createdAt;
      item["payloadRaw"] = row.payloadRaw;
      item["payloadIsJson"] = row.payloadIsJson;
    }
    if (!page.next.empty()) payload["next"] = page.next;
    if (query.facets) {
      payload["facets"]["actors"] = crow::json::wvalue::list();
      payload["facets"]["families"] = crow::json::wvalue::list();
      int a = 0, f = 0;
      for (const auto &name : page.actors)
        payload["facets"]["actors"][a++] = name;
      for (const auto &name : page.families)
        payload["facets"]["families"][f++] = name;
    }
    return crow::response{payload};
  });

  // GET /api/audit/verify — recompute the tamper-evidence chain over the
  // on-disk audit log and report whether it is intact (PCI 10.5 / NIST AU-9).
  CROW_ROUTE(app, "/api/audit/verify")([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    if (!has_permission(ctx, *auth, "audit.read"))
      return crow::response(403, "Forbidden");

    const auto check = ctx.verify_audit_chain();
    crow::json::wvalue payload;
    payload["status"] = "ok";
    payload["intact"] = check.ok;
    payload["lines"] = check.lines;
    payload["firstBrokenLine"] = check.firstBrokenLine;
    payload["legacyLines"] = check.legacyLines;
    payload["keyed"] = !ctx.audit_hmac_key.empty();
    return crow::response{payload};
  });
}
