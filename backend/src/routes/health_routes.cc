// ─── EndoriumFort — API routes: Health probe ───
// Split out of the former routes.cc without any logic change; shared
// includes and cross-file helpers live in routes_internal.h.

#include "routes_internal.h"

// ══════════════════════════════════════════════════════════════════════
//  Health
// ══════════════════════════════════════════════════════════════════════

void register_health_routes(CrowApp &app, AppContext &) {
  CROW_ROUTE(app, "/api/health")([] {
    crow::json::wvalue payload;
    payload["status"] = "ok";
    payload["message"] = "EndoriumFort API online";
    payload["version"] = APP_VERSION;
    return payload;
  });
}
