#pragma once
// ─── EndoriumFort — Browser RDP relay (Enterprise, ADR 0001) ────────────
// /api/ws/rdp: the browser's RDP viewer talks to the bastion only; the
// bastion checks the session and relays to the RDP gateway (rdpgate/, its
// own container), which speaks RDP to the server.

#include "security_middleware.h"

struct AppContext;

// Registers the /api/ws/rdp WebSocket route.
void register_rdp_routes(CrowApp &app, AppContext &ctx);
