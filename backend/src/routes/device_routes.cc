// ─── EndoriumFort — API routes: Mobile device registration (push notifications
// + signed approvals) ─── Split out of the former routes.cc without any logic
// change; shared includes and cross-file helpers live in routes_internal.h.

#include "routes_internal.h"

// ══════════════════════════════════════════════════════════════════════
//  Mobile device registration (push notifications + signed approvals)
// ══════════════════════════════════════════════════════════════════════

void register_device_routes(CrowApp &app, AppContext &ctx) {
  // POST /api/devices/register — register the caller's mobile device.
  CROW_ROUTE(app, "/api/devices/register")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");

        auto body = crow::json::load(request.body);
        if (!body) return crow::response(400, "Invalid JSON body");

        UserDevice device;
        device.userId = auth->userId;
        device.platform =
            body.has("platform") ? std::string(body["platform"].s()) : "";
        device.label = body.has("label") ? std::string(body["label"].s()) : "";
        device.pushProvider = body.has("pushProvider")
                                  ? std::string(body["pushProvider"].s())
                                  : "none";
        device.pushToken =
            body.has("pushToken") ? std::string(body["pushToken"].s()) : "";
        device.publicKey =
            body.has("publicKey") ? std::string(body["publicKey"].s()) : "";

        if (device.platform != "ios" && device.platform != "android")
          return crow::response(400, "platform must be 'ios' or 'android'");
        if (device.pushProvider != "fcm" && device.pushProvider != "apns" &&
            device.pushProvider != "unifiedpush" &&
            device.pushProvider != "none")
          return crow::response(400, "invalid pushProvider");
        if (device.pushToken.empty() || device.pushToken.size() > 2048)
          return crow::response(400, "pushToken required (max 2048 chars)");
        if (device.label.size() > 128)
          device.label = device.label.substr(0, 128);
        if (device.publicKey.size() > 4096)
          return crow::response(400, "publicKey too large");

        const int id = ctx.register_user_device(device);
        if (id < 0) return crow::response(500, "Failed to register device");

        AuditEvent evt;
        evt.id = ctx.next_audit_id.fetch_add(1);
        evt.type = "device.register";
        evt.actor = auth->user;
        evt.role = auth->role;
        evt.createdAt = now_utc();
        evt.payloadJson = "{\"deviceId\":" + std::to_string(id) +
                          ",\"platform\":\"" + json_escape(device.platform) +
                          "\",\"pushProvider\":\"" +
                          json_escape(device.pushProvider) + "\"}";
        evt.payloadIsJson = true;
        ctx.append_audit(evt);

        crow::json::wvalue payload;
        payload["status"] = "registered";
        payload["id"] = id;
        return crow::response{payload};
      });

  // GET /api/devices — list the caller's registered devices (no push tokens).
  CROW_ROUTE(app, "/api/devices")([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    const auto devices = ctx.list_user_devices(auth->userId);
    crow::json::wvalue payload;
    payload["status"] = "ok";
    payload["items"] = crow::json::wvalue::list();
    int i = 0;
    for (const auto &d : devices) {
      payload["items"][i]["id"] = d.id;
      payload["items"][i]["platform"] = d.platform;
      payload["items"][i]["label"] = d.label;
      payload["items"][i]["pushProvider"] = d.pushProvider;
      payload["items"][i]["createdAt"] = d.createdAt;
      payload["items"][i]["lastSeenAt"] = d.lastSeenAt;
      ++i;
    }
    return crow::response{payload};
  });

  // DELETE /api/devices/<id> — unregister one of the caller's devices.
  CROW_ROUTE(app, "/api/devices/<int>")
      .methods(crow::HTTPMethod::Delete)([&ctx](const crow::request &request,
                                                int device_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!ctx.delete_user_device(auth->userId, device_id))
          return crow::response(404, "Device not found");

        AuditEvent evt;
        evt.id = ctx.next_audit_id.fetch_add(1);
        evt.type = "device.delete";
        evt.actor = auth->user;
        evt.role = auth->role;
        evt.createdAt = now_utc();
        evt.payloadJson = "{\"deviceId\":" + std::to_string(device_id) + "}";
        evt.payloadIsJson = true;
        ctx.append_audit(evt);

        crow::json::wvalue payload;
        payload["status"] = "deleted";
        payload["id"] = device_id;
        return crow::response{payload};
      });
}
