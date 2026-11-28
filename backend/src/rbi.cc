// ─── EndoriumFort — Remote Browser Isolation (RBI) ───────────────────────────
// A "real" RBI: for an http/https resource the bastion launches a throwaway
// headless Chromium *server-side*, navigates it to the resource URL, and
// streams the rendered pixels to the operator's browser as JPEG frames over a
// WebSocket (Chrome DevTools Protocol screencast). Keyboard/mouse are forwarded
// back as CDP Input events. The client's browser never touches the target site
// — only pixels cross the wire — so hostile web content stays isolated on the
// server.
//
// Transport to Chromium is CDP-over-pipe (`--remote-debugging-pipe`, fd 3/4,
// NUL-delimited JSON): no DevTools TCP port is ever opened and no WebSocket
// *client* library is needed. One ephemeral browser + user-data-dir per
// session, destroyed on close.
//
// This is a CORE feature (shipped in Community Edition too): no license gate.
// It reuses the same session/permission/audit seams as the web SSH terminal.
// Linux only (fork/exec + pipe wiring). On other platforms the WS reports that
// RBI is unavailable.

#include "jumphost.h"
#include "rbi_internal.h"
#include "relay_route.h"

#ifdef EF_RBI

namespace {

// Reduce an untrusted client filename to a safe basename (no path separators,
// no NUL, non-empty, bounded) for use under the session's own temp transfer
// dir.
std::string sanitize_upload_name(const std::string &in) {
  std::string base = in;
  const auto slash = base.find_last_of("/\\");
  if (slash != std::string::npos) base = base.substr(slash + 1);
  std::string out;
  for (char c : base) {
    if (c == '\0' || c == '/' || c == '\\') continue;
    out.push_back(c);
  }
  if (out.empty() || out == "." || out == "..") out = "upload.bin";
  if (out.size() > 200) out = out.substr(0, 200);
  return out;
}

// CDP engine (#110): a received file goes to the page's file picker
// (DOM.setFileInputFiles, all of them once the last of a multiple choice is
// in), or is dropped where the operator dropped it (Input.dispatchDragEvent).
void finish_cdp_upload(const std::shared_ptr<RbiSession> &s) {
  if (s->upload_drop) {
    const int x = static_cast<int>(s->upload_x * s->view_w);
    const int y = static_cast<int>(s->upload_y * s->view_h);
    const std::string data = "{\"items\":[],\"files\":[\"" +
                             json_escape(s->upload_path) +
                             "\"],\"dragOperationsMask\":1}";
    for (const char *t : {"dragEnter", "dragOver", "drop"})
      cdp(s, "Input.dispatchDragEvent",
          std::string("{\"type\":\"") + t + "\",\"x\":" + std::to_string(x) +
              ",\"y\":" + std::to_string(y) + ",\"data\":" + data + "}",
          true);
    return;
  }
  long node = 0;
  std::vector<std::string> paths;
  {
    std::lock_guard<std::mutex> lock(s->picker_mutex);
    auto it = s->pickers.find(s->upload_dialog_seq);
    if (it == s->pickers.end()) return;
    it->second.paths.push_back(s->upload_path);
    if (static_cast<int>(it->second.paths.size()) < it->second.expected) return;
    node = it->second.backend_node_id;
    paths = it->second.paths;
    s->pickers.erase(it);
  }
  std::string list;
  for (const auto &p : paths)
    list += (list.empty() ? "\"" : ",\"") + json_escape(p) + "\"";
  cdp(s, "DOM.setFileInputFiles",
      "{\"files\":[" + list + "],\"backendNodeId\":" + std::to_string(node) +
          "}",
      true);
}

bool has_resource_access(AppContext &ctx, int user_id, const std::string &role,
                         int resource_id) {
  if (resource_id <= 0) return false;
  if (ctx.has_permission(user_id, role, "resources.manage")) return true;
  const auto allowed = ctx.get_resource_permissions(user_id);
  return std::find(allowed.begin(), allowed.end(), resource_id) !=
         allowed.end();
}

void audit(AppContext &ctx, const std::string &type, const std::string &actor,
           const std::string &role, const std::string &json_body) {
  AuditEvent e;
  e.id = ctx.next_audit_id.fetch_add(1);
  e.type = type;
  e.actor = actor;
  e.role = role;
  e.createdAt = now_utc();
  e.payloadJson = json_body;
  e.payloadIsJson = true;
  ctx.append_audit(e);
}

// Auth snapshot handed from onaccept to onopen via the connection userdata.
struct RbiAccept {
  int user_id = 0;
  std::string user;
  std::string role;
};

std::mutex g_conns_mutex;

std::unordered_map<crow::websocket::connection *, std::shared_ptr<RbiSession>>
    g_conns;

// Opens a view-only document (#106) in the isolated browser. The view token
// was issued by the EE viewer route; the seam resolves it for this user.
void start_document_view(AppContext &ctx, crow::websocket::connection &conn,
                         const std::shared_ptr<RbiSession> &s,
                         const std::string &token) {
  int session_id = 0, resource_id = 0;
  std::string url;
  if (!ctx.rbi_view_target ||
      !ctx.rbi_view_target(token, s->auth_user, session_id, resource_id, url)) {
    conn.send_text(
        "{\"type\":\"error\",\"message\":\"Document not available\"}");
    return;
  }
  const auto &cfg = rbi_config();
  if (cfg.engine == "tiles") {
    conn.send_text(
        "{\"type\":\"error\",\"message\":\"The document viewer needs the "
        "cdp engine\"}");
    return;
  }
  s->session_id = session_id;
  s->resource_id = resource_id;
  s->user = s->auth_user;
  s->view_only = true;
  s->view_prefix = url;
  if (cfg.max_sessions > 0) {
    int prev = g_active_sessions.fetch_add(1);
    if (prev >= cfg.max_sessions) {
      g_active_sessions.fetch_sub(1);
      conn.send_text(
          "{\"type\":\"error\",\"message\":\"Server at RBI capacity, "
          "retry shortly\"}");
      return;
    }
    s->counted = true;
  }
  std::string error;
  if (!launch_chromium(s, error)) {
    if (s->counted) {
      g_active_sessions.fetch_sub(1);
      s->counted = false;
    }
    conn.send_text(std::string("{\"type\":\"error\",\"message\":\"") +
                   json_escape(error) + "\"}");
    return;
  }
  audit(ctx, "rbi.open", s->auth_user, s->role,
        std::string("{\"sessionId\":") + std::to_string(session_id) +
            ",\"resourceId\":" + std::to_string(resource_id) +
            ",\"engine\":\"cdp\",\"mode\":\"document-view\"}");
  s->reader = std::thread(run_reader, std::ref(ctx), std::ref(conn), s, url);
}

}  // namespace

#endif  // EF_RBI

void register_rbi_routes(CrowApp &app, AppContext &ctx) {
  // Capability probe so the frontend can show/hide the "isolated browser"
  // action.
  CROW_ROUTE(app, "/api/rbi/capabilities")
      .methods(crow::HTTPMethod::Get)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        crow::json::wvalue payload;
        payload["status"] = "ok";
#ifdef EF_RBI
        payload["enabled"] = true;
        payload["wsPath"] = "/api/ws/rbi";
        payload["transport"] = "cdp-screencast";
        payload["engine"] = rbi_config().engine;
        // File transfer (upload/download) and clipboard paste work on both
        // engines (#110: file pickers, downloads and printing on CDP). The
        // frontend enables its drag-drop / paste handlers from these flags;
        // the Enterprise transfer policy may still refuse each transfer.
        payload["fileTransfer"] = true;
        payload["clipboardPaste"] = true;
        // Native jump host desktop (#86) rides this channel (CDP engine).
        payload["jumphost"] = rbi_config().engine != "tiles";
#else
        payload["enabled"] = false;
        payload["message"] = "RBI is not supported on this platform build.";
#endif
        return crow::response(payload);
      });

#ifdef EF_RBI
  CROW_WEBSOCKET_ROUTE(app, "/api/ws/rbi")
      .onaccept([&ctx](const crow::request &request, void **userdata) {
        if (userdata) *userdata = nullptr;
        auto token = extract_auth_token_from_request(request);
        if (!token || token->empty()) return false;
        auto auth = ctx.find_auth_by_token(*token);
        if (!auth || auth->securitySetupPending) return false;
        if (!ctx.has_permission(*auth, "sessions.create")) return false;
        if (userdata)
          *userdata = new RbiAccept{auth->userId, auth->user, auth->role};
        return true;
      })
      .onopen([&ctx](crow::websocket::connection &conn) {
        auto s = std::make_shared<RbiSession>();
        if (auto *acc = static_cast<RbiAccept *>(conn.userdata())) {
          s->auth_user_id = acc->user_id;
          s->auth_user = acc->user;
          s->role = acc->role;
          delete acc;
          conn.userdata(nullptr);
        }
        std::lock_guard<std::mutex> lock(g_conns_mutex);
        g_conns[&conn] = s;
      })
      .onclose([&ctx](crow::websocket::connection &conn, const std::string &,
                      uint16_t) {
        std::shared_ptr<RbiSession> s;
        {
          std::lock_guard<std::mutex> lock(g_conns_mutex);
          auto it = g_conns.find(&conn);
          if (it != g_conns.end()) {
            s = it->second;
            g_conns.erase(it);
          }
        }
        if (s) {
          const int sid = s->session_id;
          const int rid = s->resource_id;
          const std::string user = s->user, role = s->role;
          teardown(ctx, s);
          if (sid > 0)
            audit(ctx, "rbi.close", user, role,
                  std::string("{\"sessionId\":") + std::to_string(sid) +
                      ",\"resourceId\":" + std::to_string(rid) + "}");
        }
      })
      .onmessage([&ctx](crow::websocket::connection &conn,
                        const std::string &data, bool is_binary) {
        std::shared_ptr<RbiSession> s;
        {
          std::lock_guard<std::mutex> lock(g_conns_mutex);
          auto it = g_conns.find(&conn);
          if (it != g_conns.end()) s = it->second;
        }
        if (!s) return;

        // Binary frames from the client are file-upload chunks (hôte → cible):
        //   [u8 0x10][u32 id][bytes]  — appended to the in-progress upload temp
        //   file.
        if (is_binary) {
          if (!s->running || !s->upload_active || !s->upload_file.is_open())
            return;
          if (data.size() < 5) return;
          const unsigned char *p =
              reinterpret_cast<const unsigned char *>(data.data());
          if (p[0] != 0x10) return;
          const uint32_t id = (uint32_t(p[1]) << 24) | (uint32_t(p[2]) << 16) |
                              (uint32_t(p[3]) << 8) | uint32_t(p[4]);
          if (id != s->upload_id) return;
          const size_t n = data.size() - 5;
          const int64_t cap = int64_t(rbi_config().max_upload_mb) * 1024 * 1024;
          if (cap > 0 && s->upload_written + int64_t(n) > cap) {
            s->upload_file.close();
            s->upload_active = false;
            conn.send_text(
                "{\"type\":\"error\",\"message\":\"Upload exceeds size "
                "limit\"}");
            return;
          }
          s->upload_file.write(data.data() + 5,
                               static_cast<std::streamsize>(n));
          s->upload_written += int64_t(n);
          return;
        }
        const auto j = crow::json::load(data);
        if (!j) {
          conn.send_text("{\"type\":\"error\",\"message\":\"Invalid JSON\"}");
          return;
        }
        const std::string type =
            j.has("type") ? std::string(j["type"].s()) : "";

        if (type == "start") {
          if (s->running) return;
          const auto &cfg = rbi_config();
          if (j.has("view")) {
            if (j.has("width"))
              s->view_w = clamp_dim(j["width"].i(), 320, cfg.max_width);
            if (j.has("height"))
              s->view_h = clamp_dim(j["height"].i(), 240, cfg.max_height);
            start_document_view(ctx, conn, s, std::string(j["view"].s()));
            return;
          }
          if (!j.has("sessionId")) {
            conn.send_text(
                "{\"type\":\"error\",\"message\":\"Missing sessionId\"}");
            return;
          }
          const int session_id = j["sessionId"].i();
          // Clamp the streamed viewport to the configured caps — a smaller
          // frame is cheaper to encode and transfer (lower CPU + latency).
          if (j.has("width"))
            s->view_w = clamp_dim(j["width"].i(), 320, cfg.max_width);
          if (j.has("height"))
            s->view_h = clamp_dim(j["height"].i(), 240, cfg.max_height);

          // Resolve session → resource → URL, and re-check access.
          int resource_id = 0;
          std::string sess_user, host, protocol;
          int port = 0;
          Session found;
          {
            std::lock_guard<std::mutex> lock(ctx.session_mutex);
            auto it = ctx.sessions.find(session_id);
            if (it == ctx.sessions.end() || it->second.status != "active") {
              conn.send_text(
                  "{\"type\":\"error\",\"message\":\"Session not found\"}");
              return;
            }
            found = it->second;
            resource_id = it->second.resourceId;
            sess_user = it->second.user;
            host = it->second.target;
            protocol = to_lower(it->second.protocol);
            port = it->second.port;
          }
          const bool jumphost = (protocol == "jumphost");
          if (protocol != "http" && protocol != "https" && !jumphost) {
            conn.send_text(
                "{\"type\":\"error\",\"message\":\"RBI only applies to "
                "http/https resources\"}");
            return;
          }
          // Defense in depth: the operator must be assigned to this resource
          // (mirrors the check in POST /api/sessions), not just hold
          // sessions.create globally.
          if (!has_resource_access(ctx, s->auth_user_id, s->role,
                                   resource_id)) {
            conn.send_text("{\"type\":\"error\",\"message\":\"Forbidden\"}");
            return;
          }
          // ...and the session must be this person's own, administrators
          // included (see may_drive_session).
          if (!ctx.may_drive_session(s->auth_user, ctx.session_owner(found))) {
            conn.send_text(
                "{\"type\":\"error\",\"message\":\"Session not found\"}");
            return;
          }

          // Build the target URL. A jump host desktop (#86) starts on its
          // home page, stored as a full URL (validated at creation).
          std::string url;
          if (jumphost) {
            const auto home = parse_jumphost_home(host);
            if (!home) {
              conn.send_text(
                  "{\"type\":\"error\",\"message\":\"Invalid jump host home "
                  "page URL\"}");
              return;
            }
            url = home->url;
          } else {
            url = protocol + "://" + host;
            const bool default_port = (protocol == "http" && port == 80) ||
                                      (protocol == "https" && port == 443);
            if (port > 0 && !default_port) url += ":" + std::to_string(port);
            url += "/";
          }

          s->session_id = session_id;
          s->resource_id = resource_id;
          s->user = sess_user;

          // Jump host egress: the browser reaches only the allowlist, through
          // a per-session loopback proxy. The tiles helper has no such
          // control, and the relay route is not wired to it yet.
          if (jumphost) {
            if (cfg.engine == "tiles") {
              conn.send_text(
                  "{\"type\":\"error\",\"message\":\"Jump host requires the "
                  "cdp engine\"}");
              return;
            }
            // Behind a relay (#184): every allowlisted destination is opened
            // through the resource's relay, never directly.
            const bool relayed = relay_route::bound(ctx, resource_id);
            if (relayed && !relay_route::online(ctx, resource_id)) {
              conn.send_text(
                  "{\"type\":\"error\",\"message\":\"" +
                  json_escape(relay_route::message("relay_offline")) + "\"}");
              return;
            }
            const auto home = parse_jumphost_home(host);
            std::string allow_text;
            Resource jump_resource;
            {
              std::lock_guard<std::mutex> lock(ctx.resource_mutex);
              auto rit = ctx.resources.find(resource_id);
              if (rit != ctx.resources.end()) {
                allow_text = rit->second.jumphostAllowlist;
                jump_resource = rit->second;
              }
            }
            std::string bad;
            auto list = JumphostAllowlist::parse(allow_text, bad);
            if (!list)
              list =
                  JumphostAllowlist{};  // stored canonical; deny-all fallback
            list->allow_exact(home->host, home->port);
            s->jumphost = true;
            s->home_url = url;
            s->allowlist = *list;
            s->sink = std::make_shared<JumphostSink>();
            s->sink->conn = &conn;
            std::weak_ptr<RbiSession> weak = s;
            AppContext *ctxp = &ctx;
            s->egress = std::make_unique<JumphostProxy>(
                *list,
                [ctxp](const std::string &ip) {
                  return ctxp->is_safe_target(ip, false);
                },
                [ctxp, weak](const JumphostProxyEvent &ev) {
                  if (ev.allowed) return;
                  if (auto live = weak.lock())
                    report_jumphost_block(*ctxp, live, ev.host, ev.port,
                                          ev.reason);
                });
            if (relayed) {
              const int sid = session_id;
              s->egress->set_dialer(
                  [ctxp, jump_resource, sid](const std::string &h, int p,
                                             std::string &reason) {
                    // Names are resolved behind the relay: only the name itself
                    // can be checked here (loopback, metadata names).
                    if (!ctxp->is_safe_target(h, false)) {
                      reason = "unsafe-address";
                      return -1;
                    }
                    std::string code;
                    const int fd = relay_route::dial_to(*ctxp, jump_resource, h,
                                                        p, sid, 10000, code);
                    if (fd < 0) reason = "relay-" + code;
                    return fd;
                  });
            }
            std::string perr;
            s->egress_port = s->egress->start(perr);
            if (s->egress_port <= 0) {
              s->egress.reset();
              conn.send_text(std::string("{\"type\":\"error\",\"message\":\"") +
                             json_escape(perr) + "\"}");
              return;
            }
          }

          // Server-side sign-in (#134, CDP engine): the Enterprise module
          // hands over the plan; the browser starts on the sign-in page.
          std::string start_url = url;
          if (cfg.engine != "tiles" && ctx.web_login_plan && !jumphost) {
            Resource resource;
            bool found_resource = false;
            {
              std::lock_guard<std::mutex> lock(ctx.resource_mutex);
              auto rit = ctx.resources.find(resource_id);
              if (rit != ctx.resources.end()) {
                resource = rit->second;
                found_resource = true;
              }
            }
            if (found_resource &&
                ctx.web_login_plan(resource, sess_user, "rbi", s->login) &&
                (s->login.mode == "basic" || s->login.mode == "form")) {
              s->login_origin = url.substr(0, url.size() - 1);
              if (!s->login.url.empty())
                start_url = s->login_origin + s->login.url;
              s->login_state = 1;
            }
          }

          // Behind a relay (#160): the target is reached only through a
          // loopback listener for this session that dials the relay (the
          // CDP engine's Chromium gets it in a PAC script); never directly.
          if (!jumphost && relay_route::bound(ctx, resource_id)) {
            Resource relayed;
            bool found_relayed = false;
            {
              std::lock_guard<std::mutex> lock(ctx.resource_mutex);
              auto rit = ctx.resources.find(resource_id);
              if (rit != ctx.resources.end()) {
                relayed = rit->second;
                found_relayed = true;
              }
            }
            std::function<void()> close_proxy;
            const int proxy_port =
                found_relayed && cfg.engine != "tiles" && ctx.relay_local_proxy
                    ? ctx.relay_local_proxy(relayed, session_id, close_proxy)
                    : 0;
            if (proxy_port <= 0) {
              conn.send_text(
                  "{\"type\":\"error\",\"message\":\"" +
                  json_escape(relay_route::message("relay_unavailable")) +
                  "\"}");
              return;
            }
            s->relay_close = close_proxy;
            s->proxy_pac = rbi_relay_pac(host, proxy_port);
          }

          // Concurrency cap: bound the number of simultaneous server-side
          // browsers so a burst of RBI sessions can't exhaust host RAM/CPU.
          if (cfg.max_sessions > 0) {
            int prev = g_active_sessions.fetch_add(1);
            if (prev >= cfg.max_sessions) {
              g_active_sessions.fetch_sub(1);
              if (s->relay_close) s->relay_close();
              conn.send_text(
                  "{\"type\":\"error\",\"message\":\"Server at RBI capacity, "
                  "retry shortly\"}");
              return;
            }
            s->counted = true;
          }

          const bool tiles = (cfg.engine == "tiles");
          std::string error;
          const bool launched =
              tiles ? launch_helper(s, url, error) : launch_chromium(s, error);
          if (launched && jumphost) s->files_dir = s->user_data_dir + "/files";
          if (!launched) {
            if (s->counted) {
              g_active_sessions.fetch_sub(1);
              s->counted = false;
            }
            if (s->egress) {
              s->egress->stop();
              s->egress.reset();
            }
            conn.send_text(std::string("{\"type\":\"error\",\"message\":\"") +
                           json_escape(error) + "\"}");
            return;
          }

          // Premium: start graphical recording if the pro module is present and
          // the license entitles it (no-op / returns 0 otherwise).
          if (ctx.rbi_recording_open) {
            s->rec_handle =
                ctx.rbi_recording_open(session_id, s->view_w, s->view_h,
                                       "RBI " + url, tiles ? "tiles" : "mjpeg");
          }

          audit(ctx, "rbi.open", sess_user, s->role,
                std::string("{\"sessionId\":") + std::to_string(session_id) +
                    ",\"resourceId\":" + std::to_string(resource_id) +
                    ",\"url\":\"" + json_escape(url) + "\",\"engine\":\"" +
                    (tiles ? "tiles" : "cdp") + "\",\"kind\":\"" +
                    (jumphost ? "jumphost" : "web") + "\",\"recording\":" +
                    (s->rec_handle ? "true" : "false") + "}");

          if (tiles)
            s->reader =
                std::thread(run_tile_reader, std::ref(ctx), std::ref(conn), s);
          else
            s->reader = std::thread(run_reader, std::ref(ctx), std::ref(conn),
                                    s, start_url);
          return;
        }

        if (!s->running) return;
        const auto &cfg = rbi_config();
        const bool tiles = (cfg.engine == "tiles");

        // Document viewer: scrolling, clicks and plain navigation keys only —
        // no paste, no typing, no Ctrl/Alt/Meta shortcuts (save, print…).
        if (s->view_only) {
          if (type == "paste" || type == "text" ||
              type.rfind("upload", 0) == 0 || type == "file-pick-cancel")
            return;
          if (type == "key" && j.has("modifiers") &&
              (j["modifiers"].i() & 7) != 0)
            return;
        }

        // ── Clipboard paste (hôte → page isolée) — both engines ──
        if (type == "paste") {
          const std::string text =
              j.has("text") ? std::string(j["text"].s()) : "";
          if (text.empty() || text.size() > kMaxClipboardBytes) return;
          if (ctx.rbi_transfer_check &&
              !ctx.rbi_transfer_check(s->session_id, "paste", "",
                                      static_cast<int64_t>(text.size()))) {
            audit_clipboard(ctx, s, "paste", text, false);
            conn.send_text(
                "{\"type\":\"error\",\"message\":\"Paste blocked by policy\"}");
            return;
          }
          audit_clipboard(ctx, s, "paste", text, true);
          if (tiles) {
            send_helper_input(s, "P " + base64_encode(text));
          } else if (!page_session(s).empty()) {
            cdp(s, "Input.insertText",
                std::string("{\"text\":\"") + json_escape(text) + "\"}", true);
          }
          return;
        }

        // ── Typed text (robust keyboard: letters/AltGr/accents/IME come here
        // as
        //    composed text, not keystrokes). Not DLP-gated — that's `paste`. ──
        if (type == "text") {
          const std::string text =
              j.has("text") ? std::string(j["text"].s()) : "";
          if (text.empty()) return;
          if (tiles) {
            send_helper_input(s, "T " + base64_encode(text));
          } else if (!page_session(s).empty()) {
            cdp(s, "Input.insertText",
                std::string("{\"text\":\"") + json_escape(text) + "\"}", true);
          }
          return;
        }

        // ── JavaScript dialog answered by the operator (CDP engine, #110) ──
        if (type == "dialog-answer") {
          std::string session;
          {
            std::lock_guard<std::mutex> lock(s->page_mutex);
            session = s->dialog_session;
            s->dialog_session.clear();
          }
          if (session.empty()) return;
          const bool accept = j.has("accept") && j["accept"].b();
          std::string text = j.has("text") ? std::string(j["text"].s()) : "";
          if (text.size() > 4096) text.resize(4096);
          cdp_to(s, session, "Page.handleJavaScriptDialog",
                 std::string("{\"accept\":") + (accept ? "true" : "false") +
                     ",\"promptText\":\"" + json_escape(text) + "\"}");
          return;
        }

        // ── Jump host browser chrome (#86): address bar, history, new page ──
        if (s->jumphost && !tiles &&
            (type == "navigate" || type == "back" || type == "forward" ||
             type == "reload" || type == "home" || type == "tab-new")) {
          std::string url = s->home_url;
          const std::string asked =
              j.has("url") ? std::string(j["url"].s()) : "";
          if (type == "navigate" || (type == "tab-new" && !asked.empty())) {
            // http(s) only, and only the allowlist (the egress proxy refuses
            // the rest anyway; this answers at once).
            const auto u = parse_jumphost_home(asked);
            if (!u) {
              conn.send_text(
                  "{\"type\":\"notice\",\"message\":\"Only http and https "
                  "addresses are allowed\"}");
              return;
            }
            if (!s->allowlist.allows(u->host, u->port)) {
              if (!report_jumphost_block(ctx, s, u->host, u->port,
                                         "address-bar"))
                conn.send_text(
                    std::string("{\"type\":\"blocked\",\"host\":\"") +
                    json_escape(u->host) +
                    "\",\"port\":" + std::to_string(u->port) +
                    ",\"reason\":\"not-allowlisted\"}");
              return;
            }
            url = u->url;
          }
          if (type == "navigate" || type == "home")
            cdp(s, "Page.navigate", "{\"url\":\"" + json_escape(url) + "\"}",
                true);
          else if (type == "reload")
            cdp(s, "Page.reload", "{}", true);
          else if (type == "back" || type == "forward")
            cdp(s, "Runtime.evaluate",
                std::string("{\"expression\":\"history.") + type + "()\"}",
                true);
          else  // tab-new: a page of its own, shown over the current one
            cdp(s, "Target.createTarget",
                "{\"url\":\"" + json_escape(url) + "\"}", false);
          return;
        }

        // ── Jump host Files window: the user's file share drive (#187) ──
        if (s->jumphost && !tiles && type.rfind("drive-", 0) == 0) {
          drive_command(ctx, s, type, j);
          return;
        }

        // ── Jump host Files window (#182): the session folder ──
        if (s->jumphost && !tiles && type.rfind("files-", 0) == 0) {
          if (s->files_dir.empty()) return;
          const std::string name =
              j.has("name") ? std::string(j["name"].s()) : "";
          const bool valid = !name.empty() && files_safe_name(name) == name;
          const std::string path = s->files_dir + "/" + name;
          std::error_code ec;
          if (type == "files-list") {
            conn.send_text(files_list_message(s));
          } else if (type == "files-get") {
            if (valid) files_send_to_operator(ctx, s, name);
          } else if (type == "files-delete") {
            if (!valid || !std::filesystem::is_regular_file(path, ec)) return;
            const auto size = std::filesystem::file_size(path, ec);
            std::filesystem::remove(path, ec);
            files_audit(ctx, s, "delete", name,
                        ec ? 0 : static_cast<int64_t>(size));
            conn.send_text(files_list_message(s));
          } else if (type == "files-rename") {
            const std::string to =
                files_safe_name(j.has("to") ? std::string(j["to"].s()) : "");
            if (!valid || to.empty() || to == name ||
                !std::filesystem::is_regular_file(path, ec))
              return;
            if (std::filesystem::exists(s->files_dir + "/" + to, ec)) {
              conn.send_text(
                  "{\"type\":\"notice\",\"message\":\"A file with this name "
                  "already exists\"}");
              return;
            }
            std::filesystem::rename(path, s->files_dir + "/" + to, ec);
            if (!ec)
              files_audit(ctx, s, "rename", name, 0,
                          ",\"to\":\"" + json_escape(to) + "\"");
            conn.send_text(files_list_message(s));
          } else if (type == "files-pick") {
            // The page's file picker takes files from the session folder.
            const uint32_t seq = j.has("dialogSeq")
                                     ? static_cast<uint32_t>(j["dialogSeq"].i())
                                     : 0;
            std::vector<std::string> paths, names;
            if (j.has("names")) {
              for (const auto &n : j["names"]) {
                const std::string one = std::string(n.s());
                if (one.empty() || files_safe_name(one) != one) continue;
                if (!std::filesystem::is_regular_file(s->files_dir + "/" + one,
                                                      ec))
                  continue;
                paths.push_back(s->files_dir + "/" + one);
                names.push_back(one);
              }
            }
            long node = 0;
            {
              std::lock_guard<std::mutex> lock(s->picker_mutex);
              auto it = s->pickers.find(seq);
              if (it == s->pickers.end()) return;
              node = it->second.backend_node_id;
              if (!it->second.multiple && paths.size() > 1)
                paths.resize(1), names.resize(1);
              s->pickers.erase(it);
            }
            if (paths.empty()) return;
            std::string list;
            for (const auto &p : paths)
              list += (list.empty() ? "\"" : ",\"") + json_escape(p) + "\"";
            cdp(s, "DOM.setFileInputFiles",
                "{\"files\":[" + list +
                    "],\"backendNodeId\":" + std::to_string(node) + "}",
                true);
            for (const auto &n : names) files_audit(ctx, s, "to-page", n, 0);
          }
          return;
        }

        // ── Close the page shown when it covers another (a popup or a tab the
        // page opened, #110): the one under it comes back. ──
        if (type == "close-tab" && !tiles) {
          bool stacked;
          {
            std::lock_guard<std::mutex> lock(s->page_mutex);
            stacked = !s->page_stack.empty();
          }
          if (stacked) cdp(s, "Page.close", "", true);
          return;
        }

        // ── File upload (hôte → cible), both engines ──
        if (type == "upload-begin") {
          if (s->upload_active && s->upload_file.is_open())
            s->upload_file.close();
          const uint32_t id =
              j.has("id") ? static_cast<uint32_t>(j["id"].i()) : 0;
          const std::string name = sanitize_upload_name(
              j.has("name") ? std::string(j["name"].s()) : "upload.bin");
          const int64_t size =
              j.has("size") ? static_cast<int64_t>(j["size"].i()) : 0;
          if (ctx.rbi_transfer_check &&
              !ctx.rbi_transfer_check(s->session_id, "upload", name, size)) {
            conn.send_text(
                "{\"type\":\"error\",\"message\":\"Upload blocked by "
                "policy\"}");
            return;
          }
          s->transfer_dir = s->user_data_dir + "/transfer";
          std::error_code ec;
          std::filesystem::create_directories(s->transfer_dir, ec);
          // Jump host Files window (#182): into the session folder, not to
          // the page.
          s->upload_to_folder = s->jumphost && !tiles &&
                                !s->files_dir.empty() && j.has("toFolder") &&
                                j["toFolder"].b();
          if (s->upload_to_folder) {
            s->upload_path = files_unique_path(s, name);
          } else {
            // Each upload in its own directory: the page sees the file under
            // its own name (#110).
            const std::string up_dir =
                s->transfer_dir + "/" + std::to_string(id);
            std::filesystem::create_directories(up_dir, ec);
            s->upload_path = up_dir + "/" + name;
          }
          s->upload_file.open(s->upload_path,
                              std::ios::binary | std::ios::trunc);
          if (!s->upload_file) {
            conn.send_text(
                "{\"type\":\"error\",\"message\":\"Cannot stage upload\"}");
            return;
          }
          s->upload_active = true;
          s->upload_id = id;
          s->upload_name = name;
          s->upload_size = size;
          s->upload_written = 0;
          s->upload_drop = j.has("drop") && j["drop"].b();
          s->upload_x = j.has("x") ? j["x"].d() : 0.0;
          s->upload_y = j.has("y") ? j["y"].d() : 0.0;
          s->upload_dialog_seq = j.has("dialogSeq")
                                     ? static_cast<uint32_t>(j["dialogSeq"].i())
                                     : 0;
          if (!tiles && s->upload_dialog_seq && j.has("count")) {
            std::lock_guard<std::mutex> lock(s->picker_mutex);
            auto it = s->pickers.find(s->upload_dialog_seq);
            if (it != s->pickers.end())
              it->second.expected =
                  it->second.multiple
                      ? std::clamp(static_cast<int>(j["count"].i()), 1, 100)
                      : 1;
          }
          return;
        }
        if (type == "upload-end") {
          if (!s->upload_active) return;
          const uint32_t id =
              j.has("id") ? static_cast<uint32_t>(j["id"].i()) : 0;
          if (id != s->upload_id) return;
          if (s->upload_file.is_open()) s->upload_file.close();
          s->upload_active = false;
          if (s->upload_to_folder) {
            s->upload_to_folder = false;
            files_audit(
                ctx, s, "from-operator",
                std::filesystem::path(s->upload_path).filename().string(),
                s->upload_written);
            conn.send_text(files_list_message(s));
            conn.send_text(
                "{\"type\":\"status\",\"message\":\"upload complete\"}");
            return;
          }
          if (!tiles) {
            finish_cdp_upload(s);
            conn.send_text(
                "{\"type\":\"status\",\"message\":\"upload complete\"}");
            return;
          }
          if (s->upload_drop) {
            const int x = static_cast<int>(s->upload_x * s->view_w);
            const int y = static_cast<int>(s->upload_y * s->view_h);
            std::ostringstream o;
            o << "U " << s->upload_id << ' ' << x << ' ' << y << ' '
              << base64_encode(s->upload_path) << ' '
              << base64_encode(s->upload_name);
            send_helper_input(s, o.str());
          } else {
            std::ostringstream o;
            o << "F " << s->upload_dialog_seq << ' '
              << base64_encode(s->upload_path);
            send_helper_input(s, o.str());
          }
          conn.send_text(
              "{\"type\":\"status\",\"message\":\"upload complete\"}");
          return;
        }
        if (type == "upload-cancel") {
          if (s->upload_file.is_open()) s->upload_file.close();
          const bool was_dialog = s->upload_active && !s->upload_drop;
          const uint32_t seq = s->upload_dialog_seq;
          s->upload_active = false;
          if (!tiles) {
            std::lock_guard<std::mutex> lock(s->picker_mutex);
            s->pickers.erase(seq);
            return;
          }
          if (was_dialog && seq)
            send_helper_input(s, "F " + std::to_string(seq) + " -");
          return;
        }
        if (type == "file-pick-cancel") {
          const uint32_t seq = j.has("dialogSeq")
                                   ? static_cast<uint32_t>(j["dialogSeq"].i())
                                   : 0;
          if (!tiles) {  // the page's picker was intercepted: nothing to close
            std::lock_guard<std::mutex> lock(s->picker_mutex);
            s->pickers.erase(seq);
            return;
          }
          send_helper_input(s, "F " + std::to_string(seq) + " -");
          return;
        }

        // "tiles" engine: forward input to the helper as simple space-delimited
        // lines (trivially parseable in the helper, no JSON dep). We pass pixel
        // coords scaled from the client's normalized ones (the helper owns the
        // surface). Formats:
        //   M <event> <x> <y> <button> <clickCount> <dx> <dy> <buttons>
        //                                                    event=move|down|up|wheel
        //   K <event> <keyCode> <modifiers> <textB64> event=down|up|char R <w>
        //   <h>
        if (cfg.engine == "tiles") {
          if (type == "mouse") {
            const double nx = j.has("x") ? j["x"].d() : 0.0;
            const double ny = j.has("y") ? j["y"].d() : 0.0;
            const int x = static_cast<int>(nx * s->view_w);
            const int y = static_cast<int>(ny * s->view_h);
            std::string ev = j.has("event") ? std::string(j["event"].s()) : "";
            std::string button =
                j.has("button") ? std::string(j["button"].s()) : "none";
            const int cc = j.has("clickCount") ? j["clickCount"].i() : 0;
            const int dx =
                j.has("deltaX") ? static_cast<int>(j["deltaX"].d()) : 0;
            const int dy =
                j.has("deltaY") ? static_cast<int>(j["deltaY"].d()) : 0;
            // Which buttons are held, so the helper can tell a drag from a
            // hover.
            const int buttons = j.has("buttons") ? j["buttons"].i() : 0;
            std::ostringstream o;
            o << "M " << ev << ' ' << x << ' ' << y << ' ' << button << ' '
              << cc << ' ' << dx << ' ' << dy << ' ' << buttons;
            send_helper_input(s, o.str());
          } else if (type == "key") {
            std::string ev = j.has("event") ? std::string(j["event"].s()) : "";
            const std::string text =
                j.has("text") ? std::string(j["text"].s()) : "";
            const int vk = j.has("keyCode") ? j["keyCode"].i() : 0;
            const int mods = j.has("modifiers") ? j["modifiers"].i() : 0;
            std::ostringstream o;
            o << "K " << ev << ' ' << vk << ' ' << mods << ' '
              << (text.empty() ? std::string("-") : base64_encode(text));
            send_helper_input(s, o.str());
          } else if (type == "resize") {
            if (j.has("width"))
              s->view_w = clamp_dim(j["width"].i(), 320, cfg.max_width);
            if (j.has("height"))
              s->view_h = clamp_dim(j["height"].i(), 240, cfg.max_height);
            std::ostringstream o;
            o << "R " << s->view_w << ' ' << s->view_h;
            send_helper_input(s, o.str());
          }
          return;
        }

        if (page_session(s).empty()) return;

        if (type == "mouse") {
          // Client sends normalized coords in [0,1]; scale to the CDP viewport.
          double nx = j.has("x") ? j["x"].d() : 0.0;
          double ny = j.has("y") ? j["y"].d() : 0.0;
          const int x = static_cast<int>(nx * s->view_w);
          const int y = static_cast<int>(ny * s->view_h);
          const std::string ev =
              j.has("event") ? std::string(j["event"].s()) : "";
          std::string cdp_type;
          if (ev == "move")
            cdp_type = "mouseMoved";
          else if (ev == "down")
            cdp_type = "mousePressed";
          else if (ev == "up")
            cdp_type = "mouseReleased";
          else if (ev == "wheel")
            cdp_type = "mouseWheel";
          else
            return;
          std::string button =
              j.has("button") ? std::string(j["button"].s()) : "none";
          if (button != "left" && button != "right" && button != "middle" &&
              button != "none")
            button = "none";
          const int click_count = j.has("clickCount") ? j["clickCount"].i() : 0;
          // `buttons` is what tells Chromium a move is a drag; without it every
          // mouseMoved reads as a hover and text can never be selected.
          const int buttons = j.has("buttons") ? j["buttons"].i() : 0;
          const int modifiers = j.has("modifiers") ? j["modifiers"].i() : 0;
          std::ostringstream p;
          p << "{\"type\":\"" << cdp_type << "\",\"x\":" << x << ",\"y\":" << y
            << ",\"button\":\"" << button << "\",\"buttons\":" << buttons
            << ",\"modifiers\":" << modifiers
            << ",\"clickCount\":" << click_count;
          if (cdp_type == "mouseWheel") {
            const double dx = j.has("deltaX") ? j["deltaX"].d() : 0.0;
            const double dy = j.has("deltaY") ? j["deltaY"].d() : 0.0;
            p << ",\"deltaX\":" << dx << ",\"deltaY\":" << dy;
          }
          p << "}";
          cdp(s, "Input.dispatchMouseEvent", p.str(), true);
          return;
        }

        if (type == "key") {
          const std::string ev =
              j.has("event") ? std::string(j["event"].s()) : "";
          std::string cdp_type;
          if (ev == "down")
            cdp_type = "keyDown";
          else if (ev == "up")
            cdp_type = "keyUp";
          else if (ev == "char")
            cdp_type = "char";
          else
            return;
          const std::string key = j.has("key") ? std::string(j["key"].s()) : "";
          const std::string code =
              j.has("code") ? std::string(j["code"].s()) : "";
          const std::string text =
              j.has("text") ? std::string(j["text"].s()) : "";
          const int vk = j.has("keyCode") ? j["keyCode"].i() : 0;
          const int modifiers = j.has("modifiers") ? j["modifiers"].i() : 0;
          std::ostringstream p;
          p << "{\"type\":\"" << cdp_type << "\",\"modifiers\":" << modifiers;
          if (!key.empty()) p << ",\"key\":\"" << json_escape(key) << "\"";
          if (!code.empty()) p << ",\"code\":\"" << json_escape(code) << "\"";
          if (!text.empty()) p << ",\"text\":\"" << json_escape(text) << "\"";
          if (vk > 0)
            p << ",\"windowsVirtualKeyCode\":" << vk
              << ",\"nativeVirtualKeyCode\":" << vk;
          // Enter carries no text from the client (it is a control key), but
          // Chromium only inserts a newline or submits a form when the event
          // carries one. Supply it here rather than trusting every caller.
          if (text.empty() && vk == 13 && cdp_type != "keyUp")
            p << ",\"text\":\"\\r\",\"unmodifiedText\":\"\\r\"";
          // Headless Chromium runs no editing command for a shortcut unless
          // the event names it: Ctrl/Cmd+C, X and A (#181). Not with Alt
          // (AltGr), and the document viewer never gets here with Ctrl.
          if (cdp_type == "keyDown" && (modifiers & (2 | 4)) &&
              !(modifiers & 1)) {
            const std::string k = to_lower(key);
            if (k == "c")
              p << ",\"commands\":[\"copy\"]";
            else if (k == "x")
              p << ",\"commands\":[\"cut\"]";
            else if (k == "a")
              p << ",\"commands\":[\"selectAll\"]";
          }
          p << "}";
          cdp(s, "Input.dispatchKeyEvent", p.str(), true);
          return;
        }

        if (type == "resize") {
          if (j.has("width")) s->view_w = clamp_dim(j["width"].i(), 320, 1920);
          if (j.has("height"))
            s->view_h = clamp_dim(j["height"].i(), 240, 1200);
          send_device_metrics(s);
          start_screencast(s);  // re-issue with the new max dimensions
          return;
        }
      });
#else
  CROW_ROUTE(app, "/api/ws/rbi")([] {
    crow::json::wvalue payload;
    payload["status"] = "error";
    payload["message"] = "RBI is unavailable on this platform build.";
    return crow::response{501, payload};
  });
#endif
}
