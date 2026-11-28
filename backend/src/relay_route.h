// ─── EndoriumFort — Resources reached through a relay (#114, #160) ─────
//
// A resource bound to a relay (Enterprise) is reached only through that
// relay's outbound link, never directly: when the relay is offline the
// session is refused. The link itself is EE (pro/relay_tunnel.cc fills
// ctx.relay_dial); the routing decision is core because every connector
// must make it.
#pragma once

#include <mutex>
#include <string>

#include "app_context.h"
#include "fileshare_target.h"

namespace relay_route {

inline bool bound(AppContext &ctx, int resource_id) {
  if (resource_id <= 0) return false;
  std::lock_guard<std::mutex> lock(ctx.relay_mutex);
  auto it = ctx.resource_relay_bindings.find(resource_id);
  return it != ctx.resource_relay_bindings.end() && !it->second.empty();
}

// The host and port a resource's sessions really dial (#162): a file share
// target is an smb:// URL, some targets carry "host:port" or a URL.
inline bool endpoint(const Resource &r, std::string &host, int &port) {
  if (is_smb_target(r.target)) {
    const auto smb = parse_smb_target(r.target);
    if (!smb) return false;
    host = smb->host;
    port = smb->port;
    return true;
  }
  std::string t = r.target;
  port = r.port;
  if (const auto scheme = t.find("://"); scheme != std::string::npos) {
    t = t.substr(scheme + 3);
    if (const auto slash = t.find('/'); slash != std::string::npos)
      t = t.substr(0, slash);
  }
  if (!t.empty() && t.front() == '[') {  // [v6]:port
    const auto close = t.find(']');
    if (close == std::string::npos) return false;
    if (close + 2 < t.size() && t[close + 1] == ':')
      port = std::atoi(t.c_str() + close + 2);
    t = t.substr(1, close - 1);
  } else if (const auto colon = t.rfind(':'); colon != std::string::npos &&
                                              t.find(':') == colon &&
                                              colon + 1 < t.size()) {
    port = std::atoi(t.c_str() + colon + 1);
    t = t.substr(0, colon);
  }
  host = t;
  return !host.empty() && port > 0 && port <= 65535;
}

inline bool online(AppContext &ctx, int resource_id) {
  return ctx.relay_online && ctx.relay_online(resource_id);
}

// A connected socket to the resource through its relay, or -1 with *code
// set. Blocks up to timeout_ms: never call it on a Crow I/O thread (see
// AppContext::relay_dial).
inline int dial(AppContext &ctx, const Resource &resource, int session_id,
                int timeout_ms, std::string &code) {
  if (!ctx.relay_dial) {
    code = "relay_unavailable";
    return -1;
  }
  return ctx.relay_dial(resource, session_id, timeout_ms, &code);
}

// A socket to `host:port` through the relay of `resource` (#184, amends
// ADR 0002): for a jump host, whose allowlist names several destinations
// behind the same relay. The caller has already decided the destination is
// allowed (the jump host allowlist); the relay's own --allow-target still
// applies. Same threading rule as dial().
inline int dial_to(AppContext &ctx, const Resource &resource,
                   const std::string &host, int port, int session_id,
                   int timeout_ms, std::string &code) {
  Resource to = resource;
  to.target = host.find(':') != std::string::npos ? "[" + host + "]" : host;
  to.port = port;
  return dial(ctx, to, session_id, timeout_ms, code);
}

// What the user is told when a relay cannot carry the session.
inline std::string message(const std::string &code) {
  if (code == "relay_offline" || code == "relay_unavailable")
    return "The relay for this resource is offline: the session cannot be "
           "opened.";
  if (code == "timeout")
    return "The relay for this resource did not answer in time.";
  if (code == "target not allowed")
    return "The relay for this resource does not allow this target "
           "(--allow-target).";
  if (code == "cannot reach target")
    return "The relay cannot reach this resource on its network.";
  return "The relay for this resource could not open the connection (" + code +
         ").";
}

constexpr int kDialTimeoutMs = 15000;

}  // namespace relay_route
