#pragma once
// ─── EndoriumFort — Native jump host: allowlist + egress filtering proxy
// ────── A "jumphost" resource opens a desktop whose browser (the RBI Chromium)
// runs on the bastion. It must not become a pivot into the whole internal
// network, so its traffic is confined to an allowlist set by the administrator:
//
//  * Chromium is launched with --proxy-server pointing at a per-session proxy
//    bound on loopback (this file), loopback is forced through it, and every
//    host name resolves to NOTFOUND locally (--host-resolver-rules), so nothing
//    leaves except through the proxy.
//  * The proxy accepts CONNECT (https, wss) and absolute-form plain HTTP
//    requests only to allowlisted host:port pairs. It resolves the name itself,
//    refuses addresses the SSRF guard refuses (loopback, link-local, 0/8 — the
//    bastion's own API listens on loopback), and connects to the address it
//    checked (no DNS-rebinding window).
//
// Allowlist syntax — one entry per line (commas and spaces also separate):
//   intranet.example.lan        exact host, ports 80 and 443
//   *.example.lan               any subdomain (not the bare domain), 80 and 443
//   wiki.example.lan:8443       that port only
//   grafana.lan:*               any port
//   10.20.0.0/16                IPv4 literal hosts in that range (80/443, or
//   :port) https://intranet.lan/path   accepted: scheme and path are ignored,
//   the host
//                               (and an explicit port) are kept
// Lines starting with '#' are comments.

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

struct JumphostRule {
  enum class Kind { Host, Wildcard, Cidr };
  Kind kind = Kind::Host;
  std::string host;   // Host: exact name; Wildcard: suffix without "*."
  uint32_t net = 0;   // Cidr
  uint32_t mask = 0;  // Cidr
  int port = 0;       // 0 = 80 and 443, -1 = any, else that port
  std::string text;   // canonical form, for display / storage
};

struct JumphostAllowlist {
  std::vector<JumphostRule> rules;

  // Parses an allowlist. On error returns nullopt and sets `error` to the
  // offending entry. An empty text gives an empty (deny-all) list.
  static std::optional<JumphostAllowlist> parse(const std::string &text,
                                                std::string &error);
  // Canonical text: one entry per line, deduplicated, order kept.
  std::string canonical() const;
  // Adds the home page host:port (always reachable).
  void allow_exact(const std::string &host, int port);
  // Host is a name or an IP literal (IPv6 without brackets); case-insensitive.
  bool allows(const std::string &host, int port) const;
};

// Events the proxy reports (called from proxy threads).
struct JumphostProxyEvent {
  bool allowed = false;
  std::string host;
  int port = 0;
  std::string reason;  // "not-allowlisted", "unsafe-address", "unresolved",
                       // "connect-failed"
};

class JumphostProxy {
 public:
  using AddressCheck = std::function<bool(const std::string &ip)>;
  using EventSink = std::function<void(const JumphostProxyEvent &)>;
  // Opens the connection to an allowlisted host:port instead of resolving
  // and dialing it here (a relay-bound jump host, #184): returns a connected
  // fd, or -1 with `reason` set. When set, `address_ok` is not consulted;
  // the dialer owns that decision.
  using Dialer = std::function<int(const std::string &host, int port,
                                   std::string &reason)>;

  JumphostProxy(JumphostAllowlist allowlist, AddressCheck address_ok,
                EventSink sink);
  ~JumphostProxy();
  JumphostProxy(const JumphostProxy &) = delete;
  JumphostProxy &operator=(const JumphostProxy &) = delete;

  // Binds 127.0.0.1 on an ephemeral port and starts accepting. Returns the
  // port, or 0 on failure (error set).
  int start(std::string &error);
  // Call before start().
  void set_dialer(Dialer dialer);
  // Stops accepting and closes every relayed connection. Idempotent.
  void stop();
  int port() const;

  // Implementation detail (shared with the connection threads).
  struct Impl;

 private:
  std::shared_ptr<Impl> impl_;
};
