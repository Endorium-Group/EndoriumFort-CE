// ─── EndoriumFort — Native jump host: allowlist + egress filtering proxy
// ────── See jumphost.h for the model. The allowlist parser is portable; the
// proxy is POSIX only (like the RBI engine it serves).

#include "jumphost.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_set>

#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#define EF_JUMPHOST_PROXY 1
#endif

namespace {

std::string lower(std::string v) {
  std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return v;
}

std::string trim(const std::string &v) {
  size_t a = 0, b = v.size();
  while (a < b && std::isspace(static_cast<unsigned char>(v[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(v[b - 1]))) --b;
  return v.substr(a, b - a);
}

bool all_digits(const std::string &v) {
  return !v.empty() && std::all_of(v.begin(), v.end(), [](unsigned char c) {
    return std::isdigit(c) != 0;
  });
}

// Host names: letters, digits, '-', '_' and dots; no empty label.
bool valid_hostname(const std::string &h) {
  if (h.empty() || h.size() > 253 || h.front() == '.' || h.back() == '.')
    return false;
  if (h.find("..") != std::string::npos) return false;
  return std::all_of(h.begin(), h.end(), [](unsigned char c) {
    return std::isalnum(c) || c == '-' || c == '.' || c == '_';
  });
}

bool parse_ipv4(const std::string &h, uint32_t &out) {
#ifdef EF_JUMPHOST_PROXY
  in_addr a{};
  if (inet_pton(AF_INET, h.c_str(), &a) != 1) return false;
  out = ntohl(a.s_addr);
  return true;
#else
  // Portable fallback: dotted quad only.
  unsigned v[4];
  char tail;
  if (std::sscanf(h.c_str(), "%u.%u.%u.%u%c", &v[0], &v[1], &v[2], &v[3],
                  &tail) != 4)
    return false;
  for (unsigned x : v)
    if (x > 255) return false;
  out = (v[0] << 24) | (v[1] << 16) | (v[2] << 8) | v[3];
  return true;
#endif
}

bool looks_ipv6(const std::string &h) {
  return std::count(h.begin(), h.end(), ':') >= 2 &&
         std::all_of(h.begin(), h.end(), [](unsigned char c) {
           return std::isxdigit(c) || c == ':' || c == '.';
         });
}

// Normalise a host as it appears in a request: lower case, no brackets, no
// trailing dot.
std::string norm_host(std::string h) {
  h = lower(trim(h));
  if (h.size() >= 2 && h.front() == '[' && h.back() == ']')
    h = h.substr(1, h.size() - 2);
  while (!h.empty() && h.back() == '.') h.pop_back();
  return h;
}

std::string port_suffix(int port) {
  if (port == 0) return "";
  if (port < 0) return ":*";
  return ":" + std::to_string(port);
}

bool parse_entry(std::string entry, JumphostRule &rule) {
  bool had_scheme = false;
  const auto sep = entry.find("://");
  if (sep != std::string::npos) {
    const std::string scheme = lower(entry.substr(0, sep));
    if (scheme != "http" && scheme != "https" && scheme != "ws" &&
        scheme != "wss")
      return false;
    entry = entry.substr(sep + 3);
    had_scheme = true;
  }

  // CIDR (IPv4 only), recognised before paths are stripped.
  const auto slash = entry.find('/');
  if (!had_scheme && slash != std::string::npos) {
    const std::string addr = entry.substr(0, slash);
    const std::string bits = entry.substr(slash + 1);
    uint32_t ip = 0;
    if (parse_ipv4(addr, ip) && all_digits(bits) && bits.size() <= 2) {
      const int n = std::stoi(bits);
      if (n < 0 || n > 32) return false;
      rule.kind = JumphostRule::Kind::Cidr;
      rule.mask = n == 0 ? 0u : (0xFFFFFFFFu << (32 - n));
      rule.net = ip & rule.mask;
      rule.port = 0;
      char buf[32];
      std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u/%d", (rule.net >> 24) & 255,
                    (rule.net >> 16) & 255, (rule.net >> 8) & 255,
                    rule.net & 255, n);
      rule.text = buf;
      return true;
    }
  }
  // A path (or query) after the authority is ignored.
  const auto cut = entry.find_first_of("/?#");
  if (cut != std::string::npos) entry = entry.substr(0, cut);
  if (entry.empty() || entry.find('@') != std::string::npos) return false;

  // Port: "[v6]:p", "host:p", "host:*". A bare IPv6 has several colons.
  std::string host = entry;
  std::string port_str;
  if (host.front() == '[') {
    const auto close = host.find(']');
    if (close == std::string::npos) return false;
    if (close + 1 < host.size()) {
      if (host[close + 1] != ':') return false;
      port_str = host.substr(close + 2);
    }
    host = host.substr(1, close - 1);
    if (!looks_ipv6(host)) return false;
  } else if (std::count(host.begin(), host.end(), ':') == 1) {
    const auto colon = host.find(':');
    port_str = host.substr(colon + 1);
    host = host.substr(0, colon);
  }
  int port = 0;
  if (!port_str.empty()) {
    if (port_str == "*") {
      port = -1;
    } else {
      if (!all_digits(port_str) || port_str.size() > 5) return false;
      port = std::stoi(port_str);
      if (port <= 0 || port > 65535) return false;
    }
  }
  host = norm_host(host);
  rule.port = port;
  if (host.rfind("*.", 0) == 0) {
    const std::string suffix = host.substr(2);
    if (!valid_hostname(suffix) || suffix.find('*') != std::string::npos)
      return false;
    rule.kind = JumphostRule::Kind::Wildcard;
    rule.host = suffix;
    rule.text = "*." + suffix + port_suffix(port);
    return true;
  }
  uint32_t ip = 0;
  const bool v6 = looks_ipv6(host);
  if (!v6 && !parse_ipv4(host, ip) && !valid_hostname(host)) return false;
  rule.kind = JumphostRule::Kind::Host;
  rule.host = host;
  rule.text = (v6 && port != 0 ? "[" + host + "]" : host) + port_suffix(port);
  return true;
}

bool port_matches(int rule_port, int port) {
  if (rule_port < 0) return true;
  if (rule_port == 0) return port == 80 || port == 443;
  return rule_port == port;
}

}  // namespace

std::optional<JumphostAllowlist> JumphostAllowlist::parse(
    const std::string &text, std::string &error) {
  JumphostAllowlist list;
  // Comments run to the end of their line; then commas and blanks separate
  // entries like newlines do.
  std::string normalised;
  {
    std::istringstream lines(text);
    std::string raw;
    while (std::getline(lines, raw)) {
      const auto hash = raw.find('#');
      if (hash != std::string::npos) raw.erase(hash);
      normalised += raw;
      normalised += '\n';
    }
  }
  for (char &c : normalised)
    if (c == ',' || c == '\r' || c == '\t' || c == ' ') c = '\n';
  std::istringstream in(normalised);
  std::string line;
  std::unordered_set<std::string> seen;
  while (std::getline(in, line)) {
    line = trim(line);
    if (line.empty()) continue;
    if (line.size() > 300) {
      error = line.substr(0, 60);
      return std::nullopt;
    }
    JumphostRule rule;
    if (!parse_entry(line, rule)) {
      error = line;
      return std::nullopt;
    }
    if (seen.insert(rule.text).second) list.rules.push_back(rule);
    if (list.rules.size() > 500) {
      error = "too many entries";
      return std::nullopt;
    }
  }
  return list;
}

std::string JumphostAllowlist::canonical() const {
  std::string out;
  for (const auto &r : rules) {
    if (!out.empty()) out += '\n';
    out += r.text;
  }
  return out;
}

void JumphostAllowlist::allow_exact(const std::string &host, int port) {
  JumphostRule rule;
  rule.kind = JumphostRule::Kind::Host;
  rule.host = norm_host(host);
  rule.port = port;
  rule.text = rule.host + port_suffix(port);
  rules.push_back(rule);
}

bool JumphostAllowlist::allows(const std::string &raw_host, int port) const {
  const std::string host = norm_host(raw_host);
  if (host.empty() || port <= 0 || port > 65535) return false;
  uint32_t ip = 0;
  const bool is_v4 = parse_ipv4(host, ip);
  for (const auto &r : rules) {
    if (!port_matches(r.port, port)) continue;
    switch (r.kind) {
      case JumphostRule::Kind::Host:
        if (host == r.host) return true;
        break;
      case JumphostRule::Kind::Wildcard:
        if (host.size() > r.host.size() + 1 &&
            host.compare(host.size() - r.host.size(), r.host.size(), r.host) ==
                0 &&
            host[host.size() - r.host.size() - 1] == '.')
          return true;
        break;
      case JumphostRule::Kind::Cidr:
        if (is_v4 && (ip & r.mask) == r.net) return true;
        break;
    }
  }
  return false;
}

// ─── Proxy ───────────────────────────────────────────────────────────────────

struct JumphostProxy::Impl {
  JumphostAllowlist allowlist;
  AddressCheck address_ok;
  EventSink sink;
  Dialer dialer;
  int listen_fd = -1;
  int port = 0;
  std::atomic<bool> stopping{false};
  std::thread acceptor;
  std::mutex conns_mutex;
  std::unordered_set<int> conns;  // every open fd (client and upstream)
  std::atomic<int> active{0};
};

JumphostProxy::JumphostProxy(JumphostAllowlist allowlist,
                             AddressCheck address_ok, EventSink sink)
    : impl_(std::make_shared<Impl>()) {
  impl_->allowlist = std::move(allowlist);
  impl_->address_ok = std::move(address_ok);
  impl_->sink = std::move(sink);
}

JumphostProxy::~JumphostProxy() { stop(); }

int JumphostProxy::port() const { return impl_->port; }

void JumphostProxy::set_dialer(Dialer dialer) {
  impl_->dialer = std::move(dialer);
}

#ifdef EF_JUMPHOST_PROXY
namespace {

constexpr size_t kMaxHead = 16 * 1024;
constexpr int kMaxConnections = 128;
constexpr int kHeadTimeoutMs = 30000;
constexpr int kConnectTimeoutMs = 10000;
constexpr int kIdleTimeoutMs = 300000;

void track(JumphostProxy::Impl &impl, int fd) {
  std::lock_guard<std::mutex> lock(impl.conns_mutex);
  impl.conns.insert(fd);
}

void untrack_close(JumphostProxy::Impl &impl, int fd) {
  if (fd < 0) return;
  {
    std::lock_guard<std::mutex> lock(impl.conns_mutex);
    impl.conns.erase(fd);
  }
  close(fd);
}

bool send_all(int fd, const char *p, size_t n) {
  while (n > 0) {
    const ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
    if (w <= 0) return false;
    p += w;
    n -= static_cast<size_t>(w);
  }
  return true;
}

bool send_all(int fd, const std::string &s) {
  return send_all(fd, s.data(), s.size());
}

void reply(int fd, int code, const std::string &reason,
           const std::string &host) {
  std::string body =
      "<!doctype html><meta charset=utf-8><title>" + std::to_string(code) +
      "</title><body "
      "style=\"font-family:sans-serif;padding:2em\"><h1>EndoriumFort</h1><p>";
  std::string safe;
  for (char c : host) {
    if (c == '<')
      safe += "&lt;";
    else if (c == '>')
      safe += "&gt;";
    else if (c == '&')
      safe += "&amp;";
    else if (c == '"')
      safe += "&quot;";
    else
      safe += c;
  }
  body += (code == 403 ? "This site is not on the jump host allowlist: "
                       : "The site could not be reached: ") +
          safe + "</p></body>";
  std::ostringstream o;
  o << "HTTP/1.1 " << code << ' ' << reason << "\r\n"
    << "Content-Type: text/html; charset=utf-8\r\n"
    << "Content-Length: " << body.size() << "\r\n"
    << "Connection: close\r\n\r\n"
    << body;
  send_all(fd, o.str());
}

// Reads up to the end of the request head. `rest` gets bytes read past it.
bool read_head(int fd, std::string &head, std::string &rest) {
  std::string buf;
  char chunk[4096];
  while (buf.size() < kMaxHead) {
    pollfd p{fd, POLLIN, 0};
    if (poll(&p, 1, kHeadTimeoutMs) <= 0) return false;
    const ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
    if (n <= 0) return false;
    buf.append(chunk, static_cast<size_t>(n));
    const auto end = buf.find("\r\n\r\n");
    if (end != std::string::npos) {
      head = buf.substr(0, end + 4);
      rest = buf.substr(end + 4);
      return true;
    }
  }
  return false;
}

// Splits "host:port" / "[v6]:port". `def` is used when there is no port.
bool split_authority(const std::string &auth, int def, std::string &host,
                     int &port) {
  if (auth.empty()) return false;
  std::string port_str;
  if (auth.front() == '[') {
    const auto close = auth.find(']');
    if (close == std::string::npos) return false;
    host = auth.substr(1, close - 1);
    if (close + 1 < auth.size()) {
      if (auth[close + 1] != ':') return false;
      port_str = auth.substr(close + 2);
    }
  } else {
    const auto colon = auth.rfind(':');
    if (colon != std::string::npos && auth.find(':') == colon) {
      host = auth.substr(0, colon);
      port_str = auth.substr(colon + 1);
    } else {
      host = auth;
    }
  }
  port = def;
  if (!port_str.empty()) {
    if (!all_digits(port_str) || port_str.size() > 5) return false;
    port = std::stoi(port_str);
  }
  return !host.empty() && port > 0 && port <= 65535;
}

int connect_with_timeout(const sockaddr *addr, socklen_t len) {
  const int fd = socket(addr->sa_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  const int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  int rc = connect(fd, addr, len);
  if (rc != 0 && errno == EINPROGRESS) {
    pollfd p{fd, POLLOUT, 0};
    rc = poll(&p, 1, kConnectTimeoutMs) == 1 ? 0 : -1;
    if (rc == 0) {
      int err = 0;
      socklen_t el = sizeof(err);
      getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
      if (err != 0) rc = -1;
    }
  }
  if (rc != 0) {
    close(fd);
    return -1;
  }
  fcntl(fd, F_SETFL, flags);
  return fd;
}

// Resolves and connects to the first address the SSRF guard accepts.
// Returns the fd or -1 with `reason` set.
int dial(JumphostProxy::Impl &impl, const std::string &host, int port,
         std::string &reason) {
  if (impl.dialer) return impl.dialer(host, port, reason);
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *res = nullptr;
  const std::string service = std::to_string(port);
  if (getaddrinfo(host.c_str(), service.c_str(), &hints, &res) != 0 || !res) {
    reason = "unresolved";
    return -1;
  }
  bool any_safe = false;
  int fd = -1;
  for (addrinfo *ai = res; ai && fd < 0; ai = ai->ai_next) {
    char ip[INET6_ADDRSTRLEN] = {0};
    if (ai->ai_family == AF_INET)
      inet_ntop(AF_INET,
                &reinterpret_cast<sockaddr_in *>(ai->ai_addr)->sin_addr, ip,
                sizeof(ip));
    else if (ai->ai_family == AF_INET6)
      inet_ntop(AF_INET6,
                &reinterpret_cast<sockaddr_in6 *>(ai->ai_addr)->sin6_addr, ip,
                sizeof(ip));
    else
      continue;
    if (impl.address_ok && !impl.address_ok(ip)) continue;
    any_safe = true;
    fd = connect_with_timeout(ai->ai_addr, ai->ai_addrlen);
  }
  freeaddrinfo(res);
  if (fd < 0) reason = any_safe ? "connect-failed" : "unsafe-address";
  return fd;
}

// Copies both ways until both sides are done or the link goes idle.
void relay(int a, int b) {
  char buf[65536];
  bool a_open = true, b_open = true;  // still readable
  while (a_open || b_open) {
    pollfd p[2] = {{a, static_cast<short>(a_open ? POLLIN : 0), 0},
                   {b, static_cast<short>(b_open ? POLLIN : 0), 0}};
    const int rc = poll(p, 2, kIdleTimeoutMs);
    if (rc <= 0) return;
    for (int i = 0; i < 2; ++i) {
      if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
      const int from = i == 0 ? a : b;
      const int to = i == 0 ? b : a;
      const ssize_t n = recv(from, buf, sizeof(buf), 0);
      if (n <= 0) {
        shutdown(to, SHUT_WR);
        (i == 0 ? a_open : b_open) = false;
        continue;
      }
      if (!send_all(to, buf, static_cast<size_t>(n))) return;
    }
  }
}

void handle(std::shared_ptr<JumphostProxy::Impl> impl, int client) {
  int upstream = -1;
  auto finish = [&]() {
    untrack_close(*impl, upstream);
    untrack_close(*impl, client);
    impl->active.fetch_sub(1);
  };
  std::string head, rest;
  if (!read_head(client, head, rest)) return finish();

  const auto line_end = head.find("\r\n");
  const std::string request_line = head.substr(0, line_end);
  std::istringstream rl(request_line);
  std::string method, target, version;
  rl >> method >> target >> version;
  if (method.empty() || target.empty() || version.rfind("HTTP/", 0) != 0) {
    reply(client, 400, "Bad Request", "");
    return finish();
  }

  const bool tunnel = (method == "CONNECT");
  std::string host, path = "/";
  int port = 0;
  if (tunnel) {
    if (!split_authority(target, 0, host, port) || port == 0) {
      reply(client, 400, "Bad Request", target);
      return finish();
    }
  } else {
    if (lower(target.substr(0, 7)) != "http://") {
      reply(client, 400, "Bad Request", target);
      return finish();
    }
    std::string rest_url = target.substr(7);
    const auto p = rest_url.find_first_of("/?#");
    std::string authority =
        p == std::string::npos ? rest_url : rest_url.substr(0, p);
    if (p != std::string::npos) path = rest_url.substr(p);
    if (path.empty() || path[0] != '/') path = "/" + path;
    const auto at = authority.rfind('@');
    if (at != std::string::npos) authority = authority.substr(at + 1);
    if (!split_authority(authority, 80, host, port)) {
      reply(client, 400, "Bad Request", target);
      return finish();
    }
  }
  host = norm_host(host);

  JumphostProxyEvent ev;
  ev.host = host;
  ev.port = port;
  if (!impl->allowlist.allows(host, port)) {
    ev.reason = "not-allowlisted";
    if (impl->sink) impl->sink(ev);
    reply(client, 403, "Forbidden", host);
    return finish();
  }
  std::string reason;
  upstream = dial(*impl, host, port, reason);
  if (upstream < 0) {
    ev.reason = reason;
    if (impl->sink) impl->sink(ev);
    reply(client, reason == "unsafe-address" ? 403 : 502,
          reason == "unsafe-address" ? "Forbidden" : "Bad Gateway", host);
    return finish();
  }
  track(*impl, upstream);
  if (impl->stopping) return finish();
  ev.allowed = true;
  if (impl->sink) impl->sink(ev);

  if (tunnel) {
    if (!send_all(client,
                  std::string("HTTP/1.1 200 Connection established\r\n\r\n")))
      return finish();
  } else {
    // Origin-form request, hop-by-hop proxy headers dropped, one request per
    // connection (the relay below cannot tell where a response ends).
    std::ostringstream o;
    o << method << ' ' << path << ' ' << version << "\r\n";
    size_t pos = line_end + 2;
    while (pos < head.size()) {
      const auto e = head.find("\r\n", pos);
      if (e == std::string::npos || e == pos) break;
      const std::string h = head.substr(pos, e - pos);
      pos = e + 2;
      const std::string name = lower(h.substr(0, h.find(':')));
      if (name == "proxy-connection" || name == "proxy-authorization" ||
          name == "connection" || name == "keep-alive")
        continue;
      o << h << "\r\n";
    }
    o << "Connection: close\r\n\r\n";
    if (!send_all(upstream, o.str())) return finish();
  }
  if (!rest.empty() && !send_all(upstream, rest)) return finish();
  relay(client, upstream);
  finish();
}

}  // namespace

int JumphostProxy::start(std::string &error) {
  auto impl = impl_;
  const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    error = "socket() failed";
    return 0;
  }
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
      listen(fd, 64) != 0) {
    close(fd);
    error = "bind() failed";
    return 0;
  }
  socklen_t len = sizeof(addr);
  getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len);
  impl->listen_fd = fd;
  impl->port = ntohs(addr.sin_port);
  impl->acceptor = std::thread([impl]() {
    while (!impl->stopping) {
      pollfd p{impl->listen_fd, POLLIN, 0};
      if (poll(&p, 1, 300) <= 0) continue;
      const int c = accept4(impl->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
      if (c < 0) continue;
      if (impl->stopping || impl->active.load() >= kMaxConnections) {
        close(c);
        continue;
      }
      impl->active.fetch_add(1);
      track(*impl, c);
      std::thread(handle, impl, c).detach();
    }
  });
  return impl->port;
}

void JumphostProxy::stop() {
  auto impl = impl_;
  if (!impl || impl->stopping.exchange(true)) return;
  if (impl->acceptor.joinable()) impl->acceptor.join();
  if (impl->listen_fd >= 0) {
    close(impl->listen_fd);
    impl->listen_fd = -1;
  }
  // Unblock every relay; each connection thread closes its own fds.
  std::lock_guard<std::mutex> lock(impl->conns_mutex);
  for (int fd : impl->conns) shutdown(fd, SHUT_RDWR);
}

#else  // !EF_JUMPHOST_PROXY

int JumphostProxy::start(std::string &error) {
  error = "The jump host proxy is not available on this platform.";
  return 0;
}

void JumphostProxy::stop() {}

#endif
