// Jump host allowlist and egress proxy (issue #86).
#include "jumphost.h"

#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

bool expect(bool condition, const std::string &message) {
  if (!condition) {
    std::cerr << "[FAIL] " << message << std::endl;
    return false;
  }
  return true;
}

JumphostAllowlist parse_ok(const std::string &text, bool &ok) {
  std::string error;
  auto list = JumphostAllowlist::parse(text, error);
  ok &= expect(list.has_value(),
               "allowlist should parse: " + text + " (" + error + ")");
  return list ? *list : JumphostAllowlist{};
}

#ifndef _WIN32
int listen_loopback(int &port) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  bind(fd, reinterpret_cast<sockaddr *>(&a), sizeof(a));
  listen(fd, 8);
  socklen_t len = sizeof(a);
  getsockname(fd, reinterpret_cast<sockaddr *>(&a), &len);
  port = ntohs(a.sin_port);
  return fd;
}

int dial_loopback(int port) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(static_cast<uint16_t>(port));
  if (connect(fd, reinterpret_cast<sockaddr *>(&a), sizeof(a)) != 0) {
    close(fd);
    return -1;
  }
  timeval tv{5, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  return fd;
}

std::string read_all(int fd) {
  std::string out;
  char buf[4096];
  ssize_t n;
  while ((n = recv(fd, buf, sizeof(buf), 0)) > 0)
    out.append(buf, static_cast<size_t>(n));
  return out;
}

std::string read_until(int fd, const std::string &marker) {
  std::string out;
  char c;
  while (out.find(marker) == std::string::npos && recv(fd, &c, 1, 0) == 1)
    out += c;
  return out;
}
#endif

}  // namespace

int main() {
  bool ok = true;

  // ── Parsing and canonical form ──
  {
    auto list = parse_ok(
        "# intranet\nIntranet.Example.LAN\n*.corp.lan, wiki.lan:8443\n"
        "grafana.lan:*  "
        "10.20.30.40/16\nhttps://portal.lan/some/path\n[fd00::1]:8080\n"
        "intranet.example.lan\n",
        ok);
    ok &= expect(
        list.canonical() ==
            "intranet.example.lan\n*.corp.lan\nwiki.lan:8443\ngrafana.lan:*\n"
            "10.20.0.0/16\nportal.lan\n[fd00::1]:8080",
        "canonical allowlist should be normalised and deduplicated, got:\n" +
            list.canonical());

    ok &= expect(list.allows("intranet.example.lan", 443), "exact host on 443");
    ok &= expect(list.allows("INTRANET.example.lan.", 80),
                 "exact host is case/dot-insensitive");
    ok &= expect(!list.allows("intranet.example.lan", 8080),
                 "exact host: only 80/443 by default");
    ok &= expect(!list.allows("evil-intranet.example.lan", 443),
                 "no prefix match");
    ok &= expect(list.allows("a.b.corp.lan", 443),
                 "wildcard matches nested subdomains");
    ok &= expect(!list.allows("corp.lan", 443),
                 "wildcard does not match the bare domain");
    ok &= expect(!list.allows("evilcorp.lan", 443),
                 "wildcard needs a dot boundary");
    ok &= expect(list.allows("wiki.lan", 8443) && !list.allows("wiki.lan", 443),
                 "explicit port is the only port");
    ok &= expect(list.allows("grafana.lan", 3000), ":* allows any port");
    ok &= expect(
        list.allows("10.20.250.1", 443) && !list.allows("10.21.0.1", 443),
        "CIDR range on IPv4 literals");
    ok &= expect(!list.allows("10.20.250.1", 22),
                 "CIDR without port: 80/443 only");
    ok &= expect(list.allows("portal.lan", 443), "scheme and path are ignored");
    ok &= expect(list.allows("[fd00::1]", 8080) && list.allows("fd00::1", 8080),
                 "IPv6 entry");
    ok &=
        expect(!list.allows("", 443) && !list.allows("intranet.example.lan", 0),
               "empty host or port 0 never allowed");

    JumphostAllowlist empty;
    ok &= expect(!empty.allows("anything.lan", 443),
                 "empty allowlist denies everything");
    empty.allow_exact("Home.LAN", 8080);
    ok &=
        expect(empty.allows("home.lan", 8080) && !empty.allows("home.lan", 443),
               "allow_exact adds one host:port");
  }
  {
    std::string error;
    for (const char *bad :
         {"file:///etc/passwd", "ftp://x.lan", "user@host.lan", "*", "*.",
          "a..b", "host:0", "host:70000", "host:12a", "10.0.0.0/33", "*.*.lan",
          "ho$t.lan"}) {
      ok &= expect(!JumphostAllowlist::parse(bad, error).has_value(),
                   std::string("allowlist should reject: ") + bad);
    }
    ok &= expect(JumphostAllowlist::parse("", error).has_value(),
                 "empty text is valid");
  }

#ifndef _WIN32
  // ── Proxy: allowed CONNECT, plain HTTP rewrite, refusals ──
  {
    int up_port = 0;
    const int up = listen_loopback(up_port);
    std::mutex seen_mutex;
    std::vector<std::string> upstream_heads;
    std::thread upstream([&]() {
      for (int i = 0; i < 2; ++i) {
        const int c = accept(up, nullptr, nullptr);
        if (c < 0) return;
        timeval tv{5, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        const std::string head = read_until(c, "\r\n\r\n");
        {
          std::lock_guard<std::mutex> lock(seen_mutex);
          upstream_heads.push_back(head);
        }
        const std::string body = "hello";
        const std::string resp =
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n" + body;
        send(c, resp.data(), resp.size(), 0);
        close(c);
      }
    });

    std::string error;
    auto list = *JumphostAllowlist::parse(
        "allowed.test:" + std::to_string(up_port) +
            "\nlocalhost:" + std::to_string(up_port) + "\nblocked-ip.test:*",
        error);
    std::mutex ev_mutex;
    std::vector<JumphostProxyEvent> events;
    // Test resolver stand-in: "allowed.test" is not in DNS, so the check is
    // exercised through "localhost" (resolves to loopback) instead.
    bool allow_loopback = true;
    JumphostProxy proxy(
        list, [&](const std::string &) { return allow_loopback; },
        [&](const JumphostProxyEvent &e) {
          std::lock_guard<std::mutex> lock(ev_mutex);
          events.push_back(e);
        });
    const int pport = proxy.start(error);
    ok &= expect(pport > 0, "proxy should start: " + error);

    // 1. CONNECT to an allowlisted host:port → tunnel to upstream.
    int c = dial_loopback(pport);
    std::string req = "CONNECT localhost:" + std::to_string(up_port) +
                      " HTTP/1.1\r\nHost: localhost\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    const std::string established = read_until(c, "\r\n\r\n");
    ok &= expect(established.rfind("HTTP/1.1 200", 0) == 0,
                 "CONNECT to an allowed host should be established, got: " +
                     established);
    const std::string inner = "GET /inner HTTP/1.1\r\nHost: x\r\n\r\n";
    send(c, inner.data(), inner.size(), 0);
    ok &= expect(read_all(c).find("hello") != std::string::npos,
                 "tunnel should carry the upstream response");
    close(c);

    // 2. Absolute-form HTTP → origin-form, proxy headers dropped, Connection:
    // close.
    c = dial_loopback(pport);
    req = "GET http://localhost:" + std::to_string(up_port) +
          "/page?q=1 HTTP/1.1\r\nHost: localhost\r\nProxy-Connection: "
          "keep-alive\r\n"
          "Proxy-Authorization: Basic eA==\r\nConnection: "
          "keep-alive\r\nX-Test: 1\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    ok &= expect(read_all(c).find("hello") != std::string::npos,
                 "plain HTTP should be relayed");
    close(c);
    upstream.join();
    close(up);
    {
      std::lock_guard<std::mutex> lock(seen_mutex);
      ok &= expect(upstream_heads.size() == 2,
                   "upstream should see two requests");
      if (upstream_heads.size() == 2) {
        const std::string &h = upstream_heads[1];
        ok &= expect(h.rfind("GET /page?q=1 HTTP/1.1\r\n", 0) == 0,
                     "request line should be origin-form, got: " + h);
        ok &= expect(h.find("Proxy-") == std::string::npos,
                     "proxy headers should be dropped");
        ok &= expect(h.find("keep-alive") == std::string::npos,
                     "keep-alive should be dropped");
        ok &= expect(h.find("Connection: close") != std::string::npos,
                     "Connection: close");
        ok &= expect(h.find("X-Test: 1") != std::string::npos,
                     "other headers kept");
      }
    }

    // 3. Host not on the allowlist → 403, reported.
    c = dial_loopback(pport);
    req = "CONNECT intranet.other:443 HTTP/1.1\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    ok &= expect(read_all(c).rfind("HTTP/1.1 403", 0) == 0,
                 "non-allowlisted host → 403");
    close(c);
    c = dial_loopback(pport);
    req = "GET http://localhost:1/ HTTP/1.1\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    ok &= expect(read_all(c).rfind("HTTP/1.1 403", 0) == 0,
                 "allowlisted host, wrong port → 403");
    close(c);

    // 4. Allowlisted name resolving to an address the SSRF guard refuses → 403.
    allow_loopback = false;
    c = dial_loopback(pport);
    req = "CONNECT localhost:" + std::to_string(up_port) + " HTTP/1.1\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    ok &= expect(read_all(c).rfind("HTTP/1.1 403", 0) == 0,
                 "unsafe address → 403");
    close(c);

    // 5. Garbage and https absolute-form are refused.
    c = dial_loopback(pport);
    req = "GET https://localhost/ HTTP/1.1\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    ok &= expect(read_all(c).rfind("HTTP/1.1 400", 0) == 0,
                 "https absolute-form → 400");
    close(c);

    proxy.stop();
    ok &= expect(dial_loopback(pport) < 0, "stopped proxy should not accept");
    {
      std::lock_guard<std::mutex> lock(ev_mutex);
      int allowed = 0, denied = 0, unsafe = 0;
      for (const auto &e : events) {
        if (e.allowed)
          ++allowed;
        else if (e.reason == "not-allowlisted")
          ++denied;
        else if (e.reason == "unsafe-address")
          ++unsafe;
      }
      ok &= expect(allowed == 2 && denied == 2 && unsafe == 1,
                   "events: 2 allowed, 2 not-allowlisted, 1 unsafe-address");
    }
  }
  // ── Proxy with a dialer (relay-bound jump host, #184) ──
  {
    int up_port = 0;
    const int up = listen_loopback(up_port);
    std::thread upstream([&]() {
      const int c = accept(up, nullptr, nullptr);
      if (c < 0) return;
      const std::string resp =
          "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nrelay";
      timeval tv{5, 0};
      setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      read_until(c, "\r\n\r\n");
      send(c, resp.data(), resp.size(), 0);
      close(c);
    });
    std::string error;
    auto list = *JumphostAllowlist::parse(
        "intranet.behind.relay\nother.behind.relay", error);
    bool address_checked = false;
    std::vector<std::string> dialed;
    JumphostProxy proxy(
        list,
        [&](const std::string &) {
          address_checked = true;
          return true;
        },
        [](const JumphostProxyEvent &) {});
    proxy.set_dialer(
        [&](const std::string &host, int port, std::string &reason) {
          dialed.push_back(host + ":" + std::to_string(port));
          if (host == "other.behind.relay") {
            reason = "relay-relay_offline";
            return -1;
          }
          return dial_loopback(up_port);  // stands in for the relay stream
        });
    const int pport = proxy.start(error);
    // Names that do not resolve here go through the dialer.
    int c = dial_loopback(pport);
    std::string req = "GET http://intranet.behind.relay/ HTTP/1.1\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    ok &= expect(read_all(c).find("relay") != std::string::npos,
                 "allowlisted host should be reached through the dialer");
    close(c);
    c = dial_loopback(pport);
    req = "CONNECT other.behind.relay:443 HTTP/1.1\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    ok &= expect(read_all(c).rfind("HTTP/1.1 502", 0) == 0,
                 "dialer failure → 502");
    close(c);
    c = dial_loopback(pport);
    req = "CONNECT outside.lan:443 HTTP/1.1\r\n\r\n";
    send(c, req.data(), req.size(), 0);
    ok &= expect(read_all(c).rfind("HTTP/1.1 403", 0) == 0,
                 "allowlist still applies with a dialer");
    close(c);
    proxy.stop();
    upstream.join();
    close(up);
    ok &=
        expect(dialed.size() == 2 && dialed[0] == "intranet.behind.relay:80" &&
                   dialed[1] == "other.behind.relay:443",
               "dialer gets the allowlisted host:port, never the refused one");
    ok &= expect(!address_checked,
                 "with a dialer, no local resolution is checked");
  }
#endif

  if (!ok) return 1;
  std::cout << "All jump host tests passed." << std::endl;
  return 0;
}
