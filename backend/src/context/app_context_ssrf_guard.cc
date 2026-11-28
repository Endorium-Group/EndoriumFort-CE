// ─── EndoriumFort — AppContext: SSRF protection for outbound targets ───
// Split out of the former app_context.cc without any logic change; the
// shared include set lives in context_internal.h.

#include "context_internal.h"

// ── SSRF protection ─────────────────────────────────────────────────────

bool is_blocked_ipv4_target(uint32_t ip, bool allow_loopback) {
  if ((ip >> 24) == 0) return true;                       // 0.0.0.0/8
  if ((ip >> 16) == 0xA9FE) return true;                  // 169.254.0.0/16
  if (!allow_loopback && (ip >> 24) == 127) return true;  // 127.0.0.0/8
  return false;
}

bool AppContext::is_safe_target(const std::string &raw_host,
                                bool allow_loopback) {
  // Resolvers are case-insensitive, accept a trailing dot and bracketed IPv6,
  // so normalise before comparing or "LOCALHOST" / "localhost." slip through.
  std::string host = to_lower(trim_copy(raw_host));
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
    host = host.substr(1, host.size() - 2);
  while (!host.empty() && host.back() == '.') host.pop_back();
  if (host.empty()) return false;

  const auto ends_with = [&host](const std::string &suffix) {
    return host.size() >= suffix.size() &&
           host.compare(host.size() - suffix.size(), suffix.size(), suffix) ==
               0;
  };
  if (!allow_loopback && (host == "localhost" || ends_with(".localhost")))
    return false;

  // Block metadata endpoints (cloud providers)
  if (host == "metadata.google.internal" || host == "metadata.internal") {
    return false;
  }

#ifndef _WIN32
  // inet_aton (unlike inet_pton) takes every IPv4 spelling the resolver takes:
  // "127.1", "0x7f000001", "2130706433", "0177.0.0.1".
  struct in_addr addr;
  if (inet_aton(host.c_str(), &addr) == 1) {
    return !is_blocked_ipv4_target(ntohl(addr.s_addr), allow_loopback);
  }
  struct in6_addr addr6;
  if (inet_pton(AF_INET6, host.c_str(), &addr6) == 1) {
    const unsigned char *b = addr6.s6_addr;
    if (IN6_IS_ADDR_UNSPECIFIED(&addr6)) return false;
    if (IN6_IS_ADDR_LINKLOCAL(&addr6)) return false;
    if (IN6_IS_ADDR_LOOPBACK(&addr6)) return allow_loopback;
    // IPv4-mapped (::ffff:a.b.c.d) reaches the embedded IPv4 address.
    if (IN6_IS_ADDR_V4MAPPED(&addr6)) {
      const uint32_t ip = (uint32_t(b[12]) << 24) | (uint32_t(b[13]) << 16) |
                          (uint32_t(b[14]) << 8) | uint32_t(b[15]);
      return !is_blocked_ipv4_target(ip, allow_loopback);
    }
  }
#else
  if (host == "0.0.0.0" || host == "169.254.169.254" ||
      (!allow_loopback && (host == "127.0.0.1" || host == "::1")))
    return false;
#endif

  return true;
}
