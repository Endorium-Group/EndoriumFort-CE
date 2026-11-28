#pragma once
// ─── EndoriumFort — where a "fileshare" resource keeps its files
// The resource target is either a plain label (a drive on the file share
// service's own volume) or "smb://host[:port]/share[/folder...]", which
// publishes a folder of an existing file server through the service's SMB
// backend (fileshare/smb.go). Header-only and dependency-free, so the resource
// routes, the ticket issuer and the unit tests share one parser.

#include <cctype>
#include <optional>
#include <string>
#include <vector>

struct SmbTarget {
  std::string host;
  int port = 445;
  std::string share;
  std::string path;  // slash path inside the share, "" = its root
};

inline bool is_smb_target(const std::string &target) {
  return target.size() >= 6 && (target[0] == 's' || target[0] == 'S') &&
         (target[1] == 'm' || target[1] == 'M') &&
         (target[2] == 'b' || target[2] == 'B') &&
         target.compare(3, 3, "://") == 0;
}

// Parses an smb:// target; nullopt when it is not a well-formed one. No
// credentials in the URL (they come from the resource's vault), no "..",
// backslash, colon or control character in the share or folder.
inline std::optional<SmbTarget> parse_smb_target(const std::string &target) {
  if (!is_smb_target(target) || target.size() > 255) return std::nullopt;
  const std::string rest = target.substr(6);
  const auto slash = rest.find('/');
  if (slash == std::string::npos || slash == 0) return std::nullopt;
  std::string authority = rest.substr(0, slash);
  const std::string location = rest.substr(slash + 1);

  SmbTarget out;
  if (authority.front() == '[') {  // [IPv6]:port
    const auto close = authority.find(']');
    if (close == std::string::npos || close < 2) return std::nullopt;
    out.host = authority.substr(1, close - 1);
    authority = authority.substr(close + 1);
    if (!authority.empty() && authority.front() != ':') return std::nullopt;
    for (char c : out.host)
      if (!std::isxdigit(static_cast<unsigned char>(c)) && c != ':' && c != '.')
        return std::nullopt;
  } else {
    const auto colon = authority.rfind(':');
    out.host = authority.substr(0, colon);
    authority =
        colon == std::string::npos ? std::string() : authority.substr(colon);
    if (out.host.empty() || out.host.size() > 253) return std::nullopt;
    for (char c : out.host)
      if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '-')
        return std::nullopt;
  }
  if (!authority.empty()) {  // ":port"
    const std::string digits = authority.substr(1);
    if (digits.empty() || digits.size() > 5) return std::nullopt;
    for (char c : digits)
      if (!std::isdigit(static_cast<unsigned char>(c))) return std::nullopt;
    out.port = std::stoi(digits);
    if (out.port < 1 || out.port > 65535) return std::nullopt;
  }

  std::vector<std::string> parts;
  std::string current;
  for (char c : location + "/") {
    if (c == '/') {
      if (!current.empty()) parts.push_back(current);
      current.clear();
      continue;
    }
    if (std::iscntrl(static_cast<unsigned char>(c)) || c == '\\' || c == ':')
      return std::nullopt;
    current += c;
  }
  if (parts.empty()) return std::nullopt;
  for (const auto &part : parts)
    if (part == "." || part == "..") return std::nullopt;
  out.share = parts.front();
  if (out.share.size() > 80 ||
      out.share.find_first_of("*?\"<>|") != std::string::npos)
    return std::nullopt;
  for (size_t i = 1; i < parts.size(); ++i) {
    if (!out.path.empty()) out.path += "/";
    out.path += parts[i];
  }
  return out;
}
