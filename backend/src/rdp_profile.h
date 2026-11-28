#pragma once
// ─── EndoriumFort — RDP published applications and redirections (#112) ─────
// Reading RdpProfile (models.h) from the resource API and its database
// column `rdp_profile` (written by rdp_profile_json in utils.h). The agent
// gets it from GET /api/tunnel/rdp-profile/<id> (pro/tunnel_ticket_routes.cc)
// and turns it into a RemoteApp .rdp file or FreeRDP /app options.

#include <algorithm>
#include <string>

#include "crow.h"
#include "models.h"
#include "utils.h"

namespace rdp_profile {

// One printable line: the values end up as "key:s:value" lines of a .rdp
// file and as FreeRDP arguments.
inline bool printable_line(const std::string &v, size_t max) {
  return v.size() <= max && std::none_of(v.begin(), v.end(), [](char c) {
           return static_cast<unsigned char>(c) < 0x20 || c == 0x7f;
         });
}

inline bool valid_program(const std::string &v) {
  if (v.empty()) return true;
  if (!printable_line(v, 260)) return false;
  if (v.rfind("||", 0) == 0) {  // RemoteApp alias
    const std::string alias = v.substr(2);
    return !alias.empty() && alias.size() <= 64 &&
           std::all_of(alias.begin(), alias.end(), [](char c) {
             return std::isalnum(static_cast<unsigned char>(c)) || c == '_' ||
                    c == '-' || c == '.' || c == ' ';
           });
  }
  // A path on the server: no commas (FreeRDP separates /app options with them)
  // and no quotes.
  return v.find(',') == std::string::npos && v.find('"') == std::string::npos;
}

// Browser RDP: how the RDP gateway checks the server's certificate. A
// fingerprint may be written with colons (as Windows shows it).
inline bool valid_cert_policy(std::string &v) {
  if (v.empty()) v = "strict";
  if (v == "strict" || v == "ignore") return true;
  if (v.rfind("sha256:", 0) != 0) return false;
  std::string hex;
  for (char c : v.substr(7))
    if (c != ':' && c != ' ') hex += c;
  if (hex.size() != 64 || !std::all_of(hex.begin(), hex.end(), [](char c) {
        return std::isxdigit(static_cast<unsigned char>(c));
      }))
    return false;
  v = "sha256:" + hex;
  return true;
}

inline bool read(const crow::json::rvalue &j, RdpProfile &p,
                 std::string &error) {
  try {
    if (j.t() != crow::json::type::Object) {
      error = "rdpProfile must be an object";
      return false;
    }
    auto text = [&](const char *k, std::string &out) {
      if (j.has(k)) out = trim_copy(std::string(j[k].s()));
    };
    text("program", p.program);
    text("args", p.args);
    text("workdir", p.workdir);
    if (j.has("clipboard")) p.clipboard = j["clipboard"].b();
    if (j.has("printers")) p.printers = j["printers"].b();
    if (j.has("drives")) p.drives = j["drives"].b();
    if (j.has("browser")) p.browser = j["browser"].b();
    if (j.has("certPolicy"))
      p.certPolicy = to_lower(trim_copy(std::string(j["certPolicy"].s())));
    if (j.has("jpegQuality"))
      p.jpegQuality = static_cast<int>(j["jpegQuality"].i());
    if (j.has("maxFps")) p.maxFps = static_cast<int>(j["maxFps"].i());
  } catch (const std::exception &) {
    error = "Invalid rdpProfile";
    return false;
  }
  if (!valid_program(p.program)) {
    error =
        "rdpProfile.program must be a RemoteApp alias (||name) or a path on "
        "the server";
    return false;
  }
  if (!printable_line(p.args, 1024) || p.args.find('"') != std::string::npos ||
      p.args.find(',') != std::string::npos) {
    error = "rdpProfile.args must be one line without quotes or commas";
    return false;
  }
  if (!printable_line(p.workdir, 260) ||
      p.workdir.find(',') != std::string::npos ||
      p.workdir.find('"') != std::string::npos) {
    error = "rdpProfile.workdir must be one line without quotes or commas";
    return false;
  }
  if (p.jpegQuality != 0 && (p.jpegQuality < 30 || p.jpegQuality > 95)) {
    error =
        "rdpProfile.jpegQuality must be 0 (the gateway's) or between 30 and 95";
    return false;
  }
  if (p.maxFps != 0 && (p.maxFps < 1 || p.maxFps > 30)) {
    error = "rdpProfile.maxFps must be 0 (the gateway's) or between 1 and 30";
    return false;
  }
  if (!valid_cert_policy(p.certPolicy)) {
    error =
        "rdpProfile.certPolicy must be strict, ignore or sha256:<64 hex "
        "digits>";
    return false;
  }
  p.set = true;
  return true;
}

inline RdpProfile from_json(const std::string &raw) {
  RdpProfile p;
  auto j = crow::json::load(raw);
  std::string ignored;
  if (j && !read(j, p, ignored)) return RdpProfile{};
  return p;
}

}  // namespace rdp_profile
