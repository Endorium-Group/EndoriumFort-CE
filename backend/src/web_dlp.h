#pragma once
// ─── EndoriumFort — Direct web access: transfer rules (#135) ────────────────
// Reading WebDlpPolicy (models.h) back from its JSON form (written by
// web_dlp::to_json in utils.h), used for the resource API, the
// database column `web_dlp` and the app ticket's "dlp" claim, which the
// application access gate (appgate/dlp.go) enforces. The rules are stored
// in core; the Enterprise module (pro/web_dlp.cc) decides whether a ticket
// carries them.

#include <algorithm>
#include <cctype>
#include <string>

#include "crow.h"
#include "models.h"
#include "utils.h"

namespace web_dlp {

inline bool read_transfer(const crow::json::rvalue &j, WebDlpTransfer &t,
                          const std::string &which, std::string &error) {
  if (j.t() != crow::json::type::Object) {
    error = which + " must be an object";
    return false;
  }
  if (j.has("mode")) {
    t.mode = to_lower(std::string(j["mode"].s()));
    if (t.mode != "allow" && t.mode != "block" && t.mode != "types") {
      error = which + ".mode must be allow, block or types";
      return false;
    }
  }
  if (j.has("types")) {
    if (j["types"].t() != crow::json::type::List || j["types"].size() > 50) {
      error = which + ".types must be a list of at most 50 extensions";
      return false;
    }
    t.types.clear();
    for (const auto &x : j["types"]) {
      std::string ext = to_lower(std::string(x.s()));
      if (!ext.empty() && ext.front() == '.') ext.erase(0, 1);
      if (ext.empty() || ext.size() > 10 ||
          !std::all_of(ext.begin(), ext.end(), [](char c) {
            return std::isalnum(static_cast<unsigned char>(c));
          })) {
        error = which + ".types holds an invalid extension";
        return false;
      }
      if (std::find(t.types.begin(), t.types.end(), ext) == t.types.end())
        t.types.push_back(ext);
    }
  }
  if (j.has("maxMb")) {
    const int64_t mb = j["maxMb"].i();
    if (mb < 0 || mb > 102400) {
      error = which + ".maxMb must be between 0 and 102400";
      return false;
    }
    t.maxMb = static_cast<int>(mb);
  }
  if (t.mode == "types" && t.types.empty()) {
    error = which + ": list the allowed extensions";
    return false;
  }
  return true;
}

// Reads a policy object (missing members keep their defaults).
inline bool read(const crow::json::rvalue &j, WebDlpPolicy &p,
                 std::string &error) {
  try {
    if (j.t() != crow::json::type::Object) {
      error = "webDlp must be an object";
      return false;
    }
    if (j.has("readOnly")) p.readOnly = j["readOnly"].b();
    if (j.has("noCache")) p.noCache = j["noCache"].b();
    if (j.has("download") &&
        !read_transfer(j["download"], p.download, "download", error))
      return false;
    if (j.has("upload") &&
        !read_transfer(j["upload"], p.upload, "upload", error))
      return false;
    if (j.has("csp")) {
      p.csp = trim_copy(std::string(j["csp"].s()));
      // A header value: printable, one line.
      if (p.csp.size() > 2048 ||
          std::any_of(p.csp.begin(), p.csp.end(), [](char c) {
            return static_cast<unsigned char>(c) < 0x20 || c == 0x7f;
          })) {
        error = "csp must be one printable line (at most 2048 characters)";
        return false;
      }
    }
  } catch (const std::exception &) {
    error = "Invalid webDlp";
    return false;
  }
  return true;
}

inline WebDlpPolicy from_json(const std::string &raw) {
  WebDlpPolicy p;
  auto j = crow::json::load(raw);
  std::string ignored;
  if (j) read(j, p, ignored);
  return p;
}

}  // namespace web_dlp
