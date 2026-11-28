// ─── EndoriumFort — RBI: the jump host Files window and the file share drive
// ───
// (#187). From the Files window the operator opens one of their file share
// drives and copies files between it and the session folder. The bastion is
// the file service's client on the user's behalf: it signs a drive ticket for
// the user's own fileshare session (fileshare_session_ticket_as: same
// ownership, resource and expiry checks as the drive page), trades it for a
// service session and moves the bytes itself. Nothing goes through the
// operator's browser; both journals record each transfer (`jumphost.file`
// here, the drive's own audit.jsonl on the service).

#include "rbi_internal.h"

#ifdef EF_RBI

namespace rbi_detail {

namespace {

constexpr char kCsrfHeader[] = "X-EF-Files";
constexpr char kCookieName[] = "ef_files";

// Largest file copied either way (the internal HTTP client keeps bodies in
// memory). ENDORIUMFORT_JUMPHOST_DRIVE_MAX_MB, default 256.
int64_t drive_max_bytes() {
  int mb = 256;
  if (const char *v = std::getenv("ENDORIUMFORT_JUMPHOST_DRIVE_MAX_MB")) {
    const int n = std::atoi(v);
    if (n > 0 && n <= 4096) mb = n;
  }
  return static_cast<int64_t>(mb) * 1024 * 1024;
}

std::string url_encode(const std::string &in) {
  static const char *hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : in) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' ||
        c == '/') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
  }
  return out;
}

// A drive path from the operator: absolute, no "..", no NUL.
bool clean_drive_path(const std::string &p) {
  if (p.empty() || p.front() != '/' || p.size() > 1024) return false;
  if (p.find('\0') != std::string::npos) return false;
  std::istringstream parts(p);
  std::string part;
  while (std::getline(parts, part, '/'))
    if (part == "..") return false;
  return true;
}

std::string service_error(const HttpProxyResponse &r) {
  const auto j = crow::json::load(r.body);
  if (j && j.has("error")) return std::string(j["error"].s());
  return "File share service error (" + std::to_string(r.status_code) + ")";
}

void notice(const std::shared_ptr<RbiSession> &s, const std::string &message) {
  sink_send_text(s->sink, "{\"type\":\"drive-error\",\"message\":\"" +
                              json_escape(message) + "\"}");
}

struct DriveView {
  int rid = 0;
  std::string cookie;
};

// The open drive, if any (copied under the lock).
bool current(const std::shared_ptr<RbiSession> &s, DriveView &out) {
  std::lock_guard<std::mutex> lock(s->drive->m);
  if (s->drive->cookie.empty()) return false;
  out.rid = s->drive->resource_id;
  out.cookie = s->drive->cookie;
  return true;
}

std::unordered_map<std::string, std::string> service_headers(const DriveView &d,
                                                             bool write) {
  std::unordered_map<std::string, std::string> h{
      {"Cookie", std::string(kCookieName) + "=" + d.cookie}};
  if (write) h[kCsrfHeader] = "1";
  return h;
}

void list_drive(const std::shared_ptr<RbiSession> &s, const std::string &path) {
  DriveView d;
  if (!current(s, d)) return notice(s, "No drive is open");
  HttpProxyResponse r;
  const std::string url = "/files/api/r/" + std::to_string(d.rid) +
                          "/list?path=" + url_encode(path);
  if (!fileshare_service_request("GET", url, "", service_headers(d, false), r))
    return notice(s, "The file share service cannot be reached");
  if (r.status_code != 200 || !crow::json::load(r.body))
    return notice(s, service_error(r));
  sink_send_text(s->sink,
                 "{\"type\":\"drive-list\",\"listing\":" + r.body + "}");
}

void open_drive(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                int fs_session) {
  const auto issued = fileshare_session_ticket_as(
      ctx, s->auth_user, s->auth_user_id, s->role, fs_session, "");
  if (issued.status != 200) return notice(s, issued.error);
  HttpProxyResponse r;
  const std::string body =
      "{\"ticket\":\"" + json_escape(issued.ticket) + "\"}";
  const std::string url =
      "/files/api/r/" + std::to_string(issued.resource.id) + "/session";
  if (!fileshare_service_request(
          "POST", url, body,
          {{"Content-Type", "application/json"}, {kCsrfHeader, "1"}}, r))
    return notice(s, "The file share service cannot be reached");
  if (r.status_code != 200) return notice(s, service_error(r));
  std::string cookie;
  for (const auto &line : r.set_cookie_headers) {
    const std::string prefix = std::string(kCookieName) + "=";
    if (line.rfind(prefix, 0) != 0) continue;
    cookie = line.substr(prefix.size(), line.find(';') == std::string::npos
                                            ? std::string::npos
                                            : line.find(';') - prefix.size());
  }
  if (cookie.empty())
    return notice(s, "The file share service did not open a session");
  {
    std::lock_guard<std::mutex> lock(s->drive->m);
    s->drive->session_id = fs_session;
    s->drive->resource_id = issued.resource.id;
    s->drive->name = issued.resource.name;
    s->drive->cookie = cookie;
  }
  files_audit(ctx, s, "drive-open", issued.resource.name, 0,
              ",\"driveSessionId\":" + std::to_string(fs_session) +
                  ",\"driveResourceId\":" + std::to_string(issued.resource.id));
  sink_send_text(s->sink, "{\"type\":\"drive-open\",\"name\":\"" +
                              json_escape(issued.resource.name) +
                              "\",\"sessionId\":" + std::to_string(fs_session) +
                              "}");
  list_drive(s, "/");
}

// Session folder → drive.
void put_file(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
              const std::string &name, const std::string &path) {
  DriveView d;
  if (!current(s, d)) return notice(s, "No drive is open");
  if (files_safe_name(name) != name || name.empty()) return;
  const std::string local = s->files_dir + "/" + name;
  std::error_code ec;
  const auto size = std::filesystem::file_size(local, ec);
  if (ec) return notice(s, "This file is no longer in the session folder");
  if (static_cast<int64_t>(size) > drive_max_bytes())
    return notice(s, "This file is larger than drive copies allow");
  std::ifstream in(local, std::ios::binary);
  std::string data((std::istreambuf_iterator<char>(in)),
                   std::istreambuf_iterator<char>());
  auto headers = service_headers(d, true);
  headers["Content-Type"] = "application/octet-stream";
  HttpProxyResponse r;
  const std::string url = "/files/api/r/" + std::to_string(d.rid) +
                          "/upload?path=" + url_encode(path) +
                          "&name=" + url_encode(name);
  if (!fileshare_service_request("PUT", url, data, headers, r))
    return notice(s, "The file share service cannot be reached");
  const bool ok = r.status_code >= 200 && r.status_code < 300;
  files_audit(ctx, s, "to-drive", name, static_cast<int64_t>(size),
              ",\"drivePath\":\"" + json_escape(path) +
                  "\",\"driveResourceId\":" + std::to_string(d.rid) +
                  ",\"allowed\":" + (ok ? "true" : "false"));
  if (!ok) return notice(s, service_error(r));
  sink_send_text(s->sink,
                 "{\"type\":\"drive-done\",\"action\":\"put\",\"name\":\"" +
                     json_escape(name) + "\"}");
  list_drive(s, path);
}

// Drive → session folder.
void get_file(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
              const std::string &path) {
  DriveView d;
  if (!current(s, d)) return notice(s, "No drive is open");
  const std::string name =
      files_safe_name(path.substr(path.find_last_of('/') + 1));
  if (name.empty()) return;
  HttpProxyResponse r;
  const std::string url = "/files/api/r/" + std::to_string(d.rid) +
                          "/download?path=" + url_encode(path);
  if (!fileshare_service_request("GET", url, "", service_headers(d, false), r))
    return notice(s, "The file share service cannot be reached");
  const bool ok = r.status_code == 200 &&
                  static_cast<int64_t>(r.body.size()) <= drive_max_bytes();
  if (!ok) {
    files_audit(
        ctx, s, "from-drive", name, static_cast<int64_t>(r.body.size()),
        ",\"drivePath\":\"" + json_escape(path) + "\",\"allowed\":false");
    return notice(s, r.status_code == 200
                         ? "This file is larger than drive copies allow"
                         : service_error(r));
  }
  const std::string target = files_unique_path(s, name);
  {
    std::ofstream out(target, std::ios::binary | std::ios::trunc);
    out.write(r.body.data(), static_cast<std::streamsize>(r.body.size()));
    if (!out)
      return notice(s, "The file could not be written to the session folder");
  }
  const std::string stored = std::filesystem::path(target).filename().string();
  files_audit(ctx, s, "from-drive", stored, static_cast<int64_t>(r.body.size()),
              ",\"drivePath\":\"" + json_escape(path) +
                  "\",\"driveResourceId\":" + std::to_string(d.rid) +
                  ",\"allowed\":true");
  sink_send_text(s->sink, files_list_message(s));
  sink_send_text(s->sink,
                 "{\"type\":\"drive-done\",\"action\":\"get\",\"name\":\"" +
                     json_escape(stored) + "\"}");
}

void close_service_session(const DriveView &d) {
  HttpProxyResponse r;
  fileshare_service_request(
      "DELETE", "/files/api/r/" + std::to_string(d.rid) + "/session", "",
      service_headers(d, true), r);
}

}  // namespace

void drive_close(const std::shared_ptr<RbiSession> &s) {
  DriveView d;
  if (!current(s, d)) return;
  {
    std::lock_guard<std::mutex> lock(s->drive->m);
    s->drive->cookie.clear();
    s->drive->session_id = 0;
    s->drive->resource_id = 0;
  }
  std::thread([d]() { close_service_session(d); }).detach();
}

void drive_command(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                   const std::string &type, const crow::json::rvalue &j) {
  if (!s->sink || s->files_dir.empty()) return;
  if (type == "drive-close") {
    drive_close(s);
    sink_send_text(s->sink, "{\"type\":\"drive-closed\"}");
    return;
  }
  // Arguments are copied before the worker starts: `j` belongs to the caller.
  const int fs_session =
      j.has("sessionId") ? static_cast<int>(j["sessionId"].i()) : 0;
  const std::string path = j.has("path") ? std::string(j["path"].s()) : "/";
  const std::string name = j.has("name") ? std::string(j["name"].s()) : "";
  if (type != "drive-open" && type != "drive-list" && type != "drive-put" &&
      type != "drive-get")
    return;
  if (type != "drive-open" && !clean_drive_path(path))
    return notice(s, "Invalid drive path");
  {
    std::lock_guard<std::mutex> lock(s->drive->m);
    if (s->drive->busy)
      return notice(s, "Another drive operation is in progress");
    s->drive->busy = true;
  }
  AppContext *ctxp = &ctx;
  std::thread([ctxp, s, type, fs_session, path, name]() {
    if (type == "drive-open") {
      drive_close(s);
      open_drive(*ctxp, s, fs_session);
    } else if (type == "drive-list") {
      list_drive(s, path);
    } else if (type == "drive-put") {
      put_file(*ctxp, s, name, path);
    } else if (type == "drive-get") {
      get_file(*ctxp, s, path);
    }
    std::lock_guard<std::mutex> lock(s->drive->m);
    s->drive->busy = false;
  }).detach();
}

}  // namespace rbi_detail

#endif  // EF_RBI
