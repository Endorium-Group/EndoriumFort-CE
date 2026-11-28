// ─── EndoriumFort — RBI: session folder of the jump host Files window ───
// (#182). A jump host keeps its browser downloads in a disposable folder of
// the session (`<user_data_dir>/files`, removed with the browser profile)
// instead of sending them straight to the operator. From the Files window the
// operator moves files to their machine (frames 5/6/7, after the transfer
// policy), sends files from their machine into the folder, renames and deletes
// them, and hands them to a page's file picker.

#include "rbi_internal.h"

#ifdef EF_RBI

#include <sys/stat.h>

namespace rbi_detail {

namespace {

void put_u32(std::string &b, uint32_t v) {
  for (int i = 3; i >= 0; --i)
    b.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

// Sends one binary frame while the operator's WebSocket is alive.
bool send_frame(const std::shared_ptr<JumphostSink> &sink,
                const std::string &frame) {
  std::lock_guard<std::mutex> lock(sink->m);
  if (!sink->alive || !sink->conn) return false;
  try {
    sink->conn->send_binary(frame);
  } catch (...) {
    return false;
  }
  return true;
}

}  // namespace

void sink_send_text(const std::shared_ptr<JumphostSink> &sink,
                    const std::string &msg) {
  if (!sink) return;
  std::lock_guard<std::mutex> lock(sink->m);
  if (!sink->alive || !sink->conn) return;
  try {
    sink->conn->send_text(msg);
  } catch (...) {
  }
}

std::string files_safe_name(const std::string &in) {
  std::string base = in;
  const auto slash = base.find_last_of("/\\");
  if (slash != std::string::npos) base = base.substr(slash + 1);
  std::string out;
  for (unsigned char c : base) {
    if (c < 0x20 || c == 0x7f || c == '/' || c == '\\') continue;
    out.push_back(static_cast<char>(c));
  }
  while (!out.empty() && (out.front() == '.' || out.front() == ' '))
    out.erase(out.begin());
  while (!out.empty() && out.back() == ' ') out.pop_back();
  if (out.size() > 200) out = out.substr(0, 200);
  return out;
}

std::string files_unique_path(const std::shared_ptr<RbiSession> &s,
                              const std::string &name) {
  std::error_code ec;
  std::filesystem::create_directories(s->files_dir, ec);
  std::string safe = files_safe_name(name);
  if (safe.empty()) safe = "fichier";
  std::string path = s->files_dir + "/" + safe;
  if (!std::filesystem::exists(path, ec)) return path;
  const auto dot = safe.rfind('.');
  const std::string stem =
      dot == std::string::npos || dot == 0 ? safe : safe.substr(0, dot);
  const std::string ext =
      dot == std::string::npos || dot == 0 ? "" : safe.substr(dot);
  for (int i = 2; i < 1000; ++i) {
    path = s->files_dir + "/" + stem + " (" + std::to_string(i) + ")" + ext;
    if (!std::filesystem::exists(path, ec)) return path;
  }
  return s->files_dir + "/" + stem + " (" + std::to_string(std::time(nullptr)) +
         ")" + ext;
}

std::string files_list_message(const std::shared_ptr<RbiSession> &s) {
  std::ostringstream o;
  o << "{\"type\":\"files\",\"items\":[";
  std::error_code ec;
  bool first = true;
  if (!s->files_dir.empty() &&
      std::filesystem::is_directory(s->files_dir, ec)) {
    std::vector<std::pair<std::string, std::pair<uint64_t, long long>>> items;
    for (const auto &entry :
         std::filesystem::directory_iterator(s->files_dir, ec)) {
      if (!entry.is_regular_file(ec)) continue;
      struct stat st{};
      const std::string path = entry.path().string();
      if (stat(path.c_str(), &st) != 0) continue;
      items.push_back({entry.path().filename().string(),
                       {static_cast<uint64_t>(st.st_size),
                        static_cast<long long>(st.st_mtime)}});
    }
    std::sort(items.begin(), items.end(), [](const auto &a, const auto &b) {
      return a.second.second > b.second.second;
    });
    for (const auto &it : items) {
      if (!first) o << ',';
      first = false;
      o << "{\"name\":\"" << json_escape(it.first)
        << "\",\"size\":" << it.second.first
        << ",\"mtime\":" << it.second.second << '}';
    }
  }
  o << "]}";
  return o.str();
}

void files_audit(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                 const std::string &action, const std::string &name,
                 int64_t size, const std::string &extra_json) {
  AuditEvent e;
  e.id = ctx.next_audit_id.fetch_add(1);
  e.type = "jumphost.file";
  e.actor = s->user;
  e.role = s->role;
  e.createdAt = now_utc();
  e.payloadJson =
      std::string("{\"sessionId\":") + std::to_string(s->session_id) +
      ",\"resourceId\":" + std::to_string(s->resource_id) + ",\"action\":\"" +
      json_escape(action) + "\",\"name\":\"" + json_escape(name) +
      "\",\"size\":" + std::to_string(size) + extra_json + "}";
  e.payloadIsJson = true;
  ctx.append_audit(e);
}

std::string files_store_download(AppContext &ctx,
                                 crow::websocket::connection &conn,
                                 const std::shared_ptr<RbiSession> &s,
                                 const std::string &path,
                                 const std::string &name) {
  std::error_code ec;
  const std::string target = files_unique_path(s, name);
  std::filesystem::rename(path, target, ec);
  if (ec) {
    std::filesystem::remove(path, ec);
    return "";
  }
  const std::string stored = std::filesystem::path(target).filename().string();
  const auto size = std::filesystem::file_size(target, ec);
  files_audit(ctx, s, "browser-download", stored,
              ec ? 0 : static_cast<int64_t>(size));
  try {
    conn.send_text(files_list_message(s));
    conn.send_text("{\"type\":\"file-stored\",\"name\":\"" +
                   json_escape(stored) + "\"}");
  } catch (...) {
  }
  return stored;
}

void files_send_to_operator(AppContext &ctx,
                            const std::shared_ptr<RbiSession> &s,
                            const std::string &name) {
  const std::string safe = files_safe_name(name);
  if (safe.empty() || safe != name || !s->sink) return;
  const std::string path = s->files_dir + "/" + safe;
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec)) return;
  const auto size = std::filesystem::file_size(path, ec);
  if (ec) return;
  auto sink = s->sink;
  if (ctx.rbi_transfer_check &&
      !ctx.rbi_transfer_check(s->session_id, "download", safe,
                              static_cast<int64_t>(size))) {
    files_audit(ctx, s, "to-operator", safe, static_cast<int64_t>(size),
                ",\"allowed\":false");
    sink_send_text(
        sink,
        "{\"type\":\"status\",\"message\":\"download blocked by policy\"}");
    return;
  }
  files_audit(ctx, s, "to-operator", safe, static_cast<int64_t>(size),
              ",\"allowed\":true");
  const uint32_t id = s->next_download_id++;
  // The worker owns the session and the sink; it stops as soon as the
  // WebSocket goes (teardown clears the sink under its lock).
  std::thread([s, sink, path, safe, size, id]() {
    std::ifstream in(path, std::ios::binary);
    if (!in) return;
    std::string begin(1, '\x05');
    put_u32(begin, id);
    for (int i = 7; i >= 0; --i)
      begin.push_back(
          static_cast<char>((static_cast<uint64_t>(size) >> (8 * i)) & 0xff));
    begin.push_back(static_cast<char>((safe.size() >> 8) & 0xff));
    begin.push_back(static_cast<char>(safe.size() & 0xff));
    begin += safe;
    if (!send_frame(sink, begin)) return;
    std::vector<char> buf(256 * 1024);
    while (s->running && in) {
      in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
      const auto n = in.gcount();
      if (n <= 0) break;
      std::string chunk(1, '\x06');
      put_u32(chunk, id);
      chunk.append(buf.data(), static_cast<size_t>(n));
      if (!send_frame(sink, chunk)) return;
    }
    std::string end(1, '\x07');
    put_u32(end, id);
    send_frame(sink, end);
  }).detach();
}

}  // namespace rbi_detail

#endif  // EF_RBI
