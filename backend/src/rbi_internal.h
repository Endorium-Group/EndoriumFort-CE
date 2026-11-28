#pragma once
// ─── EndoriumFort — internal header of the RBI sources ───
// Shared by rbi.cc (WebSocket routes) and rbi_engine.cc (Chromium / CDP
// engine). Not a public API (see routes.h for that).

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "app_context.h"
#include "jumphost.h"
#include "routes.h"
#include "utils.h"

#ifndef _WIN32
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#define EF_RBI 1
#endif

#ifdef EF_RBI

namespace rbi_detail {

struct RbiConfig {
  int max_fps;        // 0 = uncapped; else min interval between frame requests
  int jpeg_quality;   // 1..100
  int max_width;      // hard cap on the streamed viewport width
  int max_height;     // hard cap on the streamed viewport height
  int max_sessions;   // 0 = unlimited concurrent browsers
  int max_upload_mb;  // 0 = unlimited; hard cap on a single uploaded file (MiB)
  std::string
      engine;  // "cdp" (Chromium screencast, default) | "tiles" (helper)
  std::string helper;  // helper binary path for the "tiles" engine
};

// Lets the jump host egress proxy's threads talk to the operator's WebSocket
// only while it is alive (teardown clears it under the same lock).
struct JumphostSink {
  std::mutex m;
  bool alive = true;
  crow::websocket::connection *conn = nullptr;
  std::unordered_set<std::string> reported;  // host:port already journaled
};

// One live RBI session: a headless Chromium spoken to over the CDP pipe.
struct RbiSession {
  pid_t pid = -1;
  int fd_in = -1;   // host → browser (browser's fd 3)
  int fd_out = -1;  // browser → host (browser's fd 4)
  std::thread reader;
  std::atomic<bool> running{false};
  std::atomic<long> cmd_id{1};
  std::mutex write_mutex;
  std::string cdp_session;  // flattened attach session id for the page target
  std::string rbuf;         // partial-message accumulator for fd_out
  int view_w = 1280;
  int view_h = 800;
  int session_id = 0;
  int resource_id = 0;
  // Behind a relay (#160): Chromium's PAC script sends the target through a
  // loopback listener for this session; relay_close stops it.
  std::string proxy_pac;
  std::function<void()> relay_close;
  int auth_user_id = 0;
  std::string
      auth_user;  // who opened the websocket (not the session's target account)
  int64_t rec_handle = 0;  // premium recording handle (0 = not recording)
  bool counted = false;    // whether this session is in g_active_sessions
  std::chrono::steady_clock::time_point last_frame{};  // for the FPS cap
  std::string user;
  std::string role;
  std::string user_data_dir;

  // ── File transfer state ──
  // Upload in progress (client → isolated browser). Bytes stream in as binary
  // WS frames into a temp file under transfer_dir; on completion we hand the
  // path to the helper as a drag-drop (U) or a file-dialog completion (F).
  std::string transfer_dir;
  std::ofstream upload_file;
  bool upload_active = false;
  uint32_t upload_id = 0;
  std::string upload_name;
  std::string upload_path;
  int64_t upload_size = 0;
  int64_t upload_written = 0;
  bool upload_drop =
      false;  // true=drag-drop at (x,y); false=file-dialog completion
  double upload_x = 0.0, upload_y = 0.0;
  uint32_t upload_dialog_seq = 0;
  // Document viewer (#106): only requests under view_prefix are let through,
  // downloads are denied, input is limited to scrolling and clicks.
  bool view_only = false;
  std::string view_prefix;
  // Downloads the EE policy blocked (reader thread only — no lock needed).
  std::unordered_set<uint32_t> blocked_downloads;
  // Server-side sign-in (#134), CDP engine only. The plan comes from
  // ctx.web_login_plan; nothing is streamed until the form is submitted.
  // login_state: 0 none, 1 waiting for the sign-in page, 2 submitted, 3 done.
  WebLoginPlan login;
  std::string login_origin;  // scheme://host[:port] of the resource
  std::atomic<int> login_state{0};
  long login_eval_id = 0;      // the pending Runtime.evaluate (reader thread)
  int auth_attempts = 0;       // HTTP authentication answers given
  long navigate_after_id = 0;  // navigate once this command is answered

  // ── CDP engine: tabs, file pickers, downloads, printing, dialogs (#110) ──
  // The page shown is cdp_session; pages it opened (popups, target=_blank)
  // take its place while they live, the previous ones wait in page_stack.
  // page_mutex guards both, read by the WebSocket thread to send input.
  std::mutex page_mutex;
  std::vector<std::string> page_stack;
  std::string dialog_session;  // the page showing a JavaScript dialog
  // Page targets attached so far (reader thread only): a tab opened without
  // an opener (target=_blank) is attached on discovery, never twice.
  std::unordered_set<std::string> attached_targets;
  // File pickers the page opened, by sequence number: the input element
  // (backendNodeId), and the files received for it so far.
  struct FilePicker {
    long backend_node_id = 0;
    bool multiple = false;
    int expected = 1;
    std::vector<std::string> paths;
  };
  std::mutex picker_mutex;
  uint32_t picker_seq = 0;
  std::unordered_map<uint32_t, FilePicker> pickers;
  // Downloads in progress (guid → file name) and the next transfer id
  // (reader thread only).
  std::unordered_map<std::string, std::string> downloads;
  // Atomic: the jump host Files window streams from its own thread (#182).
  std::atomic<uint32_t> next_download_id{1};
  long print_id = 0;  // the pending Page.printToPDF (reader thread)

  // ── Jump host desktop (#86), CDP engine only ──
  // Chromium reaches the network only through `egress`, a loopback proxy
  // that lets the allowlist (home page included) through and nothing else.
  bool jumphost = false;
  std::string home_url;
  JumphostAllowlist allowlist;
  std::unique_ptr<JumphostProxy> egress;
  int egress_port = 0;
  std::shared_ptr<JumphostSink> sink;
  // Session folder of the Files window (#182): `<user_data_dir>/files`,
  // destroyed with the profile. Browser downloads land there.
  std::string files_dir;
  // Upload in progress goes to the session folder rather than to the page.
  bool upload_to_folder = false;
  // The user's file share drive opened from the Files window (#187): the
  // bastion is the file service's client on their behalf.
  struct Drive {
    std::mutex m;
    int session_id = 0;  // the user's own fileshare session
    int resource_id = 0;
    std::string name;
    std::string cookie;  // ef_files session with the file service
    bool busy = false;
  };
  std::shared_ptr<Drive> drive = std::make_shared<Drive>();
  std::string last_location;  // main-frame URL last journaled (reader thread)
  // Main-frame URL of each page session (reader thread), for the address bar.
  std::unordered_map<std::string, std::string> page_urls;
};

const RbiConfig &rbi_config();

// Build and send a CDP command. `params_json` is a raw JSON object literal (or
// empty). Page/Input/Emulation commands ride the flattened page session.
// Returns the command id (its answer carries it).
long cdp(const std::shared_ptr<RbiSession> &s, const std::string &method,
         const std::string &params_json, bool with_session);

// The flattened session of the page shown (empty before it is attached).
std::string page_session(const std::shared_ptr<RbiSession> &s);

// A command for a given page session (another tab than the one shown).
long cdp_to(const std::shared_ptr<RbiSession> &s, const std::string &session,
            const std::string &method, const std::string &params_json);

// Returns the command id.
long send_device_metrics(const std::shared_ptr<RbiSession> &s);

void start_screencast(const std::shared_ptr<RbiSession> &s);

// Fork+exec Chromium with the CDP pipe wired to fd 3/4. Returns false on
// failure.
bool launch_chromium(const std::shared_ptr<RbiSession> &s, std::string &error);

void teardown(AppContext &ctx, const std::shared_ptr<RbiSession> &s);
// The PAC script (percent-encoded) sending `host` to the relay listener (#160).
std::string rbi_relay_pac(const std::string &host, int port);

// The reader thread owns all fd_out reads: it drives the CDP handshake, then
// streams screencast frames to the operator's WebSocket.
void run_reader(AppContext &ctx, crow::websocket::connection &conn,
                std::shared_ptr<RbiSession> s, std::string url);

int clamp_dim(int v, int lo, int hi);

// ─── "tiles" engine: a helper subprocess (CEF-OSR, or the synthetic stub)
// ───── Protocol, helper → us (its stdout), framed big-endian:
//   [u8 type][u32 len][payload]   type 1=tile, 2=surface-info, 3=log
//   tile payload:   [u16 x][u16 y][u16 w][u16 h][u8 format][image bytes]
//   surface payload:[u16 width][u16 height]
// Us → helper (its stdin): newline-delimited JSON input/resize events.
// We forward tile/surface frames to the browser as one binary WS message each,
// prefixed with the 1-byte type (WS framing carries the length).

// Launch the helper with argv [helper, url, width, height, user_data_dir] and
// wire its stdin/stdout to the session pipes. Mirrors launch_chromium() but on
// fd 0/1 instead of the CDP pipe fds.
bool launch_helper(const std::shared_ptr<RbiSession> &s, const std::string &url,
                   std::string &error);

void send_helper_input(const std::shared_ptr<RbiSession> &s,
                       const std::string &json_line);

// Reader thread for the "tiles" engine: parse framed messages and relay tile /
// surface frames to the WS as [u8 type][payload] binary messages.
void run_tile_reader(AppContext &ctx, crow::websocket::connection &conn,
                     std::shared_ptr<RbiSession> s);

// ─── Jump host Files window (#182), rbi_files.cc ───
// A name the session folder accepts: one path component, printable, not
// hidden, at most 200 bytes. Returns "" when it cannot be made safe.
std::string files_safe_name(const std::string &in);
// `{"type":"files","items":[{name,size,mtime}]}` for the session folder.
std::string files_list_message(const std::shared_ptr<RbiSession> &s);
// A free path in the session folder for `name` ("a.pdf", "a (2).pdf"…).
std::string files_unique_path(const std::shared_ptr<RbiSession> &s,
                              const std::string &name);
// Moves a finished browser download into the session folder and tells the
// operator. Returns the name it got.
std::string files_store_download(AppContext &ctx,
                                 crow::websocket::connection &conn,
                                 const std::shared_ptr<RbiSession> &s,
                                 const std::string &path,
                                 const std::string &name);
// Streams a session file to the operator (frames 5/6/7) from a worker thread,
// after the transfer policy; the file stays in the folder.
void files_send_to_operator(AppContext &ctx,
                            const std::shared_ptr<RbiSession> &s,
                            const std::string &name);
// Text to the operator while their WebSocket is alive (worker threads).
void sink_send_text(const std::shared_ptr<JumphostSink> &sink,
                    const std::string &msg);
// Drive commands of the Files window (#187): drive-open / drive-list /
// drive-put / drive-get / drive-close. Run on a worker thread.
void drive_command(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                   const std::string &type, const crow::json::rvalue &j);
// Ends the file service session of the drive, if any (teardown).
void drive_close(const std::shared_ptr<RbiSession> &s);
// Journals a Files action (`jumphost.file`).
void files_audit(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                 const std::string &action, const std::string &name,
                 int64_t size, const std::string &extra_json = "");

// Clipboard text crossing the isolated browser (#181), at most this size.
constexpr size_t kMaxClipboardBytes = 1024 * 1024;

// Journals a clipboard transfer (`copy` page → operator, `paste` operator →
// page) with its length and SHA-256, never the text.
void audit_clipboard(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                     const std::string &direction, const std::string &text,
                     bool allowed);

// Jump host: journals a refused destination once per host:port and tells the
// operator (unless it is the browser's own background traffic). Safe from
// any thread. Returns true when the operator was told.
bool report_jumphost_block(AppContext &ctx,
                           const std::shared_ptr<RbiSession> &s,
                           const std::string &host, int port,
                           const std::string &reason);

// Number of live server-side browsers (for the concurrency cap + resource
// guard).
// Defined once, in rbi_engine.cc.
extern std::atomic<int> g_active_sessions;

}  // namespace rbi_detail
using namespace rbi_detail;

#endif  // EF_RBI
