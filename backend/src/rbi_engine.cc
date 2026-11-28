// ─── EndoriumFort — RBI: Chromium / CDP engine ───
// Browser launch, the CDP pipe, the reader threads and teardown. Split out of
// rbi.cc without any logic change; the WebSocket routes stay there.

#include "crypto.h"
#include "rbi_internal.h"

#ifdef EF_RBI

namespace {

// Chromium reads CDP commands from fd 3 and writes responses/events to fd 4
// when launched with --remote-debugging-pipe.
constexpr int kChromeReadFd = 3;

constexpr int kChromeWriteFd = 4;

// Resolve the Chromium binary: explicit env override, then common names.
std::string resolve_chromium() {
  const char *env = std::getenv("ENDORIUMFORT_RBI_CHROMIUM");
  if (env && *env) return env;
  for (const char *cand : {"chromium", "chromium-browser", "google-chrome",
                           "google-chrome-stable"}) {
    // execvp() searches PATH; we just pick the first plausible name. Existence
    // is checked at launch (exec failure → error to the client).
    return cand;
  }
  return "chromium";
}

// Tunables (env, read once). Defaults chosen to keep a single busy tab well
// under ~1 core and to bound bandwidth, while staying visually smooth for
// interaction.
int env_int(const char *name, int def, int lo, int hi) {
  const char *v = std::getenv(name);
  if (!v || !*v) return def;
  char *end = nullptr;
  long n = std::strtol(v, &end, 10);
  if (end == v) return def;
  if (n < lo) n = lo;
  if (n > hi) n = hi;
  return static_cast<int>(n);
}

std::string env_str(const char *name, const std::string &def) {
  const char *v = std::getenv(name);
  return (v && *v) ? std::string(v) : def;
}

}  // namespace

namespace rbi_detail {

// Number of live server-side browsers (for the concurrency cap + resource
// guard).
std::atomic<int> g_active_sessions{0};

const RbiConfig &rbi_config() {
  static const RbiConfig cfg = {
      env_int("ENDORIUMFORT_RBI_MAX_FPS", 20, 0, 60),
      env_int("ENDORIUMFORT_RBI_JPEG_QUALITY", 55, 1, 100),
      env_int("ENDORIUMFORT_RBI_MAX_WIDTH", 1600, 320, 1920),
      env_int("ENDORIUMFORT_RBI_MAX_HEIGHT", 900, 240, 1200),
      env_int("ENDORIUMFORT_RBI_MAX_SESSIONS", 12, 0, 1000),
      env_int("ENDORIUMFORT_RBI_MAX_UPLOAD_MB", 0, 0, 1048576),
      env_str("ENDORIUMFORT_RBI_ENGINE", "cdp"),
      env_str("ENDORIUMFORT_RBI_HELPER", "endoriumfort-rbi-cef"),
  };
  return cfg;
}

}  // namespace rbi_detail

namespace {

// Write one NUL-terminated CDP message to the browser.
void cdp_raw(const std::shared_ptr<RbiSession> &s, const std::string &msg) {
  if (!s || s->fd_in < 0) return;
  std::lock_guard<std::mutex> lock(s->write_mutex);
  std::string framed = msg;
  framed.push_back('\0');
  const char *p = framed.data();
  size_t remaining = framed.size();
  while (remaining > 0) {
    ssize_t w = write(s->fd_in, p, remaining);
    if (w <= 0) break;
    p += w;
    remaining -= static_cast<size_t>(w);
  }
}

}  // namespace

namespace rbi_detail {

// Build and send a CDP command. `params_json` is a raw JSON object literal (or
// empty). Page/Input/Emulation commands ride the flattened page session.
long cdp(const std::shared_ptr<RbiSession> &s, const std::string &method,
         const std::string &params_json, bool with_session) {
  const long id = s->cmd_id.fetch_add(1);
  std::ostringstream o;
  o << "{\"id\":" << id << ",\"method\":\"" << method << "\"";
  if (!params_json.empty()) o << ",\"params\":" << params_json;
  if (with_session) {
    const std::string session = page_session(s);
    if (!session.empty()) o << ",\"sessionId\":\"" << session << "\"";
  }
  o << "}";
  cdp_raw(s, o.str());
  return id;
}

std::string page_session(const std::shared_ptr<RbiSession> &s) {
  std::lock_guard<std::mutex> lock(s->page_mutex);
  return s->cdp_session;
}

long cdp_to(const std::shared_ptr<RbiSession> &s, const std::string &session,
            const std::string &method, const std::string &params_json) {
  const long id = s->cmd_id.fetch_add(1);
  std::ostringstream o;
  o << "{\"id\":" << id << ",\"method\":\"" << method << "\"";
  if (!params_json.empty()) o << ",\"params\":" << params_json;
  if (!session.empty()) o << ",\"sessionId\":\"" << session << "\"";
  o << "}";
  cdp_raw(s, o.str());
  return id;
}

}  // namespace rbi_detail

namespace {

// Read more bytes from the browser and split the accumulator into complete
// (NUL-delimited) messages. Returns false when the pipe is closed.
bool pump(const std::shared_ptr<RbiSession> &s, std::vector<std::string> &out) {
  char buf[65536];
  ssize_t n = read(s->fd_out, buf, sizeof(buf));
  if (n <= 0) return false;
  s->rbuf.append(buf, static_cast<size_t>(n));
  size_t start = 0, nul;
  while ((nul = s->rbuf.find('\0', start)) != std::string::npos) {
    out.emplace_back(s->rbuf.substr(start, nul - start));
    start = nul + 1;
  }
  if (start > 0) s->rbuf.erase(0, start);
  return true;
}

// Headless Chromium renders a page that is never focused: document.hasFocus()
// is false, a click gives an input no caret, and dispatched key events reach a
// page where nothing holds focus. Focus emulation makes the page behave as if
// its window were frontmost, which is what an operator driving it expects.
void enable_focus_emulation(const std::shared_ptr<RbiSession> &s) {
  cdp(s, "Emulation.setFocusEmulationEnabled", "{\"enabled\":true}", true);
}

}  // namespace

namespace rbi_detail {

long send_device_metrics(const std::shared_ptr<RbiSession> &s) {
  std::ostringstream p;
  p << "{\"width\":" << s->view_w << ",\"height\":" << s->view_h
    << ",\"deviceScaleFactor\":1,\"mobile\":false}";
  return cdp(s, "Emulation.setDeviceMetricsOverride", p.str(), true);
}

void start_screencast(const std::shared_ptr<RbiSession> &s) {
  std::ostringstream p;
  p << "{\"format\":\"jpeg\",\"quality\":" << rbi_config().jpeg_quality
    << ",\"maxWidth\":" << s->view_w << ",\"maxHeight\":" << s->view_h
    << ",\"everyNthFrame\":1}";
  cdp(s, "Page.startScreencast", p.str(), true);
}

// Fork+exec Chromium with the CDP pipe wired to fd 3/4. Returns false on
// failure.
bool launch_chromium(const std::shared_ptr<RbiSession> &s, std::string &error) {
  int in_pipe[2];   // host writes in_pipe[1] → browser reads in_pipe[0] (fd 3)
  int out_pipe[2];  // browser writes out_pipe[1] (fd 4) → host reads
                    // out_pipe[0]
  if (pipe(in_pipe) != 0) {
    error = "pipe() failed";
    return false;
  }
  if (pipe(out_pipe) != 0) {
    close(in_pipe[0]);
    close(in_pipe[1]);
    error = "pipe() failed";
    return false;
  }

  char tmpl[] = "/tmp/ef-rbi-XXXXXX";
  char *dir = mkdtemp(tmpl);
  if (!dir) {
    close(in_pipe[0]);
    close(in_pipe[1]);
    close(out_pipe[0]);
    close(out_pipe[1]);
    error = "mkdtemp() failed";
    return false;
  }
  s->user_data_dir = dir;

  const std::string chromium = resolve_chromium();
  const std::string udd = "--user-data-dir=" + s->user_data_dir;
  const std::string winsize = "--window-size=" + std::to_string(s->view_w) +
                              "," + std::to_string(s->view_h);

  pid_t pid = fork();
  if (pid < 0) {
    close(in_pipe[0]);
    close(in_pipe[1]);
    close(out_pipe[0]);
    close(out_pipe[1]);
    std::filesystem::remove_all(s->user_data_dir);
    s->user_data_dir.clear();
    error = "fork() failed";
    return false;
  }

  if (pid == 0) {
    // Child: wire the CDP pipe onto fd 3 (read) and fd 4 (write).
    if (in_pipe[0] != kChromeReadFd) {
      dup2(in_pipe[0], kChromeReadFd);
    } else {
      fcntl(kChromeReadFd, F_SETFD, 0);  // clear CLOEXEC
    }
    if (out_pipe[1] != kChromeWriteFd) {
      dup2(out_pipe[1], kChromeWriteFd);
    } else {
      fcntl(kChromeWriteFd, F_SETFD, 0);
    }
    // Close every original pipe fd that isn't now 3/4.
    for (int fd : {in_pipe[0], in_pipe[1], out_pipe[0], out_pipe[1]}) {
      if (fd != kChromeReadFd && fd != kChromeWriteFd) close(fd);
    }
    // Nothing else of the bastion's may reach the browser: no listening or
    // client sockets, no database handles; stdin is /dev/null. (Inherited
    // sockets also made Chromium crash at start-up now and then.)
    {
      const int devnull = open("/dev/null", O_RDONLY);
      if (devnull > 0) {
        dup2(devnull, 0);
        close(devnull);
      }
      long max_fd = sysconf(_SC_OPEN_MAX);
      if (max_fd < 0 || max_fd > 65536) max_fd = 65536;
      for (int fd = kChromeWriteFd + 1; fd < max_fd; ++fd) close(fd);
    }

    std::vector<std::string> args = {
        chromium,
        "--headless=new",
        "--remote-debugging-pipe",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-gpu",
        "--disable-software-rasterizer",
        "--disable-dev-shm-usage",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-extensions",
        "--hide-scrollbars",
        "--mute-audio",
        "--no-sandbox",  // container-friendly; RBI targets are internal
                         // resources
        // ── Resource footprint: fewer processes + capped heaps + no telemetry
        // ──
        "--no-zygote",                 // drop the zygote helper process
        "--renderer-process-limit=1",  // one renderer for this single tab
        "--disable-features=IsolateOrigins,site-per-process,Translate,"
        "BackForwardCache,MediaRouter,OptimizationHints,"
        "InterestFeedContentSuggestions",
        "--js-flags=--max-old-space-size=256",  // cap V8 heap (~256 MB)
        "--disable-breakpad",
        "--disable-crash-reporter",
        "--disable-component-update",
        "--disable-background-timer-throttling",  // keep the visible tab
                                                  // responsive
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        udd,
        winsize,
        "about:blank",
    };
    // Behind a relay (#160): only the target goes through this session's
    // loopback listener, the rest as before.
    if (!s->proxy_pac.empty())
      args.push_back("--proxy-pac-url=data:application/x-javascript-config," +
                     s->proxy_pac);
    // Jump host (#86): every connection goes through the session's egress
    // proxy. Loopback is forced through it too (Chromium bypasses proxies
    // for it by default), names never resolve locally, WebRTC may not open
    // UDP outside the proxy, and the browser's own background services are
    // kept quiet (the proxy would refuse them).
    if (s->jumphost && s->egress_port > 0) {
      for (const std::string &flag :
           {"--proxy-server=http://127.0.0.1:" + std::to_string(s->egress_port),
            std::string("--proxy-bypass-list=<-loopback>"),
            std::string(
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"),
            std::string(
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"),
            std::string("--disable-quic"),
            std::string("--disable-client-side-phishing-detection"),
            std::string("--disable-component-extensions-with-background-pages"),
            std::string("--disable-domain-reliability"),
            std::string("--no-pings"), std::string("--no-service-autorun"),
            std::string("--safebrowsing-disable-auto-update"),
            std::string("--metrics-recording-only")})
        args.push_back(flag);
    }
    // Optional extra flags (space-separated) for site-specific tuning.
    if (const char *extra = std::getenv("ENDORIUMFORT_RBI_FLAGS")) {
      std::istringstream iss(extra);
      std::string tok;
      while (iss >> tok) args.push_back(tok);
    }
    std::vector<char *> argv;
    argv.reserve(args.size() + 1);
    for (auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
    argv.push_back(nullptr);
    execvp(chromium.c_str(), argv.data());
    _exit(127);  // exec failed
  }

  // Parent.
  close(in_pipe[0]);
  close(out_pipe[1]);
  s->pid = pid;
  s->fd_in = in_pipe[1];
  s->fd_out = out_pipe[0];
  s->running = true;
  return true;
}

// A PAC script, percent-encoded for a data: URL: `host` through the relay
// listener on `port`, everything else as before.
std::string rbi_relay_pac(const std::string &host, int port) {
  std::string h;
  for (char c : host)
    h.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  if (h.size() > 2 && h.front() == '[' && h.back() == ']')
    h = h.substr(1, h.size() - 2);
  const std::string script =
      "function FindProxyForURL(url, host) { if (host.toLowerCase() === \"" +
      h + "\") return \"SOCKS5 127.0.0.1:" + std::to_string(port) +
      "\"; return \"DIRECT\"; }";
  static const char *hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : script) {
    if (std::isalnum(c) || c == '.' || c == '-' || c == '_' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
  }
  return out;
}

namespace {

void jumphost_audit(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                    const std::string &type, const std::string &json_body) {
  AuditEvent e;
  e.id = ctx.next_audit_id.fetch_add(1);
  e.type = type;
  e.actor = s->user;
  e.role = s->role;
  e.createdAt = now_utc();
  e.payloadJson = json_body;
  e.payloadIsJson = true;
  ctx.append_audit(e);
}

// Hosts Chromium calls on its own (sign-in, component and safe-browsing
// services) even with background networking off: refused and journaled like
// any other, not shown to the operator, who did not ask for them.
bool is_browser_background_host(const std::string &host) {
  static const std::unordered_set<std::string> hosts = {
      "accounts.google.com",
      "android.clients.google.com",
      "clients2.google.com",
      "clients4.google.com",
      "update.googleapis.com",
      "safebrowsing.googleapis.com",
      "www.googleapis.com",
      "optimizationguide-pa.googleapis.com",
      "content-autofill.googleapis.com",
      "clientservices.googleapis.com",
      "edgedl.me.gvt1.com",
      "redirector.gvt1.com"};
  return hosts.count(host) > 0;
}

}  // namespace

void audit_clipboard(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                     const std::string &direction, const std::string &text,
                     bool allowed) {
  AuditEvent e;
  e.id = ctx.next_audit_id.fetch_add(1);
  e.type = "rbi.clipboard";
  e.actor = s->user;
  e.role = s->role;
  e.createdAt = now_utc();
  e.payloadJson = std::string("{\"sessionId\":") +
                  std::to_string(s->session_id) +
                  ",\"resourceId\":" + std::to_string(s->resource_id) +
                  ",\"direction\":\"" + json_escape(direction) +
                  "\",\"length\":" + std::to_string(text.size()) +
                  ",\"sha256\":\"" + crypto::sha256_hex(text) +
                  "\",\"allowed\":" + (allowed ? "true" : "false") + "}";
  e.payloadIsJson = true;
  ctx.append_audit(e);
}

bool report_jumphost_block(AppContext &ctx,
                           const std::shared_ptr<RbiSession> &s,
                           const std::string &host, int port,
                           const std::string &reason) {
  auto sink = s->sink;
  if (!sink) return false;
  std::lock_guard<std::mutex> lock(sink->m);
  if (!sink->alive) return false;
  if (!sink->reported.insert(host + ":" + std::to_string(port)).second)
    return false;
  jumphost_audit(
      ctx, s, "jumphost.blocked",
      std::string("{\"sessionId\":") + std::to_string(s->session_id) +
          ",\"resourceId\":" + std::to_string(s->resource_id) + ",\"host\":\"" +
          json_escape(host) + "\",\"port\":" + std::to_string(port) +
          ",\"reason\":\"" + json_escape(reason) + "\"}");
  if (!sink->conn || is_browser_background_host(host)) return false;
  try {
    sink->conn->send_text(std::string("{\"type\":\"blocked\",\"host\":\"") +
                          json_escape(host) +
                          "\",\"port\":" + std::to_string(port) +
                          ",\"reason\":\"" + json_escape(reason) + "\"}");
  } catch (...) {
  }
  return true;
}

void teardown(AppContext &ctx, const std::shared_ptr<RbiSession> &s) {
  if (!s) return;
  if (s->relay_close) {
    s->relay_close();
    s->relay_close = nullptr;
  }
  bool was_running = s->running.exchange(false);
  if (s->sink) {
    std::lock_guard<std::mutex> lock(s->sink->m);
    s->sink->alive = false;
    s->sink->conn = nullptr;
  }
  if (s->pid > 0) kill(s->pid, SIGTERM);
  if (s->fd_in >= 0) {
    close(s->fd_in);
    s->fd_in = -1;
  }
  if (s->fd_out >= 0) {
    close(s->fd_out);
    s->fd_out = -1;
  }
  if (s->reader.joinable() && std::this_thread::get_id() != s->reader.get_id())
    s->reader.join();
  if (s->pid > 0) {
    int status = 0;
    waitpid(s->pid, &status, 0);
    s->pid = -1;
  }
  if (s->upload_file.is_open()) s->upload_file.close();
  s->upload_active = false;
  if (!s->user_data_dir.empty()) {
    std::error_code ec;
    std::filesystem::remove_all(s->user_data_dir,
                                ec);  // also clears transfer_dir
    s->user_data_dir.clear();
  }
  if (s->rec_handle && ctx.rbi_recording_close) {
    ctx.rbi_recording_close(s->rec_handle);
    s->rec_handle = 0;
  }
  if (s->counted) {
    g_active_sessions.fetch_sub(1);
    s->counted = false;
  }
  if (s->egress) {
    s->egress->stop();
    s->egress.reset();
  }
  drive_close(s);  // the file service session of the Files window (#187)
  // A document viewer borrows the drive session: closing it ends nothing.
  if (was_running && s->session_id > 0 && !s->view_only)
    ctx.terminate_session(s->session_id, "system", "system", "session.close");
}

namespace {

// ── Server-side sign-in (#134) ─────────────────────────────────────────
// The sign-in settings and the credential, as a JS object literal.
std::string login_config_js(const RbiSession &s) {
  return "{\"u\":\"" + json_escape(s.login.username) + "\",\"p\":\"" +
         json_escape(s.login.password) + "\",\"us\":\"" +
         json_escape(s.login.userSelector) + "\",\"ps\":\"" +
         json_escape(s.login.passwordSelector) + "\",\"ss\":\"" +
         json_escape(s.login.submitSelector) + "\"}";
}

// Shared by both scripts: selector lookup and the visible password field.
constexpr const char *kLoginHelpers =
    "const q=(sel)=>{try{return sel?document.querySelector(sel):null}catch(e)"
    "{return null}};"
    "const vis=(el)=>!!el&&!!(el.offsetWidth||el.offsetHeight||"
    "el.getClientRects().length);"
    "const pw=()=>c.ps?q(c.ps):[...document.querySelectorAll("
    "'input[type=password]')].find(vis);"
    "const wait=(ms)=>new Promise((r)=>setTimeout(r,ms));";

// Fills the form and submits it. Resolves "nofields", "ok" (the field went
// away without a navigation: single-page applications) or "stayed"; a
// navigation destroys the context first, and the next load is checked.
std::string login_fill_script(const RbiSession &s) {
  return std::string("(async()=>{const c=") + login_config_js(s) + ";" +
         kLoginHelpers +
         "let p=pw();for(let i=0;!p&&i<20;i++){await wait(250);p=pw();}"
         "if(!p)return 'nofields';"
         "const f=p.form;let u=c.us?q(c.us):null;"
         "if(!u){const all=[...(f||document).querySelectorAll('input')];"
         "const before=all.slice(0,all.indexOf(p)).reverse();"
         "u=before.concat(all).find((e)=>vis(e)&&/^(text|email|tel|)$/i.test("
         "e.getAttribute('type')||''));}"
         "const set=(el,v)=>{const d=Object.getOwnPropertyDescriptor("
         "Object.getPrototypeOf(el),'value');if(d&&d.set)d.set.call(el,v);"
         "else el.value=v;el.dispatchEvent(new Event('input',{bubbles:true}));"
         "el.dispatchEvent(new Event('change',{bubbles:true}));};"
         "if(u&&c.u){u.focus();set(u,c.u);}p.focus();set(p,c.p);"
         "const b=c.ss?q(c.ss):(f?f.querySelector("
         "'[type=submit],button:not([type])'):null);"
         "await wait(50);"
         "try{sessionStorage.setItem('__ef_login','1')}catch(e){}"
         "if(b)b.click();else if(f){f.requestSubmit?f.requestSubmit():"
         "f.submit();}else{p.dispatchEvent(new KeyboardEvent('keydown',"
         "{key:'Enter',code:'Enter',keyCode:13,bubbles:true}));}"
         "for(let i=0;i<16;i++){await wait(250);"
         "if(!p.isConnected||!vis(p))return 'ok';}"
         "return 'stayed';})()";
}

// After a navigation: is a password field still asked for? "refill" when the
// form was never submitted (the first page went on to the sign-in page by
// itself), "stayed" when it was and the sign-in page came back.
std::string login_check_script(const RbiSession &s) {
  // No credential in this one.
  return std::string("(()=>{const c={ps:\"") +
         json_escape(s.login.passwordSelector) + "\"};" + kLoginHelpers +
         "let sent=false;try{sent=sessionStorage.getItem('__ef_login')==='1'}"
         "catch(e){}"
         "return !vis(pw())?'ok':sent?'stayed':'refill';})()";
}

void login_evaluate(const std::shared_ptr<RbiSession> &s,
                    const std::string &script) {
  s->login_eval_id = cdp(s, "Runtime.evaluate",
                         "{\"expression\":\"" + json_escape(script) +
                             "\",\"awaitPromise\":true,\"returnByValue\":true}",
                         true);
}

// Ends the sign-in once (reader thread or watchdog): frames go through from
// then on, and the outcome is journaled. Returns false when it had already
// ended.
bool finish_login(AppContext &ctx, const std::shared_ptr<RbiSession> &s,
                  bool ok, const std::string &detail) {
  int state = s->login_state.load();
  while (state == 1 || state == 2) {
    if (s->login_state.compare_exchange_weak(state, 3)) {
      if (s->login.mode == "form") {
        // The form is filled: the password has no further use here.
        std::fill(s->login.password.begin(), s->login.password.end(), '\0');
        s->login.password.clear();
      }
      if (ctx.web_login_result)
        ctx.web_login_result(s->user, s->session_id, s->resource_id, ok,
                             detail);
      return true;
    }
  }
  return false;
}

// ── CDP engine: tabs, file pickers, downloads, printing, dialogs (#110) ──

// window.print() becomes a PDF of the page, sent like a download.
const char *kPrintHook =
    "window.print=function(){try{window.__efPrint('')}catch(e){}};";

// Copies made in the page (copy/cut events, navigator.clipboard.writeText)
// go to the operator's clipboard through the __efCopy binding (#181), on a
// jump host desktop only. The
// same text reported twice within 300 ms (a page that handles `copy` with
// writeText) counts once.
const char *kCopyHook =
    "(function(){if(window.__efCopyHooked)return;window.__efCopyHooked=1;"
    "var last='',at=0;function send(t){try{t=String(t||'');if(!t)return;"
    "var n=Date.now();if(t===last&&n-at<300)return;last=t;at=n;"
    "window.__efCopy(t.slice(0,1048576))}catch(e){}}"
    "function onCopy(e){var "
    "t='';try{t=e.clipboardData&&e.clipboardData.getData('text/"
    "plain')}catch(x){}"
    "if(!t){try{var a=document.activeElement;if(a&&typeof "
    "a.value==='string'&&a.selectionStart!=null)"
    "t=a.value.substring(a.selectionStart,a.selectionEnd)}catch(x){}}"
    "if(!t)t=String(window.getSelection()||'');send(t)}"
    "window.addEventListener('copy',onCopy);window.addEventListener('cut',"
    "onCopy);"
    "try{var c=navigator.clipboard;if(c&&c.writeText){var "
    "w=c.writeText.bind(c);"
    "c.writeText=function(t){send(t);return "
    "w(t).catch(function(){})}}}catch(e){}})();";

// What every page shown needs: file pickers come to the operator, printing
// is caught. Not in the document viewer (#106), which only reads.
void setup_page(const std::shared_ptr<RbiSession> &s,
                const std::string &session) {
  if (s->view_only) return;
  // Runtime events carry the print binding's calls.
  cdp_to(s, session, "Runtime.enable", "");
  cdp_to(s, session, "Page.setInterceptFileChooserDialog",
         "{\"enabled\":true}");
  cdp_to(s, session, "Runtime.addBinding", "{\"name\":\"__efPrint\"}");
  cdp_to(s, session, "Page.addScriptToEvaluateOnNewDocument",
         std::string("{\"source\":\"") + json_escape(kPrintHook) + "\"}");
  cdp_to(s, session, "Runtime.evaluate",
         std::string("{\"expression\":\"") + json_escape(kPrintHook) + "\"}");
  // Copying out of the isolated page is a jump host capability only (#181):
  // a plain isolated web resource lets nothing but pixels out, by design.
  if (!s->jumphost) return;
  cdp_to(s, session, "Runtime.addBinding", "{\"name\":\"__efCopy\"}");
  cdp_to(s, session, "Page.addScriptToEvaluateOnNewDocument",
         std::string("{\"source\":\"") + json_escape(kCopyHook) + "\"}");
  cdp_to(s, session, "Runtime.evaluate",
         std::string("{\"expression\":\"") + json_escape(kCopyHook) + "\"}");
}

void put_be32(std::string &b, uint32_t v) {
  for (int i = 3; i >= 0; --i)
    b.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

// Sends a file of the isolated browser to the operator as download frames
// (5 begin, 6 chunks, 7 end — as the tiles engine does), once the transfer
// policy allows it, then removes it.
void send_file(AppContext &ctx, crow::websocket::connection &conn,
               const std::shared_ptr<RbiSession> &s, const std::string &path,
               const std::string &name) {
  std::error_code ec;
  const auto size = std::filesystem::file_size(path, ec);
  if (ec) return;
  if (ctx.rbi_transfer_check &&
      !ctx.rbi_transfer_check(s->session_id, "download", name,
                              static_cast<int64_t>(size))) {
    std::filesystem::remove(path, ec);
    try {
      conn.send_text(
          "{\"type\":\"status\",\"message\":\"download blocked by policy\"}");
    } catch (...) {
    }
    return;
  }
  std::ifstream in(path, std::ios::binary);
  if (!in) return;
  const uint32_t id = s->next_download_id++;
  std::string begin(1, '\x05');
  put_be32(begin, id);
  for (int i = 7; i >= 0; --i)
    begin.push_back(
        static_cast<char>((static_cast<uint64_t>(size) >> (8 * i)) & 0xff));
  const std::string shown = name.substr(0, 1024);
  begin.push_back(static_cast<char>((shown.size() >> 8) & 0xff));
  begin.push_back(static_cast<char>(shown.size() & 0xff));
  begin += shown;
  try {
    conn.send_binary(begin);
    std::string chunk;
    std::vector<char> buf(1 << 20);
    while (s->running && in) {
      in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
      const auto n = in.gcount();
      if (n <= 0) break;
      chunk.assign(1, '\x06');
      put_be32(chunk, id);
      chunk.append(buf.data(), static_cast<size_t>(n));
      conn.send_binary(chunk);
    }
    std::string end(1, '\x07');
    put_be32(end, id);
    conn.send_binary(end);
  } catch (...) {
  }
  in.close();
  std::filesystem::remove(path, ec);
}

// How many pages wait under the one shown: the viewer offers to close it.
void send_tabs(crow::websocket::connection &conn,
               const std::shared_ptr<RbiSession> &s) {
  size_t n;
  {
    std::lock_guard<std::mutex> lock(s->page_mutex);
    n = s->page_stack.size();
  }
  try {
    conn.send_text("{\"type\":\"tabs\",\"stacked\":" + std::to_string(n) + "}");
    // Jump host: the address bar follows the page shown.
    if (s->jumphost) {
      auto it = s->page_urls.find(page_session(s));
      if (it != s->page_urls.end())
        conn.send_text("{\"type\":\"location\",\"url\":\"" +
                       json_escape(it->second) + "\"}");
    }
  } catch (...) {
  }
}

std::string event_session(const crow::json::rvalue &j) {
  return j.has("sessionId") ? std::string(j["sessionId"].s()) : std::string();
}

}  // namespace

// The reader thread owns all fd_out reads: it drives the CDP handshake, then
// streams screencast frames to the operator's WebSocket.
void run_reader(AppContext &ctx, crow::websocket::connection &conn,
                std::shared_ptr<RbiSession> s, std::string url) {
  // Auto-attach to the page target (flattened → events carry sessionId).
  cdp(s, "Target.setAutoAttach",
      "{\"autoAttach\":true,\"waitForDebuggerOnStart\":false,\"flatten\":true}",
      false);
  // Tabs opened without an opener (target=_blank links) are not
  // auto-attached: they are found by discovery and attached (#110).
  cdp(s, "Target.setDiscoverTargets", "{\"discover\":true}", false);

  std::vector<std::string> msgs;
  while (s->running) {
    msgs.clear();
    if (!pump(s, msgs)) break;
    for (const auto &m : msgs) {
      const auto j = crow::json::load(m);
      if (!j) continue;
      const std::string method =
          j.has("method") ? std::string(j["method"].s()) : "";

      // Jump host (#86): every main-frame navigation is journaled, and the
      // address bar follows the page shown.
      if (s->jumphost && method == "Page.frameNavigated" && j.has("params") &&
          j["params"].has("frame")) {
        const auto &frame = j["params"]["frame"];
        if (!frame.has("parentId") && frame.has("url")) {
          const std::string where = std::string(frame["url"].s());
          const std::string from = event_session(j);
          s->page_urls[from] = where;
          if (where != "about:blank" && where != s->last_location) {
            s->last_location = where;
            jumphost_audit(
                ctx, s, "jumphost.navigate",
                std::string("{\"sessionId\":") + std::to_string(s->session_id) +
                    ",\"resourceId\":" + std::to_string(s->resource_id) +
                    ",\"url\":\"" + json_escape(where) + "\"}");
          }
          if (from == page_session(s)) {
            try {
              conn.send_text("{\"type\":\"location\",\"url\":\"" +
                             json_escape(where) + "\"}");
            } catch (...) {
            }
          }
        }
        continue;
      }

      if (method == "Target.attachedToTarget") {
        if (!j.has("params")) continue;
        const auto &p = j["params"];
        std::string type;
        if (p.has("targetInfo") && p["targetInfo"].has("type"))
          type = std::string(p["targetInfo"]["type"].s());
        if (type != "page") continue;
        if (!p.has("sessionId")) continue;
        const std::string attached = std::string(p["sessionId"].s());
        const std::string target_id =
            p.has("targetInfo") && p["targetInfo"].has("targetId")
                ? std::string(p["targetInfo"]["targetId"].s())
                : "";
        if (!target_id.empty() &&
            !s->attached_targets.insert(target_id).second) {
          // Attached twice (discovery and auto-attach crossed): keep one.
          cdp(s, "Target.detachFromTarget",
              "{\"sessionId\":\"" + json_escape(attached) + "\"}", false);
          continue;
        }
        // A page created paused (waiting for a debugger) would freeze its
        // renderer, the shown page included.
        cdp_to(s, attached, "Runtime.runIfWaitingForDebugger", "");
        const std::string current = page_session(s);
        if (!current.empty()) {
          // A page the shown one opened (popup, target=_blank): shown in its
          // place while it lives (#110). The document viewer opens none.
          if (s->view_only) continue;
          cdp_to(s, current, "Page.stopScreencast", "");
          {
            std::lock_guard<std::mutex> lock(s->page_mutex);
            s->page_stack.push_back(current);
            s->cdp_session = attached;
          }
          cdp(s, "Page.enable", "", true);
          setup_page(s, attached);
          enable_focus_emulation(s);
          send_device_metrics(s);
          start_screencast(s);
          send_tabs(conn, s);
          continue;
        }
        {
          std::lock_guard<std::mutex> lock(s->page_mutex);
          s->cdp_session = attached;
        }
        cdp(s, "Page.enable", "", true);
        if (!s->view_only) {
          // Downloads land in the session's own directory, then go to the
          // operator (send_file); file pickers and printing come to them.
          std::error_code ec;
          const std::string dir = s->user_data_dir + "/downloads";
          std::filesystem::create_directories(dir, ec);
          cdp(s, "Browser.setDownloadBehavior",
              "{\"behavior\":\"allowAndName\",\"downloadPath\":\"" +
                  json_escape(dir) + "\",\"eventsEnabled\":true}",
              false);
          setup_page(s, attached);
        }
        if (s->view_only) {
          // Every request is paused here and only the viewer's own URLs go
          // on; nothing can be saved to disk.
          cdp(s, "Fetch.enable", "{\"patterns\":[{\"urlPattern\":\"*\"}]}",
              true);
          cdp(s, "Browser.setDownloadBehavior", "{\"behavior\":\"deny\"}",
              false);
        }
        const int login = s->login_state.load();
        if (login == 1 && s->login.mode == "basic") {
          // Only authentication challenges matter; requests go on at once.
          cdp(s, "Fetch.enable",
              "{\"handleAuthRequests\":true,\"patterns\":[{\"urlPattern\":"
              "\"*\"}]}",
              true);
        }
        enable_focus_emulation(s);
        // The page is loaded once its viewport is set: a viewport change
        // in the middle of a navigation can cancel it.
        s->navigate_after_id = send_device_metrics(s);
        try {
          conn.send_text("{\"type\":\"status\",\"message\":\"connected\"}");
        } catch (...) {
        }
      } else if (method.empty() && s->navigate_after_id != 0 && j.has("id") &&
                 j["id"].i() == s->navigate_after_id) {
        s->navigate_after_id = 0;
        const int login = s->login_state.load();
        cdp(s, "Page.navigate",
            std::string("{\"url\":\"") + json_escape(url) + "\"}", true);
        // The screencast runs from the start (a page Chromium does not
        // paint is not loaded either), but during a form sign-in its frames
        // are dropped: nothing reaches the user or the recording before the
        // form is submitted. A page that never loads still ends up on screen.
        start_screencast(s);
        if (login == 1 && s->login.mode == "form") {
          std::thread([&ctx, s] {
            for (int i = 0; i < 200 && s->running.load(); ++i)
              std::this_thread::sleep_for(std::chrono::milliseconds(100));
            if (s->running.load())
              finish_login(ctx, s, false,
                           "the sign-in page did not answer in time");
          }).detach();
        }
      } else if (method == "Fetch.authRequired") {
        if (!j.has("params")) continue;
        const auto &p = j["params"];
        const std::string request_id =
            p.has("requestId") ? std::string(p["requestId"].s()) : "";
        std::string origin, source;
        if (p.has("authChallenge")) {
          if (p["authChallenge"].has("origin"))
            origin = std::string(p["authChallenge"]["origin"].s());
          if (p["authChallenge"].has("source"))
            source = std::string(p["authChallenge"]["source"].s());
        }
        // Answer only the resource's own server, twice at most.
        const bool ours = s->login.mode == "basic" && source == "Server" &&
                          to_lower(origin) == to_lower(s->login_origin);
        if (ours && s->auth_attempts < 2) {
          ++s->auth_attempts;
          cdp(s, "Fetch.continueWithAuth",
              "{\"requestId\":\"" + json_escape(request_id) +
                  "\",\"authChallengeResponse\":{\"response\":"
                  "\"ProvideCredentials\",\"username\":\"" +
                  json_escape(s->login.username) + "\",\"password\":\"" +
                  json_escape(s->login.password) + "\"}}",
              true);
        } else {
          cdp(s, "Fetch.continueWithAuth",
              "{\"requestId\":\"" + json_escape(request_id) +
                  "\",\"authChallengeResponse\":{\"response\":\"CancelAuth\"}}",
              true);
          if (ours)
            finish_login(ctx, s, false, "the server refused the credential");
        }
      } else if (method == "Page.loadEventFired") {
        const int login = s->login_state.load();
        if (login == 1 && s->login.mode == "form") {
          s->login_state = 2;
          login_evaluate(s, login_fill_script(*s));
        } else if (login == 2) {
          login_evaluate(s, login_check_script(*s));
        } else if (login == 1 && s->login.mode == "basic") {
          finish_login(ctx, s, true,
                       s->auth_attempts ? "signed in" : "no sign-in asked");
        }
      } else if (method.empty() && j.has("id") && s->login_eval_id != 0 &&
                 j["id"].i() == s->login_eval_id) {
        s->login_eval_id = 0;
        // An error is the navigation the submit caused: the next load tells.
        std::string value;
        if (j.has("result") && j["result"].has("result") &&
            j["result"]["result"].has("value") &&
            j["result"]["result"]["value"].t() == crow::json::type::String)
          value = std::string(j["result"]["result"]["value"].s());
        bool ended = false;
        if (value == "ok")
          ended = finish_login(ctx, s, true, "signed in");
        else if (value == "nofields")
          ended = finish_login(ctx, s, false, "no sign-in form on the page");
        else if (value == "stayed")
          ended =
              finish_login(ctx, s, false, "the sign-in page is still shown");
        else if (value == "refill" && ++s->auth_attempts <= 3)
          login_evaluate(s, login_fill_script(*s));
        else if (value == "refill")
          ended =
              finish_login(ctx, s, false, "the sign-in form could not be sent");
        if (ended) {
          try {
            conn.send_text(std::string("{\"type\":\"status\",\"message\":\"") +
                           (value == "ok" ? "signed in" : "sign-in failed") +
                           "\"}");
          } catch (...) {
          }
        }
      } else if (method == "Fetch.requestPaused" && !s->view_only) {
        // Paused only because authentication is handled: go on.
        if (j.has("params") && j["params"].has("requestId"))
          cdp(s, "Fetch.continueRequest",
              "{\"requestId\":\"" +
                  json_escape(std::string(j["params"]["requestId"].s())) +
                  "\"}",
              true);
      } else if (method == "Fetch.requestPaused") {
        if (!j.has("params")) continue;
        const auto &p = j["params"];
        const std::string request_id =
            p.has("requestId") ? std::string(p["requestId"].s()) : "";
        const std::string request_url =
            p.has("request") && p["request"].has("url")
                ? std::string(p["request"]["url"].s())
                : "";
        if (request_id.empty()) continue;
        // Chromium's built-in PDF viewer loads its own resources from this
        // component extension; nothing else outside the viewer is reachable.
        static const std::string kPdfViewer =
            "chrome-extension://mhjfbmdgcfjbbpaeojofohoefgiehjai/";
        const bool allowed =
            (!s->view_prefix.empty() &&
             request_url.compare(0, s->view_prefix.size(), s->view_prefix) ==
                 0) ||
            request_url.compare(0, kPdfViewer.size(), kPdfViewer) == 0;
        if (allowed)
          cdp(s, "Fetch.continueRequest",
              "{\"requestId\":\"" + json_escape(request_id) + "\"}", true);
        else
          cdp(s, "Fetch.failRequest",
              "{\"requestId\":\"" + json_escape(request_id) +
                  "\",\"errorReason\":\"BlockedByClient\"}",
              true);
      } else if (method == "Target.targetCreated") {
        if (!j.has("params") || !j["params"].has("targetInfo")) continue;
        const auto &ti = j["params"]["targetInfo"];
        const std::string type =
            ti.has("type") ? std::string(ti["type"].s()) : "";
        const std::string id =
            ti.has("targetId") ? std::string(ti["targetId"].s()) : "";
        const bool already = ti.has("attached") && ti["attached"].b();
        if (type != "page" || id.empty() || already || s->view_only ||
            page_session(s).empty() || s->attached_targets.count(id))
          continue;
        cdp(s, "Target.attachToTarget",
            "{\"targetId\":\"" + json_escape(id) + "\",\"flatten\":true}",
            false);
      } else if (method == "Target.detachedFromTarget") {
        if (j.has("params") && j["params"].has("targetId"))
          s->attached_targets.erase(std::string(j["params"]["targetId"].s()));
        // A tab closed: the one it covered is shown again.
        const std::string gone = j.has("params") && j["params"].has("sessionId")
                                     ? std::string(j["params"]["sessionId"].s())
                                     : "";
        bool back = false;
        {
          std::lock_guard<std::mutex> lock(s->page_mutex);
          auto &st = s->page_stack;
          if (gone == s->cdp_session && !st.empty()) {
            s->cdp_session = st.back();
            st.pop_back();
            back = true;
          } else {
            st.erase(std::remove(st.begin(), st.end(), gone), st.end());
          }
        }
        if (back) {
          send_device_metrics(s);
          start_screencast(s);
          send_tabs(conn, s);
        }
      } else if (method == "Page.fileChooserOpened") {
        // The page wants a file: the operator's own picker opens (frame 4:
        // [u32 seq][u8 mode][u8 multiple][u16 acceptLen][accept]).
        if (!j.has("params") || !j["params"].has("backendNodeId")) continue;
        const auto &p = j["params"];
        const bool multiple =
            p.has("mode") && std::string(p["mode"].s()) == "selectMultiple";
        uint32_t seq;
        {
          std::lock_guard<std::mutex> lock(s->picker_mutex);
          seq = ++s->picker_seq;
          RbiSession::FilePicker fp;
          fp.backend_node_id = p["backendNodeId"].i();
          fp.multiple = multiple;
          s->pickers[seq] = fp;
        }
        std::string msg(1, '\x04');
        put_be32(msg, seq);
        msg.push_back(multiple ? 1 : 0);
        msg.push_back(multiple ? 1 : 0);
        msg.push_back(0);
        msg.push_back(0);
        try {
          conn.send_binary(msg);
        } catch (...) {
        }
      } else if (method == "Browser.downloadWillBegin") {
        if (!j.has("params")) continue;
        const auto &p = j["params"];
        if (p.has("guid"))
          s->downloads[std::string(p["guid"].s())] =
              p.has("suggestedFilename")
                  ? std::string(p["suggestedFilename"].s())
                  : "download.bin";
      } else if (method == "Browser.downloadProgress") {
        if (!j.has("params") || !j["params"].has("guid")) continue;
        const auto &p = j["params"];
        const std::string guid = std::string(p["guid"].s());
        const std::string state =
            p.has("state") ? std::string(p["state"].s()) : "";
        if (state != "completed" && state != "canceled") continue;
        auto it = s->downloads.find(guid);
        const std::string name =
            it != s->downloads.end() ? it->second : "download.bin";
        if (it != s->downloads.end()) s->downloads.erase(it);
        // allowAndName: the file is named after its guid (a UUID, no path).
        const bool safe_guid =
            !guid.empty() && guid.size() <= 64 &&
            std::all_of(guid.begin(), guid.end(), [](char c) {
              return std::isalnum(static_cast<unsigned char>(c)) || c == '-';
            });
        if (!safe_guid) continue;
        const std::string path = s->user_data_dir + "/downloads/" + guid;
        if (state == "completed" && s->jumphost && !s->files_dir.empty()) {
          // Jump host (#182): kept in the session folder; the operator moves
          // it to their machine from the Files window.
          files_store_download(ctx, conn, s, path, name);
        } else if (state == "completed") {
          send_file(ctx, conn, s, path, name);
        } else {
          std::error_code ec;
          std::filesystem::remove(path, ec);
        }
      } else if (method == "Runtime.bindingCalled" && j.has("params") &&
                 j["params"].has("name") &&
                 std::string(j["params"]["name"].s()) == "__efCopy") {
        // A copy in the page shown (#181): to the operator's clipboard, once
        // the transfer policy allows it; journaled without its content.
        if (!s->jumphost || event_session(j) != page_session(s) ||
            !j["params"].has("payload"))
          continue;
        const std::string text = std::string(j["params"]["payload"].s());
        if (text.empty() || text.size() > kMaxClipboardBytes) continue;
        const bool allowed =
            !ctx.rbi_transfer_check ||
            ctx.rbi_transfer_check(s->session_id, "copy", "",
                                   static_cast<int64_t>(text.size()));
        audit_clipboard(ctx, s, "copy", text, allowed);
        try {
          if (allowed)
            conn.send_text("{\"type\":\"clipboard\",\"text\":\"" +
                           json_escape(text) + "\"}");
          else
            conn.send_text(
                "{\"type\":\"status\",\"message\":\"copy blocked by policy\"}");
        } catch (...) {
        }
      } else if (method == "Runtime.bindingCalled") {
        // window.print() on the page shown: a PDF of it, as a download.
        if (!j.has("params") || !j["params"].has("name") ||
            std::string(j["params"]["name"].s()) != "__efPrint" ||
            event_session(j) != page_session(s) || s->print_id != 0)
          continue;
        s->print_id =
            cdp(s, "Page.printToPDF",
                "{\"printBackground\":true,\"preferCSSPageSize\":true}", true);
      } else if (method.empty() && s->print_id != 0 && j.has("id") &&
                 j["id"].i() == s->print_id) {
        s->print_id = 0;
        if (!j.has("result") || !j["result"].has("data")) continue;
        const std::string pdf =
            base64_decode(std::string(j["result"]["data"].s()));
        std::error_code ec;
        std::filesystem::create_directories(s->user_data_dir + "/downloads",
                                            ec);
        const std::string path = s->user_data_dir + "/downloads/print.pdf";
        {
          std::ofstream out(path, std::ios::binary | std::ios::trunc);
          out.write(pdf.data(), static_cast<std::streamsize>(pdf.size()));
        }
        send_file(ctx, conn, s, path, "impression.pdf");
      } else if (method == "Page.javascriptDialogOpening") {
        // alert/confirm/prompt: the operator answers (dialog-answer); the
        // page waits for it, as it would for a person.
        if (!j.has("params")) continue;
        const auto &p = j["params"];
        {
          std::lock_guard<std::mutex> lock(s->page_mutex);
          s->dialog_session = event_session(j);
        }
        std::string kind = p.has("type") ? std::string(p["type"].s()) : "alert";
        std::string msg = p.has("message") ? std::string(p["message"].s()) : "";
        std::string def =
            p.has("defaultPrompt") ? std::string(p["defaultPrompt"].s()) : "";
        if (msg.size() > 4096) msg.resize(4096);
        if (def.size() > 1024) def.resize(1024);
        try {
          conn.send_text("{\"type\":\"dialog\",\"kind\":\"" +
                         json_escape(kind) + "\",\"message\":\"" +
                         json_escape(msg) + "\",\"default\":\"" +
                         json_escape(def) + "\"}");
        } catch (...) {
        }
      } else if (method == "Page.screencastFrame") {
        if (!j.has("params")) continue;
        const auto &p = j["params"];
        if (!p.has("data")) continue;
        long ack = 0;
        if (p.has("sessionId")) ack = p["sessionId"].i();
        const std::string from = event_session(j);
        if (!from.empty() && from != page_session(s)) {
          // A frame of a tab no longer shown: acknowledged, not displayed.
          cdp_to(s, from, "Page.screencastFrameAck",
                 std::string("{\"sessionId\":") + std::to_string(ack) + "}");
          continue;
        }
        const int login = s->login_state.load();
        if ((login == 1 || login == 2) && s->login.mode == "form") {
          // Signing in: acknowledged (so the page keeps painting), not shown.
          cdp(s, "Page.screencastFrameAck",
              std::string("{\"sessionId\":") + std::to_string(ack) + "}", true);
          continue;
        }
        const std::string data = std::string(p["data"].s());
        std::string jpeg = base64_decode(data);
        if (s->rec_handle && ctx.rbi_recording_frame)
          ctx.rbi_recording_frame(s->rec_handle, jpeg);
        try {
          conn.send_binary(jpeg);
        } catch (...) {
          s->running = false;
          break;
        }
        // FPS cap: the screencast is ack-gated (Chromium won't render the next
        // frame until we ack), so throttling the ack throttles CPU + bandwidth.
        // The frame just displayed went out immediately (no added latency); we
        // only defer *requesting* the next one when frames arrive faster than
        // the cap — which is exactly when a page is repainting hard.
        const int fps = rbi_config().max_fps;
        if (fps > 0) {
          const auto min_interval = std::chrono::milliseconds(1000 / fps);
          const auto now = std::chrono::steady_clock::now();
          if (s->last_frame.time_since_epoch().count() != 0) {
            const auto elapsed = now - s->last_frame;
            if (elapsed < min_interval)
              std::this_thread::sleep_for(min_interval - elapsed);
          }
          s->last_frame = std::chrono::steady_clock::now();
        }
        cdp(s, "Page.screencastFrameAck",
            std::string("{\"sessionId\":") + std::to_string(ack) + "}", true);
      }
    }
  }

  // Reached only when the browser pipe closed while we were still streaming
  // (i.e. the client did not initiate the close). teardown() flips running via
  // its atomic exchange so the session is terminated exactly once.
  if (s->running.load()) {
    try {
      conn.send_text("{\"type\":\"status\",\"message\":\"browser closed\"}");
    } catch (...) {
    }
    teardown(ctx, s);
    try {
      conn.close("rbi-closed");
    } catch (...) {
    }
  }
}

int clamp_dim(int v, int lo, int hi) {
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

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
                   std::string &error) {
  int in_pipe[2], out_pipe[2];
  if (pipe(in_pipe) != 0) {
    error = "pipe() failed";
    return false;
  }
  if (pipe(out_pipe) != 0) {
    close(in_pipe[0]);
    close(in_pipe[1]);
    error = "pipe() failed";
    return false;
  }
  char tmpl[] = "/tmp/ef-rbi-XXXXXX";
  char *dir = mkdtemp(tmpl);
  if (!dir) {
    close(in_pipe[0]);
    close(in_pipe[1]);
    close(out_pipe[0]);
    close(out_pipe[1]);
    error = "mkdtemp() failed";
    return false;
  }
  s->user_data_dir = dir;
  const std::string helper = rbi_config().helper;
  const std::string w = std::to_string(s->view_w),
                    h = std::to_string(s->view_h);

  pid_t pid = fork();
  if (pid < 0) {
    close(in_pipe[0]);
    close(in_pipe[1]);
    close(out_pipe[0]);
    close(out_pipe[1]);
    std::filesystem::remove_all(s->user_data_dir);
    s->user_data_dir.clear();
    error = "fork() failed";
    return false;
  }
  if (pid == 0) {
    dup2(in_pipe[0], STDIN_FILENO);
    dup2(out_pipe[1], STDOUT_FILENO);
    for (int fd : {in_pipe[0], in_pipe[1], out_pipe[0], out_pipe[1]})
      if (fd > STDERR_FILENO) close(fd);
    std::vector<std::string> args = {helper, url, w, h, s->user_data_dir};
    std::vector<char *> argv;
    for (auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
    argv.push_back(nullptr);
    execvp(helper.c_str(), argv.data());
    _exit(127);
  }
  close(in_pipe[0]);
  close(out_pipe[1]);
  s->pid = pid;
  s->fd_in = in_pipe[1];
  s->fd_out = out_pipe[0];
  s->running = true;
  return true;
}

void send_helper_input(const std::shared_ptr<RbiSession> &s,
                       const std::string &json_line) {
  if (!s || s->fd_in < 0) return;
  std::lock_guard<std::mutex> lock(s->write_mutex);
  std::string line = json_line;
  line.push_back('\n');
  const char *p = line.data();
  size_t remaining = line.size();
  while (remaining > 0) {
    ssize_t w = write(s->fd_in, p, remaining);
    if (w <= 0) break;
    p += w;
    remaining -= static_cast<size_t>(w);
  }
}

// Reader thread for the "tiles" engine: parse framed messages and relay tile /
// surface frames to the WS as [u8 type][payload] binary messages.
void run_tile_reader(AppContext &ctx, crow::websocket::connection &conn,
                     std::shared_ptr<RbiSession> s) {
  try {
    conn.send_text("{\"type\":\"status\",\"message\":\"connected\"}");
  } catch (...) {
  }
  char buf[65536];
  while (s->running) {
    ssize_t n = read(s->fd_out, buf, sizeof(buf));
    if (n <= 0) break;
    s->rbuf.append(buf, static_cast<size_t>(n));
    // Consume as many complete frames as are buffered.
    for (;;) {
      if (s->rbuf.size() < 5) break;
      const unsigned char *p =
          reinterpret_cast<const unsigned char *>(s->rbuf.data());
      const uint8_t type = p[0];
      const uint32_t len = (uint32_t(p[1]) << 24) | (uint32_t(p[2]) << 16) |
                           (uint32_t(p[3]) << 8) | uint32_t(p[4]);
      if (s->rbuf.size() < 5 + len) break;
      if (type == 3) {
        // log line — surface as a status message (best effort)
        try {
          conn.send_text(std::string("{\"type\":\"status\",\"message\":\"") +
                         json_escape(s->rbuf.substr(5, len)) + "\"}");
        } catch (...) {
        }
      } else {
        // Download frames (cible → hôte): 5=begin [u32 id][u64 size][u16
        // nameLen] [name], 6=chunk [u32 id][bytes], 7=end [u32 id]. The EE
        // transfer policy (if present+licensed) gates the stream on the begin
        // header; a blocked download's 5/6/7 frames are suppressed rather than
        // relayed.
        bool suppress = false;
        if (type == 5 || type == 6 || type == 7) {
          const unsigned char *dp =
              reinterpret_cast<const unsigned char *>(s->rbuf.data()) + 5;
          if (len >= 4) {
            const uint32_t did = (uint32_t(dp[0]) << 24) |
                                 (uint32_t(dp[1]) << 16) |
                                 (uint32_t(dp[2]) << 8) | uint32_t(dp[3]);
            if (type == 5) {
              std::string dname;
              int64_t dsize = 0;
              if (len >= 14) {
                for (int i = 0; i < 8; ++i)
                  dsize = (dsize << 8) | int64_t(dp[4 + i]);
                const uint16_t nl = (uint16_t(dp[12]) << 8) | uint16_t(dp[13]);
                if (len >= uint32_t(14) + nl)
                  dname.assign(reinterpret_cast<const char *>(dp) + 14, nl);
              }
              if (ctx.rbi_transfer_check &&
                  !ctx.rbi_transfer_check(s->session_id, "download", dname,
                                          dsize)) {
                s->blocked_downloads.insert(did);
                suppress = true;
                try {
                  conn.send_text(
                      "{\"type\":\"status\",\"message\":\"download blocked by "
                      "policy\"}");
                } catch (...) {
                }
              }
            } else if (s->blocked_downloads.count(did)) {
              suppress = true;
              if (type == 7) s->blocked_downloads.erase(did);
            }
          }
        }
        if (!suppress) {
          std::string msg;
          msg.push_back(static_cast<char>(type));
          msg.append(s->rbuf, 5, len);
          // Record tile (1) and surface-info (2) frames so the EFR2 player can
          // reconstruct the canvas; the blob keeps its [type][payload] shape.
          if (s->rec_handle && ctx.rbi_recording_frame &&
              (type == 1 || type == 2))
            ctx.rbi_recording_frame(s->rec_handle, msg);
          try {
            conn.send_binary(msg);
          } catch (...) {
            s->running = false;
            break;
          }
        }
      }
      s->rbuf.erase(0, 5 + len);
    }
  }
  if (s->running.load()) {
    try {
      conn.send_text("{\"type\":\"status\",\"message\":\"browser closed\"}");
    } catch (...) {
    }
    teardown(ctx, s);
    try {
      conn.close("rbi-closed");
    } catch (...) {
    }
  }
}

}  // namespace rbi_detail

#endif  // EF_RBI
