#pragma once
// ─── EndoriumFort — Data models ─────────────────────────────────────────
// Pure data structures used across the application.

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

struct Session {
  int id = 0;
  int resourceId = 0;
  int accessGrantId = 0;
  std::string target;
  std::string user;
  std::string protocol;
  std::string status;
  std::string missionRef;
  std::string credentialSource = "vaulted";
  std::string createdAt;
  std::string terminatedAt;
  int port = 22;
  int maxDurationSeconds = 0;
};

// Transfer rules for a web application in direct access (#135). Downloads
// and uploads: "allow", "block", or "types" (only the listed extensions);
// maxMb 0 = no size limit. readOnly lets only GET/HEAD/OPTIONS through.
struct WebDlpTransfer {
  std::string mode = "allow";
  std::vector<std::string> types;  // lower-case extensions, no dot
  int maxMb = 0;
};
struct WebDlpPolicy {
  bool readOnly = false;
  WebDlpTransfer download;
  WebDlpTransfer upload;
  bool noCache = false;  // Cache-Control: no-store on every response
  std::string csp;       // Content-Security-Policy imposed on pages
  bool empty() const {
    return !readOnly && download.mode == "allow" && download.maxMb == 0 &&
           upload.mode == "allow" && upload.maxMb == 0 && !noCache &&
           csp.empty();
  }
};

// RDP resources (#112): a published application (RemoteApp) and the device
// redirections the agent asks for, off by default. `program` is a RemoteApp
// alias ("||compta") or a path on the server; empty = the full desktop.
// `set` tells a resource saved with these settings from an older one (whose
// agent keeps its local settings).
struct RdpProfile {
  bool set = false;
  std::string program;
  std::string args;
  std::string workdir;
  bool clipboard = false;
  bool printers = false;
  bool drives = false;
  // Browser RDP (#147, EE): the console opens the resource in its RDP viewer
  // through the RDP gateway (rdpgate/) instead of the agent, and the
  // server's certificate is checked: "strict" (system roots + host name),
  // "sha256:<hex>" (pinned) or "ignore".
  bool browser = false;
  std::string certPolicy = "strict";
  // Image settings of browser RDP (#149): JPEG quality 30-95 and frames per
  // second 1-30; 0 = the gateway's (RDPGATE_JPEG_QUALITY, RDPGATE_FPS, the
  // latter also a ceiling).
  int jpegQuality = 0;
  int maxFps = 0;
};

struct Resource {
  int id = 0;
  std::string name;
  std::string target;
  std::string protocol;
  int port = 22;
  int tunnelTicketRateLimitMaxAttempts = 0;
  std::string description;
  std::string imageUrl;
  std::string imageData;  // base64
  std::string tagsCsv;
  std::string credentialSource = "vaulted";
  std::string httpUsername;
  std::string httpPassword;
  std::string sshUsername;
  std::string sshPassword;
  // For "agent" resources: the protocol the agent tunnel actually carries (ssh,
  // rdp, vnc, http, https, tcp). Empty for non-agent resources. Injected into
  // the agent deep link as &protocol so the native client launches correctly.
  std::string agentProtocol;
  // For "postgres" resources: TLS towards the database — disable, prefer,
  // require (encrypted, unverified) or verify-full (CA + host name checked).
  std::string dbTlsMode;
  // For "jumphost" resources: the hosts the desktop browser may reach, one
  // entry per line (canonical form, see jumphost.h). Empty = home page only.
  std::string jumphostAllowlist;
  bool requireAccessJustification = false;
  bool requireDualApproval = false;
  bool enableCommandGuard = false;
  bool adaptiveAccessPolicy = false;
  // SSH file transfer (SFTP, SCP fallback) from the session page, per
  // direction. Off by default.
  bool allowFileDownload = false;
  bool allowFileUpload = false;
  // Workspace portal (frontend/src/features/workspace): a published resource
  // is a tile there, under its section (empty = grouped by kind), in
  // ascending order then by name.
  bool workspacePublished = false;
  // "standard", or "office": no reason, ticket or second approval, a session
  // for a working day, only during office hours (office_hours.h).
  std::string accessProfile = "standard";
  // Web resources (#132): "rbi" (isolated browser) or "direct" (application
  // access gate, appgate/), and the subdomain the application gets under
  // ENDORIUMFORT_APPS_DOMAIN in direct mode.
  std::string webAccessMode = "rbi";
  std::string appSubdomain;
  // Server-side sign-in (#134, the credential is delivered by the Enterprise
  // module): "none", "basic" (HTTP authentication) or "form" (a sign-in form),
  // with the resource's vaulted HTTP credential. The path of the sign-in page
  // ("" = the start page) and CSS selectors ("" = guessed: the visible
  // password field, the text field before it, the form's submit button).
  std::string webLoginMode = "none";
  std::string webLoginUrl;
  std::string webLoginUserSelector;
  std::string webLoginPasswordSelector;
  std::string webLoginSubmitSelector;
  // Transfer rules of direct access (#135, enforced by appgate/ when the
  // Enterprise module hands them over): see WebDlpPolicy.
  WebDlpPolicy webDlp;
  // Published application and redirections (#112, RDP only).
  RdpProfile rdpProfile;
  std::string workspaceGroup;
  int workspaceOrder = 0;
  std::string riskLevel = "low";
  std::string createdAt;
  std::string updatedAt;
};

struct AccessPolicy {
  int id = 0;
  std::string name;
  std::string description;
  std::string identityPattern;
  std::string groupName;
  std::string role;
  std::string resourceTagsCsv;
  std::string riskLevel = "any";
  bool ticketRequired = false;
  bool requireJustification = false;
  std::string approvalMode = "inherit";
  std::string mfaRequirement = "any";
  std::string timeWindow = "any";
  int maxDurationSeconds = 3600;
  std::string routingConstraint = "any";
  bool enabled = true;
  std::string createdAt;
  std::string updatedAt;
};

struct AccessProfile {
  int id = 0;
  std::string name;
  std::string description;
  std::string resourceTagsCsv;
  std::string resourceIdsCsv;
  int policyId = 0;
  std::string createdAt;
  std::string updatedAt;
};

struct AccessGrant {
  int id = 0;
  int policyId = 0;
  int profileId = 0;
  int resourceId = 0;
  int sessionId = 0;
  int approvalRef = 0;
  std::string subject;
  std::string resourceScope;
  std::string grantedAt;
  std::string expiresAt;
  std::string usedAt;
  std::string missionRef;
  std::string elevationScope;
  std::string status = "issued";
  std::string credentialSource = "vaulted";
  std::string routingConstraint = "any";
  std::string ticketId;
  std::string purpose;
  std::string justification;
  std::string mfaRequirement = "any";
};

struct AccessRequest {
  int id = 0;
  int resourceId = 0;
  std::string resourceName;
  std::string requester;
  std::string requesterRole;
  std::string status = "pending";
  std::string justification;
  std::string ticketId;
  std::string createdAt;
  std::string reviewedAt;
  std::string reviewedBy;
};

struct UserBehaviorStats {
  std::string username;
  int totalSessions = 0;
  int64_t totalDurationMs = 0;
  int64_t totalInputEvents = 0;
  std::string updatedAt;
};

struct EphemeralCredentialLease {
  int id = 0;
  int resourceId = 0;
  std::string requester;
  std::string username;
  std::string status = "issued";
  std::string issuedAt;
  std::string expiresAt;
  std::string usedAt;
};

struct UserAccount {
  int id = 0;
  std::string username;
  std::string password;
  std::string role;
  std::string createdAt;
  std::string updatedAt;
  bool bootstrapPasswordChangeRequired = false;
  bool bootstrapMfaRequired = false;
  // 2FA / TOTP
  bool totpEnabled = false;
  std::string totpSecret;  // Base32-encoded secret
  int webauthnCredentialCount = 0;
  std::string preferredMfaMethod = "any";
  // Non-interactive account for automation: it never signs in, has no first-
  // login setup, and acts only through API tokens an administrator mints for
  // it.
  bool serviceAccount = false;
};

struct WebAuthnCredential {
  int id = 0;
  int userId = 0;
  std::string credentialId;
  std::string publicKeySpki;
  int signCount = 0;
  std::string label;
  std::string transportsCsv;
  std::string createdAt;
  std::string lastUsedAt;
};

struct AuthSession {
  int userId = 0;
  std::string user;
  std::string role;
  std::string token;
  std::string issuedAt;
  std::string expiresAt;
  // Agent deep-link tokens only: the session (opened through the access
  // policy) that the tunnels started with this token run under. 0 = none.
  int tunnelSessionId = 0;
  // First-login password rotation or MFA enrolment still outstanding: the
  // token may only reach the security-setup endpoints (see bootstrap gate).
  bool securitySetupPending = false;
  // Set when the request authenticated with a personal API token (see
  // api_tokens.h): the permissions it may exercise are narrowed to apiScopes.
  int apiTokenId = 0;
  std::vector<std::string> apiScopes;
  // Last MFA re-check completed for a device (#122), epoch seconds; 0 = none.
  int64_t deviceCheckEpoch = 0;
};

// A personal API token. Only its SHA-256 is stored; the clear value is shown
// once, when it is created.
struct ApiToken {
  int id = 0;
  int userId = 0;
  std::string owner;
  std::string name;
  std::string tokenPrefix;
  std::vector<std::string> scopes;
  std::vector<std::string> allowedCidrs;
  std::string createdAt;
  std::string expiresAt;
  std::string lastUsedAt;
  std::string lastUsedIp;
  std::string revokedAt;
};

struct AuditEvent {
  int id = 0;
  std::string type;
  std::string actor;
  std::string role;
  std::string createdAt;
  std::string payloadJson;
  bool payloadIsJson = false;
};

// A registered mobile device for push notifications (approvals/MFA) and, when a
// public key is provided, signed approvals. One user may register several.
struct UserDevice {
  int id = 0;
  int userId = 0;
  std::string platform;      // "ios" | "android"
  std::string label;         // user-friendly name ("Alice's iPhone")
  std::string pushProvider;  // "fcm" | "apns" | "unifiedpush" | "none"
  std::string pushToken;     // provider token, or UnifiedPush endpoint URL
  std::string
      publicKey;  // device public key (SPKI, base64url) for signed approvals
  std::string createdAt;
  std::string lastSeenAt;
};

// A browser trusted by its user (#122): registered after a completed MFA
// check, recognised by a long-lived HttpOnly cookie whose SHA-256 only is
// stored. Office resources open without friction only from one of these.
struct KnownDevice {
  int id = 0;
  int userId = 0;
  std::string label;  // browser / platform summary from the User-Agent
  std::string createdAt;
  std::string lastSeenAt;
  std::string lastIp;
  std::string revokedAt;
};

struct SessionEvent {
  int id = 0;
  std::string type;
  std::string createdAt;
  std::string payloadJson;
};

struct SessionRecording {
  int id = 0;
  int sessionId = 0;
  std::string filePath;
  std::string createdAt;
  std::string closedAt;
  int64_t durationMs = 0;
  size_t fileSize = 0;
};

struct SessionDnaEntry {
  int id = 0;
  int sessionId = 0;
  int auditEventId = 0;
  std::string eventType;
  std::string createdAt;
  std::string prevHash;
  std::string payloadHash;
  std::string chainHash;
};

struct HttpProxyResponse {
  int status_code = 0;
  std::string body;
  std::unordered_map<std::string, std::string> headers;
  std::vector<std::string> set_cookie_headers;
};

// What a server-side sign-in needs (#134): built by the Enterprise module
// from a resource and its vaulted credential, carried out by the core.
struct WebLoginPlan {
  std::string mode;  // "basic" | "form"
  std::string url;   // sign-in page path on the resource ("" = start page)
  std::string userSelector, passwordSelector, submitSelector;  // CSS
  std::string username, password;
};

class SessionRecorder;

#ifdef ENDORIUMFORT_SSH_ENABLED
#ifndef _WIN32
#include <libssh2.h>
namespace crow {
namespace websocket {
struct connection;
}
}  // namespace crow
struct SshConnection {
  int socket_fd = -1;
  // Browser terminal currently attached. Null while detached: the page was
  // reloaded or closed and the shell waits a grace period to be resumed.
  // Output produced meanwhile is kept (last 64 KB) and replayed on resume.
  std::mutex client_mutex;
  crow::websocket::connection *client = nullptr;
  std::string backlog;
  LIBSSH2_SESSION *session = nullptr;
  LIBSSH2_CHANNEL *channel = nullptr;
  std::thread reader;
  std::atomic<bool> running{false};
  // Opening through a relay (#160) runs in a worker thread: until it ends,
  // closing the browser leaves the cleanup to that worker.
  std::atomic<bool> connecting{false};
  std::mutex write_mutex;
  int session_id = 0;
  // Who opened this websocket (set when it is accepted).
  int auth_user_id = 0;
  std::string auth_user;
  std::string auth_role;
  bool command_guard_enabled = false;
  // Mirror of the line the remote's editor is holding. Typed input arrives one
  // keystroke per websocket event, so the guard has to reassemble the command
  // before it can judge it. Only tracked while the guard is on.
  std::string pending_command;
  // Session recording
  std::shared_ptr<SessionRecorder> recorder;

  // Whoever drops the last reference (the websocket, the resume grace timer
  // or the reader thread itself) releases the reader, the channel and the
  // socket: destroying a still-joinable std::thread aborts the process.
  SshConnection() = default;
  SshConnection(const SshConnection &) = delete;
  SshConnection &operator=(const SshConnection &) = delete;
  ~SshConnection();  // ssh.cc
};
#endif
#endif

// Tunnel state for agent WebSocket tunnels
struct TunnelState {
  int upstream_sock = -1;
  int resource_id = 0;
  int session_id = 0;  // the access session the tunnel runs under
  // Set for "postgres" resources: the database proxy (EE, pro/db_proxy.h)
  // speaks the protocol instead of relaying raw bytes. Opaque to the core.
  std::shared_ptr<void> db_proxy;
  std::string user;
  std::string token;
  std::atomic<bool> active{false};
  std::thread reader_thread;
};

struct VncConnection {
  int upstream_sock = -1;
  int session_id = 0;
  int resource_id = 0;
  std::string user;
  std::string role;
  std::atomic<bool> active{false};
  std::thread reader_thread;
};

struct RelayNode {
  std::string relayId;
  std::string label;
  std::string token;
  std::string certificateId;
  std::string sourceIp;
  std::string version;
  std::string capabilitiesCsv;
  std::string status = "offline";
  std::string enrolledAt;
  std::string certificateBoundAt;
  std::string lastSeenAt;
  std::string tokenExpiresAt;
  int managedResourceCount = 0;
};

struct ClusterPeerNode {
  std::string nodeId;
  std::string label;
  std::string endpoint;
  std::string version;
  std::string role = "follower";
  std::string status = "offline";
  std::string sourceIp;
  std::string lastSeenAt;
  int managedRelays = 0;
  int managedSessions = 0;
};

// Tunnel-agent inventory entry (populated from X-EndoriumFort-Agent-* headers
// seen on agent requests). Keyed by user@sourceIp.
struct AgentInfo {
  std::string agentKey;  // "user@sourceIp"
  std::string user;
  std::string os;
  std::string arch;
  std::string version;
  std::string sourceIp;
  std::string userAgent;
  std::string firstSeenAt;
  std::string lastSeenAt;
  int64_t lastSeenEpoch = 0;
  int64_t tunnelsRequested = 0;
};
