// ─── EndoriumFort — API routes: Resource CRUD (+ vault credential fields) ───
// Split out of the former routes.cc without any logic change; shared
// includes and cross-file helpers live in routes_internal.h.

#include "fileshare_target.h"
#include "jumphost.h"
#include "rdp_profile.h"
#include "routes_internal.h"
#include "web_dlp.h"

namespace {

// Jump host desktop (#86): `target` is the home page URL (the SSRF guard
// applies to its host, the port comes from it) and the allowlist must parse.
// Both are normalised in place. Returns the refusal, if any.
std::optional<std::string> check_jumphost(
    AppContext &ctx, std::string &target, int &port,
    std::optional<std::string> &allowlist) {
  const auto home = parse_jumphost_home(target);
  if (!home) return std::string("Invalid jump host home page URL");
  if (!ctx.is_safe_target(home->host, false))
    return std::string("Target address is not allowed for this protocol");
  target = home->url;
  port = home->port;
  if (allowlist) {
    if (allowlist->size() > 16384)
      return std::string("Jump host allowlist too long");
    std::string bad;
    const auto list = JumphostAllowlist::parse(*allowlist, bad);
    if (!list) return "Invalid jump host allowlist entry: " + bad;
    allowlist = list->canonical();
  }
  return std::nullopt;
}

bool can_access_any_resource(AppContext &ctx, const AuthSession &auth) {
  if (has_permission(ctx, auth, "resources.manage")) return true;
  if (has_permission(ctx, auth, "resources.read")) return true;
  return false;
}

// Workspace portal fields, all optional: absent ones keep their value on an
// update and their default on a creation.
struct WorkspaceFields {
  std::optional<bool> published;
  std::optional<std::string> group;
  std::optional<int> order;
  std::optional<std::string> accessProfile;  // "standard" | "office"
  std::optional<std::string> webAccessMode;  // "rbi" | "direct" (#132)
  std::optional<std::string> appSubdomain;   // one DNS label, "" = none
  // Server-side sign-in (#134): mode, sign-in page path, CSS selectors.
  std::optional<std::string> webLoginMode;
  std::optional<std::string> webLoginUrl;
  std::optional<std::string> webLoginUserSelector;
  std::optional<std::string> webLoginPasswordSelector;
  std::optional<std::string> webLoginSubmitSelector;
  std::optional<WebDlpPolicy> webDlp;    // direct access transfer rules (#135)
  std::optional<RdpProfile> rdpProfile;  // RemoteApp + redirections (#112)
};

// A CSS selector as typed by an administrator: short, printable, no markup.
bool valid_selector(const std::string &v) {
  if (v.size() > 200) return false;
  return std::none_of(v.begin(), v.end(), [](char c) {
    return static_cast<unsigned char>(c) < 0x20 || c == '<' || c == '`';
  });
}

// The sign-in page: a path on the resource's own host ("" = start page).
bool valid_login_path(const std::string &v) {
  if (v.empty()) return true;
  if (v.size() > 512 || v.front() != '/' || v.rfind("//", 0) == 0) return false;
  return std::none_of(v.begin(), v.end(), [](char c) {
    return static_cast<unsigned char>(c) <= 0x20 || c == '\\' || c == '"';
  });
}

// One DNS label: a-z, 0-9 and inner hyphens, at most 63 characters.
bool valid_dns_label(const std::string &label) {
  if (label.empty() || label.size() > 63 || label.front() == '-' ||
      label.back() == '-')
    return false;
  return std::all_of(label.begin(), label.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
  });
}

// Reads them from a request body; returns the reason when one is invalid.
std::optional<std::string> read_workspace_fields(const crow::json::rvalue &body,
                                                 WorkspaceFields &out) {
  try {
    if (body.has("workspacePublished"))
      out.published = body["workspacePublished"].b();
    if (body.has("workspaceGroup")) {
      std::string group = trim_copy(body["workspaceGroup"].s());
      if (group.size() > 64) return std::string("workspaceGroup is too long");
      out.group = group;
    }
    if (body.has("accessProfile")) {
      const std::string profile =
          to_lower(trim_copy(body["accessProfile"].s()));
      if (profile != "standard" && profile != "office")
        return std::string("accessProfile must be standard or office");
      out.accessProfile = profile;
    }
    if (body.has("webAccessMode")) {
      const std::string mode = to_lower(trim_copy(body["webAccessMode"].s()));
      if (mode != "rbi" && mode != "direct")
        return std::string("webAccessMode must be rbi or direct");
      out.webAccessMode = mode;
    }
    if (body.has("appSubdomain")) {
      const std::string sub = to_lower(trim_copy(body["appSubdomain"].s()));
      if (!sub.empty() && !valid_dns_label(sub))
        return std::string(
            "appSubdomain must be one DNS label (a-z, 0-9, hyphens)");
      out.appSubdomain = sub;
    }
    if (body.has("webLoginMode")) {
      const std::string mode = to_lower(trim_copy(body["webLoginMode"].s()));
      if (mode != "none" && mode != "basic" && mode != "form")
        return std::string("webLoginMode must be none, basic or form");
      out.webLoginMode = mode;
    }
    if (body.has("webLoginUrl")) {
      const std::string path = trim_copy(body["webLoginUrl"].s());
      if (!valid_login_path(path))
        return std::string(
            "webLoginUrl must be a path on the resource (starting with /)");
      out.webLoginUrl = path;
    }
    const std::pair<const char *, std::optional<std::string> *> selectors[] = {
        {"webLoginUserSelector", &out.webLoginUserSelector},
        {"webLoginPasswordSelector", &out.webLoginPasswordSelector},
        {"webLoginSubmitSelector", &out.webLoginSubmitSelector}};
    for (const auto &[key, slot] : selectors) {
      if (!body.has(key)) continue;
      const std::string v = trim_copy(body[key].s());
      if (!valid_selector(v))
        return std::string(key) + " is not a valid CSS selector";
      *slot = v;
    }
    if (body.has("rdpProfile")) {
      RdpProfile profile;
      std::string error;
      if (!rdp_profile::read(body["rdpProfile"], profile, error)) return error;
      out.rdpProfile = profile;
    }
    if (body.has("webDlp")) {
      WebDlpPolicy policy;
      std::string error;
      if (!web_dlp::read(body["webDlp"], policy, error)) return error;
      out.webDlp = policy;
    }
    if (body.has("workspaceOrder")) {
      const int64_t order = body["workspaceOrder"].i();
      if (order < -1000 || order > 1000)
        return std::string("workspaceOrder must be between -1000 and 1000");
      out.order = static_cast<int>(order);
    }
  } catch (const std::exception &) {
    return std::string("Invalid Workspace portal fields");
  }
  return std::nullopt;
}

void apply_workspace_fields(const WorkspaceFields &fields, Resource &r) {
  if (fields.published) r.workspacePublished = *fields.published;
  if (fields.group) r.workspaceGroup = *fields.group;
  if (fields.order) r.workspaceOrder = *fields.order;
  if (fields.accessProfile) r.accessProfile = *fields.accessProfile;
  if (fields.webAccessMode) r.webAccessMode = *fields.webAccessMode;
  if (fields.appSubdomain) r.appSubdomain = *fields.appSubdomain;
  if (fields.webLoginMode) r.webLoginMode = *fields.webLoginMode;
  if (fields.webLoginUrl) r.webLoginUrl = *fields.webLoginUrl;
  if (fields.webLoginUserSelector)
    r.webLoginUserSelector = *fields.webLoginUserSelector;
  if (fields.webLoginPasswordSelector)
    r.webLoginPasswordSelector = *fields.webLoginPasswordSelector;
  if (fields.webLoginSubmitSelector)
    r.webLoginSubmitSelector = *fields.webLoginSubmitSelector;
  if (fields.webDlp) r.webDlp = *fields.webDlp;
  if (fields.rdpProfile) r.rdpProfile = *fields.rdpProfile;
  // An office resource asks for nothing before it opens (office_hours.h).
  if (r.accessProfile == "office") {
    r.requireAccessJustification = false;
    r.requireDualApproval = false;
    r.adaptiveAccessPolicy = false;
  }
}

// Two applications cannot share a subdomain (#132). Called with
// ctx.resource_mutex held.
bool subdomain_taken(AppContext &ctx, const Resource &r) {
  if (r.appSubdomain.empty()) return false;
  for (const auto &entry : ctx.resources)
    if (entry.first != r.id && entry.second.appSubdomain == r.appSubdomain)
      return true;
  return false;
}

// A fileshare target is a drive label, or smb://host[:port]/share[/folder]
// to publish an existing file server; its host passes the same SSRF guard as
// any dialled target. Returns the reason when the target is refused.
std::optional<std::string> check_fileshare_target(AppContext &ctx,
                                                  const std::string &protocol,
                                                  const std::string &target) {
  if (protocol != "fileshare" || !is_smb_target(target)) return std::nullopt;
  const auto smb = parse_smb_target(target);
  if (!smb)
    return std::string(
        "Invalid file server address. Expected "
        "smb://host[:port]/share[/folder]");
  if (!ctx.is_safe_target(smb->host, false))
    return std::string("Target address is not allowed for this protocol");
  return std::nullopt;
}

bool is_valid_credential_source(const std::string &value) {
  return is_allowed_role(to_lower(value),
                         {"vaulted", "brokered", "ephemeral_account"});
}
}  // namespace

// ══════════════════════════════════════════════════════════════════════
//  Resources
// ══════════════════════════════════════════════════════════════════════

namespace {

crow::response handle_resource_create(AppContext &ctx,
                                      const crow::request &request) {
  auto auth = ctx.find_auth(request);
  if (!auth) return crow::response(401, "Unauthorized");
  if (!has_permission(ctx, *auth, "resources.manage"))
    return crow::response(403, "Forbidden");
  auto body = crow::json::load(request.body);
  if (!body || body.t() != crow::json::type::Object)
    return crow::response(400, "Invalid JSON body");
  if (!body.has("name") || !body.has("target") || !body.has("protocol"))
    return crow::response(400, "Missing name, target, or protocol");
  if (!json_fields_are_strings(
          body, {"name", "target", "protocol", "description", "imageUrl",
                 "imageData", "tagsCsv", "credentialSource", "httpUsername",
                 "httpPassword", "sshUsername", "sshPassword"}))
    return crow::response(400, "Invalid field type");

  std::string name = body["name"].s();
  std::string target = body["target"].s();
  std::string protocol = body["protocol"].s();
  int port = 22;
  if (body.has("port")) {
    if (body["port"].t() == crow::json::type::Number &&
        (body["port"].d() < 1 || body["port"].d() > 65535))
      return crow::response(400, "Invalid port");
    port = body["port"].i();
  }
  int tunnel_ticket_rate_limit_max_attempts = 0;
  if (body.has("tunnelTicketRateLimitMaxAttempts")) {
    tunnel_ticket_rate_limit_max_attempts =
        body["tunnelTicketRateLimitMaxAttempts"].i();
  }
  std::string description;
  if (body.has("description")) description = body["description"].s();
  std::string image_url;
  if (body.has("imageUrl")) image_url = body["imageUrl"].s();
  std::string image_data;
  if (body.has("imageData")) image_data = body["imageData"].s();
  std::string tags_csv;
  if (body.has("tagsCsv"))
    tags_csv = join_csv_compact(split_csv_compact(body["tagsCsv"].s()));
  std::string credential_source = "vaulted";
  if (body.has("credentialSource")) {
    credential_source = to_lower(body["credentialSource"].s());
  }
  std::string http_username;
  if (body.has("httpUsername")) http_username = body["httpUsername"].s();
  std::string http_password;
  if (body.has("httpPassword")) http_password = body["httpPassword"].s();
  std::string ssh_username;
  if (body.has("sshUsername")) ssh_username = body["sshUsername"].s();
  std::string ssh_password;
  if (body.has("sshPassword")) ssh_password = body["sshPassword"].s();
  if ((!ssh_password.empty() || !http_password.empty()) &&
      !crypto::vault_key_configured()) {
    return crow::response(400, crypto::kNoVaultKeyError);
  }
  std::string agent_protocol;
  if (body.has("agentProtocol"))
    agent_protocol = to_lower(body["agentProtocol"].s());
  std::optional<std::string> db_tls_mode;
  if (body.has("dbTlsMode")) db_tls_mode = to_lower(body["dbTlsMode"].s());
  std::optional<std::string> jumphost_allowlist;
  if (body.has("jumphostAllowlist"))
    jumphost_allowlist = std::string(body["jumphostAllowlist"].s());
  bool require_access_justification = false;
  if (body.has("requireAccessJustification")) {
    require_access_justification = body["requireAccessJustification"].b();
  }
  bool require_dual_approval = false;
  if (body.has("requireDualApproval")) {
    require_dual_approval = body["requireDualApproval"].b();
  }
  bool enable_command_guard = false;
  if (body.has("enableCommandGuard")) {
    enable_command_guard = body["enableCommandGuard"].b();
  }
  bool adaptive_access_policy = false;
  if (body.has("adaptiveAccessPolicy")) {
    adaptive_access_policy = body["adaptiveAccessPolicy"].b();
  }
  // File transfer: only touched when sent, so screens that do not know
  // the fields (bulk zone edits…) cannot switch it off by omission.
  const std::optional<bool> allow_file_download =
      body.has("allowFileDownload")
          ? std::optional<bool>(body["allowFileDownload"].b())
          : std::nullopt;
  const std::optional<bool> allow_file_upload =
      body.has("allowFileUpload")
          ? std::optional<bool>(body["allowFileUpload"].b())
          : std::nullopt;
  std::string risk_level = "low";
  if (body.has("riskLevel")) risk_level = to_lower(body["riskLevel"].s());
  if (!is_allowed_role(risk_level, {"low", "medium", "high", "critical"})) {
    return crow::response(400, "Invalid riskLevel");
  }
  if (!is_valid_credential_source(credential_source)) {
    return crow::response(400, "Invalid credentialSource");
  }

  if (name.empty() || target.empty() || protocol.empty())
    return crow::response(400, "Missing name, target, or protocol");
  if (port <= 0 || port > 65535) return crow::response(400, "Invalid port");
  if (tunnel_ticket_rate_limit_max_attempts < 0)
    return crow::response(400, "Invalid tunnelTicketRateLimitMaxAttempts");

  // Validate protocol whitelist
  if (!is_allowed_role(protocol, {"ssh", "rdp", "vnc", "http", "https", "agent",
                                  "k8s", "fileshare", "postgres", "jumphost"}))
    return crow::response(
        400,
        "Invalid protocol. Allowed: ssh, rdp, vnc, "
        "http, https, agent, k8s, fileshare, postgres, jumphost");

  // Agent resources carry a tunnelled protocol (injected into the agent
  // deep link). Only meaningful for protocol == "agent".
  if (protocol == "agent") {
    if (agent_protocol.empty()) agent_protocol = "tcp";
    if (!is_allowed_role(agent_protocol,
                         {"ssh", "rdp", "vnc", "http", "https", "tcp"}))
      return crow::response(400,
                            "Invalid agentProtocol. Allowed: ssh, rdp, "
                            "vnc, http, https, tcp");
  } else {
    agent_protocol.clear();
  }
  // Database resources: TLS towards the server, "prefer" by default
  // (libpq's default too). Meaningless for any other protocol.
  if (protocol == "postgres") {
    if (!db_tls_mode || db_tls_mode->empty()) db_tls_mode = "prefer";
    if (!is_allowed_role(*db_tls_mode,
                         {"disable", "prefer", "require", "verify-full"}))
      return crow::response(400,
                            "Invalid dbTlsMode. Allowed: disable, "
                            "prefer, require, verify-full");
  } else {
    db_tls_mode = std::string();
  }

  // Input length limits
  if (name.size() > 255 || target.size() > 255 || description.size() > 1024 ||
      tags_csv.size() > 512)
    return crow::response(400, "Field too long");

  // SSRF protection: allow loopback only for SSH resources. Kubernetes
  // resources are not dialled directly — kubectl connects using the
  // uploaded kubeconfig's server — so target is a display label here.
  // File share resources are served by the drive service: `target` is a
  // label, never dialled, and the port is meaningless.
  if (protocol == "fileshare") port = 443;
  if (protocol == "jumphost") {
    if (auto refused = check_jumphost(ctx, target, port, jumphost_allowlist))
      return crow::response(400, *refused);
  } else if (protocol != "k8s" && protocol != "fileshare" &&
             !ctx.is_safe_target(target, protocol == "ssh"))
    return crow::response(400,
                          "Target address is not allowed for this protocol");
  if (auto rejected = check_fileshare_target(ctx, protocol, target))
    return crow::response(400, *rejected);
  WorkspaceFields workspace_fields;
  if (auto invalid = read_workspace_fields(body, workspace_fields))
    return crow::response(400, *invalid);

  // Validate imageUrl scheme if provided
  if (!image_url.empty() && image_url.rfind("http", 0) != 0 &&
      image_url.rfind("/", 0) != 0)
    return crow::response(400,
                          "Invalid imageUrl: must be HTTP(S) or relative path");

  Resource resource;
  resource.id = ctx.next_resource_id.fetch_add(1);
  resource.name = name;
  resource.target = target;
  resource.protocol = protocol;
  resource.port = port;
  resource.tunnelTicketRateLimitMaxAttempts =
      tunnel_ticket_rate_limit_max_attempts;
  resource.description = description;
  resource.imageUrl = image_url;
  resource.imageData = image_data;
  resource.tagsCsv = tags_csv;
  resource.credentialSource = credential_source;
  resource.httpUsername = http_username;
  resource.httpPassword = http_password;
  resource.sshUsername = ssh_username;
  resource.sshPassword = ssh_password;
  resource.agentProtocol = agent_protocol;
  resource.dbTlsMode = db_tls_mode.value_or("");
  resource.jumphostAllowlist =
      protocol == "jumphost" ? jumphost_allowlist.value_or("") : std::string();
  resource.requireAccessJustification = require_access_justification;
  resource.requireDualApproval = require_dual_approval;
  resource.enableCommandGuard = enable_command_guard;
  resource.adaptiveAccessPolicy = adaptive_access_policy;
  resource.allowFileDownload = allow_file_download.value_or(false);
  resource.allowFileUpload = allow_file_upload.value_or(false);
  resource.riskLevel = risk_level;
  // Last: an office profile overrides the access rule flags above.
  apply_workspace_fields(workspace_fields, resource);
  resource.createdAt = now_utc();
  resource.updatedAt = resource.createdAt;

  {
    std::lock_guard<std::mutex> lock(ctx.resource_mutex);
    if (subdomain_taken(ctx, resource))
      return crow::response(409, "This subdomain is already used");
    ctx.resources.emplace(resource.id, resource);
  }
  if (!ctx.insert_resource(resource))
    return crow::response(500, "Failed to persist resource");

  AuditEvent event;
  event.id = ctx.next_audit_id.fetch_add(1);
  event.type = "resource.create";
  event.actor = auth->user;
  event.role = auth->role;
  event.createdAt = now_utc();
  event.payloadJson = build_resource_payload_json(resource);
  event.payloadIsJson = true;
  ctx.append_audit(event);

  crow::json::wvalue payload = resource_to_json(resource);
  return scim_json_response(payload);
}

}  // namespace

namespace {

crow::response handle_resource_update(AppContext &ctx,
                                      const crow::request &request,
                                      int resource_id) {
  auto auth = ctx.find_auth(request);
  if (!auth) return crow::response(401, "Unauthorized");
  if (!has_permission(ctx, *auth, "resources.manage"))
    return crow::response(403, "Forbidden");
  auto body = crow::json::load(request.body);
  if (!body || body.t() != crow::json::type::Object)
    return crow::response(400, "Invalid JSON body");
  if (!body.has("name") || !body.has("target") || !body.has("protocol"))
    return crow::response(400, "Missing name, target, or protocol");
  if (!json_fields_are_strings(
          body, {"name", "target", "protocol", "description", "imageUrl",
                 "imageData", "tagsCsv", "credentialSource", "httpUsername",
                 "httpPassword", "sshUsername", "sshPassword"}))
    return crow::response(400, "Invalid field type");

  std::string name = body["name"].s();
  std::string target = body["target"].s();
  std::string protocol = body["protocol"].s();
  int port = 22;
  if (body.has("port")) {
    if (body["port"].t() == crow::json::type::Number &&
        (body["port"].d() < 1 || body["port"].d() > 65535))
      return crow::response(400, "Invalid port");
    port = body["port"].i();
  }
  int tunnel_ticket_rate_limit_max_attempts = 0;
  if (body.has("tunnelTicketRateLimitMaxAttempts")) {
    tunnel_ticket_rate_limit_max_attempts =
        body["tunnelTicketRateLimitMaxAttempts"].i();
  }
  std::string description;
  if (body.has("description")) description = body["description"].s();
  std::string image_url;
  if (body.has("imageUrl")) image_url = body["imageUrl"].s();
  std::string image_data;
  if (body.has("imageData")) image_data = body["imageData"].s();
  std::string tags_csv;
  if (body.has("tagsCsv")) {
    tags_csv = join_csv_compact(split_csv_compact(body["tagsCsv"].s()));
  }
  std::string credential_source = "vaulted";
  if (body.has("credentialSource")) {
    credential_source = to_lower(body["credentialSource"].s());
  }
  std::string http_username;
  if (body.has("httpUsername")) http_username = body["httpUsername"].s();
  std::string http_password;
  if (body.has("httpPassword")) http_password = body["httpPassword"].s();
  std::string ssh_username;
  if (body.has("sshUsername")) ssh_username = body["sshUsername"].s();
  std::string ssh_password;
  if (body.has("sshPassword")) ssh_password = body["sshPassword"].s();
  if ((!ssh_password.empty() || !http_password.empty()) &&
      !crypto::vault_key_configured()) {
    return crow::response(400, crypto::kNoVaultKeyError);
  }
  std::string agent_protocol;
  if (body.has("agentProtocol"))
    agent_protocol = to_lower(body["agentProtocol"].s());
  std::optional<std::string> db_tls_mode;
  if (body.has("dbTlsMode")) db_tls_mode = to_lower(body["dbTlsMode"].s());
  std::optional<std::string> jumphost_allowlist;
  if (body.has("jumphostAllowlist"))
    jumphost_allowlist = std::string(body["jumphostAllowlist"].s());
  bool require_access_justification = false;
  if (body.has("requireAccessJustification")) {
    require_access_justification = body["requireAccessJustification"].b();
  }
  bool require_dual_approval = false;
  if (body.has("requireDualApproval")) {
    require_dual_approval = body["requireDualApproval"].b();
  }
  bool enable_command_guard = false;
  if (body.has("enableCommandGuard")) {
    enable_command_guard = body["enableCommandGuard"].b();
  }
  bool adaptive_access_policy = false;
  if (body.has("adaptiveAccessPolicy")) {
    adaptive_access_policy = body["adaptiveAccessPolicy"].b();
  }
  // File transfer: only touched when sent, so screens that do not know
  // the fields (bulk zone edits…) cannot switch it off by omission.
  const std::optional<bool> allow_file_download =
      body.has("allowFileDownload")
          ? std::optional<bool>(body["allowFileDownload"].b())
          : std::nullopt;
  const std::optional<bool> allow_file_upload =
      body.has("allowFileUpload")
          ? std::optional<bool>(body["allowFileUpload"].b())
          : std::nullopt;
  std::string risk_level = "low";
  if (body.has("riskLevel")) risk_level = to_lower(body["riskLevel"].s());
  if (!is_allowed_role(risk_level, {"low", "medium", "high", "critical"})) {
    return crow::response(400, "Invalid riskLevel");
  }
  if (!is_valid_credential_source(credential_source)) {
    return crow::response(400, "Invalid credentialSource");
  }

  if (name.empty() || target.empty() || protocol.empty())
    return crow::response(400, "Missing name, target, or protocol");
  if (port <= 0 || port > 65535) return crow::response(400, "Invalid port");
  if (tunnel_ticket_rate_limit_max_attempts < 0)
    return crow::response(400, "Invalid tunnelTicketRateLimitMaxAttempts");

  // Validate protocol whitelist
  if (!is_allowed_role(protocol, {"ssh", "rdp", "vnc", "http", "https", "agent",
                                  "k8s", "fileshare", "postgres", "jumphost"}))
    return crow::response(400, "Invalid protocol");

  // Agent resources carry a tunnelled protocol (see create handler).
  if (protocol == "agent") {
    if (agent_protocol.empty()) agent_protocol = "tcp";
    if (!is_allowed_role(agent_protocol,
                         {"ssh", "rdp", "vnc", "http", "https", "tcp"}))
      return crow::response(400,
                            "Invalid agentProtocol. Allowed: ssh, rdp, "
                            "vnc, http, https, tcp");
  } else {
    agent_protocol.clear();
  }
  if (db_tls_mode && protocol == "postgres" &&
      !is_allowed_role(*db_tls_mode,
                       {"disable", "prefer", "require", "verify-full"}))
    return crow::response(400,
                          "Invalid dbTlsMode. Allowed: disable, prefer, "
                          "require, verify-full");

  // Input length limits
  if (name.size() > 255 || target.size() > 255 || description.size() > 1024 ||
      tags_csv.size() > 512)
    return crow::response(400, "Field too long");

  // SSRF protection: allow loopback only for SSH resources. Kubernetes
  // resources connect via the uploaded kubeconfig, not `target`.
  // File share: `target` is a label (see create handler).
  if (protocol == "fileshare") port = 443;
  if (protocol == "jumphost") {
    if (auto refused = check_jumphost(ctx, target, port, jumphost_allowlist))
      return crow::response(400, *refused);
  } else if (protocol != "k8s" && protocol != "fileshare" &&
             !ctx.is_safe_target(target, protocol == "ssh"))
    return crow::response(400,
                          "Target address is not allowed for this protocol");
  if (auto rejected = check_fileshare_target(ctx, protocol, target))
    return crow::response(400, *rejected);
  WorkspaceFields workspace_fields;
  if (auto invalid = read_workspace_fields(body, workspace_fields))
    return crow::response(400, *invalid);

  Resource resource;
  {
    std::lock_guard<std::mutex> lock(ctx.resource_mutex);
    auto it = ctx.resources.find(resource_id);
    if (it == ctx.resources.end())
      return crow::response(404, "Resource not found");
    resource = it->second;
    resource.name = name;
    resource.target = target;
    resource.protocol = protocol;
    resource.port = port;
    resource.tunnelTicketRateLimitMaxAttempts =
        tunnel_ticket_rate_limit_max_attempts;
    resource.description = description;
    resource.imageUrl = image_url;
    resource.imageData = image_data;
    resource.tagsCsv = tags_csv;
    resource.credentialSource = credential_source;
    resource.httpUsername = http_username;
    // The HTTP password is never sent back to clients: keep the stored
    // one unless a new one is given, and drop it when the HTTP account is
    // removed.
    if (http_username.empty()) {
      resource.httpPassword.clear();
    } else if (!http_password.empty()) {
      resource.httpPassword = http_password;
    }
    resource.sshUsername = ssh_username;
    // Only update sshPassword if provided (non-empty)
    if (!ssh_password.empty()) resource.sshPassword = ssh_password;
    resource.agentProtocol = agent_protocol;
    // Kept when the request omits it; defaulted when a resource
    // becomes a database; cleared when it stops being one.
    if (protocol != "postgres")
      resource.dbTlsMode.clear();
    else if (db_tls_mode)
      resource.dbTlsMode = *db_tls_mode;
    if (protocol == "postgres" && resource.dbTlsMode.empty())
      resource.dbTlsMode = "prefer";
    // Same for the jump host allowlist: kept when omitted.
    if (protocol != "jumphost")
      resource.jumphostAllowlist.clear();
    else if (jumphost_allowlist)
      resource.jumphostAllowlist = *jumphost_allowlist;
    resource.requireAccessJustification = require_access_justification;
    resource.requireDualApproval = require_dual_approval;
    resource.enableCommandGuard = enable_command_guard;
    resource.adaptiveAccessPolicy = adaptive_access_policy;
    if (allow_file_download) resource.allowFileDownload = *allow_file_download;
    if (allow_file_upload) resource.allowFileUpload = *allow_file_upload;
    resource.riskLevel = risk_level;
    apply_workspace_fields(workspace_fields, resource);
    if (subdomain_taken(ctx, resource))
      return crow::response(409, "This subdomain is already used");
    resource.updatedAt = now_utc();
    it->second = resource;
  }
  if (!ctx.update_resource_db(resource))
    return crow::response(500, "Failed to persist resource");

  AuditEvent event;
  event.id = ctx.next_audit_id.fetch_add(1);
  event.type = "resource.update";
  event.actor = auth->user;
  event.role = auth->role;
  event.createdAt = now_utc();
  event.payloadJson = build_resource_payload_json(resource);
  event.payloadIsJson = true;
  ctx.append_audit(event);

  crow::json::wvalue payload = resource_to_json(resource);
  return crow::response{payload};
}

}  // namespace

void register_resource_routes(CrowApp &app, AppContext &ctx) {
  // GET /api/resources
  CROW_ROUTE(app, "/api/resources")
      .methods(crow::HTTPMethod::Get)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!can_access_any_resource(ctx, *auth))
          return crow::response(403, "Forbidden");

        std::vector<int> allowed_resource_ids;
        if (has_permission(ctx, *auth, "resources.manage")) {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          for (const auto &entry : ctx.resources)
            allowed_resource_ids.push_back(entry.first);
        } else {
          allowed_resource_ids = ctx.get_resource_permissions(auth->userId);
        }

        std::vector<Resource> snapshot;
        {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          for (int rid : allowed_resource_ids) {
            auto it = ctx.resources.find(rid);
            if (it != ctx.resources.end()) snapshot.push_back(it->second);
          }
        }
        std::sort(
            snapshot.begin(), snapshot.end(),
            [](const Resource &a, const Resource &b) { return a.id < b.id; });
        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["items"] = crow::json::wvalue::list();
        for (size_t i = 0; i < snapshot.size(); ++i)
          payload["items"][static_cast<int>(i)] = resource_to_json(snapshot[i]);
        return scim_json_response(payload);
      });

  // POST /api/resources
  CROW_ROUTE(app, "/api/resources")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        return handle_resource_create(ctx, request);
      });

  // GET /api/resources/<int>/assignees — users granted this resource
  // directly, so a resource can be given to several users at once from its
  // own screen (grants go through POST/DELETE /api/users/<id>/resources/<id>).
  CROW_ROUTE(app, "/api/resources/<int>/assignees")
      .methods(crow::HTTPMethod::Get)(
          [&ctx](const crow::request &request, int resource_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "resources.assign"))
              return crow::response(403, "Forbidden");
            {
              std::lock_guard<std::mutex> lock(ctx.resource_mutex);
              if (!ctx.resources.count(resource_id))
                return crow::response(404, "Resource not found");
            }
            const auto ids = ctx.get_resource_assignees(resource_id);
            crow::json::wvalue payload;
            payload["status"] = "ok";
            payload["resourceId"] = resource_id;
            payload["userIds"] = crow::json::wvalue::list();
            for (size_t i = 0; i < ids.size(); ++i)
              payload["userIds"][static_cast<int>(i)] = ids[i];
            return crow::response{payload};
          });

  // PUT /api/resources/<int>
  CROW_ROUTE(app, "/api/resources/<int>")
      .methods(crow::HTTPMethod::Put)(
          [&ctx](const crow::request &request, int resource_id) {
            return handle_resource_update(ctx, request, resource_id);
          });

  // DELETE /api/resources/<int>
  CROW_ROUTE(app, "/api/resources/<int>")
      .methods(crow::HTTPMethod::Delete)(
          [&ctx](const crow::request &request, int resource_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "resources.manage"))
              return crow::response(403, "Forbidden");

            Resource resource;
            {
              std::lock_guard<std::mutex> lock(ctx.resource_mutex);
              auto it = ctx.resources.find(resource_id);
              if (it == ctx.resources.end())
                return crow::response(404, "Resource not found");
              resource = it->second;
              ctx.resources.erase(it);
            }
            if (!ctx.delete_resource_db(resource_id))
              return crow::response(500, "Failed to delete resource");

            AuditEvent event;
            event.id = ctx.next_audit_id.fetch_add(1);
            event.type = "resource.delete";
            event.actor = auth->user;
            event.role = auth->role;
            event.createdAt = now_utc();
            event.payloadJson = build_resource_payload_json(resource);
            event.payloadIsJson = true;
            ctx.append_audit(event);

            // A drive's files live in the file share service: drop them too.
            if (to_lower(resource.protocol) == "fileshare")
              fileshare_purge_space(ctx, resource_id, auth->user, auth->role);

            crow::json::wvalue payload;
            payload["status"] = "deleted";
            payload["id"] = resource_id;
            return crow::response{payload};
          });

  // GET /api/access-policies
}
