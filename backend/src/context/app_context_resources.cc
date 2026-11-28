// ─── EndoriumFort — AppContext: resource CRUD ───
// Split out of the former app_context.cc without any logic change; the
// shared include set lives in context_internal.h.

#include "context_internal.h"
#include "rdp_profile.h"
#include "web_dlp.h"

// ── Resource CRUD ───────────────────────────────────────────────────────

namespace {

// Server-side sign-in settings (#134), one JSON column: {"mode","url",
// "user","password","submit"} (CSS selectors; no credential in here).
std::string web_login_json(const Resource &r) {
  if (r.webLoginMode != "basic" && r.webLoginMode != "form") return {};
  return "{\"mode\":\"" + json_escape(r.webLoginMode) + "\",\"url\":\"" +
         json_escape(r.webLoginUrl) + "\",\"user\":\"" +
         json_escape(r.webLoginUserSelector) + "\",\"password\":\"" +
         json_escape(r.webLoginPasswordSelector) + "\",\"submit\":\"" +
         json_escape(r.webLoginSubmitSelector) + "\"}";
}

void read_web_login(const std::string &raw, Resource &r) {
  auto j = crow::json::load(raw);
  if (!j || j.t() != crow::json::type::Object) return;
  auto get = [&](const char *k) {
    return j.has(k) && j[k].t() == crow::json::type::String
               ? std::string(j[k].s())
               : std::string();
  };
  const std::string mode = get("mode");
  if (mode != "basic" && mode != "form") return;
  r.webLoginMode = mode;
  r.webLoginUrl = get("url");
  r.webLoginUserSelector = get("user");
  r.webLoginPasswordSelector = get("password");
  r.webLoginSubmitSelector = get("submit");
}

}  // namespace

void AppContext::load_resources_from_db() {
  if (!sqlite.is_open()) return;
  std::lock_guard<std::mutex> db_lock(sqlite.mutex);
  const char *sql =
      "SELECT id, name, target, protocol, port, description, image_url, "
      "image_data, tags_csv, credential_source, http_username, http_password, "
      "created_at, updated_at, ssh_username, ssh_password, "
      "require_access_justification, require_dual_approval, "
      "enable_command_guard, adaptive_access_policy, risk_level, "
      "tunnel_ticket_rate_limit_max_attempts, agent_protocol, "
      "allow_file_download, allow_file_upload, db_tls_mode, "
      "workspace_published, workspace_group, workspace_order, access_profile, "
      "web_access_mode, app_subdomain, web_login, web_dlp, rdp_profile, "
      "jumphost_allowlist FROM resources";
  auto stmt = sqlite.prepare(sql);
  if (!stmt) {
    std::cerr << "SQLite resource select failed: " << sqlite.last_error()
              << '\n';
    return;
  }
  int max_id = 0;
  {
    std::lock_guard<std::mutex> lock(resource_mutex);
    while (stmt.step()) {
      Resource r;
      r.id = stmt.column_int(0);
      r.name = stmt.column_text(1);
      r.target = stmt.column_text(2);
      r.protocol = stmt.column_text(3);
      r.port = stmt.column_int(4);
      if (r.port <= 0) r.port = 22;
      stmt.column_text_into(5, r.description);
      stmt.column_text_into(6, r.imageUrl);
      stmt.column_text_into(7, r.imageData);
      stmt.column_text_into(8, r.tagsCsv);
      stmt.column_text_into(9, r.credentialSource);
      if (r.credentialSource.empty()) r.credentialSource = "vaulted";
      stmt.column_text_into(10, r.httpUsername);
      if (!stmt.column_is_null(11)) {
        r.httpPassword = crypto::aes256_decrypt(stmt.column_text(11));
      }
      r.createdAt = stmt.column_text(12);
      r.updatedAt = stmt.column_text(13);
      stmt.column_text_into(14, r.sshUsername);
      if (!stmt.column_is_null(15)) {
        r.sshPassword = crypto::aes256_decrypt(stmt.column_text(15));
      }
      r.requireAccessJustification = stmt.column_int(16) != 0;
      r.requireDualApproval = stmt.column_int(17) != 0;
      r.enableCommandGuard = stmt.column_int(18) != 0;
      r.adaptiveAccessPolicy = stmt.column_int(19) != 0;
      stmt.column_text_into(20, r.riskLevel);
      if (r.riskLevel.empty()) r.riskLevel = "low";
      r.tunnelTicketRateLimitMaxAttempts = stmt.column_int(21);
      if (r.tunnelTicketRateLimitMaxAttempts < 0) {
        r.tunnelTicketRateLimitMaxAttempts = 0;
      }
      stmt.column_text_into(22, r.agentProtocol);
      r.allowFileDownload = stmt.column_int(23) != 0;
      r.allowFileUpload = stmt.column_int(24) != 0;
      stmt.column_text_into(25, r.dbTlsMode);
      r.workspacePublished = stmt.column_int(26) != 0;
      stmt.column_text_into(27, r.workspaceGroup);
      r.workspaceOrder = stmt.column_int(28);
      stmt.column_text_into(29, r.accessProfile);
      if (r.accessProfile != "office") r.accessProfile = "standard";
      stmt.column_text_into(30, r.webAccessMode);
      if (r.webAccessMode != "direct") r.webAccessMode = "rbi";
      stmt.column_text_into(31, r.appSubdomain);
      read_web_login(stmt.column_text(32), r);
      r.webDlp = web_dlp::from_json(stmt.column_text(33));
      r.rdpProfile = rdp_profile::from_json(stmt.column_text(34));
      stmt.column_text_into(35, r.jumphostAllowlist);
      resources[r.id] = r;
      if (r.id > max_id) max_id = r.id;
    }
  }
  if (max_id > 0) next_resource_id.store(max_id + 1);
}

bool AppContext::insert_resource(const Resource &r) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "INSERT INTO resources (id, name, target, protocol, port, description, "
      "image_url, image_data, tags_csv, credential_source, http_username, "
      "http_password, created_at, updated_at, ssh_username, ssh_password, "
      "require_access_justification, require_dual_approval, "
      "enable_command_guard, adaptive_access_policy, risk_level, "
      "tunnel_ticket_rate_limit_max_attempts, agent_protocol, "
      "allow_file_download, allow_file_upload, db_tls_mode, "
      "workspace_published, workspace_group, workspace_order, access_profile, "
      "web_access_mode, app_subdomain, web_login, web_dlp, rdp_profile, "
      "jumphost_allowlist) "
      "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, "
      "?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, "
      "?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36)");
  if (!stmt) {
    std::cerr << "SQLite resource insert failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_int(1, r.id);
  stmt.bind_text(2, r.name);
  stmt.bind_text(3, r.target);
  stmt.bind_text(4, r.protocol);
  stmt.bind_int(5, r.port);
  stmt.bind_text_or_null(6, r.description);
  stmt.bind_text_or_null(7, r.imageUrl);
  stmt.bind_text_or_null(8, r.imageData);
  stmt.bind_text_or_null(9, r.tagsCsv);
  stmt.bind_text(10, r.credentialSource);
  stmt.bind_text_or_null(11, r.httpUsername);
  // Secrets are encrypted before they ever reach the database.
  stmt.bind_text_or_null(12, r.httpPassword.empty()
                                 ? std::string()
                                 : crypto::seal_secret(r.httpPassword));
  stmt.bind_text(13, r.createdAt);
  stmt.bind_text(14, r.updatedAt);
  stmt.bind_text_or_null(15, r.sshUsername);
  stmt.bind_text_or_null(16, r.sshPassword.empty()
                                 ? std::string()
                                 : crypto::seal_secret(r.sshPassword));
  stmt.bind_int(17, r.requireAccessJustification ? 1 : 0);
  stmt.bind_int(18, r.requireDualApproval ? 1 : 0);
  stmt.bind_int(19, r.enableCommandGuard ? 1 : 0);
  stmt.bind_int(20, r.adaptiveAccessPolicy ? 1 : 0);
  stmt.bind_text(21, r.riskLevel);
  stmt.bind_int(22, std::max(0, r.tunnelTicketRateLimitMaxAttempts));
  stmt.bind_text_or_null(23, r.agentProtocol);
  stmt.bind_int(24, r.allowFileDownload ? 1 : 0);
  stmt.bind_int(25, r.allowFileUpload ? 1 : 0);
  stmt.bind_text_or_null(26, r.dbTlsMode);
  stmt.bind_int(27, r.workspacePublished ? 1 : 0);
  stmt.bind_text_or_null(28, r.workspaceGroup);
  stmt.bind_int(29, r.workspaceOrder);
  stmt.bind_text(30, r.accessProfile);
  stmt.bind_text(31, r.webAccessMode);
  stmt.bind_text_or_null(32, r.appSubdomain);
  stmt.bind_text_or_null(33, web_login_json(r));
  stmt.bind_text_or_null(
      34, r.webDlp.empty() ? std::string() : web_dlp::to_json(r.webDlp));
  stmt.bind_text_or_null(
      35, r.rdpProfile.set ? rdp_profile_json(r.rdpProfile) : std::string());
  stmt.bind_text_or_null(36, r.jumphostAllowlist);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite resource insert failed: " << sqlite.last_error()
              << '\n';
  return ok;
}

bool AppContext::update_resource_db(const Resource &r) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "UPDATE resources SET name=?1, target=?2, protocol=?3, port=?4, "
      "description=?5, image_url=?6, image_data=?7, tags_csv=?8, "
      "credential_source=?9, http_username=?10, http_password=?11, "
      "updated_at=?12, ssh_username=?13, ssh_password=?14, "
      "require_access_justification=?15, require_dual_approval=?16, "
      "enable_command_guard=?17, adaptive_access_policy=?18, risk_level=?19, "
      "tunnel_ticket_rate_limit_max_attempts=?20, agent_protocol=?21, "
      "allow_file_download=?23, allow_file_upload=?24, db_tls_mode=?25, "
      "workspace_published=?26, workspace_group=?27, workspace_order=?28, "
      "access_profile=?29, web_access_mode=?30, app_subdomain=?31, "
      "web_login=?32, web_dlp=?33, rdp_profile=?34, jumphost_allowlist=?35 "
      "WHERE id=?22");
  if (!stmt) {
    std::cerr << "SQLite resource update failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_text(1, r.name);
  stmt.bind_text(2, r.target);
  stmt.bind_text(3, r.protocol);
  stmt.bind_int(4, r.port);
  stmt.bind_text_or_null(5, r.description);
  stmt.bind_text_or_null(6, r.imageUrl);
  stmt.bind_text_or_null(7, r.imageData);
  stmt.bind_text_or_null(8, r.tagsCsv);
  stmt.bind_text(9, r.credentialSource);
  stmt.bind_text_or_null(10, r.httpUsername);
  stmt.bind_text_or_null(11, r.httpPassword.empty()
                                 ? std::string()
                                 : crypto::seal_secret(r.httpPassword));
  stmt.bind_text(12, r.updatedAt);
  stmt.bind_text_or_null(13, r.sshUsername);
  stmt.bind_text_or_null(14, r.sshPassword.empty()
                                 ? std::string()
                                 : crypto::seal_secret(r.sshPassword));
  stmt.bind_int(15, r.requireAccessJustification ? 1 : 0);
  stmt.bind_int(16, r.requireDualApproval ? 1 : 0);
  stmt.bind_int(17, r.enableCommandGuard ? 1 : 0);
  stmt.bind_int(18, r.adaptiveAccessPolicy ? 1 : 0);
  stmt.bind_text(19, r.riskLevel);
  stmt.bind_int(20, std::max(0, r.tunnelTicketRateLimitMaxAttempts));
  stmt.bind_text_or_null(21, r.agentProtocol);
  stmt.bind_int(22, r.id);
  stmt.bind_int(23, r.allowFileDownload ? 1 : 0);
  stmt.bind_int(24, r.allowFileUpload ? 1 : 0);
  stmt.bind_text_or_null(25, r.dbTlsMode);
  stmt.bind_int(26, r.workspacePublished ? 1 : 0);
  stmt.bind_text_or_null(27, r.workspaceGroup);
  stmt.bind_int(28, r.workspaceOrder);
  stmt.bind_text(29, r.accessProfile);
  stmt.bind_text(30, r.webAccessMode);
  stmt.bind_text_or_null(31, r.appSubdomain);
  stmt.bind_text_or_null(32, web_login_json(r));
  stmt.bind_text_or_null(
      33, r.webDlp.empty() ? std::string() : web_dlp::to_json(r.webDlp));
  stmt.bind_text_or_null(
      34, r.rdpProfile.set ? rdp_profile_json(r.rdpProfile) : std::string());
  stmt.bind_text_or_null(35, r.jumphostAllowlist);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite resource update failed: " << sqlite.last_error()
              << '\n';
  return ok;
}

bool AppContext::delete_resource_db(int resource_id) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  // SQLite does not enforce the declared foreign keys: drop the grants by hand,
  // or they would apply to the next resource handed this id (ids restart at
  // MAX(id)+1 after a restart).
  auto grants = sqlite.prepare(
      "DELETE FROM user_resource_permissions WHERE resource_id = ?1");
  if (grants) {
    grants.bind_int(1, resource_id);
    grants.execute();
  }
  auto stmt = sqlite.prepare("DELETE FROM resources WHERE id = ?1");
  if (!stmt) {
    std::cerr << "SQLite resource delete failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_int(1, resource_id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite resource delete failed: " << sqlite.last_error()
              << '\n';
  return ok;
}
