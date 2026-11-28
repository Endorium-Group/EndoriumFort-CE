// ─── EndoriumFort — AppContext: shutdown hooks, database initialisation and
// default admin seeding ─── Split out of the former app_context.cc without any
// logic change; the shared include set lives in context_internal.h.

#include "context_internal.h"

// ── Graceful shutdown hooks ───────────────────────────────────────────────

void AppContext::register_shutdown_hook(std::function<void()> fn) {
  if (!fn) return;
  std::lock_guard<std::mutex> lock(shutdown_hooks_mutex);
  shutdown_hooks.push_back(std::move(fn));
}

void AppContext::run_shutdown_hooks() {
  std::vector<std::function<void()>> hooks;
  {
    std::lock_guard<std::mutex> lock(shutdown_hooks_mutex);
    hooks.swap(shutdown_hooks);
  }
  // Run in reverse registration order (teardown mirrors setup).
  for (auto it = hooks.rbegin(); it != hooks.rend(); ++it) {
    try {
      (*it)();
    } catch (...) {
      // Never let a teardown failure crash the shutdown path.
    }
  }
}

// ── Database initialization ─────────────────────────────────────────────

void AppContext::init_database(const std::string &path) {
  std::string err;
  // ENDORIUMFORT_DB_DSN selects the store: a "postgresql://" URI uses the
  // PostgreSQL backend (production, lets several nodes share one database),
  // anything else is a SQLite file path. Defaults to `path` (the embedded file)
  // so an existing single-node install keeps working untouched.
  const char *dsn_env = std::getenv("ENDORIUMFORT_DB_DSN");
  const std::string dsn = (dsn_env && *dsn_env) ? std::string(dsn_env) : path;
  if (!sqlite.open(dsn, err)) {
    // Fail closed. A bastion with no database has no users, no resource
    // permissions and no audit trail; carrying on would be far worse than not
    // starting. Container restart policies retry this, which is also how a
    // PostgreSQL server that is not up yet resolves itself.
    std::cerr << "FATAL: database open failed: " << err << '\n';
    std::exit(1);
  }
  std::cerr << "[config] database backend="
            << (sqlite.backend() == db::Backend::Postgres ? "postgresql"
                                                          : "sqlite")
            << '\n';

  // License runtime state: clock watermark (anti-rollback) + CRL sequence.
  const std::string license_state_schema =
      "CREATE TABLE IF NOT EXISTS license_state ("
      "k TEXT PRIMARY KEY,"
      "v INTEGER NOT NULL"
      ");";
  if (!sqlite.exec(license_state_schema, err))
    std::cerr << "SQLite license_state schema failed: " << err << '\n';

  // Automation scheduler (premium): recurring/one-shot background jobs.
  // The table lives in the core schema so the DB is edition-agnostic, but the
  // engine that runs the jobs is compiled only in the Enterprise build (pro/).
  const std::string scheduled_jobs_schema =
      "CREATE TABLE IF NOT EXISTS scheduled_jobs ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "name TEXT NOT NULL UNIQUE,"
      "kind TEXT NOT NULL,"
      "feature TEXT NOT NULL DEFAULT 'automation.scheduler',"
      "interval_seconds INTEGER NOT NULL DEFAULT 0,"
      "enabled INTEGER NOT NULL DEFAULT 1,"
      "next_run_epoch INTEGER NOT NULL DEFAULT 0,"
      "last_run_epoch INTEGER NOT NULL DEFAULT 0,"
      "last_status TEXT NOT NULL DEFAULT '',"
      "last_detail TEXT NOT NULL DEFAULT '',"
      "run_count INTEGER NOT NULL DEFAULT 0,"
      "fail_count INTEGER NOT NULL DEFAULT 0,"
      "payload_json TEXT NOT NULL DEFAULT '',"
      "created_at TEXT NOT NULL DEFAULT ''"
      ");";
  if (!sqlite.exec(scheduled_jobs_schema, err))
    std::cerr << "SQLite scheduled_jobs schema failed: " << err << '\n';

  const std::string session_schema =
      "CREATE TABLE IF NOT EXISTS sessions ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "resource_id INTEGER DEFAULT 0,"
      "access_grant_id INTEGER DEFAULT 0,"
      "target TEXT NOT NULL,"
      "\"user\" TEXT NOT NULL,"  // quoted: reserved word in PostgreSQL
      "protocol TEXT NOT NULL,"
      "port INTEGER NOT NULL DEFAULT 22,"
      "status TEXT NOT NULL,"
      "mission_ref TEXT,"
      "credential_source TEXT DEFAULT 'vaulted',"
      "max_duration_seconds INTEGER DEFAULT 0,"
      "created_at TEXT NOT NULL,"
      "terminated_at TEXT"
      ");";
  if (!sqlite.exec(session_schema, err))
    std::cerr << "SQLite schema failed: " << err << '\n';
  sqlite.exec("ALTER TABLE sessions ADD COLUMN port INTEGER DEFAULT 22;", err);
  sqlite.exec("ALTER TABLE sessions ADD COLUMN resource_id INTEGER DEFAULT 0;",
              err);
  sqlite.exec(
      "ALTER TABLE sessions ADD COLUMN access_grant_id INTEGER DEFAULT 0;",
      err);
  sqlite.exec("ALTER TABLE sessions ADD COLUMN mission_ref TEXT;", err);
  sqlite.exec(
      "ALTER TABLE sessions ADD COLUMN credential_source TEXT DEFAULT "
      "'vaulted';",
      err);
  sqlite.exec(
      "ALTER TABLE sessions ADD COLUMN max_duration_seconds INTEGER DEFAULT 0;",
      err);

  const std::string resource_schema =
      "CREATE TABLE IF NOT EXISTS resources ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "name TEXT NOT NULL,"
      "target TEXT NOT NULL,"
      "protocol TEXT NOT NULL,"
      "port INTEGER NOT NULL DEFAULT 22,"
      "description TEXT,"
      "image_url TEXT,"
      "image_data TEXT,"
      "created_at TEXT NOT NULL,"
      "updated_at TEXT NOT NULL"
      ");";
  if (!sqlite.exec(resource_schema, err))
    std::cerr << "SQLite resource schema failed: " << err << '\n';
  sqlite.exec("ALTER TABLE resources ADD COLUMN image_url TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN image_data TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN http_username TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN http_password TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN ssh_username TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN ssh_password TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN agent_protocol TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN db_tls_mode TEXT;", err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN workspace_published INTEGER DEFAULT 0;",
      err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN workspace_group TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN access_profile TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN web_access_mode TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN app_subdomain TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN web_login TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN web_dlp TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN rdp_profile TEXT;", err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN jumphost_allowlist TEXT;", err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN workspace_order INTEGER DEFAULT 0;",
      err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN require_access_justification INTEGER "
      "DEFAULT 0;",
      err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN require_dual_approval INTEGER DEFAULT "
      "0;",
      err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN enable_command_guard INTEGER DEFAULT "
      "0;",
      err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN adaptive_access_policy INTEGER DEFAULT "
      "0;",
      err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN allow_file_download INTEGER DEFAULT 0;",
      err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN allow_file_upload INTEGER DEFAULT 0;",
      err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN risk_level TEXT DEFAULT 'low';",
              err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN tunnel_ticket_rate_limit_max_attempts "
      "INTEGER DEFAULT 0;",
      err);
  sqlite.exec("ALTER TABLE resources ADD COLUMN tags_csv TEXT;", err);
  sqlite.exec(
      "ALTER TABLE resources ADD COLUMN credential_source TEXT DEFAULT "
      "'vaulted';",
      err);

  const std::string user_schema =
      "CREATE TABLE IF NOT EXISTS users ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "username TEXT NOT NULL UNIQUE,"
      "password TEXT NOT NULL,"
      "role TEXT NOT NULL,"
      "created_at TEXT NOT NULL,"
      "updated_at TEXT NOT NULL"
      ");";
  if (!sqlite.exec(user_schema, err))
    std::cerr << "SQLite user schema failed: " << err << '\n';

  const std::string perm_schema =
      "CREATE TABLE IF NOT EXISTS user_resource_permissions ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "user_id INTEGER NOT NULL,"
      "resource_id INTEGER NOT NULL,"
      "created_at TEXT NOT NULL,"
      "FOREIGN KEY (user_id) REFERENCES users(id),"
      "FOREIGN KEY (resource_id) REFERENCES resources(id),"
      "UNIQUE(user_id, resource_id)"
      ");";
  if (!sqlite.exec(perm_schema, err))
    std::cerr << "SQLite user_resource_permissions schema failed: " << err
              << '\n';
  sqlite.exec("DROP TABLE IF EXISTS user_permission_overrides;", err);

  // Session recordings table
  const std::string rec_schema =
      "CREATE TABLE IF NOT EXISTS session_recordings ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "session_id INTEGER NOT NULL,"
      "file_path TEXT NOT NULL,"
      "created_at TEXT NOT NULL,"
      "closed_at TEXT,"
      "duration_ms INTEGER DEFAULT 0,"
      "file_size INTEGER DEFAULT 0,"
      "FOREIGN KEY (session_id) REFERENCES sessions(id)"
      ");";
  if (!sqlite.exec(rec_schema, err))
    std::cerr << "SQLite session_recordings schema failed: " << err << '\n';

  const std::string session_dna_schema =
      "CREATE TABLE IF NOT EXISTS session_dna_chain ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "session_id INTEGER NOT NULL,"
      "audit_event_id INTEGER NOT NULL,"
      "event_type TEXT NOT NULL,"
      "created_at TEXT NOT NULL,"
      "prev_hash TEXT NOT NULL,"
      "payload_hash TEXT NOT NULL,"
      "chain_hash TEXT NOT NULL,"
      "FOREIGN KEY (session_id) REFERENCES sessions(id)"
      ");";
  if (!sqlite.exec(session_dna_schema, err))
    std::cerr << "SQLite session_dna_chain schema failed: " << err << '\n';

  const std::string access_req_schema =
      "CREATE TABLE IF NOT EXISTS access_requests ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "resource_id INTEGER NOT NULL,"
      "resource_name TEXT,"
      "requester TEXT NOT NULL,"
      "requester_role TEXT NOT NULL,"
      "status TEXT NOT NULL,"
      "justification TEXT,"
      "ticket_id TEXT,"
      "created_at TEXT NOT NULL,"
      "reviewed_at TEXT,"
      "reviewed_by TEXT"
      ");";
  if (!sqlite.exec(access_req_schema, err))
    std::cerr << "SQLite access_requests schema failed: " << err << '\n';

  const std::string behavior_schema =
      "CREATE TABLE IF NOT EXISTS user_behavior_stats ("
      "username TEXT PRIMARY KEY,"
      "total_sessions INTEGER NOT NULL DEFAULT 0,"
      "total_duration_ms INTEGER NOT NULL DEFAULT 0,"
      "total_input_events INTEGER NOT NULL DEFAULT 0,"
      "updated_at TEXT NOT NULL"
      ");";
  if (!sqlite.exec(behavior_schema, err))
    std::cerr << "SQLite user_behavior_stats schema failed: " << err << '\n';

  const std::string ephemeral_schema =
      "CREATE TABLE IF NOT EXISTS ephemeral_credentials ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "resource_id INTEGER NOT NULL,"
      "requester TEXT NOT NULL,"
      "username TEXT NOT NULL,"
      "status TEXT NOT NULL,"
      "issued_at TEXT NOT NULL,"
      "expires_at TEXT NOT NULL,"
      "used_at TEXT"
      ");";
  if (!sqlite.exec(ephemeral_schema, err))
    std::cerr << "SQLite ephemeral_credentials schema failed: " << err << '\n';

  const std::string access_policy_schema =
      "CREATE TABLE IF NOT EXISTS access_policies ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "name TEXT NOT NULL,"
      "description TEXT,"
      "identity_pattern TEXT,"
      "group_name TEXT,"
      "role TEXT,"
      "resource_tags_csv TEXT,"
      "risk_level TEXT DEFAULT 'any',"
      "ticket_required INTEGER DEFAULT 0,"
      "require_justification INTEGER DEFAULT 0,"
      "approval_mode TEXT DEFAULT 'inherit',"
      "mfa_requirement TEXT DEFAULT 'any',"
      "time_window TEXT DEFAULT 'any',"
      "max_duration_seconds INTEGER DEFAULT 3600,"
      "routing_constraint TEXT DEFAULT 'any',"
      "enabled INTEGER DEFAULT 1,"
      "created_at TEXT NOT NULL,"
      "updated_at TEXT NOT NULL"
      ");";
  if (!sqlite.exec(access_policy_schema, err))
    std::cerr << "SQLite access_policies schema failed: " << err << '\n';

  const std::string access_profile_schema =
      "CREATE TABLE IF NOT EXISTS access_profiles ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "name TEXT NOT NULL,"
      "description TEXT,"
      "resource_tags_csv TEXT,"
      "resource_ids_csv TEXT,"
      "policy_id INTEGER DEFAULT 0,"
      "created_at TEXT NOT NULL,"
      "updated_at TEXT NOT NULL"
      ");";
  if (!sqlite.exec(access_profile_schema, err))
    std::cerr << "SQLite access_profiles schema failed: " << err << '\n';

  const std::string user_access_profile_schema =
      "CREATE TABLE IF NOT EXISTS user_access_profiles ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "user_id INTEGER NOT NULL,"
      "profile_id INTEGER NOT NULL,"
      "created_at TEXT NOT NULL,"
      "UNIQUE(user_id, profile_id)"
      ");";
  if (!sqlite.exec(user_access_profile_schema, err))
    std::cerr << "SQLite user_access_profiles schema failed: " << err << '\n';

  const std::string access_grant_schema =
      "CREATE TABLE IF NOT EXISTS access_grants ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "policy_id INTEGER DEFAULT 0,"
      "profile_id INTEGER DEFAULT 0,"
      "resource_id INTEGER NOT NULL,"
      "session_id INTEGER DEFAULT 0,"
      "approval_ref INTEGER DEFAULT 0,"
      "subject TEXT NOT NULL,"
      "resource_scope TEXT NOT NULL,"
      "granted_at TEXT NOT NULL,"
      "expires_at TEXT NOT NULL,"
      "used_at TEXT,"
      "mission_ref TEXT,"
      "elevation_scope TEXT,"
      "status TEXT NOT NULL DEFAULT 'issued',"
      "credential_source TEXT DEFAULT 'vaulted',"
      "routing_constraint TEXT DEFAULT 'any',"
      "ticket_id TEXT,"
      "purpose TEXT,"
      "justification TEXT,"
      "mfa_requirement TEXT DEFAULT 'any'"
      ");";
  if (!sqlite.exec(access_grant_schema, err))
    std::cerr << "SQLite access_grants schema failed: " << err << '\n';

  // TOTP columns on users
  sqlite.exec(
      "ALTER TABLE users ADD COLUMN bootstrap_password_change_required INTEGER "
      "DEFAULT 0;",
      err);
  sqlite.exec(
      "ALTER TABLE users ADD COLUMN bootstrap_mfa_required INTEGER DEFAULT 0;",
      err);
  sqlite.exec("ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0;",
              err);
  sqlite.exec("ALTER TABLE users ADD COLUMN totp_secret TEXT;", err);
  sqlite.exec(
      "ALTER TABLE users ADD COLUMN preferred_mfa_method TEXT DEFAULT 'any';",
      err);
  sqlite.exec("ALTER TABLE users ADD COLUMN service_account INTEGER DEFAULT 0;",
              err);

  const std::string webauthn_schema =
      "CREATE TABLE IF NOT EXISTS user_webauthn_credentials ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "user_id INTEGER NOT NULL,"
      "credential_id TEXT NOT NULL UNIQUE,"
      "public_key_spki TEXT NOT NULL,"
      "sign_count INTEGER NOT NULL DEFAULT 0,"
      "label TEXT,"
      "transports_csv TEXT,"
      "created_at TEXT NOT NULL,"
      "last_used_at TEXT,"
      "FOREIGN KEY (user_id) REFERENCES users(id)"
      ");";
  if (!sqlite.exec(webauthn_schema, err))
    std::cerr << "SQLite user_webauthn_credentials schema failed: " << err
              << '\n';

  // Password reuse history (PCI DSS v4 8.3.7 / ANSSI). Stores prior password
  // hashes per user so a new password can be checked against the last N.
  const std::string password_history_schema =
      "CREATE TABLE IF NOT EXISTS password_history ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "user_id INTEGER NOT NULL,"
      "password_hash TEXT NOT NULL,"
      "created_at TEXT NOT NULL"
      ");";
  if (!sqlite.exec(password_history_schema, err))
    std::cerr << "SQLite password_history schema failed: " << err << '\n';
  sqlite.exec(
      "CREATE INDEX IF NOT EXISTS idx_password_history_user "
      "ON password_history(user_id);",
      err);

  // Registered mobile devices (push notifications + signed approvals).
  const std::string user_devices_schema =
      "CREATE TABLE IF NOT EXISTS user_devices ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "user_id INTEGER NOT NULL,"
      "platform TEXT NOT NULL,"
      "label TEXT,"
      "push_provider TEXT,"
      "push_token TEXT,"
      "public_key TEXT,"
      "created_at TEXT NOT NULL,"
      "last_seen_at TEXT,"
      "UNIQUE(user_id, push_token)"
      ");";
  if (!sqlite.exec(user_devices_schema, err))
    std::cerr << "SQLite user_devices schema failed: " << err << '\n';

  // Known devices (#122): trusted browsers, only the token's SHA-256 is kept.
  const std::string known_devices_schema =
      "CREATE TABLE IF NOT EXISTS known_devices ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "user_id INTEGER NOT NULL,"
      "token_hash TEXT NOT NULL UNIQUE,"
      "label TEXT NOT NULL,"
      "created_at TEXT NOT NULL,"
      "last_seen_at TEXT,"
      "last_ip TEXT,"
      "revoked_at TEXT"
      ");";
  if (!sqlite.exec(known_devices_schema, err))
    std::cerr << "SQLite known_devices schema failed: " << err << '\n';

  // Personal API tokens: only the SHA-256 of the token is kept.
  const std::string api_tokens_schema =
      "CREATE TABLE IF NOT EXISTS api_tokens ("
      "id " +
      sqlite.autoinc_pk() +
      ","
      "user_id INTEGER NOT NULL,"
      "name TEXT NOT NULL,"
      "token_hash TEXT NOT NULL UNIQUE,"
      "token_prefix TEXT NOT NULL,"
      "scopes TEXT NOT NULL,"
      "allowed_cidrs TEXT,"
      "created_at TEXT NOT NULL,"
      "expires_at TEXT NOT NULL,"
      "last_used_at TEXT,"
      "last_used_ip TEXT,"
      "revoked_at TEXT"
      ");";
  if (!sqlite.exec(api_tokens_schema, err))
    std::cerr << "SQLite api_tokens schema failed: " << err << '\n';

  // Integration configuration set from the admin console. It shadows the
  // matching environment variable (see settings.h); a secret is stored
  // encrypted with the vault key, which is why the row carries the flag rather
  // than the caller guessing from the key name.
  const std::string integration_settings_schema =
      "CREATE TABLE IF NOT EXISTS integration_settings ("
      "key TEXT PRIMARY KEY,"
      "value TEXT NOT NULL,"
      "is_secret INTEGER NOT NULL DEFAULT 0,"
      "updated_at TEXT NOT NULL,"
      "updated_by TEXT"
      ");";
  if (!sqlite.exec(integration_settings_schema, err))
    std::cerr << "SQLite integration_settings schema failed: " << err << '\n';

  // Seed the tamper-evident audit chain head from the existing log tail.
  init_audit_chain();

  // Seed the tamper-evident audit chain head from the existing log tail.
  init_audit_chain();

  // Load data into memory
  load_sessions_from_db();
  load_resources_from_db();
  load_users_from_db();
  load_webauthn_credentials_from_db();
  load_recordings_from_db();
  load_access_requests_from_db();
  load_ephemeral_credentials_from_db();

  // Grants left behind by deletes from older versions (which did not cascade)
  // would attach to whichever account or resource reuses the id: purge them.
  if (sqlite.is_open()) {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    std::string purge_err;
    for (const char *sql : {"DELETE FROM user_resource_permissions WHERE "
                            "user_id NOT IN (SELECT id FROM users) OR "
                            "resource_id NOT IN (SELECT id FROM resources);",
                            "DELETE FROM user_access_profiles WHERE "
                            "user_id NOT IN (SELECT id FROM users);"}) {
      if (!sqlite.exec(sql, purge_err))
        std::cerr << "SQLite orphan grant purge failed: " << purge_err << '\n';
    }
  }
}

void AppContext::seed_default_admin() {
  std::lock_guard<std::mutex> lock(user_mutex);
  if (!users.empty()) return;

  UserAccount admin;
  admin.id = next_user_id.fetch_add(1);
  admin.username = "admin";
  admin.password = crypto::hash_password("Admin123");
  admin.role = "admin";
  admin.createdAt = now_utc();
  admin.updatedAt = admin.createdAt;
  admin.bootstrapPasswordChangeRequired = true;
  admin.bootstrapMfaRequired = true;
  users[admin.id] = admin;
  if (!insert_user(admin))
    std::cerr << "Failed to persist default admin user" << '\n';
  else
    std::cerr
        << "[SECURITY] Default admin created — change password immediately!"
        << '\n';
}
