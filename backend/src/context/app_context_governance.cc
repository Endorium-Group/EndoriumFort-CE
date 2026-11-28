// ─── EndoriumFort — AppContext: access requests, runtime behavior counters and
// ephemeral credential leases ─── Split out of the former app_context.cc
// without any logic change; the shared include set lives in context_internal.h.

#include "context_internal.h"

// ── Access Requests ────────────────────────────────────────────────────

void AppContext::load_access_requests_from_db() {
  if (!sqlite.is_open()) return;
  std::lock_guard<std::mutex> db_lock(sqlite.mutex);
  const char *sql =
      "SELECT id, resource_id, resource_name, requester, requester_role, "
      "status, justification, ticket_id, created_at, reviewed_at, reviewed_by "
      "FROM access_requests";
  auto stmt = sqlite.prepare(sql);
  if (!stmt) {
    std::cerr << "SQLite access request select failed: " << sqlite.last_error()
              << '\n';
    return;
  }

  int max_id = 0;
  {
    std::lock_guard<std::mutex> lock(access_request_mutex);
    while (stmt.step()) {
      AccessRequest req;
      req.id = stmt.column_int(0);
      req.resourceId = stmt.column_int(1);
      stmt.column_text_into(2, req.resourceName);
      req.requester = stmt.column_text(3);
      req.requesterRole = stmt.column_text(4);
      req.status = stmt.column_text(5);
      stmt.column_text_into(6, req.justification);
      stmt.column_text_into(7, req.ticketId);
      req.createdAt = stmt.column_text(8);
      stmt.column_text_into(9, req.reviewedAt);
      stmt.column_text_into(10, req.reviewedBy);

      access_requests[req.id] = req;
      if (req.id > max_id) max_id = req.id;
    }
  }
  if (max_id > 0) next_access_request_id.store(max_id + 1);
}

bool AppContext::insert_access_request(const AccessRequest &req) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "INSERT INTO access_requests "
      "(id, resource_id, resource_name, requester, requester_role, status, "
      "justification, ticket_id, created_at, reviewed_at, reviewed_by) "
      "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)");
  if (!stmt) {
    std::cerr << "SQLite access request insert failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_int(1, req.id);
  stmt.bind_int(2, req.resourceId);
  stmt.bind_text_or_null(3, req.resourceName);
  stmt.bind_text(4, req.requester);
  stmt.bind_text(5, req.requesterRole);
  stmt.bind_text(6, req.status);
  stmt.bind_text_or_null(7, req.justification);
  stmt.bind_text_or_null(8, req.ticketId);
  stmt.bind_text(9, req.createdAt);
  stmt.bind_text_or_null(10, req.reviewedAt);
  stmt.bind_text_or_null(11, req.reviewedBy);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite access request insert failed: " << sqlite.last_error()
              << '\n';
  return ok;
}

bool AppContext::update_access_request(const AccessRequest &req) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "UPDATE access_requests SET status=?1, reviewed_at=?2, reviewed_by=?3 "
      "WHERE id=?4");
  if (!stmt) {
    std::cerr << "SQLite access request update failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_text(1, req.status);
  stmt.bind_text_or_null(2, req.reviewedAt);
  stmt.bind_text_or_null(3, req.reviewedBy);
  stmt.bind_int(4, req.id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite access request update failed: " << sqlite.last_error()
              << '\n';
  return ok;
}

// ── Runtime Behavior Counters ─────────────────────────────────────────

void AppContext::increment_session_input_event(int session_id) {
  if (session_id <= 0) return;
  std::lock_guard<std::mutex> lock(behavior_mutex);
  session_input_events[session_id] += 1;
}

int64_t AppContext::consume_session_input_events(int session_id) {
  std::lock_guard<std::mutex> lock(behavior_mutex);
  auto it = session_input_events.find(session_id);
  if (it == session_input_events.end()) return 0;
  const int64_t value = it->second;
  session_input_events.erase(it);
  return value;
}

// ── Ephemeral Credential Leases ───────────────────────────────────────

void AppContext::load_ephemeral_credentials_from_db() {
  if (!sqlite.is_open()) return;
  std::lock_guard<std::mutex> db_lock(sqlite.mutex);
  const char *sql =
      "SELECT id, resource_id, requester, username, status, issued_at, "
      "expires_at, used_at FROM ephemeral_credentials";
  auto stmt = sqlite.prepare(sql);
  if (!stmt) {
    std::cerr << "SQLite ephemeral credential select failed: "
              << sqlite.last_error() << '\n';
    return;
  }

  int max_id = 0;
  {
    std::lock_guard<std::mutex> lock(ephemeral_credential_mutex);
    while (stmt.step()) {
      EphemeralCredentialLease lease;
      lease.id = stmt.column_int(0);
      lease.resourceId = stmt.column_int(1);
      lease.requester = stmt.column_text(2);
      lease.username = stmt.column_text(3);
      lease.status = stmt.column_text(4);
      lease.issuedAt = stmt.column_text(5);
      lease.expiresAt = stmt.column_text(6);
      stmt.column_text_into(7, lease.usedAt);
      ephemeral_credentials[lease.id] = lease;
      if (lease.id > max_id) max_id = lease.id;
    }
  }
  if (max_id > 0) next_ephemeral_credential_id.store(max_id + 1);
}

bool AppContext::insert_ephemeral_credential(
    const EphemeralCredentialLease &lease) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "INSERT INTO ephemeral_credentials "
      "(id, resource_id, requester, username, status, issued_at, expires_at, "
      "used_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)");
  if (!stmt) {
    std::cerr << "SQLite ephemeral credential insert failed: "
              << sqlite.last_error() << '\n';
    return false;
  }
  stmt.bind_int(1, lease.id);
  stmt.bind_int(2, lease.resourceId);
  stmt.bind_text(3, lease.requester);
  stmt.bind_text(4, lease.username);
  stmt.bind_text(5, lease.status);
  stmt.bind_text(6, lease.issuedAt);
  stmt.bind_text(7, lease.expiresAt);
  stmt.bind_text_or_null(8, lease.usedAt);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite ephemeral credential insert failed: "
              << sqlite.last_error() << '\n';
  return ok;
}

bool AppContext::update_ephemeral_credential(
    const EphemeralCredentialLease &lease) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "UPDATE ephemeral_credentials SET status=?1, expires_at=?2, used_at=?3 "
      "WHERE id=?4");
  if (!stmt) {
    std::cerr << "SQLite ephemeral credential update failed: "
              << sqlite.last_error() << '\n';
    return false;
  }
  stmt.bind_text(1, lease.status);
  stmt.bind_text(2, lease.expiresAt);
  stmt.bind_text_or_null(3, lease.usedAt);
  stmt.bind_int(4, lease.id);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite ephemeral credential update failed: "
              << sqlite.last_error() << '\n';
  return ok;
}
