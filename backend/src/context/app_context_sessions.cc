// ─── EndoriumFort — AppContext: session CRUD, session events and session
// ownership checks ─── Split out of the former app_context.cc without any logic
// change; the shared include set lives in context_internal.h.

#include "context_internal.h"

void AppContext::append_session_event(const std::string &type,
                                      const Session &session) {
  SessionEvent event;
  event.id = next_event_id.fetch_add(1);
  event.type = type;
  event.createdAt = now_utc();
  event.payloadJson = build_session_payload_json(session);
  std::lock_guard<std::mutex> lock(event_mutex);
  session_events.push_back(event);
  if (session_events.size() > 200) {
    session_events.erase(session_events.begin(), session_events.begin() + 50);
  }
}

// ── Session CRUD ────────────────────────────────────────────────────────

void AppContext::load_sessions_from_db() {
  if (!sqlite.is_open()) return;
  std::lock_guard<std::mutex> db_lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "SELECT id, resource_id, access_grant_id, target, \"user\", protocol, "
      "port, "
      "status, mission_ref, credential_source, max_duration_seconds, "
      "created_at, terminated_at FROM sessions");
  if (!stmt) {
    std::cerr << "SQLite select failed: " << sqlite.last_error() << '\n';
    return;
  }
  int max_id = 0;
  {
    std::lock_guard<std::mutex> lock(session_mutex);
    while (stmt.step()) {
      Session s;
      s.id = stmt.column_int(0);
      s.resourceId = stmt.column_int(1);
      s.accessGrantId = stmt.column_int(2);
      s.target = stmt.column_text(3);
      s.user = stmt.column_text(4);
      s.protocol = stmt.column_text(5);
      s.port = stmt.column_int(6);
      if (s.port <= 0) s.port = 22;
      s.status = stmt.column_text(7);
      stmt.column_text_into(8, s.missionRef);
      stmt.column_text_into(9, s.credentialSource);
      if (s.credentialSource.empty()) s.credentialSource = "vaulted";
      s.maxDurationSeconds = stmt.column_int(10);
      s.createdAt = stmt.column_text(11);
      stmt.column_text_into(12, s.terminatedAt);
      sessions[s.id] = s;
      if (s.id > max_id) max_id = s.id;
    }
  }
  if (max_id > 0) next_session_id.store(max_id + 1);
}

bool AppContext::insert_session(const Session &session) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "INSERT INTO sessions (id, resource_id, access_grant_id, target, "
      "\"user\", "
      "protocol, status, port, mission_ref, credential_source, "
      "max_duration_seconds, created_at, terminated_at) "
      "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)");
  if (!stmt) {
    std::cerr << "SQLite insert prepare failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_int(1, session.id);
  stmt.bind_int(2, session.resourceId);
  stmt.bind_int(3, session.accessGrantId);
  stmt.bind_text(4, session.target);
  stmt.bind_text(5, session.user);
  stmt.bind_text(6, session.protocol);
  stmt.bind_text(7, session.status);
  stmt.bind_int(8, session.port);
  stmt.bind_text_or_null(9, session.missionRef);
  stmt.bind_text(10, session.credentialSource);
  stmt.bind_int(11, session.maxDurationSeconds);
  stmt.bind_text(12, session.createdAt);
  stmt.bind_text_or_null(13, session.terminatedAt);
  const bool ok = stmt.execute();
  if (!ok) std::cerr << "SQLite insert failed: " << sqlite.last_error() << '\n';
  return ok;
}

bool AppContext::update_session_termination(const Session &session) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "UPDATE sessions SET status = ?1, terminated_at = ?2 WHERE id = ?3");
  if (!stmt) {
    std::cerr << "SQLite update prepare failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_text(1, session.status);
  stmt.bind_text(2, session.terminatedAt);
  stmt.bind_int(3, session.id);
  const bool ok = stmt.execute();
  if (!ok) std::cerr << "SQLite update failed: " << sqlite.last_error() << '\n';
  return ok;
}

void AppContext::terminate_session(int session_id, const std::string &actor,
                                   const std::string &role,
                                   const std::string &event_type) {
  forget_ssh_identity(session_id);  // the session's SSH password leaves memory
  Session terminated;
  {
    std::lock_guard<std::mutex> lock(session_mutex);
    auto it = sessions.find(session_id);
    if (it == sessions.end() || it->second.status != "active") return;
    it->second.status = "terminated";
    it->second.terminatedAt = now_utc();
    terminated = it->second;
  }
  metrics::registry().inc(
      metrics::kSessionsTotal,
      {{"protocol", metrics::protocol_label(terminated.protocol)},
       {"outcome", "ended"}});
  if (!update_session_termination(terminated)) return;

  if (sqlite.is_open() && terminated.accessGrantId > 0) {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    auto stmt = sqlite.prepare(
        "UPDATE access_grants SET status=?1, used_at=?2 WHERE id=?3");
    if (stmt) {
      stmt.bind_text(1, "used");
      stmt.bind_text(2, now_utc());
      stmt.bind_int(3, terminated.accessGrantId);
      stmt.execute();
    }
  }

  AuditEvent event;
  event.id = next_audit_id.fetch_add(1);
  event.type = event_type;
  event.actor = actor;
  event.role = role;
  event.createdAt = now_utc();
  event.payloadJson = build_session_payload_json(terminated);
  event.payloadIsJson = true;
  append_audit(event);
  append_session_dna_entry(terminated.id, event.id, event.type,
                           event.payloadJson, event.createdAt);
  append_session_event(event_type, terminated);

  // Behavioral baseline update: maintain per-user stats and emit anomaly
  // events when command volume spikes significantly vs historical average.
  const int64_t input_events = consume_session_input_events(session_id);
  int prior_sessions = 0;
  int64_t prior_inputs = 0;
  bool behavior_ok = true;
  if (sqlite.is_open()) {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    auto prior = sqlite.prepare(
        "SELECT total_sessions, total_input_events FROM user_behavior_stats "
        "WHERE username=?1");
    if (prior) {
      prior.bind_text(1, terminated.user);
      if (prior.step()) {
        prior_sessions = prior.column_int(0);
        prior_inputs = prior.column_int64(1);
      }
    }

    auto upsert = sqlite.prepare(
        "INSERT INTO user_behavior_stats "
        "(username,total_sessions,total_duration_ms,total_input_events,"
        "updated_at) "
        "VALUES (?1,1,?2,?3,?4) "
        "ON CONFLICT(username) DO UPDATE SET "
        "total_sessions=total_sessions+1,"
        "total_duration_ms=total_duration_ms+excluded.total_duration_ms,"
        "total_input_events=total_input_events+excluded.total_input_events,"
        "updated_at=excluded.updated_at");
    if (!upsert) {
      behavior_ok = false;
    } else {
      int64_t duration_ms = 0;
      if (!terminated.createdAt.empty() && !terminated.terminatedAt.empty()) {
        duration_ms =
            0;  // ISO conversion omitted; event counts are primary signal.
      }
      upsert.bind_text(1, terminated.user);
      upsert.bind_int64(2, duration_ms);
      upsert.bind_int64(3, input_events);
      upsert.bind_text(4, now_utc());
      behavior_ok = upsert.execute();
    }
  }

  if (behavior_ok && prior_sessions >= 5) {
    const double avg_inputs =
        static_cast<double>(prior_inputs) / static_cast<double>(prior_sessions);
    if (input_events > 0 && avg_inputs > 0.0 &&
        static_cast<double>(input_events) > avg_inputs * 3.0) {
      AuditEvent anomaly;
      anomaly.id = next_audit_id.fetch_add(1);
      anomaly.type = "behavior.anomaly.command_spike";
      anomaly.actor = terminated.user;
      anomaly.role = "operator";
      anomaly.createdAt = now_utc();
      anomaly.payloadJson = "{\"sessionId\":" + std::to_string(session_id) +
                            ",\"inputEvents\":" + std::to_string(input_events) +
                            ",\"historicalAvg\":" +
                            std::to_string(static_cast<int64_t>(avg_inputs)) +
                            "}";
      anomaly.payloadIsJson = true;
      append_audit(anomaly);
    }
  }

  // Dynamic secrets (premium): tear down any ephemeral OS account bound to this
  // session. No-op in the Community edition (seam left unset).
  if (deprovision_dynamic_for_session)
    deprovision_dynamic_for_session(session_id);
}

// ── Session ownership ──────────────────────────────────────────────────

std::string AppContext::session_owner(const Session &session) {
  if (!sqlite.is_open() || session.accessGrantId <= 0) return "";
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare("SELECT subject FROM access_grants WHERE id=?1");
  if (!stmt) return "";
  stmt.bind_int(1, session.accessGrantId);
  if (!stmt.step()) return "";
  return stmt.column_text(0);
}

std::unordered_map<int, std::string> AppContext::access_grant_subjects() {
  std::unordered_map<int, std::string> subjects;
  if (!sqlite.is_open()) return subjects;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare("SELECT id, subject FROM access_grants");
  if (!stmt) return subjects;
  while (stmt.step()) {
    // A NULL subject stays absent from the map rather than mapping to "",
    // so callers testing with count() keep seeing "no owner recorded".
    if (!stmt.column_is_null(1)) {
      subjects[stmt.column_int(0)] = stmt.column_text(1);
    }
  }
  return subjects;
}

bool AppContext::may_see_session(int user_id, const std::string &user,
                                 const std::string &role,
                                 const std::string &owner) {
  if (has_permission(user_id, role, "audit.read")) return true;
  return !owner.empty() && owner == user;
}

bool AppContext::may_operate_session(int user_id, const std::string &user,
                                     const std::string &role,
                                     const std::string &owner) {
  if (has_permission(user_id, role, "resources.manage")) return true;
  return !owner.empty() && owner == user;
}

bool AppContext::may_drive_session(const std::string &user,
                                   const std::string &owner) {
  return !owner.empty() && owner == user;
}
