// ─── EndoriumFort — AppContext: session recordings and the Session DNA chain
// ─── Split out of the former app_context.cc without any logic change; the
// shared include set lives in context_internal.h.

#include "context_internal.h"

// ── Session Recordings ─────────────────────────────────────────────────

void AppContext::init_recordings_dir() {
  // Create recordings directory if it doesn't exist
#ifdef _WIN32
  _mkdir(recordings_dir.c_str());
#else
  mkdir(recordings_dir.c_str(), 0755);
#endif
}

void AppContext::load_recordings_from_db() {
  if (!sqlite.is_open()) return;
  std::lock_guard<std::mutex> db_lock(sqlite.mutex);
  const char *sql =
      "SELECT id, session_id, file_path, created_at, closed_at, "
      "duration_ms, file_size FROM session_recordings";
  auto stmt = sqlite.prepare(sql);
  if (!stmt) {
    std::cerr << "SQLite recording select failed: " << sqlite.last_error()
              << '\n';
    return;
  }
  int max_id = 0;
  {
    std::lock_guard<std::mutex> lock(recording_mutex);
    while (stmt.step()) {
      SessionRecording r;
      r.id = stmt.column_int(0);
      r.sessionId = stmt.column_int(1);
      r.filePath = stmt.column_text(2);
      r.createdAt = stmt.column_text(3);
      stmt.column_text_into(4, r.closedAt);
      r.durationMs = stmt.column_int64(5);
      r.fileSize = static_cast<size_t>(stmt.column_int64(6));
      recordings[r.id] = r;
      if (r.id > max_id) max_id = r.id;
    }
  }
  if (max_id > 0) next_recording_id.store(max_id + 1);
}

bool AppContext::insert_recording(const SessionRecording &rec) {
  if (!sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "INSERT INTO session_recordings (id, session_id, file_path, created_at) "
      "VALUES (?1, ?2, ?3, ?4)");
  if (!stmt) {
    std::cerr << "SQLite recording insert failed: " << sqlite.last_error()
              << '\n';
    return false;
  }
  stmt.bind_int(1, rec.id);
  stmt.bind_int(2, rec.sessionId);
  stmt.bind_text(3, rec.filePath);
  stmt.bind_text(4, rec.createdAt);
  const bool ok = stmt.execute();
  if (!ok)
    std::cerr << "SQLite recording insert failed: " << sqlite.last_error()
              << '\n';
  return ok;
}

bool AppContext::update_recording_close(const SessionRecording &rec) {
  if (!sqlite.is_open()) return true;
  bool ok = false;
  {
    std::lock_guard<std::mutex> lock(sqlite.mutex);
    auto stmt = sqlite.prepare(
        "UPDATE session_recordings SET closed_at=?1, duration_ms=?2, "
        "file_size=?3 "
        "WHERE id=?4");
    if (!stmt) {
      std::cerr << "SQLite recording update failed: " << sqlite.last_error()
                << '\n';
      return false;
    }
    stmt.bind_text(1, rec.closedAt);
    stmt.bind_int64(2, rec.durationMs);
    stmt.bind_int64(3, static_cast<int64_t>(rec.fileSize));
    stmt.bind_int(4, rec.id);
    ok = stmt.execute();
    if (!ok)
      std::cerr << "SQLite recording update failed: " << sqlite.last_error()
                << '\n';
  }
  // Outside the database lock: the seam (the EE search index) wakes the
  // scheduler, which takes that lock itself — calling it under the lock
  // deadlocked the bastion whenever a recording closed (v1.0.60).
  if (ok && on_recording_closed) on_recording_closed(rec.id);
  return ok;
}

bool AppContext::append_session_dna_entry(int session_id, int audit_event_id,
                                          const std::string &event_type,
                                          const std::string &payload_json,
                                          const std::string &created_at) {
  if (!sqlite.is_open() || session_id <= 0 || audit_event_id <= 0) return false;
  std::lock_guard<std::mutex> lock(sqlite.mutex);

  // A missing or NULL previous link keeps the chain anchored at GENESIS.
  std::string prev_hash = "GENESIS";
  {
    auto select = sqlite.prepare(
        "SELECT chain_hash FROM session_dna_chain WHERE session_id=?1 "
        "ORDER BY id DESC LIMIT 1");
    if (select) {
      select.bind_int(1, session_id);
      if (select.step()) select.column_text_into(0, prev_hash);
    }
  }

  const std::string payload_hash = crypto::sha256_hex(payload_json);
  const std::string chain_input =
      prev_hash + "|" + event_type + "|" + payload_hash + "|" + created_at;
  const std::string chain_hash = crypto::sha256_hex(chain_input);

  auto insert = sqlite.prepare(
      "INSERT INTO session_dna_chain "
      "(session_id, audit_event_id, event_type, created_at, prev_hash, "
      "payload_hash, chain_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)");
  if (!insert) {
    std::cerr << "SQLite session_dna insert prepare failed: "
              << sqlite.last_error() << '\n';
    return false;
  }
  insert.bind_int(1, session_id);
  insert.bind_int(2, audit_event_id);
  insert.bind_text(3, event_type);
  insert.bind_text(4, created_at);
  insert.bind_text(5, prev_hash);
  insert.bind_text(6, payload_hash);
  insert.bind_text(7, chain_hash);
  const bool ok = insert.execute();
  if (!ok) {
    std::cerr << "SQLite session_dna insert failed: " << sqlite.last_error()
              << '\n';
  }
  return ok;
}

std::vector<SessionDnaEntry> AppContext::get_session_dna_chain(int session_id) {
  std::vector<SessionDnaEntry> entries;
  if (!sqlite.is_open() || session_id <= 0) return entries;

  std::lock_guard<std::mutex> lock(sqlite.mutex);
  auto stmt = sqlite.prepare(
      "SELECT id, session_id, audit_event_id, event_type, created_at, "
      "prev_hash, payload_hash, chain_hash "
      "FROM session_dna_chain WHERE session_id=?1 ORDER BY id ASC");
  if (!stmt) {
    std::cerr << "SQLite session_dna select failed: " << sqlite.last_error()
              << '\n';
    return entries;
  }
  stmt.bind_int(1, session_id);
  while (stmt.step()) {
    SessionDnaEntry entry;
    entry.id = stmt.column_int(0);
    entry.sessionId = stmt.column_int(1);
    entry.auditEventId = stmt.column_int(2);
    entry.eventType = stmt.column_text(3);
    entry.createdAt = stmt.column_text(4);
    entry.prevHash = stmt.column_text(5);
    entry.payloadHash = stmt.column_text(6);
    entry.chainHash = stmt.column_text(7);
    entries.push_back(entry);
  }
  return entries;
}
