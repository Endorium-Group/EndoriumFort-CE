// ─── EndoriumFort — runtime integration settings (implementation) ───────────
//
// A tiny key/value store in front of the environment. The hot path is
// stored_value(), called by env_string_value / env_flag_enabled /
// env_int_value for every integration lookup — including once per audit event
// on the SIEM path — so it only ever touches an in-memory map under a shared
// lock. The database is read at startup and by the refresher thread.
//
// Secrets are kept encrypted in the table and decrypted into the cache, so an
// integration reads them exactly like any other value while a database dump
// carries only ciphertext.

#include "settings.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <thread>
#include <unordered_map>

#include "app_context.h"
#include "crypto.h"
#include "database.h"
#include "route_common.h"
#include "utils.h"

namespace settings {
namespace {

struct CachedValue {
  std::string value;  // plaintext, decrypted for a secret
  bool isSecret = false;
  std::string updatedAt;
  std::string updatedBy;
};

struct Store {
  std::shared_mutex mutex;
  std::unordered_map<std::string, CachedValue> values;
  // The refresher lets a second node pick up a change written by the first
  // one; without it a stored value would only apply after a restart.
  std::mutex wake_mutex;
  std::condition_variable wake;
  bool stop = false;
  bool started = false;
  std::thread worker;

  ~Store() {
    {
      std::lock_guard<std::mutex> lock(wake_mutex);
      stop = true;
    }
    wake.notify_all();
    if (worker.joinable()) worker.join();
  }
};

Store &store() {
  static Store instance;
  return instance;
}

// Longest value accepted. Role maps and blocked-extension lists are the only
// long ones; everything else is a host, a URL or a DN.
constexpr size_t kMaxValueBytes = 4096;

bool parse_bool_text(const std::string &raw, bool &out) {
  const std::string value = to_lower(trim_copy(raw));
  if (value == "1" || value == "true" || value == "yes" || value == "on") {
    out = true;
    return true;
  }
  if (value == "0" || value == "false" || value == "no" || value == "off") {
    out = false;
    return true;
  }
  return false;
}

const std::unordered_map<std::string, const Descriptor *> &index() {
  static const auto *map = [] {
    auto *built = new std::unordered_map<std::string, const Descriptor *>();
    for (const auto &entry : catalog()) built->emplace(entry.key, &entry);
    return built;
  }();
  return *map;
}

// Reads every row into `out`, decrypting secrets. Returns false when the query
// itself failed, so a transient database error does not wipe a live cache.
bool read_rows(AppContext &ctx,
               std::unordered_map<std::string, CachedValue> &out) {
  if (!ctx.sqlite.is_open()) return false;
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt = ctx.sqlite.prepare(
      "SELECT key, value, is_secret, updated_at, updated_by FROM "
      "integration_settings");
  if (!stmt) return false;
  while (stmt.step()) {
    const std::string key = stmt.column_text(0);
    if (index().find(key) == index().end())
      continue;  // dropped from the catalog
    CachedValue cached;
    const std::string raw = stmt.column_text(1);
    cached.isSecret = stmt.column_int(2) != 0;
    cached.value = cached.isSecret ? crypto::aes256_decrypt(raw) : raw;
    if (cached.isSecret && cached.value.empty() && !raw.empty()) {
      // Wrong or missing vault key: skip the row rather than hand an
      // integration an empty credential it would then report as a failure.
      continue;
    }
    cached.updatedAt = stmt.column_text(3);
    cached.updatedBy = stmt.column_text(4);
    out.emplace(key, std::move(cached));
  }
  return true;
}

void refresh_from_db(AppContext &ctx) {
  std::unordered_map<std::string, CachedValue> fresh;
  if (!read_rows(ctx, fresh)) return;
  Store &s = store();
  std::unique_lock<std::shared_mutex> lock(s.mutex);
  s.values = std::move(fresh);
}

int refresh_seconds() {
  // Not in the catalog on purpose: it governs the store itself.
  const char *raw = std::getenv("ENDORIUMFORT_SETTINGS_REFRESH_SECONDS");
  if (!raw || !*raw) return 15;
  try {
    const int value = std::stoi(raw);
    return value < 0 ? 15 : std::min(value, 3600);
  } catch (...) {
    return 15;
  }
}

void refresher_loop(AppContext *ctx) {
  Store &s = store();
  for (;;) {
    const int interval = refresh_seconds();
    {
      std::unique_lock<std::mutex> lock(s.wake_mutex);
      s.wake.wait_for(lock, std::chrono::seconds(std::max(1, interval)),
                      [&s] { return s.stop; });
      if (s.stop) return;
    }
    if (interval > 0) refresh_from_db(*ctx);
  }
}

void audit_change(AppContext &ctx, const std::string &type,
                  const std::string &key, const std::string &actor,
                  const std::string &detail) {
  AuditEvent event;
  event.id = ctx.next_audit_id.fetch_add(1);
  event.type = type;
  event.actor = actor.empty() ? "system" : actor;
  event.role = "admin";
  event.createdAt = now_utc();
  std::ostringstream payload;
  payload << "{\"key\":\"" << json_escape(key) << "\"";
  if (!detail.empty())
    payload << ",\"value\":\"" << json_escape(detail) << "\"";
  payload << "}";
  event.payloadJson = payload.str();
  event.payloadIsJson = true;
  ctx.append_audit(event);
}

// At least two dot-separated labels of a-z, 0-9 and inner hyphens.
bool is_dns_domain(const std::string &value) {
  if (value.size() > 200 || value.find('.') == std::string::npos) return false;
  size_t start = 0;
  while (start <= value.size()) {
    size_t end = value.find('.', start);
    if (end == std::string::npos) end = value.size();
    const std::string label = value.substr(start, end - start);
    if (label.empty() || label.size() > 63 || label.front() == '-' ||
        label.back() == '-')
      return false;
    for (char c : label)
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
        return false;
    start = end + 1;
    if (end == value.size()) break;
  }
  return true;
}

bool validate(const Descriptor &descriptor, const std::string &value,
              std::string &error) {
  if (value.size() > kMaxValueBytes) {
    error = "value is too long";
    return false;
  }
  // These values end up in syslog lines, HTTP requests and LDAP DNs, where a
  // newline or a NUL is an injection rather than a typo.
  for (char raw : value) {
    const unsigned char ch = static_cast<unsigned char>(raw);
    if (ch < 0x20 || ch == 0x7f) {
      error = "value contains a control character";
      return false;
    }
  }
  // The applications domain becomes nginx's server_name and every published
  // application's host: DNS syntax only, lower case.
  if (descriptor.key == "ENDORIUMFORT_APPS_DOMAIN" && !is_dns_domain(value)) {
    error = "expected a domain name such as apps.example.com (lower case)";
    return false;
  }
  switch (descriptor.kind) {
    case Kind::Bool: {
      bool parsed = false;
      if (!parse_bool_text(value, parsed)) {
        error = "expected a boolean";
        return false;
      }
      return true;
    }
    case Kind::Int: {
      int parsed = 0;
      try {
        size_t consumed = 0;
        parsed = std::stoi(value, &consumed);
        if (consumed != value.size()) throw std::invalid_argument("trailing");
      } catch (...) {
        error = "expected a whole number";
        return false;
      }
      if (parsed < descriptor.minValue || parsed > descriptor.maxValue) {
        error = "must be between " + std::to_string(descriptor.minValue) +
                " and " + std::to_string(descriptor.maxValue);
        return false;
      }
      return true;
    }
    case Kind::Enum: {
      const std::string normalized = to_lower(value);
      if (std::find(descriptor.enumValues.begin(), descriptor.enumValues.end(),
                    normalized) == descriptor.enumValues.end()) {
        error = "must be one of " + join_csv_compact(descriptor.enumValues);
        return false;
      }
      return true;
    }
    case Kind::Url: {
      // Only http(s): a file:// or gopher:// "URL" would be handed to the raw
      // HTTP client, and the scheme is what keeps it pointed at a collector.
      if (!parse_endpoint_url(value)) {
        error = "expected an absolute http:// or https:// URL";
        return false;
      }
      return true;
    }
    case Kind::String:
    case Kind::Secret:
    case Kind::Csv:
      return true;
  }
  return true;
}

// Stored form of a value: normalized for the types that have one canonical
// spelling, so the UI and the integrations agree on what was saved.
std::string normalize(const Descriptor &descriptor, const std::string &value) {
  switch (descriptor.kind) {
    case Kind::Bool: {
      bool parsed = false;
      parse_bool_text(value, parsed);
      return parsed ? "1" : "0";
    }
    case Kind::Enum:
      return to_lower(trim_copy(value));
    case Kind::Secret:
      return value;  // never touched
    default:
      return trim_copy(value);
  }
}

}  // namespace

bool check(const std::string &key, const std::string &value,
           std::string &error) {
  const Descriptor *descriptor = find(key);
  if (!descriptor) {
    error = "unknown setting";
    return false;
  }
  if (value.empty()) return true;  // empty means "clear", always allowed
  if (descriptor->kind == Kind::Secret &&
      crypto::aes256_encrypt("probe").empty()) {
    error =
        "no vault key configured: set ENDORIUMFORT_VAULT_KEY before storing a "
        "secret";
    return false;
  }
  return validate(*descriptor, value, error);
}

const Descriptor *find(const std::string &key) {
  const auto it = index().find(key);
  return it == index().end() ? nullptr : it->second;
}

bool is_secret(const std::string &key) {
  const Descriptor *descriptor = find(key);
  return descriptor && descriptor->kind == Kind::Secret;
}

std::optional<std::string> stored_value(const std::string &key) {
  Store &s = store();
  std::shared_lock<std::shared_mutex> lock(s.mutex);
  const auto it = s.values.find(key);
  if (it == s.values.end()) return std::nullopt;
  return it->second.value;
}

void init(AppContext &ctx) {
  refresh_from_db(ctx);
  Store &s = store();
  {
    std::lock_guard<std::mutex> lock(s.wake_mutex);
    if (s.started) return;
    s.started = true;
    s.worker = std::thread(refresher_loop, &ctx);
  }
  ctx.register_shutdown_hook([] {
    Store &inner = store();
    {
      std::lock_guard<std::mutex> lock(inner.wake_mutex);
      inner.stop = true;
    }
    inner.wake.notify_all();
    if (inner.worker.joinable()) inner.worker.join();
  });
}

bool set(AppContext &ctx, const std::string &key, const std::string &value,
         const std::string &actor, std::string &error) {
  const Descriptor *descriptor = find(key);
  if (!descriptor) {
    error = "unknown setting";
    return false;
  }
  // An empty value means "no value", which is what clearing expresses. Keeping
  // both would leave two ways to say the same thing and an ambiguous UI.
  if (value.empty()) return clear(ctx, key, actor, error);
  if (!validate(*descriptor, value, error)) return false;

  const std::string normalized = normalize(*descriptor, value);
  const bool secret = descriptor->kind == Kind::Secret;
  std::string persisted = normalized;
  if (secret) {
    persisted = crypto::aes256_encrypt(normalized);
    if (persisted.empty()) {
      // Storing a credential in the clear because the deployment forgot a key
      // is not a reasonable fallback.
      error =
          "no vault key configured: set ENDORIUMFORT_VAULT_KEY before storing "
          "a secret";
      return false;
    }
  }
  if (!ctx.sqlite.is_open()) {
    error = "database unavailable";
    return false;
  }
  {
    std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
    auto stmt = ctx.sqlite.prepare(
        "INSERT INTO integration_settings (key, value, is_secret, updated_at, "
        "updated_by) "
        "VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(key) DO UPDATE SET "
        "value = ?2, is_secret = ?3, updated_at = ?4, updated_by = ?5");
    if (!stmt) {
      error = "database unavailable";
      return false;
    }
    const std::string now = now_utc();
    stmt.bind_text(1, key);
    stmt.bind_text(2, persisted);
    stmt.bind_int(3, secret ? 1 : 0);
    stmt.bind_text(4, now);
    stmt.bind_text(5, actor);
    if (!stmt.execute()) {
      error = "could not store the setting";
      return false;
    }
    CachedValue cached;
    cached.value = normalized;
    cached.isSecret = secret;
    cached.updatedAt = now;
    cached.updatedBy = actor;
    Store &s = store();
    std::unique_lock<std::shared_mutex> cache_lock(s.mutex);
    s.values[key] = std::move(cached);
  }
  // The audit trail records that a setting changed and to what, except for a
  // secret, where the fact of the change is the whole record.
  audit_change(ctx, "settings.integration.updated", key, actor,
               secret ? "***" : normalized);
  return true;
}

bool clear(AppContext &ctx, const std::string &key, const std::string &actor,
           std::string &error) {
  if (!find(key)) {
    error = "unknown setting";
    return false;
  }
  if (!ctx.sqlite.is_open()) {
    error = "database unavailable";
    return false;
  }
  {
    std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
    auto stmt =
        ctx.sqlite.prepare("DELETE FROM integration_settings WHERE key = ?1");
    if (!stmt) {
      error = "database unavailable";
      return false;
    }
    stmt.bind_text(1, key);
    if (!stmt.execute()) {
      error = "could not clear the setting";
      return false;
    }
    Store &s = store();
    std::unique_lock<std::shared_mutex> cache_lock(s.mutex);
    s.values.erase(key);
  }
  audit_change(ctx, "settings.integration.cleared", key, actor, "");
  return true;
}

std::vector<Resolved> resolve_all() {
  std::vector<Resolved> out;
  out.reserve(catalog().size());
  Store &s = store();
  std::shared_lock<std::shared_mutex> lock(s.mutex);
  for (const auto &descriptor : catalog()) {
    Resolved resolved;
    resolved.descriptor = &descriptor;
    const char *from_env = std::getenv(descriptor.key.c_str());
    const bool env_set = from_env != nullptr && *from_env != '\0';
    const auto stored = s.values.find(descriptor.key);
    if (stored != s.values.end()) {
      resolved.source = "store";
      resolved.configured = true;
      // The store wins, and the UI says so rather than letting a Helm value
      // look applied when it is not.
      resolved.envShadowed = env_set;
      resolved.updatedAt = stored->second.updatedAt;
      resolved.updatedBy = stored->second.updatedBy;
      if (descriptor.kind != Kind::Secret)
        resolved.value = stored->second.value;
    } else if (env_set) {
      resolved.source = "env";
      resolved.configured = true;
      if (descriptor.kind != Kind::Secret) resolved.value = trim_copy(from_env);
    } else {
      resolved.source = "default";
      resolved.configured = !descriptor.defaultValue.empty();
      if (descriptor.kind != Kind::Secret)
        resolved.value = descriptor.defaultValue;
    }
    out.push_back(std::move(resolved));
  }
  return out;
}

}  // namespace settings
