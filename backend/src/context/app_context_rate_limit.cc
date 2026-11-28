// ─── EndoriumFort — AppContext: login rate limiting, backoff and anomaly
// signals ─── Split out of the former app_context.cc without any logic change;
// the shared include set lives in context_internal.h.

#include "context_internal.h"

// ── Rate limiting ───────────────────────────────────────────────────────

namespace {
// Failure history is forgotten after this long without activity (the longest
// backoff block is 30 minutes, so an entry this quiet carries no block).
constexpr std::chrono::seconds kRateLimitIdleForget{3600};
// A sweep runs every this many checks, so the cost stays amortised.
constexpr unsigned kRateLimitSweepEvery = 256;
}  // namespace

void AppContext::sweep_rate_limits_locked(
    std::chrono::steady_clock::time_point now) {
  // Every distinct username / IP / account tried leaves an entry: without this
  // the map grows for as long as the process lives.
  for (auto it = rate_limit_map.begin(); it != rate_limit_map.end();) {
    const RateLimitEntry &entry = it->second;
    const bool attempts_expired =
        entry.attempts.empty() ||
        (now - entry.attempts.back()) > rate_limit_window;
    const bool failures_forgotten =
        entry.consecutive_failures == 0 ||
        (now - entry.last_failure_time) > kRateLimitIdleForget;
    if (attempts_expired && failures_forgotten && entry.block_until <= now)
      it = rate_limit_map.erase(it);
    else
      ++it;
  }
}

bool AppContext::check_rate_limit(const std::string &key) {
  std::lock_guard<std::mutex> lock(rate_limit_mutex);
  auto now = std::chrono::steady_clock::now();
  if (++rate_limit_checks % kRateLimitSweepEvery == 0)
    sweep_rate_limits_locked(now);

  auto &entry = rate_limit_map[key];

  // Check if currently blocked due to exponential backoff
  if (entry.block_until > now) {
    return false;  // Still blocked
  }

  // Cleanup old entries (older than window)
  while (!entry.attempts.empty() &&
         (now - entry.attempts.front()) > rate_limit_window) {
    entry.attempts.pop();
  }

  if (static_cast<int>(entry.attempts.size()) >= rate_limit_max_attempts) {
    return false;  // Rate limited
  }

  entry.attempts.push(now);
  return true;
}

bool AppContext::is_login_blocked(const std::string &key) {
  std::lock_guard<std::mutex> lock(rate_limit_mutex);
  // find, not operator[]: a lookup must not create an entry.
  const auto it = rate_limit_map.find(key);
  return it != rate_limit_map.end() &&
         it->second.block_until > std::chrono::steady_clock::now();
}

void AppContext::record_failed_login_attempt(const std::string &key) {
  std::lock_guard<std::mutex> lock(rate_limit_mutex);
  auto now = std::chrono::steady_clock::now();

  auto &entry = rate_limit_map[key];
  entry.consecutive_failures++;
  entry.last_failure_time = now;

  // Exponential backoff once failures pile up. Below 10 there is no block: a
  // single typo must not lock out the user, nor everyone behind the same IP
  // (keys are per user and per IP). check_rate_limit still caps attempts.
  // 10-19 failures: 30 seconds
  // 20-29 failures: 5 minutes
  // 30+ failures: 30 minutes
  int backoff_seconds = 0;
  if (entry.consecutive_failures >= 30) {
    backoff_seconds = 1800;  // 30 minutes
  } else if (entry.consecutive_failures >= 20) {
    backoff_seconds = 300;  // 5 minutes
  } else if (entry.consecutive_failures >= 10) {
    backoff_seconds = 30;  // 30 seconds
  }

  if (backoff_seconds > 0) {
    entry.block_until = now + std::chrono::seconds(backoff_seconds);
  }
}

void AppContext::clear_login_attempts(const std::string &key) {
  std::lock_guard<std::mutex> lock(rate_limit_mutex);
  // Nothing left to remember: drop the entry rather than keep an empty one.
  rate_limit_map.erase(key);
}

int AppContext::get_consecutive_failures(const std::string &key) {
  std::lock_guard<std::mutex> lock(rate_limit_mutex);
  const auto it = rate_limit_map.find(key);
  return it == rate_limit_map.end() ? 0 : it->second.consecutive_failures;
}

int AppContext::record_anomaly_signal(const std::string &key,
                                      std::chrono::seconds window) {
  std::lock_guard<std::mutex> lock(anomaly_mutex);
  auto now = std::chrono::steady_clock::now();
  auto &signals = anomaly_signal_windows[key];
  while (!signals.empty() && (now - signals.front()) > window) {
    signals.pop();
  }
  signals.push(now);
  return static_cast<int>(signals.size());
}

bool AppContext::should_emit_anomaly_signal(const std::string &key,
                                            std::chrono::seconds cooldown) {
  std::lock_guard<std::mutex> lock(anomaly_mutex);
  auto now = std::chrono::steady_clock::now();
  auto it = anomaly_signal_cooldowns.find(key);
  if (it != anomaly_signal_cooldowns.end() && it->second > now) {
    return false;
  }
  anomaly_signal_cooldowns[key] = now + cooldown;
  return true;
}

void AppContext::clear_anomaly_signal(const std::string &key) {
  std::lock_guard<std::mutex> lock(anomaly_mutex);
  anomaly_signal_windows.erase(key);
  anomaly_signal_cooldowns.erase(key);
}
