#pragma once
// ─── EndoriumFort — office hours for "office" resources and Workspace users
// An office resource (Resource::accessProfile == "office") opens without a
// reason, ticket or second approval, for a working day, and only during
// office hours in the server's local time (set TZ). Workspace users stay
// signed in for a working day. Settings, read when used (no restart):
//   ENDORIUMFORT_WORKDAY_HOURS  length of a working day, 1-24 (default 10)
//   ENDORIUMFORT_OFFICE_HOURS   "HH:MM-HH:MM", empty = any time (default
//                               "07:00-20:00")
//   ENDORIUMFORT_OFFICE_DAYS    "mon-fri", "mon,wed,fri", "any" (default
//                               "mon-sat")
// Header-only and dependency-free so the unit tests can use it directly.

#include <array>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <optional>
#include <string>

struct OfficeHours {
  int startMinute = 0;      // inclusive, minutes after midnight
  int endMinute = 24 * 60;  // exclusive
  std::array<bool, 7> days{ // tm_wday order: sunday = 0
                           {true, true, true, true, true, true, true}};
  std::string hoursText;  // as configured, for messages ("" = any time)
  std::string daysText;   // as configured ("" = every day)
};

namespace office_hours_detail {

inline std::string lower_trim(const std::string &raw) {
  std::string out;
  for (char c : raw)
    if (!std::isspace(static_cast<unsigned char>(c)))
      out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

inline std::optional<int> parse_clock(const std::string &text) {
  if (text.size() != 5 || text[2] != ':') return std::nullopt;
  for (int i : {0, 1, 3, 4})
    if (!std::isdigit(static_cast<unsigned char>(text[i]))) return std::nullopt;
  const int hours = (text[0] - '0') * 10 + (text[1] - '0');
  const int minutes = (text[3] - '0') * 10 + (text[4] - '0');
  if (minutes > 59 || hours > 24 || (hours == 24 && minutes != 0))
    return std::nullopt;
  return hours * 60 + minutes;
}

inline std::optional<int> parse_day(const std::string &text) {
  static const char *names[7] = {"sun", "mon", "tue", "wed",
                                 "thu", "fri", "sat"};
  for (int i = 0; i < 7; ++i)
    if (text == names[i]) return i;
  return std::nullopt;
}

inline const char *env_or(const char *name, const char *fallback) {
  const char *value = std::getenv(name);
  return value ? value : fallback;
}

}  // namespace office_hours_detail

// Parses the two settings; nullopt when either is malformed.
inline std::optional<OfficeHours> parse_office_hours(const std::string &hours,
                                                     const std::string &days) {
  using namespace office_hours_detail;
  OfficeHours out;
  const std::string h = lower_trim(hours);
  if (!h.empty() && h != "any") {
    const auto dash = h.find('-');
    if (dash == std::string::npos) return std::nullopt;
    const auto start = parse_clock(h.substr(0, dash));
    const auto end = parse_clock(h.substr(dash + 1));
    if (!start || !end || *start >= *end) return std::nullopt;
    out.startMinute = *start;
    out.endMinute = *end;
    out.hoursText = h;
  }
  const std::string d = lower_trim(days);
  if (!d.empty() && d != "any") {
    out.days.fill(false);
    size_t pos = 0;
    while (pos <= d.size()) {
      const auto comma = d.find(',', pos);
      const std::string item = d.substr(
          pos, comma == std::string::npos ? std::string::npos : comma - pos);
      const auto dash = item.find('-');
      if (dash == std::string::npos) {
        const auto day = parse_day(item);
        if (!day) return std::nullopt;
        out.days[*day] = true;
      } else {  // a range, possibly wrapping (sat-mon)
        const auto from = parse_day(item.substr(0, dash));
        const auto to = parse_day(item.substr(dash + 1));
        if (!from || !to) return std::nullopt;
        for (int day = *from;; day = (day + 1) % 7) {
          out.days[day] = true;
          if (day == *to) break;
        }
      }
      if (comma == std::string::npos) break;
      pos = comma + 1;
    }
    out.daysText = d;
  }
  return out;
}

// The configured office hours. A malformed setting falls back to "any time,
// every day" rather than locking everyone out; the caller logs it.
inline OfficeHours configured_office_hours(bool *malformed = nullptr) {
  using namespace office_hours_detail;
  const auto parsed =
      parse_office_hours(env_or("ENDORIUMFORT_OFFICE_HOURS", "07:00-20:00"),
                         env_or("ENDORIUMFORT_OFFICE_DAYS", "mon-sat"));
  if (malformed) *malformed = !parsed;
  return parsed.value_or(OfficeHours{});
}

inline bool office_hours_allow(const OfficeHours &hours, const std::tm &local) {
  if (local.tm_wday < 0 || local.tm_wday > 6 || !hours.days[local.tm_wday])
    return false;
  const int minute = local.tm_hour * 60 + local.tm_min;
  return minute >= hours.startMinute && minute < hours.endMinute;
}

inline bool office_hours_allow_now(const OfficeHours &hours) {
  const std::time_t now = std::time(nullptr);
  std::tm local{};
#ifdef _WIN32
  localtime_s(&local, &now);
#else
  localtime_r(&now, &local);
#endif
  return office_hours_allow(hours, local);
}

// "07:00-20:00, mon-sat", for messages and audit.
inline std::string describe_office_hours(const OfficeHours &hours) {
  std::string out = hours.hoursText.empty() ? "any time" : hours.hoursText;
  if (!hours.daysText.empty()) out += ", " + hours.daysText;
  return out;
}

// Length of a working day in seconds (ENDORIUMFORT_WORKDAY_HOURS, 1-24).
inline int workday_seconds() {
  const char *raw = std::getenv("ENDORIUMFORT_WORKDAY_HOURS");
  int hours = 10;
  if (raw && *raw) {
    char *end = nullptr;
    const long value = std::strtol(raw, &end, 10);
    if (end && *end == '\0' && value >= 1 && value <= 24)
      hours = static_cast<int>(value);
  }
  return hours * 3600;
}
