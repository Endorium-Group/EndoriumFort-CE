// ─── EndoriumFort — session access policy: decision and policy-checked opening
// ─── Split out of session_routes.cc without any logic change. The public API
// is session_access.h (shared with the agent tunnel routes); the decision
// helpers that the risk-preview route also needs are declared in
// routes_internal.h.

#include "office_hours.h"
#include "relay_route.h"
#include "routes_internal.h"

namespace {

bool profile_matches_resource(const AccessProfile &profile,
                              const Resource &resource) {
  if (csv_contains_token(profile.resourceIdsCsv, std::to_string(resource.id))) {
    return true;
  }
  if (!profile.resourceTagsCsv.empty() &&
      csv_intersects(profile.resourceTagsCsv, resource.tagsCsv)) {
    return true;
  }
  return profile.resourceIdsCsv.empty() && profile.resourceTagsCsv.empty();
}

bool policy_matches_subject_and_resource(const AccessPolicy &policy,
                                         const AuthSession &auth,
                                         const Resource &resource) {
  if (!policy.enabled) return false;
  const std::string identity_pattern =
      to_lower(trim_copy(policy.identityPattern));
  if (!identity_pattern.empty() && identity_pattern != "*" &&
      identity_pattern != to_lower(auth.user)) {
    return false;
  }
  const std::string role = to_lower(trim_copy(policy.role));
  if (!role.empty() && role != "any" &&
      role != normalize_user_role(auth.role)) {
    return false;
  }
  const std::string group = to_lower(trim_copy(policy.groupName));
  if (!group.empty() && group != "*" &&
      group != normalize_user_role(auth.role)) {
    return false;
  }
  const std::string risk = to_lower(trim_copy(policy.riskLevel));
  if (!risk.empty() && risk != "any" && risk != to_lower(resource.riskLevel)) {
    return false;
  }
  if (!policy.resourceTagsCsv.empty() &&
      !csv_intersects(policy.resourceTagsCsv, resource.tagsCsv)) {
    return false;
  }
  return true;
}

}  // namespace

namespace routes_detail {

// env_flag_enabled / env_string_value / env_int_value moved to route_common.cc
// (shared with the pro/ route groups).

std::optional<UserAccount> find_user_account_snapshot(AppContext &ctx,
                                                      int user_id) {
  std::lock_guard<std::mutex> lock(ctx.user_mutex);
  auto it = ctx.users.find(user_id);
  if (it == ctx.users.end()) return std::nullopt;
  return it->second;
}

bool user_meets_mfa_requirement(const UserAccount &user,
                                const std::string &requirement) {
  const std::string normalized = to_lower(trim_copy(requirement));
  if (normalized.empty() || normalized == "any") return true;
  if (normalized == "required") {
    return user.totpEnabled || user.webauthnCredentialCount > 0;
  }
  if (normalized == "totp") return user.totpEnabled;
  if (normalized == "webauthn") return user.webauthnCredentialCount > 0;
  return true;
}

std::vector<AccessProfile> query_user_access_profiles(AppContext &ctx,
                                                      int user_id) {
  std::vector<AccessProfile> items;
  if (!ctx.sqlite.is_open() || user_id <= 0) return items;
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt = ctx.sqlite.prepare(
      "SELECT p.id, p.name, p.description, p.resource_tags_csv, "
      "p.resource_ids_csv, p.policy_id, p.created_at, p.updated_at "
      "FROM access_profiles p "
      "INNER JOIN user_access_profiles up ON up.profile_id = p.id "
      "WHERE up.user_id = ?1 ORDER BY p.id ASC");
  if (!stmt) return items;
  stmt.bind_int(1, user_id);
  while (stmt.step()) {
    AccessProfile profile;
    profile.id = stmt.column_int(0);
    stmt.column_text_into(1, profile.name);
    stmt.column_text_into(2, profile.description);
    stmt.column_text_into(3, profile.resourceTagsCsv);
    stmt.column_text_into(4, profile.resourceIdsCsv);
    profile.policyId = stmt.column_int(5);
    stmt.column_text_into(6, profile.createdAt);
    stmt.column_text_into(7, profile.updatedAt);
    items.push_back(profile);
  }
  return items;
}

AccessDecision build_access_decision(
    AppContext &ctx, const AuthSession &auth, const UserAccount &account,
    const Resource &resource, const std::vector<AccessPolicy> &all_policies,
    const std::vector<AccessProfile> &user_profiles) {
  AccessDecision decision;
  decision.requireJustification = resource.requireAccessJustification;
  decision.approvalRequired = resource.requireDualApproval;
  decision.purposeRequired = to_lower(resource.riskLevel) == "high" ||
                             to_lower(resource.riskLevel) == "critical";
  if (resource.adaptiveAccessPolicy && decision.purposeRequired) {
    decision.ticketRequired = true;
    decision.factors.push_back("resource.adaptive.ticket_required");
  }
  // Office resource: nothing to fill in, a working day, office hours only.
  // Access policies below still apply (an admin's explicit choice).
  if (resource.accessProfile == "office") {
    decision.requireJustification = false;
    decision.approvalRequired = false;
    decision.purposeRequired = false;
    decision.ticketRequired = false;
    decision.maxDurationSeconds = workday_seconds();
    decision.factors.push_back("resource.office_profile");
    bool malformed = false;
    const OfficeHours hours = configured_office_hours(&malformed);
    if (malformed) decision.factors.push_back("office_hours.malformed");
    if (!office_hours_allow_now(hours)) {
      decision.officeHoursDenied = true;
      decision.officeHours = describe_office_hours(hours);
      decision.factors.push_back("resource.office_hours.denied");
    }
  }

  std::unordered_set<int> applied_policy_ids;
  std::unordered_map<int, int> policy_profile_map;
  for (const auto &profile : user_profiles) {
    if (!profile_matches_resource(profile, resource) || profile.policyId <= 0)
      continue;
    policy_profile_map[profile.policyId] = profile.id;
  }

  const std::time_t now = std::time(nullptr);
  std::tm utc_tm{};
#ifdef _WIN32
  gmtime_s(&utc_tm, &now);
#else
  gmtime_r(&now, &utc_tm);
#endif

  for (const auto &policy : all_policies) {
    const bool global_match =
        policy_matches_subject_and_resource(policy, auth, resource);
    const auto profile_it = policy_profile_map.find(policy.id);
    if (!global_match && profile_it == policy_profile_map.end()) continue;
    if (!applied_policy_ids.insert(policy.id).second) continue;
    if (!is_time_window_match_utc(policy.timeWindow, utc_tm.tm_hour,
                                  utc_tm.tm_min)) {
      // A time window restricts access to those hours: outside it the
      // request is refused (it used to only skip the policy's rules).
      decision.factors.push_back("policy.time_window.denied:" + policy.name);
      if (!decision.timeWindowDenied) {
        decision.timeWindowDenied = true;
        decision.timeWindowPolicy = policy.name;
        decision.timeWindow = policy.timeWindow;
      }
      continue;
    }

    decision.matchedPolicyIds.push_back(policy.id);
    decision.matchedPolicyNames.push_back(policy.name);
    if (decision.selectedPolicyId == 0) decision.selectedPolicyId = policy.id;
    if (profile_it != policy_profile_map.end() &&
        decision.selectedProfileId == 0) {
      decision.selectedProfileId = profile_it->second;
    }
    if (policy.requireJustification) decision.requireJustification = true;
    if (policy.ticketRequired) decision.ticketRequired = true;
    if (to_lower(policy.approvalMode) == "required") {
      decision.approvalRequired = true;
    }
    decision.mfaRequirement = stronger_mfa_requirement(decision.mfaRequirement,
                                                       policy.mfaRequirement);
    if (policy.maxDurationSeconds > 0 &&
        (decision.maxDurationSeconds <= 0 ||
         policy.maxDurationSeconds < decision.maxDurationSeconds)) {
      decision.maxDurationSeconds = policy.maxDurationSeconds;
      decision.selectedPolicyId = policy.id;
      if (profile_it != policy_profile_map.end()) {
        decision.selectedProfileId = profile_it->second;
      }
    }
    const std::string routing = to_lower(policy.routingConstraint);
    if (!routing.empty() && routing != "any") {
      if (decision.routingConstraint == "any" ||
          decision.routingConstraint == routing) {
        decision.routingConstraint = routing;
      } else {
        decision.factors.push_back("policy.routing.conflict");
      }
    }
  }

  if (!user_meets_mfa_requirement(account, decision.mfaRequirement)) {
    decision.factors.push_back("policy.mfa.missing:" + decision.mfaRequirement);
  }

  if (decision.routingConstraint == "relay") {
    std::lock_guard<std::mutex> lock(ctx.relay_mutex);
    if (!ctx.resource_relay_bindings.count(resource.id) ||
        ctx.resource_relay_bindings[resource.id].empty()) {
      decision.factors.push_back("policy.routing.relay_required");
    }
  }

  return decision;
}

}  // namespace routes_detail

namespace {

bool insert_access_grant_db(AppContext &ctx, const AccessGrant &grant) {
  if (!ctx.sqlite.is_open()) return true;
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt = ctx.sqlite.prepare(
      "INSERT INTO access_grants "
      "(id, policy_id, profile_id, resource_id, session_id, approval_ref, "
      "subject, resource_scope, granted_at, expires_at, used_at, mission_ref, "
      "elevation_scope, status, credential_source, routing_constraint, "
      "ticket_id, purpose, justification, mfa_requirement) "
      "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, "
      "?15, ?16, ?17, ?18, ?19, ?20)");
  if (!stmt) return false;
  stmt.bind_int(1, grant.id);
  stmt.bind_int(2, grant.policyId);
  stmt.bind_int(3, grant.profileId);
  stmt.bind_int(4, grant.resourceId);
  stmt.bind_int(5, grant.sessionId);
  stmt.bind_int(6, grant.approvalRef);
  stmt.bind_text(7, grant.subject);
  stmt.bind_text(8, grant.resourceScope);
  stmt.bind_text(9, grant.grantedAt);
  stmt.bind_text(10, grant.expiresAt);
  stmt.bind_text_or_null(11, grant.usedAt);
  stmt.bind_text_or_null(12, grant.missionRef);
  stmt.bind_text_or_null(13, grant.elevationScope);
  stmt.bind_text(14, grant.status);
  stmt.bind_text(15, grant.credentialSource);
  stmt.bind_text(16, grant.routingConstraint);
  stmt.bind_text_or_null(17, grant.ticketId);
  stmt.bind_text_or_null(18, grant.purpose);
  stmt.bind_text_or_null(19, grant.justification);
  stmt.bind_text(20, grant.mfaRequirement);
  return stmt.execute();
}

bool update_access_grant_session_binding(AppContext &ctx, int grant_id,
                                         int session_id) {
  if (!ctx.sqlite.is_open() || grant_id <= 0) return true;
  std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
  auto stmt =
      ctx.sqlite.prepare("UPDATE access_grants SET session_id=?1 WHERE id=?2");
  if (!stmt) return false;
  stmt.bind_int(1, session_id);
  stmt.bind_int(2, grant_id);
  return stmt.execute();
}

}  // namespace

static SessionOpenResult open_session_impl(AppContext &ctx,
                                           const AuthSession &auth_session,
                                           const SessionOpenRequest &request);

// Counts every opening attempt for /api/metrics: started, denied (the policy or
// the request refused it) or failed (the server could not record it).
SessionOpenResult open_session_with_policy(AppContext &ctx,
                                           const AuthSession &auth_session,
                                           const SessionOpenRequest &request) {
  SessionOpenResult result = open_session_impl(ctx, auth_session, request);
  const char *outcome = result.ok              ? "started"
                        : result.status >= 500 ? "failed"
                                               : "denied";
  metrics::registry().inc(
      metrics::kSessionsTotal,
      {{"protocol", metrics::protocol_label(request.protocol)},
       {"outcome", outcome}});
  return result;
}

static SessionOpenResult open_session_impl(AppContext &ctx,
                                           const AuthSession &auth_session,
                                           const SessionOpenRequest &request) {
  const AuthSession *auth = &auth_session;
  const std::string &target = request.target;
  const std::string &user = request.user;
  const std::string &protocol = request.protocol;
  const std::string &justification = request.justification;
  const std::string &ticket_id = request.ticketId;
  const std::string &purpose = request.purpose;
  const std::string &purpose_evidence = request.purposeEvidence;
  std::string mission_ref = request.missionRef;
  const int resource_id = request.resourceId;
  const int access_request_id = request.accessRequestId;
  const int port = request.port;
  if (target.empty() || user.empty() || protocol.empty())
    return SessionOpenResult::failure(400, "Missing target, user, or protocol");
  if (port <= 0 || port > 65535)
    return SessionOpenResult::failure(400, "Invalid port");
  if (justification.size() > 280)
    return SessionOpenResult::failure(
        400, "justification is too long (max 280 chars)");
  if (ticket_id.size() > 80)
    return SessionOpenResult::failure(400,
                                      "ticketId is too long (max 80 chars)");
  if (purpose.size() > 120)
    return SessionOpenResult::failure(400,
                                      "purpose is too long (max 120 chars)");
  if (purpose_evidence.size() > 280)
    return SessionOpenResult::failure(
        400, "purposeEvidence is too long (max 280 chars)");

  Resource resource;
  bool has_resource = false;
  AccessDecision decision;
  UserAccount account;
  std::string risk_level = "low";
  if (resource_id > 0) {
    {
      std::lock_guard<std::mutex> lock(ctx.resource_mutex);
      auto it = ctx.resources.find(resource_id);
      if (it == ctx.resources.end()) {
        return SessionOpenResult::failure(404, "Resource not found");
      }
      resource = it->second;
      has_resource = true;
    }

    // Non-admin users can only open sessions on assigned resources.
    if (!has_permission(ctx, *auth, "resources.manage")) {
      auto allowed = ctx.get_resource_permissions(auth->userId);
      if (std::find(allowed.begin(), allowed.end(), resource_id) ==
          allowed.end()) {
        return SessionOpenResult::failure(403, "Forbidden");
      }
    }

    if (resource.target != target || resource.protocol != protocol ||
        resource.port != port) {
      return SessionOpenResult::failure(
          400, "resourceId does not match target/protocol/port payload");
    }
    const auto maybe_account = find_user_account_snapshot(ctx, auth->userId);
    if (maybe_account) account = *maybe_account;
    decision = build_access_decision(
        ctx, *auth, account, resource, query_access_policies(ctx),
        query_user_access_profiles(ctx, auth->userId));
    risk_level = to_lower(resource.riskLevel);
  } else {
    // A session outside any resource escapes resource assignment, the access
    // policies and the SSRF guard, and is issued no grant, so nobody owns it:
    // it could never be driven, seen or ended by whoever opened it.
    return SessionOpenResult::failure(400, "resourceId is required");
  }
  if (mission_ref.empty() && !purpose.empty()) {
    mission_ref = purpose;
  }

  auto emit_policy_decision = [&](const std::string &type,
                                  const std::string &reason) {
    AuditEvent decision_event;
    decision_event.id = ctx.next_audit_id.fetch_add(1);
    decision_event.type = type;
    decision_event.actor = auth->user;
    decision_event.role = auth->role;
    decision_event.createdAt = now_utc();
    std::ostringstream oss;
    oss << "{\"resourceId\":" << resource_id << ",\"reason\":\""
        << json_escape(reason) << "\"";
    if (!decision.matchedPolicyIds.empty()) {
      oss << ",\"policyIds\":[";
      for (size_t i = 0; i < decision.matchedPolicyIds.size(); ++i) {
        if (i) oss << ',';
        oss << decision.matchedPolicyIds[i];
      }
      oss << "]";
    }
    oss << '}';
    decision_event.payloadJson = oss.str();
    decision_event.payloadIsJson = true;
    ctx.append_audit(decision_event);
  };

  if (decision.officeHoursDenied) {
    emit_policy_decision("policy.decision.deny", "office_hours");
    return SessionOpenResult::failure(
        403, "This resource is only available during office hours (" +
                 decision.officeHours + ")");
  }

  // Office resources open without friction only from a known device (#122).
  // From an unknown one, or in an unusual context (EE seam), a fresh MFA
  // check is asked first (428; the console asks for it, then retries).
  if (resource.accessProfile == "office") {
    const auto device =
        ctx.match_known_device(auth->userId, request.deviceToken);
    const int64_t fresh_seconds =
        60 * static_cast<int64_t>(env_int_value(
                 "ENDORIUMFORT_DEVICE_CHECK_MINUTES", 10, 1, 24 * 60));
    const bool fresh_check =
        auth->deviceCheckEpoch > 0 &&
        now_epoch_seconds() - auth->deviceCheckEpoch <= fresh_seconds;
    const std::string anomaly =
        device && ctx.office_access_anomaly
            ? ctx.office_access_anomaly(*auth, *device, request.clientIp)
            : std::string();
    if (!device && !fresh_check) {
      emit_policy_decision("policy.decision.challenge", "unknown_device");
      return SessionOpenResult::failure(428, "Device verification required");
    }
    if (!anomaly.empty() && !fresh_check) {
      emit_policy_decision("policy.decision.challenge", "anomaly:" + anomaly);
      // Dedicated event: surfaced as a security alert (EE security center).
      AuditEvent recheck;
      recheck.id = ctx.next_audit_id.fetch_add(1);
      recheck.type = "access.mfa_recheck.anomaly";
      recheck.actor = auth->user;
      recheck.role = auth->role;
      recheck.createdAt = now_utc();
      recheck.payloadJson = "{\"resourceId\":" + std::to_string(resource_id) +
                            ",\"deviceId\":" + std::to_string(device->id) +
                            ",\"reason\":\"" + json_escape(anomaly) +
                            "\",\"ip\":\"" + json_escape(request.clientIp) +
                            "\"}";
      recheck.payloadIsJson = true;
      ctx.append_audit(recheck);
      return SessionOpenResult::failure(428,
                                        "Additional verification required");
    }
    if (device) {
      ctx.touch_known_device(device->id, request.clientIp);
      decision.factors.push_back("device.known");
    }
    if (fresh_check) decision.factors.push_back("device.mfa_recheck");
  }

  if (decision.timeWindowDenied) {
    emit_policy_decision("policy.decision.deny", "time_window");
    // Dedicated event: surfaced as a security alert.
    AuditEvent window_event;
    window_event.id = ctx.next_audit_id.fetch_add(1);
    window_event.type = "access.denied.time_window";
    window_event.actor = auth->user;
    window_event.role = auth->role;
    window_event.createdAt = now_utc();
    window_event.payloadJson =
        "{\"resourceId\":" + std::to_string(resource_id) + ",\"policy\":\"" +
        json_escape(decision.timeWindowPolicy) + "\",\"timeWindow\":\"" +
        json_escape(decision.timeWindow) + "\",\"target\":\"" +
        json_escape(target) + "\"}";
    window_event.payloadIsJson = true;
    ctx.append_audit(window_event);
    return SessionOpenResult::failure(
        403, "Access is only allowed during " + decision.timeWindow +
                 " UTC (policy " + decision.timeWindowPolicy + ")");
  }

  if (decision.requireJustification && justification.empty()) {
    emit_policy_decision("policy.decision.deny", "missing_justification");
    return SessionOpenResult::failure(
        400, "This resource requires an access justification before connect");
  }

  if (decision.approvalRequired &&
      !has_permission(ctx, *auth, "access_requests.review")) {
    if (access_request_id <= 0) {
      emit_policy_decision("policy.decision.deny", "approval_required");
      return SessionOpenResult::failure(400,
                                        "This resource requires dual approval: "
                                        "provide an approved accessRequestId");
    }
    AccessRequest req;
    {
      std::lock_guard<std::mutex> lock(ctx.access_request_mutex);
      auto it = ctx.access_requests.find(access_request_id);
      if (it == ctx.access_requests.end()) {
        return SessionOpenResult::failure(404, "Access request not found");
      }
      req = it->second;
    }

    if (req.status == "approved") {
      const int64_t now_epoch = now_epoch_seconds();
      const auto approved_at = parse_utc_epoch_seconds(req.reviewedAt);
      if (approved_at &&
          (now_epoch - *approved_at) > kApprovedAccessTtlSeconds) {
        req.status = "expired";
        {
          std::lock_guard<std::mutex> lock(ctx.access_request_mutex);
          auto it = ctx.access_requests.find(access_request_id);
          if (it != ctx.access_requests.end()) {
            it->second = req;
          }
        }
        ctx.update_access_request(req);

        AuditEvent expire_event;
        expire_event.id = ctx.next_audit_id.fetch_add(1);
        expire_event.type = "access_request.expire";
        expire_event.actor = "system";
        expire_event.role = "system";
        expire_event.createdAt = now_utc();
        expire_event.payloadJson =
            "{\"id\":" + std::to_string(req.id) +
            ",\"resourceId\":" + std::to_string(req.resourceId) + "}";
        expire_event.payloadIsJson = true;
        ctx.append_audit(expire_event);
      }
    }

    if (req.status != "approved") {
      emit_policy_decision("policy.decision.deny", "approval_not_approved");
      return SessionOpenResult::failure(403, "Access request is not approved");
    }
    if (req.requester != auth->user || req.resourceId != resource_id) {
      emit_policy_decision("policy.decision.deny", "approval_scope_mismatch");
      return SessionOpenResult::failure(
          403, "Access request does not match requester/resource");
    }
  }

  if (decision.ticketRequired && ticket_id.empty()) {
    emit_policy_decision("policy.decision.deny", "ticket_required");
    return SessionOpenResult::failure(
        400, "This access path requires a ticketId under JIT policy");
  }
  // With a ticketing system configured (premium), the ticket must exist
  // and still be open there.
  if (!ticket_id.empty() && ctx.itsm_ticket_check) {
    std::string ticket_detail;
    if (!ctx.itsm_ticket_check(ticket_id, ticket_detail)) {
      emit_policy_decision("policy.decision.deny", "ticket_rejected");
      return SessionOpenResult::failure(
          403, "Ticket " + ticket_id + " was refused: " + ticket_detail);
    }
  }
  if (decision.purposeRequired && purpose.empty()) {
    emit_policy_decision("policy.decision.deny", "purpose_required");
    return SessionOpenResult::failure(
        400, "High-risk resources require a purpose (purpose-bound session)");
  }
  if (!user_meets_mfa_requirement(account, decision.mfaRequirement)) {
    emit_policy_decision("policy.decision.deny", "mfa_requirement_unmet");
    return SessionOpenResult::failure(
        403, "Additional MFA posture is required for this access");
  }
  if (decision.routingConstraint == "relay") {
    std::lock_guard<std::mutex> lock(ctx.relay_mutex);
    if (!ctx.resource_relay_bindings.count(resource_id) ||
        ctx.resource_relay_bindings[resource_id].empty()) {
      emit_policy_decision("policy.decision.deny", "relay_required");
      return SessionOpenResult::failure(
          403, "This access policy requires a relay route");
    }
  }
  // A resource behind a relay (#160) is reached only through it: no session
  // while that relay's link is down, and never a direct connection.
  if (relay_route::bound(ctx, resource_id) &&
      !relay_route::online(ctx, resource_id)) {
    emit_policy_decision("policy.decision.deny", "relay_offline");
    return SessionOpenResult::failure(503,
                                      relay_route::message("relay_offline"));
  }

  bool containment_enabled = false;
  std::string containment_reason;
  {
    std::lock_guard<std::mutex> lock(ctx.containment_mutex);
    containment_enabled = ctx.containment_mode_enabled;
    containment_reason = ctx.containment_reason;
  }
  if (containment_enabled && justification.empty()) {
    AuditEvent blocked_event;
    blocked_event.id = ctx.next_audit_id.fetch_add(1);
    blocked_event.type = "session.create.blocked.containment";
    blocked_event.actor = auth->user;
    blocked_event.role = auth->role;
    blocked_event.createdAt = now_utc();
    blocked_event.payloadJson =
        "{\"resourceId\":" + std::to_string(resource_id) + ",\"target\":\"" +
        json_escape(target) + "\"" + ",\"reason\":\"missing_justification\"" +
        ",\"containmentReason\":\"" + json_escape(containment_reason) + "\"}";
    blocked_event.payloadIsJson = true;
    ctx.append_audit(blocked_event);
    emit_policy_decision("policy.decision.deny",
                         "containment_justification_required");
    return SessionOpenResult::failure(400,
                                      "Containment mode is enabled: provide a "
                                      "justification to open this session");
  }

  emit_policy_decision("policy.decision.allow", "granted");

  AccessGrant grant;
  if (has_resource) {
    grant.id = next_table_numeric_id(ctx, "access_grants");
    grant.policyId = decision.selectedPolicyId;
    grant.profileId = decision.selectedProfileId;
    grant.resourceId = resource.id;
    grant.approvalRef = access_request_id;
    grant.subject = auth->user;
    grant.resourceScope =
        resource.name.empty() ? std::to_string(resource.id) : resource.name;
    grant.grantedAt = now_utc();
    const auto grant_expires_at = checked_epoch_seconds_after(
        now_epoch_seconds(),
        std::max<int64_t>(300, decision.maxDurationSeconds));
    if (!grant_expires_at) {
      return SessionOpenResult::failure(500, "Invalid access grant TTL");
    }
    grant.expiresAt = utc_from_epoch_seconds(*grant_expires_at);
    grant.missionRef = mission_ref;
    grant.status = "issued";
    grant.credentialSource = resource.credentialSource;
    grant.routingConstraint = decision.routingConstraint;
    grant.ticketId = ticket_id;
    grant.purpose = purpose;
    grant.justification = justification;
    grant.mfaRequirement = decision.mfaRequirement;
    if (!insert_access_grant_db(ctx, grant)) {
      return SessionOpenResult::failure(500, "Failed to persist access grant");
    }

    AuditEvent grant_event;
    grant_event.id = ctx.next_audit_id.fetch_add(1);
    grant_event.type = "access.grant.issued";
    grant_event.actor = auth->user;
    grant_event.role = auth->role;
    grant_event.createdAt = now_utc();
    grant_event.payloadJson = access_grant_to_json(grant).dump();
    grant_event.payloadIsJson = true;
    ctx.append_audit(grant_event);
  }

  Session session;
  session.id = ctx.next_session_id.fetch_add(1);
  session.resourceId = resource_id;
  session.accessGrantId = grant.id;
  session.target = target;
  session.user = user;
  session.protocol = protocol;
  session.port = port;
  session.status = "active";
  session.missionRef = mission_ref;
  session.credentialSource =
      has_resource ? resource.credentialSource : std::string("vaulted");
  session.maxDurationSeconds = decision.maxDurationSeconds;
  session.createdAt = now_utc();

  {
    std::lock_guard<std::mutex> lock(ctx.session_mutex);
    ctx.sessions.emplace(session.id, session);
  }
  if (!ctx.insert_session(session))
    return SessionOpenResult::failure(500, "Failed to persist session");
  if (grant.id > 0) {
    update_access_grant_session_binding(ctx, grant.id, session.id);
  }

  AuditEvent event;
  event.id = ctx.next_audit_id.fetch_add(1);
  event.type = "session.create";
  event.actor = auth->user;
  event.role = auth->role;
  event.createdAt = now_utc();
  event.payloadJson = build_session_payload_json(session);
  if (!justification.empty() || !ticket_id.empty() || !purpose.empty() ||
      !purpose_evidence.empty()) {
    if (!event.payloadJson.empty() && event.payloadJson.back() == '}') {
      event.payloadJson.pop_back();
    }
    if (!justification.empty()) {
      event.payloadJson +=
          ",\"justification\":\"" + json_escape(justification) + "\"";
    }
    if (!ticket_id.empty()) {
      event.payloadJson += ",\"ticketId\":\"" + json_escape(ticket_id) + "\"";
    }
    if (!purpose.empty()) {
      event.payloadJson += ",\"purpose\":\"" + json_escape(purpose) + "\"";
    }
    if (!purpose_evidence.empty()) {
      event.payloadJson +=
          ",\"purposeEvidence\":\"" + json_escape(purpose_evidence) + "\"";
    }
    event.payloadJson += "}";
  }
  if (access_request_id > 0) {
    if (!event.payloadJson.empty() && event.payloadJson.back() == '}') {
      event.payloadJson.pop_back();
    }
    event.payloadJson +=
        ",\"accessRequestId\":" + std::to_string(access_request_id) + "}";
  }
  event.payloadIsJson = true;
  ctx.append_audit(event);
  ctx.append_session_dna_entry(session.id, event.id, event.type,
                               event.payloadJson, event.createdAt);
  ctx.append_session_event("session.create", session);

  if (!purpose.empty()) {
    AuditEvent purpose_event;
    purpose_event.id = ctx.next_audit_id.fetch_add(1);
    purpose_event.type = "session.purpose.bound";
    purpose_event.actor = auth->user;
    purpose_event.role = auth->role;
    purpose_event.createdAt = now_utc();
    purpose_event.payloadJson = "{\"sessionId\":" + std::to_string(session.id) +
                                ",\"purpose\":\"" + json_escape(purpose) +
                                "\"}";
    purpose_event.payloadIsJson = true;
    ctx.append_audit(purpose_event);
    ctx.append_session_dna_entry(session.id, purpose_event.id,
                                 purpose_event.type, purpose_event.payloadJson,
                                 purpose_event.createdAt);
  }

  // Compliance signal: track sessions opened without explicit reason.
  if (justification.empty()) {
    AuditEvent reason_event;
    reason_event.id = ctx.next_audit_id.fetch_add(1);
    reason_event.type = "session.create.unjustified";
    reason_event.actor = auth->user;
    reason_event.role = auth->role;
    reason_event.createdAt = now_utc();
    reason_event.payloadJson =
        "{\"sessionId\":" + std::to_string(session.id) + "}";
    reason_event.payloadIsJson = true;
    ctx.append_audit(reason_event);
    ctx.append_session_dna_entry(session.id, reason_event.id, reason_event.type,
                                 reason_event.payloadJson,
                                 reason_event.createdAt);
  }

  SessionOpenResult result;
  result.ok = true;
  result.status = 200;
  result.session = session;
  return result;
}

TunnelSessionCheck check_tunnel_session(AppContext &ctx,
                                        const std::string &user, int session_id,
                                        int resource_id) {
  TunnelSessionCheck check;
  if (session_id <= 0) {
    check.error =
        "Agent tunnels must be tied to a session: open the resource from the "
        "EndoriumFort portal, which checks its access rules (reason, ticket, "
        "purpose, approval) first";
    return check;
  }
  Session session;
  {
    std::lock_guard<std::mutex> lock(ctx.session_mutex);
    auto it = ctx.sessions.find(session_id);
    if (it == ctx.sessions.end()) {
      check.status = 404;
      check.error = "Session not found";
      return check;
    }
    session = it->second;
  }
  if (session.status != "active") {
    check.error = "The session behind this tunnel has ended";
    return check;
  }
  if (session.resourceId != resource_id || session.accessGrantId <= 0) {
    check.error = "The session does not match this resource";
    return check;
  }

  std::string subject;
  std::string status;
  std::string expires_at;
  int policy_id = 0;
  if (ctx.sqlite.is_open()) {
    std::lock_guard<std::mutex> lock(ctx.sqlite.mutex);
    auto stmt = ctx.sqlite.prepare(
        "SELECT subject, status, expires_at, policy_id FROM access_grants "
        "WHERE id=?");
    stmt.bind_int(1, session.accessGrantId);
    if (stmt.step()) {
      subject = stmt.column_text(0);
      status = stmt.column_text(1);
      expires_at = stmt.column_text(2);
      policy_id = stmt.column_int(3);
    }
  }
  // Someone else's session (or one whose grant is unknown) is not usable.
  if (subject.empty() || subject != user) {
    check.error = "The session does not belong to this user";
    return check;
  }
  if (status != "issued") {
    check.error = "The access grant behind this session is no longer valid";
    return check;
  }
  // A JIT policy bounds how long the access lasts; without one a session
  // stays usable until it is terminated, as an SSH session does.
  if (policy_id > 0) {
    const auto expires_epoch = parse_utc_epoch_seconds(expires_at);
    if (!expires_epoch || *expires_epoch <= now_epoch_seconds()) {
      check.error = "The access grant behind this session has expired";
      return check;
    }
    check.grantExpiresEpoch = *expires_epoch;
  }
  check.ok = true;
  check.status = 200;
  return check;
}
