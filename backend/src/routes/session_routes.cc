// ─── EndoriumFort — API routes: session open / list / terminate / stream and
// risk preview ─── Split out of the former routes.cc without any logic change.
// The access policy decision and the policy-checked opening live in
// session_policy.cc.

#include "routes_internal.h"

namespace {

int base_risk_score_for_level(const std::string &risk_level) {
  if (risk_level == "critical") return 85;
  if (risk_level == "high") return 70;
  if (risk_level == "medium") return 40;
  return 15;
}

std::string risk_level_for_score(int score) {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 35) return "medium";
  return "low";
}

bool is_off_hours_utc() {
  const std::time_t now = std::time(nullptr);
  std::tm utc_tm{};
#ifdef _WIN32
  gmtime_s(&utc_tm, &now);
#else
  gmtime_r(&now, &utc_tm);
#endif
  return utc_tm.tm_hour < 6 || utc_tm.tm_hour >= 20;
}

}  // namespace

// ══════════════════════════════════════════════════════════════════════
//  Access Requests
// ══════════════════════════════════════════════════════════════════════

// register_access_request_routes moved to pro/access_governance.cc (premium /
// EE only).

// ══════════════════════════════════════════════════════════════════════
//  Sessions
// ══════════════════════════════════════════════════════════════════════

void register_session_routes(CrowApp &app, AppContext &ctx) {
  // GET /api/sessions
  CROW_ROUTE(app, "/api/sessions")([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    if (!has_permission(ctx, *auth, "sessions.read"))
      return crow::response(403, "Forbidden");

    const char *status_param = request.url_params.get("status");
    const char *user_param = request.url_params.get("user");
    const char *target_param = request.url_params.get("target");
    const char *protocol_param = request.url_params.get("protocol");
    const char *sort_param = request.url_params.get("sort");
    auto limit = parse_int_param(request.url_params.get("limit"));
    auto offset = parse_int_param(request.url_params.get("offset"));

    std::string status_filter = status_param ? to_lower(status_param) : "";
    std::string user_filter = user_param ? to_lower(user_param) : "";
    std::string target_filter = target_param ? to_lower(target_param) : "";
    std::string protocol_filter =
        protocol_param ? to_lower(protocol_param) : "";
    std::string sort_order = sort_param ? to_lower(sort_param) : "desc";

    std::vector<Session> snapshot;
    {
      std::lock_guard<std::mutex> lock(ctx.session_mutex);
      snapshot.reserve(ctx.sessions.size());
      for (const auto &entry : ctx.sessions) snapshot.push_back(entry.second);
    }

    // Operators only see the sessions they opened; journal readers see all.
    const auto owners = ctx.access_grant_subjects();
    const auto owner_of = [&owners](const Session &session) {
      const auto it = owners.find(session.accessGrantId);
      return it == owners.end() ? std::string() : it->second;
    };
    const bool sees_all = ctx.has_permission(*auth, "audit.read");

    std::vector<Session> filtered;
    int visible_total = 0;
    for (const auto &session : snapshot) {
      if (!sees_all && owner_of(session) != auth->user) continue;
      ++visible_total;
      if (!status_filter.empty() && to_lower(session.status) != status_filter)
        continue;
      if (!user_filter.empty() && to_lower(session.user) != user_filter)
        continue;
      if (!target_filter.empty() && to_lower(session.target) != target_filter)
        continue;
      if (!protocol_filter.empty() &&
          to_lower(session.protocol) != protocol_filter)
        continue;
      filtered.push_back(session);
    }

    std::sort(filtered.begin(), filtered.end(),
              [&](const Session &a, const Session &b) {
                if (sort_order == "asc") return a.id < b.id;
                return a.id > b.id;
              });

    int start_index = offset.value_or(0);
    if (start_index < 0) start_index = 0;
    int end_index = static_cast<int>(filtered.size());
    if (limit && *limit > 0) {
      // Compute the upper bound in a wider type: start_index and *limit are
      // both client-controlled and can each reach INT_MAX, so start_index +
      // *limit would overflow a signed int (undefined behaviour).
      long long bound = static_cast<long long>(start_index) + *limit;
      end_index = static_cast<int>(std::min<long long>(end_index, bound));
    }
    if (start_index > end_index) start_index = end_index;

    crow::json::wvalue payload;
    payload["status"] = "ok";
    payload["items"] = crow::json::wvalue::list();
    payload["total"] = visible_total;
    payload["count"] = end_index - start_index;
    int index = 0;
    for (int i = start_index; i < end_index; ++i) {
      payload["items"][index] = session_to_json(filtered[i]);
      payload["items"][index]["operator"] = owner_of(filtered[i]);
      ++index;
    }
    return crow::response{payload};
  });

  // GET /api/access-grants
  CROW_ROUTE(app, "/api/sessions")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "sessions.create"))
          return crow::response(403, "Forbidden");
        auto body = crow::json::load(request.body);
        if (!body || body.t() != crow::json::type::Object)
          return crow::response(400, "Invalid JSON body");
        if (!body.has("target") || !body.has("user") || !body.has("protocol"))
          return crow::response(400, "Missing target, user, or protocol");
        if (!json_fields_are_strings(
                body, {"target", "user", "protocol", "justification",
                       "ticketId", "purpose", "purposeEvidence", "missionRef"}))
          return crow::response(400, "Invalid field type");
        for (const char *key : {"resourceId", "accessRequestId", "port"}) {
          if (body.has(key) && body[key].t() != crow::json::type::Number)
            return crow::response(400, "Invalid field type");
        }

        SessionOpenRequest open;
        open.target = body["target"].s();
        open.user = body["user"].s();
        open.protocol = body["protocol"].s();
        if (body.has("justification"))
          open.justification = body["justification"].s();
        if (body.has("ticketId")) open.ticketId = body["ticketId"].s();
        if (body.has("purpose")) open.purpose = body["purpose"].s();
        if (body.has("purposeEvidence"))
          open.purposeEvidence = body["purposeEvidence"].s();
        if (body.has("missionRef")) open.missionRef = body["missionRef"].s();
        if (body.has("resourceId")) open.resourceId = body["resourceId"].i();
        if (body.has("accessRequestId"))
          open.accessRequestId = body["accessRequestId"].i();
        if (body.has("port")) open.port = body["port"].i();
        open.deviceToken = device_token_from_request(request);
        open.clientIp = get_client_ip(request);

        const auto opened = open_session_with_policy(ctx, *auth, open);
        if (!opened.ok) return crow::response(opened.status, opened.error);

        crow::json::wvalue payload = session_to_json(opened.session);
        payload["operator"] = auth->user;
        return crow::response{payload};
      });

  // GET /api/sessions/<int>
  CROW_ROUTE(app, "/api/sessions/<int>")(
      [&ctx](const crow::request &request, int session_id) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!has_permission(ctx, *auth, "sessions.read"))
          return crow::response(403, "Forbidden");
        Session session;
        {
          std::lock_guard<std::mutex> lock(ctx.session_mutex);
          auto it = ctx.sessions.find(session_id);
          if (it == ctx.sessions.end())
            return crow::response(404, "Session not found");
          session = it->second;
        }
        const std::string owner = ctx.session_owner(session);
        // Someone else's session does not exist for an operator.
        if (!ctx.may_see_session(auth->userId, auth->user, auth->role, owner))
          return crow::response(404, "Session not found");
        crow::json::wvalue payload = session_to_json(session);
        payload["operator"] = owner;
        return crow::response{payload};
      });

  // GET /api/sessions/<int>/dna
  CROW_ROUTE(app, "/api/sessions/<int>/terminate")
      .methods(crow::HTTPMethod::Post)(
          [&ctx](const crow::request &request, int session_id) {
            auto auth = ctx.find_auth(request);
            if (!auth) return crow::response(401, "Unauthorized");
            if (!has_permission(ctx, *auth, "sessions.terminate"))
              return crow::response(403, "Forbidden");
            Session existing;
            {
              std::lock_guard<std::mutex> lock(ctx.session_mutex);
              auto it = ctx.sessions.find(session_id);
              if (it == ctx.sessions.end())
                return crow::response(404, "Session not found");
              existing = it->second;
            }
            // Operators end their own sessions; admins may end anyone's.
            const std::string owner = ctx.session_owner(existing);
            if (!ctx.may_operate_session(auth->userId, auth->user, auth->role,
                                         owner))
              return crow::response(404, "Session not found");

            ctx.terminate_session(session_id, auth->user, auth->role,
                                  "session.terminate");
            ctx.close_ssh_for_session(session_id);

            Session updated;
            {
              std::lock_guard<std::mutex> lock(ctx.session_mutex);
              updated = ctx.sessions.at(session_id);
            }
            crow::json::wvalue payload = session_to_json(updated);
            payload["operator"] = owner;
            return crow::response{payload};
          });

  // POST /api/sessions/<int>/elevation/start
  CROW_ROUTE(app, "/api/sessions/stream")([&ctx](const crow::request &request) {
    auto auth = ctx.find_auth(request);
    if (!auth) return crow::response(401, "Unauthorized");
    if (!has_permission(ctx, *auth, "sessions.read"))
      return crow::response(403, "Forbidden");
    const char *since_param = request.url_params.get("since");
    auto since = parse_int_param(since_param).value_or(0);
    auto header = request.get_header_value("Last-Event-ID");
    if (!header.empty()) {
      auto parsed = parse_int_param(header.c_str());
      if (parsed) since = std::max(since, *parsed);
    }

    std::vector<SessionEvent> snapshot;
    {
      std::lock_guard<std::mutex> lock(ctx.event_mutex);
      snapshot.reserve(ctx.session_events.size());
      for (const auto &event : ctx.session_events) {
        if (event.id > since) snapshot.push_back(event);
      }
    }

    // Operators only receive events of the sessions they opened.
    const bool sees_all = ctx.has_permission(*auth, "audit.read");
    const auto owners = sees_all ? std::unordered_map<int, std::string>()
                                 : ctx.access_grant_subjects();

    std::ostringstream body;
    body << "retry: 5000\n";
    int sent = 0;
    for (const auto &event : snapshot) {
      if (!sees_all) {
        const auto parsed = crow::json::load(event.payloadJson);
        const int grant_id = parsed && parsed.has("accessGrantId")
                                 ? static_cast<int>(parsed["accessGrantId"].i())
                                 : 0;
        const auto it = owners.find(grant_id);
        if (it == owners.end() || it->second != auth->user) continue;
      }
      body << "id: " << event.id << "\n";
      body << "event: " << event.type << "\n";
      body << "data: " << event.payloadJson << "\n\n";
      if (++sent >= 100) break;
    }

    crow::response response;
    response.code = 200;
    response.set_header("Content-Type", "text/event-stream");
    response.set_header("Cache-Control", "no-cache");
    response.set_header("Connection", "keep-alive");
    response.body = body.str();
    return response;
  });
  // risk-preview kept in core (advisory; uses core access-decision engine);
  // gated per-route.
  CROW_ROUTE(app, "/api/sessions/risk-preview")
      .methods(crow::HTTPMethod::Post)([&ctx](const crow::request &request) {
        auto auth = ctx.find_auth(request);
        if (!auth) return crow::response(401, "Unauthorized");
        if (!ctx.license_allows_feature("jit.governance"))
          return license_denied_response(ctx, "jit.governance");
        if (!has_permission(ctx, *auth, "sessions.create"))
          return crow::response(403, "Forbidden");

        auto body = crow::json::load(request.body);
        if (!body) return crow::response(400, "Invalid JSON body");

        int resource_id = body.has("resourceId") ? body["resourceId"].i() : 0;
        if (resource_id <= 0) return crow::response(400, "Missing resourceId");
        Resource resource;
        {
          std::lock_guard<std::mutex> lock(ctx.resource_mutex);
          auto it = ctx.resources.find(resource_id);
          if (it == ctx.resources.end())
            return crow::response(404, "Resource not found");
          resource = it->second;
        }
        std::string justification = body.has("justification")
                                        ? std::string(body["justification"].s())
                                        : "";
        std::string ticket_id =
            body.has("ticketId") ? std::string(body["ticketId"].s()) : "";
        std::string purpose =
            body.has("purpose") ? std::string(body["purpose"].s()) : "";
        const auto account = find_user_account_snapshot(ctx, auth->userId)
                                 .value_or(UserAccount{});
        const auto decision = build_access_decision(
            ctx, *auth, account, resource, query_access_policies(ctx),
            query_user_access_profiles(ctx, auth->userId));
        const std::string risk_level = to_lower(resource.riskLevel);
        const bool purpose_required = decision.purposeRequired;
        int score = base_risk_score_for_level(risk_level);
        std::vector<std::string> factors;
        factors.push_back("base:" + risk_level);

        if (decision.requireJustification && justification.empty()) {
          score += 10;
          factors.push_back("missing_justification:+10");
        }
        if (decision.ticketRequired && ticket_id.empty()) {
          score += 10;
          factors.push_back("missing_ticket_required:+10");
        }
        if (purpose_required && purpose.empty()) {
          score += 15;
          factors.push_back("missing_purpose_bound:+15");
        }
        if (!user_meets_mfa_requirement(account, decision.mfaRequirement)) {
          score += 15;
          factors.push_back("mfa_requirement_unmet:+15");
        }
        if (decision.routingConstraint == "relay") {
          std::lock_guard<std::mutex> lock(ctx.relay_mutex);
          if (!ctx.resource_relay_bindings.count(resource.id) ||
              ctx.resource_relay_bindings[resource.id].empty()) {
            score += 12;
            factors.push_back("relay_required_unavailable:+12");
          }
        }
        if (is_off_hours_utc()) {
          score += 10;
          factors.push_back("off_hours_utc:+10");
        }
        for (const auto &factor : decision.factors) {
          factors.push_back(factor);
        }
        if (score < 0) score = 0;
        if (score > 100) score = 100;

        crow::json::wvalue payload;
        payload["status"] = "ok";
        payload["score"] = score;
        payload["timeWindowDenied"] = decision.timeWindowDenied;
        if (decision.timeWindowDenied) {
          payload["timeWindow"] = decision.timeWindow;
          payload["timeWindowPolicy"] = decision.timeWindowPolicy;
        }
        payload["effectiveRiskLevel"] = risk_level_for_score(score);
        payload["resourceRiskLevel"] = risk_level;
        payload["adaptivePolicyEnabled"] = resource.adaptiveAccessPolicy;
        payload["purposeRequired"] = purpose_required;
        payload["ticketRequired"] = decision.ticketRequired;
        payload["justificationRequired"] = decision.requireJustification;
        payload["approvalRequired"] = decision.approvalRequired;
        payload["mfaRequirement"] = decision.mfaRequirement;
        payload["routingConstraint"] = decision.routingConstraint;
        payload["maxDurationSeconds"] = decision.maxDurationSeconds;
        payload["matchedPolicyIds"] = crow::json::wvalue::list();
        for (size_t i = 0; i < decision.matchedPolicyIds.size(); ++i) {
          payload["matchedPolicyIds"][static_cast<int>(i)] =
              decision.matchedPolicyIds[i];
        }
        payload["factors"] = crow::json::wvalue::list();
        for (size_t i = 0; i < factors.size(); ++i) {
          payload["factors"][static_cast<int>(i)] = factors[i];
        }
        return crow::response{payload};
      });

  // POST /api/sessions
}
