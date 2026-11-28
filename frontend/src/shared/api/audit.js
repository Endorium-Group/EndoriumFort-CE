import { readError, ensureResponseOk, withAuthHeaders } from "./core.js";

export async function fetchAudit() {
  const response = await fetch("/api/audit", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to fetch audit log");
  return response.json();
}

// Search the whole audit log (archives included), newest first. params: limit,
// cursor (previous page's `next`), actor, family, category (failure|admin),
// from, to (YYYY-MM-DD), q, session, facets (true on the first page).
// Returns { items, next, facets }. A cursor too old to resume (its archive was
// purged) throws an error whose `expired` is true.
export async function fetchAuditPage(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (
      value === undefined ||
      value === null ||
      value === "" ||
      value === false
    )
      return;
    query.set(key, value === true ? "1" : String(value));
  });
  const response = await fetch(`/api/audit?${query}`, {
    headers: withAuthHeaders(),
  });
  if (response.status === 410) {
    const error = await readError(
      response,
      "This page of the audit log is no longer available",
    );
    error.expired = true;
    throw error;
  }
  await ensureResponseOk(response, "Failed to search the audit log");
  return response.json();
}

// Statistics over one calendar period, built from the audit log (audit.read).
// params: period (day|month|quarter|year), date (a day, a month or a year
// inside the period), top (length of the "top …" lists). Returns
// { window, previous, totals, previousTotals, bucketUnit, buckets, topActors,
//   topTargets, topEvents, families, truncated }.
export async function fetchReport(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value === undefined || value === null || value === "") return;
    query.set(key, String(value));
  });
  const response = await fetch(`/api/reports?${query}`, {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to build the report");
  return response.json();
}

// The same report as a CSV file (audit.read). Returns { blob, filename }; the
// server journals the export.
export async function fetchReportCsv(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value === undefined || value === null || value === "") return;
    query.set(key, String(value));
  });
  const response = await fetch(`/api/reports/export?${query}`, {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to export the report");
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename="?([^";]+)"?/.exec(disposition);
  return {
    blob: await response.blob(),
    filename: match ? match[1] : "endoriumfort-report.csv",
  };
}

// Tamper-evidence check of the whole audit log file (audit.read):
// { intact, lines, legacyLines, firstBrokenLine, keyed }.
export async function verifyAuditChain() {
  const response = await fetch("/api/audit/verify", {
    headers: withAuthHeaders(),
  });
  await ensureResponseOk(response, "Failed to verify the audit log");
  return response.json();
}

// Per-file / per-folder traceability of a fileshare resource (audit.read):
// the drive journal lines about `path` (own drive or shares alike), with the
// file service's hash-chain check. params: path, owner, from, to (YYYY-MM-DD).
// Returns { events, truncated, scanned, chainIntact, brokenAt, head }.
function fileTraceQuery(params) {
  const query = new URLSearchParams();
  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "")
      query.set(key, String(value));
  });
  return query;
}

export async function fetchFileTrace(resourceId, params = {}) {
  const response = await fetch(
    `/api/resources/${resourceId}/fileshare/audit?${fileTraceQuery(params)}`,
    { headers: withAuthHeaders() },
  );
  await ensureResponseOk(response, "Failed to search the drive journal");
  return response.json();
}

// The same search as a signed evidence pack (Enterprise, evidence.packs).
export async function fetchFileEvidencePack(resourceId, params = {}) {
  const response = await fetch(
    `/api/evidence-packs/fileshare/${resourceId}?${fileTraceQuery(params)}`,
    { headers: withAuthHeaders() },
  );
  await ensureResponseOk(response, "Failed to build the evidence pack");
  return response.json();
}
