/**
 * Typed client for the Clanker Guard HTTP API.
 *
 * The backend is authoritative for scan results, applicability, confidence and
 * risk. Nothing here recomputes any of that.
 */

import { removeStorage } from "./storage";

export type Severity = "critical" | "high" | "medium" | "low" | "unknown" | "none";
export type Applicability =
  | "confirmed_applicability"
  | "validated_behavior"
  | "probable"
  | "potential"
  | "needs_investigation"
  | "not_affected";

export interface Meta {
  tool: string;
  version: string;
  cache: string;
  web_dir: string;
  capabilities: {
    local_scan: boolean;
    network_scan: boolean;
    sbom_scan: boolean;
    llm: boolean;
    agent_push: boolean;
  };
  release: { published: boolean; base_url: string };
  derivations?: { pending: number; failed: number; last_error?: string };
  read_model?: { ready: boolean; pending: number; last_error?: string };
}

export interface Overview {
  has_data: boolean;
  metrics: {
    assets: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    kev: number;
    actionable: number;
    needs_investigation: number;
    total: number;
    /** Application-vulnerability split, separate from OS findings. */
    app_findings: number;
    app_actionable: number;
    app_kev: number;
    os_findings: number;
    os_actionable: number;
  };
  severity: CountRow[];
  priority: Vulnerability[];
  coverage: {
    assessed: number;
    incomplete?: number;
    stale: number;
    failed_recent: number;
    stale_after_days: number;
    last_scan_at?: string;
  };
  /** Aggregated application-assessment coverage (absent when no host carries it). */
  apps?: {
    apps_discovered: number;
    apps_evaluated: number;
    apps_unmapped: number;
    apps_with_findings: number;
    nvd_missing: number;
  };
  activity: ActivityRow[];
  feeds: FeedStatus[];
  limitations: string[];
  errors: string[];
  improvements_available: number;
  reviewed_findings: number;
}

export interface CountRow {
  key: string;
  count: number;
}

export interface ActivityRow {
  id: string;
  kind: string;
  host?: string;
  status: string;
  stage?: string;
  percent: number;
  finished_at?: string;
  findings?: number;
  actionable?: number;
  kev?: number;
  error?: string;
}

export interface FeedStatus {
  source: string;
  last_sync?: string;
  records: number;
  stale: boolean;
}

export interface Evidence {
  kind: string;
  detail: string;
  url?: string;
  source?: string;
}

export interface RiskFactor {
  name: string;
  weight: number;
  detail?: string;
}

export interface Link {
  label: string;
  url: string;
}

export interface Vulnerability {
  id: string;
  finding_id: string;
  report_id: string;
  cve: string;
  aliases?: string[];
  asset: string;
  product: string;
  installed_version: string;
  ecosystem: string;
  severity: Severity;
  affected: Applicability;
  confidence: "high" | "medium" | "low";
  validation_status: string;
  /** Work item derived from this finding, when one exists. Present on the detail only. */
  /** Issues tracked for this finding (normally zero or one). */
  gitlab_tickets?: GitLabTicket[];
  remediation_item?: {
    id: string;
    asset: string;
    team?: string;
    owner?: string;
    state: RemediationState;
    priority: string;
    severity: string;
    category?: string;
    due_at?: string;
    overdue: boolean;
  } | null;
  kev: boolean;
  kev_date_added?: string;
  kev_ransomware?: string;
  epss: number | null;
  epss_percentile: number | null;
  cvss: number | null;
  cvss_vector?: string;
  fixed_version?: string;
  remediation: string;
  source: string;
  advisory_id: string;
  vendor?: string;
  risk_score: number;
  first_seen: string;
  last_seen: string;
  explanation?: string;
  evidence?: Evidence[];
  confidence_increase?: string[];
  confidence_reduction?: string[];
  risk_factors?: RiskFactor[];
  references?: Link[];
  /** Inventory identity (name@version) the finding was correlated from. */
  package_ref?: string;
  analyst?: AnalystState;
  effective_affected?: Applicability;
}

export type Verdict =
  | "confirmed"
  | "false_positive"
  | "needs_investigation"
  | "remediated"
  | "request_verification";

export type ReasonCode =
  | "vendor_patch_installed"
  | "incorrect_identification"
  | "feature_not_enabled"
  | "advisory_not_applicable"
  | "other";

export interface Verification {
  supported: boolean;
  confidence: "high" | "medium" | "low";
  explanation: string;
  evidence: Evidence[];
  original_applicability: string;
  reassessed_applicability?: string;
  changed: boolean;
  category?: string;
}

export interface AnalystState {
  verdict: Verdict;
  applicability: Applicability;
  confidence: string;
  explanation: string;
  evidence?: Evidence[];
  verified_at: string;
}

export interface Feedback {
  id: string;
  finding: {
    id: string;
    cve: string;
    product: string;
    version: string;
    ecosystem: string;
    applicability: string;
  };
  verdict: Verdict;
  reason_code?: ReasonCode;
  reason_text?: string;
  analyst: string;
  created_at: string;
  verification?: Verification;
}

export interface FeedbackResponse {
  feedback: Feedback;
  verification: Verification;
  state: {
    finding_id: string;
    verdict: Verdict;
    applicability: string;
    confidence: string;
    explanation: string;
    verified_at: string;
  } | null;
  improvement_ids: string[];
  note: string;
}

export type ImprovementStatus =
  | "discovered"
  | "researching"
  | "proposed"
  | "testing"
  | "awaiting_approval"
  | "approved"
  | "deployed"
  | "monitoring"
  | "rolled_back"
  | "rejected";

export interface Metrics {
  available: boolean;
  cases: number;
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  precision: number;
  recall: number;
  accuracy: number;
}

export interface CaseResult {
  fixture: string;
  label: string;
  expected: string;
  baseline: string;
  candidate: string;
  pass: boolean;
  note?: string;
}

export interface Evaluation {
  passed: boolean;
  baseline: Metrics;
  candidate: Metrics;
  cases: CaseResult[];
  regressions?: string[];
  fixed_cases?: string[];
  notes?: string[];
  evaluated_at: string;
}

export interface Improvement {
  id: string;
  category: string;
  status: ImprovementStatus;
  title: string;
  problem: string;
  proposed_change: string;
  expected_benefit: string;
  risk_level: "low" | "medium" | "high";
  signature: string;
  affected_findings: string[];
  evidence: Evidence[];
  policy?: Record<string, unknown>;
  policy_notes?: string[];
  evaluation?: Evaluation;
  created_at: string;
  updated_at: string;
  approved_by?: string;
  approved_at?: string;
  deployed_at?: string;
  rolled_back_at?: string;
  rule_id?: string;
  rejected_reason?: string;
}

export interface ImprovementEvent {
  id: number;
  improvement_id: string;
  from: string;
  to: string;
  actor: string;
  note?: string;
  created_at: string;
}

export interface QualityMetrics {
  reviewed: number;
  confirmed: number;
  false_positives: number;
  needs_investigation: number;
  remediated: number;
  verification_supported: number;
  verification_contradicted: number;
  verification_inconclusive: number;
  false_positive_rate: number | null;
  reviewed_rate: number | null;
  findings_considered: number;
  actionable: number;
  needs_investigation_findings: number;
  open_improvements: number;
  deployed_improvements: number;
  rejected_improvements: number;
  notes?: string[];
}

export interface QualityResponse {
  metrics: QualityMetrics;
  improvement_counts: Record<string, number>;
  recent_feedback?: {
    finding_id: string;
    cve: string;
    product: string;
    verdict: Verdict;
    reason?: ReasonCode;
    analyst: string;
    created_at: string;
    supported?: boolean;
    explanation?: string;
  }[];
}

export interface VulnList {
  total: number;
  items: Vulnerability[];
  facets: {
    severity: CountRow[];
    applicability: CountRow[];
    assets: CountRow[];
    /** os | application | service */
    category: CountRow[];
    kev: number;
    fix_available: number;
  };
  applied: Record<string, unknown>;
}

export interface Asset {
  host: string;
  os: string;
  os_version: string;
  arch?: string;
  packages: number;
  findings: number;
  actionable: number;
  critical: number;
  high: number;
  kev: number;
  last_scan: string;
  stale: boolean;
  /** Build that produced the last stored report. */
  scan_tool?: string;
  /** What the enrolled agent reports about itself right now. */
  agent_version?: string;
  /** True when the last report came from a different build than the agent runs. */
  agent_outdated?: boolean;
  /** Present when the asset is an enrolled endpoint that can be rescanned from here. */
  agent_id?: string;
  /** Why a stale asset cannot simply be rescanned. */
  stale_reason?: string;
  mode?: string;
  report_id?: string;
  is_container?: boolean;
}

export interface PackageRow {
  name: string;
  version: string;
  ecosystem: string;
  source: string;
  arch?: string;
  purl?: string;
  patch_status?: string;
  /** Desktop-application inventory fields (Windows registry / MSI / winget). */
  publisher?: string;
  install_date?: string;
  scope?: string;
  product_id?: string;
  pkg_manager_id?: string;
  location?: string;
  evidence_sources?: string[];
  needs_privileges?: boolean;
}

export interface AssetDetail {
  host: string;
  asset: {
    hostname: string;
    os: string;
    os_version: string;
    os_codename?: string;
    kernel?: string;
    arch?: string;
    distro_id?: string;
    is_container?: boolean;
  };
  report_id: string;
  last_scan: string;
  mode: string;
  offline: boolean;
  /** Present when an enrolled agent can be asked to scan this asset. */
  agent_id?: string;
  agent: { version: string; last_scan: string };
  packages: PackageRow[];
  package_count: number;
  packages_truncated: boolean;
  findings: Vulnerability[];
  coverage: Coverage;
  skipped: { check: string; reason: string }[];
  /** Findings not listed because the OS package manager owns the package. */
  suppressed?: string[];
  /** Why this asset's numbers are thin (e.g. Windows coverage limits). */
  coverage_notices?: string[];
  errors: string[];
  policy: { fail_on?: string; fail_on_kev: boolean };
  history: RunSummary[];
}

export type TrendRange = "7d" | "30d" | "90d" | "180d" | "1y" | "all";

export interface AssetTrendPoint {
  scan_id: string;
  report_id: string;
  completed_at: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  unknown: number;
  kev_count: number;
  newly_detected: number | null;
  remediated: number | null;
  reopened: number | null;
  net_change: number | null;
  scan_status: string;
  assessment_complete: boolean;
  tool_version?: string;
  advisory_version?: string;
  advisory_changed: boolean;
  detection_changed: boolean;
  source: string;
  incomplete_reasons?: string[];
}

export interface AssetTrendSummary {
  current_total: number;
  period_start_total: number;
  net_change: number;
  percent_change: number | null;
  newly_detected: number | null;
  remediated: number | null;
  reopened: number | null;
  trend: "improving" | "worsening" | "unchanged" | string;
  advisory_changed: boolean;
  detection_changed: boolean;
  start_scan_id?: string;
  current_scan_id?: string;
}

export interface AssetTrendsResponse {
  asset: string;
  range: TrendRange | string;
  from?: string;
  to?: string;
  points: AssetTrendPoint[];
  summary: AssetTrendSummary | null;
  available: {
    total_snapshots: number;
    first_scan_at?: string;
    last_scan_at?: string;
  };
}

export interface Coverage {
  packages_inspected: number;
  packages_matched: number;
  advisories_checked: number;
  sources_used: string[];
  not_covered?: string[];
  limitations?: string[];
  // Positive coverage statements ("no missing security updates"), never warnings.
  notes?: string[];
  /** Application-assessment coverage; absent when the app engine did not run. */
  apps?: {
    discovered: number;
    normalized: number;
    mapped: number;
    evaluated: number;
    skipped: number;
    unrecognized?: string[];
    candidate_cves: number;
    confirmed_matches: number;
    potential_matches: number;
    excluded_cves: number;
    errors: number;
    intel_freshness?: string;
    duration_millis: number;
  };
}

export interface RunSummary {
  complete?: boolean;
  incomplete_reasons?: string[];
  id: string;
  host: string;
  started_at: string;
  finished_at: string;
  findings: number;
  actionable: number;
  kev_count: number;
  report_id: string;
}

export interface Job {
  id: string;
  kind: string;
  status: "queued" | "running" | "completed" | "failed" | "canceled";
  host?: string;
  started_at: string;
  finished_at?: string;
  stage?: string;
  stage_detail?: string;
  percent: number;
  error?: string;
  report_id?: string;
}

export interface ScanDetail {
  job: Job | null;
  report_available: boolean;
  report_id?: string;
  report?: ReportDoc;
}

export interface WindowsCVEExclusion {
  cve: string;
  status: string;
  reason: string;
  fixed_build?: string;
  kb?: string;
  document?: string;
  method?: string;
}

export interface WindowsDiagnostics {
  assessed_at: string;
  product?: string;
  edition?: string;
  display_version?: string;
  architecture?: string;
  installation_type?: string;
  servicing_channel?: string;
  support_status?: string;
  support_notes?: string[];
  major?: number;
  minor?: number;
  build_number?: string;
  ubr?: number;
  full_build?: string;
  build_valid: boolean;
  installed_update_count: number;
  installed_update_sources?: Record<string, number>;
  missing_update_count: number;
  hidden_update_count?: number;
  pending_reboot?: boolean;
  pending_reboot_reasons?: string[];
  partial_install_detected?: boolean;
  binary_version_mismatches?: string[];
  offline_catalog_used?: boolean;
  wua_status?: string;
  collector_status?: Record<string, string>;
  advisory_synced_at?: string;
  advisory_freshness?: string;
  advisory_documents: number;
  advisory_oldest?: string;
  advisory_newest?: string;
  fixed_build_fixes: number;
  cves_evaluated: number;
  cves_excluded: number;
  confirmed_vulnerable: number;
  wua_findings: number;
  build_findings: number;
  duplicate_evidence: number;
  uncertain_assessments: number;
  excluded?: WindowsCVEExclusion[];
  reopened: number;
  remediated: number;
  warnings?: string[];
  build_confidence?: string;
}

export interface ReportDoc {
  schema_version: string;
  report_id: string;
  metadata: {
    tool_version: string;
    started_at: string;
    finished_at?: string;
    mode: string;
    host: string;
    offline: boolean;
    complete?: boolean;
    incomplete_reasons?: string[];
    evidence_completeness?: Record<string, { complete: boolean; reasons?: string[] }>;
    errors?: string[];
    skipped_checks?: { check: string; reason: string }[];
    coverage: Coverage;
    policy?: { fail_on_severity?: string; fail_on_kev?: boolean };
  };
  inventory: { asset: Record<string, unknown>; packages: PackageRow[] };
  findings: unknown[];
  summary: {
    total: number;
    by_severity: Record<string, number>;
    by_affected: Record<string, number>;
    kev_count: number;
    actionable: number;
    not_affected: number;
  };
  windows_diagnostics?: WindowsDiagnostics;
}

export type IntelSyncStatus =
  | "not_initialized"
  | "queued"
  | "connecting"
  | "downloading"
  | "validating"
  | "processing"
  | "importing"
  | "indexing"
  | "finalizing"
  | "up_to_date"
  | "stale"
  | "failed"
  | "cancelled"
  | "on_demand"
  | "disabled";

export interface IntelSyncSource {
  source: string;
  name: string;
  description: string;
  depends_on: string;
  status: IntelSyncStatus;
  stage?: string;
  percent: number; // -1 = unknown
  bytes: number;
  expected_bytes: number;
  records: number;
  expected_records: number;
  job_id?: string;
  trigger?: string;
  actor?: string;
  started_at?: string;
  updated_at?: string;
  last_attempt?: string;
  last_success?: string;
  last_error?: string;
  freshness: string; // current | approaching | stale | never | n_a
  dataset_records: number;
  dataset_available: boolean;
  next_scheduled?: string;
}

export interface IntelSyncView {
  sources: IntelSyncSource[];
  running: number;
  up_to_date: number;
  stale: number;
  failed: number;
  never_synced: number;
  readiness: { ready: boolean; notes: string[] };
  updated_at: string;
}

export interface IntelSyncHistoryRow {
  seq: number;
  source: string;
  status: string;
  mode: string;
  started_at: string;
  finished_at: string;
  total_seen: number;
  imported: number;
  updated: number;
  failed: number;
  detail: string;
  trigger: string;
  actor: string;
}

export interface FeedResponse {
  feeds: FeedStatus[];
  counts: { advisories: number; kev: number; epss: number };
  /** Whether the operator's NVD API key is configured (never the key itself). */
  nvd_api_key_configured?: boolean;
}

export interface AgentTask {
  id: string;
  agent_id: string;
  kind: string;
  status: "queued" | "running" | "done" | "failed";
  requested_at: string;
  started_at?: string;
  finished_at?: string;
  note?: string;
  report_id?: string;
}

export interface EnrolledAgent {
  id: string;
  host: string;
  os: string;
  version: string;
  state: "enrolled" | "idle" | "scanning" | "reporting" | "error";
  phase: string;
  percent: number;
  message: string;
  findings: number;
  last_report_id: string;
  enrolled_at: string;
  last_seen?: string;
  seconds_since_seen?: number;
  online: boolean;
  /** True while the agent holds a claim request, i.e. it can accept work now. */
  watching: boolean;
  revoked: boolean;
  task?: AgentTask;
}

export interface ScanTargetTask {
  id: string;
  agent_id: string;
  kind: string;
  status: "queued" | "running" | "done" | "failed";
  requested_at: string;
  started_at?: string;
  finished_at?: string;
  note?: string;
  report_id?: string;
}

export interface ScanTarget {
  agent_id: string;
  host: string;
  ip_address?: string;
  os: string;
  os_version?: string;
  group: string;
  tags: string[];
  online: boolean;
  watching: boolean;
  agent_state: string;
  agent_version?: string;
  last_scan?: string;
  scan_status: "never" | "completed" | "failed" | "scanning" | "queued";
  findings: number;
  actionable: number;
  critical: number;
  high: number;
  kev: number;
  severity: "critical" | "high" | "medium" | "low" | "none";
  stale: boolean;
  task?: ScanTargetTask;
}

export interface ScanTargetFacet {
  value: string;
  count: number;
}

export interface ScanTargetsResponse {
  items: ScanTarget[];
  total: number;
  all_total: number;
  page: number;
  page_size: number;
  pages: number;
  facets: {
    os: ScanTargetFacet[];
    groups: ScanTargetFacet[];
    tags: ScanTargetFacet[];
    scan_statuses: ScanTargetFacet[];
  };
}

export interface ScanTargetQuery {
  q?: string;
  os?: string;
  group?: string;
  tag?: string;
  connectivity?: string;
  last_scan?: string;
  severity?: string;
  scan_status?: string;
  sort?: string;
  order?: string;
  page?: number;
  page_size?: number;
}

export interface ScanTargetSummary {
  total: number;
  online: number;
  offline: number;
  scanning: number;
  queued: number;
  failed: number;
  never_scanned: number;
  with_findings: number;
  critical: number;
  high: number;
  critical_or_high: number;
  unavailable: number;
  sample_hosts: string[];
}

export interface ScanBatchResponse {
  accepted: { agent_id: string; task_id: string; created: boolean }[];
  errors: { agent_id: string; message: string }[];
  created: number;
  already_pending: number;
  failed: number;
}

export interface AgentTaskStatus {
  agent_id: string;
  host: string;
  os?: string;
  online: boolean;
  watching: boolean;
  state: string;
  phase?: string;
  percent?: number;
  task_id: string;
  status: "queued" | "running" | "done" | "failed";
  report_id?: string;
  note?: string;
}

export interface AgentsResponse {
  local: { host: string; version: string; cache_path: string; platform: string; installed: boolean; last_scan?: string };
  endpoints: {
    host: string;
    scan_tool?: string;
    agent_version?: string;
    last_scan: string;
    os: string;
    os_version: string;
    findings: number;
    mode: string;
  }[];
  install: {
    published: boolean;
    version: string;
    base_url: string;
    commands?: Record<string, string>;
    oneoff_commands?: Record<string, string>;
    keeps_available?: boolean;
    build_steps?: string[];
  };
  fleet: {
    server_url: string;
    enroll_token: string;
    reachable_window: string;
    count: number;
    enrolled: EnrolledAgent[];
  };
  managed_mode: boolean;
  managed_note: string;
}

export interface Settings {
  policy: { fail_on: string; fail_on_kev: boolean };
  offline_default: boolean;
  release_base: string;
  cache_path: string;
  tool_version: string;
  token_required: boolean;
  password_required?: boolean;
  webhook_secret_set?: boolean;
  auth?: { required: boolean; session_ttl: string; session_idle_ttl?: string; auth_file: string };
  capabilities: Record<string, boolean>;
}

/**
 * Result of GET /api/auth/session. `required` is false for a loopback server
 * with no credential configured, which is the one case the UI renders without
 * asking for anything.
 */
export interface AuthSession {
  authenticated: boolean;
  required: boolean;
  /** "password" for an account cookie, "token" for the deployment API token. */
  principal?: "password" | "token" | "local" | string;
  username?: string;
  full_name?: string;
  email?: string;
  organization?: string;
  /** Current role, read from the server on each probe. */
  role?: "viewer" | "operator" | "admin" | "";
  permissions?: { read: boolean; write: boolean; admin: boolean };
  expires_at?: string;
  session_ttl?: string;
  session_idle_ttl?: string;
  methods: { password: boolean; token: boolean };
}

/** Self-service account view returned by GET/PATCH /api/account. */
export interface AccountProfile {
  authenticated: boolean;
  principal: "password" | "token" | "local" | string;
  username: string;
  full_name: string;
  display_name: string;
  email: string;
  organization: string;
  role: "" | "viewer" | "operator" | "admin";
  permissions: { read: boolean; write: boolean; admin: boolean };
  application: string;
  created_at?: string;
  updated_at?: string;
  can_edit_profile: boolean;
  can_change_password: boolean;
  security: { session_ttl?: string; session_idle_ttl?: string; active_sessions?: number };
}

export interface AuthSessionInfo {
  id: string;
  username?: string;
  issued_at: string;
  last_seen_at: string;
  expires_at: string;
  current: boolean;
}

export interface AskResponse {
  answer: string;
  citations: { id: string; cve: string; product: string; severity: string; affected: string; advisory_url: string }[];
  grounding: { report_id: string; host: string; generated_by: string; llm_used: boolean; note: string };
}

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/**
 * Turn an API failure into an operator-facing sentence. Raw codes such as
 * `invalid_transition` or backend field names should not be the whole message
 * a dashboard user sees; known conflicts get an actionable explanation while
 * unrecognised errors keep the server's already-readable text.
 */
export function friendlyError(err: unknown, fallback = "The request failed."): string {
  if (err instanceof ApiError) {
    switch (err.code) {
      case "invalid_transition":
        return "This item changed state elsewhere. Reload the page and try again.";
      case "insufficient_role":
        return "Your account role does not allow this action.";
      case "cross_site_request":
        return "This action must be started from the dashboard itself.";
      case "asset_mismatch":
        return "That finding belongs to a different asset than the one selected.";
      case "mode_mismatch":
        return "The automation policy changed. Reload before running it.";
      case "self_promotion":
        return "Administrators cannot change their own role; ask another administrator.";
      case "self_delete":
        return "You cannot delete the account you are signed in with.";
      case "provider_error":
        return err.message || fallback;
    }
    return err.message || fallback;
  }
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

// The legacy browser token key is removed on load. Admin tokens are kept in
// memory only for the current tab, never persisted in localStorage where any
// XSS payload could read them. Password sign-in (HttpOnly cookie) is the
// browser path; scripts and agents use X-Guard-Token directly.
const LEGACY_TOKEN_KEY = "clanker-guard.token";
removeStorage(LEGACY_TOKEN_KEY);
let memoryToken = "";

export function getToken(): string {
  return memoryToken;
}

export function setToken(token: string): void {
  memoryToken = token;
  // Ensure a token left by an older build never lingers in browser storage.
  removeStorage(LEGACY_TOKEN_KEY);
}

// useAsync installs its unmount AbortSignal for the synchronous duration of an
// API call so fetch requests can be canceled without threading an option
// through every client method.
let ambientSignal: AbortSignal | undefined;

export function withAbortSignal<T>(signal: AbortSignal, fn: () => Promise<T>): Promise<T> {
  ambientSignal = signal;
  try {
    return fn();
  } finally {
    ambientSignal = undefined;
  }
}

function fetchWithTimeout(
  path: string,
  init: RequestInit | undefined,
  timeoutMs: number,
): Promise<{ res: Response; cleanup: () => void }> {
  const controller = new AbortController();
  let timedOut = false;
  let abortedByCaller = false;
  const callerSignal = init?.signal ?? ambientSignal;
  const onCallerAbort = () => {
    abortedByCaller = true;
    controller.abort();
  };
  if (callerSignal) {
    if (callerSignal.aborted) {
      abortedByCaller = true;
      controller.abort();
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const cleanup = () => {
    window.clearTimeout(timer);
    callerSignal?.removeEventListener("abort", onCallerAbort);
  };
  return fetch(path, { ...init, headers: init?.headers, signal: controller.signal, credentials: "same-origin" })
    .then((res) => ({ res, cleanup }))
    .catch((err) => {
      cleanup();
      if (timedOut) {
        throw new ApiError(0, "timeout", `The request timed out after ${Math.round(timeoutMs / 1000)}s. Try again.`);
      }
      if (abortedByCaller) throw new ApiError(0, "aborted", "The request was canceled.");
      throw err;
    });
}

async function request<T>(path: string, init?: RequestInit & { timeoutMs?: number }): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  if (init?.body) headers.set("Content-Type", "application/json");
  const token = getToken();
  if (token) headers.set("X-Guard-Token", token);
  const timeoutMs = init?.timeoutMs ?? 30_000;
  const { timeoutMs: _ignored, ...fetchInit } = init ?? {};

  let res: Response;
  let cleanup = () => {};
  try {
    // same-origin: the session cookie is scoped to this origin and must travel
    // with the request. Credentials are never attached to another origin.
    const result = await fetchWithTimeout(path, { ...fetchInit, headers }, timeoutMs);
    res = result.res;
    cleanup = result.cleanup;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(0, "network_error", "Cannot reach the Clanker Guard API. Is `clanker vuln serve` running?");
  }
  try {
    return await finishRequest<T>(path, res);
  } finally {
    cleanup();
  }
}

async function finishRequest<T>(path: string, res: Response): Promise<T> {
  // 401 on the auth endpoints is an ordinary answer (no session yet, wrong
  // password), not "your credential was rejected": dispatching the recovery
  // event for those would re-enter the probe that produced them.
  // /api/health is unauthenticated by design: a 401 from it is not an authentication
  // event, and firing the recovery flow from a liveness probe would sign the operator
  // out over a meaningless response.
  if (res.status === 401 && !path.startsWith("/api/auth/") && path !== "/api/health") {
    window.dispatchEvent(new CustomEvent("guard:unauthorized"));
  }
  if (!res.ok) {
    let code = "http_error";
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = (await res.json()) as { error?: string; code?: string };
      if (body.error) message = body.error;
      if (body.code) code = body.code;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, code, message);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

function qs(params: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === "" || v === false) continue;
    search.set(k, String(v));
  }
  const s = search.toString();
  return s ? `?${s}` : "";
}

/**
 * Fetch a file with the API token and save it.
 *
 * Export endpoints are authenticated, so a plain <a href> would navigate to a
 * 401 JSON body instead of downloading (the browser does not attach custom
 * headers to link navigations). Everything therefore goes through fetch + Blob.
 */
export async function downloadFile(path: string, fallbackName: string): Promise<string> {
  const headers = new Headers();
  const token = getToken();
  if (token) headers.set("X-Guard-Token", token);
  const controller = new AbortController();
  let timedOut = false;
  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, 120_000);
  let res: Response;
  try {
    res = await fetch(path, { headers, credentials: "same-origin", signal: controller.signal });
  } catch {
    window.clearTimeout(timer);
    if (timedOut) throw new ApiError(0, "timeout", "The download timed out. Try again.");
    throw new ApiError(0, "network_error", "Cannot reach the Clanker Guard API.");
  }
  if (!res.ok) {
    window.clearTimeout(timer);
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, "download_failed", message);
  }
  const disposition = res.headers.get("Content-Disposition") ?? "";
  const match = /filename="?([^";]+)"?/.exec(disposition);
  const filename = match?.[1] ?? fallbackName;
  let blob: Blob;
  try {
    blob = await res.blob();
  } catch {
    if (timedOut) throw new ApiError(0, "timeout", "The download timed out. Try again.");
    throw new ApiError(0, "download_failed", "The download did not finish.");
  } finally {
    window.clearTimeout(timer);
  }
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  // Revoke on the next tick so Safari has time to start the download.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return filename;
}

export type ReportExportFormat = "json" | "markdown" | "sarif" | "html" | "csv" | "cyclonedx";

export async function downloadReportExport(id: string, format: ReportExportFormat): Promise<string> {
  const ext = format === "markdown" ? "md" : format;
  // The inventory exports carry their own names: a CSV of installed software is
  // not "the report".
  const fallback =
    format === "csv"
      ? `clanker-guard-${id}-software.csv`
      : format === "cyclonedx"
        ? `clanker-guard-${id}.cdx.json`
        : `clanker-guard-${id}.${ext}`;
  return downloadFile(`/api/reports/${encodeURIComponent(id)}/export?format=${format}`, fallback);
}

/**
 * Environment-wide software asset list: every host with a stored assessment, one
 * row per installed package. CSV for asset registers/CMDB imports, CycloneDX for
 * SBOM tooling (one host at a time).
 */
export async function downloadSoftwareInventory(options: { format: "csv" | "cyclonedx"; host?: string }): Promise<string> {
  const params = new URLSearchParams({ format: options.format });
  if (options.host) params.set("host", options.host);
  const fallback =
    options.format === "cyclonedx"
      ? `clanker-guard-software-${options.host ?? "inventory"}.cdx.json`
      : "clanker-guard-software-inventory.csv";
  return downloadFile(`/api/software/export?${params.toString()}`, fallback);
}

export async function downloadFeedbackExport(): Promise<string> {
  return downloadFile("/api/feedback/export", "clanker-guard-feedback.json");
}

export const api = {
  meta: () => request<Meta>("/api/meta"),
  health: () => request<{ status: string; version?: string; uptime?: string }>("/api/health"),
  // Auth: the session probe is deliberately unauthenticated so the login screen
  // can tell "needs sign-in" from "unreachable" before it has credentials.
  session: () => request<AuthSession>("/api/auth/session"),
  login: (username: string, password: string) =>
    request<AuthSession>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<{ authenticated: boolean }>("/api/auth/logout", { method: "POST" }),
  sessions: () =>
    request<{ sessions: AuthSessionInfo[]; session_ttl: string; session_idle_ttl: string }>("/api/auth/sessions"),
  logoutAll: () =>
    request<{ authenticated: boolean; revoked: number }>("/api/auth/logout-all", { method: "POST" }),
  account: () => request<AccountProfile>("/api/account"),
  updateAccount: (body: { full_name?: string; email?: string; organization?: string }) =>
    request<AccountProfile>("/api/account", { method: "PATCH", body: JSON.stringify(body) }),
  changePassword: (body: { current_password: string; new_password: string }) =>
    request<{ changed: boolean; sessions_invalidated: boolean; expires_at?: string }>("/api/account/password", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  revokeOtherSessions: () =>
    request<{ revoked: number; current_kept: boolean }>("/api/account/sessions/revoke-others", { method: "POST" }),
  revokeUserSessions: (username: string) =>
    request<{ username: string; revoked: number }>(
      `/api/users/${encodeURIComponent(username)}/sessions/revoke`,
      { method: "POST" },
    ),
  overview: () => request<Overview>("/api/overview"),
  assets: () => request<{ items: Asset[]; total: number }>("/api/assets"),
  asset: (host: string) => request<AssetDetail>(`/api/assets/${encodeURIComponent(host)}`),
  assetTrends: (host: string, range: TrendRange = "30d") =>
    request<AssetTrendsResponse>(`/api/assets/${encodeURIComponent(host)}/vulnerability-trends?range=${encodeURIComponent(range)}`),
  vulnerabilities: (params: {
    q?: string;
    severity?: string;
    applicability?: string;
    /** os | application | service */
    category?: string;
    kev?: boolean;
    fix?: string;
    asset?: string;
    sort?: string;
    order?: string;
    limit?: number;
    offset?: number;
  }) => request<VulnList>(`/api/vulnerabilities${qs(params)}`),
  vulnerability: (id: string) => request<Vulnerability>(`/api/vulnerabilities/${encodeURIComponent(id)}`),
  scans: () => request<{ jobs: Job[]; runs: RunSummary[]; active: number; runs_truncated?: boolean; runs_limit?: number }>("/api/scans"),
  scan: (id: string) => request<ScanDetail>(`/api/scans/${encodeURIComponent(id)}`),
  startScan: (body: {
    kind: "local" | "network" | "sbom";
    offline?: boolean;
    include_not_affected?: boolean;
    fail_on?: string;
    fail_on_kev?: boolean;
    // network
    scope_yaml?: string;
    scope_file?: string;
    targets?: string[];
    authorized?: boolean;
    // software / container
    sbom_path?: string;
    image?: string;
  }) => request<Job>("/api/scans", { method: "POST", body: JSON.stringify(body) }),
  cancelScan: (id: string) => request<{ id: string; status: string }>(`/api/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
  reports: () => request<{ items: RunSummary[]; total: number; limit?: number; truncated?: boolean }>("/api/reports"),
  report: (id: string) => request<ReportDoc>(`/api/reports/${encodeURIComponent(id)}`),
  exportUrl: (id: string, format: "json" | "markdown" | "sarif" | "html") =>
    `/api/reports/${encodeURIComponent(id)}/export?format=${format}`,
  feeds: () => request<FeedResponse>("/api/feeds"),
  intelSync: () => request<IntelSyncView>("/api/intel/sync"),
  intelSyncHistory: (params: { source?: string; outcome?: string; limit?: number }) =>
    request<{ items: IntelSyncHistoryRow[]; total: number }>(`/api/intel/sync/history${qs(params)}`),
  intelSyncStart: (source: string) =>
    request<{ job_id: string; source: string; accepted: boolean }>(`/api/intel/sync/${encodeURIComponent(source)}`, {
      method: "POST",
    }),
  intelSyncCancel: (source: string) =>
    request<{ cancelled: boolean }>(`/api/intel/sync/${encodeURIComponent(source)}/cancel`, { method: "POST" }),
  nvdKey: (apiKey: string) =>
    request<{ configured: boolean }>("/api/settings/nvd-key", {
      method: "PUT",
      body: JSON.stringify({ api_key: apiKey }),
    }),
  updateFeeds: () => request<Job>("/api/feeds/update", { method: "POST" }),
  agents: () => request<AgentsResponse>("/api/agents"),
  // Remediation orchestration
  // AI providers, credentials and issue automation. Credentials are write-only from the
  // browser's point of view: the API returns a mask, never the key.
  aiSettings: () => request<AIState>("/api/settings/ai"),
  saveAISettings: (body: Partial<Pick<AISettings, "provider" | "model" | "reasoning_effort" | "endpoint" | "api_version" | "allow_preview">>) =>
    request<{ settings: AISettings; credential: AICredential }>("/api/settings/ai", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  saveAICredential: (provider: string, api_key: string) =>
    request<{ credential: AICredential }>("/api/settings/ai/credential", {
      method: "PUT",
      body: JSON.stringify({ provider, api_key }),
    }),
  deleteAICredential: (provider: string) =>
    request<{ credential: AICredential }>(`/api/settings/ai/credential?provider=${encodeURIComponent(provider)}`, {
      method: "DELETE",
    }),
  testAI: () =>
    request<{ connected: boolean; detail: string; settings: AISettings }>("/api/settings/ai/test", { method: "POST" }),
  // GET is cache-only and side-effect free. Refreshing the provider catalog is an
  // explicit admin POST.
  aiModels: (provider: string) =>
    request<{ provider: string; models: AIModel[]; total: number; stale: boolean; source: string; warning?: string; fetched_at?: string }>(
      `/api/settings/ai/models?provider=${encodeURIComponent(provider)}`,
    ),
  refreshAIModels: (provider: string) =>
    request<{ provider: string; models: AIModel[]; total: number; stale: boolean; source: string; warning?: string; fetched_at?: string }>(
      "/api/settings/ai/models/refresh",
      { method: "POST", body: JSON.stringify({ provider }) },
    ),
  automation: () =>
    request<{ config: AutomationConfig; modes: AutomationMode[]; store_dir: string; gitlab_project: number }>(
      "/api/settings/automation",
    ),
  saveAutomation: (config: AutomationConfig) =>
    request<{ config: AutomationConfig }>("/api/settings/automation", { method: "PUT", body: JSON.stringify(config) }),
  previewIssue: (finding_id: string) =>
    request<AutomationResult>("/api/settings/automation/preview", {
      method: "POST",
      body: JSON.stringify({ finding_id }),
    }),
  runAutomation: (mode: AutomationMode, confirm: boolean) =>
    request<{ mode: AutomationMode; results: AutomationResult[]; created: number; total: number }>(
      "/api/settings/automation/run",
      { method: "POST", body: JSON.stringify({ mode, confirm }) },
    ),
  automationAudit: (limit = 100) =>
    request<{ entries: AutomationAuditEntry[]; total: number }>(`/api/settings/automation/audit?limit=${limit}`),
  remediationSummary: () => request<RemediationSummary>("/api/remediation/summary"),
  remediation: (params: { team?: string; state?: string; owner?: string; asset?: string; overdue?: boolean } = {}) =>
    request<{ items: RemediationItem[]; total: number }>(`/api/remediation${qs(params)}`),
  ownership: (asset: string) => request<Ownership>(`/api/ownership/${encodeURIComponent(asset)}`),
  acceptRisk: (id: string, body: { reason: string; days?: number; until?: string }) =>
    request<{ item: RemediationItem }>(`/api/remediation/${encodeURIComponent(id)}/accept`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  remediationGroups: (params: { team?: string; state?: string; owner?: string; asset?: string; overdue?: boolean } = {}) =>
    request<{ items: RemediationGroup[]; total: number; findings: number }>(`/api/remediation/groups${qs(params)}`),
  metrics: () => request<ProcessMetrics>("/api/metrics"),
  runMaintenance: () => request<{ ok: boolean }>("/api/maintenance/run", { method: "POST" }),
  backup: () => request<{ path: string; name: string }>("/api/maintenance/backup", { method: "POST" }),
  accessMe: () => request<AccessMe>("/api/access/me"),
  users: () => request<{ items: Account[]; total: number; note?: string }>("/api/users"),
  createUser: (body: {
    username: string;
    password: string;
    role: string;
    full_name?: string;
    email?: string;
    organization?: string;
  }) => request<{ user: Account }>("/api/users", { method: "POST", body: JSON.stringify(body) }),
  updateUser: (username: string, body: { role?: string; disabled?: boolean; password?: string }) =>
    request<{ user: Account }>(`/api/users/${encodeURIComponent(username)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteUser: (username: string) =>
    request<{ deleted: string }>(`/api/users/${encodeURIComponent(username)}`, { method: "DELETE" }),
  /** Claim or risk-accept every open finding behind one upgrade. */
  remediationGroupAction: (body: {
    asset: string;
    product: string;
    fixed_version: string;
    item_ids?: string[];
    action: "claim" | "accept";
    reason?: string;
    days?: number;
  }) => request<{ changed: number; action: string }>("/api/remediation/groups/action", { method: "POST", body: JSON.stringify(body) }),
  audit: (opts: { limit?: number; action?: string; actor?: string } = {}) =>
    request<{ items: AuditEntry[]; total: number; actions: string[] }>(
      `/api/audit${qs({ limit: opts.limit, action: opts.action, actor: opts.actor })}`,
    ),
  gitlabConfig: () => request<GitLabConfig>("/api/integrations/gitlab"),
  saveGitLab: (body: {
    enabled?: boolean;
    url?: string;
    token?: string;
    clear_token?: boolean;
    project_id?: number;
    labels?: string[];
    assignee?: string;
    timeout_seconds?: number;
    allow_insecure_http?: boolean;
  }) => request<GitLabConfig>("/api/integrations/gitlab", { method: "PUT", body: JSON.stringify(body) }),
  testGitLab: (body: { url?: string; token?: string; project_id?: number; allow_insecure_http?: boolean } = {}) =>
    request<GitLabVerifyResult>("/api/integrations/gitlab/test", { method: "POST", body: JSON.stringify(body) }),
  gitlabProjects: (search?: string) =>
    request<{ items: GitLabProject[]; total: number }>(
      `/api/integrations/gitlab/projects${qs({ search })}`,
    ),
  gitlabUsers: (search?: string) =>
    request<{ items: { id: number; username: string; name: string }[]; total: number }>(
      `/api/integrations/gitlab/users${qs({ search })}`,
    ),
  gitlabPreview: (findingId: string) =>
    request<{
      title: string;
      description: string;
      plan: RemediationPlan;
      labels: string[];
      label_field: string;
      project_id: number;
      finding_key: string;
    }>(
      "/api/integrations/gitlab/preview",
      { method: "POST", body: JSON.stringify({ finding_id: findingId }) },
    ),
  createGitLabTicket: (body: {
    finding_id: string;
    project_id?: number;
    title?: string;
    description?: string;
    labels?: string[];
    assignee_id?: number;
  }) =>
    request<{ ticket: GitLabTicket; created: boolean; reused: boolean; message: string }>(
      "/api/integrations/gitlab/tickets",
      { method: "POST", body: JSON.stringify(body) },
    ),
  /** One ticket per remediation action (a Windows KB, or a product upgrade). */
  createGitLabGroupTicket: (body: { asset: string; product: string; fixed_version: string; item_ids?: string[] }) =>
    request<{ ticket: GitLabTicket; created: boolean; reused: boolean; message: string; cves: number }>(
      "/api/integrations/gitlab/group-tickets",
      { method: "POST", body: JSON.stringify(body) },
    ),
  ticketingGroupTicket: (
    provider: string,
    body: { asset: string; product: string; fixed_version: string; item_ids?: string[] },
  ) =>
    request<{ ticket: GitLabTicket; created: boolean; reused: boolean; message: string; cves: number }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/group-ticket`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  refreshGitLabTicket: (id: string) =>
    request<{ ticket: GitLabTicket }>(`/api/integrations/gitlab/tickets/${encodeURIComponent(id)}/refresh`, {
      method: "POST",
    }),
  // Provider-neutral ticketing API (GitLab and GitHub Issues adapters).
  ticketingProviders: () =>
    request<{ items: TicketingProviderInfo[]; total: number }>("/api/integrations/ticketing/providers"),
  ticketingConfig: (provider: string) =>
    request<GitLabConfig>(`/api/integrations/ticketing/${encodeURIComponent(provider)}`),
  saveTicketing: (provider: string, body: TicketingUpdate) =>
    request<GitLabConfig>(`/api/integrations/ticketing/${encodeURIComponent(provider)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  testTicketing: (
    provider: string,
    body: { url?: string; token?: string; project_id?: number; repository?: string; allow_insecure_http?: boolean } = {},
  ) =>
    request<GitLabVerifyResult>(`/api/integrations/ticketing/${encodeURIComponent(provider)}/test`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  ticketingProjects: (provider: string, search?: string) =>
    request<{ items: GitLabProject[]; total: number }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/projects${qs({ search })}`,
    ),
  ticketingUsers: (provider: string, search?: string) =>
    request<{ items: { id: number; username: string; name: string }[]; total: number }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/users${qs({ search })}`,
    ),
  ticketingPreview: (provider: string, findingId: string) =>
    request<{
      provider?: string;
      title: string;
      description: string;
      plan: RemediationPlan;
      labels: string[];
      label_field: string;
      project_id: number;
      repository?: string;
      target_id?: string;
      finding_key: string;
    }>(`/api/integrations/ticketing/${encodeURIComponent(provider)}/preview`, {
      method: "POST",
      body: JSON.stringify({ finding_id: findingId }),
    }),
  createTicketingTicket: (
    provider: string,
    body: {
      finding_id: string;
      project_id?: number;
      repository?: string;
      target_id?: string;
      title?: string;
      description?: string;
      labels?: string[];
      assignee_id?: number;
      assignee?: string;
    },
  ) =>
    request<{ ticket: GitLabTicket; created: boolean; reused: boolean; message: string }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  ticketingTickets: (provider: string, findingKey?: string) =>
    request<{ items: GitLabTicket[]; total: number }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets${qs({ finding_key: findingKey })}`,
    ),
  refreshTicketingTicket: (provider: string, id: string) =>
    request<{ ticket: GitLabTicket }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets/${encodeURIComponent(id)}/refresh`,
      { method: "POST" },
    ),
  closeTicketingTicket: (provider: string, id: string) =>
    request<{ ticket: GitLabTicket }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets/${encodeURIComponent(id)}/close`,
      { method: "POST" },
    ),
  reopenTicketingTicket: (provider: string, id: string) =>
    request<{ ticket: GitLabTicket }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets/${encodeURIComponent(id)}/reopen`,
      { method: "POST" },
    ),
  commentTicketingTicket: (provider: string, id: string, body: string) =>
    request<{ ok: boolean }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets/${encodeURIComponent(id)}/comments`,
      { method: "POST", body: JSON.stringify({ body }) },
    ),
  ownershipOverview: (opts: { triage?: boolean } = {}) =>
    request<{ items: AssetOwnershipRow[]; total: number }>(`/api/ownership${qs({ triage: opts.triage })}`),
  bulkOwnership: (body: {
    assets: string[];
    team: string;
    owner?: string;
    exposure?: string;
    environment?: string;
    criticality?: string;
    contact?: string;
  }) =>
    request<{ updated: string[]; failed: Record<string, string>; total: number }>("/api/ownership/bulk", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  saveOwnership: (asset: string, body: Partial<Ownership>) =>
    request<Ownership>(`/api/ownership/${encodeURIComponent(asset)}`, { method: "PUT", body: JSON.stringify(body) }),
  updateRemediation: (id: string, body: { team?: string; owner?: string; state?: RemediationState; notes?: string }) =>
    request<{ item: RemediationItem }>(`/api/remediation/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  agentEvents: (id: string) =>
    request<{ agent: EnrolledAgent; tasks?: AgentTask[]; events: { at: string; state: string; phase: string; percent: number; message: string }[] }>(
      `/api/agents/${encodeURIComponent(id)}/events`,
    ),
  scanTargets: (params: ScanTargetQuery = {}) =>
    request<ScanTargetsResponse>(`/api/scan-targets${qs(params as Record<string, string | number | boolean | undefined>)}`),
  scanTargetIds: (params: ScanTargetQuery = {}) =>
    request<{ ids: string[]; total: number }>(
      `/api/scan-targets${qs({ ...params, ids_only: 1 } as Record<string, string | number | boolean | undefined>)}`,
    ),
  scanTargetSummary: (agentIds: string[]) =>
    request<ScanTargetSummary>("/api/scan-targets/summary", {
      method: "POST",
      body: JSON.stringify({ agent_ids: agentIds }),
    }),
  queueAgentScan: (id: string) =>
    request<{ task: AgentTask; created: boolean }>(`/api/agents/${encodeURIComponent(id)}/scan`, { method: "POST" }),
  queueAgentScanBatch: (agentIds: string[]) =>
    request<ScanBatchResponse>("/api/agents/scan-batch", {
      method: "POST",
      body: JSON.stringify({ agent_ids: agentIds }),
    }),
  agentTaskStatus: (taskIds: string[]) =>
    request<{ items: AgentTaskStatus[] }>("/api/agents/scan-status", {
      method: "POST",
      body: JSON.stringify({ task_ids: taskIds }),
    }),
  cancelAgentScan: (id: string, taskId: string) =>
    request<{ cancelled: number }>(`/api/agents/${encodeURIComponent(id)}/scan/cancel?task_id=${encodeURIComponent(taskId)}`, { method: "POST" }),
  revokeAgent: (id: string) =>
    request<{ revoked: string }>(`/api/agents/${encodeURIComponent(id)}/revoke`, { method: "POST" }),
  removeAgent: (id: string) =>
    request<{ removed: string }>(`/api/agents/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // Enrollment tokens are single-use and expire, so they are minted on demand.
  mintEnrollToken: (label?: string) =>
    request<{
      enroll_token: string;
      expires_at: string;
      single_use: boolean;
      ttl_capped?: boolean;
      max_ttl_hours?: number;
      history_warning?: string;
      commands: Record<string, string>;
      oneoff_commands: Record<string, string>;
    }>("/api/agents/enroll-token", { method: "POST", body: JSON.stringify({ label: label ?? "" }) }),
  rotateEnrollToken: () =>
    request<{ enroll_token: string }>("/api/agents/enroll-token/rotate", { method: "POST" }),
  settings: () => request<Settings>("/api/settings"),
  saveSettings: (body: {
    policy?: { fail_on: string; fail_on_kev: boolean };
    offline_default?: boolean;
    release_base?: string;
    operations?: Record<string, string>;
    clear_webhook_secret?: boolean;
  }) => request<Settings>("/api/settings", { method: "PUT", body: JSON.stringify(body) }),
  feedback: (id: string, body: { verdict: Verdict; reason_code?: ReasonCode; reason_text?: string; analyst?: string }) =>
    request<FeedbackResponse>(`/api/vulnerabilities/${encodeURIComponent(id)}/feedback`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  feedbackHistory: (id: string) =>
    request<{ feedback: Feedback[]; state?: { applicability: string; verdict: Verdict; explanation: string } }>(
      `/api/vulnerabilities/${encodeURIComponent(id)}/history`,
    ),
  deleteFeedback: (id: string) =>
    request<{ deleted: string }>(`/api/vulnerabilities/${encodeURIComponent(id)}/feedback`, { method: "DELETE" }),
  improvements: (status?: string) =>
    request<{ items: Improvement[]; counts: Record<string, number>; total: number }>(
      `/api/improvements${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ),
  improvement: (id: string) =>
    request<{ improvement: Improvement; events: ImprovementEvent[]; rules: unknown[]; active: { rule_id: string; notes: string[] } }>(
      `/api/improvements/${encodeURIComponent(id)}`,
    ),
  transitionImprovement: (id: string, body: { to: ImprovementStatus; actor?: string; note?: string }) =>
    request<{ improvement: Improvement }>(`/api/improvements/${encodeURIComponent(id)}/transition`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  evaluateImprovement: (id: string) =>
    request<{ improvement: Improvement }>(`/api/improvements/${encodeURIComponent(id)}/evaluate`, { method: "POST" }),
  quality: () => request<QualityResponse>("/api/quality"),
  feedbackExportUrl: () => "/api/feedback/export",
  ask: (question: string, host?: string) =>
    request<AskResponse>("/api/ask", { method: "POST", body: JSON.stringify({ question, host }) }),
};

// --- remediation orchestration (ownership → routing → work items) -----------

export type RemediationState =
  | "detected"
  | "validated"
  | "awaiting_ownership"
  | "assigned"
  | "awaiting_approval"
  | "scheduled"
  | "in_progress"
  | "remediation_applied"
  | "pending_verification"
  | "resolved"
  | "failed"
  | "risk_accepted"
  | "false_positive";

export interface Ownership {
  asset: string;
  team?: string;
  owner?: string;
  service?: string;
  environment?: string;
  criticality?: string;
  exposure?: string;
  contact?: string;
  mechanism?: string;
  maintenance_window?: string;
  /** Connection details for a person, not credentials: user, host override, jump host. */
  ssh_user?: string;
  ssh_port?: number;
  ssh_host?: string;
  ssh_jump?: string;
  runbook_url?: string;
  source?: string;
  status: "owned" | "triage";
  updated_at: string;
}

/** One line of the ownership inventory: an asset, its record (if any), and its work. */
/** GitLab ticket tracked by Clanker Guard. GitLab remains the source of truth for state. */
/** One durable record of who did what. */
/** One dashboard account. Password hashes never leave the server. */
export interface Account {
  username: string;
  full_name?: string;
  email?: string;
  organization?: string;
  role: "viewer" | "operator" | "admin";
  disabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface AccessMe {
  authenticated: boolean;
  username: string;
  role: "" | "viewer" | "operator" | "admin";
  permissions: { read: boolean; write: boolean; admin: boolean };
  accounts: number;
}

export interface AuditEntry {
  seq: number;
  at: string;
  actor: string;
  action: string;
  target?: string;
  detail?: string;
  remote?: string;
}

/** Structured remediation plan: the same content the ticket body is rendered from. */
export interface RemediationCommand {
  lang: string;
  lines: string[];
}

export interface RemediationStep {
  title: string;
  detail?: string;
  commands?: RemediationCommand[];
  disruptive?: boolean;
}

export interface RemediationPlan {
  status: "verified" | "requires_review" | "no_fix" | "unsupported" | "needs_investigation";
  confidence: string;
  reason?: string;
  system: {
    hostname: string;
    asset_id: string;
    ip?: string;
    os?: string;
    os_version?: string;
    distro?: string;
    arch?: string;
    ssh_managed: boolean;
  };
  access: { host?: string; ssh_user?: string; ssh_host?: string; ssh_jump?: string; runbook?: string };
  cve: string;
  severity: string;
  package?: string;
  installed_version?: string;
  fixed_version?: string;
  advisory?: string;
  manager?: string;
  steps: RemediationStep[];
  verify?: RemediationCommand[];
  verify_note?: string;
  rollback?: RemediationCommand[];
  rollback_note?: string;
  prerequisites?: string[];
  warnings?: string[];
  disruptive: boolean;
}

export interface GitLabTicket {
  id: string;
  finding_key: string;
  asset: string;
  vulnerability_id: string;
  /** Provider-neutral identity; issue_iid/issue_url remain for compatibility. */
  provider?: "gitlab" | "github" | string;
  integration_id?: string;
  target_id?: string;
  external_id?: string;
  external_number?: number;
  external_url?: string;
  provider_state?: string;
  sync_error?: string;
  project_id: number;
  project_path?: string;
  issue_iid: number;
  issue_url: string;
  title: string;
  labels?: string;
  /** "opened" | "closed" as last read from the provider. */
  state: string;
  assignee?: string;
  created_by?: string;
  /** Plan verdict when the issue was filed (verified, requires_review, no_fix, ...). */
  remediation_status?: string;
  created_at: string;
  last_synced_at?: string;
  pending: boolean;
  note?: string;
}

export interface GitLabProject {
  id: number;
  name: string;
  path_with_namespace: string;
  web_url: string;
  issues_enabled: boolean;
}

export interface GitLabCheck {
  name: string;
  ok: boolean;
  detail?: string;
  warning?: boolean;
}

export interface GitLabVerifyResult {
  ok: boolean;
  checks: GitLabCheck[];
  version?: string;
  user?: string;
  project?: GitLabProject;
  can_create_issues: boolean;
  summary: string;
}

export interface GitLabConfig {
  provider?: string;
  enabled: boolean;
  url: string;
  project_id: number;
  repository?: string;
  labels: string[] | null;
  assignee: string;
  timeout_seconds: number;
  allow_insecure_http: boolean;
  /** The token itself is never sent to the browser: only whether one is stored. */
  token_set: boolean;
  token_source: "file" | "environment";
  ready: boolean;
  blocked: string;
  verified_at?: string | null;
  verify_ok: boolean;
  verify_note: string;
  config_file: string;
}

export interface TicketingProviderInfo {
  id: string;
  name: string;
  capabilities: Record<string, boolean>;
  ready: boolean;
  blocked?: string;
}

export type TicketingProviderId = "gitlab" | "github";

export interface TicketingUpdate {
  enabled?: boolean;
  url?: string;
  token?: string;
  clear_token?: boolean;
  project_id?: number;
  repository?: string;
  labels?: string[];
  assignee?: string;
  timeout_seconds?: number;
  allow_insecure_http?: boolean;
}

export interface AssetOwnershipRow {
  asset: string;
  team?: string;
  owner?: string;
  service?: string;
  environment?: string;
  criticality?: string;
  exposure?: string;
  contact?: string;
  mechanism?: string;
  maintenance_window?: string;
  /** Connection details for a person, not credentials: user, host override, jump host. */
  ssh_user?: string;
  ssh_port?: number;
  ssh_host?: string;
  ssh_jump?: string;
  runbook_url?: string;
  source?: string;
  /** "owned" or "triage" when a record exists; absent when nobody has decided yet. */
  status?: string;
  updated_at?: string;
  items: number;
  open: number;
  critical: number;
  overdue: number;
  /** At least one open item has no team, so a decision is needed. */
  triaged: boolean;
  /** Teams the routing currently sends this asset's work to (not an accepted owner). */
  routed_teams?: string[];
}

export interface RemediationItem {
  id: string;
  asset: string;
  finding_key: string;
  vulnerability_id: string;
  product: string;
  installed_version: string;
  ecosystem: string;
  severity: string;
  category: string;
  team?: string;
  owner?: string;
  state: RemediationState;
  priority: string;
  due_at?: string;
  fixed_version?: string;
  remediation?: string;
  evidence: string;
  report_id: string;
  notes?: string;
  verified_report_id?: string;
  accept_reason?: string;
  accepted_by?: string;
  accept_expires_at?: string;
  first_seen: string;
  last_seen: string;
  updated_at: string;
  overdue: boolean;
}

/** One remediation unit: the findings on an asset that a single change closes. */
export interface RemediationGroup {
  key: string;
  asset: string;
  product: string;
  fixed_version?: string;
  team?: string;
  owner?: string;
  severity: string;
  priority: string;
  due_at?: string;
  items: number;
  critical: number;
  overdue: number;
  advisories: string[];
  item_ids: string[];
}

export interface ProcessMetrics {
  generated: string;
  open: number;
  overdue: number;
  unassigned: number;
  acceptances_due: number;
  age_buckets: { label: string; count: number }[];
  time_to_fix: { severity: string; resolved: number; median_days: number; p90_days: number }[];
  reopened: number;
  verified: number;
  units: number;
  findings: number;
}

export interface RemediationSummary {
  summary: {
    total: number;
    open: number;
    unassigned: number;
    overdue: number;
    triage_assets: number;
    resolved: number;
    by_state: Record<string, number>;
    by_team: Record<string, number>;
    by_priority: Record<string, number>;
    automation_eligible: number;
  };
  teams: string[];
  generated: string;
  automation: { enabled: boolean; reason: string };
}

// ---------------------------------------------------------------- AI & automation ---

export interface AIProvider {
  id: string;
  label: string;
  auth: string;
  implemented: boolean;
  needs_endpoint: boolean;
  needs_api_version: boolean;
  needs_deployment: boolean;
  default_model?: string;
  key_hint?: string;
  docs_url?: string;
  notes?: string;
}

export interface AIModel {
  id: string;
  name: string;
  provider: string;
  context_window?: number;
  supports_tools?: boolean;
  supports_json?: boolean;
  pricing_hint?: string;
  /** Present only when the provider advertises configurable reasoning levels. */
  reasoning_effort?: { supported_levels: string[]; default_level?: string };
  status: "production" | "preview" | "retired" | "inaccessible" | string;
  details?: string;
}

export interface AISettings {
  provider: string;
  model: string;
  reasoning_effort?: string;
  endpoint?: string;
  api_version?: string;
  allow_preview: boolean;
  last_test_ok?: boolean;
  last_test_detail?: string;
  last_test_at?: string;
  updated_at?: string;
}

export interface AICredential {
  provider: string;
  configured: boolean;
  mask?: string;
  updated_at?: string;
  source?: string;
}

export interface AICatalog {
  models: AIModel[];
  stale: boolean;
  fetched_at?: string;
  warning?: string;
  total?: number;
}

export interface AIState {
  providers: AIProvider[];
  settings: AISettings;
  credential: AICredential;
  catalog: AICatalog;
  store_dir: string;
}

export type AutomationMode = "manual" | "assisted" | "auto";

export interface AutomationConfig {
  mode: AutomationMode;
  min_severity: string;
  max_per_run: number;
  labels?: string[];
  assignee?: string;
  reopen_closed: boolean;
  auto_sync: boolean;
  use_ai: boolean;
  project_id?: number;
  updated_at?: string;
}

export interface IssueCommand {
  shell: string;
  text: string;
  privileges: string;
  validation: string;
  risk?: string;
}

export interface IssueDraft {
  title: string;
  summary: string;
  asset: string;
  cve: string;
  severity: string;
  evidence: string[];
  remediation: string[];
  commands: IssueCommand[];
  references: string[];
  labels: string[];
  assignee?: string;
  requires_review: boolean;
  review_reasons?: string[];
  generator: string;
  provider?: string;
  model?: string;
  generated_at: string;
}

export interface AutomationResult {
  finding_key: string;
  cve: string;
  asset: string;
  product: string;
  severity: string;
  action: "created" | "proposed" | "needs_review" | "duplicate" | "failed" | "unavailable" | "preview";
  reason?: string;
  issue_iid?: number;
  issue_url?: string;
  title?: string;
  body?: string;
  draft?: IssueDraft;
}

export interface AutomationAuditEntry {
  at: string;
  action: string;
  mode: string;
  finding_key?: string;
  cve?: string;
  asset?: string;
  product?: string;
  severity?: string;
  generator?: string;
  provider?: string;
  model?: string;
  issue_iid?: number;
  issue_url?: string;
  reason?: string;
  actor?: string;
}
