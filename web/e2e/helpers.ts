import { expect, type Page } from "@playwright/test";

/** Console errors and failed responses collected for one page. */
export type PageIssues = {
  consoleErrors: string[];
  pageErrors: string[];
  badResponses: string[];
  failedRequests: string[];
};

/**
 * Attach listeners that record genuine client-side problems. 401s are excluded
 * because the auth tests provoke them deliberately.
 */
export function trackIssues(page: Page): PageIssues {
  const issues: PageIssues = { consoleErrors: [], pageErrors: [], badResponses: [], failedRequests: [] };
  page.on("console", (msg) => {
    if (msg.type() === "error") issues.consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => issues.pageErrors.push(err.message));
  page.on("response", (res) => {
    const status = res.status();
    if (status >= 400 && status !== 401) {
      issues.badResponses.push(`${status} ${res.request().method()} ${new URL(res.url()).pathname}`);
    }
  });
  page.on("requestfailed", (req) => {
    // Aborted navigations and unmounted useAsync fetches are normal SPA
    // behaviour; browsers word the cancellation differently (Chromium
    // net::ERR_ABORTED, Firefox NS_BINDING_ABORTED, WebKit "Load request
    // cancelled").
    const failure = req.failure()?.errorText ?? "";
    if (/ERR_ABORTED|NS_BINDING_ABORTED|Load request cancelled|canceled|cancelled/i.test(failure)) return;
    issues.failedRequests.push(`${req.method()} ${new URL(req.url()).pathname}: ${req.failure()?.errorText}`);
  });
  return issues;
}

/** Fail the test if any tracked client-side problem was recorded. */
export function expectNoIssues(issues: PageIssues) {
  expect(issues.pageErrors, "unhandled page errors").toEqual([]);
  expect(issues.consoleErrors, "console errors").toEqual([]);
  expect(issues.badResponses, "HTTP responses >= 400").toEqual([]);
  expect(issues.failedRequests, "failed requests").toEqual([]);
}

/** Fetch from the API with the E2E token, from inside the page context. */
export async function apiGet<T>(page: Page, path: string): Promise<T> {
  const token = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";
  const res = await page.request.get(path, { headers: { "X-Guard-Token": token } });
  expect(res.ok(), `GET ${path} -> ${res.status()}`).toBeTruthy();
  return (await res.json()) as T;
}

export type TestEndpoint = { id: string; token: string; host: string };
export type EndpointTask = {
  id: string;
  agent_id: string;
  kind: string;
  status: string;
  attempts?: number;
  report_id?: string;
  note?: string;
};

/**
 * Enroll a deterministic disposable endpoint through the real API so endpoint
 * browser tests never depend on leftover fleet state and never silently skip.
 */
export async function enrollEndpoint(page: Page, host: string): Promise<TestEndpoint> {
  // The local full suite runs all three browser projects against one server.
  // Scope the hostname to the browser so a second project does not collide with
  // the identity created by the first (CI uses a fresh server per project).
  const browser = page.context().browser()?.browserType().name();
  if (browser) host = `${host}-${browser}`;
  const dashToken = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";
  const mint = await page.request.post("/api/agents/enroll-token", {
    headers: { "X-Guard-Token": dashToken, "Content-Type": "application/json" },
    data: { label: `e2e ${host}` },
  });
  const mintText = await mint.text();
  expect(mint.ok(), `mint enrollment token for ${host}: ${mint.status()} ${mintText}`).toBeTruthy();
  const { enroll_token } = JSON.parse(mintText) as { enroll_token: string };
  expect(enroll_token, "enrollment token must be present").toBeTruthy();

  const res = await page.request.post("/api/agents/enroll", {
    headers: { "X-Guard-Enroll-Token": enroll_token, "Content-Type": "application/json" },
    data: { host, os: "Ubuntu 24.04", version: "0.4.17" },
  });
  const text = await res.text();
  expect(res.status(), `enroll ${host}: ${text}`).toBe(200);
  const body = JSON.parse(text) as { agent_id: string; agent_token: string };
  expect(body.agent_id, "agent id").toBeTruthy();
  expect(body.agent_token, "agent token").toBeTruthy();
  return { id: body.agent_id, token: body.agent_token, host };
}

function agentAuth(token: string) {
  return { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
}

export async function claimEndpointTask(page: Page, endpoint: TestEndpoint): Promise<EndpointTask> {
  const res = await page.request.post("/api/agents/tasks/claim?wait=0", {
    headers: agentAuth(endpoint.token),
  });
  const text = await res.text();
  expect(res.status(), `claim task for ${endpoint.host}: ${text}`).toBe(200);
  const parsed = JSON.parse(text) as { task?: EndpointTask };
  expect(parsed.task?.id, "claim must return a task").toBeTruthy();
  return parsed.task!;
}

export async function reportTaskProgress(
  page: Page,
  endpoint: TestEndpoint,
  task: EndpointTask,
  phase: string,
  percent: number,
) {
  const res = await page.request.post("/api/agents/checkin", {
    headers: agentAuth(endpoint.token),
    data: {
      state: "scanning",
      phase,
      percent,
      task_id: task.id,
      attempt: task.attempts ?? 1,
    },
  });
  expect(res.ok(), `progress checkin: ${res.status()} ${await res.text()}`).toBeTruthy();
}

export type EndpointReportFinding = {
  cve: string;
  product?: string;
  severity?: string;
};

export function endpointReport(
  host: string,
  reportId: string,
  options: { complete: boolean; incompleteReasons?: string[]; findings?: EndpointReportFinding[] } ,
) {
  const fixed = "2026-12-01T10:00:00Z";
  const findings = (options.findings ?? []).map((f) => ({
    finding_id: `FIX-${f.cve}`,
    stable_id: `E2E-${f.cve}`,
    asset: host,
    product: f.product ?? "openssl",
    installed_version: "3.0.11-0ubuntu3.1",
    ecosystem: "Ubuntu:24.04",
    vulnerability_id: f.cve,
    source: "Ubuntu",
    affected: "confirmed_applicability",
    validation_status: "version_correlation",
    confidence: "high",
    severity: f.severity ?? "high",
    cvss: { score: 7.5, source: "Ubuntu" },
    evidence: [{ kind: "installed_version", detail: "fixture installed version", source: "e2e" }],
    fixed_version: "3.0.13-0ubuntu3.9",
    remediation: "Upgrade openssl to 3.0.13-0ubuntu3.9 or later.",
    explanation: "controlled endpoint fixture finding",
    risk_score: 41.7,
    cisa_kev: false,
  }));
  return {
    schema_version: "1.0",
    report_id: reportId,
    metadata: {
      complete: options.complete,
      incomplete_reasons: options.incompleteReasons ?? [],
      tool_version: "e2e-0.4.17",
      started_at: "2026-12-01T09:59:00Z",
      finished_at: fixed,
      mode: "local",
      host,
      offline: true,
      coverage: {
        packages_inspected: 1,
        packages_matched: findings.length,
        advisories_checked: 1,
        sources_used: ["e2e fixture"],
        limitations: [],
      },
    },
    inventory: {
      asset: { hostname: host, os: "Ubuntu", os_version: "24.04", arch: "amd64" },
      packages: [
        {
          name: "openssl",
          version: "3.0.11-0ubuntu3.1",
          ecosystem: "Ubuntu:24.04",
          source: "dpkg",
          manager: "dpkg",
        },
      ],
    },
    findings,
    summary: {
      total: findings.length,
      by_severity: {},
      by_affected: {},
      kev_count: 0,
      actionable: findings.length,
      not_affected: 0,
    },
  };
}

export async function uploadEndpointReport(
  page: Page,
  endpoint: TestEndpoint,
  task: EndpointTask,
  report: ReturnType<typeof endpointReport>,
) {
  const res = await page.request.post("/api/agents/report", {
    headers: {
      ...agentAuth(endpoint.token),
      "X-Guard-Task": task.id,
      "X-Guard-Attempt": String(task.attempts ?? 1),
    },
    data: report,
  });
  const text = await res.text();
  expect(res.status(), `upload report ${report.report_id}: ${text}`).toBe(200);
}

export async function failEndpointTask(page: Page, endpoint: TestEndpoint, task: EndpointTask, note: string) {
  const res = await page.request.post("/api/agents/tasks/complete", {
    headers: agentAuth(endpoint.token),
    data: { task_id: task.id, attempt: task.attempts ?? 1, status: "failed", note },
  });
  expect(res.status(), `fail task ${task.id}: ${await res.text()}`).toBe(204);
}


export type ImprovementSummary = {
  id: string;
  status: string;
  title: string;
  risk_level: string;
  affected_findings: string[];
  evaluation?: { passed: boolean; cases: { fixture: string; pass: boolean }[]; regressions?: string[] };
  rule_id?: string;
  rejected_reason?: string;
};

/**
 * Return a proposal awaiting approval, creating one through the API if needed.
 * The deterministic fixture includes a Thunderbird snap-transition finding so
 * this never depends on test ordering or a pre-existing proposal.
 */
export async function ensurePendingProposal(page: Page): Promise<ImprovementSummary | null> {
  const existing = await apiGet<{ items: ImprovementSummary[] }>(page, "/api/improvements");
  const ready = existing.items.find((i) => i.status === "awaiting_approval" && i.evaluation?.passed);
  if (ready) return ready;
  const token = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";
  const snap = await apiGet<{ items: { id: string; product: string }[] }>(
    page,
    "/api/vulnerabilities?q=thunderbird&applicability=needs_investigation&limit=5",
  );
  const finding = snap.items[0];
  if (!finding) return null;
  await page.request.post(`/api/vulnerabilities/${finding.id}/feedback`, {
    headers: { "X-Guard-Token": token, "Content-Type": "application/json" },
    data: { verdict: "false_positive", reason_code: "incorrect_identification", analyst: "e2e" },
  });
  const after = await apiGet<{ items: ImprovementSummary[] }>(page, "/api/improvements");
  return after.items.find((i) => i.status === "awaiting_approval" && i.evaluation?.passed) ?? null;
}
