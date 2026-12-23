# API and frontend contract

The browser client reads fields declared in `web/src/lib/contract-fields.json`.
`internal/vuln/api/contract_test.go` loads that manifest, seeds a deterministic
dataset and fails if any declared field is absent from the corresponding API
response or has the wrong shape. The OpenAPI overview lives in
`docs/openapi.yaml`.

When adding a field the UI depends on, add it to the manifest in the same
change. When removing or renaming an API field, the contract test fails until
the web client is updated, preventing silent UI drift.

Request resilience: `web/src/lib/api.ts` applies a 30-second timeout to JSON
requests (120 seconds to file downloads) with `AbortController`; `useAsync`
aborts its in-flight signal on unmount. Truncated list responses disclose the
cap (`/api/reports`), and paginated findings disclose ranges and totals.
Destructive actions require an accessible `ConfirmDialog`.

Self-service account contract: `GET /api/account` returns the signed-in
principal's profile (`full_name`, `email`, `organization`, `role`,
`permissions`, `application`), while `PATCH /api/account`,
`POST /api/account/password` and `POST /api/account/sessions/revoke-others`
are available to every authenticated password role (viewer included) for the
caller's own account only. Profile and password mutations require a password
session; the deployment API token reports a read-only token principal.

Operational metrics and exports: `GET /api/operations/metrics` (administrator
only) returns Prometheus text with bounded labels (no hostnames/usernames/URLs);
every response includes `X-Request-ID` matching the structured access log.
`GET /api/audit/export?format=jsonl` returns newline-delimited signed audit
entries with `X-Guard-Audit-Signature` and `X-Guard-Audit-Head-Hash`;
see [OBSERVABILITY.md](OBSERVABILITY.md).

Bulk endpoint scan selection: `GET /api/scan-targets` returns a server-filtered,
sorted page (`items`, `total`, `all_total`, `page`, `page_size`, `pages`,
`facets`); `ids_only=1` returns `ids` and `total` for every matching endpoint.
`POST /api/scan-targets/summary` (read permission) summarises up to 10,000
selected agent IDs for the Review step. `POST /api/agents/scan-batch` (write
permission) queues up to 10,000 endpoints, de-duplicates IDs and returns
`accepted`/`errors` with `created`, `already_pending` and `failed` counts.
`POST /api/agents/scan-status` (read permission) returns compact status rows for
up to 10,000 tasks. The selectors read `/api/scan-targets` fields declared in
`contract-fields.json`.
