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
