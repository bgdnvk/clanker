# Ticketing integrations

Clanker Guard creates remediation tickets in external issue trackers from findings.
The integration is **provider-neutral**: shared remediation logic talks to a
`ticketing.Provider` interface, while provider-specific HTTP, authentication and
target identifiers live in adapters.

GitLab and GitHub Issues are supported. Future providers (Jira, ServiceNow,
Azure DevOps, Freshservice) implement the same interface and add a settings
adapter; the remediation engine and ticket store do not change.

## Provider interface

`internal/vuln/ticketing/provider.go` defines:

- `Name()`, `Capabilities()`
- `Verify(ctx, targetID)`
- `Projects`, `Project`, `SearchUsers`, `FindUser`
- `CreateIssue`, `GetIssue`, `UpdateIssue`, `CloseIssue`, `ReopenIssue`,
  `AddComment`, `SearchIssues`

Shared layers handle ticket deduplication, retry/recovery from ambiguous
creations, status normalization (`open`/`opened` → `opened`, `closed` →
`closed`), audit logging, provider error mapping and the shared remediation
ticket template. Capability flags let the UI hide operations a provider cannot
perform.

## Supported providers

| Capability | GitLab | GitHub Issues |
|---|---|---|
| Destination selection | Projects the token can see | Repositories (`owner/repo`) the token can see |
| Authentication | `PRIVATE-TOKEN` header | `Authorization: Bearer` |
| Create / read / update issue | Yes | Yes |
| Close / reopen issue | Yes | Yes |
| Comments | Yes | Yes |
| Labels | Yes (comma names) | Yes (labels array) |
| Assignee resolution | Username or display name → id | Login/username → assignee login |
| Search recovery | `/projects/:id/issues?search=` | `/search/issues?q=repo:...` |
| Connection test | Version, token user, project, issues enabled, role | Token user, repository, issues enabled, repository permission |

## Configuration

Each provider has its own 0600 credential file; secrets never enter the settings
table or browser responses. Credential files fail closed if group/other
permissions are present (fix with `chmod 600`).

- GitLab: `~/.config/clanker-guard/gitlab.json` or `CLANKER_GUARD_GITLAB_FILE`,
  `--gitlab-config`; env `GITLAB_ENABLED`, `GITLAB_URL`, `GITLAB_TOKEN`,
  `GITLAB_PROJECT_ID`, `GITLAB_TIMEOUT_SECONDS`, `GITLAB_ALLOW_INSECURE_HTTP`.
- GitHub: `~/.config/clanker-guard/github.json` or `CLANKER_GUARD_GITHUB_FILE`,
  `--github-config`; env `GITHUB_ENABLED`, `GITHUB_URL`/`GITHUB_API_URL`,
  `GITHUB_TOKEN`, `GITHUB_REPOSITORY`, `GITHUB_LABELS`, `GITHUB_ASSIGNEE`,
  `GITHUB_TIMEOUT_SECONDS`, `GITHUB_ALLOW_INSECURE_HTTP`.

`GET /api/integrations/ticketing/providers` lists both providers with
capabilities and readiness. The provider-neutral API lives under
`/api/integrations/ticketing/{provider}`:

- `GET/PUT` configuration, `POST /test`
- `GET /projects`, `GET /users`
- `POST /preview`, `GET/POST /tickets`, `POST /tickets/link`
- `POST /tickets/{id}/refresh`, `/close`, `/reopen`, `/comments`

Legacy `/api/integrations/gitlab/*` endpoints remain operational for backward
compatibility and share the same ticket store and GitLab adapter.

## Database model and migration

`gitlab_tickets` is extended in place (the table name is retained for
compatibility). Additive columns:

```
provider, integration_id, target_id, external_id, external_number,
external_url, provider_state, sync_error
```

Legacy rows are backfilled with `provider='gitlab'`, `integration_id='gitlab'`,
`target_id=project_id`, `external_number=issue_iid`, `external_url=issue_url`.
The old unique index `(finding_key, project_id)` is replaced by
`(finding_key, provider, integration_id, target_id)` so two providers can track
the same finding and numeric IDs cannot collide. All existing IDs, URLs,
assignees, labels, timestamps and audit history are preserved.

### Rollback

Take a database snapshot before deploying (`clanker vuln db backup --to <dir>`).
To roll back the schema after stopping the server, restore the snapshot with
`clanker vuln db restore --from <snapshot> --force` (or revert the index/columns
with the snapshot as the source of truth). No historical rows are deleted by
the migration.

## Security

- Tokens are write-only: responses expose only `token_set` and `token_source`.
- Provider URLs reject embedded credentials, query/fragment, public plain HTTP
  and link-local metadata addresses; redirects are limited to the configured
  origin. Hostname resolution is pinned to the validated IPs with a custom
  dialer, so DNS rebinding cannot redirect a validated origin to an internal or
  metadata address.
- Requests use bounded timeouts and body limits; rate limits and 5xx responses are
  classified and retried only within a bounded policy.
- Error messages and logs omit tokens; audit events record provider, target and
  issue number only.
- GitHub verify checks repository issue availability and write-capable
  permissions before creation; GitLab checks project access level.
- Closing a ticket never resolves a vulnerability: only a later independent scan
  can satisfy the remediation verification gate.

## Limitations

- Status synchronization is pull-based (`Refresh status` / reconnect recovery);
  no webhooks are implemented.
- Issue creation recovery uses provider search, which may be eventually
  consistent (GitHub search indexing delay); a pending reservation is kept and
  recovered before creating another issue.
- One configured destination per provider is supported; `target_id` and the
  database index are ready for multiple integrations per provider.
