# Local identity audit logs

Persistent audit logs are enabled by default with `kestra.server.identity.enabled: true`. They use the existing JDBC database and support H2, PostgreSQL, and MySQL. Set `kestra.server.audit.enabled: false` to disable collection and the search API. Keep this setting consistent across webservers. The configuration response exposes `auditEnabled` so the UI can select the live view or its existing Enterprise placeholder.

The audit page is at **Administration → Audit logs**. Active local Administrators, including the owner, can search it. Editors and Viewers cannot read audit records, regardless of namespace grants. Server authorization remains authoritative when a client has stale role information. Audit reads do not create more audit events; denied reads do.

## Event meanings

| Category | What is recorded | Outcome semantics |
| --- | --- | --- |
| `AUTHENTICATION` | Login and logout requests | Successful session issuance or logout, rejected credentials, or request failure |
| `ACCOUNT` | First-account setup, legacy account import, account creation/update, self-service password change | `SUCCESS` after the identity repository accepts the write |
| `ACCESS` | HTTP 401/403 responses and denied MCP flow or platform tool dispatches | `DENIED`; discovery and permission-preview checks do not generate tool-denial events |
| `OPERATION` | Mutating API request outcomes, excluding routes explicitly classified as reads | `SUCCESS` for a completed successful HTTP response, `ACCEPTED` for HTTP 202 or MCP transport responses, `FAILURE` for other errors |
| `RESOURCE` | Native flow, execution, and MCP-server CRUD events; KV and namespace-file metadata saves/deletes | Native CRUD signals are `REPORTED`; metadata writes are `SUCCESS` after their repository transaction returns |

Request outcomes and resource events are separate records. A successful response describes the HTTP operation, not completion of every background task. A native CRUD event reports Kestra's existing change signal; some signals can precede their surrounding transaction's final commit. It therefore uses `REPORTED` rather than claiming a committed change. KV and file writes use `UPDATE` for a metadata upsert and `DELETE` for a soft deletion.

Synchronous requests carry a server-generated request ID across the IO executor, account events, and native resource events. Clients cannot supply this ID through headers. Bulk operations can produce one request outcome and several resource events. Existing asynchronous paths retain the captured actor where Kestra propagates it; a request ID can be absent after a queue or background boundary. Scheduled and system changes can have a null actor. Anonymous and failed logins have no account ID. Logout attribution resolves a valid supplied session before revoking it and honors explicit credential precedence.

Only actual denied tool calls are recorded. Listing tools or checking permissions during discovery does not create access-denial noise. Cached MCP flow handlers recheck the account's current grants before dispatch and record a denied execution after revocation.

## Data and privacy

Each record contains a random event ID, a server timestamp at millisecond storage precision, tenant, category, action, resource type, optional namespace/resource ID, opaque account ID, direct peer IP, outcome/status, a controller-and-method operation name, and optional request ID. HTTP collection uses the original matched route even when Micronaut switches to an error handler. It never uses the raw URL as an operation name. Forwarded-IP headers are not trusted as actor metadata.

Account change details contain only the previous/current role, namespace grants, disabled state, and a `passwordChanged` boolean. Account names, email addresses, password hashes, salts, credential versions, passwords, session tokens, cookies, authorization headers, request/response bodies, query strings, exceptions, flow YAML, execution inputs/outputs, KV values/descriptions, file contents, and MCP instructions are not serialized into audit records. Resource identifiers and namespace grants are intentionally retained as metadata. Unknown CRUD model types are ignored instead of serialized.

Audit writes fail open: a database failure increments the `kestra.audit.write.failures` counter and logs the event ID plus exception class. Exception messages and stack traces are omitted because drivers can include sensitive statement values. The business operation is not retried or converted into a failure after it has already completed. Operators should alert on this counter; collection failure can leave gaps.

The repository is append-only by event ID, including concurrent duplicate writers, and provides no audit update/delete endpoint. This is application-level history, not cryptographic tamper evidence. Database administrators can modify the underlying table. There is no automatic retention policy, external log sink, export endpoint, or historical backfill in this implementation. Back up the database and plan storage retention operationally.

## Search API

`GET /api/v1/main/auditlogs/search` returns a JSON object with `results` and `total`, with `Cache-Control: no-store`.

Supported query parameters:

| Parameter | Meaning |
| --- | --- |
| `page`, `size` | One-based page; size 1–1000; excessive offsets are rejected |
| `from`, `to` | ISO instants; half-open range `[from, to)`; reversed/equal and unrepresentable ranges are rejected |
| `userId` | Exact opaque actor ID; maximum 256 characters |
| `namespace` | Exact namespace or a dot-delimited descendant; maximum 150 characters |
| `resourceId` | Exact resource identifier; maximum 2048 characters |
| `category`, `action`, `resource`, `outcome` | Exact enum values shown in the event table |

Filters combine with AND and apply to both the page and its total. Identifiers are case-sensitive and SQL wildcards are literal. Results sort by timestamp descending, then ID descending for deterministic ties. Tenant isolation is applied independently of filters. The OSS HTTP API resolves the instance's `main` tenant; the repository also keeps null and named tenants separate. Empty pages retain the matching total. The date controls interpret entered wall-clock times in the browser's local timezone and send UTC instants; displayed timestamps honor the user's existing Kestra display preferences.

## Validation

Tests cover storage and query semantics on all three supported databases; duplicate/concurrent inserts; tenant and case isolation; literal wildcard handling; stable pagination; time boundaries including fractional milliseconds; metadata capture; credential and payload exclusion; account write ordering and failures; HTTP attribution and error-handler routing; authentication, account, permission, flow, KV, bulk and asynchronous deletion events; cached MCP denials; configuration opt-out; Admin-only API/UI access; browser filters/pagination/error recovery; and literal rendering of untrusted identifiers.

The design follows the shared audit concepts in Airflow and Windmill: attribute actions to a principal, retain a resource reference and outcome, and restrict history access. It uses Kestra's existing actor propagation, CRUD publishers, and JDBC migrations; it copies no implementation code from those projects.
