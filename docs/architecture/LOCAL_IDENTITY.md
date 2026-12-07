# Local identity accounts

Kestra OSS can use individual email/password accounts backed by its H2, PostgreSQL, or MySQL database. Enable the mode on every webserver:

```yaml
kestra:
  server:
    identity:
      enabled: true
      session-ttl: PT8H
```

The default is disabled, preserving existing Basic Authentication. Session lifetime defaults to eight hours and accepts values from one minute to seven days. Use HTTPS in production; behind a TLS proxy, configure the existing `kestra.webserver.cookies.secure: true` setting.

## Initial owner and accounts

Set `KESTRA_OWNER_EMAIL` and `KESTRA_OWNER_PASSWORD` to create the initial owner during startup, without using the setup screen. These variables bind to `kestra.owner.email` and `kestra.owner.password`; supply both or neither. Invalid or incomplete credentials stop startup when no owner exists. Keep bootstrap credentials outside Git. Existing owners, including changed passwords, are preserved across restarts even if the bootstrap values change.

In standalone and webserver mode, these credentials also preserve the default task SDK authentication previously inherited from Basic Authentication. Explicit `kestra.tasks.sdk.authentication` settings take precedence. Update SDK credentials separately if the owner's password changes, or configure a scoped service-account token.

When no owner environment variables are supplied and an existing Basic Authentication account is present, its salted password hash is imported once as the identity owner. Its email is normalized to lowercase. Subsequent Basic Authentication configuration changes do not overwrite that identity account. Without an existing account or configured credentials, the setup screen creates the first owner. Database uniqueness makes competing bootstrap and setup requests safe across webservers.

Sign in with the owner's existing email/password and select **IAM** in the sidebar or Kestra account menu to create accounts, reset their passwords, or disable them. The owner cannot be disabled through this API. Each account can change its own password from the account menu by supplying its current password. Passwords require 8–256 characters, including uppercase and lowercase letters and a digit.

Administrators can create, reset, and disable Editor and Viewer accounts. Only the protected owner can assign or manage other Administrators. The owner cannot be disabled, demoted, or reset through account administration. Optional [OIDC SSO](OIDC_SSO.md) lets pre-provisioned non-owner accounts explicitly link an identity provider while retaining local passwords and permissions. Email verification, invitations, self-registration, and email password recovery are not implemented. There is no unauthenticated owner password reset endpoint.

## Roles and namespace grants

RBAC is active whenever local identity is enabled. Each account has one role and a list of namespace grants:

| Role | Namespace resources | Instance and account administration |
| --- | --- | --- |
| `ADMIN` | All namespaces, reads and writes | Allowed; only the owner manages other Administrators |
| `EDITOR` | Read, create, update, delete, and execution operations in granted namespaces | Denied |
| `VIEWER` | Read flows, executions, outputs, logs, metrics, namespace files, and KV entries in granted namespaces | Denied |

The IAM screen displays these as **Admin**, **Editor**, and **Read-only** under **Type**. Enter namespace ids separated by lines or commas. A grant for `company.team` covers that namespace and its dot-delimited children, such as `company.team.production`; it does not cover `company`, `company.team2`, or another namespace. `*` grants all namespaces without changing the account's role. Namespace ids are case-sensitive, use lowercase letters, digits, underscores or hyphens within dot-separated segments, and are limited to 150 characters. Accounts accept up to 100 grants.

New accounts default to Viewer with no namespace grants. The RBAC migration applies the same defaults to existing non-owner accounts; the owner retains full access. Assign grants before those users resume work. Changing roles or grants rotates the credential version and revokes all existing cookie and bearer sessions, just like a password reset. Changing your own password preserves your role and grants.

Searches, pagination totals, distinct values, built-in dashboard data, and exports use the repository namespace ACL before pagination. Bulk id operations check every target's namespace before mutation; bulk query operations add an authorization filter independently of the user's query. Notifications are isolated by account id, including read/unread actions and asynchronous execution and trigger operations.

Authorization uses explicit controller method policies and denies unclassified endpoints to non-administrators. Instance configuration, plugin installation, secrets administration, expression evaluation, dependency graphs, and AI platform tools require an Administrator. Flow imports, namespace-wide replacements, and source replacement require an Administrator or an Editor with `*`. Inherited KV and secret metadata endpoints remain administrator-only because they may include parent namespaces outside a grant. Execution file endpoints deny server-local `file:` references to non-administrators and check cross-namespace `nsfile:` references.

The UI's permission checks control visibility; REST authorization is authoritative. A stale page cannot retain a permission after its session is revoked. Grant trusted Editors access only to workflows and workers they may operate: namespace RBAC governs platform APIs and does not sandbox arbitrary workflow code or isolate worker hosts.

Configured anonymous webhook URLs and public management endpoints retain their existing behavior. Namespace RBAC applies to authenticated application APIs.

## Authentication and sessions

[Service accounts and scoped API tokens](SERVICE_ACCOUNTS.md) provide expiring, revocable machine credentials with independent namespace and read/write limits. Administrators manage them from IAM; they cannot sign in as human accounts or administer the instance.

Browser sign-in issues a random 256-bit opaque session token in an HttpOnly, SameSite=Strict cookie. Only its SHA-256 hash is stored in the database. The browser receives a separate non-secret login flag for the existing UI. The previous password-bearing Basic Authentication cookie is cleared and is not accepted in identity mode.

Sessions are shared between webservers through the database. Logout revokes the current session. Changing a password or administering an account rotates its credential version, immediately invalidating every existing session on every node. Re-enabling an account does not restore old sessions. Sessions expire at the configured lifetime without sliding renewal.

API clients may use `Authorization: Basic` with an individual account's email/password or `Authorization: Bearer` with a session token. Invalid explicit credentials never fall back to a cookie. Password authentication allows ten attempts per normalized email and remote IP per minute on each webserver, resetting after a successful login. Concurrent attempts count toward the same limit. Existing CSRF validation also covers identity session cookies.

Authenticated requests propagate the stable account ID through Kestra's existing event actor context. [Persistent audit logs](AUDIT_LOGS.md) use that context for account and resource attribution.

Private MCP sessions are owned by the authenticated account ID. Other accounts cannot reuse or close those sessions. The same account can reconnect after a new login, and MCP execution attribution uses its email.

MCP flow discovery includes only flows the current account may execute. The handler reloads the account's role and grants on every call, including calls through a cached tool handler. Viewers and anonymous callers have no executable tools in identity mode. A public MCP transport can still initialize anonymously; supply an identity credential to use its flow tools. Platform MCP and AI tools, including draft authoring tools, are administrator-only until they have namespace-level checks.

## API

All routes use the instance API prefix, without a tenant:

| Route | Access | Purpose |
| --- | --- | --- |
| `POST /api/v1/login` | Public | Existing `{username, password}` login contract; creates a session |
| `POST /api/v1/logout` | Public, with CSRF protection for cookies | Revokes the supplied session and clears cookies |
| `GET /api/v1/identity/me` | Authenticated | Returns non-secret account details |
| `GET /api/v1/identity/users?page=1&size=25` | Administrator | Paged account list |
| `POST /api/v1/identity/users` | Administrator | Creates `{email, name, password, role?, namespaces?}` |
| `PUT /api/v1/identity/users/{id}` | Administrator | Updates `{name, disabled, password?, role?, namespaces?}`; omitted fields preserve credentials and grants |
| `POST /api/v1/identity/password` | Authenticated | Changes `{currentPassword, password}` and replaces the browser session |

`GET /api/v1/identity/me` and account responses include `role` and `namespaces`, never password hashes, salts, or credential versions. For example, an Editor can be created with `{"email":"editor@example.com","name":"Editor","password":"ExamplePassword1","role":"EDITOR","namespaces":["company.team"]}`. Only the owner can submit `role: "ADMIN"`.

The database migrations add `identity_users` and `identity_sessions`, followed by role and namespace columns, without changing existing settings. Back up the database before upgrading. Disabling identity mode returns authentication to the separately stored Basic Authentication credentials; it does not synchronize identity password changes back to that account. Keep the mode consistent across all webservers. This implementation supports H2, PostgreSQL, and MySQL.

## Design references

The fixed roles and resource/action checks follow the separation used by Airflow's FAB authorization manager; namespace subtrees serve the purpose of Windmill's folder-level grants. The implementation uses Kestra's existing `NamespaceAccessControl`, `LogDataStoreAccessControl`, MCP access-control, and agent tool hooks. No Airflow or Windmill implementation code is copied.
