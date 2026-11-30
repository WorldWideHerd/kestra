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

When an existing Basic Authentication account is present, its salted password hash is imported once as the identity owner. Its email is normalized to lowercase. Subsequent Basic Authentication configuration changes do not overwrite that identity account. Without an existing account, the setup screen creates the first owner. Database uniqueness makes competing setup requests safe across webservers.

Sign in with the owner's existing email/password and select **IAM** in the sidebar or Kestra account menu to create accounts, reset their passwords, or disable them. The owner cannot be disabled through this API. Each account can change its own password from the account menu by supplying its current password. Passwords require 8–256 characters, including uppercase and lowercase letters and a digit.

Only the owner can administer accounts. All enabled accounts have the existing OSS access to workflows and instance resources. Namespace permissions, roles, and resource isolation require a separate RBAC implementation. This mode does not implement SSO, email verification, invitations, self-registration, or email password recovery. Owner access must be preserved; there is no unauthenticated owner password reset endpoint.

## Authentication and sessions

Browser sign-in issues a random 256-bit opaque session token in an HttpOnly, SameSite=Strict cookie. Only its SHA-256 hash is stored in the database. The browser receives a separate non-secret login flag for the existing UI. The previous password-bearing Basic Authentication cookie is cleared and is not accepted in identity mode.

Sessions are shared between webservers through the database. Logout revokes the current session. Changing a password or administering an account rotates its credential version, immediately invalidating every existing session on every node. Re-enabling an account does not restore old sessions. Sessions expire at the configured lifetime without sliding renewal.

API clients may use `Authorization: Basic` with an individual account's email/password or `Authorization: Bearer` with a session token. Invalid explicit credentials never fall back to a cookie. Password authentication allows ten attempts per normalized email and remote IP per minute on each webserver, resetting after a successful login. Concurrent attempts count toward the same limit. Existing CSRF validation also covers identity session cookies.

Authenticated requests propagate the stable account ID through Kestra's existing event actor context, providing attribution for the later audit-log implementation.

Private MCP sessions are owned by the authenticated account ID. Other accounts cannot reuse or close those sessions. The same account can reconnect after a new login, and MCP execution attribution uses its email.

## API

All routes use the instance API prefix, without a tenant:

| Route | Access | Purpose |
| --- | --- | --- |
| `POST /api/v1/login` | Public | Existing `{username, password}` login contract; creates a session |
| `POST /api/v1/logout` | Public, with CSRF protection for cookies | Revokes the supplied session and clears cookies |
| `GET /api/v1/identity/me` | Authenticated | Returns non-secret account details |
| `GET /api/v1/identity/users?page=1&size=25` | Owner | Paged account list |
| `POST /api/v1/identity/users` | Owner | Creates `{email, name, password}` |
| `PUT /api/v1/identity/users/{id}` | Owner | Updates `{name, disabled, password?}`; omitted password preserves it |
| `POST /api/v1/identity/password` | Authenticated | Changes `{currentPassword, password}` and replaces the browser session |

The database migrations add `identity_users` and `identity_sessions` without changing existing settings. Back up the database before upgrading. Disabling identity mode returns authentication to the separately stored Basic Authentication credentials; it does not synchronize identity password changes back to that account. Keep the mode consistent across all webservers.
