# Service accounts and scoped API tokens

Enable local identity with `kestra.server.identity.enabled: true`. Administrators can open **IAM → Service accounts** to create machine identities and manage their tokens. This feature uses the existing H2, PostgreSQL, or MySQL database and requires no identity provider. Existing user passwords, browser sessions, Basic Authentication deployments, and OIDC account links retain their behavior.

## Permissions

Service accounts have a name, optional public description, namespace grants, and either the Editor or Viewer role. They have no password, browser login, owner privileges, or Administrator role. Each API token has an independent name, namespace grants, scopes, and expiration. All tokens require `READ`; Editor accounts can additionally issue `WRITE` tokens. `WRITE` includes the execution operations already available to namespace Editors. A read-only token remains a Viewer even when its service account is an Editor.

Token grants must be contained in the account's namespace subtrees. For example, an account granted `company` may issue a token limited to `company.production`; that token cannot access `company`, `company.production2`, or `company.development`. `*` is allowed only when the account also has `*`. Namespaces use Kestra's namespace contract, including descendant segments such as `company._internal` and `company.-ops`. Up to 100 grants of 150 characters are accepted. Search results and totals are filtered before pagination through the existing namespace ACL.

Tokens work on the REST resource endpoints classified by the existing identity permission annotations and on `GET /api/v1/identity/me` and safe configuration metadata. They cannot manage human accounts, service accounts, API tokens, OIDC links, plugins, or instance administration. Machine tokens are not accepted as browser cookies, passwords, MCP session credentials, or worker/controller credentials. They do not turn an execution into a sandbox: trusted Editors may run code in the namespaces and workers they can operate.

## Credentials and lifecycle

Issuance returns a `kestra_sa_` credential containing 256 bits of cryptographically random entropy. Only its SHA-256 hash is persisted. The creation/rotation response shows the plaintext once; listing responses contain metadata only. Response caching is disabled. Pass the credential in `Authorization: Bearer ...` over HTTPS. An invalid explicit Authorization header never falls back to a logged-in browser cookie.

Each token must expire between one minute and 365 days from issuance. Expiration is checked on every request, with no credential or permission cache. Rotation atomically revokes an active token and issues a new one; concurrent rotations have one winner. A revoked, expired, disabled-account, or stale-account-version token cannot be rotated.

While the token drawer is open, its status and rotation controls refresh every second, and open token forms revalidate their expiration. Reopening the drawer immediately uses the current time. Deleting an account returns its list to the first page while preserving the page size, including when deletion removes the last row of a page.

Every account update, including name or description changes, invalidates all existing tokens. The UI warns before saving. Changing permissions, disabling an account, and deleting an account invalidate its credentials immediately. Re-enabling an account never restores old tokens. Issue replacement tokens after changing an account. Disabling/deleting and issuance/rotation serialize on the same account row, and creation checks the expected account version. Failed replacement insertion rolls back the old token's revocation.

Account updates and deletion require the current public `version`, returning 409 for a stale version. Token revocation is idempotent while its account and token metadata exist. Deleting the account cascades to its token rows. Expired and revoked token metadata remains available until account deletion.

## Management API

All management routes require a local human Administrator and use `/api/v1/identity/service-accounts`, without a tenant segment. Cookie-authenticated mutations require the normal CSRF cookie/header.

| Method and suffix | Purpose |
| --- | --- |
| `GET /` | Paged account list (`page`, `size`) |
| `POST /` | Create `{name, description?, role?, namespaces?}`; defaults to Viewer with no grants |
| `GET /{id}` | Account metadata and current version |
| `PUT /{id}` | Update `{version, name, description?, role, namespaces, disabled}` and invalidate tokens |
| `DELETE /{id}?version=...` | Delete the account and credentials |
| `GET /{id}/api-tokens` | Paged token metadata (`page`, `size`) |
| `POST /{id}/api-tokens` | Issue `{name, scopes, namespaces, expiresAt}` |
| `POST /{id}/api-tokens/{tokenId}/rotate` | Atomically replace an active token using the same issue contract |
| `DELETE /{id}/api-tokens/{tokenId}` | Revoke the specified token |

Example token request for an Editor account granted `company`:

```json
{
  "name": "Production deployment",
  "scopes": ["READ", "WRITE"],
  "namespaces": ["company.production"],
  "expiresAt": "2027-01-01T00:00:00Z"
}
```

Use a future expiration within the supported window. Creation and rotation return 201 with `{metadata, token}`. Account replacement returns 200, deletion/revocation 204, invalid requests 422, and stale account or token state 409. Never store the returned credential in a flow definition or source control.

## Auditing, migration, and verification

Audit events record service-account and API-token management without credential values or hashes. API operations identify the service account as `userId` and the non-secret token id as `credentialId`. That id travels with the existing actor context for asynchronous resource events. The audit UI displays it alongside the actor. Successful read-only requests retain the existing audit policy and are not logged individually.

HTTP audit events for token routes use the `API_TOKEN` resource, including failed and denied requests. Rotation and revocation identify the targeted token with `resourceId`, independently of the caller's `credentialId`. Collection routes have no target token id; successful issuance also produces a management event identifying the new token. Account administration retains the `SERVICE_ACCOUNT` resource and account id.

The additive `2.1.15-service-accounts` migration creates `identity_service_accounts` and `identity_api_tokens`, with a cascading foreign key and token lookup/index constraints, and adds nullable `credential_id` to audit logs. Back up the database before upgrading. Keep identity configuration consistent across webservers. Disabling local identity removes these APIs and authentication paths while retaining their data; it does not convert tokens into Basic Authentication credentials.

Tests exercise token/account grant intersection, read/write limits, validation and expiry boundaries, cross-namespace filtering, authentication-header precedence, cookie/password rejection, human/IAM/OIDC route denial, revocation and account invalidation, transaction rollback, concurrent rotation/revocation/account changes on all three databases, CSRF, metadata-only responses, and audit attribution. Regression coverage includes audit resource/target filtering across success, failure, and denial; deletion at pagination boundaries and failed deletions; and expiration transitions, mixed active/revoked rows, drawer reopening, and form lifetime validation without manual reloads.

## Design references

Windmill's OSS token hashing, expiration checks, and route-level scope enforcement informed the credential design (`backend/windmill-common/src/auth.rs`, `backend/windmill-api-auth/src/auth.rs`, and `backend/windmill-api/src/token.rs`). Airflow's auth-manager and API authorization boundaries informed the reuse of a shared authorization layer (`airflow-core/src/airflow/api_fastapi/auth/managers/base_auth_manager.py`). Their implementation code is not copied. This implementation uses opaque database-backed credentials to provide immediate revocation alongside Kestra's existing database-backed sessions.

- [Airflow API authentication](https://airflow.apache.org/docs/apache-airflow/stable/security/api.html)
- [Windmill token scope implementation](https://github.com/windmill-labs/windmill/blob/main/backend/windmill-api/src/token.rs)
- [Kestra API tokens](https://kestra.io/docs/enterprise/auth/api-tokens)
