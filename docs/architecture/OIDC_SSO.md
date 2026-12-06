# OIDC single sign-on for local accounts

OIDC is optional in OSS and uses the existing local accounts, roles, namespace grants, sessions, and audit history. An Administrator first provisions a local account. That account signs in with its password and explicitly links its identity provider account. Subsequent provider logins resolve the exact issuer and subject to that local account.

The protected owner always uses local email/password authentication and cannot link an external identity. Keep its credentials available for recovery. Other accounts also retain their local passwords, including after linking or unlinking. There is no email matching, automatic account creation, invitation flow, or role synchronization from provider claims.

## Configuration

Configure the same identity and OIDC settings on every webserver. The base URL is the external server origin and optional server context path, **without `/ui` or `/api/v1`**. Callback URLs use that base plus `/api/v1/identity/oidc/{provider}/callback`; browser return URLs use that base plus `/ui` and the application route. Host and forwarded headers cannot override either origin.

```yaml
kestra:
  webserver:
    cookies:
      secure: true
  server:
    identity:
      enabled: true
      session-ttl: PT8H
      oidc:
        enabled: true
        base-url: https://kestra.example.com
        flow-ttl: PT5M
        request-timeout: PT5S
        max-starts-per-minute: 100
        providers:
          company:
            label: Company SSO
            issuer: https://idp.example.com/realms/company
            client-id: kestra
            client-secret: ${OIDC_CLIENT_SECRET}
            client-authentication: CLIENT_SECRET_BASIC
            scopes:
              - openid
```

Register `https://kestra.example.com/api/v1/identity/oidc/company/callback` as an exact redirect URI in the provider. For a deployment under `/kestra`, use `base-url: https://kestra.example.com/kestra` and register the callback with that prefix. Provider ids use 1–32 lowercase letters, digits, underscores, or hyphens, beginning with a letter or digit. Configure 1–16 providers; display labels are limited to 80 characters.

The provider must support OIDC discovery, the authorization code flow, S256 PKCE, and RS256 ID tokens with RSA keys of at least 2048 bits. The initial implementation supports `CLIENT_SECRET_BASIC`, `CLIENT_SECRET_POST`, and public clients with `NONE`. A secret selects Basic authentication by default; no secret selects `NONE`. When discovery omits token endpoint authentication methods, the OIDC default of `client_secret_basic` applies. `openid` is mandatory in scopes. Additional profile scopes can be requested, but their claims do not change the local account.

Use HTTPS for the server, issuer, and all discovered endpoints. `allow-insecure-localhost: true` permits HTTP only for the explicit hosts `localhost`, `127.0.0.1`, and `::1`, for development. It does not allow HTTP on LAN addresses or other hosts. Do not put credentials in URLs. This implementation requires endpoint URLs without queries, fragments, userinfo, or dot segments.

Flow TTL accepts 30 seconds to 10 minutes. Provider requests accept 100 milliseconds to 30 seconds, including response body transfer. Responses are limited to 256 KiB and ID tokens to 64 KiB. Provider HTTP redirects are refused. Discovery and signing keys are cached for five minutes; an unknown signing key id can refresh keys at most once per second per provider on a webserver. Providers should rotate to a new key id when rotating keys.

Start attempts are limited per direct peer IP, per webserver, over a one-minute cache window. The configurable limit accepts 1–10,000 attempts; the peer cache holds at most 10,000 entries. Behind a reverse proxy the peer may be the proxy, so size this limit for aggregate traffic and apply appropriate ingress limits. Password reauthentication uses the existing local password throttle independently.

## Linking, login, and unlinking

1. Provision the local account and its role/grants through IAM.
2. Sign in as that account with its local password. Select **OAuth Provider** in the account menu.
3. Select a provider, enter the current local password, and select **Next**. The resulting **Login** link opens the provider. Password proof is required before this link is issued; Basic authentication alone cannot start a link.
4. Complete provider authentication. The callback commits the binding, rotates the local credential version, and creates a replacement browser session before redirecting back to the account page. Every older cookie and bearer session is invalidated.
5. On future visits, choose the provider on the login page. Its issuer and subject select the linked local account; current local permissions apply.

Unlink from the same account page using **Delete** and the current local password. Unlinking also rotates the credential version and replaces the current browser session. A user cannot unlink another user's identity. Only one binding for each configured provider can belong to a local account, and the same issuer/subject cannot belong to two local accounts, including through provider aliases. Removing a provider configuration disables its login routes; users can still remove its stored binding after signing in locally.

An email claim, even with `email_verified: true`, cannot claim an existing account. Provider names, email addresses, roles, and groups do not overwrite local account data. Disabling an account, changing its password, role, or grants, or logging out invalidates an outstanding link if its initiating session loses authority. Provider/client/base/scope/flow-lifetime changes also invalidate outstanding flows. Keep configuration consistent across nodes.

## Protocol and session guarantees

Each flow has independent random 256-bit state, nonce, and PKCE verifier values. A separate random browser binding uses a Secure, HttpOnly, SameSite=Lax, host-only `__Host-KESTRA_OIDC` cookie with `Path=/`. Local HTTP development uses `KESTRA_OIDC`. Only hashes of state and browser identifiers are stored. Concurrent tabs share the browser binding but have distinct state, nonce, and verifier values.

The database consumes a matching, unexpired state exactly once under a row lock. A different browser or provider cannot consume it. A valid matching callback consumes the flow even if the provider subsequently fails. Expired challenges are removed in batches of at most 100 on new starts. Temporary nonce and verifier values are stored until consumption or cleanup; protect and back up the database accordingly.

Callback validation checks the response issuer when supplied, requires it when advertised by discovery, and verifies the ID token signature against discovery's trusted JWKS. It validates issuer, subject, audience and authorized party, nonce, expiry, issued-at, and optional not-before/authentication time. Clock skew is limited to 30 seconds. Token-supplied key locations, unsigned/symmetric tokens, duplicate JSON members, malformed claims, weak keys, and ambiguous signing keys are rejected.

Link callbacks recheck and lock the initiating local session in the binding transaction after the provider exchange, so logout or expiry during that exchange prevents linking. They do not depend on the cross-site request carrying Kestra's SameSite=Strict login cookie. Login resolves the external binding and account credential version in one database snapshot, so concurrent unlinking cannot issue a session with the replacement version. A completed login issues the existing random, database-backed local session, with Secure cookies when the configured external base uses HTTPS, including behind a TLS proxy. Existing CSRF checks protect cookie-authenticated linking and unlinking. Provider callbacks use GET and require the one-time browser-bound state instead.

Errors redirect to fixed local UI routes with a generic `sso=failed` status. Provider errors, codes, tokens, and exception messages are not returned in redirects. Local return paths are validated, including encoded dot segments and header-injection attempts. Callback and start responses use `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

Local logout revokes the Kestra session. This release does not perform provider-wide or RP-initiated logout, back-channel logout, refresh-token renewal, or automatic provider offboarding synchronization. Removing access at the IdP does not immediately revoke an already issued Kestra session; disable the local account to revoke it immediately. No access, ID, or refresh tokens are retained as local session credentials.

## Audit and API

With [audit collection](AUDIT_LOGS.md) enabled, successful binding changes emit `ACCOUNT` events with `IDENTITY_LINK` or `IDENTITY_UNLINK`. Authentication outcomes use `AUTHENTICATION / LOGIN`. A failed callback's HTTP redirect is not misclassified as a successful login. Account ids and fixed operation names provide attribution; provider subject, claims, codes, tokens, state, nonce, verifier, callback query, and passwords are excluded. Existing audit writes remain fail-open and can leave gaps on audit storage failure.

All API routes are tenantless, relative to the configured server context path:

| Route | Contract |
| --- | --- |
| `GET /api/v1/configs/login` | Public provider ids and labels; no credentials, issuer, endpoints, or claims |
| `GET /api/v1/identity/oidc/{provider}/login?from=/main/flows` | Start login; `from` is a UI router path without `/ui` |
| `GET /api/v1/identity/oidc/{provider}/callback` | Browser-bound single-use callback |
| `POST /api/v1/identity/oidc/{provider}/link` | `{currentPassword, from?}` with an active session; returns `{redirectUrl}` |
| `GET /api/v1/identity/oidc/identities?page=1&size=25` | Own paged binding ids, provider ids, and timestamps; no issuer or subject |
| `POST /api/v1/identity/oidc/identities/{id}/unlink` | `{currentPassword}`; returns safe local account details and replacement session cookies |

The `oidcEnabled` configuration flag enables the account menu. OIDC is disabled by default; disabled deployments retain existing password login behavior and do not expose the new controller. Additive migrations create `identity_external_identities` and `identity_oidc_flows` on H2, PostgreSQL, and MySQL. Rollback by disabling OIDC preserves local accounts and passwords; do not drop the tables during a rolling deployment.

## Design references and tests

The design draws on Airflow FAB's `auth_user_oauth` in `providers/fab/src/airflow/providers/fab/auth_manager/security_manager/override.py` for disabled-account checks and explicit registration/role policy, and its `views/auth_oauth.py` for committing session state before redirecting. Windmill's `backend/windmill-oauth/src/lib.rs` informed browser-bound callback state and PKCE handling. Windmill's OSS OIDC-specific files contain Enterprise stubs, so they were not used as an implementation. No upstream implementation code was copied.

Protocol checks follow [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) and the [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1). Nimbus JOSE JWT performs cryptographic verification; application code enforces the restricted algorithms, trusted keys, and local identity policy.

Tests use a local HTTP identity provider with real signed tokens and authorization-code/PKCE exchange. They cover protocol attacks and provider failures, complete HTTP linking/login/unlinking with CSRF enabled, permission and session changes, redaction, expiry, concurrent callback consumption, competing binding claims, and storage behavior on all three supported databases. UI unit tests and Chrome Storybook interactions cover navigation, loading/empty/error states, password proof, duplicate submission, owner restrictions, pagination, retries, and untrusted labels.
