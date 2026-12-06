# Managed namespace secrets

Managed secrets are an opt-in OSS backend for `secret('KEY')`. Values are encrypted in H2, PostgreSQL, or MySQL. The UI and management API return metadata only; they cannot reveal a stored value. The existing environment backend remains available.

## Configuration

Configure the webserver/controller or standalone server with a dedicated encryption key. Generate 32 random bytes with a cryptographically secure generator and Base64-encode them. Supply the key through deployment configuration, separate from database backups; do not commit it. An example configuration using a deployment environment variable:

```yaml
kestra:
  secret:
    store:
      enabled: true
      inheritance-enabled: true
      encryption:
        active-key: primary
        keys:
          primary: ${MANAGED_SECRET_KEY}
```

Missing, invalid, or unavailable encryption keys fail closed. There is no plaintext storage fallback. The active key must exist in a keyring of one to sixteen Base64-encoded AES-256 keys. Key ids contain up to 32 lowercase letters, digits, underscores, or hyphens, beginning with a letter or digit. Back up the keyring separately: ciphertext cannot be recovered without its key.

Values use AES-GCM with a fresh random nonce and an authentication tag. Tenant, namespace, canonical secret name, format version, and encryption key id are authenticated alongside the ciphertext. Copying ciphertext between secret identities fails authentication. Empty values are encrypted too. Values must be valid Unicode of at most 65,536 UTF-8 bytes. Descriptions are public metadata of at most 2,048 characters. Secret names are case-insensitive, stored uppercase, and contain up to 256 letters, digits, underscores, dots, or hyphens, starting with a letter, digit, or underscore. Namespace ids use Kestra's namespace contract and are limited to 150 characters: the first character is alphanumeric, and non-empty dot-separated segments contain lowercase letters, digits, underscores, or hyphens. Descendant segments may begin with an underscore or hyphen, such as `company._internal` or `company.-ops`.

## Resolution and permissions

`secret('TOKEN')` tries the flow namespace, then each dot-separated parent, then `SECRET_TOKEN` from the process environment. The closest existing managed value wins, including an empty value. Set `inheritance-enabled: false` to use only the exact namespace before environment fallback. Database, decryption, authentication, and transport failures stop resolution; only an absent managed value allows fallback. No values or misses are cached, so updates and deletion take effect on the next lookup.

An explicit `namespace=` in `secret()` is restricted to the flow's own namespace or configured ancestors. It cannot reach siblings or descendants, even though the default OSS namespace-sharing policy permits cross-namespace access to some other resources. Inheritance grants flows the ability to consume parent secrets; management metadata only includes ancestors the current caller may list. Place broad credentials in parents deliberately.

With local identity enabled, Administrators manage all namespaces. Editors create, replace, edit metadata, and delete in their granted namespace subtrees. Viewers can list metadata there but cannot write. Only Administrators can rotate the encryption key, including when an Editor has `*` grants. Existing Basic Auth deployments retain administrator access. With managed secrets disabled, environment secret metadata stays administrator-only when local identity is enabled.

This is a credential store, not a workflow sandbox. A flow that can consume a secret can use it in task code, outputs, or network calls. Normal `secret()` rendering registers the returned value for Kestra's log masking, but users must still avoid deliberately publishing secret outputs. Workers are trusted fleet members. The shared worker credential is not an individual worker or per-tenant identity; it permits access to the controller's managed secret service. The existing worker tenant guard remains available for editions that restrict tenants.

## Distributed workers

Workers never access the secret database or receive encryption keys. Enable `kestra.secret.store.enabled` and the same inheritance setting on each worker; omit its entire `encryption` block. The worker resolves values through the controller over an authenticated TLS connection. Both TLS and Basic Auth are required for this RPC, including on loopback. Existing non-secret RPCs retain their prior defaults.

```yaml
kestra:
  grpc:
    basic-auth:
      enabled: true
      username: worker
      password: ${WORKER_CONTROLLER_PASSWORD}
    tls:
      enabled: true
      # On controllers: PEM certificate chain and unencrypted PKCS#8 private-key file.
      certificate-chain: /run/certificates/controller-chain.pem
      private-key: /run/certificates/controller-key.pem
      # On workers: optional CA PEM file; otherwise use the JVM trust store.
      trust-certificate: /run/certificates/controller-ca.pem
```

Workers only need the `trust-certificate` entry from the TLS file settings. The controller's certificate must match the configured controller hostname. Hostname verification remains enabled. HTTP management traffic should also use the deployment's normal HTTPS endpoint. Standalone servers resolve secrets directly and do not require gRPC TLS for that local path.

## Management API

All paths below are under `/api/v1/{tenant}`. Keys and namespaces are URL-encoded path segments. Creation returns 201; replacement and metadata changes return 200; deletion returns 204. Responses have `Cache-Control: no-store`. Listing responses include `results`, `total`, and `readOnly: false`; individual account permissions determine write access. Namespace permissions apply before filtering, counting, and pagination.

| Method and path | Request |
| --- | --- |
| `GET /secrets` | `page`, `size`, `filters[namespace][EQUALS]`, `filters[q][EQUALS]`; metadata only |
| `GET /namespaces/{namespace}/inherited-secrets` | Authorized namespace-to-key metadata map |
| `POST /namespaces/{namespace}/secrets` | `{ "key": "TOKEN", "value": "...", "description": "public metadata" }` |
| `PUT /namespaces/{namespace}/secrets/{key}` | `{ "version": "current-version", "value": "...", "description": "public metadata" }` |
| `PATCH /namespaces/{namespace}/secrets/{key}` | `{ "version": "current-version", "description": "public metadata" }`; retains value |
| `DELETE /namespaces/{namespace}/secrets/{key}?version=...` | Current version required |
| `POST /secrets/rotate?size=100&afterId=...` | Administrator only; no request body required |

Writes use version comparisons in the database. Duplicate names or stale versions return 409; a missing target returns 404; invalid requests use Kestra's 422 validation response. Reload metadata after a conflict. An empty string explicitly replaces a secret with an empty value; PATCH never changes its value. Cookie-authenticated writes require the standard CSRF cookie/header. Resource mutation audit events contain namespace, name, actor, and operation, without plaintext or ciphertext. HTTP access auditing classifies the new endpoints as `SECRET`; runtime value lookups do not create an audit event per lookup.

## Key rotation

1. Add the new key to every controller/webserver keyring while retaining all old keys.
2. Deploy every writer with the new `active-key`. New writes now use it; old rows remain readable.
3. Call the rotation endpoint in batches of 1–1,000. Pass the returned `nextCursor` as `afterId` until it is null. Each response reports `scanned`, `rotated`, and `conflicts`.
4. Repeat from the beginning until no rows need rotation and no conflicts remain. Concurrent edits/deletions are skipped using version comparisons. A restart from the beginning also catches old-key writes from a node that had not yet switched. A malformed row aborts preparation of its entire batch before that batch writes anything.
5. Remove an old key only after all nodes use the new key and live data, backups, and your restore policy no longer require it. Losing a needed old key prevents decryption. Keep it through the deployment rollback window.

Rotation preserves identity and creation time, changes the metadata version, and records successful changes in the audit log. Stale clients must reload after rotation. The cursor is an opaque stable record id, not a secret value or encryption key.

## Rollout, rollback, and verification

The three database migrations are additive and create a separate `managed_secrets` table and metadata index. Upgrade controllers and workers before enabling the store. Keep the same active keyring on all server nodes. Enable TLS/authentication before routing worker secret lookups. Memory-only deployments are unsupported; an enabled store without a resolver fails during construction instead of silently ignoring stored secrets.

Disabling the flag stops managed resolution and removes the managed API/UI while preserving encrypted rows. Flows must then use environment secrets or stop using managed names. Do not remove the table or encryption keys as a routine rollback. Restoring a database requires restoring the matching keyring.

Use the Secrets page or a namespace's Secrets tab to create `TOKEN`, reference it in a flow as `{{ secret('TOKEN') }}`, and verify masked logging. Compare Editor and Viewer accounts and a sibling namespace. Tests cover cryptographic binding/tampering, key retention and rotation, all three database dialects, optimistic concurrency, scopes and totals, CSRF, metadata-only responses/audits, worker TLS/authentication and failures, rendering/masking, browser CRUD and races, and the disabled feature path. The certificate/private key under `worker-controller/src/test/resources/managed-secrets-tls` are test fixtures only.

## Design references

The implementation was informed by Airflow's active-key/old-key rotation model and Windmill's scoped encrypted variables and metadata listings. It does not copy their code, use Airflow's plaintext fallback, or store the master key beside encrypted values as Windmill's workspace-key implementation does.

- [Airflow Fernet and key rotation](https://airflow.apache.org/docs/apache-airflow/stable/security/secrets/fernet.html); local reference `airflow-core/src/airflow/crypto.py` and `models/variable.py`.
- [Windmill variables](https://github.com/windmill-labs/windmill/blob/main/backend/windmill-store/src/variables.rs) and [encryption implementation](https://github.com/windmill-labs/windmill/blob/main/backend/windmill-common/src/variables.rs).
- [Kestra secret resolution](https://kestra.io/docs/concepts/secret) and [worker secret transport](https://kestra.io/docs/enterprise/governance/secrets-manager).
