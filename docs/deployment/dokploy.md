# Deploy this fork from source with Dokploy

This deployment builds the UI and Java application from this Git checkout, then runs a standalone Kestra server and PostgreSQL 18. It includes local identity, namespace permissions, audit logs, managed secrets, service accounts, and scoped API tokens. It does not need Keycloak, a container registry account, or an image release.

## Configure Dokploy

1. Commit and push the deployment files and application changes to your fork.
2. Create a project and a **Compose** service. Choose **Docker Compose**, not Docker Stack, because Stack does not build images.
3. Connect the GitHub repository, select the deployment branch, and set **Compose Path** to `./docker-compose.dokploy.yml`.
4. Enable **Isolated Deployments** so this stack's `postgres` service name cannot collide with another application's database.
5. Add the environment variables below in **Environment**.
6. Point your domain at the Dokploy server. In **Domains**, add your domain, select service `kestra`, target port `8080`, and enable HTTPS.
7. Deploy, wait for both containers to become healthy, and sign in with the initial owner's email and password.

Dokploy must rebuild the image on deployment. Its normal Compose deployment command includes `--build`; preserve that option if you override the command in **Advanced**. Pushing code can trigger a deployment through Dokploy's webhook/Auto Deploy configuration.

## Environment

```dotenv
KESTRA_PUBLIC_URL=https://kestra.example.com/
KESTRA_OWNER_EMAIL=owner@example.com
KESTRA_OWNER_PASSWORD=<a-unique-password-with-uppercase-lowercase-and-a-digit>
POSTGRES_PASSWORD=<a-unique-database-password>
MANAGED_SECRET_KEY=<base64-encoded-32-random-bytes>
```

All five variables are required; empty values also stop Compose before deployment. Generate the encryption key with `openssl rand -base64 32`, or an equivalent cryptographically secure generator. Generate fresh credentials rather than using the placeholders above. Keep these values in Dokploy, outside Git and Docker build arguments. Use single-line passwords: PostgreSQL's initialization truncates a password at a newline, so the database entrypoint rejects carriage returns and line feeds before touching the database. When entering dotenv values containing `$` or quotes, follow Docker Compose's dotenv quoting rules.

The `KESTRA_OWNER_EMAIL` and `KESTRA_OWNER_PASSWORD` environment variables create the initial owner directly during startup. A fresh deployment shows the login page, without account setup. Invalid or incomplete owner credentials stop startup instead of opening public setup. The password must contain 8 to 256 characters, including uppercase and lowercase letters and a number. Once created, the identity account and its password live in PostgreSQL. Change its password in Kestra; changing the bootstrap environment does not reset an existing owner. Changing `POSTGRES_PASSWORD` alone also does not change the password of an already initialized PostgreSQL database.

Secure browser cookies default to `true`. Keep that default behind Dokploy HTTPS. For an isolated local HTTP test only, set `KESTRA_COOKIES_SECURE=false` and use an HTTP `KESTRA_PUBLIC_URL`. The Compose file passes credentials through container environment variables and resolves them at runtime, avoiding interpolation into the embedded configuration's YAML structure.

## Storage and upgrades

The named `postgres-data` volume contains workflows, accounts, sessions, API-token hashes, audit records, and encrypted managed secrets. The named `kestra-data` volume at `/app/storage` contains Kestra's local storage, including execution and namespace files. Neither PostgreSQL nor the unauthenticated management port is published on the host. Dokploy routes the Kestra web service to its internal port `8080`.

Keep the same volumes and `MANAGED_SECRET_KEY` across deployments. Back up PostgreSQL and `/app/storage`; back up the encryption key separately. A database restore needs the matching encryption key. Back up before an upgrade because startup applies database migrations. Do not select Dokploy's delete-volumes option for a deployment you intend to retain.

## Build and worker behavior

The image uses Node 24, npm 11.16.0, Java 25, the repository's Gradle wrapper, and the same public slim runtime base as upstream. The UI builder uses the official full Node Bookworm image from the public ECR mirror, with Git already installed. The source build does not run APT or install OS packages; it consumes prebuilt base images. Its base images are pinned by digest in `Dockerfile.dokploy`; update those digests deliberately for base-image security updates. The first build downloads dependencies and compiles the application. Later builds can reuse BuildKit's npm and Gradle caches. Allow enough memory and disk for both the build and your running services; Java compilation is limited to two Gradle workers.

Build from a normal Git checkout, as Dokploy does. The UI build needs Git history for its commit metadata. `Dockerfile.dokploy.dockerignore` retains that metadata while excluding Git configuration, local credentials, environment files, generated application files, dependency directories, and build outputs. Only the newly built executable and the entrypoint enter the runtime image. A source ZIP without `.git`, or a worktree whose `.git` is an external pointer, is not a supported build context.

The server runs as the non-root `kestra` user, with no added Linux capabilities or host Docker socket. Built-in core tasks work without Docker access. External plugins are not bundled: install the plugins needed by your flows in a derived image/build rather than depending on changes made inside a running container. Docker task runners additionally need an explicitly configured Docker endpoint and shared task working directories; the base deployment does not configure those. Standalone managed-secret resolution does not need separate worker/controller TLS settings. See [managed secrets](../architecture/MANAGED_SECRETS.md) before separating workers.

After `npm ci` succeeds, the Dockerfile runs `node scripts/ensure-sdk.mjs --record-install` to record the installed lockfile hash. The SDK prebuild hook can then bundle the SDK without running a redundant `npm install`. Lockfile changes still trigger the normal dependency refresh. Use the record command only immediately after a successful external installation.

## Registry connectivity

If the build fails while loading metadata for `public.ecr.aws` with a TLS handshake timeout, the Docker daemon could not reach that registry before compilation started. Select a reachable registry by adding this optional variable in Dokploy's **Environment**, then redeploy:

```dotenv
DOKPLOY_NODE_IMAGE=node:24-bookworm
```

This selects the full official Node image on Docker Hub, which includes Git and requires no APT installation during our build. The override is passed only as a Docker build argument. Leave it unset or empty to use the pinned ECR default. For reproducible builds, pin the override to a digest verified on your server after a successful pull. A timeout is a network/connectivity failure; the override helps only if the alternate registry is reachable.

## Verify the deployment

After startup, sign in, create an Editor and Viewer with different namespace grants, create a managed secret and consume it from a flow, and create a scoped service-account token. Confirm that a Viewer cannot mutate resources, a token cannot reach another namespace, and administrative activity appears in Audit logs. Redeploy and confirm that those resources and stored files remain available.

The automated checks require Python 3.10+ and Docker with Linux containers:

```sh
python dev-tools/test-dokploy.py
python dev-tools/test-dokploy.py --integration
```

The first command validates Compose's required variables, runtime interpolation, defaults, storage, network exposure, and the actual Docker build-context exclusions. The integration command also builds the image and exercises an isolated PostgreSQL/Kestra stack, including feature APIs, workflow execution, encryption, and recreation with persistent volumes. Test logs are written under ignored `build/dokploy-validation`. Test containers and test volumes are removed afterward; existing deployments are not touched.

To include the packaged UI in a real browser, install the UI dependencies and Playwright's Chromium (`cd ui`, `npm ci`, `npx playwright install chromium`), then run `python dev-tools/test-dokploy.py --integration --browser` from the repository root. This checks browser login and the accounts, service accounts, managed secrets, and audit pages.

Set `DOKPLOY_TEST_BROWSER_CHANNEL=chrome` or `msedge` to use an already installed browser instead of Playwright's bundled Chromium.

Browser checks use real local Kestra APIs and stub only the upstream `api.kestra.io` configuration, news feed, and telemetry endpoints, so external-service availability does not affect deployment regression tests. Dokploy's domain routing and certificate issuance still need verification on your actual server.

References: [Dokploy Compose](https://docs.dokploy.com/docs/core/docker-compose), [Compose domains](https://docs.dokploy.com/docs/core/docker-compose/domains), [isolated deployments](https://docs.dokploy.com/docs/core/docker-compose/utilities), [Docker build contexts](https://docs.docker.com/build/concepts/context/).
