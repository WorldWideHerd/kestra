#!/usr/bin/env python3
import argparse
import base64
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.dokploy.yml"
REPORT = ROOT / "build" / "dokploy-validation"
REQUIRED = ("POSTGRES_PASSWORD", "KESTRA_PUBLIC_URL", "KESTRA_OWNER_EMAIL",
            "KESTRA_OWNER_PASSWORD", "MANAGED_SECRET_KEY")


def environment():
    result = os.environ.copy()
    for key in REQUIRED + ("KESTRA_COOKIES_SECURE", "DOKPLOY_NODE_IMAGE", "COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_PROJECT_NAME"):
        result.pop(key, None)
    result.update({
        "POSTGRES_PASSWORD": "Db Aa1!$:#\"'\\" + secrets.token_hex(12),
        "KESTRA_PUBLIC_URL": "https://kestra.example.test/",
        "KESTRA_OWNER_EMAIL": "owner@dokploy.test",
        "KESTRA_OWNER_PASSWORD": "Owner Aa1!$:#\"'\\${NOT_AN_ENV_VAR}" + secrets.token_hex(12),
        "MANAGED_SECRET_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
    })
    return result


def run(arguments, env=None, check=True, timeout=120, log=None):
    if log is not None:
        with log.open("w", encoding="utf-8") as output:
            process = subprocess.run(arguments, cwd=ROOT, env=env, stdout=output,
                                     stderr=subprocess.STDOUT, timeout=timeout, text=True)
        if check and process.returncode:
            raise AssertionError(f"Command failed with exit {process.returncode}; see {log}")
        return process
    process = subprocess.run(arguments, cwd=ROOT, env=env, capture_output=True,
                             text=True, timeout=timeout, encoding="utf-8", errors="replace")
    if check and process.returncode:
        raise AssertionError(f"{arguments[0]} failed with exit {process.returncode}: {process.stderr[-2000:]}")
    return process


def model(env):
    return run(["docker", "compose", "--env-file", os.devnull, "-p", "kestra-dokploy-config-test",
                "-f", str(COMPOSE), "config", "--format", "json"], env=env, check=False)


class ComposeTests(unittest.TestCase):
    def test_default_node_builder_matches_the_pinned_dockerfile_default(self):
        dockerfile = (ROOT / "Dockerfile.dokploy").read_text(encoding="utf-8")
        default = re.search(r"^ARG NODE_IMAGE=(.+)$", dockerfile, re.MULTILINE).group(1).strip()
        for value in (None, ""):
            with self.subTest(override=value):
                env = environment()
                if value is not None:
                    env["DOKPLOY_NODE_IMAGE"] = value
                config = json.loads(model(env).stdout)
                self.assertEqual(config["services"]["kestra"]["build"]["args"]["NODE_IMAGE"], default)

    def test_node_registry_override_is_a_build_argument_only(self):
        env = environment()
        env["DOKPLOY_NODE_IMAGE"] = "node:24-bookworm@sha256:" + "a" * 64
        config = json.loads(model(env).stdout)
        service = config["services"]["kestra"]
        self.assertEqual(service["build"]["args"]["NODE_IMAGE"], env["DOKPLOY_NODE_IMAGE"])
        self.assertNotIn("DOKPLOY_NODE_IMAGE", service["environment"])
        self.assertNotIn("NODE_IMAGE", service["environment"])

    def test_source_build_does_not_run_apt(self):
        dockerfile = (ROOT / "Dockerfile.dokploy").read_text(encoding="utf-8")
        instructions = re.sub(r"\\\r?\n", " ", dockerfile)
        for command in re.findall(r"^RUN\s+(.+)$", instructions, re.MULTILINE):
            self.assertNotRegex(command, r"\bapt(?:-get|itude)?\b")

    def test_required_environment_is_rejected_when_missing_or_empty(self):
        for key in REQUIRED:
            for value in (None, ""):
                with self.subTest(variable=key, value="missing" if value is None else "empty"):
                    env = environment()
                    if value is None:
                        env.pop(key)
                    else:
                        env[key] = value
                    result = model(env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(key, result.stderr)

    def test_credentials_are_passed_literally_without_becoming_yaml(self):
        env = environment()
        env["POSTGRES_PASSWORD"] += "\n${UNDEFINED_DOKPLOY_TEST}"
        env["KESTRA_OWNER_PASSWORD"] += "${UNDEFINED_DOKPLOY_TEST}"
        result = model(env)
        self.assertEqual(result.returncode, 0, result.stderr)
        services = json.loads(result.stdout)["services"]
        self.assertEqual(services["postgres"]["environment"]["POSTGRES_PASSWORD"], env["POSTGRES_PASSWORD"].replace("$", "$$"))
        runtime = services["kestra"]["environment"]
        for name, value in (("KESTRA_POSTGRES_PASSWORD", env["POSTGRES_PASSWORD"]),
                            ("KESTRA_OWNER_PASSWORD", env["KESTRA_OWNER_PASSWORD"]),
                            ("MANAGED_SECRET_KEY", env["MANAGED_SECRET_KEY"])):
            self.assertEqual(runtime[name], value.replace("$", "$$"))
            self.assertNotIn(value, runtime["KESTRA_CONFIGURATION"])
            if name != "KESTRA_OWNER_PASSWORD":
                self.assertIn("$${" + name + "}", runtime["KESTRA_CONFIGURATION"])

    def test_owner_bootstrap_uses_runtime_environment_without_legacy_basic_auth(self):
        env = environment()
        runtime = json.loads(model(env).stdout)["services"]["kestra"]["environment"]
        self.assertEqual(runtime["KESTRA_OWNER_EMAIL"], env["KESTRA_OWNER_EMAIL"])
        self.assertEqual(runtime["KESTRA_OWNER_PASSWORD"], env["KESTRA_OWNER_PASSWORD"].replace("$", "$$"))
        self.assertNotIn("basic-auth:", runtime["KESTRA_CONFIGURATION"])

    def test_secure_cookies_are_default_and_local_http_is_explicit(self):
        env = environment()
        secure = json.loads(model(env).stdout)["services"]["kestra"]["environment"]
        self.assertEqual(secure["KESTRA_COOKIES_SECURE"], "true")
        env["KESTRA_COOKIES_SECURE"] = "false"
        local = json.loads(model(env).stdout)["services"]["kestra"]["environment"]
        self.assertEqual(local["KESTRA_COOKIES_SECURE"], "false")

    def test_postgres_rejects_multiline_passwords_before_initializing_data(self):
        env = environment()
        service = json.loads(model(env).stdout)["services"]["postgres"]
        entrypoint = [part.replace("$$", "$") for part in service["entrypoint"]]
        for suffix, expected in (("", 0), ("\nsecond-line", 1), ("\rsecond-line", 1), ("\r\n", 1)):
            with self.subTest(line_break=repr(suffix)):
                candidate = env.copy()
                candidate["POSTGRES_PASSWORD"] += suffix
                result = run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                              "--env", "POSTGRES_PASSWORD", "--entrypoint", entrypoint[0],
                              service["image"], *entrypoint[1:], "true"], env=candidate, check=False)
                self.assertEqual(result.returncode, expected)
                if expected:
                    self.assertIn("POSTGRES_PASSWORD must be a single line", result.stderr)

    def test_compose_builds_our_source_and_waits_for_postgres(self):
        services = json.loads(model(environment()).stdout)["services"]
        self.assertEqual(set(services), {"kestra", "postgres"})
        self.assertEqual(services["kestra"]["build"]["dockerfile"], "Dockerfile.dokploy")
        self.assertEqual(Path(services["kestra"]["build"]["context"]).resolve(), ROOT)
        self.assertNotIn("image", services["kestra"])
        self.assertEqual(services["kestra"]["command"], ["server", "standalone"])
        self.assertEqual(services["kestra"]["depends_on"]["postgres"]["condition"], "service_healthy")

    def test_database_and_application_storage_are_named_volumes(self):
        config = json.loads(model(environment()).stdout)
        for service, target in (("postgres", "/var/lib/postgresql"), ("kestra", "/app/storage")):
            mounts = config["services"][service]["volumes"]
            self.assertEqual(len(mounts), 1)
            self.assertEqual(mounts[0]["type"], "volume")
            self.assertEqual(mounts[0]["target"], target)
            self.assertIn(mounts[0]["source"], config["volumes"])

    def test_only_the_web_port_is_exposed_without_host_or_docker_access(self):
        services = json.loads(model(environment()).stdout)["services"]
        self.assertEqual(services["kestra"]["expose"], ["8080"])
        for service in services.values():
            self.assertFalse(service.get("ports"))
            self.assertFalse(service.get("privileged"))
            self.assertNotIn("container_name", service)
            for mount in service.get("volumes", []):
                self.assertNotIn("docker.sock", mount["target"])
        self.assertEqual(services["kestra"]["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", services["kestra"]["security_opt"])


class BuildContextTests(unittest.TestCase):
    def test_docker_excludes_local_credentials_and_outputs_but_keeps_build_inputs(self):
        excluded = (".env", "ui/.env.production", ".aws/credentials", ".ssh/id_rsa", ".codex/auth.json",
                    ".git/config", ".git/config.worktree", ".git/hooks/pre-commit", ".git/logs/HEAD",
                    ".plugins.override", ".gstack/private.json", "core/src/main/java/stale.class",
                    "build/local-iam/managed-secret-key.txt", "core/build/classes/private.class",
                    ".gradle/gradle.properties", "ui/node_modules/private.txt", "ui/packages/kestra-sdk/dist/index.js",
                    "cli/src/main/resources/application-local.yml", "docker/app/confs/application.yml",
                    "docker/app/secrets/private.yml", "docker/app/kestra", "plugins/private.jar",
                    "webserver/src/main/resources/ui/stale.html", "docker-compose.override.yml")
        included = (".git/HEAD", ".git/objects/pack/source.pack", "gradlew", "build.gradle", "gradle.properties",
                    "gradle/wrapper/gradle-wrapper.jar", "ui/package-lock.json", "ui/src/main.ts",
                    "ui/packages/kestra-sdk/src/openapi/index.ts", "cli/src/main/resources/application.yml",
                    "docker/usr/local/bin/docker-entrypoint.sh")
        with tempfile.TemporaryDirectory(prefix="kestra-dokploy-context-") as temporary:
            source = Path(temporary) / "source"
            output = Path(temporary) / "output"
            source.mkdir()
            for name in excluded + included:
                file = source / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text("context-test", encoding="utf-8")
            (source / "Dockerfile.dokploy").write_text("FROM scratch\nCOPY . /context/\n", encoding="utf-8")
            (source / "Dockerfile.dokploy.dockerignore").write_bytes((ROOT / "Dockerfile.dokploy.dockerignore").read_bytes())
            run(["docker", "build", "--file", str(source / "Dockerfile.dokploy"),
                 "--output", "type=local,dest=" + str(output), str(source)])
            for name in excluded:
                with self.subTest(excluded=name):
                    self.assertFalse((output / "context" / name).exists())
            for name in included:
                with self.subTest(included=name):
                    self.assertTrue((output / "context" / name).is_file())


class Client:
    def __init__(self, base):
        self.base = base
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies))
        self.csrf = None
        self.last_url = base

    def request(self, method, path, body=None, content_type="application/json", token=None, csrf=True):
        headers = {}
        if body is not None:
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            headers["Content-Type"] = content_type
        if token:
            headers["Authorization"] = "Bearer " + token
        if csrf and self.csrf and method not in ("GET", "HEAD"):
            headers["X-CSRF-TOKEN"] = self.csrf
        request = urllib.request.Request(self.base + path, data=body, method=method, headers=headers)
        try:
            response = self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        self.last_url = response.geturl()
        data = response.read()
        if "text/html" in response.headers.get("Content-Type", ""):
            match = re.search(rb'<meta\s+name="csrf-token"\s+content="([^"]+)"', data)
            if match:
                self.csrf = match.group(1).decode()
        for cookie in self.cookies:
            if "csrf" in cookie.name.lower() or "xsrf" in cookie.name.lower():
                self.csrf = urllib.parse.unquote(cookie.value)
        return response.status, response.headers, data

    def login(self, email, password):
        self.request("GET", "/")
        return self.request("POST", "/api/v1/login", {"username": email, "password": password})


class DeploymentTests(unittest.TestCase):
    browser = False
    env = None
    project = None
    base = None
    owner = None
    override = None

    @classmethod
    def compose(cls, *arguments, check=True, timeout=120, log=None, env=None):
        return run(["docker", "compose", "--env-file", os.devnull, "-p", cls.project,
                    "-f", str(COMPOSE), "-f", str(cls.override), *arguments],
                   env=env or cls.env, check=check, timeout=timeout, log=log)

    @classmethod
    def wait_ready(cls):
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            services = cls.compose("ps", "--format", "json", check=False)
            rows = [json.loads(line) for line in services.stdout.splitlines() if line.startswith("{")]
            if len(rows) == 2 and all(row.get("Health") == "healthy" for row in rows):
                port = cls.compose("port", "kestra", "8080").stdout.strip().rsplit(":", 1)[1]
                cls.base = "http://127.0.0.1:" + port
                return
            if any(row.get("State") in ("exited", "dead", "restarting") or row.get("Health") == "unhealthy" for row in rows):
                break
            time.sleep(2)
        cls.compose("logs", "--no-color", log=REPORT / "startup.log")
        raise AssertionError("Dokploy stack did not become healthy; see build/dokploy-validation/startup.log")

    @classmethod
    def signed_in(cls, email=None, password=None):
        client = Client(cls.base)
        status, _, _ = client.login(email or cls.env["KESTRA_OWNER_EMAIL"], password or cls.env["KESTRA_OWNER_PASSWORD"])
        if status != 204:
            raise AssertionError(f"Login returned {status}")
        return client

    @classmethod
    def setUpClass(cls):
        REPORT.mkdir(parents=True, exist_ok=True)
        cls.project = "kestra-dokploy-test-" + uuid.uuid4().hex[:10]
        cls.env = environment()
        cls.env["KESTRA_PUBLIC_URL"] = "http://localhost/"
        cls.env["KESTRA_COOKIES_SECURE"] = "false"
        cls.override = REPORT / (cls.project + ".yml")
        cls.override.write_text('services:\n  kestra:\n    stop_grace_period: 15s\n    ports:\n      - "127.0.0.1:0:8080"\n', encoding="utf-8")
        cls.addClassCleanup(cls.cleanup)
        cls.compose("build", "kestra", timeout=2400, log=REPORT / "integration-build.log")
        build_log = (REPORT / "integration-build.log").read_text(encoding="utf-8", errors="replace")
        if "[ensure-sdk] Dependencies in " in build_log:
            raise AssertionError("The SDK hook redundantly installed dependencies after npm ci")
        cls.compose("up", "-d", "--no-build", timeout=180, log=REPORT / "up.log")
        cls.wait_ready()
        cls.owner = cls.signed_in()

    @classmethod
    def cleanup(cls):
        if cls.project and cls.override:
            cls.compose("logs", "--no-color", check=False, log=REPORT / "runtime.log")
            cls.compose("down", "--volumes", "--remove-orphans", "--timeout", "15",
                        timeout=120, log=REPORT / "cleanup.log")
            run(["docker", "image", "rm", cls.project + "-kestra:latest"], check=False)
            cls.override.unlink(missing_ok=True)

    def result(self, client, method, path, body=None, expected=200, **options):
        status, headers, data = client.request(method, path, body, **options)
        self.assertIn(status, (expected,) if isinstance(expected, int) else expected, f"{method} {path}: HTTP {status}")
        try:
            value = json.loads(data) if data else None
        except json.JSONDecodeError:
            value = data
        return value, headers

    def user(self, role="VIEWER", namespaces=None):
        email = uuid.uuid4().hex + "@dokploy.test"
        password = "TestUserAa1!" + secrets.token_hex(12)
        value, _ = self.result(self.owner, "POST", "/api/v1/identity/users", {
            "email": email, "name": "Deployment test", "password": password,
            "role": role, "namespaces": namespaces or [],
        }, expected=201)
        return value, self.signed_in(email, password), password

    def secret(self, namespace, value=None):
        value = value or secrets.token_urlsafe(32)
        metadata, headers = self.result(self.owner, "POST", f"/api/v1/main/namespaces/{namespace}/secrets", {
            "key": "DEPLOYMENT_TEST", "value": value, "description": "Deployment verification",
        }, expected=201)
        self.assertNotIn(value, json.dumps(metadata))
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        return metadata, value

    def flow(self, namespace):
        flow_id = "deployment_test"
        body = (f"id: {flow_id}\nnamespace: {namespace}\ntasks:\n"
                "  - id: log\n    type: io.kestra.plugin.core.log.Log\n"
                "    message: \"secret={{ secret('DEPLOYMENT_TEST') }}\"\n"
                "outputs:\n  - id: secret_length\n    type: INT\n"
                "    value: \"{{ secret('DEPLOYMENT_TEST') | length }}\"\n").encode()
        self.result(self.owner, "POST", "/api/v1/main/flows", body,
                    content_type="application/x-yaml", expected=(200, 201))
        return flow_id

    def execution(self, namespace, flow_id, expected="SUCCESS"):
        boundary = "dokploy-" + uuid.uuid4().hex
        value, _ = self.result(self.owner, "POST", f"/api/v1/main/executions/{namespace}/{flow_id}",
                               ("--" + boundary + "--\r\n").encode(), expected=(200, 201),
                               content_type="multipart/form-data; boundary=" + boundary)
        deadline = time.monotonic() + 100
        while time.monotonic() < deadline:
            execution, _ = self.result(self.owner, "GET", "/api/v1/main/executions/" + value["id"])
            if execution["state"]["current"] in ("SUCCESS", "FAILED", "KILLED", "WARNING", "CANCELLED"):
                self.assertEqual(execution["state"]["current"], expected)
                return execution
            time.sleep(1)
        self.fail("Workflow did not finish in 100 seconds")

    def service_token(self, namespace, scopes=None, token_namespace=None):
        account, _ = self.result(self.owner, "POST", "/api/v1/identity/service-accounts", {
            "name": "Deployment test " + uuid.uuid4().hex, "role": "EDITOR", "namespaces": [namespace],
        }, expected=201)
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        issued, _ = self.result(self.owner, "POST", f'/api/v1/identity/service-accounts/{account["id"]}/api-tokens', {
            "name": "Deployment verification", "scopes": scopes or ["READ"],
            "namespaces": [token_namespace or namespace], "expiresAt": expiry,
        }, expected=201)
        return account, issued

    def assert_secret_output(self, execution, private):
        output, _ = self.result(self.owner, "GET", f'/api/v1/main/outputs/executions/{execution["id"]}')
        self.assertEqual(int(output["secret_length"]), len(private))

    def execution_logs(self, execution):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            logs, _ = self.result(self.owner, "GET", f'/api/v1/main/logs/{execution["id"]}')
            if "secret=" in json.dumps(logs):
                return logs
            time.sleep(0.5)
        self.fail("The workflow's secret log message was not indexed")

    def test_image_runs_new_executable_without_source_or_host_credentials(self):
        container = self.compose("ps", "-q", "kestra").stdout.strip()
        info = json.loads(run(["docker", "inspect", container]).stdout)[0]
        self.assertEqual(info["Config"]["User"], "kestra")
        self.assertEqual(info["State"]["Health"]["Status"], "healthy")
        self.assertFalse(info["HostConfig"]["Privileged"])
        result = self.compose("exec", "-T", "kestra", "sh", "-ec",
                              "test -x /app/kestra; test -w /app/storage; test -w /app/confs; "
                              "test -w /tmp/kestra-wd/tmp; test ! -e /src; test ! -e /app/.git; "
                              "test ! -e /app/.env; test ! -e /var/run/docker.sock; id -u")
        self.assertEqual(result.stdout.strip(), "1000")
        version = self.compose("exec", "-T", "kestra", "java", "-version")
        self.assertIn('version "25', version.stderr)

    def test_owner_bootstrap_and_authentication_failures(self):
        status, _, data = Client(self.base).request("GET", "/api/v1/configs/login")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(data)["isBasicAuthInitialized"])
        me, _ = self.result(self.owner, "GET", "/api/v1/identity/me")
        self.assertTrue(me["owner"])
        self.assertEqual(me["role"], "ADMIN")
        self.assertEqual(me["email"], self.env["KESTRA_OWNER_EMAIL"])
        self.result(Client(self.base), "GET", "/api/v1/identity/me", expected=401)
        wrong = Client(self.base)
        self.assertEqual(wrong.login(self.env["KESTRA_OWNER_EMAIL"], "WrongPasswordAa1!")[0], 401)
        cookies = {cookie.name: cookie for cookie in self.owner.cookies}
        self.assertIn("KESTRA_SESSION", cookies)
        self.assertIn("httponly", {key.lower() for key in cookies["KESTRA_SESSION"]._rest})

    def test_shipped_ui_and_javascript_assets_are_served(self):
        client = Client(self.base)
        html, _ = self.result(client, "GET", "/")
        ui_url = client.last_url
        self.assertIn(b'<div id="app"', html)
        assets = re.findall(rb'<script[^>]+src="([^"]+)"', html)
        self.assertTrue(assets)
        for asset in assets:
            path = urllib.parse.urlsplit(urllib.parse.urljoin(ui_url, asset.decode())).path
            javascript, headers = self.result(Client(self.base), "GET", path)
            self.assertIn("javascript", headers.get("Content-Type", ""))
            self.assertGreater(len(javascript), 100)
        configuration, _ = self.result(self.owner, "GET", "/api/v1/configs")
        self.assertTrue(configuration["identityEnabled"])
        self.assertTrue(configuration["auditEnabled"])

    def test_cookie_authenticated_writes_require_csrf(self):
        user = self.signed_in()
        self.result(user, "POST", "/api/v1/identity/users", {
            "email": uuid.uuid4().hex + "@dokploy.test", "name": "Rejected", "password": "UserPasswordAa1!",
        }, csrf=False, expected=403)

    def test_browser_can_sign_in_and_open_the_packaged_feature_pages(self):
        if not self.browser:
            self.skipTest("Use --browser with an installed UI Playwright browser to include browser checks")
        env = self.env.copy()
        env["DOKPLOY_TEST_URL"] = self.base
        run(["node", str(ROOT / "dev-tools" / "test-dokploy-browser.mjs")], env=env,
            timeout=180, log=REPORT / "browser.log")

    def test_viewer_and_editor_namespace_permissions_are_enforced(self):
        namespace = "dokploy.t" + uuid.uuid4().hex
        self.secret(namespace)
        _, viewer, _ = self.user("VIEWER", [namespace])
        _, editor, _ = self.user("EDITOR", [namespace])
        body = {"key": "EDITOR_TEST", "value": "Private test value"}
        self.result(viewer, "POST", f"/api/v1/main/namespaces/{namespace}/secrets", body, expected=403)
        self.result(editor, "POST", f"/api/v1/main/namespaces/{namespace}/secrets", body, expected=201)
        self.result(editor, "POST", "/api/v1/main/namespaces/unrelated/secrets", body, expected=403)
        for client in (viewer, editor):
            self.result(client, "GET", "/api/v1/identity/users", expected=403)
            self.result(client, "GET", "/api/v1/main/auditlogs/search", expected=403)

    def test_managed_secret_is_encrypted_and_resolves_in_a_real_workflow(self):
        namespace = "dokploy.t" + uuid.uuid4().hex
        metadata, private = self.secret(namespace)
        rows = self.compose("exec", "-T", "postgres", "psql", "-U", "kestra", "-d", "kestra", "-At", "-c",
                            "SELECT row_to_json(s) FROM managed_secrets s").stdout
        self.assertNotIn(private, rows)
        self.assertIn(namespace, rows)
        flow_id = self.flow(namespace)
        execution = self.execution(namespace, flow_id)
        self.assert_secret_output(execution, private)
        logs = self.execution_logs(execution)
        self.assertNotIn(private, json.dumps(logs))
        stale = {"version": "stale-version", "value": "Replacement"}
        self.result(self.owner, "PUT", f"/api/v1/main/namespaces/{namespace}/secrets/DEPLOYMENT_TEST", stale, expected=409)
        self.result(self.owner, "DELETE", f'/api/v1/main/namespaces/{namespace}/secrets/DEPLOYMENT_TEST?version={metadata["version"]}', expected=204)

    def test_service_tokens_are_scoped_revocable_and_hidden_from_metadata(self):
        namespace = "dokploy.t" + uuid.uuid4().hex
        self.secret(namespace)
        account, issued = self.service_token(namespace)
        client = Client(self.base)
        token = issued["token"]
        listing, _ = self.result(client, "GET", "/api/v1/main/secrets", token=token)
        self.assertTrue(any(secret["namespace"] == namespace for secret in listing["results"]))
        self.result(client, "POST", f"/api/v1/main/namespaces/{namespace}/secrets", {"key": "DENIED", "value": "x"}, token=token, expected=403)
        self.result(client, "GET", "/api/v1/identity/service-accounts", token=token, expected=403)
        metadata, _ = self.result(self.owner, "GET", f'/api/v1/identity/service-accounts/{account["id"]}/api-tokens')
        self.assertNotIn(token, json.dumps(metadata))
        self.result(self.owner, "DELETE", f'/api/v1/identity/service-accounts/{account["id"]}/api-tokens/{issued["metadata"]["id"]}', expected=204)
        self.result(client, "GET", "/api/v1/main/secrets", token=token, expected=401)

    def test_write_tokens_cannot_escape_their_scope_or_survive_account_disabling(self):
        parent = "dokploy.t" + uuid.uuid4().hex
        allowed, denied = parent + ".allowed", parent + ".denied"
        self.secret(allowed)
        self.secret(denied)
        account, issued = self.service_token(parent, ["READ", "WRITE"], allowed)
        client = Client(self.base)
        token = issued["token"]
        listing, _ = self.result(client, "GET", "/api/v1/main/secrets", token=token)
        self.assertEqual({secret["namespace"] for secret in listing["results"]}, {allowed})
        body = {"key": "WRITE_TEST", "value": "Private test value"}
        self.result(client, "POST", f"/api/v1/main/namespaces/{allowed}/secrets", body, token=token, expected=201)
        self.result(client, "POST", f"/api/v1/main/namespaces/{denied}/secrets", body, token=token, expected=403)
        self.result(self.owner, "PUT", f'/api/v1/identity/service-accounts/{account["id"]}', {
            "version": account["version"], "name": account["name"], "role": "EDITOR",
            "namespaces": [parent], "disabled": True,
        })
        self.result(client, "GET", "/api/v1/main/secrets", token=token, expected=401)

    def test_wrong_encryption_key_fails_closed_and_restoring_the_key_recovers_secrets(self):
        namespace = "dokploy.t" + uuid.uuid4().hex
        _, private = self.secret(namespace)
        flow_id = self.flow(namespace)
        self.assert_secret_output(self.execution(namespace, flow_id), private)
        wrong = self.env.copy()
        wrong["MANAGED_SECRET_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()
        try:
            self.compose("up", "-d", "--no-build", "kestra", env=wrong, timeout=180)
            self.wait_ready()
            type(self).owner = self.signed_in()
            execution = self.execution(namespace, flow_id, "FAILED")
            logs, _ = self.result(self.owner, "GET", f'/api/v1/main/logs/{execution["id"]}')
            self.assertNotIn(private, json.dumps(logs))
        finally:
            self.compose("up", "-d", "--no-build", "kestra", timeout=180)
            self.wait_ready()
            type(self).owner = self.signed_in()
        recovered = self.execution(namespace, flow_id)
        self.assert_secret_output(recovered, private)

    def test_audit_records_are_available_without_plaintext_credentials(self):
        namespace = "dokploy.t" + uuid.uuid4().hex
        _, private = self.secret(namespace)
        account, issued = self.service_token(namespace)
        audits, _ = self.result(self.owner, "GET", "/api/v1/main/auditlogs/search?size=1000")
        self.assertGreater(audits["total"], 0)
        serialized = json.dumps(audits)
        for sensitive in (private, issued["token"], self.env["KESTRA_OWNER_PASSWORD"], self.env["MANAGED_SECRET_KEY"]):
            self.assertNotIn(sensitive, serialized)
        self.assertIn(account["id"], serialized)

    def test_recreation_preserves_accounts_tokens_secrets_and_storage(self):
        namespace = "dokploy.t" + uuid.uuid4().hex
        user, _, password = self.user("VIEWER", [namespace])
        _, private = self.secret(namespace)
        flow_id = self.flow(namespace)
        _, issued = self.service_token(namespace)
        marker = secrets.token_hex(24)
        boundary = "dokploy-" + uuid.uuid4().hex
        upload = (f'--{boundary}\r\nContent-Disposition: form-data; name="fileContent"; filename="persistent.txt"\r\n'
                  f'Content-Type: text/plain\r\n\r\n{marker}\r\n--{boundary}--\r\n').encode()
        file_path = f"/api/v1/main/namespaces/{namespace}/files?path=/persistent.txt"
        self.result(self.owner, "POST", file_path, upload, expected=(200, 201, 204),
                    content_type="multipart/form-data; boundary=" + boundary)
        self.compose("down", "--timeout", "15", timeout=120)
        updated = self.env.copy()
        updated["KESTRA_OWNER_PASSWORD"] = "ChangedBootstrapAa1!" + secrets.token_hex(12)
        self.compose("up", "-d", "--no-build", env=updated, timeout=180)
        self.wait_ready()
        type(self).owner = self.signed_in()
        self.signed_in(user["email"], password)
        self.assertEqual(Client(self.base).login(updated["KESTRA_OWNER_EMAIL"], updated["KESTRA_OWNER_PASSWORD"])[0], 401)
        stored, _ = self.result(self.owner, "GET", file_path)
        self.assertEqual(stored, marker.encode())
        listing, _ = self.result(Client(self.base), "GET", "/api/v1/main/secrets", token=issued["token"])
        self.assertTrue(any(secret["namespace"] == namespace for secret in listing["results"]))
        execution = self.execution(namespace, flow_id)
        self.assert_secret_output(execution, private)
        audits, _ = self.result(self.owner, "GET", "/api/v1/main/auditlogs/search?size=1000")
        self.assertIn(namespace, json.dumps(audits))

    def test_secure_cookie_default_is_applied_by_the_runtime(self):
        production = self.env.copy()
        production.pop("KESTRA_COOKIES_SECURE")
        try:
            self.compose("up", "-d", "--no-build", "--force-recreate", "kestra", env=production, timeout=180)
            self.wait_ready()
            status, headers, _ = Client(self.base).login(self.env["KESTRA_OWNER_EMAIL"], self.env["KESTRA_OWNER_PASSWORD"])
            self.assertEqual(status, 204)
            session = next(value for value in headers.get_all("Set-Cookie") if value.startswith("KESTRA_SESSION="))
            self.assertIn("secure", session.lower())
            self.assertIn("httponly", session.lower())
            self.assertIn("samesite=strict", session.lower())
        finally:
            self.compose("up", "-d", "--no-build", "kestra", timeout=180)
            self.wait_ready()
            type(self).owner = self.signed_in()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate the Dokploy source deployment with disposable Docker resources.")
    parser.add_argument("--integration", action="store_true", help="also build and exercise the full application stack")
    parser.add_argument("--browser", action="store_true", help="also exercise the packaged UI using ui/'s installed Playwright")
    arguments = parser.parse_args()
    if arguments.browser and not arguments.integration:
        parser.error("--browser requires --integration")
    DeploymentTests.browser = arguments.browser
    classes = [ComposeTests, BuildContextTests]
    if arguments.integration:
        classes.append(DeploymentTests)
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case) for case in classes)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
