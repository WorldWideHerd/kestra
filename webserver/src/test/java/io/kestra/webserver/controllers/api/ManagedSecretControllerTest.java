package io.kestra.webserver.controllers.api;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import io.kestra.core.audit.*;
import io.kestra.core.identity.*;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.secret.SecretService;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.models.api.secret.ApiSecretMeta;
import io.kestra.webserver.services.identity.IdentityService;
import io.micronaut.context.annotation.Property;
import io.micronaut.http.*;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import jakarta.inject.Inject;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static io.micronaut.http.HttpRequest.*;
import static org.assertj.core.api.Assertions.*;

@KestraTest(startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "kestra.secret.store.enabled", value = "true")
@Property(name = "kestra.secret.store.encryption.active-key", value = "test")
@Property(name = "kestra.secret.store.encryption.keys.test", value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
@Property(name = "kestra.secret.store.encryption.keys.old", value = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
@Property(name = "micronaut.security.csrf.enabled", value = "false")
class ManagedSecretControllerTest {
    @Inject @Client("/") ReactorHttpClient client;
    @Inject IdentityRepository users;
    @Inject IdentityService identity;
    @Inject SecretService secrets;
    @Inject AuditRepository audit;
    @Inject io.kestra.core.secret.ManagedSecretRepository repository;
    private final Map<LocalRole, String> tokens = new HashMap<>();
    private String namespace;
    private String owner;
    private LocalUser editor;

    @BeforeEach
    void setUp() {
        TestAuthFilter.ENABLED = false;
        identity.isInitialized();
        owner = token(users.findById(IdentityService.OWNER_ID).orElseThrow());
        namespace = "secrets.t" + IdUtils.create().toLowerCase();
        for (LocalRole role : LocalRole.values()) {
            var user = account(role, role == LocalRole.ADMIN ? List.of("*") : List.of(namespace));
            tokens.put(role, token(user));
            if (role == LocalRole.EDITOR) editor = user;
        }
    }

    @AfterEach void restoreAuth() { TestAuthFilter.ENABLED = true; }

    static java.util.stream.Stream<Arguments> supportedNamespaceReaders() {
        return java.util.Arrays.stream(LocalRole.values()).flatMap(role -> java.util.stream.Stream.of("_internal", "-ops", "_", "-", "_internal.-ops")
            .map(suffix -> Arguments.of(role, suffix)));
    }

    @ParameterizedTest @MethodSource("supportedNamespaceReaders")
    void shouldSupportLegalDescendantNamespacesWithoutWideningRoleOrSubtreeAccess(LocalRole role, String suffix) throws Exception {
        String nested = namespace + "." + suffix;
        var created = create(nested, LocalRole.ADMIN, "private");
        var listing = client.toBlocking().retrieve(GET("/api/v1/main/secrets?filters[namespace][EQUALS]=" + nested).bearerAuth(tokens.get(role)));
        assertThat(listing).contains("\"total\":1", nested, "TOKEN").doesNotContain("private", "ciphertext");
        var inherited = client.toBlocking().retrieve(GET("/api/v1/main/namespaces/" + nested + ".child/inherited-secrets").bearerAuth(tokens.get(role)));
        assertThat(inherited).contains(nested, "TOKEN").doesNotContain("private");
        assertThat(secrets.findSecret("main", nested + ".child", "TOKEN")).isEqualTo("private");
        if (role == LocalRole.VIEWER) {
            assertStatus(write("replace", nested, created.getVersion()).bearerAuth(tokens.get(role)), 403);
            assertStatus(write("delete", nested, created.getVersion()).bearerAuth(tokens.get(role)), 403);
        } else {
            var replaced = client.toBlocking().retrieve(PUT(path(nested), Map.of("version", created.getVersion(), "value", "replacement"))
                .bearerAuth(tokens.get(role)), ApiSecretMeta.class);
            assertThat(secrets.findSecret("main", nested, "TOKEN")).isEqualTo("replacement");
            client.toBlocking().exchange(DELETE(path(nested) + "?version=" + replaced.getVersion()).bearerAuth(tokens.get(role)));
        }
        if (role != LocalRole.ADMIN) {
            assertStatus(GET("/api/v1/main/namespaces/" + namespace + "sibling._internal/inherited-secrets").bearerAuth(tokens.get(role)), 403);
            assertStatus(POST(base(namespace + "sibling._internal"), Map.of("key", "DENIED", "value", "private")).bearerAuth(tokens.get(role)), 403);
        }
    }

    @ParameterizedTest @EnumSource(value = LocalRole.class, names = {"EDITOR", "ADMIN"})
    void shouldCreateReplacePatchAndDeleteWithoutReturningValues(LocalRole role) throws Exception {
        var metadata = create(namespace, role, "sensitive-original");
        assertThat(metadata.getKey()).isEqualTo("TOKEN");
        var response = client.toBlocking().exchange(PUT(path(namespace), Map.of("version", metadata.getVersion(), "value", "sensitive-replacement", "description", "public"))
            .bearerAuth(tokens.get(role)), ApiSecretMeta.class);
        assertThat(response.header("Cache-Control")).isEqualTo("no-store");
        var updated = response.body();
        assertThat(updated.getVersion()).isNotEqualTo(metadata.getVersion());
        assertThat(updated.getCreatedAt()).isEqualTo(metadata.getCreatedAt());
        assertThat(secrets.findSecret("main", namespace, "token")).isEqualTo("sensitive-replacement");
        var patched = client.toBlocking().retrieve(PATCH(path(namespace), Map.of("version", updated.getVersion(), "description", "metadata only"))
            .bearerAuth(tokens.get(role)), ApiSecretMeta.class);
        assertThat(secrets.findSecret("main", namespace, "TOKEN")).isEqualTo("sensitive-replacement");
        var listed = client.toBlocking().retrieve(GET("/api/v1/main/secrets?filters[namespace][EQUALS]=" + namespace).bearerAuth(tokens.get(role)));
        assertThat(listed).contains("metadata only").doesNotContain("sensitive-original", "sensitive-replacement", "ciphertext", "keyId");
        client.toBlocking().exchange(DELETE(path(namespace) + "?version=" + patched.getVersion()).bearerAuth(tokens.get(role)));
        assertStatus(PUT(path(namespace), Map.of("version", patched.getVersion(), "value", "private")).bearerAuth(tokens.get(role)), 404);
    }

    @ParameterizedTest @ValueSource(strings = {"create", "replace", "patch", "delete"})
    void shouldRejectViewerWritesAndScopedEditorWritesOutsideTheGrant(String action) {
        var metadata = create(namespace, LocalRole.ADMIN, "sensitive");
        var other = namespace + "evil";
        var denied = create(other, LocalRole.ADMIN, "sensitive");
        assertStatus(write(action, namespace, metadata.getVersion()).bearerAuth(tokens.get(LocalRole.VIEWER)), 403);
        assertStatus(write(action, other, denied.getVersion()).bearerAuth(tokens.get(LocalRole.EDITOR)), 403);
    }

    @Test
    void shouldRestrictMetadataBeforeCountingAndExposeTheFeatureFlag() {
        create(namespace, LocalRole.ADMIN, "private");
        create(namespace + ".child", LocalRole.ADMIN, "private");
        create(namespace + "evil", LocalRole.ADMIN, "private");
        var body = client.toBlocking().retrieve(GET("/api/v1/main/secrets?size=1").bearerAuth(tokens.get(LocalRole.VIEWER)));
        assertThat(body).contains("\"total\":2", "\"readOnly\":false").doesNotContain(namespace + "evil", "private", "ciphertext");
        assertThat(client.toBlocking().retrieve(GET("/api/v1/configs").bearerAuth(owner))).contains("\"managedSecretsEnabled\":true");
        var noGrants = token(account(LocalRole.VIEWER, List.of()));
        assertThat(client.toBlocking().retrieve(GET("/api/v1/main/secrets").bearerAuth(noGrants))).contains("\"total\":0");
    }

    @ParameterizedTest @EnumSource(LocalRole.class)
    void shouldReturnTheRequestedOneBasedPageAndKeepItsScopedTotal(LocalRole role) {
        for (String key : List.of("AAA", "BBB", "CCC")) client.toBlocking().exchange(POST(base(namespace), Map.of("key", key, "value", "private")).bearerAuth(owner));
        create(namespace + "evil", LocalRole.ADMIN, "private");
        String query = "/api/v1/main/secrets?size=1&filters[namespace][EQUALS]=" + namespace;
        assertThat(client.toBlocking().retrieve(GET(query).bearerAuth(tokens.get(role)))).contains("\"key\":\"AAA\"", "\"total\":3").doesNotContain("BBB", "CCC");
        assertThat(client.toBlocking().retrieve(GET(query + "&page=2").bearerAuth(tokens.get(role)))).contains("\"key\":\"BBB\"", "\"total\":3").doesNotContain("AAA", "CCC");
        assertThat(client.toBlocking().retrieve(GET(query + "&page=3").bearerAuth(tokens.get(role)))).contains("\"key\":\"CCC\"");
        assertThat(client.toBlocking().retrieve(GET(query + "&page=4").bearerAuth(tokens.get(role)))).contains("\"results\":[]", "\"total\":3");
    }

    @ParameterizedTest @ValueSource(strings = {"replace", "patch", "delete"})
    void shouldRejectStaleVersionsWithoutChangingCurrentValues(String action) throws Exception {
        var metadata = create(namespace, LocalRole.EDITOR, "current");
        assertStatus(write(action, namespace, "stale").bearerAuth(tokens.get(LocalRole.EDITOR)), 409);
        assertThat(secrets.findSecret("main", namespace, "TOKEN")).isEqualTo("current");
        assertThat(metadata.getVersion()).isNotEqualTo("stale");
    }

    @Test
    void shouldRejectDuplicateCanonicalKeysAndAllowEmptyValueOverrides() throws Exception {
        create(namespace, LocalRole.EDITOR, "");
        assertStatus(POST(base(namespace), Map.of("key", "TOKEN", "value", "other")).bearerAuth(tokens.get(LocalRole.EDITOR)), 409);
        assertThat(secrets.findSecret("main", namespace, "token")).isEmpty();
    }

    @Test
    void shouldInheritForRuntimeWhileHidingParentsOutsideTheMetadataGrant() throws Exception {
        create("secrets", LocalRole.ADMIN, "parent-sensitive");
        assertThat(secrets.findSecret("main", namespace + ".child", "TOKEN")).isEqualTo("parent-sensitive");
        var keys = client.toBlocking().retrieve(GET("/api/v1/main/namespaces/" + namespace + "/inherited-secrets").bearerAuth(tokens.get(LocalRole.VIEWER)));
        assertThat(keys).doesNotContain("TOKEN", "parent-sensitive");
        create(namespace, LocalRole.EDITOR, "child-sensitive");
        assertThat(secrets.findSecret("main", namespace + ".child", "TOKEN")).isEqualTo("child-sensitive");
        assertStatus(GET("/api/v1/main/namespaces/" + namespace + "evil/inherited-secrets").bearerAuth(tokens.get(LocalRole.VIEWER)), 403);
    }

    @ParameterizedTest @ValueSource(strings = {"viewer", "editor", "global-editor", "none"})
    void shouldAllowOnlyAdministratorsToRotateKeys(String caller) {
        String bearer = switch (caller) {
            case "viewer" -> tokens.get(LocalRole.VIEWER);
            case "editor" -> tokens.get(LocalRole.EDITOR);
            case "global-editor" -> token(account(LocalRole.EDITOR, List.of("*")));
            default -> null;
        };
        var request = POST("/api/v1/main/secrets/rotate", Map.of());
        if (bearer != null) request.bearerAuth(bearer);
        assertStatus(request, bearer == null ? 401 : 403);
        client.toBlocking().exchange(POST("/api/v1/main/secrets/rotate", Map.of()).bearerAuth(owner));
    }

    @ParameterizedTest @ValueSource(strings = {"missing-value", "null-value", "invalid-key", "long-key", "long-value", "unicode-byte-limit", "long-description"})
    void shouldValidateRequestsWithoutEchoingTheSecret(String invalid) {
        Map<String, Object> input = new HashMap<>(Map.of("key", "token", "value", "PRIVATE_SENTINEL"));
        switch (invalid) {
            case "missing-value" -> input.remove("value");
            case "null-value" -> input.put("value", null);
            case "invalid-key" -> input.put("key", "with space");
            case "long-key" -> input.put("key", "x".repeat(257));
            case "long-value" -> input.put("value", "PRIVATE_SENTINEL" + "x".repeat(65_537));
            case "unicode-byte-limit" -> input.put("value", "PRIVATE_SENTINEL" + "😀".repeat(16_384));
            default -> input.put("description", "x".repeat(2049));
        }
        var failure = catchThrowableOfType(() -> client.toBlocking().exchange(POST(base(namespace), input).bearerAuth(tokens.get(LocalRole.EDITOR))), HttpClientResponseException.class);
        assertThat(failure.code()).isEqualTo(422);
        assertThat(failure.getResponse().getBody(String.class).orElse("")).doesNotContain("PRIVATE_SENTINEL");
    }

    @Test
    void shouldRecheckSessionsAfterGrantRevocation() {
        create(namespace, LocalRole.EDITOR, "private");
        identity.updateUser(users.findById(IdentityService.OWNER_ID).orElseThrow(), editor.id(), editor.name(), false, null, LocalRole.VIEWER, List.of());
        assertStatus(GET("/api/v1/main/secrets").bearerAuth(tokens.get(LocalRole.EDITOR)), 401);
    }

    @Test
    void shouldAuditMutationsWithoutPersistingValuesOrCiphertext() {
        var created = create(namespace, LocalRole.EDITOR, "AUDIT_PRIVATE_SENTINEL");
        client.toBlocking().exchange(DELETE(path(namespace) + "?version=" + created.getVersion()).bearerAuth(tokens.get(LocalRole.EDITOR)));
        var query = new AuditQuery(null, null, editor.id(), namespace, AuditEvent.Category.RESOURCE, null, AuditEvent.Resource.SECRET, null, null);
        var events = audit.find("main", query, 1, 100);
        assertThat(events).extracting(AuditEvent::action).contains(AuditEvent.Action.CREATE, AuditEvent.Action.DELETE);
        assertThat(events.toString()).doesNotContain("AUDIT_PRIVATE_SENTINEL", "ciphertext");
    }

    @Test
    void shouldRotateStoredValuesInBoundedBatchesAndInvalidateStaleVersions() throws Exception {
        var old = new io.kestra.core.secret.ManagedSecretCipher(new io.kestra.core.secret.ManagedSecretEncryptionConfiguration("old",
            Map.of("old", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")));
        for (int i = 0; i < 3; i++) {
            var meta = new io.kestra.core.secret.SecretMetadata("main", namespace, "ROTATE_" + i, "description", "old-version", Instant.EPOCH, Instant.EPOCH);
            assertThat(repository.create(old.encrypt(meta, "private-" + i))).isTrue();
        }
        String cursor = null;
        int count = 0;
        do {
            var response = client.toBlocking().retrieve(POST("/api/v1/main/secrets/rotate?size=2" + (cursor == null ? "" : "&afterId=" + cursor), Map.of()).bearerAuth(owner),
                io.kestra.webserver.services.ManagedSecretService.Rotation.class);
            assertThat(response.conflicts()).isZero();
            assertThat(response.scanned()).isLessThanOrEqualTo(2);
            count += response.rotated();
            cursor = response.nextCursor();
        } while (cursor != null);
        assertThat(count).isEqualTo(3);
        for (int i = 0; i < 3; i++) {
            assertThat(secrets.findSecret("main", namespace, "ROTATE_" + i)).isEqualTo("private-" + i);
            assertThat(repository.find("main", namespace, "ROTATE_" + i).orElseThrow().keyId()).isEqualTo("test");
        }
        assertStatus(PUT(base(namespace) + "/ROTATE_0", Map.of("version", "old-version", "value", "overwritten")).bearerAuth(owner), 409);
    }

    private ApiSecretMeta create(String ns, LocalRole role, String value) {
        var response = client.toBlocking().exchange(POST(base(ns), Map.of("key", "token", "value", value)).bearerAuth(tokens.get(role)), ApiSecretMeta.class);
        assertThat(response.code()).isEqualTo(201);
        return response.body();
    }
    private static String base(String ns) { return "/api/v1/main/namespaces/" + ns + "/secrets"; }
    private static String path(String ns) { return base(ns) + "/TOKEN"; }
    private static MutableHttpRequest<?> write(String operation, String ns, String version) {
        return switch (operation) {
            case "create" -> POST(base(ns), Map.of("key", "other", "value", "private"));
            case "patch" -> PATCH(path(ns), Map.of("version", version, "description", "new"));
            case "delete" -> DELETE(path(ns) + "?version=" + version);
            default -> PUT(path(ns), Map.of("version", version, "value", "private"));
        };
    }
    private LocalUser account(LocalRole role, List<String> grants) {
        String id = IdUtils.create();
        var user = new LocalUser(id, id.toLowerCase() + "@test.example", "Secret tests", "salt", "hash", IdUtils.create(), false, false, Instant.now(), role, grants);
        assertThat(users.create(user)).isTrue();
        return user;
    }
    private String token(LocalUser user) {
        String token = Hashing.sha256Hex(IdUtils.create()).substring(0, 43);
        users.createSession(new LocalSession(Hashing.sha256Hex(token), user.id(), user.authVersion(), Instant.now().plusSeconds(3600)));
        return token;
    }
    private void assertStatus(HttpRequest<?> request, int code) {
        assertThatThrownBy(() -> client.toBlocking().exchange(request)).isInstanceOfSatisfying(HttpClientResponseException.class, failure -> assertThat(failure.code()).isEqualTo(code));
    }
}
