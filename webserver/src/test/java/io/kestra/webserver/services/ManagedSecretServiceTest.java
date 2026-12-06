package io.kestra.webserver.services;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import io.kestra.core.audit.AuditService;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.secret.*;
import io.kestra.webserver.services.identity.IdentityAuthorizationService;
import io.micronaut.http.exceptions.HttpStatusException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class ManagedSecretServiceTest {
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    private static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);
    private final ManagedSecretRepository repository = mock(ManagedSecretRepository.class);
    private final ManagedSecretCipher cipher = new ManagedSecretCipher(new ManagedSecretEncryptionConfiguration("new", Map.of("new", KEY, "old", KEY)));
    private final ManagedSecretService service = service(Optional.empty());

    @Test
    void shouldEncryptBeforeCreatingAndReturnOnlyMetadata() {
        when(repository.create(any())).thenReturn(true);
        var metadata = service.create("main", "company.team", "token", "private", "public");
        assertThat(metadata.key()).isEqualTo("TOKEN");
        assertThat(metadata.createdAt()).isEqualTo(NOW);
        var capture = org.mockito.ArgumentCaptor.forClass(EncryptedSecret.class);
        verify(repository).create(capture.capture());
        assertThat(cipher.decrypt("main", "company.team", "TOKEN", capture.getValue())).isEqualTo("private");
        assertThat(metadata.toString()).doesNotContain("private");
    }

    @ParameterizedTest @ValueSource(booleans = {true, false})
    void shouldUseCasAndPreserveCreationTimeForReplacementAndMetadataUpdates(boolean replace) {
        var before = stored("old", "before", "v1");
        when(repository.find("main", "company.team", "TOKEN")).thenReturn(Optional.of(before));
        when(repository.update(any(), eq("v1"))).thenReturn(true);
        var metadata = service.update("main", "company.team", "token", "v1", "after", "changed", replace);
        var capture = org.mockito.ArgumentCaptor.forClass(EncryptedSecret.class);
        verify(repository).update(capture.capture(), eq("v1"));
        assertThat(cipher.decrypt("main", "company.team", "TOKEN", capture.getValue())).isEqualTo(replace ? "after" : "before");
        assertThat(capture.getValue().keyId()).isEqualTo("new");
        assertThat(metadata.createdAt()).isEqualTo(Instant.EPOCH);
        assertThat(metadata.version()).isNotEqualTo("v1");
    }

    @ParameterizedTest @ValueSource(strings = {"create", "update", "delete", "stale-update"})
    void shouldRejectDuplicateAndStaleWritesWithConflict(String operation) {
        when(repository.find("main", "company.team", "TOKEN")).thenReturn(Optional.of(stored("new", "private", "v1")));
        assertThatThrownBy(() -> {
            switch (operation) {
                case "create" -> service.create("main", "company.team", "TOKEN", "private", null);
                case "delete" -> service.delete("main", "company.team", "TOKEN", "v1");
                default -> service.update("main", "company.team", "TOKEN", operation.equals("stale-update") ? "stale" : "v1", "other", null, true);
            }
        }).isInstanceOfSatisfying(HttpStatusException.class, failure -> assertThat(failure.getStatus().getCode()).isEqualTo(409));
        if (operation.equals("stale-update")) verify(repository, never()).update(any(), any());
    }

    @ParameterizedTest @ValueSource(strings = {"update", "patch", "delete"})
    void shouldReturnNotFoundWithoutCreatingMissingSecrets(String operation) {
        assertThatThrownBy(() -> {
            if (operation.equals("delete")) service.delete("main", "company.team", "TOKEN", "v1");
            else service.update("main", "company.team", "TOKEN", "v1", "private", null, !operation.equals("patch"));
        }).isInstanceOfSatisfying(HttpStatusException.class, failure -> assertThat(failure.getStatus().getCode()).isEqualTo(404));
        verify(repository, never()).create(any());
    }

    @Test
    void shouldPrepareTheEntireRotationBatchBeforeWritingAndCountConcurrentConflicts() {
        var first = stored("old", "private", "v1");
        var second = stored("old", "private", "v2");
        when(repository.rotationBatch("main", "new", null, 2)).thenReturn(List.of(first, second));
        when(repository.update(any(), eq("v1"))).thenReturn(true);
        var result = service.rotate("main", null, 2);
        assertThat(result.scanned()).isEqualTo(2);
        assertThat(result.rotated()).isEqualTo(1);
        assertThat(result.conflicts()).isEqualTo(1);
        assertThat(result.nextCursor()).isEqualTo(SecretIdentifiers.id("main", "company.team", "TOKEN"));
        verify(repository).update(any(), eq("v2"));
        reset(repository);
        when(repository.rotationBatch("main", "new", null, 2)).thenReturn(List.of(first, new EncryptedSecret(second.metadata(), "missing", "invalid")));
        assertThatThrownBy(() -> service.rotate("main", null, 2)).isInstanceOf(SecretException.class);
        verify(repository, never()).update(any(), any());
    }

    @Test
    void shouldFinishRotationWhenTheBatchIsShortOrEmpty() {
        when(repository.rotationBatch("main", "new", null, 10)).thenReturn(List.of(stored("old", "private", "v1")), List.of());
        when(repository.update(any(), any())).thenReturn(true);
        assertThat(service.rotate("main", null, 10).nextCursor()).isNull();
        assertThat(service.rotate("main", null, 10)).isEqualTo(new ManagedSecretService.Rotation(0, 0, 0, null));
    }

    @Test
    void shouldNeverGrantUnauthenticatedCallersGlobalScopeWhenIdentityIsEnabled() {
        var authorization = mock(IdentityAuthorizationService.class);
        var secured = service(Optional.of(authorization));
        assertThatThrownBy(() -> secured.search("main", List.of(), 1, 10)).isInstanceOf(HttpStatusException.class);
        assertThatThrownBy(() -> secured.create("main", "company.team", "TOKEN", "private", null)).isInstanceOf(HttpStatusException.class);
        assertThatThrownBy(() -> secured.rotate("main", null, 10)).isInstanceOf(HttpStatusException.class);
        verifyNoInteractions(repository);
    }

    @Test
    void shouldPaginateInheritedMetadataAndOmitUnauthorizedParents() {
        var authorization = mock(IdentityAuthorizationService.class);
        var user = new LocalUser("id", "viewer@test", "viewer", "", "", "v", false, false, NOW, LocalRole.VIEWER, List.of("company.team"));
        when(authorization.currentUser()).thenReturn(Optional.of(user));
        when(authorization.allows(user, false, "company.team")).thenReturn(true);
        when(authorization.scope(user, false)).thenReturn(io.kestra.core.models.AccessScope.namespaces(user.namespaces()));
        var rows = java.util.stream.IntStream.range(0, 1000).mapToObj(i -> new SecretMetadata("main", "company.team", "K" + i, null, "v", NOW, NOW)).toList();
        when(repository.search(eq("main"), any(), anyList(), eq(1), eq(1000))).thenReturn(new ArrayListTotal<>(rows, 1001));
        when(repository.search(eq("main"), any(), anyList(), eq(2), eq(1000))).thenReturn(new ArrayListTotal<>(List.of(stored("new", "private", "v").metadata()), 1001));
        var keys = service(Optional.of(authorization)).inherited("main", "company.team");
        assertThat(keys).containsOnlyKeys("company.team");
        assertThat(keys.get("company.team")).hasSize(1001);
        verify(repository, times(2)).search(any(), any(), anyList(), anyInt(), anyInt());
    }

    @Test
    void shouldRejectOversizedDescriptionsBeforeWriting() {
        assertThatIllegalArgumentException().isThrownBy(() -> service.create("main", "company.team", "TOKEN", "private", "x".repeat(2049)));
        verify(repository, never()).create(any());
    }

    private ManagedSecretService service(Optional<IdentityAuthorizationService> authorization) {
        return new ManagedSecretService(repository, cipher, new ManagedSecretConfiguration(true), authorization, Optional.<AuditService>empty(), Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private EncryptedSecret stored(String keyId, String value, String version) {
        var selected = new ManagedSecretCipher(new ManagedSecretEncryptionConfiguration(keyId, Map.of(keyId, KEY)));
        return selected.encrypt(new SecretMetadata("main", "company.team", "TOKEN", null, version, Instant.EPOCH, Instant.EPOCH), value);
    }
}
