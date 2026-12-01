package io.kestra.webserver.controllers.api;

import java.util.Map;

import org.junit.jupiter.api.Test;

import io.kestra.core.audit.AuditRepository;
import io.kestra.core.audit.AuditService;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Property;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import jakarta.inject.Inject;

import static org.assertj.core.api.Assertions.assertThat;

@KestraTest(startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "kestra.server.audit.enabled", value = "false")
class AuditDisabledTest {
    @Inject ApplicationContext context;
    @Inject IdentityService identity;
    @Inject @Client("/") ReactorHttpClient client;

    @Test
    void explicitOptOutPreservesIdentityAndDoesNotExposeTheAuditApi() {
        assertThat(context.containsBean(AuditService.class)).isFalse();
        assertThat(context.containsBean(AuditRepository.class)).isFalse();
        assertThat(identity.isInitialized()).isTrue();
        Map<?, ?> configs = client.toBlocking().retrieve(HttpRequest.GET("/api/v1/configs"), Map.class);
        assertThat(configs.get("identityEnabled")).isEqualTo(true);
        assertThat(configs.get("auditEnabled")).isEqualTo(false);
        assertThat(context.containsBean(AuditLogController.class)).isFalse();
    }
}
