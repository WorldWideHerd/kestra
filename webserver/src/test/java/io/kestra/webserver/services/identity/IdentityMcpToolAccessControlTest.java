package io.kestra.webserver.services.identity;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import io.kestra.core.identity.LocalUser;

import io.micronaut.http.HttpRequest;

import static org.assertj.core.api.Assertions.assertThat;

class IdentityMcpToolAccessControlTest {
    private final IdentityMcpToolAccessControl accessControl = new IdentityMcpToolAccessControl();

    @Test
    void shouldIdentifyTheAuthenticatedAccountAndItsUsername() {
        var request = HttpRequest.GET("/");
        request.setAttribute(IdentityService.USER_ATTRIBUTE, new LocalUser("member-id", "member@example.com", "Member", "salt", "hash", "version", false, false, Instant.EPOCH));
        assertThat(accessControl.callerId(request)).contains("member-id");
        assertThat(accessControl.callerName(request)).contains("member@example.com");
    }

    @Test
    void shouldKeepUnauthenticatedRequestsAnonymousRegardlessOfUserHeaders() {
        var request = HttpRequest.GET("/").header("X-User-Id", IdentityService.OWNER_ID).header("X-User-Email", "owner@example.com");
        assertThat(accessControl.callerId(request)).isEmpty();
        assertThat(accessControl.callerName(request)).isEmpty();
    }
}
