package io.kestra.webserver.filter;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.audit.AuditContext;
import io.kestra.webserver.services.audit.AuditHttpRecorder;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.exceptions.HttpStatusException;
import io.micronaut.http.filter.ServerFilterChain;
import reactor.core.publisher.Mono;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

class AuditLogFilterTest {
    private final AuditHttpRecorder recorder = mock(AuditHttpRecorder.class);
    private final AuditLogFilter filter = new AuditLogFilter(recorder);

    @Test
    void preservesSuccessfulResponseAndGeneratesItsOwnRequestId() {
        var request = HttpRequest.POST("/api/v1/test", "private").header("X-Request-ID", "spoofed");
        when(recorder.isApi(request)).thenReturn(true);
        var response = HttpResponse.accepted();
        assertThat(Mono.from(filter.doFilter(request, _ -> Mono.just(response))).block()).isSameAs(response);
        assertThat(request.getAttribute(AuditContext.REQUEST_ID, String.class)).isPresent().get().isNotEqualTo("spoofed");
        verify(recorder).record(request, response, 202);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void preservesSynchronousAndAsynchronousExceptionsWhileRecordingFailure(boolean synchronous) {
        var request = HttpRequest.POST("/api/v1/test", "private");
        when(recorder.isApi(request)).thenReturn(true);
        var failure = new IllegalStateException("private error");
        ServerFilterChain chain = _ -> {if (synchronous) throw failure; return Mono.error(failure);};
        assertThatThrownBy(() -> Mono.from(filter.doFilter(request, chain)).block()).isSameAs(failure);
        verify(recorder).record(request, null, 500);
    }

    @Test
    void preservesHttpStatusExceptionsAndDoesNotMaskDenials() {
        var request = HttpRequest.GET("/api/v1/test");
        when(recorder.isApi(request)).thenReturn(true);
        var failure = new HttpStatusException(HttpStatus.FORBIDDEN, "private");
        assertThatThrownBy(() -> Mono.from(filter.doFilter(request, _ -> Mono.error(failure))).block()).isSameAs(failure);
        verify(recorder).record(request, null, 403);
    }

    @Test
    void leavesStaticAssetsOutsideTheAuditPipeline() {
        var request = HttpRequest.GET("/assets/icon.svg");
        var response = HttpResponse.ok("asset");
        assertThat(Mono.from(filter.doFilter(request, _ -> Mono.just(response))).block()).isSameAs(response);
        verify(recorder, never()).record(any(), any(), anyInt());
        assertThat(request.getAttribute(AuditContext.REQUEST_ID)).isEmpty();
    }
}
