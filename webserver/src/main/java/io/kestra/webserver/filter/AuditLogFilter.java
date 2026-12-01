package io.kestra.webserver.filter;

import java.util.concurrent.atomic.AtomicBoolean;

import org.reactivestreams.Publisher;

import io.kestra.core.audit.AuditContext;
import io.kestra.core.audit.AuditService;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.services.audit.AuditHttpRecorder;

import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Filter;
import io.micronaut.http.exceptions.HttpStatusException;
import io.micronaut.http.filter.HttpServerFilter;
import io.micronaut.http.filter.ServerFilterChain;
import io.micronaut.http.filter.ServerFilterPhase;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

@Filter("/**")
@Requires(beans = AuditService.class)
public class AuditLogFilter implements HttpServerFilter {
    private final AuditHttpRecorder recorder;

    public AuditLogFilter(AuditHttpRecorder recorder) {
        this.recorder = recorder;
    }

    @Override
    public int getOrder() {
        return ServerFilterPhase.SECURITY.order() - 2;
    }

    @Override
    public Publisher<MutableHttpResponse<?>> doFilter(HttpRequest<?> request, ServerFilterChain chain) {
        if (!recorder.isApi(request)) return chain.proceed(request);
        recorder.prepare(request);
        request.setAttribute(AuditContext.REQUEST_ID, IdUtils.create());
        AtomicBoolean recorded = new AtomicBoolean();
        return Mono.defer(() -> Mono.from(chain.proceed(request)))
            .flatMap(response -> Mono.<MutableHttpResponse<?>>fromCallable(() -> {
                if (recorded.compareAndSet(false, true)) recorder.record(request, response, response.code());
                return response;
            }).subscribeOn(Schedulers.boundedElastic()))
            .onErrorResume(failure -> Mono.fromRunnable(() -> {
                if (recorded.compareAndSet(false, true)) {
                    int status = failure instanceof HttpStatusException http ? http.getStatus().getCode() : 500;
                    recorder.record(request, null, status);
                }
            }).subscribeOn(Schedulers.boundedElastic()).then(Mono.error(failure)));
    }
}
