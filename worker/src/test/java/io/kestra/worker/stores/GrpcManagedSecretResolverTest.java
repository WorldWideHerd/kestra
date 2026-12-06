package io.kestra.worker.stores;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import io.kestra.controller.grpc.*;
import io.kestra.core.secret.SecretException;
import io.kestra.core.worker.models.WorkerInfo;
import io.grpc.*;
import io.grpc.stub.StreamObserver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;

class GrpcManagedSecretResolverTest {
    private Server server;
    private ManagedChannel channel;
    private final List<ManagedSecretRequest> requests = new ArrayList<>();
    private Status status;
    private String value = "private";

    @org.junit.jupiter.api.BeforeEach void context() {
        var context = org.mockito.Mockito.mock(io.kestra.core.contexts.KestraContext.class);
        org.mockito.Mockito.when(context.getVersion()).thenReturn("test");
        io.kestra.core.contexts.KestraContext.setContext(context);
    }

    @AfterEach void close() throws Exception {
        if (channel != null) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        if (server != null) server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        io.kestra.core.contexts.KestraContext.setContext(null);
    }

    @ParameterizedTest @NullSource @ValueSource(strings = {"main", "tenant-2"})
    void shouldSendTheWorkerIdentityCanonicalKeyAndOptionalTenantWithABoundedDeadline(String tenant) throws Exception {
        var resolver = start();
        assertThat(resolver.find(tenant, "company.team", "token")).contains("private");
        var request = requests.getFirst();
        assertThat(request.getKey()).isEqualTo("TOKEN");
        assertThat(request.getNamespace()).isEqualTo("company.team");
        assertThat(request.hasTenantId()).isEqualTo(tenant != null);
        assertThat(request.getHeader().getClientId()).isNotBlank();
        if (tenant != null) assertThat(request.getTenantId()).isEqualTo(tenant);
    }

    @ParameterizedTest @EnumSource(value = Status.Code.class, names = {"UNAUTHENTICATED", "PERMISSION_DENIED", "UNAVAILABLE", "INTERNAL", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "CANCELLED", "RESOURCE_EXHAUSTED"})
    void shouldFailClosedAndSanitizeEveryProviderFailure(Status.Code code) throws Exception {
        var resolver = start();
        status = Status.fromCode(code).withDescription("PRIVATE_PROVIDER_MESSAGE");
        assertThatThrownBy(() -> resolver.find("main", "company.team", "TOKEN")).isInstanceOf(SecretException.class)
            .hasMessage("Managed secrets are unavailable from the worker controller.").hasNoCause();
    }

    @Test
    void shouldNotCacheMissingSecretsValuesOrDeletionAndPreserveEmptyOverrides() throws Exception {
        var resolver = start();
        status = Status.NOT_FOUND;
        assertThat(resolver.find("main", "company.team", "TOKEN")).isEmpty();
        status = null;
        value = "";
        assertThat(resolver.find("main", "company.team", "TOKEN")).contains("");
        value = "updated";
        assertThat(resolver.find("main", "company.team", "TOKEN")).contains("updated");
        status = Status.NOT_FOUND;
        assertThat(resolver.find("main", "company.team", "TOKEN")).isEmpty();
        assertThat(requests).hasSize(4);
    }

    @ParameterizedTest @ValueSource(strings = {"company._internal", "company.-ops", "company._", "company.-", "company._internal.-ops", "company.-ops._internal"})
    void shouldSendLegalKestraNamespaceSegmentsToTheController(String namespace) throws Exception {
        assertThat(start().find("main", namespace, "token")).contains("private");
        assertThat(requests.getFirst().getNamespace()).isEqualTo(namespace);
        assertThat(requests.getFirst().getKey()).isEqualTo("TOKEN");
    }

    private GrpcManagedSecretResolver start() throws Exception {
        server = Grpc.newServerBuilderForPort(0, InsecureServerCredentials.create()).addService(new ManagedSecretsServiceGrpc.ManagedSecretsServiceImplBase() {
            @Override public void resolve(ManagedSecretRequest request, StreamObserver<ManagedSecretResponse> response) {
                requests.add(request);
                var deadline = Context.current().getDeadline();
                if (deadline == null || deadline.timeRemaining(TimeUnit.SECONDS) > 10) {
                    response.onError(Status.INTERNAL.withDescription("Unbounded request").asRuntimeException());
                } else if (status != null) response.onError(status.asRuntimeException());
                else { response.onNext(ManagedSecretResponse.newBuilder().setValue(value).build()); response.onCompleted(); }
            }
        }).build().start();
        channel = Grpc.newChannelBuilderForAddress("localhost", server.getPort(), InsecureChannelCredentials.create()).build();
        return new GrpcManagedSecretResolver(ManagedSecretsServiceGrpc.newBlockingStub(channel), new WorkerInfo());
    }
}
