package io.kestra.worker.stores;

import java.util.Optional;
import java.util.concurrent.TimeUnit;

import io.kestra.controller.grpc.ManagedSecretRequest;
import io.kestra.controller.grpc.ManagedSecretsServiceGrpc;
import io.kestra.controller.messages.RequestOrResponseHeaderFactory;
import io.kestra.core.secret.ManagedSecretConfiguration;
import io.kestra.core.secret.ManagedSecretResolver;
import io.kestra.core.secret.SecretException;
import io.kestra.core.secret.SecretIdentifiers;
import io.kestra.core.worker.models.WorkerInfo;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@Requires(property = "kestra.server-type", value = "WORKER")
@Requires(property = ManagedSecretConfiguration.ENABLED, value = "true")
public class GrpcManagedSecretResolver implements ManagedSecretResolver {
    private final ManagedSecretsServiceGrpc.ManagedSecretsServiceBlockingStub stub;
    private final WorkerInfo worker;

    public GrpcManagedSecretResolver(ManagedSecretsServiceGrpc.ManagedSecretsServiceBlockingStub stub, WorkerInfo worker) {
        this.stub = stub;
        this.worker = worker;
    }

    @Override
    public Optional<String> find(String tenantId, String namespace, String key) {
        SecretIdentifiers.validate(tenantId, namespace);
        var request = ManagedSecretRequest.newBuilder().setHeader(RequestOrResponseHeaderFactory.create(worker.getWorkerId()))
            .setNamespace(namespace).setKey(SecretIdentifiers.key(key));
        if (tenantId != null) request.setTenantId(tenantId);
        try {
            return Optional.of(stub.withDeadlineAfter(10, TimeUnit.SECONDS).resolve(request.build()).getValue());
        } catch (StatusRuntimeException failure) {
            if (failure.getStatus().getCode() == Status.Code.NOT_FOUND) return Optional.empty();
            throw new SecretException("Managed secrets are unavailable from the worker controller.");
        }
    }
}
