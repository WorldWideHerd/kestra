package io.kestra.controller.grpc.services;

import java.util.List;

import io.kestra.controller.RequiresControllerServer;
import io.kestra.controller.grpc.ManagedSecretRequest;
import io.kestra.controller.grpc.ManagedSecretResponse;
import io.kestra.controller.grpc.ManagedSecretsServiceGrpc;
import io.kestra.controller.grpc.WorkerControllerService;
import io.kestra.controller.grpc.auth.ManagedSecretTransportInterceptor;
import io.kestra.core.secret.LocalManagedSecretResolver;
import io.kestra.core.secret.SecretIdentifiers;

import io.grpc.ServerInterceptor;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@RequiresControllerServer
@Requires(beans = LocalManagedSecretResolver.class)
public class GrpcManagedSecretControllerService extends ManagedSecretsServiceGrpc.ManagedSecretsServiceImplBase implements WorkerControllerService {
    private final LocalManagedSecretResolver resolver;
    private final ManagedSecretTransportInterceptor transport;
    private final WorkerTenantAccessGuard tenants;

    public GrpcManagedSecretControllerService(LocalManagedSecretResolver resolver, ManagedSecretTransportInterceptor transport, WorkerTenantAccessGuard tenants) {
        this.resolver = resolver;
        this.transport = transport;
        this.tenants = tenants;
    }

    @Override
    public List<ServerInterceptor> interceptors() {
        return List.of(transport);
    }

    @Override
    public void resolve(ManagedSecretRequest request, StreamObserver<ManagedSecretResponse> response) {
        try {
            String tenantId = request.hasTenantId() ? request.getTenantId() : null;
            SecretIdentifiers.validate(tenantId, request.getNamespace());
            String key = SecretIdentifiers.key(request.getKey());
            tenants.checkUndeclaredTenant(request.getHeader(), tenantId);
            var value = resolver.find(tenantId, request.getNamespace(), key);
            if (value.isEmpty()) {
                response.onError(Status.NOT_FOUND.withDescription("The managed secret does not exist.").asRuntimeException());
                return;
            }
            response.onNext(ManagedSecretResponse.newBuilder().setHeader(request.getHeader()).setValue(value.get()).build());
            response.onCompleted();
        } catch (StatusRuntimeException denied) {
            response.onError(Status.PERMISSION_DENIED.withDescription("The worker cannot read this tenant.").asRuntimeException());
        } catch (IllegalArgumentException invalid) {
            response.onError(Status.INVALID_ARGUMENT.withDescription("The secret lookup is invalid.").asRuntimeException());
        } catch (RuntimeException failure) {
            response.onError(Status.INTERNAL.withDescription("Managed secrets are unavailable.").asRuntimeException());
        }
    }
}
