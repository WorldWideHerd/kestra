package io.kestra.controller.grpc.auth;

import java.util.Optional;

import io.kestra.controller.RequiresControllerServer;
import io.kestra.core.secret.ManagedSecretConfiguration;

import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@RequiresControllerServer
@Requires(property = ManagedSecretConfiguration.ENABLED, value = "true")
public class ManagedSecretTransportInterceptor implements ServerInterceptor {
    private final Optional<BasicAuthServerInterceptor> authentication;

    public ManagedSecretTransportInterceptor(Optional<BasicAuthServerInterceptor> authentication) {
        this.authentication = authentication;
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {
        Status denied = null;
        if (authentication.isEmpty() || !authentication.get().isAuthenticated(headers)) {
            denied = Status.UNAUTHENTICATED.withDescription("Managed secrets require worker authentication.");
        } else if (call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION) == null) {
            denied = Status.PERMISSION_DENIED.withDescription("Managed secrets require an encrypted worker connection.");
        }
        if (denied != null) {
            call.close(denied, new Metadata());
            return new ServerCall.Listener<>() {};
        }
        return next.startCall(call, headers);
    }
}
