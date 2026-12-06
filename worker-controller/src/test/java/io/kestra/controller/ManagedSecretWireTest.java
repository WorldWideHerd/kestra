package io.kestra.controller;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import io.kestra.controller.config.*;
import io.kestra.controller.grpc.*;
import io.kestra.controller.grpc.auth.*;
import io.kestra.controller.grpc.services.*;
import io.kestra.core.secret.LocalManagedSecretResolver;
import io.kestra.core.secret.SecretException;
import io.grpc.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class ManagedSecretWireTest {
    private static final GrpcBasicAuthConfiguration AUTH = new GrpcBasicAuthConfiguration(true, "worker", "test-password");
    private final LocalManagedSecretResolver resolver = mock(LocalManagedSecretResolver.class);
    private final WorkerTenantAccessGuard tenants = mock(WorkerTenantAccessGuard.class);
    private final List<ManagedChannel> channels = new ArrayList<>();
    private Server server;

    @AfterEach void close() throws Exception {
        for (var channel : channels) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        if (server != null) server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }

    @ParameterizedTest @ValueSource(strings = {"present", "empty", "missing", "failure", "tenant-denied", "invalid"})
    void shouldResolveOnlyManagedValuesOverAuthenticatedTlsAndSanitizeErrors(String mode) throws Exception {
        start(true, true);
        when(resolver.find("main", "company.team", "TOKEN")).thenReturn(mode.equals("missing") ? Optional.empty() : Optional.of(mode.equals("empty") ? "" : "private"));
        if (mode.equals("failure")) when(resolver.find(any(), any(), any())).thenThrow(new SecretException("PRIVATE_ERROR"));
        if (mode.equals("tenant-denied")) doThrow(Status.PERMISSION_DENIED.withDescription("PRIVATE_ERROR").asRuntimeException()).when(tenants).checkUndeclaredTenant(any(), any());
        var stub = stub(true, AUTH);
        var request = request(mode.equals("invalid") ? "../namespace" : "company.team");
        if (mode.equals("present") || mode.equals("empty")) {
            assertThat(stub.resolve(request).getValue()).isEqualTo(mode.equals("empty") ? "" : "private");
            verify(tenants).checkUndeclaredTenant(request.getHeader(), "main");
        } else {
            Status.Code code = switch (mode) {
                case "missing" -> Status.Code.NOT_FOUND;
                case "tenant-denied" -> Status.Code.PERMISSION_DENIED;
                case "invalid" -> Status.Code.INVALID_ARGUMENT;
                default -> Status.Code.INTERNAL;
            };
            assertThatThrownBy(() -> stub.resolve(request)).isInstanceOfSatisfying(StatusRuntimeException.class, failure -> {
                assertThat(failure.getStatus().getCode()).isEqualTo(code);
                assertThat(failure.getMessage()).doesNotContain("PRIVATE_ERROR");
            });
        }
    }

    @ParameterizedTest @ValueSource(strings = {"missing-auth", "wrong-auth", "server-auth-disabled", "plaintext", "untrusted-tls"})
    void shouldRejectInsecureOrUnauthenticatedConnectionsBeforeResolving(String mode) throws Exception {
        boolean tls = !mode.equals("plaintext");
        start(tls, !mode.equals("server-auth-disabled"));
        var credentials = mode.equals("missing-auth") ? null : mode.equals("wrong-auth") ? new GrpcBasicAuthConfiguration(true, "worker", "wrong-password") : AUTH;
        var stub = mode.equals("untrusted-tls") ? stubWith(new GrpcTlsConfiguration(true, null, null, null).channelCredentials(), credentials) : stub(tls, credentials);
        assertThatThrownBy(() -> stub.resolve(request("company.team"))).isInstanceOfSatisfying(StatusRuntimeException.class, failure -> {
            var expected = mode.equals("plaintext") ? Status.Code.PERMISSION_DENIED : mode.equals("untrusted-tls") ? Status.Code.UNAVAILABLE : Status.Code.UNAUTHENTICATED;
            assertThat(failure.getStatus().getCode()).isEqualTo(expected);
        });
        verifyNoInteractions(resolver);
    }

    @Test
    void shouldPreserveTheNullTenantAndNeverFallBackToControllerEnvironmentSecrets() throws Exception {
        start(true, true);
        when(resolver.find(null, "company.team", "TOKEN")).thenReturn(Optional.of("value"));
        var response = stub(true, AUTH).resolve(request("company.team").toBuilder().clearTenantId().build());
        assertThat(response.getValue()).isEqualTo("value");
        verify(tenants).checkUndeclaredTenant(any(), isNull());
        verify(resolver).find(null, "company.team", "TOKEN");
    }

    @ParameterizedTest @ValueSource(strings = {"company._internal", "company.-ops", "company._", "company.-", "company._internal.-ops", "company.-ops._internal"})
    void shouldResolveLegalNamespaceSegmentsOverAuthenticatedTls(String namespace) throws Exception {
        start(true, true);
        when(resolver.find("main", namespace, "TOKEN")).thenReturn(Optional.of("private"));
        assertThat(stub(true, AUTH).resolve(request(namespace)).getValue()).isEqualTo("private");
        verify(resolver).find("main", namespace, "TOKEN");
        verify(tenants).checkUndeclaredTenant(any(), eq("main"));
    }

    @Test
    void shouldRequireTlsFilesAndKeepLegacyCredentialsDisabledByDefault() {
        assertThat(GrpcTlsConfiguration.disabled().serverCredentials()).isInstanceOf(InsecureServerCredentials.class);
        assertThat(GrpcTlsConfiguration.disabled().channelCredentials()).isInstanceOf(InsecureChannelCredentials.class);
        assertThatIllegalStateException().isThrownBy(() -> new GrpcTlsConfiguration(true, null, null, null).serverCredentials());
        assertThatIllegalStateException().isThrownBy(() -> new GrpcTlsConfiguration(true, "missing.pem", "missing.key", null).serverCredentials());
        assertThatIllegalStateException().isThrownBy(() -> new GrpcTlsConfiguration(true, null, null, "missing.pem").channelCredentials());
    }

    private void start(boolean tls, boolean authentication) throws Exception {
        var interceptor = new ManagedSecretTransportInterceptor(authentication ? Optional.of(new BasicAuthServerInterceptor(AUTH)) : Optional.empty());
        var service = new GrpcManagedSecretControllerService(resolver, interceptor, tenants);
        var transport = tls ? configuration() : GrpcTlsConfiguration.disabled();
        var controller = new DefaultController(List.of(service), new GrpcConfiguration(false, 4 * 1024 * 1024),
            new ControllerConfiguration(0, java.time.Duration.ZERO, java.time.Duration.ZERO), mock(io.kestra.core.metrics.MetricRegistry.class),
            mock(io.micronaut.context.event.ApplicationEventPublisher.class), null, mock(WorkerJobDispatcher.class), null, transport);
        server = controller.buildServer(0).build().start();
    }

    private ManagedSecretsServiceGrpc.ManagedSecretsServiceBlockingStub stub(boolean tls, GrpcBasicAuthConfiguration authentication) {
        return stubWith(tls ? configuration().channelCredentials() : InsecureChannelCredentials.create(), authentication);
    }

    private ManagedSecretsServiceGrpc.ManagedSecretsServiceBlockingStub stubWith(ChannelCredentials credentials, GrpcBasicAuthConfiguration authentication) {
        var builder = Grpc.newChannelBuilderForAddress("localhost", server.getPort(), credentials);
        if (authentication != null) builder.intercept(new BasicAuthClientInterceptor(authentication));
        var channel = builder.build();
        channels.add(channel);
        return ManagedSecretsServiceGrpc.newBlockingStub(channel).withDeadlineAfter(3, TimeUnit.SECONDS);
    }

    private static GrpcTlsConfiguration configuration() {
        return new GrpcTlsConfiguration(true, fixture("certificate.pem"), fixture("private-key.pem"), fixture("certificate.pem"));
    }

    @ParameterizedTest @ValueSource(strings = {"STATIC", "DNS", "STORAGE"})
    void shouldVerifyTheEndpointHostnameThroughTheActualWorkerChannelManager(String discovery) throws Exception {
        start(true, true);
        when(resolver.find("main", "company.team", "TOKEN")).thenReturn(Optional.of("private"));
        var type = WorkerControllersConfiguration.DiscoveryType.valueOf(discovery);
        var controllers = new WorkerControllersConfiguration(type,
            type == WorkerControllersConfiguration.DiscoveryType.STATIC ? new WorkerControllersConfiguration.StaticConfig(List.of(new WorkerControllersConfiguration.Endpoint("localhost", server.getPort()))) : null,
            type == WorkerControllersConfiguration.DiscoveryType.DNS ? new WorkerControllersConfiguration.DnsConfig("localhost", server.getPort(), java.time.Duration.ofSeconds(30)) : null,
            type == WorkerControllersConfiguration.DiscoveryType.STORAGE ? new WorkerControllersConfiguration.StorageConfig(java.time.Duration.ofSeconds(30)) : null,
            new WorkerControllersConfiguration.LoadBalancing(WorkerControllersConfiguration.LoadBalancing.Policy.ROUND_ROBIN),
            new WorkerControllersConfiguration.HealthCheck(false), new WorkerControllersConfiguration.WaitForReady(false, java.time.Duration.ofSeconds(3)));
        var options = new GrpcChannelConfiguration(java.time.Duration.ofHours(1), java.time.Duration.ofSeconds(1),
            new GrpcChannelConfiguration.Retry(false, 2, java.time.Duration.ofMillis(100), java.time.Duration.ofSeconds(1), 2));
        var storage = mock(io.kestra.core.storages.StorageInterface.class);
        if (type == WorkerControllersConfiguration.DiscoveryType.STORAGE) {
            var file = mock(io.kestra.core.storages.FileAttributes.class);
            when(file.getFileName()).thenReturn("test.json");
            when(file.getType()).thenReturn(io.kestra.core.storages.FileAttributes.FileType.File);
            when(storage.listInstanceResource(isNull(), any())).thenReturn(List.of(file));
            var now = java.time.Instant.now();
            byte[] registration = io.kestra.core.serializers.JacksonMapper.ofJson().writeValueAsBytes(new io.kestra.controller.discovery.ControllerRegistration("test", "localhost", server.getPort(), now, now.plusSeconds(60)));
            when(storage.getInstanceResource(isNull(), any())).thenAnswer(ignored -> new java.io.ByteArrayInputStream(registration));
        }
        var manager = new GrpcChannelManager(options, new GrpcConfiguration(false, 4 * 1024 * 1024), controllers, () -> storage, new BasicAuthClientInterceptor(AUTH), configuration());
        try {
            manager.init();
            assertThat(ManagedSecretsServiceGrpc.newBlockingStub(manager.getDefaultChannel()).withDeadlineAfter(3, TimeUnit.SECONDS)
                .resolve(request("company.team")).getValue()).isEqualTo("private");
        } finally { manager.close(); }
    }

    @ParameterizedTest @ValueSource(strings = {"localhost", "127.0.0.1", "::1", "[::1]"})
    void shouldPreserveTheEndpointIdentityThroughProxyResolution(String hostname) {
        var group = io.kestra.controller.grpc.resolver.StaticNameResolverProvider.endpointAddress(hostname, 9096);
        assertThat(group.getAttributes().get(EquivalentAddressGroup.ATTR_AUTHORITY_OVERRIDE))
            .isEqualTo(hostname.contains(":") ? "[::1]:9096" : hostname + ":9096");
        var proxy = new io.kestra.controller.grpc.resolver.StaticNameResolver(List.of(group), target ->
            HttpConnectProxiedSocketAddress.newBuilder().setProxyAddress(new java.net.InetSocketAddress("127.0.0.1", 3128))
                .setTargetAddress((java.net.InetSocketAddress) target).build());
        var captured = new java.util.concurrent.atomic.AtomicReference<NameResolver.ResolutionResult>();
        proxy.start(new NameResolver.Listener2() {
            @Override public void onResult(NameResolver.ResolutionResult result) { captured.set(result); }
            @Override public Status onResult2(NameResolver.ResolutionResult result) { captured.set(result); return Status.OK; }
            @Override public void onError(Status error) { throw new AssertionError(error); }
        });
        assertThat(captured.get().getAddressesOrError().getValue().getFirst().getAttributes()).isEqualTo(group.getAttributes());
    }

    private static String fixture(String name) {
        try { return new File(ManagedSecretWireTest.class.getResource("/managed-secrets-tls/" + name).toURI()).getAbsolutePath(); }
        catch (Exception failure) { throw new IllegalStateException(failure); }
    }

    private static ManagedSecretRequest request(String namespace) {
        return ManagedSecretRequest.newBuilder().setTenantId("main").setNamespace(namespace).setKey("TOKEN").build();
    }
}
