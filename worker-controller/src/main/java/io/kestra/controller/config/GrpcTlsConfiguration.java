package io.kestra.controller.config;

import java.io.File;
import java.io.IOException;

import io.grpc.ChannelCredentials;
import io.grpc.InsecureChannelCredentials;
import io.grpc.InsecureServerCredentials;
import io.grpc.ServerCredentials;
import io.grpc.TlsChannelCredentials;
import io.grpc.TlsServerCredentials;
import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.core.bind.annotation.Bindable;

@ConfigurationProperties("kestra.grpc.tls")
public record GrpcTlsConfiguration(@Bindable(defaultValue = "false") boolean enabled,
    @Nullable String certificateChain, @Nullable String privateKey, @Nullable String trustCertificate) {
    public static GrpcTlsConfiguration disabled() {
        return new GrpcTlsConfiguration(false, null, null, null);
    }

    public ServerCredentials serverCredentials() {
        if (!enabled) return InsecureServerCredentials.create();
        if (certificateChain == null || privateKey == null) throw new IllegalStateException("Configure the gRPC TLS certificate chain and private-key files.");
        try {
            return TlsServerCredentials.create(new File(certificateChain), new File(privateKey));
        } catch (IOException | IllegalArgumentException failure) {
            throw new IllegalStateException("The gRPC TLS server credentials could not be loaded.");
        }
    }

    public ChannelCredentials channelCredentials() {
        if (!enabled) return InsecureChannelCredentials.create();
        try {
            var builder = TlsChannelCredentials.newBuilder();
            if (trustCertificate != null) builder.trustManager(new File(trustCertificate));
            return builder.build();
        } catch (IOException | IllegalArgumentException failure) {
            throw new IllegalStateException("The gRPC TLS trust certificate could not be loaded.");
        }
    }
}
