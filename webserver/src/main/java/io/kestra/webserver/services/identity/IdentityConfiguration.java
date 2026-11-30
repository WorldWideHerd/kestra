package io.kestra.webserver.services.identity;

import java.time.Duration;

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.core.bind.annotation.Bindable;

@ConfigurationProperties("kestra.server.identity")
public record IdentityConfiguration(
    @Bindable(defaultValue = "false") boolean enabled,
    @Bindable(defaultValue = "PT8H") Duration sessionTtl
) {
    public IdentityConfiguration {
        if (sessionTtl == null || sessionTtl.compareTo(Duration.ofMinutes(1)) < 0 || sessionTtl.compareTo(Duration.ofDays(7)) > 0) {
            throw new IllegalArgumentException("Identity session TTL must be between one minute and seven days.");
        }
    }
}
