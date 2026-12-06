package io.kestra.core.secret;

import java.util.ArrayList;
import java.util.List;

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.bind.annotation.Bindable;

@ConfigurationProperties(ManagedSecretConfiguration.PREFIX)
@Requires(property = ManagedSecretConfiguration.ENABLED, value = "true")
public record ManagedSecretConfiguration(@Bindable(defaultValue = "true") boolean inheritanceEnabled) {
    public static final String PREFIX = "kestra.secret.store";
    public static final String ENABLED = PREFIX + ".enabled";

    public List<String> namespaces(String namespace) {
        SecretIdentifiers.validate(null, namespace);
        List<String> result = new ArrayList<>();
        result.add(namespace);
        while (inheritanceEnabled && namespace.contains(".")) {
            namespace = namespace.substring(0, namespace.lastIndexOf('.'));
            result.add(namespace);
        }
        return List.copyOf(result);
    }
}
