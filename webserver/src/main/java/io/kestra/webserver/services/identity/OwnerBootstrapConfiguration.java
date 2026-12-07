package io.kestra.webserver.services.identity;

import io.micronaut.context.env.Environment;
import io.micronaut.context.env.PropertySource;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;

@Singleton
public class OwnerBootstrapConfiguration {
    private final String email;
    private final String password;

    @Inject
    public OwnerBootstrapConfiguration(Environment environment) {
        this(value(environment, "KESTRA_OWNER_EMAIL", "kestra.owner.email"),
            value(environment, "KESTRA_OWNER_PASSWORD", "kestra.owner.password"));
    }

    public OwnerBootstrapConfiguration(String email, String password) {
        this.email = email;
        this.password = password;
    }

    public String email() {
        return email;
    }

    public String password() {
        return password;
    }

    public boolean isConfigured() {
        return email != null || password != null;
    }

    @Override
    public String toString() {
        return "OwnerBootstrapConfiguration[redacted]";
    }

    private static String value(Environment environment, String variable, String property) {
        // Password characters from environment variables must not be interpreted as configuration placeholders.
        for (PropertySource source : environment.getPropertySources()) {
            if (source.getConvention() == PropertySource.PropertyConvention.ENVIRONMENT_VARIABLE && source.get(variable) != null) {
                return source.get(variable).toString();
            }
        }
        return environment.getProperty(property, String.class).orElse(null);
    }
}
