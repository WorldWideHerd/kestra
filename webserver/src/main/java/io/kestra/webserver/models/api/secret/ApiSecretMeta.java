package io.kestra.webserver.models.api.secret;

import java.time.Instant;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.kestra.core.secret.SecretMetadata;
import io.swagger.v3.oas.annotations.Parameter;
import jakarta.validation.constraints.NotNull;
import lombok.EqualsAndHashCode;
import lombok.Getter;

@Getter
@EqualsAndHashCode
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ApiSecretMeta {
    private final String key;
    private final String namespace;
    private final String description;
    private final String version;
    private final Instant createdAt;
    private final Instant updatedAt;

    public ApiSecretMeta(
        @NotNull
        @Parameter(
            name = "key",
            description = "The key of secret.",
            required = true
        ) String key) {
        this.key = key;
        this.namespace = null;
        this.description = null;
        this.version = null;
        this.createdAt = null;
        this.updatedAt = null;
    }

    public ApiSecretMeta(SecretMetadata metadata) {
        this(metadata.key(), metadata.namespace(), metadata.description(), metadata.version(), metadata.createdAt(), metadata.updatedAt());
    }

    @JsonCreator
    public ApiSecretMeta(@JsonProperty("key") String key, @JsonProperty("namespace") String namespace, @JsonProperty("description") String description,
        @JsonProperty("version") String version, @JsonProperty("createdAt") Instant createdAt, @JsonProperty("updatedAt") Instant updatedAt) {
        this.key = key;
        this.namespace = namespace;
        this.description = description;
        this.version = version;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }
}
