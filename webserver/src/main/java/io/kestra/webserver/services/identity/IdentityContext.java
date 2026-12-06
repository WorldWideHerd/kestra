package io.kestra.webserver.services.identity;

import io.micronaut.core.propagation.PropagatedContextElement;

public record IdentityContext(String userId, String tokenId) implements PropagatedContextElement {
    public IdentityContext(String userId) {
        this(userId, null);
    }
}
