package io.kestra.webserver.services.identity;

import io.micronaut.core.propagation.PropagatedContextElement;

public record IdentityContext(String userId) implements PropagatedContextElement {
}
