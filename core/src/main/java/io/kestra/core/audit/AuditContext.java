package io.kestra.core.audit;

import io.micronaut.core.propagation.PropagatedContextElement;

public record AuditContext(String requestId) implements PropagatedContextElement {
    public static final String REQUEST_ID = "io.kestra.audit.request-id";
}
