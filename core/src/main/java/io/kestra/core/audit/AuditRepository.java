package io.kestra.core.audit;

import io.kestra.core.repositories.ArrayListTotal;

public interface AuditRepository {
    /** Appends once by id; an existing event is never overwritten. */
    boolean append(AuditEvent event);

    /** Returns events in descending timestamp and id order; the end time is exclusive. */
    ArrayListTotal<AuditEvent> find(String tenantId, AuditQuery query, int page, int size);
}
