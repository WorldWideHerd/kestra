package io.kestra.core.audit;

import java.time.Instant;

public record AuditQuery(
    Instant from,
    Instant to,
    String userId,
    String namespace,
    AuditEvent.Category category,
    AuditEvent.Action action,
    AuditEvent.Resource resource,
    String resourceId,
    AuditEvent.Outcome outcome
) {
    public AuditQuery {
        if (from != null && (from.isBefore(Instant.ofEpochMilli(Long.MIN_VALUE)) || from.isAfter(Instant.ofEpochMilli(Long.MAX_VALUE))) ||
            to != null && (to.isBefore(Instant.ofEpochMilli(Long.MIN_VALUE)) || to.isAfter(Instant.ofEpochMilli(Long.MAX_VALUE)))) {
            throw new IllegalArgumentException("The time range exceeds the supported timestamp range.");
        }
        if (from != null && to != null && !from.isBefore(to)) {
            throw new IllegalArgumentException("The start time must be earlier than the end time.");
        }
    }

    public static AuditQuery all() {
        return new AuditQuery(null, null, null, null, null, null, null, null, null);
    }
}
