package io.kestra.core.audit;

import java.time.Instant;
import java.util.List;

import io.kestra.core.identity.LocalRole;

public record AuditEvent(
    String id,
    Instant timestamp,
    String tenantId,
    Category category,
    Action action,
    Resource resource,
    String namespace,
    String resourceId,
    String userId,
    String ipAddress,
    Outcome outcome,
    Integer status,
    String operation,
    String requestId,
    AccountChange accountChange,
    String credentialId
) {
    public AuditEvent(String id, Instant timestamp, String tenantId, Category category, Action action, Resource resource,
        String namespace, String resourceId, String userId, String ipAddress, Outcome outcome, Integer status, String operation,
        String requestId, AccountChange accountChange) {
        this(id, timestamp, tenantId, category, action, resource, namespace, resourceId, userId, ipAddress, outcome, status, operation, requestId, accountChange, null);
    }
    public enum Category { AUTHENTICATION, ACCOUNT, ACCESS, OPERATION, RESOURCE }

    public enum Action { LOGIN, LOGOUT, CREATE, UPDATE, DELETE, PASSWORD_CHANGE, EXECUTE, REQUEST, IDENTITY_LINK, IDENTITY_UNLINK }

    public enum Resource { ACCOUNT, SERVICE_ACCOUNT, API_TOKEN, FLOW, EXECUTION, NAMESPACE_FILE, KV, SECRET, TRIGGER, MCP_SERVER, PLATFORM_TOOL, PLUGIN, AUDIT_LOG, OTHER }

    public enum Outcome { SUCCESS, FAILURE, DENIED, ACCEPTED, REPORTED }

    public record AccountState(LocalRole role, List<String> namespaces, boolean disabled) {
        public AccountState {
            namespaces = namespaces == null ? List.of() : namespaces.stream().limit(100)
                .map(value -> value == null ? "" : value.substring(0, Math.min(150, value.length()))).toList();
        }
    }

    public record AccountChange(AccountState before, AccountState after, boolean passwordChanged) {
    }
}
