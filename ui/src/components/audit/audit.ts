import {dateUtils} from "@kestra-io/design-system"

export interface AuditEvent {
    id: string;
    timestamp: string;
    tenantId?: string;
    category: string;
    action: string;
    resource: string;
    namespace?: string;
    resourceId?: string;
    userId?: string;
    credentialId?: string;
    ipAddress?: string;
    outcome: string;
    status?: number;
    operation?: string;
    requestId?: string;
    accountChange?: {before?: AccountState, after?: AccountState, passwordChanged: boolean};
}

interface AccountState {
    role: string;
    namespaces: string[];
    disabled: boolean;
}

export const emptyAuditFilters = () => ({from: "", to: "", userId: "", namespace: "", resourceId: "", category: "", action: "", resource: "", outcome: ""})

export function auditSearchParams(filters: ReturnType<typeof emptyAuditFilters>, page: number, size: number): URLSearchParams {
    const params = new URLSearchParams({page: String(page), size: String(size)})
    for (const [key, value] of Object.entries(filters)) {
        if (!value) continue
        const timestamp = key === "from" || key === "to"
        if (timestamp && (!dateUtils.parseIso(value).isValid() || Number.isNaN(Date.parse(value)))) throw new RangeError("Invalid ISO timestamp.")
        params.set(key, timestamp ? new Date(value).toISOString() : value)
    }
    return params
}
