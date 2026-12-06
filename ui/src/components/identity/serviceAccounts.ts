export interface ServiceAccount {
    id: string;
    name: string;
    description?: string;
    role: "EDITOR" | "VIEWER";
    namespaces: string[];
    disabled: boolean;
    version: string;
    createdAt: string;
    updatedAt: string;
}

export interface ApiTokenMetadata {
    id: string;
    accountId: string;
    name: string;
    scopes: ("READ" | "WRITE")[];
    namespaces: string[];
    createdAt: string;
    expiresAt: string;
    revokedAt?: string;
}

export const namespaceGrants = (text: string) => [...new Set(text.split(/[\s,]+/).filter(Boolean))]

export function validGrants(grants: string[]): boolean {
    return grants.length <= 100 && grants.every(namespace => namespace.length <= 150 &&
        (namespace === "*" || /^[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9_-]+)*$/.exec(namespace)?.[0] === namespace))
}

export function tokenGrantsAllowed(account: ServiceAccount, grants: string[]): boolean {
    return grants.length > 0 && validGrants(grants) && grants.every(namespace => account.namespaces.some(parent =>
        parent === "*" || namespace === parent || namespace.startsWith(parent + ".")))
}

export function activeToken(token: ApiTokenMetadata, now = Date.now()): boolean {
    return !token.revokedAt && new Date(token.expiresAt).getTime() > now
}

export function validExpiry(value: Date | undefined, now = Date.now()): boolean {
    const time = value?.getTime() ?? NaN
    return time >= now + 60_000 && time <= now + 365 * 86_400_000
}
