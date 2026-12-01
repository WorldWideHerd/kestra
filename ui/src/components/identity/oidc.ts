import {identityEnabled, identityUrl, type IdentityUser} from "../../utils/identity"

export interface SsoProvider {
    id: string;
    label: string;
}

export interface ExternalBinding {
    id: string;
    providerId: string;
    createdAt: string;
}

export function ssoEnabled(configuration: unknown): boolean {
    return identityEnabled(configuration) && typeof configuration === "object" && configuration !== null &&
        "oidcEnabled" in configuration && configuration.oidcEnabled === true
}

export function canManageSso(user?: IdentityUser, configuration?: unknown): boolean {
    return user !== undefined && !user.owner && !user.disabled && ssoEnabled(configuration)
}

export function readSsoProviders(configuration: unknown): SsoProvider[] {
    if (typeof configuration !== "object" || configuration === null || !("ssoProviders" in configuration) || !Array.isArray(configuration.ssoProviders)) return []
    return configuration.ssoProviders.slice(0, 16).filter((value): value is SsoProvider => value !== null && typeof value === "object" &&
        "id" in value && typeof value.id === "string" && /^[a-z0-9][a-z0-9_-]{0,31}$/.test(value.id) &&
        "label" in value && typeof value.label === "string" && value.label.trim().length > 0 && value.label.length <= 80)
}

export function oidcLoginUrl(provider: string, from?: string): string {
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(provider)) throw new TypeError("Invalid identity provider.")
    return `${identityUrl()}/oidc/${provider}/login${from ? `?${new URLSearchParams({from})}` : ""}`
}

export function providerRedirectUrl(value: unknown): string {
    if (typeof value !== "string") throw new TypeError("Invalid identity redirect.")
    const url = new URL(value)
    if (url.username || url.password || url.hash || !(url.protocol === "https:" || url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) throw new TypeError("Invalid identity redirect.")
    return url.href
}
