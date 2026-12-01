import {describe, expect, it, vi} from "vitest"
import type {IdentityUser} from "../../utils/identity"
import {canManageSso, oidcLoginUrl, providerRedirectUrl, readSsoProviders, ssoEnabled} from "./oidc"

vi.mock("../../utils/identity", async importOriginal => ({
    ...await importOriginal<typeof import("../../utils/identity")>(),
    identityUrl: () => "/prefix/api/v1/identity",
}))

const member: IdentityUser = {id: "member", email: "member@example.com", name: "Member", owner: false, disabled: false, role: "VIEWER", namespaces: ["company.team"], createdAt: "2026-12-01T00:00:00Z"}
const enabled = {identityEnabled: true, oidcEnabled: true}

describe("SSO availability", () => {
    it.each([undefined, null, false, {}, {oidcEnabled: true}, {identityEnabled: true}, {identityEnabled: false, oidcEnabled: true}, {identityEnabled: true, oidcEnabled: "true"}])("requires both explicitly enabled identity features: %j", config => {
        expect(ssoEnabled(config)).toBe(false)
        expect(canManageSso(member, config)).toBe(false)
    })

    it.each(["VIEWER", "EDITOR", "ADMIN"] as const)("allows an active %s to manage their own external identity", role => {
        expect(canManageSso({...member, role}, enabled)).toBe(true)
    })

    it.each([undefined, {...member, owner: true}, {...member, disabled: true}])("protects absent, owner, and disabled accounts: %j", user => {
        expect(canManageSso(user, enabled)).toBe(false)
    })
})

describe("public provider parsing", () => {
    it.each([undefined, null, [], {}, {ssoProviders: {}}, {ssoProviders: null}])("treats missing or malformed configuration as no providers: %j", config => {
        expect(readSsoProviders(config)).toEqual([])
    })

    it.each([null, "company", {}, {id: "company"}, {id: "company", label: " "}, {id: "company", label: "x".repeat(81)}, {id: "../login", label: "Bad"}, {id: "Company", label: "Bad"}, {id: "a".repeat(33), label: "Bad"}, {id: 1, label: "Bad"}])("rejects unsafe provider entries without losing valid ones: %j", provider => {
        const valid = {id: "company-1", label: "Company & partners"}
        expect(readSsoProviders({ssoProviders: [provider, valid]})).toEqual([valid])
    })

    it("bounds public configuration and leaves labels as plain text", () => {
        const providers = Array.from({length: 30}, (_, i) => ({id: `provider_${i}`, label: "<img src=x onerror=alert(1)>"}))
        expect(readSsoProviders({ssoProviders: providers})).toEqual(providers.slice(0, 16))
    })
})

describe("SSO navigation", () => {
    it("uses the application API base and encodes the complete return path as one value", () => {
        const from = "/main/flows?query=a&state=spoof#tab"
        const url = new URL(oidcLoginUrl("company-1", from), "https://kestra.example")
        expect(url.pathname).toBe("/prefix/api/v1/identity/oidc/company-1/login")
        expect([...url.searchParams]).toEqual([["from", from]])
        expect(oidcLoginUrl("company")).toBe("/prefix/api/v1/identity/oidc/company/login")
    })

    it.each(["", "../login", "company/callback", "Company", "company?state=bad", "a".repeat(33)])("rejects a provider path injection: %s", provider => {
        expect(() => oidcLoginUrl(provider)).toThrow(TypeError)
    })

    it.each(["https://idp.example/authorize?code_challenge=abc&state=xyz", "http://localhost:9000/authorize", "http://127.0.0.1:9000/authorize", "http://[::1]:9000/authorize"])("accepts a trusted-protocol redirect: %s", url => {
        expect(providerRedirectUrl(url)).toBe(url)
    })

    it.each([undefined, null, 123, "/authorize", "//idp.example/authorize", "javascript:alert(1)", "data:text/html,test", "http://idp.example/authorize", "http://localhost.evil/authorize", "https://user:password@idp.example/authorize", "https://idp.example/authorize#token=secret"])("rejects an unsafe provider redirect: %s", url => {
        expect(() => providerRedirectUrl(url)).toThrow()
    })
})
