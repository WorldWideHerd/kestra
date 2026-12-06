import {describe, expect, it} from "vitest"
import {activeToken, namespaceGrants, tokenGrantsAllowed, validExpiry, validGrants, type ApiTokenMetadata, type ServiceAccount} from "./serviceAccounts"

const account: ServiceAccount = {id: "sa_ci", name: "CI", role: "EDITOR", namespaces: ["company.team"], disabled: false, version: "v1", createdAt: "", updatedAt: ""}
const token: ApiTokenMetadata = {id: "t1", accountId: account.id, name: "CI token", scopes: ["READ"], namespaces: ["company.team"], createdAt: "", expiresAt: "2026-12-06T10:00:00Z"}

describe("service account token permissions", () => {
    it("parses namespace lists without duplicate grants", () => {
        expect(namespaceGrants("company.team, company.team\ncompany.team._internal\tcompany.team.-ops")).toEqual(["company.team", "company.team._internal", "company.team.-ops"])
    })
    it.each(["company.team", "company.team._internal", "company.team.-ops", "company.team._internal.-ops"])("accepts valid namespace subtrees: %s", namespace => {
        expect(tokenGrantsAllowed(account, [namespace])).toBe(true)
    })
    it.each(["*", "company", "other", "company.team2", "company.team..bad", "company/../other", "Company.team", "company.team\n", "_company", "company."])("rejects invalid or wider grants: %s", namespace => {
        expect(tokenGrantsAllowed(account, [namespace])).toBe(false)
    })
    it("rejects an empty token scope and an overlong grant list", () => {
        expect(tokenGrantsAllowed(account, [])).toBe(false)
        expect(validGrants(Array.from({length: 101}, () => "company"))).toBe(false)
        expect(validGrants(Array.from({length: 100}, () => "company"))).toBe(true)
    })
    it("limits namespaces to the backend's 150 character boundary", () => {
        expect(validGrants(["a".repeat(150)])).toBe(true)
        expect(validGrants(["a".repeat(151)])).toBe(false)
    })
    it("accepts narrower scopes under wildcard accounts without granting sibling access", () => {
        expect(tokenGrantsAllowed({...account, namespaces: ["*"]}, ["company._internal"])).toBe(true)
        expect(tokenGrantsAllowed({...account, namespaces: []}, ["company.team"])).toBe(false)
        expect(tokenGrantsAllowed(account, ["company.team", "other"])).toBe(false)
    })
    it.each([-1, 0, 1])("enforces token expiry at the exact millisecond: %s", elapsed => {
        const now = new Date(token.expiresAt).getTime() + elapsed
        expect(activeToken(token, now)).toBe(elapsed < 0)
        expect(activeToken({...token, revokedAt: "2026-12-01T10:00:00Z"}, now)).toBe(false)
    })
    it("fails closed for malformed expiration metadata", () => {expect(activeToken({...token, expiresAt: "invalid"})).toBe(false)})
    it.each([59_999, 60_000, 60_001, 365 * 86_400_000, 365 * 86_400_000 + 1])("validates the token lifetime boundary: %s", duration => {
        const now = Date.parse("2026-12-06T10:00:00Z")
        expect(validExpiry(new Date(now + duration), now)).toBe(duration >= 60_000 && duration <= 365 * 86_400_000)
    })
    it("rejects a cleared or malformed expiry date", () => {
        expect(validExpiry(undefined)).toBe(false)
        expect(validExpiry(new Date(NaN))).toBe(false)
    })
})
