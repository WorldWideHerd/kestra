import {describe, expect, it} from "vitest"
import {auditSearchParams, emptyAuditFilters} from "./audit"
import {auditEnabled} from "../../utils/identity"

describe("audit queries", () => {
    it("omits unset filters while preserving controlled pagination", () => {
        expect(Object.fromEntries(auditSearchParams(emptyAuditFilters(), 3, 50))).toEqual({page: "3", size: "50"})
    })

    it.each(["userId", "namespace", "resourceId", "category", "action", "resource", "outcome"] as const)("encodes %s literally without query injection", field => {
        const value = "A&outcome=SUCCESS/child?x=1 %_ + <script>"
        const params = auditSearchParams({...emptyAuditFilters(), [field]: value}, 1, 25)
        expect(new URLSearchParams(params.toString()).get(field)).toBe(value)
        expect([...params.keys()]).toEqual(["page", "size", field])
    })

    it("serializes explicit offsets as UTC without changing the instant", () => {
        const params = auditSearchParams({...emptyAuditFilters(), from: "2026-12-01T10:00:00+03:30", to: "2026-12-01T12:00:00Z"}, 1, 25)
        expect(params.get("from")).toBe("2026-12-01T06:30:00.000Z")
        expect(params.get("to")).toBe("2026-12-01T12:00:00.000Z")
    })

    it.each(["not-a-date", "NaN", "2026-99-99", "1700000000000", "2026"])("does not send invalid timestamp %s", from => {
        expect(() => auditSearchParams({...emptyAuditFilters(), from}, 1, 25)).toThrow(RangeError)
    })

    it("returns independent editable filter objects", () => {
        const first = emptyAuditFilters()
        first.userId = "one"
        expect(emptyAuditFilters().userId).toBe("")
    })
})

describe("audit availability", () => {
    it.each([undefined, null, false, "true", {}, {identityEnabled: false, auditEnabled: true}, {identityEnabled: true}, {identityEnabled: true, auditEnabled: false}, {identityEnabled: true, auditEnabled: "true"}])("requires explicit identity and audit configuration: %j", config => {
        expect(auditEnabled(config)).toBe(false)
    })

    it("enables the live audit page only when both capabilities are available", () => {
        expect(auditEnabled({identityEnabled: true, auditEnabled: true})).toBe(true)
    })
})
