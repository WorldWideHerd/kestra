import {describe, expect, it} from "vitest"
import {Me} from "./auth"
import {identityAdministrator, type IdentityUser, type IdentityRole} from "../../utils/identity"

const account = (role: IdentityRole, namespaces = ["company.team"], disabled = false): IdentityUser => ({
    id: "user", email: "user@example.com", name: "User", owner: false, disabled, createdAt: "2026-11-30T00:00:00Z", role, namespaces,
})

describe("local identity permissions", () => {
    it.each(["FLOW", "EXECUTION", "TRIGGER", "NAMESPACE", "KVSTORE", "SECRET"])("limits %s reads to a dot-delimited namespace subtree", permission => {
        for (const role of ["VIEWER", "EDITOR"] as const) {
            const me = new Me(account(role))
            for (const action of ["VIEW", "LIST", "EXPORT"]) {
                expect(me.isAllowed(permission, action, "company.team")).toBe(true)
                expect(me.isAllowed(permission, action, "company.team.child")).toBe(true)
                for (const namespace of ["company", "company.team2", "company.team_evil", "Company.team", "other", "*"]) {
                    expect(me.isAllowed(permission, action, namespace)).toBe(false)
                }
                expect(me.isAllowedGlobal(permission, action)).toBe(false)
                expect(me.hasAnyActionOnAnyNamespace(permission, action)).toBe(true)
            }
        }
    })

    it.each(["CREATE", "UPDATE", "DELETE", "EXECUTE", "RESTART", "KILL", "REPLAY", "PAUSE", "RESUME", "REVIEW", "UNQUEUE", "FORCE_RUN", "CHANGE_LABELS"])("reserves %s for editors", action => {
        expect(new Me(account("EDITOR")).isAllowed("EXECUTION", action, "company.team")).toBe(true)
        expect(new Me(account("EDITOR")).isAllowed("EXECUTION", action, "other")).toBe(false)
        expect(new Me(account("VIEWER")).isAllowed("EXECUTION", action, "company.team")).toBe(false)
        expect(new Me(account("VIEWER", ["*"])).isAllowed("EXECUTION", action, "other")).toBe(false)
    })

    it.each(["COPILOT", "MCP_SERVER", "UNKNOWN"])("reserves %s for administrators", permission => {
        for (const role of ["EDITOR", "VIEWER"] as const) {
            const me = new Me(account(role, ["*"]))
            expect(me.hasAny(permission)).toBe(false)
            expect(me.isAllowedGlobal(permission, "VIEW")).toBe(false)
            expect(me.hasAnyActionOnAnyNamespace(permission, "CREATE")).toBe(false)
            expect(me.getNamespacesForAction(permission, "VIEW")).toEqual([])
        }
        expect(new Me(account("ADMIN")).hasAny(permission)).toBe(true)
    })

    it.each(["ADMIN", "EDITOR", "VIEWER"] as const)("denies disabled %s accounts", role => {
        const me = new Me(account(role, ["*"], true))
        expect(identityAdministrator(account(role, ["*"], true))).toBe(false)
        expect(me.isAllowed("FLOW", "VIEW", "company.team")).toBe(false)
        expect(me.hasAnyRole()).toBe(false)
        expect(me.getNamespacesForAction("FLOW", "VIEW")).toEqual([])
    })

    it("represents owner, empty grants, global grants, and legacy OSS access", () => {
        const owner = new Me({...account("ADMIN"), owner: true})
        expect(owner.instanceOwner).toBe(true)
        expect(owner.isAllowedGlobal("FLOW", "DELETE")).toBe(true)
        expect(new Me(account("EDITOR", ["*"])).isAllowed("FLOW", "UPDATE", "other")).toBe(true)
        const empty = new Me(account("VIEWER", []))
        expect(empty.hasAnyRole()).toBe(false)
        expect(empty.hasAny("FLOW")).toBe(false)
        expect(empty.getNamespacesForAction("FLOW", "VIEW")).toEqual([])
        expect(new Me().isAllowedGlobal("FLOW", "DELETE")).toBe(true)
        expect(new Me().instanceOwner).toBe(false)
        expect(new Me().getNamespacesForAction("FLOW", "VIEW")).toEqual([])
    })

    it("returns copied grants and checks an explicit namespace when selecting actions", () => {
        const me = new Me(account("EDITOR"))
        const namespaces = me.getNamespacesForAction("FLOW", "UPDATE")
        namespaces.push("other")
        expect(me.getNamespacesForAction("FLOW", "UPDATE")).toEqual(["company.team"])
        expect(me.hasAnyAction("FLOW", "UPDATE", "company.team.child")).toBe(true)
        expect(me.hasAnyAction("FLOW", "UPDATE", "other")).toBe(false)
        expect(me.hasAnyAction("FLOW", "UPDATE")).toBe(true)
        expect(new Me(account("VIEWER")).hasAnyAction("FLOW", "DELETE")).toBe(false)
    })

    it.each(["DISABLE", "ENABLE", "BACKFILL", "RESTART", "UNLOCK"])("limits trigger %s to editors in the namespace", action => {
        expect(new Me(account("EDITOR")).isAllowed("TRIGGER", action, "company.team")).toBe(true)
        expect(new Me(account("EDITOR")).isAllowed("TRIGGER", action, "other")).toBe(false)
        expect(new Me(account("VIEWER")).isAllowed("TRIGGER", action, "company.team")).toBe(false)
    })
})
