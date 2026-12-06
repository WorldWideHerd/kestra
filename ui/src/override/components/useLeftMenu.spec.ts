import {beforeEach, describe, expect, it, vi} from "vitest"
import {createPinia, setActivePinia} from "pinia"
import {Me, useAuthStore} from "override/stores/auth"
import {useMiscStore} from "override/stores/misc"

vi.mock("vue-i18n", () => ({
    useI18n: () => ({t: (key: string) => `translated:${key}`}),
}))

vi.mock("vue-router", () => ({
    useRoute: () => ({name: undefined, query: {}}),
    useRouter: () => ({
        getRoutes: () => [],
        resolve: (route: {name: string}) => ({fullPath: `/${route.name}`}),
    }),
}))

import {useLeftMenu} from "./useLeftMenu"

describe("useLeftMenu", () => {
    it.each([true, false])("exposes scoped secrets only when the managed store is enabled (%s)", enabled => {
        setActivePinia(createPinia())
        const identity = {id: "user", email: "user@test", name: "User", owner: false, disabled: false, role: "EDITOR" as const, namespaces: ["company.team"], createdAt: ""}
        useAuthStore().identity = identity
        useAuthStore().user = new Me(identity)
        useMiscStore().configs = Object.assign({isBasicAuthInitialized: true}, {managedSecretsEnabled: enabled})
        const item = useLeftMenu().menu.value.flatMap(section => section.child ?? []).find(item => item.id === "secrets")
        expect(item?.hidden).toBe(!enabled)
    })
    beforeEach(() => {
        setActivePinia(createPinia())
    })

    it("should translate the section headers", () => {
        const sections = useLeftMenu().menu.value

        expect(sections.find((section) => section.id === "workspace")?.title).toBe("translated:workspace")
        expect(sections.find((section) => section.id === "resources")?.title).toBe("translated:resources")
    })

    it.each([true, false])("should expose local account administration only to its owner (%s)", (owner) => {
        useAuthStore().identity = {id: "user", email: "user@example.com", name: "User", owner, disabled: false, createdAt: "2026-11-30T10:00:00Z"}
        const iam = useLeftMenu().menu.value.flatMap(section => section.child ?? []).find(item => item.id === "iam")
        expect(iam?.href).toBe("/identity/users")
        expect(iam?.attributes?.locked).toBe(false)
        expect(iam?.hidden).toBe(!owner)
    })

    it("should preserve the Enterprise placeholder when local identity is disabled", () => {
        const iam = useLeftMenu().menu.value.flatMap(section => section.child ?? []).find(item => item.id === "iam")
        expect(iam?.href).toBe("/admin/iam")
        expect(iam?.attributes?.locked).toBe(true)
    })

    it.each(["ADMIN", "EDITOR", "VIEWER"] as const)("shows account and instance controls according to the %s role", role => {
        useAuthStore().identity = {id: "user", email: "user@example.com", name: "User", owner: false, disabled: false,
            createdAt: "2026-11-30T10:00:00Z", role, namespaces: role === "ADMIN" ? ["*"] : ["company.team"]}
        const items = useLeftMenu().menu.value.flatMap(section => section.child ?? [])
        for (const id of ["iam", "secrets", "mcp-servers", "concurrency-limits", "audit-logs"]) {
            expect(items.find(item => item.id === id)?.hidden).toBe(role !== "ADMIN")
        }
        expect(items.find(item => item.id === "flows")?.hidden).not.toBe(true)
    })

    it.each([true, false])("unlocks the audit menu only when the server exposes the capability (%s)", available => {
        useMiscStore().configs = Object.assign({isBasicAuthInitialized: true}, {identityEnabled: true, auditEnabled: available})
        const audit = useLeftMenu().menu.value.flatMap(section => section.child ?? []).find(item => item.id === "audit-logs")
        expect(audit?.attributes?.locked).toBe(!available)
    })
})
