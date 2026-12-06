import {describe, expect, it} from "vitest"
import {Me} from "override/stores/auth"
import type {IdentityUser} from "../../utils/identity"
import {emptySecretForm, managedSecretsEnabled, secretSearchParams, secretWrite, validSecretForm, type ManagedSecretMetadata} from "./managedSecrets"

const row: ManagedSecretMetadata = {namespace: "company.team", key: "TOKEN", version: "v1", createdAt: "", updatedAt: ""}
const account = (role: "ADMIN" | "EDITOR" | "VIEWER", grants = ["company.team"]): IdentityUser =>
    ({id: "u", name: "User", email: "user@test", owner: false, disabled: false, createdAt: "", role, namespaces: grants})

describe("managed secrets", () => {
    it.each(["company._internal", "company.-ops", "company._", "company.-", "company.__", "company.--", "company._internal.-ops",
        "company.-ops._internal", "0._0.-1", "a".repeat(150), "a." + "_".repeat(148)])("accepts valid Kestra namespace %s", namespace => {
        expect(validSecretForm({...emptySecretForm(namespace), key: "TOKEN"}, false)).toBe(true)
        expect(validSecretForm({...emptySecretForm(namespace), key: "TOKEN"}, true)).toBe(true)
    })
    it.each(["_root", "-root", ".company", "company.", "company._/team", "company.-/team", "company._internal\n", "company.-ops\r\n",
        "company. team", "company.%", "company.é", "Company._internal", "a." + "_".repeat(149)])("rejects malformed or oversized namespace %s", namespace => {
        expect(validSecretForm({...emptySecretForm(namespace), key: "TOKEN"}, false)).toBe(false)
    })
    it.each([undefined, null, {}, {managedSecretsEnabled: false}, {managedSecretsEnabled: "true"}, true])("keeps the feature opt-in for %j", config => {
        expect(managedSecretsEnabled(config)).toBe(false)
    })
    it("recognizes the explicit backend flag", () => expect(managedSecretsEnabled({managedSecretsEnabled: true})).toBe(true))
    it.each(["", "ascii", "فارسی 😀", "x".repeat(65_536), "😀".repeat(16_384)])("accepts valid UTF-8 values of %s", value => {
        expect(validSecretForm({...emptySecretForm("company.team"), key: "TOKEN", value}, false)).toBe(true)
    })
    it.each(["x".repeat(65_537), "😀".repeat(16_385), "\ud800"])("rejects oversized or malformed values", value => {
        expect(validSecretForm({...emptySecretForm("company.team"), key: "TOKEN", value}, false)).toBe(false)
    })
    it.each(["", "a b", "a/../b", "UPPER", "a..b", "a".repeat(151)])("rejects invalid namespace %s", namespace => {
        expect(validSecretForm({...emptySecretForm(namespace), key: "TOKEN"}, false)).toBe(false)
    })
    it.each(["", "with space", "path/key", "x".repeat(257), "key%", "é"])("rejects invalid key %s", key => {
        expect(validSecretForm({...emptySecretForm("company.team"), key}, false)).toBe(false)
    })
    it("does not serialize a value for metadata edits but preserves intentional empty replacements", () => {
        const form = {...emptySecretForm(row.namespace), key: row.key, description: "changed", value: "stale draft"}
        expect(secretWrite(form, row)).toEqual({method: "patch", body: {version: "v1", description: "changed"}})
        expect(secretWrite({...form, replaceValue: true, value: ""}, row)).toEqual({method: "put", body: {version: "v1", description: "changed", value: ""}})
        expect(secretWrite({...form, value: ""})).toEqual({method: "post", body: {key: "TOKEN", description: "changed", value: ""}})
    })
    it("escapes user filters and retains controlled pagination", () => {
        const query = secretSearchParams("company.team", "x&size=1000", 3, 25)
        expect(query.get("filters[q][EQUALS]")).toBe("x&size=1000")
        expect(query.get("filters[namespace][EQUALS]")).toBe("company.team")
        expect(query.get("size")).toBe("25")
        expect(query.get("page")).toBe("3")
        expect(secretSearchParams("", "", 1, 25).size).toBe(2)
    })
    it.each(["ADMIN", "EDITOR", "VIEWER"] as const)("matches namespace-scoped read/write permissions for %s", role => {
        const user = new Me(account(role))
        expect(user.hasAny("SECRET", "company.team.child")).toBe(true)
        expect(user.isAllowed("SECRET", "UPDATE", "company.team.child")).toBe(role !== "VIEWER")
        expect(user.isAllowed("SECRET", "CREATE", "company.teamevil")).toBe(role === "ADMIN")
        expect(user.isAllowed("SECRET", "UPDATE", "company")).toBe(role === "ADMIN")
    })
    it("denies both disabled and ungranted accounts", () => {
        expect(new Me(account("EDITOR", [])).hasAny("SECRET")).toBe(false)
        expect(new Me({...account("EDITOR"), disabled: true}).hasAny("SECRET")).toBe(false)
    })
})
