import {readFileSync} from "node:fs"
import {dirname, resolve} from "node:path"
import {fileURLToPath} from "node:url"
import {describe, expect, it} from "vitest"
import {emptySecretForm, validSecretForm} from "./managedSecrets"

describe("managed secret namespace compatibility", () => {
    it("keeps UI validation aligned with the backend namespace contract", () => {
        const source = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../../../../core/src/main/java/io/kestra/core/models/namespaces/NamespaceInterface.java"), "utf8")
        const declaration = source.match(/\bID_PATTERN\s*=\s*("(?:\\.|[^"\\])*")\s*;/)
        expect(declaration).not.toBeNull()
        const pattern: unknown = JSON.parse(declaration![1])
        expect(typeof pattern).toBe("string")
        const backend = new RegExp(pattern as string)
        const segments = ["a", "0", "_", "-", "_internal", "-ops", "a_b", "a-b", "__", "--", "", "..", "a/b", "a%", "UPPER", "é", "a\n", "a\r", "a\u0000"]
        const namespaces = new Set(["a".repeat(150), "a".repeat(151), "a." + "_".repeat(148), "a." + "_".repeat(149)])
        for (const root of ["a", "0", "root_name", "root-name", "_root", "-root"]) {
            namespaces.add(root)
            for (const child of segments) {
                namespaces.add(`${root}.${child}`)
                for (const grandchild of segments) namespaces.add(`${root}.${child}.${grandchild}`)
            }
        }
        for (const namespace of namespaces) {
            const expected = namespace.length <= 150 && backend.exec(namespace)?.[0] === namespace
            expect(validSecretForm({...emptySecretForm(namespace), key: "TOKEN"}, false), namespace).toBe(expected)
            expect(validSecretForm({...emptySecretForm(namespace), key: "TOKEN"}, true), namespace).toBe(expected)
        }
    })
})
