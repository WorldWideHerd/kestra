import {afterEach, beforeEach, describe, expect, it, vi} from "vitest"
import {copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync} from "node:fs"
import {execSync, spawnSync} from "node:child_process"
import {tmpdir} from "node:os"
import {join, resolve, sep} from "node:path"
import {ensureDepsInstalled, recordDepsInstalled} from "../../scripts/ensure-sdk.mjs"

vi.mock("node:child_process", async importOriginal => ({
    ...await importOriginal<typeof import("node:child_process")>(),
    execSync: vi.fn(),
}))

describe("SDK dependency installation markers", () => {
    let root: string
    let lock: string
    let modules: string
    let marker: string

    beforeEach(() => {
        vi.mocked(execSync).mockReset()
        root = mkdtempSync(join(tmpdir(), "kestra-sdk-install-"))
        lock = join(root, "package-lock.json")
        modules = join(root, "node_modules")
        marker = join(modules, ".ensure-sdk-lock-hash")
        writeFileSync(lock, "{\"lockfileVersion\":3}\n")
        mkdirSync(modules)
    })

    afterEach(() => {
        expect(resolve(root).startsWith(resolve(tmpdir()) + sep + "kestra-sdk-install-")).toBe(true)
        rmSync(root, {recursive: true, force: true})
    })

    it("skips installation after recording a successful npm ci", () => {
        recordDepsInstalled(root)
        ensureDepsInstalled(root)
        expect(execSync).not.toHaveBeenCalled()
        expect(readFileSync(marker, "utf8")).toMatch(/^[a-f0-9]{64}$/)
    })

    it("records the same content independently of filesystem timestamps", () => {
        recordDepsInstalled(root)
        const before = readFileSync(marker, "utf8")
        writeFileSync(lock, readFileSync(lock))
        recordDepsInstalled(root)
        expect(readFileSync(marker, "utf8")).toBe(before)
        ensureDepsInstalled(root)
        expect(execSync).not.toHaveBeenCalled()
    })

    it.each(["missing", "invalid"])("repairs a %s marker through npm install", state => {
        if (state === "invalid") writeFileSync(marker, "invalid-hash")
        ensureDepsInstalled(root)
        expect(execSync).toHaveBeenCalledExactlyOnceWith("npm install", {stdio: "inherit", cwd: root})
        ensureDepsInstalled(root)
        expect(execSync).toHaveBeenCalledTimes(1)
    })

    it("reinstalls when lockfile contents change even if their length stays the same", () => {
        recordDepsInstalled(root)
        writeFileSync(lock, "{\"lockfileVersion\":2}\n")
        ensureDepsInstalled(root)
        expect(execSync).toHaveBeenCalledTimes(1)
        ensureDepsInstalled(root)
        expect(execSync).toHaveBeenCalledTimes(1)
    })

    it("records the lockfile after npm has finished changing it", () => {
        vi.mocked(execSync).mockImplementationOnce(() => {
            writeFileSync(lock, "{\"lockfileVersion\":3,\"packages\":{}}")
            return Buffer.alloc(0)
        })
        ensureDepsInstalled(root)
        ensureDepsInstalled(root)
        expect(execSync).toHaveBeenCalledTimes(1)
    })

    it("does not mark a failed installation as successful", () => {
        recordDepsInstalled(root)
        const before = readFileSync(marker, "utf8")
        writeFileSync(lock, "changed")
        vi.mocked(execSync).mockImplementationOnce(() => { throw new Error("install failed") })
        expect(() => ensureDepsInstalled(root)).toThrow("install failed")
        expect(readFileSync(marker, "utf8")).toBe(before)
    })

    it("does not create a marker after a failed first installation", () => {
        vi.mocked(execSync).mockImplementationOnce(() => { throw new Error("install failed") })
        expect(() => ensureDepsInstalled(root)).toThrow("install failed")
        expect(existsSync(marker)).toBe(false)
    })

    it("keeps the existing no-lockfile behavior", () => {
        rmSync(lock)
        ensureDepsInstalled(root)
        expect(execSync).not.toHaveBeenCalled()
        expect(existsSync(marker)).toBe(false)
    })

    it("rejects recording without a lockfile", () => {
        rmSync(lock)
        expect(() => recordDepsInstalled(root)).toThrow("Cannot record dependency installation")
        expect(existsSync(marker)).toBe(false)
    })

    it("rejects recording without an installed dependency directory", () => {
        rmdirSync(modules)
        expect(() => recordDepsInstalled(root)).toThrow("Cannot record dependency installation")
        expect(existsSync(marker)).toBe(false)
    })

    it("rejects a node_modules file instead of a directory", () => {
        rmdirSync(modules)
        writeFileSync(modules, "not a directory")
        expect(() => recordDepsInstalled(root)).toThrow("Cannot record dependency installation")
    })

    it.each([{extra: []}, {extra: ["--check-spec"]}])("handles the record-install CLI without building or generating an SDK: $extra", ({extra}) => {
        const scripts = join(root, "scripts")
        mkdirSync(scripts)
        const script = join(scripts, "ensure-sdk.mjs")
        copyFileSync(resolve("scripts/ensure-sdk.mjs"), script)
        const result = spawnSync(process.execPath, [script, "--record-install", ...extra], {encoding: "utf8"})
        expect(result.status).toBe(extra.length ? 1 : 0)
        expect(existsSync(marker)).toBe(!extra.length)
        if (extra.length) expect(result.stderr).toContain("Use --record-install separately")
        expect(execSync).not.toHaveBeenCalled()
    })
})
