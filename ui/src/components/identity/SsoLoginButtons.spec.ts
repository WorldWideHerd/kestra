import {afterEach, beforeEach, describe, expect, it, vi} from "vitest"
import {flushPromises} from "@vue/test-utils"
import {i18nMount} from "../../../tests/unit/i18nMount"
import SsoLoginButtons from "./SsoLoginButtons.vue"

const {get} = vi.hoisted(() => ({get: vi.fn()}))
vi.mock("@kestra-io/kestra-sdk", () => ({useClient: () => ({get})}))
vi.mock("override/utils/route", () => ({apiUrlWithoutTenants: () => "/prefix/api/v1"}))
vi.mock("../../utils/identity", () => ({identityUrl: () => "/prefix/api/v1/identity"}))

const config = {isBasicAuthInitialized: true, ssoProviders: [{id: "company", label: "Company SSO"}]}
const messages = {"sign in failed": "Sign in failed", retry: "Retry", "use another sign-in method": "Use another sign-in method"}
const wrappers: ReturnType<typeof i18nMount>[] = []
function mount(from?: string) {
    const wrapper = i18nMount(SsoLoginButtons, {props: {from}, messages})
    wrappers.push(wrapper)
    return wrapper
}
beforeEach(() => {get.mockReset().mockResolvedValue({data: config})})
afterEach(() => wrappers.splice(0).forEach(wrapper => wrapper.unmount()))

describe("SSO login choices", () => {
    it("loads public configuration without an authenticated API and renders a full-page login link", async () => {
        const from = "/main/flows?x=1#tab"
        const wrapper = mount(from)
        await flushPromises()
        expect(get).toHaveBeenCalledWith("/prefix/api/v1/configs/login")
        expect(wrapper.find("a").text()).toBe("Company SSO")
        expect(wrapper.find("a").attributes("href")).toBe(`/prefix/api/v1/identity/oidc/company/login?${new URLSearchParams({from})}`)
    })

    it.each([{isBasicAuthInitialized: false, ssoProviders: config.ssoProviders}, {ssoProviders: config.ssoProviders}, {isBasicAuthInitialized: true}, {...config, ssoProviders: []}, {...config, ssoProviders: [{id: "../callback", label: "Unsafe"}]}])("hides provider login when configuration is unavailable or setup is incomplete: %j", async data => {
        get.mockResolvedValue({data})
        const wrapper = mount()
        await flushPromises()
        expect(wrapper.find("a").exists()).toBe(false)
        expect(wrapper.find("[data-test=\"sso-options\"]").exists()).toBe(false)
    })

    it("renders provider labels as text and supports multiple providers", async () => {
        get.mockResolvedValue({data: {...config, ssoProviders: [...config.ssoProviders, {id: "other", label: "<img src=x onerror=alert(1)>"}]}})
        const wrapper = mount()
        await flushPromises()
        expect(wrapper.findAll("a")).toHaveLength(2)
        expect(wrapper.find("img").exists()).toBe(false)
        expect(wrapper.text()).toContain("<img src=x onerror=alert(1)>")
    })

    it("shows loading until the provider configuration completes", async () => {
        let complete: ((value: {data: typeof config}) => void) | undefined
        get.mockImplementation(() => new Promise(resolve => {complete = resolve}))
        const wrapper = mount()
        expect(wrapper.find("[data-test=\"sso-loading\"]").exists()).toBe(true)
        expect(wrapper.find("a").exists()).toBe(false)
        complete!({data: config})
        await flushPromises()
        expect(wrapper.find("[data-test=\"sso-loading\"]").exists()).toBe(false)
        expect(wrapper.find("a").exists()).toBe(true)
    })

    it("keeps provider errors private and allows retry", async () => {
        get.mockRejectedValueOnce(new Error("InternalProviderSecret1"))
        const wrapper = mount()
        await flushPromises()
        expect(wrapper.text()).toContain("Sign in failed")
        expect(wrapper.text()).not.toContain("InternalProviderSecret1")
        await wrapper.find("button").trigger("click")
        await flushPromises()
        expect(wrapper.find("a").text()).toBe("Company SSO")
        expect(get).toHaveBeenCalledTimes(2)
    })
})
