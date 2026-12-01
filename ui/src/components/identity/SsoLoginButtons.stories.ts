import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, userEvent, within} from "storybook/test"
import {setMockClient, useClient, type AxiosLikeConfig} from "@kestra-io/kestra-sdk"
import {mockStoryApiRoutes} from "../../../.storybook/apiMock"
import SsoLoginButtons from "./SsoLoginButtons.vue"

const config = {isBasicAuthInitialized: true, ssoProviders: [{id: "company", label: "Company SSO"}, {id: "partner", label: "Partner SSO"}]}
const meta: Meta<typeof SsoLoginButtons> = {
    title: "Components/Identity/SsoLoginButtons",
    component: SsoLoginButtons,
    args: {from: "/main/flows?query=a&sort=b#details"},
    beforeEach() {mockStoryApiRoutes({"GET /configs/login": config})},
}
export default meta
type Story = StoryObj<typeof meta>

export const ProviderChoices: Story = {
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        const link = await canvas.findByRole("link", {name: "Company SSO"})
        const url = new URL(link.getAttribute("href")!, window.location.origin)
        await expect(url.pathname).toContain("/api/v1/identity/oidc/company/login")
        await expect([...url.searchParams]).toEqual([["from", "/main/flows?query=a&sort=b#details"]])
        await expect(canvas.getByRole("link", {name: "Partner SSO"})).toBeVisible()
    },
}
export const NoProviders: Story = {
    beforeEach() {mockStoryApiRoutes({"GET /configs/login": {isBasicAuthInitialized: true}})},
    async play({canvasElement}) {await expect(within(canvasElement).queryByRole("link")).toBeNull()},
}
export const OwnerSetupRequired: Story = {
    beforeEach() {mockStoryApiRoutes({"GET /configs/login": {...config, isBasicAuthInitialized: false}})},
    async play({canvasElement}) {await expect(within(canvasElement).queryByRole("link")).toBeNull()},
}
export const ProviderLoadErrorAndRetry: Story = {
    beforeEach() {
        const original = useClient().get
        let attempts = 0
        setMockClient({get: async <T>(uri: string, options?: AxiosLikeConfig) => {
            if (uri.includes("/configs/login") && attempts++ === 0) throw new Error("Unavailable")
            return original<T>(uri, options)
        }})
    },
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await userEvent.click(await canvas.findByRole("button", {name: "Retry"}))
        await expect(await canvas.findByRole("link", {name: "Company SSO"})).toBeVisible()
    },
}
export const ProviderLabelIsPlainText: Story = {
    beforeEach() {mockStoryApiRoutes({"GET /configs/login": {...config, ssoProviders: [{id: "company", label: "<img src=x onerror=alert(1)>"}]}})},
    async play({canvasElement}) {
        await expect(await within(canvasElement).findByRole("link", {name: "<img src=x onerror=alert(1)>"})).toBeVisible()
        await expect(canvasElement.querySelector("img[src=x]")).toBeNull()
    },
}
