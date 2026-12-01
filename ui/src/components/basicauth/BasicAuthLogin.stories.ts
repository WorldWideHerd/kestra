import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, within} from "storybook/test"
import {useRouter} from "vue-router"
import {mockStoryApiRoutes} from "../../../.storybook/apiMock"
import BasicAuthLogin from "./BasicAuthLogin.vue"

const meta: Meta<typeof BasicAuthLogin> = {
    title: "Components/Identity/Login",
    component: BasicAuthLogin,
    decorators: [(story, context) => ({
        components: {story},
        setup() {useRouter().replace({path: "/login", query: context.parameters.query ?? {}})},
        template: "<div style=\"min-height:100vh; display:grid; place-items:center\"><story /></div>",
    })],
    beforeEach() {
        mockStoryApiRoutes({"GET /configs/login": {isBasicAuthInitialized: true, ssoProviders: [{id: "company", label: "Company SSO"}]}})
    },
}
export default meta
type Story = StoryObj<typeof meta>

export const LocalPasswordAndSso: Story = {
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(await canvas.findByRole("link", {name: "Company SSO"})).toBeVisible()
        await expect(canvas.getByPlaceholderText("Email")).toHaveValue("")
        await expect(canvas.getByPlaceholderText("Password")).toHaveValue("")
        await expect(canvas.getByRole("button", {name: "Login"})).toBeVisible()
    },
}
export const CallbackFailureKeepsRecoveryAvailable: Story = {
    parameters: {query: {sso: "failed", error_description: "PrivateProviderDescription1"}},
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(await canvas.findByText("Could not sign in. Check your connection and try again.")).toBeVisible()
        await expect(canvas.getByRole("button", {name: "Login"})).toBeVisible()
        await expect(await canvas.findByRole("link", {name: "Company SSO"})).toBeVisible()
        await expect(canvasElement.textContent).not.toContain("PrivateProviderDescription1")
    },
}
export const PasswordOnlyWhenOidcIsDisabled: Story = {
    beforeEach() {mockStoryApiRoutes({"GET /configs/login": {isBasicAuthInitialized: true}})},
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(canvas.getByRole("button", {name: "Login"})).toBeVisible()
        await expect(canvas.queryByRole("link", {name: "Company SSO"})).toBeNull()
    },
}
