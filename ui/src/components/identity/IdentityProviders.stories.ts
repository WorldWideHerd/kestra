import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, fn, userEvent, waitFor, within} from "storybook/test"
import {useAuthStore} from "override/stores/auth"
import {useMiscStore} from "override/stores/misc"
import {useRouter} from "vue-router"
import {setMockClient, useClient, type AxiosLikeConfig, type AxiosLikeResponse} from "@kestra-io/kestra-sdk"
import {mockResponse, mockStoryApiRoutes, type ApiRouteContext} from "../../../.storybook/apiMock"
import type {IdentityUser} from "../../utils/identity"
import IdentityProviders from "./IdentityProviders.vue"

const MEMBER: IdentityUser = {id: "member", email: "member@example.com", name: "Member", owner: false, disabled: false, role: "VIEWER", namespaces: ["company.team"], createdAt: "2026-12-01T00:00:00Z"}
const PROVIDERS = [{id: "company", label: "Company SSO"}, {id: "partner", label: "Partner SSO"}]
const BINDING = {id: "binding-1", providerId: "company", createdAt: "2026-12-01T10:00:00Z"}
const REDIRECT = "https://idp.example/authorize?state=opaque&code_challenge=pkce"
const link = fn()
const unlink = fn()
const queries = fn()

const meta: Meta<typeof IdentityProviders> = {
    title: "Components/Identity/IdentityProviders",
    component: IdentityProviders,
    decorators: [(story, context) => ({
        components: {story},
        setup() {
            useAuthStore().identity = {...MEMBER, ...context.parameters.account}
            const misc = useMiscStore()
            misc.configs = Object.assign({}, misc.configs, {identityEnabled: true, oidcEnabled: context.parameters.enabled !== false})
            useRouter().replace({path: "/account/identity", query: context.parameters.query ?? {}})
        },
        template: "<div style=\"height: 100vh\"><story /></div>",
    })],
    beforeEach() {
        link.mockClear()
        unlink.mockClear()
        queries.mockClear()
        mockStoryApiRoutes({
            "GET /configs/login": {isBasicAuthInitialized: true, ssoProviders: PROVIDERS},
            "GET /identity/oidc/identities": ({query}: ApiRouteContext) => {queries(Object.fromEntries(query)); return {results: [BINDING], total: 1}},
            "POST /identity/oidc/company/link": ({body}: ApiRouteContext) => {link(typeof body === "string" ? JSON.parse(body) : body); return {redirectUrl: REDIRECT}},
            "POST /identity/oidc/identities/binding-1/unlink": ({body}: ApiRouteContext) => {unlink(typeof body === "string" ? JSON.parse(body) : body); return MEMBER},
        })
    },
}
export default meta
type Story = StoryObj<typeof meta>

async function fillLink(canvasElement: HTMLElement) {
    const canvas = within(canvasElement)
    const select = await canvas.findByLabelText("OAuth Provider", {selector: "input"})
    select.focus()
    await userEvent.keyboard("{ArrowDown}")
    await userEvent.click(await within(document.body).findByRole("option", {name: "Company SSO"}))
    await userEvent.type(canvas.getByLabelText("Current password"), "MemberPassword1")
    return canvas
}

async function openUnlink(canvasElement: HTMLElement) {
    await userEvent.click(await within(canvasElement).findByRole("button", {name: "Delete"}))
    return within(await within(document.body).findByRole("dialog"))
}

export const Bindings: Story = {
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(await canvas.findByRole("cell", {name: "Company SSO"})).toBeVisible()
        await expect(canvas.getByRole("button", {name: "Next"})).toBeDisabled()
        await expect(queries).toHaveBeenLastCalledWith({page: "1", size: "25"})
    },
}

export const ExplicitPasswordProofBeforeProviderNavigation: Story = {
    async play({canvasElement}) {
        const canvas = await fillLink(canvasElement)
        await userEvent.click(canvas.getByRole("button", {name: "Next"}))
        await expect(await canvas.findByRole("link", {name: "Login"})).toHaveAttribute("href", REDIRECT)
        await expect(canvas.getByLabelText("Current password")).toHaveValue("")
        await expect(link).toHaveBeenCalledWith({currentPassword: "MemberPassword1", from: "/account/identity"})
        await expect(link).toHaveBeenCalledTimes(1)
    },
}

export const FailedLinkCanBeRetried: Story = {
    beforeEach() {
        let attempts = 0
        setMockClient({post: async <T>(_uri: string, body?: unknown) => {
            link(body)
            if (attempts++ === 0) throw Object.assign(new Error("Password rejected"), {status: 403, problem: {type: "https://kestra.io/problems/forbidden", title: "Forbidden", status: 403, detail: "The current password is incorrect."}})
            return mockResponse<T>({redirectUrl: REDIRECT})
        }})
    },
    async play({canvasElement}) {
        const canvas = await fillLink(canvasElement)
        await userEvent.click(canvas.getByRole("button", {name: "Next"}))
        await expect(await canvas.findByText("The current password is incorrect.")).toBeVisible()
        await expect(canvas.queryByRole("link", {name: "Login"})).toBeNull()
        await userEvent.click(canvas.getByRole("button", {name: "Next"}))
        await expect(await canvas.findByRole("link", {name: "Login"})).toHaveAttribute("href", REDIRECT)
        await expect(link).toHaveBeenCalledTimes(2)
    },
}

export const ProviderChangeDiscardsThePreviousAuthorizationLink: Story = {
    async play({canvasElement}) {
        const canvas = await fillLink(canvasElement)
        await userEvent.click(canvas.getByRole("button", {name: "Next"}))
        await canvas.findByRole("link", {name: "Login"})
        canvas.getByLabelText("OAuth Provider", {selector: "input"}).focus()
        await userEvent.keyboard("{ArrowDown}")
        await userEvent.click(await within(document.body).findByRole("option", {name: "Partner SSO"}))
        await expect(canvas.queryByRole("link", {name: "Login"})).toBeNull()
        await expect(canvas.getByRole("button", {name: "Next"})).toBeDisabled()
        await expect(link).toHaveBeenCalledTimes(1)
    },
}

export const PendingLinkPreventsDuplicateRequests: Story = {
    async play({canvasElement}) {
        let complete: (() => void) | undefined
        setMockClient({post: <T>(_uri: string, body?: unknown) => {
            link(body)
            return new Promise<AxiosLikeResponse<T>>(resolve => {complete = () => resolve(mockResponse<T>({redirectUrl: REDIRECT}))})
        }})
        try {
            const canvas = await fillLink(canvasElement)
            await userEvent.dblClick(canvas.getByRole("button", {name: "Next"}))
            await waitFor(() => expect(link).toHaveBeenCalledTimes(1))
            await expect(canvas.getByRole("button", {name: "Next"})).toBeDisabled()
            await expect(canvas.getByLabelText("Current password")).toBeDisabled()
            complete!()
            await expect(await canvas.findByRole("link", {name: "Login"})).toBeVisible()
        } finally {complete?.()}
    },
}

export const UnsafeRedirectIsNeverRendered: Story = {
    beforeEach() {mockStoryApiRoutes({"POST /identity/oidc/company/link": {redirectUrl: "javascript:alert(1)"}})},
    async play({canvasElement}) {
        const canvas = await fillLink(canvasElement)
        await userEvent.click(canvas.getByRole("button", {name: "Next"}))
        await waitFor(() => expect(canvas.queryByRole("link", {name: "Login"})).toBeNull())
        await waitFor(() => expect(canvas.getAllByRole("alert").length).toBeGreaterThan(1))
        await expect(canvas.getByRole("button", {name: "Next"})).toBeEnabled()
    },
}

export const UnlinkRequiresPasswordAndRefreshesSession: Story = {
    async play({canvasElement}) {
        const dialog = await openUnlink(canvasElement)
        await expect(dialog.getByRole("button", {name: "Delete"})).toBeDisabled()
        await userEvent.type(dialog.getByLabelText("Current password"), "MemberPassword1")
        await userEvent.click(dialog.getByRole("button", {name: "Delete"}))
        await waitFor(() => expect(unlink).toHaveBeenCalledWith({currentPassword: "MemberPassword1"}))
        await waitFor(() => expect(within(document.body).queryByRole("dialog")).toBeNull())
        await expect(useAuthStore().identity).toEqual(MEMBER)
        await waitFor(() => expect(queries).toHaveBeenCalledTimes(2))
    },
}

export const FailedUnlinkKeepsDialogOpenForRetry: Story = {
    beforeEach() {
        let attempts = 0
        setMockClient({post: async <T>(_uri: string, body?: unknown) => {
            unlink(body)
            if (attempts++ === 0) throw Object.assign(new Error("Conflict"), {problem: {type: "https://kestra.io/problems/conflict", title: "Conflict", status: 409, detail: "Reload the account before trying again."}})
            return mockResponse<T>(MEMBER)
        }})
    },
    async play({canvasElement}) {
        const dialog = await openUnlink(canvasElement)
        await userEvent.type(dialog.getByLabelText("Current password"), "MemberPassword1")
        await userEvent.click(dialog.getByRole("button", {name: "Delete"}))
        await expect(await dialog.findByText("Reload the account before trying again.")).toBeVisible()
        await expect(dialog.getByLabelText("Current password")).toHaveValue("MemberPassword1")
        await userEvent.click(dialog.getByRole("button", {name: "Delete"}))
        await waitFor(() => expect(within(document.body).queryByRole("dialog")).toBeNull())
        await expect(unlink).toHaveBeenCalledTimes(2)
    },
}

export const PendingUnlinkPreventsDuplicateRequests: Story = {
    async play({canvasElement}) {
        let complete: (() => void) | undefined
        setMockClient({post: <T>(_uri: string, body?: unknown) => {
            unlink(body)
            return new Promise<AxiosLikeResponse<T>>(resolve => {complete = () => resolve(mockResponse<T>(MEMBER))})
        }})
        try {
            const dialog = await openUnlink(canvasElement)
            await userEvent.type(dialog.getByLabelText("Current password"), "MemberPassword1")
            await userEvent.dblClick(dialog.getByRole("button", {name: "Delete"}))
            await waitFor(() => expect(unlink).toHaveBeenCalledTimes(1))
            await expect(dialog.getByRole("button", {name: "Delete"})).toBeDisabled()
            complete!()
            await waitFor(() => expect(within(document.body).queryByRole("dialog")).toBeNull())
        } finally {complete?.()}
    },
}

export const Empty: Story = {
    beforeEach() {mockStoryApiRoutes({"GET /identity/oidc/identities": {results: [], total: 0}})},
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(await canvas.findByText("There are no results to be shown.")).toBeVisible()
        await expect(canvas.getByRole("button", {name: "Next"})).toBeDisabled()
    },
}

export const LoadFailureAndRetry: Story = {
    beforeEach() {
        const original = useClient().get
        let attempts = 0
        setMockClient({get: async <T>(uri: string, options?: AxiosLikeConfig) => {
            if (uri.includes("/oidc/identities") && attempts++ === 0) throw new Error("Unavailable")
            return original<T>(uri, options)
        }})
    },
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await userEvent.click(await canvas.findByRole("button", {name: "Retry"}))
        await expect(await canvas.findByRole("cell", {name: "Company SSO"})).toBeVisible()
    },
}

export const Pagination: Story = {
    beforeEach() {
        mockStoryApiRoutes({"GET /identity/oidc/identities": ({query}: ApiRouteContext) => {
            queries(Object.fromEntries(query))
            return {results: [{...BINDING, id: `binding-${query.get("page")}`, providerId: query.get("page") === "2" ? "partner" : "company"}], total: 26}
        }})
    },
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await canvas.findByRole("cell", {name: "Company SSO"})
        await userEvent.click(canvas.getByRole("button", {name: /next page/i}))
        await expect(await canvas.findByRole("cell", {name: "Partner SSO"})).toBeVisible()
        await expect(queries).toHaveBeenLastCalledWith({page: "2", size: "25"})
    },
}

export const ProtectedOwner: Story = {
    parameters: {account: {owner: true, role: "ADMIN"}},
    async play({canvasElement}) {
        await expect(within(canvasElement).getByRole("alert")).toBeVisible()
        await expect(queries).not.toHaveBeenCalled()
        await expect(within(canvasElement).queryByRole("button", {name: "Next"})).toBeNull()
    },
}
export const DisabledAccount: Story = {...ProtectedOwner, parameters: {account: {disabled: true}}}
export const SsoDisabled: Story = {...ProtectedOwner, parameters: {enabled: false}}
export const Editor: Story = {...Bindings, parameters: {account: {role: "EDITOR"}}}
export const Administrator: Story = {...Bindings, parameters: {account: {role: "ADMIN"}}}
export const FailedCallback: Story = {
    parameters: {query: {sso: "failed"}},
    async play({canvasElement}) {await expect(await within(canvasElement).findByText("Could not sign in. Check your connection and try again.")).toBeVisible()},
}
export const LinkedCallback: Story = {
    parameters: {query: {sso: "linked"}},
    async play({canvasElement}) {await expect(await within(canvasElement).findByText("Successfully saved")).toBeVisible()},
}
export const UntrustedLabelsRenderAsText: Story = {
    beforeEach() {mockStoryApiRoutes({"GET /configs/login": {ssoProviders: [{id: "company", label: "<img src=x onerror=alert(1)>"}]}})},
    async play({canvasElement}) {
        await expect(await within(canvasElement).findByRole("cell", {name: "<img src=x onerror=alert(1)>"})).toBeVisible()
        await expect(canvasElement.querySelector("img[src=x]")).toBeNull()
    },
}
