import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {nextTick} from "vue"
import {expect, userEvent, waitFor, within} from "storybook/test"
import {setMockClient, useClient, type AxiosLikeConfig, type AxiosLikeResponse} from "@kestra-io/kestra-sdk"
import {useAuthStore} from "override/stores/auth"
import {useMiscStore} from "override/stores/misc"
import {mockResponse, mockStoryApiRoutes} from "../../../.storybook/apiMock"
import Users from "./Users.vue"
import IdentityProviders from "./IdentityProviders.vue"

type Surface = "users" | "providers"
type Race = "rows" | "old-error" | "old-empty" | "new-empty" | "new-error" | "size"
type Pending = {succeed: (payload: unknown) => Promise<void>; fail: () => Promise<void>}

const OWNER = {id: "owner", email: "owner@example.com", name: "Owner", owner: true, disabled: false, role: "ADMIN" as const, namespaces: ["*"], createdAt: "2026-12-01T00:00:00Z"}
const providers = [1, 2, 3].map(page => ({id: `provider-${page}`, label: `Provider ${page}`}))
const rows = (surface: Surface, page: number, size = 25) => ({
    results: surface === "users"
        ? [{...OWNER, id: `user-${page}`, email: `member-page-${page}-size-${size}@example.com`, owner: false, role: "VIEWER", namespaces: []}]
        : [{id: `binding-${page}`, providerId: `provider-${page}`, createdAt: OWNER.createdAt}],
    total: 76,
})
const rowName = (surface: Surface, page: number, size = 25) => surface === "users" ? `member-page-${page}-size-${size}@example.com` : `Provider ${page}`

const meta = {
    title: "Components/Identity/PaginationRaces",
    component: Users,
    render: (_args, {parameters}) => ({
        components: {Users, IdentityProviders},
        setup() {
            const surface = parameters.surface as Surface
            useAuthStore().identity = surface === "users" ? OWNER : {...OWNER, owner: false, role: "VIEWER"}
            const misc = useMiscStore()
            misc.configs = Object.assign({}, misc.configs, {identityEnabled: true, oidcEnabled: true})
            return {surface}
        },
        template: "<div style=\"height: 100vh\"><Users v-if=\"surface === 'users'\" /><IdentityProviders v-else /></div>",
    }),
    beforeEach() {
        mockStoryApiRoutes({
            "GET /identity/users": rows("users", 1),
            "GET /identity/oidc/identities": rows("providers", 1),
            "GET /configs/login": {isBasicAuthInitialized: true, ssoProviders: providers},
        })
    },
} satisfies Meta<typeof Users>
export default meta
type Story = StoryObj<typeof meta>

function raceStory(surface: Surface, race: Race): Story {
    return {
        parameters: {surface},
        async play({canvasElement}) {
            const canvas = within(canvasElement)
            await canvas.findByRole("cell", {name: rowName(surface, 1)})
            const original = useClient().get
            const pending = new Map<string, Pending>()
            const endpoint = surface === "users" ? "/identity/users?" : "/identity/oidc/identities?"
            let retry = false
            setMockClient({get: <T>(uri: string, options?: AxiosLikeConfig) => {
                if (!uri.includes(endpoint)) return original<T>(uri, options)
                const query = new URL(uri, "https://kestra.example").searchParams
                const page = Number(query.get("page"))
                const size = Number(query.get("size"))
                if (retry) return Promise.resolve(mockResponse<T>(rows(surface, page, size)))
                let succeed!: (value: AxiosLikeResponse<T>) => void
                let fail!: (reason: Error) => void
                const response = new Promise<AxiosLikeResponse<T>>((resolve, reject) => {succeed = resolve; fail = reject})
                pending.set(`${page}:${size}`, {
                    succeed: async payload => {succeed(mockResponse<T>(payload)); await response.catch(() => {}); await nextTick()},
                    fail: async () => {fail(new Error("Superseded request failed")); await response.catch(() => {}); await nextTick()},
                })
                return response
            }})
            try {
                await userEvent.click(canvas.getByRole("button", {name: /next page/i}))
                await waitFor(() => expect(pending.has("2:25")).toBe(true))
                const old = pending.get("2:25")!
                if (race === "size") {
                    const selectors = canvas.getAllByRole("combobox")
                    await userEvent.click(selectors[selectors.length - 1])
                    await userEvent.click(await within(document.body).findByRole("option", {name: "50 per page"}))
                    await waitFor(() => expect(pending.has("1:50")).toBe(true))
                    await pending.get("1:50")!.succeed(rows(surface, 1, 50))
                    await canvas.findByRole("cell", {name: rowName(surface, 1, 50)})
                    await old.succeed(rows(surface, 2))
                    await new Promise<void>(resolve => requestAnimationFrame(() => resolve()))
                    await expect(canvas.getByRole("cell", {name: rowName(surface, 1, 50)})).toBeVisible()
                    await expect(canvas.queryByRole("cell", {name: rowName(surface, 2)})).toBeNull()
                    return
                }
                await userEvent.click(canvas.getByRole("button", {name: /next page/i}))
                await waitFor(() => expect(pending.has("3:25")).toBe(true))
                const latest = pending.get("3:25")!
                if (race === "new-error") await latest.fail()
                else await latest.succeed(race === "new-empty" ? {results: [], total: 0} : rows(surface, 3))
                if (race === "new-error") await canvas.findByRole("button", {name: /^(Retry|Try again)$/})
                else if (race === "new-empty") await canvas.findByText("There are no results to be shown.")
                else await canvas.findByRole("cell", {name: rowName(surface, 3)})
                if (race === "old-error") await old.fail()
                else await old.succeed(race === "old-empty" ? {results: [], total: 0} : rows(surface, 2))
                await new Promise<void>(resolve => requestAnimationFrame(() => resolve()))

                if (race === "new-error") {
                    const button = await canvas.findByRole("button", {name: /^(Retry|Try again)$/})
                    retry = true
                    await userEvent.click(button)
                    await expect(await canvas.findByRole("cell", {name: rowName(surface, 3)})).toBeVisible()
                } else if (race === "new-empty") {
                    await expect(await canvas.findByText("There are no results to be shown.")).toBeVisible()
                } else {
                    await expect(canvas.getByRole("cell", {name: rowName(surface, 3)})).toBeVisible()
                    await expect(canvas.queryByRole("button", {name: /^(Retry|Try again)$/})).toBeNull()
                    await expect(canvas.getByRole("button", {name: /previous page/i})).toBeEnabled()
                }
                await expect(canvas.queryByRole("cell", {name: rowName(surface, 2)})).toBeNull()
            } finally {
                for (const request of pending.values()) await request.succeed({results: [], total: 0})
            }
        },
    }
}

export const UsersKeepTheLatestPage = raceStory("users", "rows")
export const UsersIgnoreStaleFailures = raceStory("users", "old-error")
export const UsersIgnoreStaleEmptyPages = raceStory("users", "old-empty")
export const UsersKeepTheLatestEmptyPage = raceStory("users", "new-empty")
export const UsersKeepTheLatestFailureAndRetry = raceStory("users", "new-error")
export const UsersKeepTheLatestPageSize = raceStory("users", "size")
export const ProvidersKeepTheLatestPage = raceStory("providers", "rows")
export const ProvidersIgnoreStaleFailures = raceStory("providers", "old-error")
export const ProvidersIgnoreStaleEmptyPages = raceStory("providers", "old-empty")
export const ProvidersKeepTheLatestEmptyPage = raceStory("providers", "new-empty")
export const ProvidersKeepTheLatestFailureAndRetry = raceStory("providers", "new-error")
export const ProvidersKeepTheLatestPageSize = raceStory("providers", "size")
