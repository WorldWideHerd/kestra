import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {nextTick} from "vue"
import {expect, userEvent, waitFor, within} from "storybook/test"
import {setMockClient, useClient, type AxiosLikeConfig, type AxiosLikeResponse} from "@kestra-io/kestra-sdk"
import {Me, useAuthStore} from "override/stores/auth"
import {mockResponse, mockStoryApiRoutes} from "../../../.storybook/apiMock"
import ManagedSecrets from "./ManagedSecrets.vue"

type Race = "rows" | "old-error" | "old-empty" | "new-empty" | "new-error"
type Pending = {succeed: (payload: unknown) => Promise<void>; fail: () => Promise<void>}
const rows = (page: number) => ({results: [{key: `TOKEN_${page}`, namespace: "company.team", version: `v${page}`, createdAt: "", updatedAt: ""}], total: 75})
const meta = {
    title: "Components/Secrets/ManagedSecretsRaces",
    component: ManagedSecrets,
    decorators: [(story) => ({
        components: {story},
        setup() {
            const user = {id: "viewer", email: "viewer@test", name: "Viewer", owner: false, disabled: false, role: "VIEWER" as const, namespaces: ["company.team"], createdAt: ""}
            useAuthStore().identity = user
            useAuthStore().user = new Me(user)
        },
        template: "<div style=\"height: 100vh\"><story /></div>",
    })],
    beforeEach() { mockStoryApiRoutes({"GET /secrets": rows(1)}) },
} satisfies Meta<typeof ManagedSecrets>
export default meta
type Story = StoryObj<typeof meta>

function raceStory(race: Race): Story {
    return {async play({canvasElement}) {
        const canvas = within(canvasElement)
        await canvas.findByRole("cell", {name: "TOKEN_1"})
        const original = useClient().get
        const pending = new Map<number, Pending>()
        let retry = false
        setMockClient({get: <T>(uri: string, options?: AxiosLikeConfig) => {
            if (!uri.includes("/secrets?")) return original<T>(uri, options)
            const page = Number(new URL(uri, "https://kestra.example").searchParams.get("page"))
            if (retry) return Promise.resolve(mockResponse<T>(rows(page)))
            let succeed!: (value: AxiosLikeResponse<T>) => void
            let fail!: (reason: Error) => void
            const response = new Promise<AxiosLikeResponse<T>>((resolve, reject) => {succeed = resolve; fail = reject})
            pending.set(page, {
                succeed: async payload => {succeed(mockResponse<T>(payload)); await response.catch(() => {}); await nextTick()},
                fail: async () => {fail(new Error("Old request failed")); await response.catch(() => {}); await nextTick()},
            })
            return response
        }})
        try {
            await userEvent.click(canvas.getByRole("button", {name: /next page/i}))
            await waitFor(() => expect(pending.has(2)).toBe(true))
            await userEvent.click(canvas.getByRole("button", {name: /next page/i}))
            await waitFor(() => expect(pending.has(3)).toBe(true))
            if (race === "new-error") await pending.get(3)!.fail()
            else await pending.get(3)!.succeed(race === "new-empty" ? {results: [], total: 0} : rows(3))
            if (race === "new-error") await canvas.findByRole("button", {name: /^(Retry|Try again)$/})
            else if (race === "new-empty") await canvas.findByText("There are no results to be shown.")
            else await canvas.findByRole("cell", {name: "TOKEN_3"})
            if (race === "old-error") await pending.get(2)!.fail()
            else await pending.get(2)!.succeed(race === "old-empty" ? {results: [], total: 0} : rows(2))
            await new Promise<void>(resolve => requestAnimationFrame(() => resolve()))
            if (race === "new-error") {
                retry = true
                await userEvent.click(await canvas.findByRole("button", {name: /^(Retry|Try again)$/}))
                await expect(await canvas.findByRole("cell", {name: "TOKEN_3"})).toBeVisible()
            } else if (race === "new-empty") await expect(canvas.getByText("There are no results to be shown.")).toBeVisible()
            else await expect(canvas.getByRole("cell", {name: "TOKEN_3"})).toBeVisible()
            await expect(canvas.queryByRole("cell", {name: "TOKEN_2"})).toBeNull()
        } finally { for (const request of pending.values()) await request.succeed({results: [], total: 0}) }
    }}
}

export const LatestPageWins = raceStory("rows")
export const IgnoreStaleFailures = raceStory("old-error")
export const IgnoreStaleEmptyPages = raceStory("old-empty")
export const KeepTheLatestEmptyPage = raceStory("new-empty")
export const KeepTheLatestFailureAndRetry = raceStory("new-error")
