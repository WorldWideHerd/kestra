import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, fn, userEvent, waitFor, within} from "storybook/test"
import {vi} from "vitest"
import {useAuthStore} from "override/stores/auth"
import {setMockClient, type AxiosLikeResponse} from "@kestra-io/kestra-sdk"
import {mockResponse, mockStoryApiRoutes, type ApiRouteContext} from "../../../.storybook/apiMock"
import type {IdentityUser} from "../../utils/identity"
import type {ServiceAccount, ApiTokenMetadata} from "./serviceAccounts"
import ServiceAccounts from "./ServiceAccounts.vue"

const ADMIN: IdentityUser = {id: "admin", email: "admin@example.com", name: "Admin", owner: false, disabled: false, createdAt: "", role: "ADMIN", namespaces: ["*"]}
const ACCOUNT: ServiceAccount = {id: "sa_ci", name: "Build pipeline", description: "CI", role: "EDITOR", namespaces: ["company.team"], disabled: false, version: "v1", createdAt: "", updatedAt: ""}
const TOKEN: ApiTokenMetadata = {id: "token1", accountId: ACCOUNT.id, name: "Deployment pipeline credential", namespaces: ["company.team._internal.automation"], scopes: ["READ"], createdAt: "", expiresAt: "2099-12-06T10:00:00Z"}
const CREDENTIAL = "kestra_sa_" + "a".repeat(43)
const create = fn(), update = fn(), issue = fn(), rotate = fn(), remove = fn(), list = fn()
const body = (value: unknown) => typeof value === "string" ? JSON.parse(value) as unknown : value
const byTest = (value: string) => {
    const element = document.querySelector<HTMLElement>(`[data-test="${value}"]`)
    if (!element) throw new Error(`Missing ${value}`)
    return element.matches("input,textarea,button") ? element : element.querySelector<HTMLElement>("input,textarea,button") ?? element
}
const meta: Meta<typeof ServiceAccounts> = {
    title: "Components/Identity/ServiceAccounts",
    component: ServiceAccounts,
    decorators: [(story, context) => ({
        components: {story},
        setup() {useAuthStore().identity = context.parameters.account ?? ADMIN},
        template: "<div style=\"height:100vh\"><story /></div>",
    })],
    beforeEach() {
        for (const mock of [create, update, issue, rotate, remove, list]) mock.mockClear()
        mockStoryApiRoutes({
            "GET /identity/service-accounts": () => {list(); return {results: [ACCOUNT], total: 1}},
            "POST /identity/service-accounts": ({body: value}: ApiRouteContext) => {create(body(value)); return ACCOUNT},
            "PUT /identity/service-accounts/sa_ci": ({body: value}: ApiRouteContext) => {update(body(value)); return {...ACCOUNT, version: "v2"}},
            "DELETE /identity/service-accounts/sa_ci": ({query}: ApiRouteContext) => {remove(query.get("version")); return {}},
            "GET /identity/service-accounts/sa_ci/api-tokens": {results: [TOKEN], total: 1},
            "POST /identity/service-accounts/sa_ci/api-tokens": ({body: value}: ApiRouteContext) => {issue(body(value)); return {metadata: TOKEN, token: CREDENTIAL}},
            "POST /identity/service-accounts/sa_ci/api-tokens/token1/rotate": ({body: value}: ApiRouteContext) => {rotate(body(value)); return {metadata: TOKEN, token: CREDENTIAL}},
            "DELETE /identity/service-accounts/sa_ci/api-tokens/token1": () => {remove("token1"); return {}},
        })
    },
}
export default meta
type Story = StoryObj<typeof meta>

async function click(test: string) {await waitFor(() => expect(document.querySelector(`[data-test="${test}"]`)).not.toBeNull()); await userEvent.click(byTest(test))}
async function openTokens() {await click("manage-api-tokens"); await within(document.body).findByText(TOKEN.name)}

function pagedAccounts(count: number) {
    let accounts = Array.from({length: count}, (_, index) => ({...ACCOUNT, id: `paged_${index + 1}`, name: `Pipeline ${index + 1}`}))
    mockStoryApiRoutes({
        "GET /identity/service-accounts": ({query}: ApiRouteContext) => {
            const page = Number(query.get("page")), size = Number(query.get("size"))
            list({page, size})
            return {results: accounts.slice((page - 1) * size, page * size), total: accounts.length}
        },
        ...Object.fromEntries(accounts.map(account => [`DELETE /identity/service-accounts/${account.id}`, () => {
            remove(account.id)
            accounts = accounts.filter(value => value.id !== account.id)
            return {}
        }])),
    })
}

async function secondPage(size = 25) {
    const surface = within(document.body)
    await surface.findByRole("cell", {name: "Pipeline 1"})
    if (size !== 25) {
        await userEvent.click(surface.getByRole("combobox"))
        await userEvent.keyboard("{ArrowDown}")
        await userEvent.click(await surface.findByRole("option", {name: `${size} per page`}))
        await waitFor(() => expect(list).toHaveBeenLastCalledWith({page: 1, size}))
    }
    await userEvent.click(surface.getByRole("button", {name: /next page/i}))
    await surface.findByRole("cell", {name: `Pipeline ${size + 1}`})
}

async function deletePipeline(name: string) {
    const row = within(document.body).getByRole("row", {name: new RegExp(name + "\\s")})
    await userEvent.click(within(row).getByRole("button", {name: "Delete"}))
    await click("confirm-service-delete")
}

function restoreClockAfterStory() {
    return () => vi.useRealTimers()
}

function advanceTokenClock(time: string | number) {
    vi.useFakeTimers({toFake: ["Date"]})
    vi.setSystemTime(new Date(time))
}

const tokenRow = (name: string) => within(document.body).getByRole("row", {name: new RegExp(name)})
const tokenRotation = (row: HTMLElement) => row.querySelector<HTMLButtonElement>("[data-test=\"rotate-api-token\"]")!

export const CreateScopedAccount: Story = {
    async play() {
        await click("create-service-account")
        await expect(byTest("save-service-account")).toBeDisabled()
        await userEvent.type(byTest("service-account-name"), "Read CI")
        await userEvent.type(byTest("service-account-namespaces"), "company.team._internal, company.team.-ops")
        await click("save-service-account")
        await waitFor(() => expect(create).toHaveBeenCalledWith({name: "Read CI", description: "", role: "VIEWER", namespaces: ["company.team._internal", "company.team.-ops"]}))
    },
}

export const EditUsesCurrentVersionAndWarnsAboutRevocation: Story = {
    async play() {
        await click("edit-service-account")
        await waitFor(() => expect(within(document.body).getByText("Saving changes invalidates all existing tokens.")).toBeVisible())
        await userEvent.clear(byTest("service-account-name"))
        await userEvent.type(byTest("service-account-name"), "Renamed CI")
        await click("save-service-account")
        await waitFor(() => expect(update).toHaveBeenCalledWith(expect.objectContaining({name: "Renamed CI", version: "v1", disabled: false, namespaces: ["company.team"]})))
    },
}

export const IssueCredentialOnceAndClearItAfterClosing: Story = {
    async play() {
        await openTokens(); await click("create-api-token")
        await expect(byTest("save-api-token")).toBeDisabled()
        await userEvent.type(byTest("api-token-name"), "Deploy CI")
        await userEvent.clear(byTest("api-token-namespaces"))
        await userEvent.type(byTest("api-token-namespaces"), "other")
        await expect(byTest("save-api-token")).toBeDisabled()
        await userEvent.clear(byTest("api-token-namespaces"))
        await userEvent.type(byTest("api-token-namespaces"), "company.team._internal")
        await click("save-api-token")
        await waitFor(() => expect(issue).toHaveBeenCalledWith(expect.objectContaining({name: "Deploy CI", scopes: ["READ"], namespaces: ["company.team._internal"]})))
        await waitFor(() => expect(byTest("issued-api-token")).toHaveValue(CREDENTIAL))
        await expect(byTest("issued-api-token")).toHaveAttribute("type", "password")
        await expect(document.body).not.toHaveTextContent(CREDENTIAL)
        const dialog = within(await within(document.body).findByRole("dialog", {name: "API Token"}))
        await userEvent.click(dialog.getByRole("button", {name: /^Close$/}))
        await waitFor(() => expect(document.querySelector("[data-test=\"issued-api-token\"]")).toBeNull())
        await click("create-api-token")
        await expect(byTest("api-token-name")).toHaveValue("")
        await expect(document.querySelector("[data-test=\"issued-api-token\"]")).toBeNull()
    },
}

export const RotateExistingCredential: Story = {
    async play() {
        await openTokens(); await click("rotate-api-token"); await click("save-api-token")
        await waitFor(() => expect(rotate).toHaveBeenCalledWith(expect.objectContaining({name: TOKEN.name, scopes: ["READ"], namespaces: TOKEN.namespaces})))
        await waitFor(() => expect(byTest("issued-api-token")).toHaveValue(CREDENTIAL))
    },
}

export const RevokeRequiresConfirmation: Story = {
    async play() {
        await openTokens(); await click("revoke-api-token")
        await expect(remove).not.toHaveBeenCalled()
        await click("confirm-service-delete")
        await waitFor(() => expect(remove).toHaveBeenCalledWith("token1"))
    },
}

export const ManagementActionsFitInDrawer: Story = {
    async play() {
        await openTokens()
        await waitFor(() => {
            const element = byTest("revoke-api-token")
            const button = element.getBoundingClientRect()
            const drawer = element.closest("[role=\"dialog\"]")!.getBoundingClientRect()
            expect(button.right).toBeLessThanOrEqual(window.innerWidth)
            expect(button.right).toBeLessThanOrEqual(drawer.right)
            expect(button.width).toBeGreaterThan(0)
        })
    },
}

export const DeleteAccountUsesCurrentVersion: Story = {
    async play() {
        await click("delete-service-account")
        await expect(remove).not.toHaveBeenCalled()
        await click("confirm-service-delete")
        await waitFor(() => expect(remove).toHaveBeenCalledWith("v1"))
    },
}

export const ViewerCannotManageCredentials: Story = {
    parameters: {account: {...ADMIN, role: "VIEWER"}},
    async play({canvasElement}) {
        await expect(await within(canvasElement).findByRole("alert")).toBeVisible()
        await expect(document.querySelector("[data-test=\"create-service-account\"]")).toBeNull()
        await expect(list).not.toHaveBeenCalled()
    },
}

export const ConcurrentEditShowsConflictAndKeepsDraft: Story = {
    beforeEach() {
        setMockClient({put: async () => {
            update()
            const problem = {type: "https://kestra.io/problems/conflict", title: "Conflict", status: 409, detail: "The account changed. Reload it before trying again."}
            throw Object.assign(new Error(problem.detail), {status: 409, problem})
        }})
    },
    async play() {
        await click("edit-service-account")
        await userEvent.clear(byTest("service-account-name")); await userEvent.type(byTest("service-account-name"), "Draft CI")
        await click("save-service-account")
        await expect(await within(document.body).findByText("The account changed. Reload it before trying again.")).toBeVisible()
        await expect(byTest("service-account-name")).toHaveValue("Draft CI")
        await expect(byTest("save-service-account")).toBeEnabled()
    },
}

export const PendingIssuancePreventsDuplicateTokens: Story = {
    async play() {
        let complete: (() => void) | undefined
        setMockClient({post: <T>(_uri: string, value?: unknown) => {
            issue(value)
            return new Promise<AxiosLikeResponse<T>>(resolve => {complete = () => resolve(mockResponse<T>({metadata: TOKEN, token: CREDENTIAL}))})
        }})
        try {
            await openTokens(); await click("create-api-token")
            await userEvent.type(byTest("api-token-name"), "Pending CI")
            await userEvent.dblClick(byTest("save-api-token"))
            await expect(issue).toHaveBeenCalledTimes(1)
            await expect(byTest("save-api-token")).toBeDisabled()
        } finally {complete?.()}
    },
}

export const DeletingLastPageRowKeepsRemainingAccountsReachable: Story = {
    beforeEach() {pagedAccounts(11)},
    async play() {
        await secondPage(10)
        await deletePipeline("Pipeline 11")
        await waitFor(() => expect(list).toHaveBeenLastCalledWith({page: 1, size: 10}))
        await expect(await within(document.body).findByRole("cell", {name: "Pipeline 1"})).toBeVisible()
        await expect(within(document.body).getByRole("cell", {name: "Pipeline 10"})).toBeVisible()
        await expect(within(document.body).queryByRole("cell", {name: "Pipeline 11"})).toBeNull()
        await expect(within(document.body).queryByRole("button", {name: /next page/i})).toBeNull()
    },
}

export const DeletingFromLaterPagePreservesPageSize: Story = {
    beforeEach() {pagedAccounts(27)},
    async play() {
        await secondPage()
        await deletePipeline("Pipeline 26")
        await waitFor(() => expect(list).toHaveBeenLastCalledWith({page: 1, size: 25}))
        await expect(await within(document.body).findByRole("cell", {name: "Pipeline 25"})).toBeVisible()
        await userEvent.click(within(document.body).getByRole("button", {name: /next page/i}))
        await expect(await within(document.body).findByRole("cell", {name: "Pipeline 27"})).toBeVisible()
        await expect(within(document.body).queryByRole("cell", {name: "Pipeline 26"})).toBeNull()
    },
}

export const DeletingTheOnlyAccountReloadsTheEmptyFirstPage: Story = {
    beforeEach() {pagedAccounts(1)},
    async play() {
        await within(document.body).findByRole("cell", {name: "Pipeline 1"})
        const calls = list.mock.calls.length
        await deletePipeline("Pipeline 1")
        await waitFor(() => expect(list).toHaveBeenCalledTimes(calls + 1))
        await expect(list).toHaveBeenLastCalledWith({page: 1, size: 25})
        await waitFor(() => expect(within(document.body).queryByRole("cell", {name: "Pipeline 1"})).toBeNull())
        await waitFor(() => expect(byTest("create-service-account")).toBeEnabled())
    },
}

export const FailedDeletionPreservesTheCurrentPage: Story = {
    beforeEach() {
        pagedAccounts(11)
        setMockClient({delete: async () => {
            const problem = {type: "https://kestra.io/problems/conflict", title: "Conflict", status: 409, detail: "The account changed. Reload it before trying again."}
            throw Object.assign(new Error(problem.detail), {status: 409, problem})
        }})
    },
    async play() {
        await secondPage(10)
        const calls = list.mock.calls.length
        await deletePipeline("Pipeline 11")
        await waitFor(() => expect(within(document.body).getByText("The account changed. Reload it before trying again.")).toBeVisible())
        await expect(list).toHaveBeenCalledTimes(calls)
        await expect(list).toHaveBeenLastCalledWith({page: 2, size: 10})
        await expect(within(document.body).getByRole("cell", {name: "Pipeline 11"})).toBeVisible()
    },
}

export const ExpirationUpdatesStatusAndActionsWithoutReloading: Story = {
    beforeEach() {
        const cleanup = restoreClockAfterStory()
        mockStoryApiRoutes({"GET /identity/service-accounts/sa_ci/api-tokens": () => {
            list("tokens")
            return {results: [
                TOKEN,
                {...TOKEN, id: "later", name: "Later credential", expiresAt: "2100-12-06T10:00:00Z"},
                {...TOKEN, id: "revoked", name: "Revoked credential", revokedAt: "2026-12-05T10:00:00Z"},
            ], total: 3}
        }})
        return cleanup
    },
    async play() {
        await openTokens()
        const expiring = tokenRow(TOKEN.name), later = tokenRow("Later credential"), revoked = tokenRow("Revoked credential")
        await expect(tokenRotation(expiring)).toBeEnabled()
        await expect(tokenRotation(later)).toBeEnabled()
        await expect(tokenRotation(revoked)).toBeDisabled()
        await expect(within(expiring).getByText("Enabled", {exact: true})).toBeVisible()
        const calls = list.mock.calls.length
        advanceTokenClock(TOKEN.expiresAt)
        await waitFor(() => expect(tokenRotation(expiring)).toBeDisabled(), {timeout: 3000})
        await expect(within(expiring).getByText("Disabled", {exact: true})).toBeVisible()
        await expect(tokenRotation(later)).toBeEnabled()
        await expect(tokenRotation(revoked)).toBeDisabled()
        await expect(expiring.querySelector("[data-test=\"revoke-api-token\"]")).toBeEnabled()
        await expect(list).toHaveBeenCalledTimes(calls)
    },
}

export const ReopeningDrawerUsesTheCurrentExpirationTime: Story = {
    beforeEach: restoreClockAfterStory,
    async play() {
        await openTokens()
        await expect(tokenRotation(tokenRow(TOKEN.name))).toBeEnabled()
        const drawer = within(document.body).getByRole("dialog", {name: ACCOUNT.name})
        await userEvent.click(within(drawer).getByRole("button", {name: /close/i}))
        await waitFor(() => expect(within(document.body).queryByRole("dialog", {name: ACCOUNT.name})).toBeNull())
        advanceTokenClock(Date.parse(TOKEN.expiresAt) + 3600_000)
        await openTokens()
        await expect(tokenRotation(tokenRow(TOKEN.name))).toBeDisabled()
        await expect(within(tokenRow(TOKEN.name)).getByText("Disabled", {exact: true})).toBeVisible()
    },
}

export const OpenTokenFormRevalidatesItsLifetimeAsTimePasses: Story = {
    beforeEach: restoreClockAfterStory,
    async play() {
        await openTokens(); await click("rotate-api-token")
        await expect(byTest("save-api-token")).toBeEnabled()
        advanceTokenClock(Date.now() + 30 * 86_400_000 - 59_000)
        await waitFor(() => expect(byTest("save-api-token")).toBeDisabled(), {timeout: 3000})
        await expect(issue).not.toHaveBeenCalled()
        await expect(rotate).not.toHaveBeenCalled()
    },
}
