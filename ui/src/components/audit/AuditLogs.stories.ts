import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, fn, userEvent, waitFor, within} from "storybook/test"
import {useAuthStore} from "override/stores/auth"
import {setMockClient, useClient, type AxiosLikeConfig} from "@kestra-io/kestra-sdk"
import {mockStoryApiRoutes, type ApiRouteContext} from "../../../.storybook/apiMock"
import type {AuditEvent} from "./audit"
import AuditLogs from "./AuditLogs.vue"

const event: AuditEvent = {id: "audit-1", timestamp: "2026-12-01T10:00:00Z", tenantId: "main", category: "ACCOUNT", action: "UPDATE", resource: "ACCOUNT",
                          resourceId: "subject-account", userId: "administrator-1", namespace: "company.team", outcome: "SUCCESS", status: 200, requestId: "request-1",
                          accountChange: {before: {role: "VIEWER", namespaces: ["old"], disabled: false}, after: {role: "EDITOR", namespaces: ["company.team"], disabled: true}, passwordChanged: true}}
const queries = fn()

const meta: Meta<typeof AuditLogs> = {
    title: "Components/Identity/AuditLogs",
    component: AuditLogs,
    decorators: [(story, context) => ({
        components: {story},
        setup() {
            useAuthStore().identity = {id: "administrator-1", email: "admin@example.com", name: "Admin", owner: false, disabled: context.parameters.disabled ?? false,
                                       role: context.parameters.role ?? "ADMIN", createdAt: "2026-12-01T10:00:00Z"}
        },
        template: "<div style=\"height: 100vh\"><story /></div>",
    })],
    beforeEach() {
        queries.mockClear()
        mockStoryApiRoutes({"GET /auditlogs/search": ({query}: ApiRouteContext) => {
            queries(Object.fromEntries(query))
            return {results: [event], total: 1}
        }})
    },
}

export default meta
type Story = StoryObj<typeof meta>

export const Events: Story = {
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(await canvas.findByText("subject-account")).toBeVisible()
        await expect(canvas.getByText("administrator-1")).toBeVisible()
        await expect(canvas.getByText("SUCCESS")).toBeVisible()
    },
}

export const SearchAndClear: Story = {
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await canvas.findByText("subject-account")
        const actor = canvas.getByLabelText("User")
        const namespace = canvas.getByLabelText("Namespace")
        const id = canvas.getByLabelText("Id")
        await userEvent.type(actor, "member&private")
        await userEvent.type(namespace, "company.team")
        await userEvent.type(id, "a/b?c")
        await expect(queries).toHaveBeenCalledTimes(1)
        await userEvent.click(canvas.getByRole("button", {name: "Search"}))
        await waitFor(() => expect(queries).toHaveBeenLastCalledWith({page: "1", size: "25", userId: "member&private", namespace: "company.team", resourceId: "a/b?c"}))
        await userEvent.click(canvas.getByRole("button", {name: "Reset filters"}))
        await waitFor(() => expect(queries).toHaveBeenLastCalledWith({page: "1", size: "25"}))
        await expect(actor).toHaveValue("")
    },
}

export const FilterOutcomes: Story = {
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await canvas.findByText("subject-account")
        const select = canvasElement.querySelector<HTMLInputElement>("[data-test=\"audit-outcome\"] input")!
        await userEvent.click(select)
        await userEvent.keyboard("{ArrowDown}")
        await userEvent.click(await within(document.body).findByRole("option", {name: "DENIED"}))
        await userEvent.click(canvas.getByRole("button", {name: "Search"}))
        await waitFor(() => expect(queries).toHaveBeenLastCalledWith({page: "1", size: "25", outcome: "DENIED"}))
    },
}

export const PaginationAndFilterReset: Story = {
    beforeEach() {
        mockStoryApiRoutes({"GET /auditlogs/search": ({query}: ApiRouteContext) => {
            queries(Object.fromEntries(query))
            const page = Number(query.get("page"))
            const rows = Array.from({length: 26}, (_, index) => ({...event, id: `audit-${index}`, resourceId: `resource-${index}`}))
            return {results: rows.slice((page - 1) * 25, page * 25), total: 26}
        }})
    },
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await canvas.findByText("resource-0")
        await userEvent.click(canvas.getByRole("button", {name: /next page/i}))
        await expect(await canvas.findByText("resource-25")).toBeVisible()
        await userEvent.click(canvas.getByRole("button", {name: "Search"}))
        await expect(await canvas.findByText("resource-0")).toBeVisible()
        await expect(queries).toHaveBeenLastCalledWith({page: "1", size: "25"})
    },
}

export const Empty: Story = {
    beforeEach() {mockStoryApiRoutes({"GET /auditlogs/search": {results: [], total: 0}})},
    async play({canvasElement}) {
        await expect(await within(canvasElement).findByText("There are no results to be shown.")).toBeVisible()
    },
}

export const LoadFailureAndRetry: Story = {
    beforeEach() {
        const original = useClient().get
        let attempts = 0
        setMockClient({get: async <T>(uri: string, options?: AxiosLikeConfig) => {
            if (uri.includes("/auditlogs/search") && attempts++ === 0) throw new Error("Unavailable")
            return original<T>(uri, options)
        }})
    },
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await userEvent.click(await canvas.findByRole("button", {name: "Retry"}))
        await expect(await canvas.findByText("subject-account")).toBeVisible()
        await expect(canvas.queryByRole("alert")).toBeNull()
    },
}

export const ViewerCannotRead: Story = {
    parameters: {role: "VIEWER"},
    async play({canvasElement}) {
        await expect(within(canvasElement).getByRole("alert")).toBeVisible()
        await expect(queries).not.toHaveBeenCalled()
    },
}

export const EditorCannotRead: Story = {...ViewerCannotRead, parameters: {role: "EDITOR"}}
export const DisabledAdminCannotRead: Story = {...ViewerCannotRead, parameters: {disabled: true}}

export const UntrustedIdentifiersRenderAsText: Story = {
    beforeEach() {mockStoryApiRoutes({"GET /auditlogs/search": {results: [{...event, resourceId: "<img src=x onerror=\"window.__auditXss=1\">"}], total: 1}})},
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(await canvas.findByText("<img src=x onerror=\"window.__auditXss=1\">")).toBeVisible()
        await expect(canvasElement.querySelector("img[src=\"x\"]")).toBeNull()
    },
}
