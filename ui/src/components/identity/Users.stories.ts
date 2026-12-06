import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, fn, userEvent, waitFor, within} from "storybook/test"
import {useRouter} from "vue-router"
import routes from "../../routes/routes"
import {useAuthStore} from "override/stores/auth"
import {setMockClient, useClient, type AxiosLikeConfig, type AxiosLikeResponse} from "@kestra-io/kestra-sdk"
import {mockResponse, mockStoryApiRoutes, type ApiRouteContext} from "../../../.storybook/apiMock"
import type {IdentityUser} from "../../utils/identity"
import Users from "./Users.vue"

const OWNER: IdentityUser = {id: "local-owner", email: "owner@example.com", name: "Owner", owner: true, disabled: false, createdAt: "2026-11-30T10:00:00Z", role: "ADMIN", namespaces: ["*"]}
const MEMBER: IdentityUser = {...OWNER, id: "member", email: "member@example.com", name: "Member", owner: false, role: "VIEWER", namespaces: ["company.team"]}
const create = fn()
const update = fn()

const meta: Meta<typeof Users> = {
    title: "Components/Identity/Users",
    component: Users,
    decorators: [(story, context) => ({
        components: {story},
        setup() {
            const router = useRouter()
            const target = routes.find(route => route.name === "identity/service-accounts")!
            if (!router.hasRoute(target.name!)) router.addRoute(target)
            useAuthStore().identity = context.parameters.account ?? (context.parameters.owner === false ? MEMBER : OWNER)
        },
        template: "<div style=\"height: 100vh\"><story /></div>",
    })],
    beforeEach() {
        create.mockClear()
        update.mockClear()
        mockStoryApiRoutes({
            "GET /identity/users": {results: [OWNER, MEMBER], total: 2},
            "POST /identity/users": ({body}: ApiRouteContext) => {create(typeof body === "string" ? JSON.parse(body) : body); return MEMBER},
            "PUT /identity/users/member": ({body}: ApiRouteContext) => {update(typeof body === "string" ? JSON.parse(body) : body); return MEMBER},
        })
    },
}

export default meta
type Story = StoryObj<typeof meta>

export const Accounts: Story = {}

export const ServiceAccountManagementNavigation: Story = {
    async play() {
        await waitFor(() => expect(document.querySelector("[data-test=\"service-accounts-link\"]")).not.toBeNull())
        const link = document.querySelector<HTMLElement>("[data-test=\"service-accounts-link\"]")!
        await expect(link.tagName).toBe("A")
        await expect(link).toHaveAttribute("href", expect.stringMatching(/\/identity\/service-accounts$/))
    },
}

export const CreateAccount: Story = {
    async play() {
        await userEvent.click(await within(document.body).findByRole("button", {name: "Create"}))
        const dialog = within(await within(document.body).findByRole("dialog"))
        await expect(dialog.getByRole("button", {name: "Save"})).toBeDisabled()
        await userEvent.type(dialog.getByLabelText("Email"), "new@example.com")
        await userEvent.type(dialog.getByLabelText("Name"), "New member")
        await userEvent.type(dialog.getByLabelText("Password"), "MemberPassword1")
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(create).toHaveBeenCalledWith({email: "new@example.com", name: "New member", password: "MemberPassword1", role: "VIEWER", namespaces: []}))
    },
}

export const DisableAccount: Story = {
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        const edit = await canvas.findAllByRole("button", {name: "Edit"})
        await expect(edit).toHaveLength(1)
        await userEvent.click(edit[0])
        const dialog = within(await within(document.body).findByRole("dialog"))
        await userEvent.click(dialog.getByRole("switch"))
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(update).toHaveBeenCalledWith({name: "Member", disabled: true, role: "VIEWER", namespaces: ["company.team"]}))
    },
}

export const RegularAccount: Story = {
    parameters: {owner: false},
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(within(document.body).queryByRole("button", {name: "Create"})).toBeNull()
        await expect(canvas.queryByRole("button", {name: "Edit"})).toBeNull()
        await expect(canvas.getByRole("alert")).toBeVisible()
    },
}

async function openCreate() {
    await userEvent.click(await within(document.body).findByRole("button", {name: "Create"}))
    return within(await within(document.body).findByRole("dialog"))
}

async function fillAccount(dialog: ReturnType<typeof within>, password = "MemberPassword1") {
    await userEvent.type(dialog.getByLabelText("Email"), "new@example.com")
    await userEvent.type(dialog.getByLabelText("Name"), "New member")
    await userEvent.type(dialog.getByLabelText("Password"), password)
}

export const WeakPasswordBlocksSubmission: Story = {
    async play() {
        const dialog = await openCreate()
        await fillAccount(dialog, "weak")
        await expect(dialog.getByRole("button", {name: "Save"})).toBeDisabled()
        await expect(create).not.toHaveBeenCalled()
        await userEvent.clear(dialog.getByLabelText("Password"))
        await userEvent.type(dialog.getByLabelText("Password"), "StrongPassword1")
        await expect(dialog.getByRole("button", {name: "Save"})).toBeEnabled()
    },
}

export const ResetPassword: Story = {
    async play({canvasElement}) {
        await userEvent.click(await within(canvasElement).findByRole("button", {name: "Edit"}))
        const dialog = within(await within(document.body).findByRole("dialog"))
        await expect(dialog.getByLabelText("Email")).toBeDisabled()
        await userEvent.type(dialog.getByLabelText("Password"), "ResetPassword2")
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(update).toHaveBeenCalledWith({name: "Member", disabled: false, password: "ResetPassword2", role: "VIEWER", namespaces: ["company.team"]}))
    },
}

export const CancelDiscardsCredentials: Story = {
    async play() {
        const dialog = await openCreate()
        await fillAccount(dialog)
        await userEvent.click(dialog.getByRole("button", {name: "Cancel"}))
        await expect(create).not.toHaveBeenCalled()
        const reopened = await openCreate()
        await expect(reopened.getByLabelText("Email")).toHaveValue("")
        await expect(reopened.getByLabelText("Password")).toHaveValue("")
        await expect(reopened.getByRole("button", {name: "Save"})).toBeDisabled()
    },
}

export const FailedSaveKeepsInputAndAllowsRetry: Story = {
    beforeEach() {
        let attempts = 0
        setMockClient({post: async <T>(_uri: string, body?: unknown) => {
            create(body)
            if (attempts++ === 0) {
                const problem = {type: "https://kestra.io/problems/conflict", title: "Conflict", status: 409, detail: "An account with that email already exists."}
                throw Object.assign(new Error(problem.detail), {status: 409, problem})
            }
            return mockResponse<T>(MEMBER)
        }})
    },
    async play() {
        const dialog = await openCreate()
        await fillAccount(dialog)
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(dialog.getByRole("alert")).toHaveTextContent("An account with that email already exists."))
        await expect(dialog.getByLabelText("Email")).toHaveValue("new@example.com")
        await expect(dialog.getByRole("button", {name: "Save"})).toBeEnabled()
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(create).toHaveBeenCalledTimes(2))
    },
}

export const PendingSavePreventsDuplicateRequests: Story = {
    async play() {
        let complete: (() => void) | undefined
        setMockClient({post: <T>(_uri: string, body?: unknown) => {
            create(body)
            return new Promise<AxiosLikeResponse<T>>(resolve => {complete = () => resolve(mockResponse<T>(MEMBER))})
        }})
        try {
            const dialog = await openCreate()
            await fillAccount(dialog)
            await userEvent.dblClick(dialog.getByRole("button", {name: "Save"}))
            await expect(create).toHaveBeenCalledTimes(1)
            await expect(dialog.getByRole("button", {name: "Save"})).toBeDisabled()
        } finally {
            complete?.()
        }
    },
}

export const FailedLoadCanBeRetried: Story = {
    beforeEach() {
        const originalGet = useClient().get
        let attempts = 0
        setMockClient({get: async <T>(uri: string, options?: AxiosLikeConfig) => {
            if (uri.includes("/identity/users") && attempts++ === 0) {
                throw new Error("The server is temporarily unavailable.")
            }
            return originalGet<T>(uri, options)
        }})
    },
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await userEvent.click(await canvas.findByRole("button", {name: "Try again"}))
        await expect(await canvas.findByText("member@example.com")).toBeVisible()
    },
}

export const PaginationLoadsTheRequestedPage: Story = {
    beforeEach() {
        mockStoryApiRoutes({"GET /identity/users": ({query}: ApiRouteContext) => {
            const page = Number(query.get("page"))
            const rows = Array.from({length: 26}, (_, index) => ({...MEMBER, id: `member-${index}`, email: `member${index}@example.com`}))
            return {results: rows.slice((page - 1) * 25, page * 25), total: rows.length}
        }})
    },
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await expect(await canvas.findByText("member0@example.com")).toBeVisible()
        await userEvent.click(canvas.getByRole("button", {name: /next page/i}))
        await expect(await canvas.findByText("member25@example.com")).toBeVisible()
        await expect(canvas.queryByText("member0@example.com")).toBeNull()
    },
}

export const AssignEditorNamespaces: Story = {
    async play() {
        const dialog = await openCreate()
        await fillAccount(dialog)
        await userEvent.click(dialog.getByRole("combobox"))
        await userEvent.click(await within(document.body).findByRole("option", {name: "Editor"}))
        await userEvent.type(dialog.getByLabelText("Namespaces"), "company.team\ncompany.other,company.team")
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(create).toHaveBeenCalledWith({email: "new@example.com", name: "New member", password: "MemberPassword1",
            role: "EDITOR", namespaces: ["company.team", "company.other"]}))
    },
}

export const InvalidNamespaceBlocksSubmission: Story = {
    async play() {
        const dialog = await openCreate()
        await fillAccount(dialog)
        await userEvent.type(dialog.getByLabelText("Namespaces"), "company.*")
        await expect(dialog.getByRole("button", {name: "Save"})).toBeDisabled()
        await expect(create).not.toHaveBeenCalled()
        await userEvent.clear(dialog.getByLabelText("Namespaces"))
        await userEvent.type(dialog.getByLabelText("Namespaces"), "company.team")
        await expect(dialog.getByRole("button", {name: "Save"})).toBeEnabled()
    },
}

export const OwnerAssignsAdministrator: Story = {
    async play() {
        const dialog = await openCreate()
        await fillAccount(dialog)
        await userEvent.click(dialog.getByRole("combobox"))
        await userEvent.click(await within(document.body).findByRole("option", {name: "Admin"}))
        await expect(dialog.queryByLabelText("Namespaces")).toBeNull()
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(create).toHaveBeenCalledWith({email: "new@example.com", name: "New member", password: "MemberPassword1",
            role: "ADMIN", namespaces: ["*"]}))
    },
}

export const AdministratorCannotAssignAdministrator: Story = {
    parameters: {account: {...MEMBER, role: "ADMIN", namespaces: ["*"]}},
    async play() {
        const dialog = await openCreate()
        await userEvent.click(dialog.getByRole("combobox"))
        const body = within(document.body)
        await waitFor(() => expect(body.getByRole("option", {name: "Editor"})).toBeVisible())
        await expect(body.queryByRole("option", {name: "Admin"})).toBeNull()
    },
}
