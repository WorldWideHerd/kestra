import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, fn, userEvent, waitFor, within} from "storybook/test"
import {setMockClient, useClient, type AxiosLikeConfig, type AxiosLikeResponse} from "@kestra-io/kestra-sdk"
import {Me, useAuthStore} from "override/stores/auth"
import {mockResponse, mockStoryApiRoutes, type ApiRouteContext} from "../../../.storybook/apiMock"
import type {IdentityUser} from "../../utils/identity"
import ManagedSecrets from "./ManagedSecrets.vue"

const USER: IdentityUser = {id: "editor", email: "editor@test", name: "Editor", owner: false, disabled: false, role: "EDITOR", namespaces: ["company.team"], createdAt: ""}
const ROW = {namespace: "company.team", key: "TOKEN", description: "Public metadata", version: "v1", createdAt: "2026-12-01T10:00:00Z", updatedAt: "2026-12-01T10:00:00Z"}
const create = fn(), update = fn(), patch = fn(), remove = fn(), list = fn()
const body = (context: ApiRouteContext) => typeof context.body === "string" ? JSON.parse(context.body) as Record<string, unknown> : context.body

const meta: Meta<typeof ManagedSecrets> = {
    title: "Components/Secrets/ManagedSecrets",
    component: ManagedSecrets,
    args: {namespace: "company.team"},
    decorators: [(story, context) => ({
        components: {story},
        setup() {
            const user = {...USER, ...context.parameters.account}
            const auth = useAuthStore()
            auth.identity = user
            auth.user = new Me(user)
        },
        template: "<div style=\"height: 100vh\"><story /></div>",
    })],
    beforeEach() {
        for (const mock of [create, update, patch, remove, list]) mock.mockClear()
        mockStoryApiRoutes({
            "GET /secrets": (context: ApiRouteContext) => {list(context.query); return {results: [ROW], total: 1}},
            "POST /namespaces/company.team/secrets": (context: ApiRouteContext) => {create(body(context)); return ROW},
            "PUT /namespaces/company.team/secrets/TOKEN": (context: ApiRouteContext) => {update(body(context)); return ROW},
            "PATCH /namespaces/company.team/secrets/TOKEN": (context: ApiRouteContext) => {patch(body(context)); return ROW},
            "DELETE /namespaces/company.team/secrets/TOKEN": (context: ApiRouteContext) => {remove(context.query); return {}},
        })
    },
}
export default meta
type Story = StoryObj<typeof meta>

const byTest = (name: string) => document.querySelector<HTMLElement>(`[data-test="${name}"]`)!

async function dialogFor(button: "create-secret" | "edit-secret", canvasElement: HTMLElement) {
    await waitFor(() => expect(canvasElement.querySelector(`[data-test="${button}"]`)).not.toBeNull())
    await userEvent.click(byTest(button))
    return within(await within(document.body).findByRole("dialog"))
}

export const CreateSecret: Story = {
    async play({canvasElement}) {
        await dialogFor("create-secret", canvasElement)
        await expect(byTest("save-secret")).toBeDisabled()
        await userEvent.type(byTest("secret-key"), "NEW_TOKEN")
        await userEvent.type(byTest("secret-value"), "never-return-this")
        await expect(byTest("secret-value")).toHaveAttribute("type", "password")
        await userEvent.click(byTest("save-secret"))
        await waitFor(() => expect(create).toHaveBeenCalledWith({key: "NEW_TOKEN", value: "never-return-this", description: ""}))
        await waitFor(() => expect(within(document.body).queryByRole("dialog")).toBeNull())
        await expect(canvasElement.textContent).not.toContain("never-return-this")
    },
}

export const MetadataEditNeverFetchesOrSubmitsValue: Story = {
    async play({canvasElement}) {
        await dialogFor("edit-secret", canvasElement)
        await expect(document.querySelector("[data-test=\"secret-value\"]")).toBeNull()
        await userEvent.clear(byTest("secret-description"))
        await userEvent.type(byTest("secret-description"), "Changed")
        await userEvent.click(byTest("save-secret"))
        await waitFor(() => expect(patch).toHaveBeenCalledWith({description: "Changed", version: "v1"}))
        await expect(update).not.toHaveBeenCalled()
    },
}

export const ExplicitEmptyReplacement: Story = {
    async play({canvasElement}) {
        const dialog = await dialogFor("edit-secret", canvasElement)
        await userEvent.click(dialog.getByRole("switch"))
        await expect(byTest("secret-value")).toHaveValue("")
        await userEvent.click(byTest("save-secret"))
        await waitFor(() => expect(update).toHaveBeenCalledWith({description: ROW.description, version: "v1", value: ""}))
    },
}

export const ConfirmDeletionWithVersion: Story = {
    async play() {
        await waitFor(() => expect(byTest("delete-secret")).not.toBeNull())
        await userEvent.click(byTest("delete-secret"))
        await within(document.body).findByRole("dialog")
        await expect(remove).not.toHaveBeenCalled()
        await userEvent.click(byTest("confirm-delete-secret"))
        await waitFor(() => expect(remove).toHaveBeenCalled())
        await expect(remove.mock.calls[0][0].get("version")).toBe("v1")
    },
}

export const ViewerHasMetadataOnly: Story = {
    parameters: {account: {role: "VIEWER"}},
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await canvas.findByText(ROW.description)
        await expect(document.querySelector("[data-test=\"create-secret\"]")).toBeNull()
        await expect(document.querySelector("[data-test=\"edit-secret\"]")).toBeNull()
        await expect(document.querySelector("[data-test=\"delete-secret\"]")).toBeNull()
    },
}

export const DeniedNamespace: Story = {
    args: {namespace: "company.restricted"},
    async play({canvasElement}) {
        await expect(within(canvasElement).getByRole("alert")).toBeVisible()
        await expect(list).not.toHaveBeenCalled()
    },
}

export const CancelClearsTheDraft: Story = {
    async play({canvasElement}) {
        let dialog = await dialogFor("create-secret", canvasElement)
        await userEvent.type(byTest("secret-value"), "cancelled-draft")
        await userEvent.click(dialog.getByRole("button", {name: "Cancel"}))
        await waitFor(() => expect(within(document.body).queryByRole("dialog")).toBeNull())
        dialog = await dialogFor("create-secret", canvasElement)
        await expect(byTest("secret-value")).toHaveValue("")
        await expect(create).not.toHaveBeenCalled()
    },
}

export const ConflictKeepsTheDraftAndDoesNotRetryAutomatically: Story = {
    beforeEach() {
        setMockClient({put: async () => {
            update()
            const problem = {type: "https://kestra.io/problems/conflict", title: "Conflict", status: 409, detail: "The secret changed. Reload it before trying again."}
            throw Object.assign(new Error(problem.detail), {status: 409, problem})
        }})
    },
    async play({canvasElement}) {
        const dialog = await dialogFor("edit-secret", canvasElement)
        await userEvent.click(dialog.getByRole("switch"))
        await userEvent.type(byTest("secret-value"), "private-draft")
        await userEvent.click(byTest("save-secret"))
        await waitFor(() => expect(dialog.getByRole("alert")).toHaveTextContent("The secret changed. Reload it before trying again."))
        await expect(update).toHaveBeenCalledTimes(1)
        await expect(byTest("secret-value")).toHaveValue("private-draft")
        await expect(byTest("save-secret")).toBeEnabled()
    },
}

export const PendingSavePreventsDuplicateRequests: Story = {
    async play({canvasElement}) {
        let complete: (() => void) | undefined
        setMockClient({post: <T>(_uri: string, input?: unknown) => {
            create(input)
            return new Promise<AxiosLikeResponse<T>>(resolve => {complete = () => resolve(mockResponse<T>(ROW))})
        }})
        try {
            await dialogFor("create-secret", canvasElement)
            await userEvent.type(byTest("secret-key"), "NEW")
            await userEvent.dblClick(byTest("save-secret"))
            await expect(create).toHaveBeenCalledTimes(1)
            await expect(byTest("save-secret")).toBeDisabled()
            await expect(byTest("create-secret")).toBeDisabled()
        } finally { complete?.() }
    },
}

export const FailedLoadCanBeRetried: Story = {
    beforeEach() {
        const original = useClient().get
        let attempts = 0
        setMockClient({get: async <T>(uri: string, options?: AxiosLikeConfig) => {
            if (uri.includes("/secrets?") && attempts++ === 0) throw new Error("Unavailable")
            return original<T>(uri, options)
        }})
    },
    async play({canvasElement}) {
        const canvas = within(canvasElement)
        await userEvent.click(await canvas.findByRole("button", {name: /^(Retry|Try again)$/}))
        await expect(await canvas.findByText(ROW.description)).toBeVisible()
    },
}

function legalNamespaceStory(namespace: string, global = false): Story {
    return {
        args: {namespace: global ? undefined : namespace},
        parameters: {account: {namespaces: ["company"]}},
        beforeEach() {
            mockStoryApiRoutes({
                "GET /secrets": {results: [], total: 0},
                [`POST /namespaces/${namespace}/secrets`]: (context: ApiRouteContext) => {
                    create({namespace, body: body(context)})
                    return {...ROW, namespace, key: "NEW"}
                },
            })
        },
        async play({canvasElement}) {
            await dialogFor("create-secret", canvasElement)
            if (global) await userEvent.type(byTest("secret-namespace"), namespace)
            else await expect(byTest("secret-namespace")).toBeDisabled()
            await userEvent.type(byTest("secret-key"), "NEW")
            await userEvent.type(byTest("secret-value"), "private-draft")
            await expect(byTest("save-secret")).toBeEnabled()
            await userEvent.click(byTest("save-secret"))
            await waitFor(() => expect(create).toHaveBeenCalledWith({namespace, body: {key: "NEW", value: "private-draft", description: ""}}))
            await waitFor(() => expect(within(document.body).queryByRole("dialog")).toBeNull())
            await expect(canvasElement.textContent).not.toContain("private-draft")
        },
    }
}

export const CreateInAnUnderscoreSegment = legalNamespaceStory("company._internal")
export const CreateInAHyphenSegment = legalNamespaceStory("company.-ops")
export const ChooseANestedPunctuationNamespace = legalNamespaceStory("company._internal.-ops", true)
