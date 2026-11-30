import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, fn, userEvent, waitFor, within} from "storybook/test"
import {setMockClient} from "@kestra-io/kestra-sdk"
import {useAuthStore} from "override/stores/auth"
import {useMiscStore} from "override/stores/misc"
import {mockResponse, mockStoryApiRoutes, type ApiRouteContext} from "../../../.storybook/apiMock"
import ChangePasswordDialog from "../basicauth/ChangePasswordDialog.vue"

const change = fn()
const UPDATED = {id: "member", email: "member@example.com", name: "Updated member", owner: false, disabled: false, createdAt: "2026-11-30T10:00:00Z"}

const meta: Meta<typeof ChangePasswordDialog> = {
    title: "Components/Identity/ChangePassword",
    component: ChangePasswordDialog,
    args: {modelValue: true},
    decorators: [(story) => ({
        components: {story},
        setup() {
            useMiscStore().configs = Object.assign({isBasicAuthInitialized: true}, {identityEnabled: true})
            useAuthStore().identity = {...UPDATED, name: "Member"}
        },
        template: "<story />",
    })],
    beforeEach() {
        change.mockClear()
        mockStoryApiRoutes({"POST /identity/password": ({body}: ApiRouteContext) => {
            change(typeof body === "string" ? JSON.parse(body) : body)
            return UPDATED
        }})
    },
}

export default meta
type Story = StoryObj<typeof meta>

async function fillPasswords(confirm = "ChangedPassword2") {
    const dialog = within(await within(document.body).findByRole("dialog"))
    await userEvent.type(dialog.getByLabelText("Current password"), "MemberPassword1")
    await userEvent.type(dialog.getByLabelText("New password"), "ChangedPassword2")
    await userEvent.type(dialog.getByLabelText("Confirm password"), confirm)
    return dialog
}

export const ChangesOwnPasswordWithoutAUsername: Story = {
    async play() {
        const dialog = await fillPasswords()
        await expect(dialog.queryByRole("textbox")).toBeNull()
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(change).toHaveBeenCalledWith({currentPassword: "MemberPassword1", password: "ChangedPassword2"}))
        await waitFor(() => expect(useAuthStore().identity?.name).toBe("Updated member"))
    },
}

export const MismatchedConfirmationCannotBeSubmitted: Story = {
    async play() {
        const dialog = await fillPasswords("DifferentPassword3")
        await expect(dialog.getByRole("button", {name: "Save"})).toBeDisabled()
        await expect(change).not.toHaveBeenCalled()
    },
}

export const IncorrectCurrentPasswordCanBeCorrected: Story = {
    beforeEach() {
        let attempts = 0
        setMockClient({post: async <T>(_uri: string, body?: unknown) => {
            change(body)
            if (attempts++ === 0) {
                const problem = {type: "https://kestra.io/problems/forbidden", title: "Forbidden", status: 403, detail: "The current password is incorrect."}
                throw Object.assign(new Error(problem.detail), {status: 403, problem})
            }
            return mockResponse<T>(UPDATED)
        }})
    },
    async play() {
        const dialog = await fillPasswords()
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(dialog.getByRole("alert")).toHaveTextContent("The current password is incorrect."))
        await expect(useAuthStore().identity?.name).toBe("Member")
        await userEvent.clear(dialog.getByLabelText("Current password"))
        await userEvent.type(dialog.getByLabelText("Current password"), "CorrectPassword1")
        await userEvent.click(dialog.getByRole("button", {name: "Save"}))
        await waitFor(() => expect(change).toHaveBeenLastCalledWith({currentPassword: "CorrectPassword1", password: "ChangedPassword2"}))
        await waitFor(() => expect(useAuthStore().identity?.name).toBe("Updated member"))
    },
}
