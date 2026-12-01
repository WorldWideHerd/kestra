import type {Meta, StoryObj} from "@storybook/vue3-vite"
import {expect, userEvent, waitFor, within} from "storybook/test"
import Auth from "./Auth.vue"
import {useMiscStore} from "../../stores/misc"
import {useAuthStore} from "../../stores/auth"
import type {IdentityUser} from "../../../utils/identity"

const meta: Meta<typeof Auth> = {
    title: "override/auth/Auth",
    component: Auth,
}
export default meta
type Story = StoryObj<typeof Auth>

function render(isBasicAuthManagedByConfig: boolean): Story["render"] {
    return () => ({
        setup() {
            const miscStore = useMiscStore()
            miscStore.configs = {...miscStore.configs, isBasicAuthManagedByConfig}
            return () => (
                <div style={{width: "240px", padding: "24px"}}>
                    <Auth />
                </div>
            )
        },
    })
}

async function openMenu(canvasElement: HTMLElement) {
    await userEvent.click(within(canvasElement).getByRole("button", {name: /kestra/i}))
    await waitFor(() => expect(within(document.body).getByText("Logout")).toBeVisible())
}

/** Credentials set up from the UI can be changed from the menu. */
export const ManagedFromUI: Story = {
    render: render(false),
    async play({canvasElement}) {
        await openMenu(canvasElement)
        await expect(document.querySelector("[data-test=change-password-menu-item]")).toBeInTheDocument()
    },
}

/** Credentials set in the configuration file cannot be changed from the UI. */
export const ManagedByConfig: Story = {
    render: render(true),
    async play({canvasElement}) {
        await openMenu(canvasElement)
        await expect(document.querySelector("[data-test=change-password-menu-item]")).not.toBeInTheDocument()
    },
}

function identityMenu(account: Partial<IdentityUser> = {}, enabled = true): Story["render"] {
    return () => ({
        setup() {
            const misc = useMiscStore()
            misc.configs = Object.assign({}, misc.configs, {identityEnabled: true, oidcEnabled: enabled})
            useAuthStore().identity = {id: "member", email: "member@example.com", name: "Member", owner: false, disabled: false, role: "VIEWER", createdAt: "2026-12-01T00:00:00Z", ...account}
            return () => <Auth />
        },
    })
}

export const ViewerSsoMenu: Story = {
    render: identityMenu(),
    async play({canvasElement}) {
        await openMenu(canvasElement)
        await expect(document.querySelector("[data-test=sso-menu-item]")).toBeVisible()
        await expect(document.querySelector("[data-test=identity-menu-item]")).not.toBeInTheDocument()
    },
}
export const EditorSsoMenu: Story = {...ViewerSsoMenu, render: identityMenu({role: "EDITOR"})}
export const AdministratorSsoMenu: Story = {
    render: identityMenu({role: "ADMIN"}),
    async play({canvasElement}) {
        await openMenu(canvasElement)
        await expect(document.querySelector("[data-test=sso-menu-item]")).toBeVisible()
        await expect(document.querySelector("[data-test=identity-menu-item]")).toBeVisible()
    },
}
export const OwnerKeepsLocalRecovery: Story = {
    render: identityMenu({owner: true, role: "ADMIN"}),
    async play({canvasElement}) {
        await openMenu(canvasElement)
        await expect(document.querySelector("[data-test=sso-menu-item]")).not.toBeInTheDocument()
        await expect(document.querySelector("[data-test=change-password-menu-item]")).toBeVisible()
    },
}
export const DisabledAccountHasNoSsoMenu: Story = {...OwnerKeepsLocalRecovery, render: identityMenu({disabled: true})}
export const SsoDisabledHasNoSsoMenu: Story = {...OwnerKeepsLocalRecovery, render: identityMenu({}, false)}
