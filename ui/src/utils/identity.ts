import {useClient} from "@kestra-io/kestra-sdk"
import {apiUrlWithoutTenants} from "override/utils/route"

export interface IdentityUser {
    id: string;
    email: string;
    name: string;
    owner: boolean;
    disabled: boolean;
    createdAt: string;
    role?: IdentityRole;
    namespaces?: string[];
}

export type IdentityRole = "ADMIN" | "EDITOR" | "VIEWER"

export function identityAdministrator(identity?: IdentityUser): boolean {
    return identity?.disabled !== true && (identity?.owner === true || identity?.role === "ADMIN")
}

export function identityEnabled(configuration: unknown): boolean {
    return typeof configuration === "object" && configuration !== null &&
        "identityEnabled" in configuration && configuration.identityEnabled === true
}

export const identityUrl = () => `${apiUrlWithoutTenants()}/identity`

export function auditEnabled(configuration: unknown): boolean {
    return identityEnabled(configuration) && "auditEnabled" in (configuration as object) &&
        (configuration as {auditEnabled?: boolean}).auditEnabled === true
}

export async function currentIdentity(): Promise<IdentityUser> {
    return (await useClient().get<IdentityUser>(`${identityUrl()}/me`)).data
}

export async function changeIdentityPassword(currentPassword: string, password: string): Promise<IdentityUser> {
    return (await useClient().post<IdentityUser>(`${identityUrl()}/password`, {currentPassword, password})).data
}
