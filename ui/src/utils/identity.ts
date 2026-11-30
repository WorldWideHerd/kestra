import {useClient} from "@kestra-io/kestra-sdk"
import {apiUrlWithoutTenants} from "override/utils/route"

export interface IdentityUser {
    id: string;
    email: string;
    name: string;
    owner: boolean;
    disabled: boolean;
    createdAt: string;
}

export function identityEnabled(configuration: unknown): boolean {
    return typeof configuration === "object" && configuration !== null &&
        "identityEnabled" in configuration && configuration.identityEnabled === true
}

export const identityUrl = () => `${apiUrlWithoutTenants()}/identity`

export async function currentIdentity(): Promise<IdentityUser> {
    return (await useClient().get<IdentityUser>(`${identityUrl()}/me`)).data
}

export async function changeIdentityPassword(currentPassword: string, password: string): Promise<IdentityUser> {
    return (await useClient().post<IdentityUser>(`${identityUrl()}/password`, {currentPassword, password})).data
}
