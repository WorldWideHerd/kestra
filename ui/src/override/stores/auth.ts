import {defineStore} from "pinia"
import {currentIdentity, type IdentityUser} from "../../utils/identity"

export class Me {
    instanceOwner = false

    hasAny(_permission: string, _namespace?: string) {
        return true
    }


    hasAnyAction(_permission: string, _action: string, _namespace?: string) {
        return true
    }


    isAllowed(_permission: string, _action: string, _namespace?: string) {
        return true
    }


    isAllowedGlobal(_permission: string, _action: string) {
        return true
    }


    hasAnyActionOnAnyNamespace(_permission: string, _action: string) {
        return true
    }

    hasAnyRole() {
        return true
    }

    getNamespacesForAction(_permission: string, _action: string): string[] {
        return []
    }
}

export interface AuthMethods {
    mailsEnabled?: boolean;
    passwordless?: boolean;
    loginPassword?: boolean;
    oauths?: string[];
}

export const useAuthStore = defineStore("auth", {
    state: () => ({
        user: new Me() as Me | undefined,
        isLogged: true,
        auths: undefined as AuthMethods | undefined,
        identity: undefined as IdentityUser | undefined,
    }),
    actions: {
        async loadIdentity(enabled: boolean) {
            this.identity = enabled ? await currentIdentity() : undefined
        },
        logout(){
            this.identity = undefined
            return Promise.resolve(true)
        },
        correction(){
            return Promise.resolve(true)
        },
        loadAuths(): Promise<AuthMethods | undefined> {
            return Promise.resolve(undefined)
        },
    },
})
