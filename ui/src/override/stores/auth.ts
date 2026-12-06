import {defineStore} from "pinia"
import {currentIdentity, identityAdministrator, type IdentityUser} from "../../utils/identity"

export class Me {
    constructor(private identity?: IdentityUser) {}

    get instanceOwner() {
        return this.identity?.owner ?? false
    }

    private actions(permission: string): string[] {
        if (!this.identity || identityAdministrator(this.identity)) return ["*"]
        if (this.identity.disabled) return []
        const read = ["VIEW", "LIST", "EXPORT", "FOLLOW", "ACCESS_LOGS", "ACCESS_OUTPUTS", "ACCESS_FILES"]
        if (permission === "DASHBOARD") return read
        if (!["FLOW", "EXECUTION", "TRIGGER", "NAMESPACE", "KVSTORE", "SECRET"].includes(permission)) return []
        if (this.identity.role !== "EDITOR") return read
        if (permission === "NAMESPACE") return [...read, "MANAGE_FILES"]
        const imports = permission === "FLOW" && this.identity.namespaces?.includes("*") ? ["IMPORT"] : []
        return [...read, ...imports, "CREATE", "UPDATE", "DELETE", "EXECUTE", "RESTART", "KILL", "REPLAY", "PAUSE", "RESUME", "REVIEW",
            "UNQUEUE", "FORCE_RUN", "CHANGE_LABELS", "DISABLE", "ENABLE", "VALIDATE", "UNLOCK", "BACKFILL"]
    }

    hasAny(permission: string, namespace?: string) {
        return this.hasAnyAction(permission, "VIEW", namespace)
    }

    hasAnyAction(permission: string, action: string, namespace?: string) {
        return namespace === undefined ? this.hasAnyActionOnAnyNamespace(permission, action) : this.isAllowed(permission, action, namespace)
    }

    isAllowed(permission: string, action: string, namespace?: string) {
        if (!this.identity || identityAdministrator(this.identity)) return true
        if (!this.actions(permission).includes(action)) return false
        const grants = this.identity.namespaces ?? []
        return grants.includes("*") || namespace !== undefined && grants.some(grant => namespace === grant || namespace.startsWith(`${grant}.`))
    }

    isAllowedGlobal(permission: string, action: string) {
        return this.isAllowed(permission, action, "*")
    }

    hasAnyActionOnAnyNamespace(permission: string, action: string) {
        if (!this.identity || identityAdministrator(this.identity)) return true
        return this.actions(permission).includes(action) && (this.identity.namespaces?.length ?? 0) > 0
    }

    hasAnyRole() {
        return !this.identity || identityAdministrator(this.identity) || !this.identity.disabled && (this.identity.namespaces?.length ?? 0) > 0
    }

    getNamespacesForAction(permission: string, action: string): string[] {
        if (!this.identity) return []
        if (identityAdministrator(this.identity)) return ["*"]
        return this.actions(permission).includes(action) ? [...this.identity.namespaces ?? []] : []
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
            this.user = new Me(this.identity)
        },
        logout(){
            this.identity = undefined
            this.user = new Me()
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
