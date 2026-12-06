export interface ManagedSecretMetadata {
    key: string;
    namespace: string;
    description?: string;
    version: string;
    createdAt: string;
    updatedAt: string;
}

export const emptySecretForm = (namespace = "") => ({namespace, key: "", description: "", value: "", replaceValue: false})
export type SecretForm = ReturnType<typeof emptySecretForm>

export function managedSecretsEnabled(config: unknown): boolean {
    return typeof config === "object" && config !== null && "managedSecretsEnabled" in config && config.managedSecretsEnabled === true
}

export function validSecretForm(form: SecretForm, editing: boolean): boolean {
    const namespace = /^[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9_-]+)*$/.exec(form.namespace)?.[0]
    return form.namespace.length <= 150 && namespace === form.namespace &&
        form.key.length <= 256 && /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/.test(form.key) && form.description.length <= 2048 &&
        (editing && !form.replaceValue || new TextEncoder().encode(form.value).length <= 65_536 && !/[\uD800-\uDFFF]/u.test(form.value))
}

export function secretSearchParams(namespace: string, query: string, page: number, size: number): URLSearchParams {
    const params = new URLSearchParams({page: String(page), size: String(size)})
    if (namespace) params.set("filters[namespace][EQUALS]", namespace)
    if (query) params.set("filters[q][EQUALS]", query)
    return params
}

export function secretWrite(form: SecretForm, editing?: ManagedSecretMetadata) {
    const metadata = {description: form.description}
    if (!editing) return {method: "post" as const, body: {...metadata, key: form.key, value: form.value}}
    return form.replaceValue ? {method: "put" as const, body: {...metadata, version: editing.version, value: form.value}} :
        {method: "patch" as const, body: {...metadata, version: editing.version}}
}
