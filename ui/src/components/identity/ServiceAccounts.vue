<template>
    <TopNavBar :title="$t('serviceAccounts.title')">
        <template #actions>
            <KsButton v-if="administrator" type="primary" :disabled="saving" data-test="create-service-account" @click="openAccount()">{{ $t("create") }}</KsButton>
        </template>
    </TopNavBar>
    <KsDataTable v-if="administrator" ref="table" :loadData="loadAccounts" :data="accounts.results" :total="accounts.total"
                 :currentPage="page" :pageSize="size" fitHeight @page-changed="paginate">
        <KsTableColumn prop="name" :label="$t('name')" />
        <KsTableColumn prop="description" :label="$t('description')" />
        <KsTableColumn prop="role" :label="$t('type')">
            <template #default="{row}">{{ $t(row.role === 'EDITOR' ? 'editor' : 'mcp.tools.read_only') }}</template>
        </KsTableColumn>
        <KsTableColumn prop="namespaces" :label="$t('namespaces')"><template #default="{row}">{{ row.namespaces.join(', ') }}</template></KsTableColumn>
        <KsTableColumn prop="disabled" :label="$t('enabled')"><template #default="{row}">{{ $t(row.disabled ? 'disabled' : 'enabled') }}</template></KsTableColumn>
        <KsTableColumn :label="$t('edit')">
            <template #default="{row}">
                <KsButton text data-test="edit-service-account" @click="openAccount(row as ServiceAccount)">{{ $t("edit") }}</KsButton>
                <KsButton text data-test="manage-api-tokens" @click="openTokens(row as ServiceAccount)">{{ $t("mcp.api_token") }}</KsButton>
                <KsButton text type="danger" data-test="delete-service-account" @click="confirmTarget = {account: row as ServiceAccount}">{{ $t("delete") }}</KsButton>
            </template>
        </KsTableColumn>
    </KsDataTable>
    <KsAlert v-else type="error" :closable="false" :title="$t('errors.403.title')" />
    <KsDialog v-model="accountVisible" :title="$t(editing ? 'edit' : 'create')" :dirty="accountDirty" :showClose="!saving" :closeOnClickModal="!saving" :closeOnPressEscape="!saving" destroyOnClose data-test="service-account-dialog">
        <KsForm :model="form" labelPosition="top" @submit.prevent="saveAccount">
            <KsFormItem :label="$t('name')"><KsInput v-model="form.name" :maxlength="256" data-test="service-account-name" /></KsFormItem>
            <KsFormItem :label="$t('description')"><KsInput v-model="form.description" type="textarea" :maxlength="2048" data-test="service-account-description" /></KsFormItem>
            <KsFormItem :label="$t('type')">
                <KsSelect v-model="form.role" data-test="service-account-role">
                    <KsOption value="VIEWER" :label="$t('mcp.tools.read_only')" /><KsOption value="EDITOR" :label="$t('editor')" />
                </KsSelect>
            </KsFormItem>
            <KsFormItem :label="$t('namespaces')"><KsInput v-model="form.namespaces" type="textarea" data-test="service-account-namespaces" /></KsFormItem>
            <KsFormItem v-if="editing" :label="$t('enabled')"><KsSwitch v-model="form.enabled" data-test="service-account-enabled" /></KsFormItem>
            <KsAlert v-if="editing" type="warning" :closable="false" :title="$t('serviceAccounts.invalidate')" />
            <KsAlert v-if="accountError" type="error" :closable="false" :title="accountError" role="alert" />
        </KsForm>
        <template #footer>
            <KsButton :disabled="saving" @click="accountVisible = false">{{ $t("cancel") }}</KsButton>
            <KsButton type="primary" :disabled="saving || !validAccount" :loading="saving" data-test="save-service-account" @click="saveAccount">{{ $t("save") }}</KsButton>
        </template>
    </KsDialog>
    <KsDrawer v-model="tokensVisible" :title="selected?.name" size="80%" resizable destroyOnClose @closed="clearTokens">
        <template v-if="selected">
            <KsButton type="primary" :disabled="selected.disabled" data-test="create-api-token" @click="openToken()">{{ $t("create") }} {{ $t("mcp.api_token") }}</KsButton>
            <KsDataTable ref="tokenTable" :loadData="loadTokens" :data="tokens.results" :total="tokens.total"
                         :currentPage="tokenPage" :pageSize="tokenSize" @page-changed="paginateTokens">
                <KsTableColumn prop="name" :label="$t('name')" />
                <KsTableColumn prop="scopes" :label="$t('type')"><template #default="{row}">{{ $t(row.scopes.includes('WRITE') ? 'editor' : 'mcp.tools.read_only') }}</template></KsTableColumn>
                <KsTableColumn prop="namespaces" :label="$t('namespaces')"><template #default="{row}">{{ row.namespaces.join(', ') }}</template></KsTableColumn>
                <KsTableColumn prop="expiresAt" :label="$t('expiration date')"><template #default="{row}"><KsDateAgo :date="row.expiresAt" /></template></KsTableColumn>
                <KsTableColumn :label="$t('enabled')"><template #default="{row}">{{ $t(activeToken(row as ApiTokenMetadata, now) ? 'enabled' : 'disabled') }}</template></KsTableColumn>
                <KsTableColumn :label="$t('edit')">
                    <template #default="{row}">
                        <KsButton text :disabled="selected.disabled || !activeToken(row as ApiTokenMetadata, now)" data-test="rotate-api-token" @click="openToken(row as ApiTokenMetadata)">{{ $t("serviceAccounts.rotate") }}</KsButton>
                        <KsButton text type="danger" :disabled="!!row.revokedAt" data-test="revoke-api-token" @click="confirmTarget = {account: selected, token: row as ApiTokenMetadata}">{{ $t("serviceAccounts.revoke") }}</KsButton>
                    </template>
                </KsTableColumn>
            </KsDataTable>
        </template>
    </KsDrawer>
    <KsDialog v-model="tokenVisible" :title="$t('mcp.api_token')" :dirty="tokenDirty" :showClose="!saving" :closeOnClickModal="!saving" :closeOnPressEscape="!saving" destroyOnClose @closed="clearIssued" data-test="api-token-dialog">
        <template v-if="issued">
            <KsAlert type="warning" :closable="false" :title="$t('serviceAccounts.tokenOnce')" />
            <KsInput :modelValue="issued" readonly showPassword type="password" data-test="issued-api-token" />
            <KsButton data-test="copy-api-token" @click="copy(issued)">{{ $t("copy_to_clipboard") }}</KsButton>
        </template>
        <KsForm v-else :model="tokenForm" labelPosition="top" @submit.prevent="saveToken">
            <KsFormItem :label="$t('name')"><KsInput v-model="tokenForm.name" :maxlength="256" data-test="api-token-name" /></KsFormItem>
            <KsFormItem :label="$t('type')">
                <KsSelect v-model="tokenForm.write" data-test="api-token-scope">
                    <KsOption :value="false" :label="$t('mcp.tools.read_only')" /><KsOption v-if="selected?.role === 'EDITOR'" :value="true" :label="$t('editor')" />
                </KsSelect>
            </KsFormItem>
            <KsFormItem :label="$t('namespaces')"><KsInput v-model="tokenForm.namespaces" type="textarea" data-test="api-token-namespaces" /></KsFormItem>
            <KsFormItem :label="$t('expiration date')"><KsDatePicker v-model="tokenForm.expiresAt" type="datetime" data-test="api-token-expiration" /></KsFormItem>
            <KsAlert v-if="tokenError" type="error" :closable="false" :title="tokenError" role="alert" />
        </KsForm>
        <template #footer>
            <KsButton :disabled="saving" @click="tokenVisible = false">{{ $t(issued ? 'close' : 'cancel') }}</KsButton>
            <KsButton v-if="!issued" type="primary" :disabled="saving || !validToken" :loading="saving" data-test="save-api-token" @click="saveToken">{{ $t("save") }}</KsButton>
        </template>
    </KsDialog>
    <KsDialog :modelValue="!!confirmTarget" :title="$t('delete')" @update:model-value="value => {if (!value) confirmTarget = undefined}" data-test="delete-service-credential-dialog">
        <p>{{ confirmTarget?.token?.name ?? confirmTarget?.account.name }}</p>
        <KsAlert v-if="deleteError" type="error" :closable="false" :title="deleteError" role="alert" />
        <template #footer>
            <KsButton :disabled="saving" @click="confirmTarget = undefined">{{ $t("cancel") }}</KsButton>
            <KsButton type="danger" :loading="saving" :disabled="saving" data-test="confirm-service-delete" @click="remove">{{ $t("delete") }}</KsButton>
        </template>
    </KsDialog>
</template>

<script setup lang="ts">
    import {computed, ref, useTemplateRef, watch} from "vue"
    import {useI18n} from "vue-i18n"
    import {useClipboard, useIntervalFn, useTimestamp} from "@vueuse/core"
    import {asProblem, useClient} from "@kestra-io/kestra-sdk"
    import {useAuthStore} from "override/stores/auth"
    import {identityAdministrator, identityUrl} from "../../utils/identity"
    import {problemDetail} from "../../utils/problem"
    import TopNavBar from "../layout/TopNavBar.vue"
    import {activeToken, namespaceGrants, tokenGrantsAllowed, validExpiry, validGrants, type ApiTokenMetadata, type ServiceAccount} from "./serviceAccounts"

    const auth = useAuthStore()
    const client = useClient()
    const {t, te} = useI18n()
    const {copy} = useClipboard()
    const administrator = computed(() => identityAdministrator(auth.identity))
    const base = () => `${identityUrl()}/service-accounts`
    const table = useTemplateRef("table")
    const tokenTable = useTemplateRef("tokenTable")
    const accounts = ref<{results: ServiceAccount[], total: number}>({results: [], total: 0})
    const tokens = ref<{results: ApiTokenMetadata[], total: number}>({results: [], total: 0})
    const page = ref(1), size = ref(25), tokenPage = ref(1), tokenSize = ref(25)
    const accountVisible = ref(false), tokensVisible = ref(false), tokenVisible = ref(false), saving = ref(false)
    const {timestamp: now, pause: pauseClock, resume: resumeClock} = useTimestamp({
        controls: true,
        scheduler: callback => useIntervalFn(callback, 1000, {immediate: false, immediateCallback: true}),
    })
    watch(tokensVisible, visible => visible ? resumeClock() : pauseClock())
    const accountError = ref(""), tokenError = ref(""), deleteError = ref("")
    const editing = ref<ServiceAccount>(), selected = ref<ServiceAccount>(), rotating = ref<ApiTokenMetadata>()
    const confirmTarget = ref<{account: ServiceAccount, token?: ApiTokenMetadata}>()
    const emptyForm = () => ({name: "", description: "", role: "VIEWER" as ServiceAccount["role"], namespaces: "", enabled: true})
    const emptyToken = () => ({name: "", namespaces: "", write: false, expiresAt: new Date(Date.now() + 30 * 86_400_000) as Date | undefined})
    const form = ref(emptyForm()), tokenForm = ref(emptyToken()), issued = ref("")
    const baseline = ref(""), tokenBaseline = ref("")
    const accountDirty = computed(() => JSON.stringify(form.value) !== baseline.value)
    const tokenDirty = computed(() => !issued.value && JSON.stringify(tokenForm.value) !== tokenBaseline.value)
    const validAccount = computed(() => form.value.name.trim().length > 0 && form.value.name.length <= 256 && form.value.description.length <= 2048 && validGrants(namespaceGrants(form.value.namespaces)))
    const validToken = computed(() => selected.value && !selected.value.disabled && tokenForm.value.name.trim().length > 0 && tokenForm.value.name.length <= 256 &&
        (!tokenForm.value.write || selected.value.role === "EDITOR") && tokenGrantsAllowed(selected.value, namespaceGrants(tokenForm.value.namespaces)) && validExpiry(tokenForm.value.expiresAt, now.value))
    let accountGeneration = 0, tokenGeneration = 0
    const failureMessage = (failure: unknown) => problemDetail(asProblem(failure), t, te) || t("errors.generic.content")
    watch(confirmTarget, () => {deleteError.value = ""})

    async function loadAccounts(paging: {page: number, size: number}) {
        const generation = ++accountGeneration
        try {
            const response = await client.get<typeof accounts.value>(`${base()}?page=${paging.page}&size=${paging.size}`)
            if (generation === accountGeneration) accounts.value = response.data
        } catch (failure) {
            if (generation === accountGeneration) {accounts.value.results = []; throw failure}
        }
    }
    function paginate(value: {page: number, size: number}) {page.value = value.page; size.value = value.size}
    function paginateTokens(value: {page: number, size: number}) {tokenPage.value = value.page; tokenSize.value = value.size}
    function openAccount(account?: ServiceAccount) {
        editing.value = account
        form.value = account ? {name: account.name, description: account.description ?? "", role: account.role, namespaces: account.namespaces.join("\n"), enabled: !account.disabled} : emptyForm()
        baseline.value = JSON.stringify(form.value)
        accountError.value = ""; accountVisible.value = true
    }
    async function saveAccount() {
        if (!validAccount.value || saving.value) return
        saving.value = true; accountError.value = ""
        try {
            const body = {name: form.value.name.trim(), description: form.value.description, role: form.value.role, namespaces: namespaceGrants(form.value.namespaces)}
            if (editing.value) await client.put(`${base()}/${encodeURIComponent(editing.value.id)}`, {...body, disabled: !form.value.enabled, version: editing.value.version})
            else await client.post(base(), body)
            accountVisible.value = false; baseline.value = JSON.stringify(form.value)
            await table.value?.reload()
        } catch (failure) {accountError.value = failureMessage(failure)}
        finally {saving.value = false}
    }
    function openTokens(account: ServiceAccount) {
        ++tokenGeneration; selected.value = account; tokens.value = {results: [], total: 0}
        tokenPage.value = 1; tokensVisible.value = true
    }
    function clearTokens() {++tokenGeneration; selected.value = undefined; tokens.value = {results: [], total: 0}}
    async function loadTokens(paging: {page: number, size: number}) {
        const account = selected.value
        if (!account) return
        const generation = ++tokenGeneration
        try {
            const result = await client.get<typeof tokens.value>(`${base()}/${encodeURIComponent(account.id)}/api-tokens?page=${paging.page}&size=${paging.size}`)
            if (generation === tokenGeneration && selected.value?.id === account.id) tokens.value = result.data
        } catch (failure) {
            if (generation === tokenGeneration) {tokens.value.results = []; throw failure}
        }
    }
    function openToken(token?: ApiTokenMetadata) {
        rotating.value = token; issued.value = ""; tokenError.value = ""
        tokenForm.value = {...emptyToken(), name: token?.name ?? "", namespaces: (token?.namespaces ?? selected.value?.namespaces ?? []).join("\n"), write: token?.scopes.includes("WRITE") ?? false}
        tokenBaseline.value = JSON.stringify(tokenForm.value); tokenVisible.value = true
    }
    function clearIssued() {issued.value = ""; tokenForm.value = emptyToken(); rotating.value = undefined}
    async function saveToken() {
        if (!validToken.value || !selected.value || saving.value) return
        saving.value = true; tokenError.value = ""
        try {
            const suffix = rotating.value ? `/${encodeURIComponent(rotating.value.id)}/rotate` : ""
            const result = await client.post<{token: string}>(`${base()}/${encodeURIComponent(selected.value.id)}/api-tokens${suffix}`, {
                name: tokenForm.value.name.trim(), scopes: tokenForm.value.write ? ["READ", "WRITE"] : ["READ"],
                namespaces: namespaceGrants(tokenForm.value.namespaces), expiresAt: tokenForm.value.expiresAt!.toISOString(),
            })
            issued.value = result.data.token
            await tokenTable.value?.reload()
        } catch (failure) {tokenError.value = failureMessage(failure)}
        finally {saving.value = false}
    }
    async function remove() {
        if (!confirmTarget.value || saving.value) return
        saving.value = true; deleteError.value = ""
        try {
            const {account, token} = confirmTarget.value
            const suffix = token ? `/api-tokens/${encodeURIComponent(token.id)}` : `?version=${encodeURIComponent(account.version)}`
            await client.delete(`${base()}/${encodeURIComponent(account.id)}${suffix}`)
            confirmTarget.value = undefined
            if (token) await tokenTable.value?.reload()
            else {tokensVisible.value = false; table.value?.resetAndReload()}
        } catch (failure) {deleteError.value = failureMessage(failure)}
        finally {saving.value = false}
    }
</script>
