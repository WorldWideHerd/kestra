<template>
    <TopNavBar :title="$t('iam')">
        <template #actions>
            <KsButton v-if="administrator" :tag="RouterLink" :to="{name: 'identity/service-accounts', params: $route.params}" data-test="service-accounts-link">
                {{ $t("serviceAccounts.title") }}
            </KsButton>
            <KsButton v-if="administrator" type="primary" data-test="create-account" @click="open()">
                {{ $t("create") }}
            </KsButton>
        </template>
    </TopNavBar>

    <KsDataTable
        v-if="administrator"
        ref="table"
        :loadData="loadData"
        :data="data.results"
        :total="data.total"
        :currentPage="page"
        :pageSize="size"
        fitHeight
        @page-changed="paginate"
    >
        <KsTableColumn prop="email" :label="$t('email')" />
        <KsTableColumn prop="name" :label="$t('name')" />
        <KsTableColumn prop="role" :label="$t('type')">
            <template #default="{row}">{{ roleLabel(row.role) }}</template>
        </KsTableColumn>
        <KsTableColumn prop="namespaces" :label="$t('namespaces')">
            <template #default="{row}">{{ row.namespaces?.join(', ') }}</template>
        </KsTableColumn>
        <KsTableColumn prop="disabled" :label="$t('enabled')">
            <template #default="{row}">
                {{ row.disabled ? $t("disabled") : $t("enabled") }}
            </template>
        </KsTableColumn>
        <KsTableColumn :label="$t('edit')">
            <template #default="{row}">
                <KsButton v-if="!row.owner && (authStore.identity?.owner || row.role !== 'ADMIN')" text data-test="edit-account" @click="open(row as IdentityUser)">
                    {{ $t("edit") }}
                </KsButton>
            </template>
        </KsTableColumn>
    </KsDataTable>
    <KsAlert v-else type="error" :closable="false" :title="$t('errors.403.title')" />

    <KsDialog v-model="visible" :title="editing ? $t('edit') : $t('create')" :dirty="dirty" destroyOnClose data-test="account-dialog">
        <KsForm :model="form" labelPosition="top" @submit.prevent="save">
            <KsFormItem :label="$t('email')">
                <KsInput v-model="form.email" type="email" :disabled="!!editing" autocomplete="off" data-test="account-email" />
            </KsFormItem>
            <KsFormItem :label="$t('name')">
                <KsInput v-model="form.name" :maxlength="256" data-test="account-name" />
            </KsFormItem>
            <KsFormItem :label="$t('type')">
                <KsSelect v-model="form.role" data-test="account-role">
                    <KsOption v-if="authStore.identity?.owner" value="ADMIN" :label="$t('admin')" />
                    <KsOption value="EDITOR" :label="$t('editor')" />
                    <KsOption value="VIEWER" :label="$t('mcp.tools.read_only')" />
                </KsSelect>
            </KsFormItem>
            <KsFormItem v-if="form.role !== 'ADMIN'" :label="$t('namespaces')">
                <KsInput v-model="form.namespaces" type="textarea" :rows="3" data-test="account-namespaces" />
            </KsFormItem>
            <KsFormItem :label="$t('password')">
                <KsInput v-model="form.password" showPassword type="password" autocomplete="new-password" data-test="account-password" />
            </KsFormItem>
            <KsPasswordRequirements v-if="form.password || !editing" :password="form.password" @update:valid="passwordValid = $event" />
            <KsFormItem v-if="editing" :label="$t('enabled')">
                <KsSwitch v-model="form.enabled" data-test="account-enabled" />
            </KsFormItem>
            <KsAlert v-if="error" type="error" :closable="false" :title="error" role="alert" />
        </KsForm>
        <template #footer>
            <KsButton :disabled="saving" @click="visible = false">{{ $t("cancel") }}</KsButton>
            <KsButton type="primary" :loading="saving" :disabled="!valid || saving" data-test="save-account" @click="save">
                {{ $t("save") }}
            </KsButton>
        </template>
    </KsDialog>
</template>

<script setup lang="ts">
    import {computed, ref, useTemplateRef} from "vue"
    import {useI18n} from "vue-i18n"
    import {RouterLink} from "vue-router"
    import {asProblem, useClient} from "@kestra-io/kestra-sdk"
    import {useAuthStore} from "override/stores/auth"
    import TopNavBar from "../layout/TopNavBar.vue"
    import {identityAdministrator, identityUrl, type IdentityRole, type IdentityUser} from "../../utils/identity"
    import {problemDetail} from "../../utils/problem"

    const authStore = useAuthStore()
    const client = useClient()
    const {t, te} = useI18n()
    const administrator = computed(() => identityAdministrator(authStore.identity))
    const table = useTemplateRef("table")
    const data = ref<{results: IdentityUser[], total: number}>({results: [], total: 0})
    const page = ref(1)
    const size = ref(25)
    const visible = ref(false)
    const saving = ref(false)
    const error = ref("")
    const editing = ref<IdentityUser>()
    const emptyForm = () => ({email: "", name: "", password: "", enabled: true, role: "VIEWER" as IdentityRole, namespaces: ""})
    const form = ref(emptyForm())
    const baseline = ref("")
    const passwordValid = ref(false)
    const dirty = computed(() => JSON.stringify(form.value) !== baseline.value)
    const grants = computed(() => form.value.role === "ADMIN" ? ["*"] : [...new Set(form.value.namespaces.split(/[\s,]+/).filter(Boolean))])
    const namespacesValid = computed(() => grants.value.length <= 100 && grants.value.every(namespace => namespace.length <= 150 &&
        (namespace === "*" || /^[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)*$/.test(namespace))))
    const valid = computed(() => form.value.name.trim().length > 0 && form.value.name.length <= 256 &&
        namespacesValid.value &&
        form.value.email.length <= 256 && /^[^\s@:]+@[^\s@]+$/.test(form.value.email.trim()) &&
        (editing.value && !form.value.password || passwordValid.value && form.value.password.length <= 256))

    let generation = 0

    async function loadData({page: current, size: count}: {page: number, size: number}) {
        const request = ++generation
        try {
            const result = await client.get<typeof data.value>(`${identityUrl()}/users?page=${current}&size=${count}`)
            if (request === generation) data.value = result.data
        } catch (failure) {
            if (request === generation) {
                data.value = {...data.value, results: []}
                throw failure
            }
        }
    }

    function paginate(paging: {page: number, size: number}) {
        page.value = paging.page
        size.value = paging.size
    }

    function open(user?: IdentityUser) {
        editing.value = user
        form.value = user ? {email: user.email, name: user.name, password: "", enabled: !user.disabled,
                             role: user.role ?? "VIEWER", namespaces: user.namespaces?.join("\n") ?? ""} : emptyForm()
        baseline.value = JSON.stringify(form.value)
        error.value = ""
        passwordValid.value = false
        visible.value = true
    }

    function roleLabel(role?: IdentityRole) {
        return t(role === "ADMIN" ? "admin" : role === "EDITOR" ? "editor" : "mcp.tools.read_only")
    }

    async function save() {
        if (!valid.value || saving.value) return
        saving.value = true
        error.value = ""
        try {
            if (editing.value) {
                await client.put(`${identityUrl()}/users/${encodeURIComponent(editing.value.id)}`, {
                    name: form.value.name.trim(), disabled: !form.value.enabled, password: form.value.password || undefined,
                    role: form.value.role, namespaces: grants.value,
                })
            } else {
                await client.post(`${identityUrl()}/users`, {
                    email: form.value.email.trim(), name: form.value.name.trim(), password: form.value.password,
                    role: form.value.role, namespaces: grants.value,
                })
            }
            visible.value = false
            form.value = emptyForm()
            await table.value?.reload()
        } catch (failure) {
            error.value = problemDetail(asProblem(failure), t, te) || t("errors.generic.content")
        } finally {
            saving.value = false
        }
    }
</script>
