<template>
    <TopNavBar :title="$t('iam')">
        <template #actions>
            <KsButton v-if="authStore.identity?.owner" type="primary" data-test="create-account" @click="open()">
                {{ $t("create") }}
            </KsButton>
        </template>
    </TopNavBar>

    <KsDataTable
        v-if="authStore.identity?.owner"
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
        <KsTableColumn prop="disabled" :label="$t('enabled')">
            <template #default="{row}">
                {{ row.disabled ? $t("disabled") : $t("enabled") }}
            </template>
        </KsTableColumn>
        <KsTableColumn :label="$t('edit')">
            <template #default="{row}">
                <KsButton v-if="!row.owner" text data-test="edit-account" @click="open(row as IdentityUser)">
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
    import {asProblem, useClient} from "@kestra-io/kestra-sdk"
    import {useAuthStore} from "override/stores/auth"
    import TopNavBar from "../layout/TopNavBar.vue"
    import {identityUrl, type IdentityUser} from "../../utils/identity"
    import {problemDetail} from "../../utils/problem"

    const authStore = useAuthStore()
    const client = useClient()
    const {t, te} = useI18n()
    const table = useTemplateRef("table")
    const data = ref<{results: IdentityUser[], total: number}>({results: [], total: 0})
    const page = ref(1)
    const size = ref(25)
    const visible = ref(false)
    const saving = ref(false)
    const error = ref("")
    const editing = ref<IdentityUser>()
    const emptyForm = () => ({email: "", name: "", password: "", enabled: true})
    const form = ref(emptyForm())
    const baseline = ref("")
    const passwordValid = ref(false)
    const dirty = computed(() => JSON.stringify(form.value) !== baseline.value)
    const valid = computed(() => form.value.name.trim().length > 0 && form.value.name.length <= 256 &&
        form.value.email.length <= 256 && /^[^\s@:]+@[^\s@]+$/.test(form.value.email.trim()) &&
        (editing.value && !form.value.password || passwordValid.value && form.value.password.length <= 256))

    async function loadData({page: current, size: count}: {page: number, size: number}) {
        data.value = (await client.get<typeof data.value>(`${identityUrl()}/users?page=${current}&size=${count}`)).data
    }

    function paginate(paging: {page: number, size: number}) {
        page.value = paging.page
        size.value = paging.size
    }

    function open(user?: IdentityUser) {
        editing.value = user
        form.value = user ? {email: user.email, name: user.name, password: "", enabled: !user.disabled} : emptyForm()
        baseline.value = JSON.stringify(form.value)
        error.value = ""
        passwordValid.value = false
        visible.value = true
    }

    async function save() {
        if (!valid.value || saving.value) return
        saving.value = true
        error.value = ""
        try {
            if (editing.value) {
                await client.put(`${identityUrl()}/users/${encodeURIComponent(editing.value.id)}`, {
                    name: form.value.name.trim(), disabled: !form.value.enabled, password: form.value.password || undefined,
                })
            } else {
                await client.post(`${identityUrl()}/users`, {
                    email: form.value.email.trim(), name: form.value.name.trim(), password: form.value.password,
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
