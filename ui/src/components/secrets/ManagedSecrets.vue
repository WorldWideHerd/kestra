<template>
    <KsDataTable
        v-if="canRead" ref="table" :loadData="loadData" :data="data.results" :total="data.total"
        :currentPage="page" :pageSize="size" fitHeight @page-changed="paginate"
    >
        <template #navbar>
            <KsForm :model="filters" inline @submit.prevent="search">
                <KsFormItem :label="$t('namespace')"><KsInput v-model="filters.namespace" :disabled="!!namespace" :maxlength="150" /></KsFormItem>
                <KsFormItem :label="$t('search')"><KsInput v-model="filters.query" :maxlength="1024" /></KsFormItem>
                <KsButton nativeType="submit">{{ $t('search') }}</KsButton>
                <KsButton v-if="canCreate" type="primary" :disabled="saving" data-test="create-secret" @click="open()">{{ $t('secret.add') }}</KsButton>
            </KsForm>
        </template>
        <template #error="{retry}">
            <KsAlert type="error" :closable="false" :title="loadError" role="alert"><template #action><KsButton @click="retry">{{ $t('retry') }}</KsButton></template></KsAlert>
        </template>
        <KsTableColumn prop="namespace" :label="$t('namespace')" />
        <KsTableColumn prop="key" :label="$t('secret.key')" />
        <KsTableColumn prop="description" :label="$t('secret.description')" />
        <KsTableColumn :label="$t('edit')">
            <template #default="{row}">
                <template v-if="canWrite(row.namespace)">
                    <KsButton text :disabled="saving" data-test="edit-secret" @click="open(row as ManagedSecretMetadata)">{{ $t('edit') }}</KsButton>
                    <KsButton text :disabled="saving" data-test="delete-secret" @click="confirmDelete(row as ManagedSecretMetadata)">{{ $t('delete') }}</KsButton>
                </template>
            </template>
        </KsTableColumn>
    </KsDataTable>
    <KsAlert v-else type="error" :closable="false" :title="$t('errors.403.title')" />
    <KsDialog v-model="visible" :title="editing ? $t('secret.update', {name: editing.key}) : $t('secret.add')" :dirty="dirty"
              :closeOnClickModal="!saving" :closeOnPressEscape="!saving" :showClose="!saving" destroyOnClose @closed="clearValue">
        <KsForm :model="form" labelPosition="top" @submit.prevent="save">
            <KsFormItem :label="$t('namespace')"><KsInput v-model="form.namespace" :disabled="!!editing || !!namespace" :maxlength="150" data-test="secret-namespace" /></KsFormItem>
            <KsFormItem :label="$t('secret.key')"><KsInput v-model="form.key" :disabled="!!editing" :maxlength="256" autocomplete="off" data-test="secret-key" /></KsFormItem>
            <KsFormItem :label="$t('secret.description')"><KsInput v-model="form.description" :maxlength="2048" data-test="secret-description" /></KsFormItem>
            <KsFormItem v-if="editing" :label="$t('secret.name')"><KsSwitch v-model="form.replaceValue" data-test="replace-secret-value" /></KsFormItem>
            <KsFormItem v-if="!editing || form.replaceValue" :label="$t('secret.name')">
                <KsInput v-model="form.value" type="password" autocomplete="new-password" :maxlength="65536" data-test="secret-value" />
            </KsFormItem>
            <KsAlert v-if="error" type="error" :closable="false" :title="error" role="alert" />
        </KsForm>
        <template #footer>
            <KsButton :disabled="saving" @click="visible = false">{{ $t('cancel') }}</KsButton>
            <KsButton type="primary" :loading="saving" :disabled="!valid || saving" data-test="save-secret" @click="save">{{ $t('save') }}</KsButton>
        </template>
    </KsDialog>
    <KsDialog v-model="deleting" :title="$t('delete')" :closeOnClickModal="!saving" :closeOnPressEscape="!saving" :showClose="!saving">
        <p>{{ removal?.namespace }} / {{ removal?.key }}</p>
        <KsAlert v-if="error" type="error" :closable="false" :title="error" role="alert" />
        <template #footer>
            <KsButton :disabled="saving" @click="deleting = false">{{ $t('cancel') }}</KsButton>
            <KsButton type="danger" :disabled="saving" :loading="saving" data-test="confirm-delete-secret" @click="remove">{{ $t('delete') }}</KsButton>
        </template>
    </KsDialog>
</template>

<script setup lang="ts">
    import {computed, ref, useTemplateRef, watch} from "vue"
    import {useI18n} from "vue-i18n"
    import {asProblem, useClient} from "@kestra-io/kestra-sdk"
    import {useAuthStore} from "override/stores/auth"
    import {apiUrl} from "override/utils/route"
    import {problemDetail} from "../../utils/problem"
    import {emptySecretForm, secretSearchParams, secretWrite, validSecretForm, type ManagedSecretMetadata} from "./managedSecrets"

    const props = defineProps<{namespace?: string}>()
    const {t, te} = useI18n()
    const auth = useAuthStore()
    const client = useClient()
    const table = useTemplateRef("table")
    const canRead = computed(() => auth.user?.hasAny("SECRET", props.namespace) === true)
    const canCreate = computed(() => auth.user?.hasAnyAction("SECRET", "CREATE", props.namespace) === true)
    const canWrite = (namespace: string) => auth.user?.isAllowed("SECRET", "UPDATE", namespace) === true
    const filters = ref({namespace: props.namespace ?? "", query: ""})
    const applied = ref({...filters.value})
    const data = ref<{results: ManagedSecretMetadata[], total: number}>({results: [], total: 0})
    const page = ref(1)
    const size = ref(25)
    const visible = ref(false)
    const deleting = ref(false)
    const saving = ref(false)
    const editing = ref<ManagedSecretMetadata>()
    const removal = ref<ManagedSecretMetadata>()
    const form = ref(emptySecretForm(props.namespace))
    const baseline = ref("")
    const dirty = computed(() => visible.value && JSON.stringify(form.value) !== baseline.value)
    const valid = computed(() => validSecretForm(form.value, !!editing.value) && canWrite(form.value.namespace))
    const error = ref("")
    const loadError = ref("")
    let generation = 0

    async function loadData({page: current, size: count}: {page: number, size: number}) {
        const request = ++generation
        loadError.value = ""
        try {
            const result = await client.get<typeof data.value>(`${apiUrl()}/secrets?${secretSearchParams(applied.value.namespace, applied.value.query, current, count)}`)
            if (request === generation) data.value = result.data
        } catch (failure) {
            if (request === generation) {
                data.value = {results: [], total: 0}
                loadError.value = problemDetail(asProblem(failure), t, te) || t("errors.generic.content")
                throw failure
            }
        }
    }

    function paginate(paging: {page: number, size: number}) { page.value = paging.page; size.value = paging.size }
    function search() {
        applied.value = {...filters.value}
        if (page.value !== 1) page.value = 1
        else void table.value?.reload()
    }
    function clearValue() { if (!visible.value) form.value = emptySecretForm(props.namespace) }
    function open(row?: ManagedSecretMetadata) {
        editing.value = row
        form.value = row ? {...emptySecretForm(row.namespace), key: row.key, description: row.description ?? ""} : emptySecretForm(props.namespace)
        baseline.value = JSON.stringify(form.value)
        error.value = ""
        visible.value = true
    }
    function confirmDelete(row: ManagedSecretMetadata) { removal.value = row; error.value = ""; deleting.value = true }
    const secretUrl = (row: Pick<ManagedSecretMetadata, "namespace" | "key">) => `${apiUrl()}/namespaces/${encodeURIComponent(row.namespace)}/secrets/${encodeURIComponent(row.key)}`

    async function save() {
        if (!valid.value || saving.value) return
        saving.value = true
        error.value = ""
        try {
            const write = secretWrite(form.value, editing.value)
            const url = editing.value ? secretUrl(editing.value) : `${apiUrl()}/namespaces/${encodeURIComponent(form.value.namespace)}/secrets`
            await client[write.method](url, write.body)
            visible.value = false
            clearValue()
            await table.value?.reload()
        } catch (failure) { error.value = problemDetail(asProblem(failure), t, te) || t("errors.generic.content") }
        finally { saving.value = false }
    }
    async function remove() {
        const row = removal.value
        if (!row || saving.value || !canWrite(row.namespace)) return
        saving.value = true
        error.value = ""
        try {
            await client.delete(`${secretUrl(row)}?${new URLSearchParams({version: row.version})}`)
            deleting.value = false
            if (data.value.results.length === 1 && page.value > 1) page.value--
            else await table.value?.reload()
        } catch (failure) { error.value = problemDetail(asProblem(failure), t, te) || t("errors.generic.content") }
        finally { saving.value = false }
    }
    watch(() => props.namespace, namespace => {
        generation++
        data.value = {results: [], total: 0}
        filters.value = {namespace: namespace ?? "", query: ""}
        visible.value = false
        deleting.value = false
        clearValue()
        search()
    })
</script>
