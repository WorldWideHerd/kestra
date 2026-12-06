<template>
    <TopNavBar :title="$t('auditlogs')" />
    <KsAlert v-if="!administrator" type="error" :closable="false" :title="$t('errors.403.title')" />
    <template v-else>
        <KsDataTable
            ref="table"
            :loadData="loadData"
            :data="data.results"
            :total="data.total"
            :currentPage="page"
            :pageSize="size"
            fitHeight
            @page-changed="paginate"
        >
            <template #navbar>
                <KsForm :model="filters" inline @submit.prevent="search">
                    <KsFormItem :label="$t('from')">
                        <KsInput v-model="filters.from" type="datetime-local" data-test="audit-from" />
                    </KsFormItem>
                    <KsFormItem :label="$t('to')">
                        <KsInput v-model="filters.to" type="datetime-local" data-test="audit-to" />
                    </KsFormItem>
                    <KsFormItem :label="$t('scope_filter.user', {label: ''})">
                        <KsInput v-model="filters.userId" :maxlength="256" data-test="audit-actor" />
                    </KsFormItem>
                    <KsFormItem :label="$t('namespace')">
                        <KsInput v-model="filters.namespace" :maxlength="150" data-test="audit-namespace" />
                    </KsFormItem>
                    <KsFormItem :label="$t('id')">
                        <KsInput v-model="filters.resourceId" :maxlength="2048" data-test="audit-resource-id" />
                    </KsFormItem>
                    <KsFormItem v-for="(options, field) in choices" :key="field" :label="labels[field]">
                        <KsSelect class="audit-select" v-model="filters[field]" clearable :data-test="`audit-${field}`" :aria-label="labels[field]">
                            <KsOption v-for="option in options" :key="option" :value="option" :label="option" />
                        </KsSelect>
                    </KsFormItem>
                    <KsButton type="primary" nativeType="submit" data-test="audit-search">{{ $t("search") }}</KsButton>
                    <KsButton data-test="audit-clear" @click="clear">{{ $t("executionsTimeline.empty.resetFilters") }}</KsButton>
                </KsForm>
            </template>
            <template #error="{retry}">
                <KsAlert type="error" :closable="false" :title="error" role="alert">
                    <template #action><KsButton @click="retry">{{ $t("retry") }}</KsButton></template>
                </KsAlert>
            </template>
            <KsTableColumn type="expand">
                <template #default="{row}"><pre class="audit-details">{{ JSON.stringify(row, null, 2) }}</pre></template>
            </KsTableColumn>
            <KsTableColumn prop="timestamp" :label="$t('date')">
                <template #default="{row}">{{ dateUtils.dateFilter(row.timestamp) }}</template>
            </KsTableColumn>
            <KsTableColumn prop="userId" :label="$t('scope_filter.user', {label: ''})" />
            <KsTableColumn prop="credentialId" :label="$t('mcp.api_token')" />
            <KsTableColumn prop="category" :label="$t('type')" />
            <KsTableColumn prop="action" :label="$t('actions')" />
            <KsTableColumn prop="resource" :label="$t('resources')" />
            <KsTableColumn prop="namespace" :label="$t('namespace')" />
            <KsTableColumn prop="resourceId" :label="$t('id')" />
            <KsTableColumn prop="outcome" :label="$t('state')" />
        </KsDataTable>
    </template>
</template>

<script setup lang="ts">
    import {computed, ref, useTemplateRef} from "vue"
    import {useI18n} from "vue-i18n"
    import {dateUtils} from "@kestra-io/design-system"
    import {asProblem, useClient} from "@kestra-io/kestra-sdk"
    import {useAuthStore} from "override/stores/auth"
    import {apiUrl} from "override/utils/route"
    import {identityAdministrator} from "../../utils/identity"
    import {problemDetail} from "../../utils/problem"
    import TopNavBar from "../layout/TopNavBar.vue"
    import {auditSearchParams, emptyAuditFilters, type AuditEvent} from "./audit"

    const {t, te} = useI18n()
    const authStore = useAuthStore()
    const client = useClient()
    const administrator = computed(() => identityAdministrator(authStore.identity))
    const table = useTemplateRef("table")
    const filters = ref(emptyAuditFilters())
    const applied = ref(emptyAuditFilters())
    const page = ref(1)
    const size = ref(25)
    const error = ref("")
    const data = ref<{results: AuditEvent[], total: number}>({results: [], total: 0})
    const choices = {
        category: ["AUTHENTICATION", "ACCOUNT", "ACCESS", "OPERATION", "RESOURCE"],
        action: ["LOGIN", "LOGOUT", "CREATE", "UPDATE", "DELETE", "PASSWORD_CHANGE", "EXECUTE", "REQUEST", "IDENTITY_LINK", "IDENTITY_UNLINK"],
        resource: ["ACCOUNT", "SERVICE_ACCOUNT", "API_TOKEN", "FLOW", "EXECUTION", "NAMESPACE_FILE", "KV", "SECRET", "TRIGGER", "MCP_SERVER", "PLATFORM_TOOL", "PLUGIN", "AUDIT_LOG", "OTHER"],
        outcome: ["SUCCESS", "FAILURE", "DENIED", "ACCEPTED", "REPORTED"],
    }
    const labels = computed(() => ({category: t("type"), action: t("actions"), resource: t("resources"), outcome: t("state")}))
    let generation = 0

    async function loadData({page: current, size: count}: {page: number, size: number}) {
        if (!administrator.value) return
        const request = ++generation
        error.value = ""
        try {
            const query = auditSearchParams(applied.value, current, count)
            const result = await client.get<typeof data.value>(`${apiUrl()}/auditlogs/search?${query}`)
            if (request === generation) data.value = result.data
        } catch (failure) {
            if (request === generation) {
                data.value = {results: [], total: 0}
                error.value = problemDetail(asProblem(failure), t, te) || t("errors.generic.content")
                throw failure
            }
        }
    }

    function paginate(paging: {page: number, size: number}) {
        page.value = paging.page
        size.value = paging.size
    }

    function search() {
        applied.value = {...filters.value}
        if (page.value !== 1) page.value = 1
        else void table.value?.reload()
    }

    function clear() {
        filters.value = emptyAuditFilters()
        search()
    }
</script>

<style scoped>
    .audit-select {
        min-width: 20ch;
    }

    .audit-details {
        white-space: pre-wrap;
        overflow-wrap: anywhere;
    }
</style>
