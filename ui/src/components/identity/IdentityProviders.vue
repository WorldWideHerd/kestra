<template>
    <TopNavBar :title="$t('mcp.oauth_provider')" />
    <KsAlert v-if="!allowed" type="error" :closable="false" :title="$t('errors.403.title')" />
    <KsDataTable v-else ref="table" :loadData="loadData" :data="data.results" :total="data.total" :currentPage="page" :pageSize="size" fitHeight @page-changed="paginate">
        <template #navbar>
            <KsAlert v-if="route.query.sso === 'failed'" type="error" :closable="false" :title="$t('sign in failed')" />
            <KsAlert v-else-if="route.query.sso === 'linked'" type="success" :closable="false" :title="$t('saved')" />
            <KsForm :model="form" labelPosition="top" @submit.prevent="beginLink">
                <KsAlert type="info" :closable="false" :title="$t('mcp.connect_tab.auth_oauth_browser_hint')" />
                <KsFormItem :label="$t('mcp.oauth_provider')">
                    <KsSelect v-model="form.provider" :disabled="busy" data-test="sso-provider" @change="redirect = ''">
                        <KsOption v-for="provider in providers" :key="provider.id" :value="provider.id" :label="provider.label" />
                    </KsSelect>
                </KsFormItem>
                <KsFormItem :label="$t('change_password.current_password')">
                    <KsInput v-model="form.password" showPassword type="password" autocomplete="current-password" :maxlength="256" :disabled="busy" data-test="sso-password" />
                </KsFormItem>
                <KsButton nativeType="submit" type="primary" :loading="busy" :disabled="!form.provider || !form.password || busy" data-test="sso-link">{{ $t("next") }}</KsButton>
                <KsButton v-if="redirect" tag="a" :href="redirect" type="primary" data-test="sso-continue">{{ $t("setup.login") }}</KsButton>
                <KsAlert v-if="actionError" type="error" :closable="false" :title="actionError" role="alert" />
            </KsForm>
        </template>
        <template #error="{retry}">
            <KsAlert type="error" :closable="false" :title="$t('errors.generic.content')" role="alert">
                <template #action><KsButton @click="retry">{{ $t("retry") }}</KsButton></template>
            </KsAlert>
        </template>
        <KsTableColumn prop="providerId" :label="$t('mcp.oauth_provider')">
            <template #default="{row}">{{ providers.find(provider => provider.id === row.providerId)?.label ?? row.providerId }}</template>
        </KsTableColumn>
        <KsTableColumn prop="createdAt" :label="$t('date')">
            <template #default="{row}">{{ dateUtils.dateFilter(row.createdAt) }}</template>
        </KsTableColumn>
        <KsTableColumn :label="$t('actions')">
            <template #default="{row}"><KsButton text type="danger" :disabled="busy" @click="openUnlink(row as ExternalBinding)">{{ $t("delete") }}</KsButton></template>
        </KsTableColumn>
    </KsDataTable>

    <KsDialog v-model="unlinkVisible" :title="$t('delete')" :dirty="!!unlinkPassword" destroyOnClose>
        <KsForm :model="form" labelPosition="top" @submit.prevent="unlink">
            <KsFormItem :label="$t('change_password.current_password')">
                <KsInput v-model="unlinkPassword" showPassword type="password" autocomplete="current-password" :maxlength="256" :disabled="busy" data-test="sso-unlink-password" />
            </KsFormItem>
            <KsAlert v-if="unlinkError" type="error" :closable="false" :title="unlinkError" role="alert" />
        </KsForm>
        <template #footer>
            <KsButton :disabled="busy" @click="unlinkVisible = false">{{ $t("cancel") }}</KsButton>
            <KsButton type="danger" :loading="busy" :disabled="!unlinkPassword || busy" @click="unlink">{{ $t("delete") }}</KsButton>
        </template>
    </KsDialog>
</template>

<script setup lang="ts">
    import {computed, ref, useTemplateRef} from "vue"
    import {useI18n} from "vue-i18n"
    import {useRoute} from "vue-router"
    import {dateUtils} from "@kestra-io/design-system"
    import {asProblem, useClient} from "@kestra-io/kestra-sdk"
    import {useAuthStore} from "override/stores/auth"
    import {useMiscStore} from "override/stores/misc"
    import {apiUrlWithoutTenants} from "override/utils/route"
    import {identityUrl, type IdentityUser} from "../../utils/identity"
    import {problemDetail} from "../../utils/problem"
    import {canManageSso, providerRedirectUrl, readSsoProviders, type ExternalBinding, type SsoProvider} from "./oidc"
    import TopNavBar from "../layout/TopNavBar.vue"

    const route = useRoute()
    const {t, te} = useI18n()
    const client = useClient()
    const auth = useAuthStore()
    const misc = useMiscStore()
    const allowed = computed(() => canManageSso(auth.identity, misc.configs))
    const table = useTemplateRef("table")
    const providers = ref<SsoProvider[]>([])
    const data = ref<{results: ExternalBinding[], total: number}>({results: [], total: 0})
    const page = ref(1)
    const size = ref(25)
    const form = ref({provider: "", password: ""})
    const redirect = ref("")
    const actionError = ref("")
    const busy = ref(false)
    const unlinkVisible = ref(false)
    const unlinkPassword = ref("")
    const unlinkError = ref("")
    const selected = ref<ExternalBinding>()

    let generation = 0

    async function loadData({page: current, size: count}: {page: number, size: number}) {
        if (!allowed.value) return
        const request = ++generation
        try {
            const [config, bindings] = await Promise.all([
                client.get<unknown>(`${apiUrlWithoutTenants()}/configs/login`),
                client.get<typeof data.value>(`${identityUrl()}/oidc/identities?page=${current}&size=${count}`),
            ])
            if (request === generation) {
                providers.value = readSsoProviders(config.data)
                data.value = bindings.data
            }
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

    async function beginLink() {
        if (!form.value.provider || !form.value.password || busy.value || !allowed.value) return
        busy.value = true
        redirect.value = ""
        actionError.value = ""
        try {
            const result = await client.post<{redirectUrl: string}>(`${identityUrl()}/oidc/${encodeURIComponent(form.value.provider)}/link`, {currentPassword: form.value.password, from: route.fullPath})
            redirect.value = providerRedirectUrl(result.data.redirectUrl)
            form.value.password = ""
        } catch (failure) {
            actionError.value = problemDetail(asProblem(failure), t, te) || t("sign in failed")
        } finally {
            busy.value = false
        }
    }

    function openUnlink(binding: ExternalBinding) {
        selected.value = binding
        unlinkPassword.value = ""
        unlinkError.value = ""
        unlinkVisible.value = true
    }

    async function unlink() {
        if (!selected.value || !unlinkPassword.value || busy.value || !allowed.value) return
        busy.value = true
        unlinkError.value = ""
        try {
            const result = await client.post<IdentityUser>(`${identityUrl()}/oidc/identities/${encodeURIComponent(selected.value.id)}/unlink`, {currentPassword: unlinkPassword.value})
            auth.identity = result.data
            unlinkPassword.value = ""
            unlinkVisible.value = false
            redirect.value = ""
            if (page.value !== 1) page.value = 1
            else await table.value?.reload()
        } catch (failure) {
            unlinkError.value = problemDetail(asProblem(failure), t, te) || t("sign in failed")
        } finally {
            busy.value = false
        }
    }
</script>
