<template>
    <KsSkeleton v-if="loading" :rows="1" animated data-test="sso-loading" />
    <KsAlert v-else-if="error" type="error" :closable="false" :title="$t('sign in failed')" role="alert">
        <template #action><KsButton @click="load">{{ $t("retry") }}</KsButton></template>
    </KsAlert>
    <div v-else-if="providers.length" class="sso-options" data-test="sso-options">
        <KsText>{{ $t("use another sign-in method") }}</KsText>
        <KsButton v-for="provider in providers" :key="provider.id" block tag="a" :href="oidcLoginUrl(provider.id, from)">
            {{ provider.label }}
        </KsButton>
    </div>
</template>

<script setup lang="ts">
    import {onMounted, ref} from "vue"
    import {useClient} from "@kestra-io/kestra-sdk"
    import {apiUrlWithoutTenants} from "override/utils/route"
    import {oidcLoginUrl, readSsoProviders, type SsoProvider} from "./oidc"

    defineProps<{from?: string}>()
    const client = useClient()
    const providers = ref<SsoProvider[]>([])
    const loading = ref(true)
    const error = ref(false)

    async function load() {
        loading.value = true
        error.value = false
        try {
            const response = await client.get<{isBasicAuthInitialized?: boolean}>(`${apiUrlWithoutTenants()}/configs/login`)
            providers.value = response.data.isBasicAuthInitialized === true ? readSsoProviders(response.data) : []
        } catch {
            error.value = true
        } finally {
            loading.value = false
        }
    }

    onMounted(load)
</script>

<style scoped>
    .sso-options {
        display: grid;
        width: 100%;
        gap: var(--ks-spacing-2);
        margin-top: var(--ks-spacing-4);
    }
</style>
