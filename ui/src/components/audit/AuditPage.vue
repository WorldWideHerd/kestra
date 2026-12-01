<template>
    <AuditLogs v-if="auditEnabled(miscStore.configs)" />
    <AuditLogsDemo v-else />
</template>

<script setup lang="ts">
    import {useMiscStore} from "override/stores/misc"
    import {auditEnabled} from "../../utils/identity"
    import AuditLogs from "./AuditLogs.vue"
    import AuditLogsDemo from "../demo/AuditLogs.vue"

    const miscStore = useMiscStore()
</script>
