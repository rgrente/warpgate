<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import { serverInfo } from 'gateway/lib/store'
</script>

{#if $serverInfo?.authorizationMode === 'external'}
    <Alert color="info">
        Target access is managed externally by the configured AuthZEN PDP (<code
            >authorization.mode: external</code
        >). Local access roles are ignored for target authorization; bastion
        admin permissions remain managed under <strong>Admin roles</strong>.
    </Alert>
{/if}
