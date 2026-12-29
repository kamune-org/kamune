<script lang="ts">
  import Chat from './Chat.svelte';
  import type { V3Service } from './storage';

  let { service, profile, contact }: { service: V3Service; profile: string; contact: string } =
    $props();
</script>

{#key profile + '/' + contact}
  <Chat {service} {profile} {contact} />
{/key}
