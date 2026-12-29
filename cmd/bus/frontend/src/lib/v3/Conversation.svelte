<script lang="ts">
  import Fingerprint from './Fingerprint.svelte';
  import Chat from './Chat.svelte';
  import type { V3Service } from './storage';

  let {
    service,
    profile,
    contact = '',
  }: { service: V3Service; profile: string; contact?: string } = $props();
  let selected = $state<{ profile: string; id: string }>();
  let current = $derived(contact || (selected?.profile === profile ? selected.id : ''));
</script>

{#key profile + '/' + current}
  {#if current}
    {#if !contact}
      <button onclick={() => (selected = undefined)}>Close chat and show contacts</button>
    {/if}
    <Chat {service} {profile} contact={current} />
  {:else}
    <h2>Verified contacts</h2>
    {#await service.Contacts(profile)}
      <p role="status">Loading contacts…</p>
    {:then result}
      {#each result.contacts as peer (peer.contact_id)}
        <section>
          <h3>Contact <code>{peer.contact_id}</code></h3>
          <p>Peer fingerprint</p>
          <Fingerprint text={peer.peer_fingerprint} />
          <p>
            {peer.pair_eligible
              ? 'Paired'
              : peer.paired
                ? 'Paired · automatic connection unavailable'
                : 'Verified'}
          </p>
          <button onclick={() => (selected = { profile, id: peer.contact_id })}
            >Select contact</button
          >
        </section>
      {:else}
        <p>No verified contacts saved.</p>
      {/each}
    {:catch}
      <p role="alert">Could not load the contacts for this profile.</p>
    {/await}
  {/if}
{/key}

<style>
  section {
    overflow-wrap: anywhere;
  }
</style>
