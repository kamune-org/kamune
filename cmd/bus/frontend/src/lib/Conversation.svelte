<script lang="ts">
  import Fingerprint from './Fingerprint.svelte';
  import Chat from './Chat.svelte';
  import Replacement from './Replacement.svelte';
  import type { Contact, V3Service } from './storage';

  let {
    service,
    profile,
    onReturn,
  }: { service: V3Service; profile: string; onReturn: () => void } = $props();
  let selected = $state<{ id: string; replace: boolean }>();

  function showContacts() {
    selected = undefined;
    onReturn();
  }

  // A fresh local reference has no trust until verification commits.
  function start(contacts: Contact[]) {
    let id: string;
    do {
      const bytes = crypto.getRandomValues(new Uint8Array(16));
      id = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    } while (/^0+$/.test(id) || contacts.some((c) => c.contact_id === id));
    selected = { id, replace: false };
  }
</script>

{#if selected}
  {#if selected.replace}
    <Replacement {service} {profile} contact={selected.id} done={showContacts} />
    <button onclick={showContacts}>Back to contacts</button>
  {:else}
    <button onclick={showContacts}>Close chat and show contacts</button>
    <Chat {service} {profile} contact={selected.id} />
  {/if}
{:else}
  <h2>Contacts</h2>
  {#await service.Contacts(profile)}
    <p role="status">Loading contacts…</p>
  {:then result}
    <button onclick={() => start(result.contacts)}>New contact</button>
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
        <button onclick={() => (selected = { id: peer.contact_id, replace: false })}
          >Select contact</button
        >
        <button onclick={() => (selected = { id: peer.contact_id, replace: true })}
          >Replace identity</button
        >
      </section>
    {:else}
      <p>No verified contacts saved.</p>
    {/each}
  {:catch}
    <p role="alert">Could not load the contacts for this profile.</p>
  {/await}
{/if}

<style>
  section {
    overflow-wrap: anywhere;
  }
</style>
