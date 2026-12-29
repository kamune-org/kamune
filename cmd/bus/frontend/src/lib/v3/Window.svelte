<script lang="ts">
  import Storage from './Storage.svelte';
  import Conversation from './Conversation.svelte';
  import LocalData from './LocalData.svelte';
  import Fingerprint from './Fingerprint.svelte';
  import type { Mode, Ready, V3Service } from './storage';

  let { service }: { service: V3Service } = $props();
  let rotated = $state(false);
  let revision = $state(0);
  let session = $state<{ ready: Ready; mode: Mode; saveFailed: boolean }>();
</script>

<main>
  <h1>Bus · v3 integration</h1>
  {#if session}
    {@const profile = session.ready.profile_id}
    {#key profile}
      {#if session.saveFailed}
        <p role="alert">The profile is open. The keychain could not save its passphrase.</p>
      {/if}
      {#if session.mode === 'incognito'}
        <p>Incognito · This identity and its messages disappear when you close the app.</p>
      {/if}
      <details>
        <summary>Your fingerprint</summary>
        <Fingerprint text={session.ready.own_fingerprint} />
      </details>
      <Conversation {profile} {service} onReturn={() => revision++} />
      <LocalData
        {revision}
        reopen={() => {
          rotated = true;
          session = undefined;
        }}
        {profile}
        {service}
        persistent={session.mode !== 'incognito'}
      />
    {/key}
  {:else}
    {#if rotated}
      <p role="alert">
        Passphrase changed. Reopen the profile with the new passphrase. Update any saved passphrase
        separately.
      </p>
    {/if}
    <Storage
      {service}
      onReady={(ready, saveFailed, mode) => {
        rotated = false;
        session = { ready, mode, saveFailed };
      }}
    />
  {/if}
</main>

<style>
  main {
    max-width: 48rem;
    margin: auto;
    padding: 1rem;
    font:
      1rem/1.5 system-ui,
      sans-serif;
  }
  main :global(button),
  main :global(input),
  main :global(select),
  main :global(textarea) {
    font: inherit;
    max-width: 100%;
    box-sizing: border-box;
    padding: 0.35rem;
  }
  main :global(button) {
    margin: 0.4rem 0.4rem 0.4rem 0;
  }
  main :global(fieldset) {
    min-width: 0;
  }
  main :global([role='alert']) {
    color: #962f00;
  }
</style>
