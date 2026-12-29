<script lang="ts">
  import Storage from '../../src/lib/v3/Storage.svelte';
  import Fingerprint from '../../src/lib/v3/Fingerprint.svelte';
  import type { Mode, Ready, V3Service } from '../../src/lib/v3/storage';

  let { service }: { service: Pick<V3Service, 'Select' | 'Submit' | 'Cancel'> } = $props();
  let opened = $state<{ ready: Ready; mode: Mode; saveFailed: boolean }>();
</script>

<main>
  <h1>Offline v3 profile</h1>
  {#if opened}
    <p role="status">
      {opened.mode === 'incognito'
        ? 'Incognito. This identity will disappear when you close the window.'
        : 'Profile open. Close the window before opening it in another client.'}
    </p>
    {#if opened.saveFailed}
      <p role="alert">The keychain could not save the passphrase.</p>
    {/if}
    <h2>Your fingerprint</h2>
    <Fingerprint text={opened.ready.own_fingerprint} />
  {:else}
    <Storage
      {service}
      onReady={(ready, saveFailed, mode) => (opened = { ready, saveFailed, mode })}
    />
  {/if}
</main>

<style>
  main {
    max-width: 38rem;
    margin: 2rem auto;
    padding: 1rem;
    font:
      1rem/1.5 system-ui,
      sans-serif;
  }
  main :global(input),
  main :global(button),
  main :global(select) {
    font: inherit;
    max-width: 100%;
    box-sizing: border-box;
  }
</style>
