<script lang="ts">
  import { onDestroy } from 'svelte';
  import type { Choice, Mode, Ready, V3Service } from './storage';

  let {
    service,
    onReady,
  }: {
    service: Pick<V3Service, 'Select' | 'Cancel' | 'Submit'>;
    onReady: (result: Ready, saveFailed: boolean, mode: Mode) => void;
  } = $props();
  let mode = $state<Mode>('reopen');
  let path = $state('');
  let pass = $state('');
  let confirm = $state('');
  let remember = $state(false);
  let choice = $state<Choice>();
  let busy = $state(false);
  let error = $state('');
  let closed = false;

  function cancel() {
    if (choice) void service.Cancel(choice.selection_id);
    choice = undefined;
    remember = false;
    pass = confirm = error = '';
  }

  onDestroy(() => {
    closed = true;
    cancel();
  });

  async function proceed(saved = false) {
    if (busy) return;
    error = '';
    if (choice && !saved && mode === 'create' && pass !== confirm) {
      error = 'The passphrases do not match.';
      return;
    }
    busy = true;
    try {
      if (!choice) {
        const selected = await service.Select(mode, mode === 'incognito' ? '' : path);
        if (closed) {
          await service.Cancel(selected.selection_id);
          return;
        }
        choice = selected;
        if (mode !== 'incognito') return;
      }
      const save = !saved && remember;
      const result = await service.Submit(choice.selection_id, saved ? '' : pass, saved, save);
      choice = undefined;
      if (!closed) onReady(result, save && !result.saved, mode);
    } catch (err) {
      error = String(err);
      if (mode === 'incognito') choice = undefined;
    } finally {
      pass = confirm = '';
      busy = false;
    }
  }
</script>

<form
  onsubmit={(event) => {
    event.preventDefault();
    void proceed();
  }}
>
  <fieldset disabled={busy}>
    <legend>Open Kamune</legend>
    {#if !choice}
      <label>
        Storage
        <select bind:value={mode}>
          <option value="reopen">Open an existing database</option>
          <option value="create">Create a new database</option>
          <option value="incognito">Start an incognito session</option>
        </select>
      </label>
      {#if mode !== 'incognito'}
        <label>Database path <input bind:value={path} placeholder="Use default path" /></label>
        <p>Use a new location for your first v3 database. Older databases cannot be opened.</p>
      {:else}
        <p>This session uses a new identity and keeps its data in memory.</p>
      {/if}
      <button type="submit">Continue</button>
    {:else if mode !== 'incognito'}
      <p dir="auto">{choice.path}</p>
      <label>Passphrase <input type="password" required bind:value={pass} /></label>
      {#if mode === 'create'}
        <label>Repeat passphrase <input type="password" required bind:value={confirm} /></label>
      {/if}
      <label><input type="checkbox" bind:checked={remember} /> Save in the system keychain</label>
      <button type="submit">{mode === 'create' ? 'Create database' : 'Unlock'}</button>
      {#if mode === 'reopen'}
        <button type="button" onclick={() => proceed(true)}>Unlock from keychain</button>
      {/if}
      <button type="button" onclick={cancel}>Back</button>
    {/if}
    {#if error}<p role="alert">{error}</p>{/if}
  </fieldset>
</form>

<style>
  fieldset {
    display: grid;
    gap: 0.75rem;
    min-width: 0;
  }
  p {
    overflow-wrap: anywhere;
  }
</style>
