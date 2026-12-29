<script lang="ts">
  import Fingerprint from './Fingerprint.svelte';
  import type { Settings, History, V3Service } from './storage';

  import Passphrase from './Passphrase.svelte';

  let {
    service,
    profile,
    persistent,
  }: { service: V3Service; profile: string; persistent: boolean } = $props();
  let settings = $state<Settings>();
  let history = $state<History>();
  let warning = $state('');
  let status = $state('');
  let busy = $state(false);

  function decode(data: string | number[]) {
    const bytes =
      typeof data === 'string'
        ? Uint8Array.from(atob(data), (c) => c.charCodeAt(0))
        : new Uint8Array(data);
    return new TextDecoder().decode(bytes);
  }

  $effect(() => {
    const selected = profile;
    const api = service;
    let closed = false;
    settings = undefined;
    history = undefined;
    busy = false;
    status = '';
    warning = '';
    void Promise.all([api.Settings(selected), api.History(selected)])
      .then(([prefs, h]) => {
        if (closed) return;
        settings = prefs;
        history = h;
        if (h.warning) warning = h.warning;
      })
      .catch(() => {
        if (!closed) status = 'Could not load this profile.';
      });
    void api
      .WaitHistoryWarning(selected)
      .then((code) => {
        if (!closed) warning = code;
      })
      .catch(() => {});
    return () => {
      closed = true;
    };
  });

  async function save() {
    if (!settings || busy) return;
    const selected = profile;
    busy = true;
    status = '';
    try {
      const prefs = await service.SaveSettings(selected, $state.snapshot(settings));
      if (profile === selected) {
        settings = prefs;
        status = 'Preferences saved.';
      }
    } catch {
      if (profile === selected) status = 'Could not save preferences. Check the display name.';
    } finally {
      if (profile === selected) busy = false;
    }
  }
</script>

<section>
  <h2>Local preferences</h2>
  {#if settings}
    <fieldset disabled={busy}>
      <label>Display name <input bind:value={settings.local_name} maxlength={128} /></label>
      <label
        >Theme <select bind:value={settings.theme}>
          {#each ['', 'system', 'light', 'dark'] as value}<option {value}
              >{value || 'Default'}</option
            >{/each}
        </select></label
      >
      <label
        >Log level <select bind:value={settings.log_level}>
          {#each ['', 'debug', 'info', 'warn', 'error'] as value}<option {value}
              >{value || 'Default'}</option
            >{/each}
        </select></label
      >
      <label
        ><input type="checkbox" bind:checked={settings.disable_history} /> Stop saving new messages</label
      >
      <button onclick={save}>Save preferences</button>
    </fieldset>
  {/if}
  <p role="status">{status}</p>
  <h2>Saved conversations</h2>
  {#if warning}
    <p role="alert">
      {warning === 'history_full' ? 'History is full. ' : ''}Some new messages could not be saved.
      Previously saved messages are still available.
    </p>
  {/if}
  {#if history}
    {#each history.conversations as thread}
      <details>
        <summary
          >{thread.archived ? 'Read-only archive' : 'Conversation'} · {thread.contact_id} · {thread.session_id}</summary
        >
        <h3>{thread.archived ? 'Previous peer fingerprint' : 'Peer fingerprint'}</h3>
        <Fingerprint text={thread.peer_fingerprint} />
        {#each thread.messages as m, i}
          {#if i > 0 && thread.messages[i - 1]?.owner !== m.owner}<p>Conversation continued</p>{/if}
          <p>
            <strong>{m.local ? 'You' : 'Peer'}</strong> ·
            <time datetime={m.stored}>{new Date(m.stored).toLocaleString()}</time>
          </p>
          <p dir="auto">{decode(m.data)}</p>
        {/each}
      </details>
    {:else}<p>No saved messages.</p>{/each}
  {/if}
</section>

{#if persistent}
  {#key profile}<Passphrase {service} {profile} />{/key}
{/if}

<style>
  section {
    overflow-wrap: anywhere;
  }
  fieldset {
    display: grid;
    gap: 0.75rem;
  }
  p[dir] {
    white-space: pre-wrap;
    line-height: 1.6;
  }
</style>
