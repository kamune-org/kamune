<script lang="ts">
  import Fingerprint from './Fingerprint.svelte';
  import type { Settings, History, V3Service } from './storage';

  import Passphrase from './Passphrase.svelte';

  let {
    service,
    profile,
    persistent,
    revision,
    reopen,
  }: {
    service: V3Service;
    profile: string;
    persistent: boolean;
    revision: number;
    reopen: () => void;
  } = $props();
  let settings = $state<Settings>();
  let history = $state<History>();
  let warning = $state('');
  let status = $state('');
  let busy = $state(false);
  let refresh = $state(0);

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
    busy = false;
    status = '';
    warning = '';
    void api
      .Settings(selected)
      .then((prefs) => {
        if (closed) return;
        settings = prefs;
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

  // Discard the earlier snapshot on replacement or return from chat.
  // Keep just one wait for history warnings per open profile.
  $effect(() => {
    void revision;
    void refresh;
    let closed = false;
    history = undefined;
    void service
      .History(profile)
      .then((h) => {
        if (closed) return;
        history = h;
        if (h.warning) warning = h.warning;
      })
      .catch(() => {
        if (!closed) status = 'Could not refresh history.';
      });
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
  <button onclick={() => refresh++}>Refresh history</button>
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
            <time datetime={m.stored.toISOString()}>{m.stored.toLocaleString()}</time>
          </p>
          <p dir="auto">{decode(m.data)}</p>
        {/each}
      </details>
    {:else}<p>No saved messages.</p>{/each}
  {/if}
</section>

{#if persistent}
  {#key profile}<Passphrase {service} {profile} {reopen} />{/key}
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
