<script lang="ts">
  import { onMount } from 'svelte';
  import type { RouteInfo, RouteService, V3Service } from './storage';

  let {
    service,
    profile,
    contact,
    kind,
    available,
    suggested,
    start,
  }: {
    service: V3Service;
    profile: string;
    contact: string;
    kind: RouteService;
    available: boolean;
    suggested?: { address: string; installation: string };
    start: (route: RouteInfo) => void;
  } = $props();
  let current = $state<RouteInfo>();
  let address = $state('');
  let installation = $state('');
  let allowPrivate = $state(false);
  let busy = $state(true);
  let error = $state('');

  function display(info: RouteInfo) {
    current = info;
    address = info.route.address;
    installation = info.route.installation;
    allowPrivate = info.route.allow_private_peers;
  }

  onMount(() => {
    service
      .Route(profile, contact, kind)
      .then(display)
      .catch(() => {
        error = 'Saved route unavailable. Check the pairing and service identity.';
      })
      .finally(() => (busy = false));
  });

  async function save(enable: boolean) {
    if (busy) return;
    busy = true;
    error = '';
    try {
      display(
        await service.SetRoute({
          profile_id: profile,
          contact_id: contact,
          service: kind,
          address: enable ? address : '',
          installation: enable ? installation : '',
          allow_private_peers: enable && kind === 'broker' && allowPrivate,
        })
      );
    } catch {
      error = 'Could not change this route. Check the pairing and verified endpoint.';
    } finally {
      busy = false;
    }
  }
</script>

<details open={!!current?.route.address}>
  <summary>{kind === 'relay' ? 'Relay' : 'UDP broker'} for paired chats</summary>
  {#if current?.route.address}
    <p>{current.listen ? 'Listen' : 'Dial'} via <bdi>{current.route.address}</bdi></p>
    {#if available}
      <button disabled={busy} onclick={() => current && start(current)}>Start paired chat</button>
    {/if}
  {/if}
  <fieldset disabled={busy}>
    <legend>Verified endpoint for this contact</legend>
    {#if suggested}
      <button
        onclick={() => {
          address = suggested!.address;
          installation = suggested!.installation;
          allowPrivate = false;
        }}>Use this chat’s endpoint</button
      >
    {/if}
    <label>Installation ID <input bind:value={installation} /></label>
    <label>Address <input bind:value={address} /></label>
    {#if kind === 'broker'}
      <label
        ><input type="checkbox" bind:checked={allowPrivate} /> Allow private and shared-carrier peers
        when my own mapping is in that group</label
      >
    {/if}
    <p>
      Paired chats started here reconnect automatically. Disabling this route stops pending attempts
      and keeps the current chat and pairing.
    </p>
    <button disabled={!address || !installation} onclick={() => save(true)}>Save and enable</button>
    {#if current?.route.address || error}
      <button onclick={() => save(false)}>Disable route</button>
    {/if}
  </fieldset>
  {#if error}<p role="alert">{error}</p>{/if}
</details>

<style>
  label {
    display: block;
    margin-block: 0.6rem;
  }
  details {
    margin-block: 0.8rem;
  }
</style>
