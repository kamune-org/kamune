<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { toDataURL } from 'qrcode';
  import type { Chat, V3Service } from './storage';

  let { service, chat, expires }: { service: V3Service; chat: Chat; expires: number } = $props();
  let link = $state('');
  let image = $state('');
  let error = $state('');
  let pending = $state(false);
  let closed = $state(false);
  function clear() {
    link = image = '';
  }
  function close() {
    closed = true;
    clear();
  }
  onDestroy(close);
  onMount(() => {
    const timer = setTimeout(close, Math.max(0, expires * 1000 - Date.now()));
    return () => clearTimeout(timer);
  });
  async function reveal() {
    pending = true;
    try {
      const text = await service.ShareInvitation(chat.profile_id, chat.chat_id);
      const qr = await toDataURL(text, { scale: 4, margin: 4, errorCorrectionLevel: 'M' });
      if (closed || Date.now() >= expires * 1000) return;
      link = text;
      image = qr;
    } catch {
      clear();
      error = 'This invitation cannot be shared.';
    } finally {
      pending = false;
    }
  }
</script>

{#if !closed}
  <p>
    Expires {new Date(expires * 1000).toLocaleString()}. The link and QR code contain the same
    secret.
  </p>
  {#if link}
    <label>Invitation link <textarea readonly spellcheck="false" value={link}></textarea></label>
    <img src={image} alt="QR code for the displayed invitation" />
    <button onclick={clear}>Hide invitation</button>
  {:else}
    <button disabled={pending} onclick={reveal}>Show link and QR code</button>
  {/if}
  {#if error}<p role="alert">{error}</p>{/if}
{/if}

<style>
  img {
    display: block;
    max-width: 100%;
  }
  textarea {
    width: 100%;
    min-height: 5rem;
  }
</style>
