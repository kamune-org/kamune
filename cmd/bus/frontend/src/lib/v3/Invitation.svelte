<script lang="ts">
  import { onDestroy } from 'svelte';
  import Purpose from './PairingPurpose.svelte';
  import jsQR from 'jsqr';
  import type { Chat, InvitationQuestion, PairingPurpose, V3Service } from './storage';

  let {
    service,
    profile,
    contact,
    onStart,
    onCancel,
  }: {
    service: V3Service;
    profile: string;
    contact: string;
    onStart: (chat: Chat, installation: string, issue: boolean) => void;
    onCancel: () => void;
  } = $props();
  let pairing = $state<PairingPurpose>('');
  let issue = $state(true);
  let address = $state('');
  let installation = $state('');
  let deployment = $state('');
  let link = $state('');
  let allowPrivate = $state(false);
  let minutes = $state(10);
  let pending = $state(false);
  let question = $state<InvitationQuestion>();
  let error = $state('');
  let closed = false;

  function decline() {
    const q = question;
    question = undefined;
    if (q) void service.ConfirmInvitation(profile, q.request_id, false).catch(() => {});
  }
  onDestroy(() => {
    closed = true;
    decline();
    link = '';
  });

  async function scan(input: HTMLInputElement) {
    const file = input.files?.[0];
    input.value = '';
    if (!file || pending) return;
    error = link = '';
    pending = true;
    try {
      const bitmap = await createImageBitmap(file);
      try {
        const canvas = document.createElement('canvas');
        const scale = Math.min(1, 2048 / Math.max(bitmap.width, bitmap.height));
        canvas.width = bitmap.width * scale;
        canvas.height = bitmap.height * scale;
        const ctx = canvas.getContext('2d');
        if (!ctx) throw new Error();
        ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
        const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const qr = jsQR(image.data, image.width, image.height);
        if (!qr || qr.binaryData.length > 834 || qr.binaryData.some((byte) => byte > 127))
          throw new Error();
        if (!closed) link = String.fromCharCode(...qr.binaryData);
      } finally {
        bitmap.close();
      }
    } catch {
      error = 'Could not read the invitation QR code.';
    } finally {
      pending = false;
    }
  }

  async function review() {
    if (pending) return;
    pending = true;
    error = '';
    try {
      const q = await service.BeginInvitation(
        {
          profile_id: profile,
          contact_id: contact,
          installation,
          pairing,
          deployment,
          address: issue ? address : '',
          issue,
          expires: issue ? Math.floor(Date.now() / 1000) + minutes * 60 : 0,
          allow_private_peers: allowPrivate,
        },
        issue ? '' : link
      );
      if (closed || q.contact_id !== contact || q.issue !== issue || q.pairing !== pairing) {
        await service.ConfirmInvitation(profile, q.request_id, false);
        return;
      }
      question = q;
    } catch {
      error = 'Check the invitation, expiry, service address and deployment identity.';
    } finally {
      link = '';
      pending = false;
    }
  }

  async function accept() {
    const q = question;
    if (pending || !q) return;
    pending = true;
    question = undefined;
    try {
      const h = await service.ConfirmInvitation(profile, q.request_id, true);
      if (closed || h.contact_id !== contact || h.profile_id !== profile) {
        await service.ChatCommand({
          profile_id: h.profile_id,
          chat_id: h.chat_id,
          action: 'close',
          request_id: '',
          text: '',
        });
        return;
      }
      onStart(h, installation, q.issue);
    } catch {
      error = 'Invitation unavailable. Review a fresh invitation.';
    } finally {
      pending = false;
    }
  }
</script>

<h3>One-time invitation</h3>
{#if question}
  <p>{question.issue ? 'Create at' : 'Join through'} <bdi>{question.address}</bdi></p>
  <p>
    {question.issue ? 'Requested expiry' : 'Expires'}
    {new Date(question.expires * 1000).toLocaleString()}
  </p>
  {#if question.pairing}
    <p>
      {question.pairing === 'recovery' ? 'Restricted pairing recovery' : 'Recheck this pairing'}
    </p>
  {/if}
  <h4>Service fingerprint</h4>
  <p lang="en" dir="ltr">{question.deployment_fingerprint}</p>
  {#if question.enrolling}
    <p>Verify all four sentences with the service operator before enrolling this installation.</p>
  {/if}
  <h4>Inviter fingerprint</h4>
  <p lang="en" dir="ltr">{question.inviter_fingerprint}</p>
  <p>Peer verification follows separately. This does not approve permanent pairing.</p>
  {#if question.allow_private_peers}
    <p>Private and shared-carrier peers are enabled for this broker connection.</p>
  {/if}
  <button onclick={accept}
    >{question.enrolling ? 'I verified the service. Continue' : 'Continue'}</button
  >
{:else}
  <form
    onsubmit={(e) => {
      e.preventDefault();
      void review();
    }}
  >
    <fieldset disabled={pending}>
      <Purpose bind:pairing />
      <label
        >Action <select
          bind:value={issue}
          onchange={() => {
            link = '';
            allowPrivate = false;
          }}
        >
          <option value={true}>Create invitation</option>
          <option value={false}>Use invitation</option>
        </select></label
      >
      {#if issue}
        <label>Relay or UDP broker address <input required bind:value={address} /></label>
        <label
          >Lifetime in minutes <input
            type="number"
            required
            min="1"
            max="1440"
            bind:value={minutes}
          /></label
        >
      {:else}
        <label
          >Invitation link <input
            type="password"
            required
            autocomplete="off"
            spellcheck="false"
            bind:value={link}
          /></label
        >
        <label
          >Read QR image <input
            type="file"
            accept="image/*"
            onchange={(e) => scan(e.currentTarget)}
          /></label
        >
      {/if}
      <label
        >Local installation ID <input
          required
          pattern="[0-9a-f]{32}"
          bind:value={installation}
        /></label
      >
      <label
        >Service public identity in Base64, required for a new installation
        <textarea spellcheck="false" bind:value={deployment}></textarea>
      </label>
      <p>Obtain the full identity independently from the service operator.</p>
      <label
        ><input type="checkbox" bind:checked={allowPrivate} /> Allow private and shared-carrier peers
        for this UDP broker when my mapping is also private or shared</label
      >
      <button>Review invitation</button>
    </fieldset>
  </form>
{/if}
<button onclick={onCancel}>Cancel</button>
{#if error}<p role="alert">{error}</p>{/if}

<style>
  label {
    display: block;
    margin-block: 0.6rem;
  }
  p[lang] {
    white-space: pre-wrap;
    line-height: 1.6;
  }
</style>
