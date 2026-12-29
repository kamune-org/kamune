<script lang="ts">
  import { onDestroy } from 'svelte';
  import type { Replacement, V3Service } from './storage';

  let {
    service,
    profile,
    contact,
    done,
  }: {
    service: V3Service;
    profile: string;
    contact: string;
    done: (replaced: boolean) => void;
  } = $props();
  let identity = $state('');
  let question = $state<Replacement>();
  let pending = $state(false);
  let error = $state('');
  let closed = false;

  onDestroy(() => {
    closed = true;
    if (question) void service.ConfirmReplacement(question.request_id, false).catch(() => {});
  });

  async function compare() {
    pending = true;
    error = '';
    try {
      const q = await service.BeginReplacement({
        profile_id: profile,
        contact_id: contact,
        identity,
      });
      if (closed) await service.ConfirmReplacement(q.request_id, false);
      else question = q;
    } catch (e) {
      error = String(e);
    } finally {
      identity = '';
      pending = false;
    }
  }

  async function confirm(accept: boolean) {
    if (!question) return;
    pending = true;
    const id = question.request_id;
    question = undefined;
    try {
      await service.ConfirmReplacement(id, accept);
      done(accept);
    } catch (e) {
      error = String(e);
    } finally {
      pending = false;
    }
  }
</script>

<section>
  <h2>Replace contact identity</h2>
  {#if question}
    <p>Contact <code>{question.contact_id}</code></p>
    <p>
      Compare all four sentences for each fingerprint over an independent channel. Replacing ends
      the old chats. Pair again on a new connection.
    </p>
    <h3>Your fingerprint</h3>
    <p lang="en">{question.own_fingerprint}</p>
    <h3>Previous fingerprint</h3>
    <p lang="en">{question.previous_fingerprint}</p>
    <h3>New fingerprint</h3>
    <p lang="en">{question.candidate_fingerprint}</p>
    <button onclick={() => confirm(false)}>Cancel</button>
    <button onclick={() => confirm(true)}>Verified, replace identity</button>
  {:else}
    <label
      >Complete new identity (Base64)<textarea bind:value={identity} disabled={pending}
      ></textarea></label
    >
    <button disabled={pending || !identity} onclick={compare}>Compare fingerprints</button>
  {/if}
  {#if error}<p role="alert">{error}</p>{/if}
</section>

<style>
  section {
    overflow-wrap: anywhere;
  }
  p[lang] {
    white-space: pre-wrap;
    line-height: 1.6;
  }
</style>
