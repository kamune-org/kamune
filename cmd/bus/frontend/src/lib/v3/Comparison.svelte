<script lang="ts">
  import { onMount } from 'svelte';
  import type { Chat, Comparison, V3Service } from './storage';

  let { service, onDone, chat }: { service: V3Service; onDone: () => void; chat?: Chat } = $props();
  let question = $state<Comparison>();
  let error = $state('');

  onMount(() => {
    let closed = false;
    void (chat ? service.ChatComparison(chat.profile_id, chat.chat_id) : service.NextComparison())
      .then((q) => {
        if (closed) return service.AnswerComparison(q.request_id, false);
        question = q;
      })
      .catch((err) => {
        if (!closed) error = String(err);
      });
    return () => {
      closed = true;
      if (question) void service.AnswerComparison(question.request_id, false).catch(() => {});
    };
  });

  async function answer(accepted: boolean) {
    if (!question) return;
    const id = question.request_id;
    question = undefined;
    try {
      await service.AnswerComparison(id, accepted);
      onDone();
    } catch (err) {
      error = String(err);
    }
  }
</script>

{#if question}
  <section aria-labelledby="compare-heading">
    <h2 id="compare-heading">Verify contact</h2>
    <p>Local contact <code>{question.contact_id}</code></p>
    <p>
      Use an independent channel to compare all four sentences in each fingerprint. Your fingerprint
      should match the peer fingerprint on the other device, and vice versa.
    </p>
    <h3>Your fingerprint</h3>
    <p class="fingerprint" lang="en" dir="ltr">{question.own_fingerprint}</p>
    <h3>Peer fingerprint</h3>
    <p class="fingerprint" lang="en" dir="ltr">{question.peer_fingerprint}</p>
    <button type="button" onclick={() => answer(false)}>Reject</button>
    <button type="button" onclick={() => answer(true)}>Both fingerprints match</button>
  </section>
{:else if error}
  <p role="alert">{error}</p>
  <button type="button" onclick={onDone}>Close</button>
{/if}

<style>
  section {
    overflow-wrap: anywhere;
  }
  .fingerprint {
    white-space: pre-wrap;
    line-height: 1.6;
  }
</style>
