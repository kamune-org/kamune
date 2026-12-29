<script lang="ts">
  import ComparisonText from './ComparisonText.svelte';
  import { onMount } from 'svelte';
  import type { Chat, Comparison, V3Service } from './storage';

  let { service, onDone, chat }: { service: V3Service; onDone: () => void; chat: Chat } = $props();
  let question = $state<Comparison>();
  let error = $state('');

  onMount(() => {
    let closed = false;
    void service
      .ChatComparison(chat.profile_id, chat.chat_id)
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
      Use an independently authenticated channel. Compare all four sentences of your fingerprint
      with the peer fingerprint on the other device. Compare the peer fingerprint here with the
      other device’s own fingerprint.
    </p>
    <ComparisonText own={question.own_fingerprint} peer={question.peer_fingerprint} />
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
</style>
