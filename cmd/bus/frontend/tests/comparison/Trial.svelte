<script lang="ts">
  import { tick } from 'svelte';
  import ComparisonText from '../../src/lib/v3/ComparisonText.svelte';
  import { difference, summary, type Pair, type Result } from './scoring';

  let { cases }: { cases: Pair[] } = $props();
  const size = 8;
  let block = $state(1);
  let narrow = $state(false);
  let rtl = $state(false);
  let reader = $state(false);
  let heading: HTMLHeadingElement;
  let queue: Pair[] = [];
  let shown = $state<Pair>();
  let results = $state<Result[]>([]);
  let step = $state<'setup' | 'compare' | 'rest' | 'report'>('setup');
  let started = 0;

  function move(to: typeof step) {
    step = to;
    void tick().then(() => heading.focus());
  }

  function start() {
    if (step === 'setup') {
      queue = cases.slice((block - 1) * size, block * size);
      for (let i = queue.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [queue[i], queue[j]] = [queue[j]!, queue[i]!];
      }
    }
    if (!queue.length || shown) return;
    shown = queue.pop();
    started = performance.now();
    move('compare');
  }

  function answer(accepted: boolean | null) {
    if (!shown) return;
    results.push({
      difference: difference(shown),
      accepted,
      ms: Math.round(performance.now() - started),
    });
    shown = undefined;
    move(accepted === null || !queue.length ? 'report' : 'rest');
  }
</script>

<main>
  <header>Kamune · Offline study</header>
  <h1 tabindex="-1" bind:this={heading}>
    {#if step === 'setup'}Compare fingerprints
    {:else if step === 'report'}Block {block} results
    {:else if shown}Comparison {results.length + 1} of {size}
    {:else}Comparison {results.length} recorded{/if}
  </h1>
  {#if step === 'setup'}
    <p>
      These two simulated devices use invented fingerprints. No connection or approval is possible.
      Your answers stay on this page and disappear when you reload.
    </p>
    <p>
      Compare <strong>Your fingerprint on A</strong> with <strong>Peer fingerprint on B</strong>.
      Then compare <strong>Peer on A</strong> with <strong>Your fingerprint on B</strong>. A single
      different number or word means a mismatch.
    </p>
    <fieldset>
      <legend>Test conditions</legend>
      <label
        >Block of eight comparisons
        <select bind:value={block}>
          {#each Array(cases.length / size) as _, i}
            <option value={i + 1}>{i + 1}</option>
          {/each}
        </select>
      </label>
      <label><input type="checkbox" bind:checked={narrow} /> Limit each device to 320 pixels</label>
      <label><input type="checkbox" bind:checked={rtl} /> Right-to-left interface</label>
      <label><input type="checkbox" bind:checked={reader} /> I’m using a screen reader</label>
    </fieldset>
    <button onclick={start}>Start comparison</button>
  {:else if shown}
    <p>
      Compare all four sentences both ways. Check Your on A against Peer on B, then Peer on A
      against Your on B.
    </p>
    <div class="devices" class:narrow dir={rtl ? 'rtl' : 'ltr'}>
      {#each shown as device, i}
        <section aria-labelledby={'device-' + i}>
          <h2 id={'device-' + i}>Device {i === 0 ? 'A' : 'B'}</h2>
          <ComparisonText own={device.own} peer={device.peer} />
        </section>
      {/each}
    </div>
    <button onclick={() => answer(false)}>I found a difference</button>
    <button onclick={() => answer(true)}>Both comparisons match</button>
    <button class="stop" onclick={() => answer(null)}>Stop without answering</button>
  {:else if step === 'rest'}
    <p>Take a break if needed. The timer resumes with the next comparison.</p>
    <button onclick={start}>Next comparison</button>
    <button class="stop" onclick={() => move('report')}>Finish early</button>
  {:else}
    {@const stats = summary(results, size)}
    <p>
      {narrow ? '320 px limit' : 'Flexible width'} · {rtl ? 'Right to left' : 'Left to right'} · Screen
      reader {reader ? 'reported' : 'not reported'}
    </p>
    <p>{stats.completed} completed, {stats.abandoned} abandoned, {stats.unseen} unseen.</p>
    <p>
      {stats.missed} missed out of {stats.differences} differences.
      {stats.falseRejections} rejected out of {stats.matches} matches.
    </p>
    <p>
      Mean decision time {stats.meanMs === null ? 'unavailable' : stats.meanMs / 1000 + ' s'}.
      {stats.atOrOverTwoMinutes} decisions took at least two minutes.
    </p>
    <ol>
      {#each results as r}
        <li>
          {r.difference || 'Match'} ·
          {r.accepted === null ? 'Stopped' : r.accepted ? 'Accepted' : 'Rejected'} · {r.ms / 1000} s
        </li>
      {/each}
    </ol>
    <p>Record these results before leaving the page.</p>
    <button
      onclick={() => {
        results = [];
        move('setup');
      }}>Set up another block</button
    >
  {/if}
</main>

<style>
  :global(body) {
    margin: 0;
    font:
      1.0625rem/1.5 system-ui,
      sans-serif;
    color: #172b3b;
    background: #f4f7fa;
  }
  main {
    max-width: 66rem;
    margin: auto;
    padding: clamp(0.625rem, 3vw, 2rem);
  }
  header {
    font-weight: 600;
    color: #066856;
  }
  h1,
  h2 {
    line-height: 1.2;
    margin-block: 0.5em;
  }
  h1:focus {
    outline: none;
  }
  p,
  fieldset {
    max-width: 42rem;
  }
  label {
    display: block;
    margin-block: 0.6rem;
  }
  section,
  fieldset {
    background: white;
    border: 1px solid #b6c8d5;
    border-radius: 0.75rem;
    padding: 1rem;
    min-width: 0;
  }
  .devices {
    display: grid;
    gap: 1rem;
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .narrow {
    grid-template-columns: repeat(2, minmax(0, 320px));
  }
  @media (max-width: 48rem) {
    .devices {
      grid-template-columns: 1fr;
    }
    .narrow {
      grid-template-columns: minmax(0, 320px);
    }
  }
  button,
  select {
    font: inherit;
    padding: 0.6rem;
    border-radius: 0.4rem;
  }
  button {
    margin: 1rem 0.4rem 0 0;
    border: 1px solid #065546;
    background: #065546;
    color: white;
    cursor: pointer;
  }
  .stop {
    background: white;
    color: #065546;
  }
  :focus-visible {
    outline: 3px solid #b6420d;
    outline-offset: 3px;
  }
</style>
