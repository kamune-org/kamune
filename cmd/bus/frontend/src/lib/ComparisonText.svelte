<script lang="ts">
  import Fingerprint from './Fingerprint.svelte';

  let { own, peer }: { own: string; peer: string } = $props();
</script>

<h3>Your fingerprint</h3>
<Fingerprint text={own} />
<h3>Peer fingerprint</h3>
<Fingerprint text={peer} />
