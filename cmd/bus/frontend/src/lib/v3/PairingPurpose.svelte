<script lang="ts">
  import type { PairingPurpose } from './storage';

  let { pairing = $bindable('') }: { pairing: PairingPurpose } = $props();
</script>

<label>
  Purpose
  <select bind:value={pairing}>
    <option value="">New conversation</option>
    <option value="recheck">Recheck an existing pairing</option>
    <option value="recovery">Recover a lost or mismatched pairing</option>
  </select>
</label>
{#if pairing === 'recheck'}
  <p>
    Lift a suspension only if both devices still hold the same pairing. Verify the contact again
    before approving.
  </p>
{:else if pairing === 'recovery'}
  <p>
    Choose recovery on both devices. Verify the contact, then approve a separate chat. Replacing the
    pairing takes another decision from each person.
  </p>
{/if}
