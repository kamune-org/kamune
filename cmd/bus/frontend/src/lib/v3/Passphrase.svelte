<script lang="ts">
  import type { V3Service } from './storage';

  let { service, profile }: { service: V3Service; profile: string } = $props();
  let pending = $state(false);
  let locked = $state(false);
  let status = $state('');

  async function rotate(event: SubmitEvent & { currentTarget: HTMLFormElement }) {
    event.preventDefault();
    if (pending || locked) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const old = String(data.get('old'));
    const next = String(data.get('next'));
    form.reset();
    if (!old || !next || old === next || next !== data.get('repeat')) {
      status = 'Choose a different, nonempty passphrase and enter it twice.';
      return;
    }
    status = '';
    pending = true;
    try {
      const result = await service.ChangePassphrase(profile, old, next, data.has('save'));
      locked = result.reopen;
      status = 'Passphrase changed.';
      if (locked) status += ' Reopen this profile with the new passphrase.';
      if (result.keychain === 'saved') status += ' Saved to the OS keychain.';
      else if (result.keychain === 'removed')
        status += ' No passphrase is saved in the OS keychain.';
      else status += ' Update any saved passphrase separately.';
    } catch {
      status = 'Could not confirm the change. Close active chats and check the current passphrase.';
    } finally {
      pending = false;
    }
  }
</script>

<section>
  <h2>Change database passphrase</h2>
  <p>Close chats and connection attempts first. Existing backups still use their old passphrase.</p>
  <form onsubmit={rotate}>
    <fieldset disabled={pending || locked}>
      <label
        >Current passphrase<input
          type="password"
          name="old"
          required
          autocomplete="current-password"
        /></label
      >
      <label
        >New passphrase<input
          type="password"
          name="next"
          required
          autocomplete="new-password"
        /></label
      >
      <label
        >Repeat new passphrase<input
          type="password"
          name="repeat"
          required
          autocomplete="new-password"
        /></label
      >
      <label><input type="checkbox" name="save" /> Save the new passphrase to the OS keychain</label
      >
      <p>Leaving this unchecked removes any saved passphrase for this profile.</p>
      <button>Change passphrase</button>
    </fieldset>
  </form>
  <p role="status">{status}</p>
</section>

<style>
  fieldset {
    display: grid;
    gap: 0.75rem;
  }
  input[type='password'] {
    display: block;
  }
</style>
