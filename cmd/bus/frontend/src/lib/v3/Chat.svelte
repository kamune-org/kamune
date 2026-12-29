<script lang="ts">
  import { onDestroy } from 'svelte';
  import SavedRoute from './SavedRoute.svelte';
  import Invitation from './Invitation.svelte';
  import ShareInvitation from './ShareInvitation.svelte';
  import Comparison from './Comparison.svelte';
  import type {
    Chat,
    ChatAction,
    Revocation,
    RouteInfo,
    RouteService,
    Update,
    V3Service,
  } from './storage';

  // Mount one view per selected profile and contact.
  let { service, profile, contact }: { service: V3Service; profile: string; contact: string } =
    $props();
  let address = $state('127.0.0.1:0');
  let listen = $state(true);
  let transport = $state('tcp');
  let relay = $derived(transport === 'relay');
  let udp = $derived(transport === 'udp');
  let localUDP = $state('0.0.0.0:0');
  let peerUDP = $state('');
  let broker = $state(false);
  let inviting = $state(false);
  let expires = $state(0);
  let fromInvite = $state(false);
  let installation = $state('');
  let relayAddress = $state('');
  let deny = $state(false);
  let opening = $state(false);
  let comparison = $state(0);
  let handle = $state<Chat>();
  let live = $state(false);
  let interrupted = $state(false);
  let paired = $state(false);
  let saved = $state(false);
  let attachment = $state('');
  let routeRevision = $state(0);
  const kinds: RouteService[] = ['relay', 'broker'];
  let proposal = $state<Update>();
  let revoke = $state<Revocation>();
  let pending = $state(false);
  let status = $state('');
  let error = $state('');
  let text = $state('');
  let messages = $state<{ who: string; text: string }[]>([]);
  let destroyed = false;

  function command(h: Chat, action: ChatAction, request_id = '', text = '') {
    return service.ChatCommand({
      profile_id: h.profile_id,
      chat_id: h.chat_id,
      action,
      request_id,
      text,
    });
  }

  function reset() {
    const h = handle;
    status = '';
    error = '';
    handle = undefined;
    saved = false;
    attachment = '';
    if (broker || fromInvite) {
      transport = 'tcp';
      broker = fromInvite = false;
      relayAddress = installation = '';
    }
    expires = 0;
    live = opening = interrupted = pending = paired = false;
    proposal = undefined;
    messages = [];
    text = '';
    if (h) void command(h, 'close').catch(() => {});
  }

  onDestroy(() => {
    destroyed = true;
    reset();
    if (revoke) void service.ConfirmRevocation(profile, revoke.request_id, false).catch(() => {});
  });

  function message(who: string, text: string) {
    messages = [...messages.slice(-99), { who, text }];
  }

  function invited(h: Chat, ref: string, issued: boolean) {
    inviting = false;
    opening = fromInvite = true;
    broker = h.address.startsWith('udp://');
    transport = broker ? 'tcp' : 'relay';
    listen = issued;
    installation = ref;
    relayAddress = h.address;
    handle = h;
    status = 'Contacting service';
    error = '';
    void read(h);
  }

  function cancelChat() {
    const unconfirmed = opening && (broker || fromInvite);
    reset();
    if (unconfirmed) status = 'Canceled locally. Remote cancellation is unconfirmed.';
  }

  async function read(h: Chat) {
    try {
      while (handle?.chat_id === h.chat_id) {
        const e = await service.NextChat(h.profile_id, h.chat_id);
        if (handle?.chat_id !== e.chat_id || e.profile_id !== profile || e.contact_id !== contact)
          return;
        switch (e.kind) {
          case 'invitation_ready':
            expires = e.expires;
            status = 'Ready to share';
            break;
          case 'relay_listening':
            status = 'Listening at the selected relay.';
            break;
          case 'reconnecting':
            opening = true;
            live = false;
            attachment = '';
            status = 'Connection lost. Reconnecting through the selected service…';
            break;
          case 'route_disabled':
            reset();
            status = 'Route disabled. The pairing is still saved.';
            return;
          case 'continued':
          case 'new':
            expires = 0;
            if (e.kind === 'new') messages = [];
            status = e.kind === 'continued' ? 'Conversation continued' : 'New conversation';
            paired = e.paired;
            if (saved) attachment = e.request_id;
            opening = false;
            live = true;
            break;
          case 'pair_request':
            proposal = e;
            pending = true;
            break;
          case 'paired':
          case 'pair_failed':
          case 'pair_canceled':
            pending = false;
            proposal = undefined;
            paired = e.kind === 'paired';
            status = paired ? 'Permanent pairing saved locally.' : 'Pairing was not saved.';
            break;
          case 'message': {
            const bytes =
              typeof e.data === 'string'
                ? Uint8Array.from(atob(e.data), (c) => c.charCodeAt(0))
                : new Uint8Array(e.data);
            message('Peer', new TextDecoder().decode(bytes));
            break;
          }
          case 'interrupted':
            live = opening = pending = false;
            proposal = undefined;
            interrupted = true;
            status = broker
              ? 'Connection lost. Reconnect through the same UDP broker.'
              : relay
                ? 'Connection lost. Reconnect through the same relay.'
                : 'Connection lost. Choose a role and address to reconnect.';
            return;
          default:
            reset();
            status =
              e.kind === 'broker_uncertain'
                ? 'Broker outcome unknown. Use a fresh invitation for a one-time attempt.'
                : 'Connection ended (' + e.kind.replaceAll('_', ' ') + ').';
            return;
        }
      }
    } catch {
      if (handle?.chat_id === h.chat_id) {
        reset();
        status = 'Chat unavailable.';
      }
    }
  }

  async function startSaved(info: RouteInfo) {
    if (opening || handle || destroyed) return;
    const route = info.route;
    opening = saved = true;
    error = '';
    status = info.listen ? 'Waiting for the paired contact…' : 'Contacting the paired peer…';
    try {
      const h = await service.StartPaired(profile, contact, route.service, deny);
      if (
        destroyed ||
        !opening ||
        h.contact_id !== contact ||
        h.profile_id !== profile ||
        h.address !== route.address
      ) {
        await command(h, 'close');
        reset();
        return;
      }
      handle = h;
      broker = route.service === 'broker';
      transport = broker ? 'tcp' : 'relay';
      void read(h);
    } catch {
      reset();
      error = 'Cannot start this chat. Check the saved route and pairing.';
    }
  }

  async function connect() {
    if (opening || live) return;
    if (relay && !installation) {
      error = 'Choose a verified relay installation.';
      return;
    }
    opening = true;
    error = '';
    const prior = handle;
    try {
      const h =
        broker && prior
          ? await service.ResumeBroker(profile, prior.chat_id, deny)
          : udp
            ? await service.OpenDirectUDP({
                profile_id: profile,
                contact_id: contact,
                local_address: localUDP,
                peer_address: peerUDP,
                previous_chat_id: prior?.chat_id ?? '',
                listen,
              })
            : await service.OpenChat({
                profile_id: profile,
                contact_id: contact,
                address: relay ? relayAddress : address,
                relay_installation: relay ? installation : '',
                listen,
                previous_chat_id: prior?.chat_id ?? '',
                deny_fallback: deny,
              });
      if (destroyed || !opening || h.profile_id !== profile || h.contact_id !== contact) {
        await command(h, 'close');
        return;
      }
      handle = h;
      interrupted = false;
      status =
        (udp
          ? 'Bound local UDP socket '
          : broker
            ? 'Contacting broker '
            : relay
              ? 'Contacting relay '
              : listen
                ? 'Listening on '
                : 'Connecting to ') + h.address;
      void read(h);
    } catch {
      opening = false;
      error = 'Cannot open this chat. Check the address and contact.';
    }
  }

  async function act(action: ChatAction) {
    const h = handle;
    if (!h || !live) return;
    const body = action === 'send' ? text : '';
    const sending = attachment;
    const id =
      action === 'approve_pair' || action === 'decline_pair' ? (proposal?.request_id ?? '') : '';
    if (id) proposal = undefined;
    error = '';
    if (action === 'pair') pending = true;
    try {
      if (saved && action === 'send') {
        await command(h, 'send_paired', sending, body);
      } else {
        await command(h, action, id, body);
      }
      if (handle?.chat_id === h.chat_id && action === 'send' && attachment === sending) {
        message('You', body);
        if (body === text) text = '';
      }
    } catch {
      if (handle?.chat_id === h.chat_id) {
        if (action === 'pair') pending = false;
        error = 'Chat operation could not be completed.';
      }
    }
  }

  async function selectRevocation() {
    try {
      const q = await service.RevokePair(profile, contact);
      if (destroyed || q.contact_id !== contact)
        await service.ConfirmRevocation(profile, q.request_id, false);
      else revoke = q;
    } catch {
      error = 'No current pairing selected.';
    }
  }
  async function confirmRevocation(accept: boolean) {
    if (!revoke) return;
    const id = revoke.request_id;
    revoke = undefined;
    try {
      await service.ConfirmRevocation(profile, id, accept);
      if (accept) {
        reset();
        routeRevision++;
        status = 'Pairing revoked.';
      }
    } catch {
      error = 'Pairing could not be revoked.';
    }
  }
</script>

<section>
  <h2>Chat</h2>
  <p>Contact <code>{contact}</code></p>
  {#if inviting}
    <Invitation
      {service}
      {profile}
      {contact}
      onStart={invited}
      onCancel={() => (inviting = false)}
    />
  {:else if !live && !opening}
    {#if broker}
      <p>UDP broker <bdi>{handle?.address}</bdi></p>
    {:else}
      <label
        >Connection <select disabled={interrupted} bind:value={transport}>
          <option value="tcp">Direct TCP</option>
          <option value="udp">Direct UDP for a paired contact</option>
          <option value="relay">Verified relay for a paired contact</option>
        </select></label
      >
      <label
        >Role <select disabled={interrupted && relay} bind:value={listen}
          ><option value={true}>Listen</option><option value={false}>Dial</option></select
        ></label
      >
      {#if relay}
        <label
          >Relay installation ID <input disabled={interrupted} bind:value={installation} /></label
        >
        <label>Relay address <input disabled={interrupted} bind:value={relayAddress} /></label>
      {:else if udp}
        <p>
          Agree on both addresses and ports with your paired contact. Direct UDP never falls back to
          an unpaired connection.
        </p>
        <label>Local UDP address <input bind:value={localUDP} /></label>
        <label>Peer UDP address <input placeholder="192.0.2.1:7000" bind:value={peerUDP} /></label>
      {:else}
        <label>TCP address <input bind:value={address} /></label>
      {/if}
    {/if}
    {#if !udp}
      <label
        ><input type="checkbox" bind:checked={deny} /> Never replace an unavailable chat with a new session</label
      >
    {/if}
    <button onclick={connect}>{interrupted ? 'Reconnect' : 'Start chat'}</button>
    {#if !interrupted}
      <button onclick={() => (inviting = true)}>Create or use an invitation</button>
    {/if}
  {/if}
  <p role="status">{status}</p>
  {#if !inviting && !interrupted}
    {#key routeRevision}
      {#each kinds as kind}
        <SavedRoute
          {service}
          {profile}
          {contact}
          {kind}
          available={!opening && !live && !handle}
          suggested={paired && fromInvite && handle && (kind === 'broker') === broker
            ? { address: handle.address, installation }
            : undefined}
          start={startSaved}
        />
      {/each}
    {/key}
  {/if}
  {#if opening && handle && !interrupted && !saved && !udp}
    {#if expires}
      <ShareInvitation {service} chat={handle} {expires} />
    {/if}
    {#key handle.chat_id + comparison}<Comparison
        {service}
        chat={handle}
        onDone={() => comparison++}
      />{/key}
  {/if}
  {#if live}
    <div role="log" aria-label="Messages">
      {#each messages as m}<p><strong>{m.who}</strong> <bdi>{m.text}</bdi></p>{/each}
    </div>
    <form
      onsubmit={(e) => {
        e.preventDefault();
        void act('send');
      }}
    >
      <label>Message <input required bind:value={text} /></label>
      <button>Send</button>
    </form>
    {#if proposal}
      <h3>Approve permanent pairing?</h3>
      <p>
        Allow this contact to reconnect after a connection loss. This does not enable any service.
      </p>
      <h4>Your fingerprint</h4>
      <p lang="en">{proposal.own_fingerprint}</p>
      <h4>Peer fingerprint</h4>
      <p lang="en">{proposal.peer_fingerprint}</p>
      <button onclick={() => act('decline_pair')}>Decline</button>
      <button onclick={() => act('approve_pair')}>Approve permanent pairing</button>
    {:else if pending}
      <button onclick={() => act('cancel_pair')}>Cancel pairing</button>
    {:else if !paired}
      <button onclick={() => act('pair')}>Request pairing</button>
    {/if}
  {/if}
  {#if handle}<button onclick={cancelChat}>{opening ? 'Cancel attempt' : 'Close chat'}</button>{/if}
  {#if revoke}
    <h3>Revoke pairing and end all chats with this contact?</h3>
    <p lang="en">{revoke.peer_fingerprint}</p>
    <button onclick={() => confirmRevocation(false)}>Cancel</button>
    <button onclick={() => confirmRevocation(true)}>Revoke pairing</button>
  {:else}
    <button onclick={selectRevocation}>Review pairing for revocation</button>
  {/if}
  {#if error}<p role="alert">{error}</p>{/if}
</section>

<style>
  section {
    overflow-wrap: anywhere;
  }
  p[lang] {
    line-height: 1.6;
    white-space: pre-wrap;
  }
  [role='log'] {
    max-height: 18rem;
    overflow: auto;
  }
  label {
    display: block;
    margin-block: 0.6rem;
  }
</style>
