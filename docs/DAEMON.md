# Kamune v3 daemon protocol

Build the [daemon](../cmd/daemon/README.md) and configure
[relay access](../cmd/relay/README.md#access-settings-for-v3-clients)
before starting it. The default executable speaks v3 only. An older
database, command or peer cannot trigger a downgrade.

## Request lifecycle

Write one UTF-8 JSON object per line to stdin. Use all four fields in the
[command schema](../cmd/daemon/schema/command-envelope.schema.json).
Every command needs a nonempty string ID and a params object. Reject
duplicate keys. The limit is 1 MiB including the line ending.

```text
client   -- open_storage(create or reopen) --> daemon
client  <-- response(selection_id, path) ----  daemon
client   -- submit_passphrase -------------> daemon
client  <-- ready(profile_id) --------------  daemon
client   -- open_chat ---------------------> daemon
client  <-- response(chat_id) --------------  daemon
client  <-- verify_peer(request_id) --------  daemon
client   -- verify_response ---------------> daemon
client  <-- response + chat_update ---------  daemon
```

Keep reading stdout while requests are outstanding. The
[event schema](../cmd/daemon/schema/event-envelope.schema.json) and
[payload table](../cmd/daemon/schema/README.md#schema-selection) describe
the replies and asynchronous events. The diagram shows a new contact.
Do not assume a fixed order between replies and updates. Keep passwords,
links, identities and messages out of logs.

## Opening a profile and comparing identities

- Send `open_storage` with `mode` and `path`. Choose `create` or
  `reopen` explicitly. An empty path uses `KAMUNE_DB_PATH`, then
  `~/.config/kamune-v3/db`. On macOS the store path is a directory.
  Existing v2 stores are refused without migration. For `incognito`,
  supply an empty path and expect `ready` immediately.
- For persistent storage, the `response` contains the selected path and
  an opaque `selection_id`. Send `submit_passphrase` with that ID,
  `passphrase`, `use_keychain` and `save_to_keychain`. Supply a nonempty
  passphrase or, on reopen, set `use_keychain` and leave the passphrase
  empty. Loading and saving in one command is invalid. A failed unlock
  leaves the previous profile active. A new selection invalidates the
  earlier ID.
- `ready` includes a fresh `profile_id` for the active lifetime and the
  complete `own_fingerprint`. Its `saved` flag
  reports whether this request saved the passphrase. A failed keychain
  save leaves the database open. The v3 service uses a separate OS
  keychain namespace and the store ID as the account.
- `verify_peer` carries the local `contact_id`, the role, pin status,
  the local `chat_id` when available, both English fingerprints and a
  one-use `request_id`. Compare all
  four sentences for each identity over an independent channel. Reply
  using `verify_response` with `request_id` and `accepted`. A successful
  reply acknowledges the answer only. Reopening closes the previous
  chats and invalidates outstanding verification requests.

## Direct connections and services

- Use `open_chat` with `profile_id`, a local `contact_id` (a nonzero
  16-byte value in lowercase hex), an empty `relay_installation`,
  a numeric TCP `address` with port, `listen`, an empty `pairing`,
  `deny_fallback` and an empty `previous_chat_id`. Port zero asks the
  listener to pick a port. The response gives the bound address and a
  fresh local `chat_id`. Answer `verify_peer` for that chat. Wait for a
  `chat_update` with kind `new` or `continued` before sending. Only this
  event identifies the authenticated session.
- For paired direct UDP, use `open_direct_udp` with `profile_id`,
  `contact_id`, `listen`, `local_address`, `peer_address` and an empty
  `previous_chat_id`. Arrange numeric IPs and ports of the same family
  independently. Local port zero selects a free port. The response
  reports the local socket. The listener sends NAT kicks to the given
  peer endpoint and accepts only that IP, allowing a mapped source port.
  Both roles require the current pair and verify the pinned identity.
  A failed dial path reports `udp_path_failed`. After `interrupted`,
  repeat this command on both sides using each side's own interrupted
  chat handle. Roles and endpoints may change. There is no unkeyed
  retry, automatic service search or fallback to a new session.
- For a paired contact, set `relay_installation` to an already verified
  local installation ID and `address` to its associated relay endpoint.
  Use the configured relay access policy. Wait for `relay_listening` on
  the listening side before dialing. To reconnect, repeat the same
  installation, address (including any deployment constraint) and role.
  This requests one bounded search. An unchanged paired reconnect checks
  both identities without another comparison prompt. A rejected relay
  reply is `relay_handshake_rejected`. A rejected peer handshake is
  `handshake_rejected`.

## Invitations

- To create or use a one-time invitation, call `begin_invitation` with
  `profile_id`, `contact_id`, `installation` (a local nonzero 16-byte
  ID in lowercase hex), `deployment`, `issue`, `address`, `expires`,
  `link`, `pairing` and `allow_private_peers`. For a new installation, obtain
  its complete public deployment identity independently and supply it in
  standard Base64. Leave `deployment` empty to use the existing pin.
  A link alone cannot enroll or replace an installation.
  - To issue, set `issue` to true. Supply the relay or UDP broker
    address, an expiry in Unix seconds within 24 hours and an empty
    link. To redeem, set `issue` to false, supply the exact invitation
    link, leave the address empty and set the expiry to zero.
  - Leave `allow_private_peers` false by default. For a UDP broker only,
    true permits private or shared-carrier destinations when the
    authenticated local mapping belongs to that group too.
  - Preview is local. Check the returned address, expiry, service and
    inviter fingerprints. Independently compare the four service
    sentences before enrolling. Use `confirm_invitation` with
    `profile_id`, `request_id` and `accepted`. Declining returns
    `status` of `declined`. Approval starts one attempt and returns a
    chat handle. A new preview replaces any pending one in the profile.
    Peer verification and permanent pairing are separate decisions.
  - For creation, wait for `invitation_ready` and show its `expires`
    value. This is the effective deadline accepted by the service.
    Other chat updates use zero. Only an explicit `share_invitation`
    with `profile_id` and `chat_id` returns the complete `link`. Treat
    it as secret. If presenting a QR code, use the same bytes. Exclude
    commands and responses containing links from logs and history.
    A close response with `status` of `canceled_locally` ends local
    participation. Remote cancellation is unconfirmed.

## Pairing and reconnect

- Leave `pairing` empty for ordinary chats and invitations. For a
  verified contact, select `recheck` or `recovery` locally on a fresh
  direct TCP connection or a new relay or broker invitation. Never
  supply a prior chat or a reusable route. Check the purpose in the
  invitation preview. The link grants no recovery rights. Complete
  `verify_peer` first. Answer each subsequent question with
  `chat_command` and its own one-use `request_id`.
  - Use `recheck` when the pair may still agree. A blocked endpoint
    asks `recheck_request`. Use `approve_recheck` or `decline_recheck`.
    Only a successful `new` with matching generations lifts suspension.
  - For a lost or mismatched pairing select `recovery` on both sides.
    Both users decide on `recovery_request` with `approve_recovery` or
    `decline_recovery`. Verified disagreement suspends any retained
    pairing even on refusal. A `recovery` event opens a separate
    conversation with no previous history or reconnect rights.
  - To pair again in that conversation, use `replace_pair`. Both users
    must answer `replace_request` with `approve_replace` or
    `decline_replace`. Only `paired` reports local commitment. The old
    sessions lose reconnect rights. Existing contact pins stay intact.
    After `pair_canceled` or `pair_failed`, the chat can continue.
    Start a fresh recovery connection to try replacement again.
- Use `get_contacts` with the current `profile_id` to list verified
  contacts even when history is off. Each entry includes its local
  `contact_id`, `peer_fingerprint`, `paired` and `pair_eligible`. A
  suspended pair remains listed with `pair_eligible` false. Check
  service preferences separately.
- For a confirmed contact, use `get_route` with `profile_id`,
  `contact_id` and `service` (`relay` or `broker`). Use `set_route` with
  these fields plus `installation`, `address` and `allow_private_peers`
  to save an already verified endpoint. Keep the last field false
  unless explicitly opting in for that broker. Both commands return
  `route` and the local `listen` direction. An empty address and
  installation with `allow_private_peers` false disable that service.
  The two preferences are independent. Setting one starts no network
  activity. Changing it cancels pending work and future retries on the
  old route while preserving the pairing and any attached chat.
- After opening or reopening storage, use `start_paired` with
  `profile_id`, `contact_id`, `service` and `deny_fallback` on both
  clients. For a relay, start the listener first and wait for
  `relay_listening`. Either side can register first with a broker.
  The initial `new` event identifies a fresh authenticated session.
  The client automatically verifies both stored identities.
- Chats opened by `start_paired` use `chat_command` with action
  `send_paired`, the current `chat_id` and `profile_id`, the latest
  attachment's `request_id` from `new` or `continued`, and `text`.
  After eligible loss, pause sending at `reconnecting`. The same
  chat handle reports `continued` or an allowed fallback `new` with
  a fresh `request_id`. Never replay an earlier send. A disabled
  route reports `route_disabled` when pending work stops or the
  connection is lost. Use `close` to cancel the chat or retry.
- After a paired UDP invitation chat reports `interrupted`, call `resume_broker`
  on each side with `profile_id`, `previous_chat_id` and
  `deny_fallback`. The peer owner chooses the stable direction and
  rechecks the original installation and contact. The response gives a
  fresh local chat handle. Wait for `continued` or `new`.
  `service_untrusted`, `broker_setup_failed`, `broker_busy`,
  `broker_quota`, `broker_match_failed` and `broker_path_failed` are
  separate from peer verification failures. `broker_uncertain` means
  the remote outcome is unknown. Use a fresh one-time invitation.
- Send `chat_command` with the profile and chat IDs, `action`, `text`
  and `request_id`. Leave unused fields empty. Use `send` for text on
  chats opened manually or through an invitation.
  Incoming `message` updates carry Base64 data. Use `pair` to request
  permanent pairing. Both peers decide independently on `pair_request`
  using the displayed fingerprints and their own one-use request IDs
  with `approve_pair` or `decline_pair`. Use `cancel_pair` to withdraw.
  Only `paired` reports local commit. This enables no service.
- After a direct `interrupted` event, arrange an address and roles
  again. For direct TCP or relay, pass the interrupted chat's ID as
  `previous_chat_id` to `open_chat` on each side. This
  consumes the interrupted handle. An authenticated `continued` keeps
  the session and history. `deny_fallback` forbids an agreed `new`
  outcome. Use `close` to end a chat or abandon an attempt. If the
  closing frame is lost, the remote peer sees an interruption.
- To revoke pairing, send `revoke_pair` with `profile_id` and
  `contact_id`. Check the peer fingerprint, then send
  `confirm_revocation` with the profile ID, `request_id` and `accepted`.
  Approval ends the contact's chats and retires pending reconnects.

## Contacts and local data

- To replace a pin, send `replace_contact` with `profile_id`, the local
  `contact_id` and `identity`, the complete RFC007 identity encoded in
  standard Base64. The response presents the previous, candidate and
  local fingerprints. After independent comparison, use the separate
  `confirm_replacement` command with `request_id` and `accepted`.
  Approval ends the affected chats and requires a fresh connection and
  fresh pairing. An ordinary verification answer cannot replace a pin.

- Use `get_history` with the current `profile_id`. Continued connections
  share a session ID. A new owner number marks a continuation. Messages
  contain Base64 data and display timestamps. Replaced identities keep
  separate read-only archives labelled with their original fingerprint.
  The store stops saving when a whole message would exceed 1,024
  entries or 256 KiB of encoded history. It preserves saved messages
  and reports the first failure in a `history_warning` event with the
  profile ID and code. The warning also appears on subsequent reads.
- Use `get_settings` with `profile_id`, or `set_settings` with that ID
  and the complete `settings` object. These preferences are local to the
  daemon. Setting `disable_history` stops new saves without clearing
  shared history or affecting session, pairing or verification state.

- Close chats and connection attempts, then use `change_passphrase`
  with `profile_id`, `old_passphrase`, `new_passphrase` and
  `save_to_keychain`. Both passphrases must be nonempty and different.
  An error leaves the passphrase unchanged. A response with `changed`
  true means the new passphrase applies even if `keychain` reports
  `failed` or `unchanged`. If `reopen` is true, reopen manually.
  Otherwise the OS entry is updated or removed according to the flag.
  Existing backups still require their previous passphrase. Only the
  selected database is authoritative after interruption. Never promote
  a temporary sibling. Platforms that cannot replace a locked database
  safely refuse the operation.


## Shutdown

Send `shutdown` with empty parameters. Drain stdout through the final
response or error. Closing stdin cancels pending work and ends the
process. Interrupting a connection does not confirm delivery of a message.

Run the executable interoperability check from `cmd/daemon` with
`go test -run '^TestV3IntegrationEndToEnd$' .`.
