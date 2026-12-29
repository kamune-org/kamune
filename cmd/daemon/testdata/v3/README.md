# Guarded v3 stdio client

The tagged integration process reads one UTF-8 JSON object per line.
It emits nothing at startup. Send `open_storage` with an explicit mode
and path. Create a fresh encrypted profile at a new location, reopen
an existing v3 profile or select incognito with an empty path. Older
databases are left untouched. A failed reopen never implies creation.

Each command has `type` equal to `cmd`, a nonempty string `id`, the
`cmd` name and a `params` object matching the corresponding file in
`commands/`. The input limit is 1 MiB including the newline. Oversized
lines are discarded. There is no legacy command fallback.

An event has `type` equal to `evt`, an `evt` name and `data`. Replies echo
the command ID. A successful persistent selection returns a `response`
with `storage_selection` data. Use that exact ticket in `submit_passphrase`.
Only a successful open emits `ready`. Incognito skips the passphrase.
Discard old handles and pending actions on every new `ready`.

Continue reading events while requests are outstanding. Use the handle
returned by `open_chat` for its `chat_update` and `verify_peer` events.
Compare the full English fingerprints both ways through an independently
authenticated channel. Answer only the displayed request. A response to
`verify_response` acknowledges a decision. Wait for `new`, `continued`
or `recovery` before messaging. Pairing and replacement require separate
approvals. Only `paired` confirms local persistence.

Use `share_invitation` only for explicit sharing. Keep links and credentials
out of logs. The caller configures relay access locally. Private access
requires the exact authorized endpoint. No stdio command sets that policy.

Send `shutdown` with empty parameters and drain output until its final
response or error. Closing stdin also ends the process and cancels all
pending work. Only test binaries expose this path while the client switch
is gated. The separate Bus socket harness is outside this protocol.
