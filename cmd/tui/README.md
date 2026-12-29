# Kamune terminal chat

The terminal client supports direct TCP and relay connections. Use Bus
or the daemon for direct UDP and broker invitations.

## Start the client

Configure [relay access](../relay/README.md#access-settings-for-v3-clients)
locally before launch. From `cmd/tui`, for a public relay, use

```sh
go build -o tui .
export KAMUNE_V3_RELAY_ACCESS=public
./tui -mode create -db "$HOME/kamune-v3-chat"
```

Enter a nonempty passphrase at the terminal. Use `-mode reopen` with
the same path next time. Add `-change-passphrase` to rotate the passphrase
and exit. Use `-mode incognito` without a path for a temporary identity.
Keep your previous installation and database separate. The client refuses
older databases without converting them.

## Chat with a new contact

1. Enter `/new` on each device. On one device use `/listen IP:PORT`.
   On the other use `/dial IP:PORT` with the listener's reachable address.
2. Compare every sentence in your fingerprint with the other device's
   peer fingerprint over an independently authenticated channel. Repeat
   in the opposite direction. Decline any mismatch.
3. Send a message after the conversation opens. Use `/pair` on both
   devices to request persistent pairing. Approve only after checking the
   displayed identities. Wait for confirmation on each device.
4. Use `/contacts` and `/select CONTACT` to return to a saved contact.
   After interruption, use `/reconnect dial IP:PORT` or
   `/reconnect listen IP:PORT` for TCP, or `/reconnect` for the same
   relay. Use `/revoke` to retire a pairing.

Enter `/help` for recovery, replacement and history commands. Press
Esc to decline a pending comparison. Use `/quit` to exit.

## Relay invitations

Use a nonzero local installation ID of 32 lowercase hex digits. Obtain
the full Base64 public identity from the operator's `-public-identity`
output and the constrained URL from `-identity`. Verify all four
fingerprint sentences over an independently authenticated channel.

- `/invite INSTALLATION IDENTITY URL MINUTES` creates an invitation.
- `/join INSTALLATION IDENTITY` prompts privately for a link.
- `/replace-deployment INSTALLATION NEW-IDENTITY URL MINUTES` shows the
  previous and new fingerprints. Confirm with the displayed `rotate`
  challenge to replace the selected installation and start a new
  invitation. Canceling the invitation cannot undo a saved replacement.

For ordinary use of a verified installation, enter `-` for the identity.
Use `/share` only when ready to disclose the one-time link. Peer
verification and pairing remain separate decisions.

## Offline v3 profile check

From `cmd/tui`, build with
`go build -tags kamune_v3_profile -o tui-profile .`. Run
`./tui-profile -mode create -db PATH` with a fresh path, then
`./tui-profile -mode reopen -db PATH`. Enter the passphrase at the
terminal. Each invocation prints your own fingerprint and closes the
profile. Use `-mode incognito` without a path for an ephemeral identity.
This build has no chat or peer verification commands.
