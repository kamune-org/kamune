# Kamune daemon

The daemon speaks [JSON over stdio](../../docs/DAEMON.md). It supports
direct TCP, paired UDP, relays and UDP brokers. Applications must display
the full English fingerprints and collect explicit verification decisions.

## Start a temporary session

Choose [local relay access](../relay/README.md#access-settings-for-clients).
For public relays, leave the endpoint and key file settings empty. Run
these commands from `cmd/daemon`.

```sh
go build -o daemon .
KAMUNE_V3_RELAY_ACCESS=public ./daemon <<'EOF'
{"type":"cmd","cmd":"open_storage","id":"1","params":{"mode":"incognito","path":""}}
{"type":"cmd","cmd":"shutdown","id":"2","params":{}}
EOF
```

The first command emits `ready` with a temporary profile ID and your
fingerprint. The second closes the profile and acknowledges shutdown.
The daemon sends no unsolicited greeting.

## Persistent clients

Use `create` at a fresh location, then `reopen` on later runs. Supply a
nonempty passphrase through the protected stdio channel or unlock with
a previously saved OS keychain entry. There is no import or in-place
upgrade. Leave incompatible databases at their original paths.

See the [schemas and response table](schema/README.md) and
[workflow guide](../../docs/DAEMON.md) for invitation onboarding,
contact replacement, pairing, recovery, history and passphrase changes.
