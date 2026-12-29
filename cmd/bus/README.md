# Bus — Kamune Chat GUI

A cross-platform graphical chat client for the Kamune secure messaging
protocol, built with [Wails](https://wails.io/) v3 and Svelte. Wails shows
the frontend in the system web view: WKWebView on macOS, WebView2 on Windows
and WebKitGTK 6.0 on Linux.

## Build and start

The normal desktop build embeds the v3 frontend and binds the profile
and chat service. Configure
[local relay access](../relay/README.md#access-settings-for-v3-clients)
before starting Bus. For public relays, from `cmd/bus`, run

```sh
wails3 build
export KAMUNE_V3_RELAY_ACCESS=public
```

Launch the built application from that environment. For private access,
configure the authorized endpoint and key file as well. The desktop
client refuses a development frontend. Rebuild after frontend changes.

## First conversation

1. Select **Create a new database** at a fresh path. Enter and confirm
   a nonempty passphrase. Saving it in the OS keychain is optional.
   Reopen this v3 store next time. Older databases stay separate.
   Incognito uses a temporary identity and keeps no persistent data.
2. Choose **New contact**. Start a direct TCP chat or use a one-time
   relay or broker invitation. Check the deployment fingerprint with
   its operator before approving first use or replacement. Only share
   an invitation when the service reports it ready.
3. Check all four sentences in each direction over a separate,
   authenticated channel. Your fingerprint must match the peer
   fingerprint on the other device. Decline if any word or number differs.
4. Pair separately on both devices to allow future reconnects. Choose
   a relay or broker route for the saved contact, or supply both socket
   addresses for direct paired UDP. Disabling a route preserves pairing.
   Revoking the pair retires its reconnect rights.

Replacing a contact leaves its previous messages in a read-only archive
under the old fingerprint. A full history preserves saved messages and
warns when new ones cannot be stored.

## Prerequisites

- Go 1.27 or later
- Node.js 20 (20.19 or later), 22 (22.12 or later) or 24 and later, with
  npm: the versions Vite 8 and its Svelte plugin support
- Wails v3 CLI, at the version in `go.mod`:
  `go install github.com/wailsapp/wails/v3/cmd/wails3@v3.0.0-beta.23`

Platform-specific WebView dependencies (`wails3 doctor` reports what is
missing):

- **macOS**: Xcode Command Line Tools (`xcode-select --install`)
- **Windows**: WebView2 runtime (included in Windows 11)
- **Linux**: a C compiler, pkg-config, and the development packages of GTK 4
  (4.14 or later) and WebKitGTK 6.0, which Wails v3 links unless it is built
  with the `gtk3` tag; the bus build tasks do not set it. On Debian 13 or
  Ubuntu 24.04 and later:
  `sudo apt install build-essential pkg-config libgtk-4-dev libwebkitgtk-6.0-dev`.
  The built app needs `libgtk-4-1` and `libwebkitgtk-6.0-4` at run time.

## Offline v3 profile check

From `cmd/bus`, install the frontend dependencies and use the Wails v3
CLI to build the separate desktop profile window.

```sh
npm ci --prefix frontend
npm run check:profile --prefix frontend
go build -tags kamune_v3_profile -o bus-profile .
```

The window can open an existing v3 profile, create one at a fresh path
or start incognito. It displays your own fingerprint. Close the window
before opening the same store in another client. Only profile selection,
cancellation and unlock are bound to this window.
