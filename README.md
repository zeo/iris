<p align="center">
  <img src="docs/banner.png" alt="iris" width="360">
</p>

A firewall and network monitor for Windows and Linux. Iris watches application
network traffic and puts you in control of what is allowed to
connect: per-app allow and block rules, a live view of what every process is
talking to, and a running history of how much each one uses.

<p align="center">
  <img src="docs/activity.png" alt="Activity: live per-app traffic" width="820"><br>
  <img src="docs/graph.png" alt="Graph: bandwidth over time, per adapter" width="820">
</p>

Built native: a small privileged engine (a Windows service, or a systemd unit on
Linux) does the real work with the OS filtering layer and kernel network events,
and an unprivileged ceri UI drives it over a local, access-controlled socket.
Monitoring and rules keep running with the window closed. A rule change goes
through a separate admin-only channel with an elevation prompt (UAC on Windows,
polkit on Linux). A desktop account can be authorized once, under Settings,
Rule changes. After that the engine takes rule changes from that account in the
active desktop session without a prompt. A live connection prompt can decide
only its own pending alert through the active desktop session.

## What it does

- **Protect**: per-app allow and block rules, so a blocked app stays blocked
  whether or not the UI is open. Windows enforces them at the Filtering Platform;
  Linux decides each new connection in the engine behind an nftables queue.
  Decisions made from a live connection prompt apply immediately. Other rule
  changes ask for elevation unless the account is authorized. Rules can be
  narrowed to a remote address or network, a port range, or TCP or UDP, and can
  last an hour, a day, or until restart. New apps are held until you answer
  (ask), let through and reported (allow and notify), or everything off the
  machine is blocked (lockdown). On Windows an app can also connect without
  asking when its publisher's signature checks out, an updated app keeps the
  answer its older version got, and Iris warns before you block a part of
  Windows that every other app needs to get online.
- **Profiles**: rule sets and a firewall mode that switch with the network,
  recognized by the gateway's hardware address.
- **Limits**: per-app upload caps, through QoS policies on Windows and an htb
  class per app on Linux, keyed by a mark the engine puts on each new flow.
  Download caps are Windows only: the engine paces the app's inbound packets
  through the bundled WinDivert driver, which loads only while a download cap
  exists and steps aside while a known game anti-cheat (Vanguard, Easy
  Anti-Cheat, BattlEye, FACEIT) runs.
- **Activity**: a live table of every app's up and down rate, open connections,
  and the remote endpoints it is talking to. Open a connection for its host name,
  network scope, country, and a one-click kill.
- **Graph**: a scrolling picture of bandwidth over time, total and per app, with
  live and historical ranges and a live split by adapter (Ethernet, Wi-Fi, VPN).
- **Usage**: rolling history of how much each app has sent and received, plus
  per-adapter totals and the hosts each app exchanged data with, downsampled as
  it ages so the store stays small, with CSV export and an optional data-plan
  cap warning. The tray icon can draw live throughput.
- **Alerts**: the first time a new program reaches the network, Iris flags it
  and shows a card at the bottom-right of the primary monitor. Show every
  alert, only the questions, or nothing: the switch is at the top of Alerts, in
  Settings, in the tray, and behind the bell on each card. Watched addresses raise a flag the moment
  anything contacts them. Iris also flags a decided app replaced on disk by a file its publisher did
  not sign, a
  minute of traffic far above an app's usual, an established app reaching a new
  domain, and a gateway answering from a new hardware address. Prompts take
  input only on their own cards and wait out exclusive fullscreen.
- **Plugins**: optional extensions run out of process in a restricted sandbox,
  with capabilities limited to the powers you approve. A plugin can annotate endpoints, raise
  alerts, suggest firewall rules for your review, and show its own panel tab.
- **Settings**: throughput units, which alerts show on screen, the tray graph, the
  firewall mode, network profiles, rule changes without a prompt, the data plan
  cap, launch at login, and one-click install or removal of the background
  engine.

Endpoint enrichment (network scope and the watchlist today, more via plugins)
is resolved in the engine and shown on the connection detail drawer.

Rules can be backed up to a JSON file and restored from one. A restore always
runs elevated, one prompt for the whole file, even on an authorized account. To
watch addresses, put one IP or CIDR per line (with `#` comments) in the
watchlist file (`%ProgramData%\Iris\watchlist.txt` on Windows,
`/var/lib/iris/watchlist.txt` on Linux); matching endpoints get a danger badge
and an alert on first contact.

## If Iris locks you out

Uninstalling Iris removes its firewall filters. If a machine is offline and
Iris is already gone, versions up to 0.3.0 may have left theirs behind. Any of
these lifts them:

- Run the offline setup of a current Iris. It needs no connection, and the
  engine clears old filters when it starts.
- If `iris-engine.exe` is still on disk, in the `engine` folder of the
  installation, run `iris-engine.exe --clear-firewall` from an elevated prompt.

With Iris still installed, stopping the Iris Engine service turns its firewall
off until the service starts again.

## Plugins

Iris extends through out-of-process plugins rather than code in the engine. A
plugin is a normal executable installed under the plugins directory
(`%ProgramData%\Iris\plugins\<id>\` on Windows, `/var/lib/iris/plugins/<id>/` on
Linux) with a `plugin.json` manifest declaring what it wants: capabilities (observe
traffic, annotate endpoints, raise alerts, suggest rules, show a panel) and the
exact hosts it needs to reach. Nothing runs until the user reviews that
declaration in the Plugins tab and enables it. Approving or enabling a plugin
takes the same authority as a rule change: an elevation prompt, or none on an
authorized account. Turning a plugin off needs neither.

The sandbox is enforced by the service, not trusted to the plugin. On Windows
each child runs under a restricted low-integrity token with every privilege
stripped; on Linux it runs as a dedicated unprivileged account with no new
privileges and capped resources. Its network access is pinned to consented
endpoints through the Filtering Platform on Windows and a private cgroup-v2
nftables boundary on Linux. Linux plugins share one sandbox account while
retaining separate network grants; an empty egress list means no network at all.
A plugin cannot change firewall rules. The strongest thing it can do is file a
rule proposal, which sits in Protect until the user accepts it through the same
route as a manual rule. Panels are declarative: a plugin returns data widgets
and the UI renders them with its own primitives, so no plugin code ever runs in
the interface.

Plugin authors implement one trait from the `iris-plugin` crate and call
`run()`; the SDK handles the pipe, the handshake, and delivery.

## Layout

```
crates/iris-core          platform-neutral models, engine traits, aggregation
crates/iris-ipc           framed wire protocol shared by the service and UI
crates/iris-platform-win  Windows backend: ETW capture, WFP filters, connections
crates/iris-platform-linux Linux backend: sock_diag, NFQUEUE, nftables, systemd
crates/iris-plugin        the SDK plugin authors build against
crates/iris-store         SQLite history, usage rollups, and alerts
service                   the privileged Windows/systemd engine host
app                       the ceri + SolidJS desktop UI
```

The engine is written against traits in `iris-core`; Windows and Linux provide
platform implementations behind the same service surface.

## Installing

Download the latest release from the repository's Releases page. On Windows or
Linux, run the online or offline setup. It installs the app and the background
engine together. If the engine is not running, the app offers to install it.

## Building

Requires a recent stable Rust toolchain, Node 22, and pnpm 9.

```
cd app
pnpm install
pnpm build          # the pages the host compiles in
cargo build --release -p iris-service -p iris-app
```

A debug build loads the pages from the Vite dev server instead, so run
`pnpm dev` next to `cargo run -p iris-app` and page edits apply without a
rebuild.

## Contributing

Build steps, the checks to run, and how to send a change are in
[CONTRIBUTING.md](CONTRIBUTING.md). Security issues go through private reporting,
see [SECURITY.md](SECURITY.md).

## Credits

IP-to-country data is DB-IP's [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite),
licensed under CC-BY-4.0.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at
your option. Bundled third-party data is credited in [NOTICE](NOTICE).

## Status

Working: the instrument shell, live per-app/per-process Activity with connection
drill-down, host names, and endpoint enrichment; the scrolling bandwidth graph
over live and historical ranges with a per-adapter split; allow/block rules
enforced through WFP on Windows and an nftables queue on Linux, with JSON backup
and restore; usage history with per-adapter totals and CSV export; first-seen,
watchlist, and watcher alerts as cards; the sandboxed plugin runtime with
consent, egress pinning, rule proposals, and panel tabs; a settings surface; and
the self-installing background service with signed auto-updates.
