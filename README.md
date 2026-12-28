<p align="center">
  <img src="docs/banner.png" alt="iris" width="360">
</p>

A firewall and network monitor for Windows and Linux. Iris shows what every app
is connecting to and how much data it uses, and lets you allow or block each one.

<p align="center">
  <img src="docs/activity.png" alt="Activity: live per-app traffic" width="820"><br>
  <img src="docs/graph.png" alt="Graph: bandwidth over time, per adapter" width="820">
</p>

## Installing

Download the online or offline setup for Windows or Linux from the
[latest release](https://github.com/zeo/iris/releases/latest) and run it. It
installs the app and the background engine. If the engine isn't running, the app
offers to install it.

## Features

### Rules

Block or allow an app, optionally only for one remote address or network, a port
range, or TCP or UDP. A rule can last an hour, a day, or until restart. Rules can
be saved to a JSON file and restored from one.

The firewall mode decides what happens to an app without a rule:

- ask: hold it until you answer
- allow and notify: let it through and tell you
- lockdown: block everything that leaves the machine

On Windows, apps with a valid publisher signature can connect without asking.
This is on for a new installation and off when you update from 0.3.0 or older; the
switch is in Settings, Firewall. An updated app keeps the answer its older version
got. Iris warns you before you block a part of Windows that other apps need to get
online.

Profiles switch the rules and the mode when you change networks. Iris recognises
a network by its gateway's hardware address.

### Bandwidth limits

Each app can have an upload cap on Windows and Linux. Download caps are Windows
only and use the bundled WinDivert driver, which is loaded only while a download
cap exists. It pauses while the Vanguard, Easy Anti-Cheat, BattlEye or FACEIT
anti-cheat is running.

### Monitoring

- Activity lists each app's current upload and download rate, its open
  connections and the addresses it is talking to. A connection opens to show its
  host name, network scope and country, with a button to kill it.
- Graph plots bandwidth over time, in total, per app, and live per adapter
  (Ethernet, Wi-Fi, VPN).
- Usage records how much each app and adapter has sent and received, and which
  hosts each app exchanged data with. Older records are kept in less detail to
  limit the size of the database. It exports to CSV and can warn you about a data
  plan cap.

The tray icon can also show live throughput.

### Alerts

Iris shows a card at the bottom right of the primary monitor the first time a
program uses the network. It also reports:

- an app with a rule whose file changed on disk, unless its publisher signed the
  new file
- a minute of traffic far above an app's usual amount
- an established app reaching a new domain
- a gateway answering from a new hardware address
- contact with an address on your watchlist

Settings chooses which of these cards appear. Cards wait while a program is in
exclusive fullscreen, and can be paused from the tray. The Alerts tab has the same
switch, and the bell on each card opens it.

The watchlist is a text file with one IP or CIDR per line and `#` for comments:
`%ProgramData%\Iris\watchlist.txt` on Windows, `/var/lib/iris/watchlist.txt` on
Linux.

## How it works

A privileged engine runs as a Windows service or a systemd unit. It reads network
events from the OS and enforces the rules, so both keep working when the window is
closed. Windows enforces rules through the Windows Filtering Platform. On Linux
the engine decides each new connection through an nftables queue. Upload caps use
QoS policies on Windows and one htb class per app on Linux.

The app itself has no special rights and reaches the engine over a local socket
with access control. Changing a rule asks for elevation: UAC on Windows, polkit on
Linux. Under Settings, Rule changes, you can authorize an account once, and its
later changes in the active desktop session need no prompt. Two cases differ:

- Answering a live connection prompt needs no elevation, but can only decide that
  one alert.
- Restoring rules from a file always asks once for the whole file, even on an
  authorized account.

## If Iris locks you out

Uninstalling Iris removes its firewall filters. Versions up to 0.3.0 could leave
them behind, which can keep a machine offline after Iris is gone. Either of these
removes them:

- Run the offline setup of a current Iris. It needs no connection, and the engine
  clears old filters when it starts.
- If `iris-engine.exe` is still on disk, in the `engine` folder of the
  installation, run `iris-engine.exe --clear-firewall` from an elevated prompt.

With Iris still installed, stopping the Iris Engine service turns its firewall off
until the service starts again.

## Plugins

A plugin can annotate addresses, raise alerts, suggest firewall rules and show its
own tab. It is an ordinary executable in its own folder
(`%ProgramData%\Iris\plugins\<id>\` on Windows, `/var/lib/iris/plugins/<id>/` on
Linux), with a `plugin.json` that lists the capabilities it wants and the exact
hosts it needs to reach.

Nothing runs until you review that list in the Plugins tab and enable the plugin.
Enabling needs the same permission as a rule change. Turning one off does not, and
stops it at once.

The engine sandboxes each plugin. On Windows it runs under a low-integrity token
with every privilege removed, and the Filtering Platform limits it to the hosts
you approved. On Linux it runs as an unprivileged account with capped resources
and its own nftables rules. All Linux plugins share that account, but each has its
own network access. A plugin that lists no hosts gets no network. One that lists a
host by name can also ask your DNS server for any name, which is enough to pass
small amounts of data out, so enable only plugins you trust.

Plugins can't change firewall rules. They can propose one, which waits in Protect
until you accept it. A plugin's tab is made of data that Iris draws itself, so
plugin code never runs in the interface.

To write one, implement the trait in the `iris-plugin` crate and call `run()`.

## Layout

```
crates/iris-core           models, engine traits, aggregation
crates/iris-ipc            wire protocol between the service and the UI
crates/iris-platform-win   Windows backend: ETW capture, WFP filters, connections
crates/iris-platform-linux Linux backend: sock_diag, NFQUEUE, nftables, systemd
crates/iris-plugin         SDK for plugin authors
crates/iris-store          SQLite history, usage and alerts
service                    the privileged engine
app                        the ceri + SolidJS desktop UI
```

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

See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks to run and how to send a change.
Report security issues privately, as described in [SECURITY.md](SECURITY.md).

## Credits

IP-to-country data is DB-IP's [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite),
licensed under CC-BY-4.0.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at
your option. Bundled third-party data is credited in [NOTICE](NOTICE).
