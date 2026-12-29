# netthing

A Fing-style network scanner and monitor. A small Rust **agent** runs on a Raspberry Pi, Mac, Windows or Linux machine on your network. It discovers and identifies devices, watches for changes and runs network tools. You control it from the **mobile app** (iOS and Android) or the built-in web UI.

```
┌──────────────┐  REST + WebSocket   ┌──────────────────────────────┐
│ Mobile app   │ ◄─────────────────► │ netthing agent (Rust)        │
│ (iOS/Android)│   token auth, LAN   │  • discovery & recognition   │
├──────────────┤                     │  • monitoring & alerts       │
│ Web UI / PWA │ ◄─────────────────► │  • tools, speed test         │
└──────────────┘                     │  • SQLite inventory          │
                                     └──────────────────────────────┘
```

## Features

| Area | What it does |
|---|---|
| **Device discovery** | Ping/TCP sweep plus the OS ARP cache (works unprivileged), an active raw ARP sweep when run as root or with `CAP_NET_RAW` on Linux/macOS, and mDNS/Bonjour, SSDP/UPnP and NetBIOS. |
| **Other networks** | Also scans the router's other networks (VLANs such as an IoT or guest network), found automatically or listed in the settings, and any other network the agent's machine is plugged into. See [Other networks](#other-networks-vlans). |
| **Device recognition** | MAC vendor (the full IEEE registry, about 54k prefixes, downloaded automatically on first run), hostname, Bonjour services and TXT records, UPnP model descriptions, web page titles, TLS certificate names, SMB computer names and Windows versions, and open ports are combined into a device type (24 categories), model and OS. It also flags randomized MACs. |
| **Connection details** | Whether each device is wired or on Wi-Fi, its link speed, Wi-Fi standard, band, channel and signal, and the switch port, with how sure that is. It comes from the devices themselves (SNMP, LLDP, Shelly/Tasmota, Kasa/WiZ, the app on your phone) and the agent's own link, so no router integration is needed. |
| **Wi-Fi** | The networks the agent's own radio hears: band, channel, width, standard, signal, security and load. It reads what the system's own scans found: `iw` on Linux, `system_profiler` on macOS (no BSSIDs, and names are withheld without Location Services access), `netsh` on Windows (Location services must be on). |
| **Bluetooth** | The Bluetooth devices the agent's own radio hears with each scan, such as headphones, watches, trackers (AirTags, Tiles), keyboards, TVs and sensors. For each it shows the name, maker, kind and signal, and the network device it's probably part of. Linux agents only (BlueZ). Nothing connects to the devices. |
| **DHCP fingerprinting** | Listens (never answers) for the DHCP requests devices broadcast when they join. They carry the device's own name, a vendor class such as `android-dhcp-14` or `MSFT 5.0`, and its option list. This is how routers name devices whose maker is hidden. |
| **Smart-home discovery** | Asks devices directly using the LAN protocols of TP-Link Kasa, WiZ, Yeelight and Govee, and listens for Tuya/Smart Life broadcasts (the platform behind many cheap plugs and switches), to get the exact model and whether it's a plug or a bulb. |
| **Inventory** | Persistent device list: first/last seen, online/offline status, latency, custom names, types and notes, known/unknown flag. |
| **Alerts** | New device joined, device changed IP, watched (or any known) device online/offline, internet down/restored. Delivered as push notifications to the mobile app, via [ntfy](https://ntfy.sh), or by webhook. |
| **Scheduling** | Scan on an interval, slow down or pause during quiet hours (optionally silencing alerts), and scan at fixed times of day. Between scans the agent is idle: about 25 MB of memory and well under 0.1% of a Pi's CPU. |
| **Internet** | Outage detection with duration, public IP, ISP and location, latency, jitter and packet loss over time, and a speed test (download/upload/latency/jitter and latency under load, via Cloudflare) with history. The router's UPnP status and port forwards, when it has UPnP on. |
| **Tools** | Ping, traceroute, port scan with banner grabbing (122 common ports, or all 65535 from the CLI), DNS lookup and Wake-on-LAN. |
| **Security check** | Flags telnet/FTP, UPnP port forwarding, exposed ADB/Docker/databases, RDP, a plain-HTTP router admin page and unrecognised devices. |
| **Clients** | Mobile app (React Native/Expo), installable web UI (PWA) and CLI. |

Only scan networks you own or have permission to test. Port scans and discovery probes can break the rules, or the law, elsewhere.

### Not (yet) like Fing

- **Blocking or pausing devices.** Fing Agent does this by ARP spoofing. It's intrusive and can destabilise networks, so it's left out.
- **Fing's cloud recognition database.** Recognition here uses local heuristics, which are good for common devices but won't name every IoT gadget.
- **Built-in remote access.** The agent API is plain HTTP on your LAN. To use the app away from home, put the agent behind an HTTPS reverse proxy (see [Remote access](#remote-access)), or put the agent and your phone on [Tailscale](https://tailscale.com) or WireGuard. Don't port-forward 7878 directly.
- **Scanning from the phone itself, and multi-site management.** The app talks to one agent at a time.
- **Bluetooth on macOS and Windows agents.** Only Linux agents list Bluetooth devices so far.

## Agent

### Install

Download a build for your platform from the [Releases page](https://github.com/vwillcox/netthing/releases) (built by `.github/workflows/release.yml`; `SHA256SUMS` lists the checksums), or build from source with a recent stable Rust:

```sh
cd agent
cargo build --release          # binary at target/release/netthing
```

| Platform | Target |
|---|---|
| Raspberry Pi (64-bit OS) | `aarch64-unknown-linux-gnu` |
| Raspberry Pi (32-bit OS) | `armv7-unknown-linux-gnueabihf` |
| Linux PC | `x86_64-unknown-linux-gnu` |
| macOS (Apple silicon / Intel) | `aarch64-apple-darwin` / `x86_64-apple-darwin` |
| Windows | `x86_64-pc-windows-msvc` |

To cross-compile for a Pi from a Linux PC, use [cross](https://github.com/cross-rs/cross): `cross build --release --target aarch64-unknown-linux-gnu`.

### Docker (any Linux host)

The image runs on amd64 (PCs, NAS boxes, mini PCs), arm64 (Raspberry Pi 3/4/5 on a 64-bit OS) and armv7 (32-bit Raspberry Pi OS). Copy [`agent/docker/docker-compose.yml`](agent/docker/docker-compose.yml) to a folder on the host, set `TZ`, then:

```sh
docker compose up -d
docker logs netthing          # pairing QR code and API token
```

It uses **host networking**, because ARP sweeps, DHCP announcements, mDNS, SSDP and LLDP don't cross Docker's NAT. It keeps only two privileges: raw sockets (`NET_RAW`) and the DHCP port (`NET_BIND_SERVICE`). Its root filesystem is read-only, and its data lives in `./data`.

Bluetooth is off in Docker by default, and everything else works without it. To turn it on, uncomment the `/run/dbus/system_bus_socket` line in `docker-compose.yml`, and check that the host's Bluetooth is on (`bluetoothctl show` should say `Powered: yes`). The agent then asks the host's BlueZ over D-Bus. Know the risk first: the host's D-Bus takes the container's root user for its own, so anyone who broke into the agent could use the socket to run commands on the host as root. Mounting it `:ro` doesn't prevent that. The native agent with the systemd service gives you Bluetooth without that risk.

On macOS and Windows, Docker runs containers in a Linux VM that can't see your physical LAN, so use the native agent there.

To build the image yourself, run `agent/docker/build.sh`. It cross-compiles each platform, then builds the multi-arch image (`--load linux/arm64` loads one platform into the local Docker; `--push` publishes). The release workflow publishes `ghcr.io/<owner>/netthing` on version tags (`latest`) and pushes to `main` (`edge`).

### Run

```sh
netthing serve        # agent + API + web UI on port 7878; prints a pairing QR code
```

Open `http://<agent-ip>:7878/` in a browser, or scan the QR code with the mobile app.

To run it as a service:

- **Raspberry Pi / Linux:** use `agent/dist/netthing.service` (instructions are in the file). It runs sandboxed as an unprivileged user, with only `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`. Bluetooth needs one more step on Debian, Ubuntu and Raspberry Pi OS, also in the file. Run `sudo journalctl -u netthing` to see the pairing code.
- **macOS:** use `agent/dist/com.netthing.agent.plist` (a LaunchDaemon; instructions are in the file). Its log, `/var/log/netthing.log`, holds the API token. Earlier versions left it readable by every user of the Mac, so if you have one, run `sudo chmod 600 /var/log/netthing.log`.
- **Windows:** run `agent/dist/install-windows.ps1` from an elevated PowerShell. It creates a startup task and a private-network firewall rule, and limits the data folder (`%ProgramData%\netthing`, which holds the API token) to SYSTEM and administrators.

HTTPS lookups (ISP info, speed test, vendor DB download) need the system CA certificates. They are installed by default on Raspberry Pi OS, macOS and Windows. On minimal Linux images, install the `ca-certificates` package.

### CLI

```sh
netthing scan                  # one-off scan, prints a device table (--json for JSON)
netthing devices               # stored inventory
netthing info                  # interface, gateway, DNS, public IP, ISP
netthing ping 1.1.1.1 -c 10
netthing trace example.com
netthing ports 192.168.1.10 [--all]
netthing wol aa:bb:cc:dd:ee:ff
netthing speedtest
netthing oui-update            # download the latest IEEE vendor database
netthing pair [--rotate]       # show the pairing QR code / rotate the API token
```

Global flags are `--data-dir` (or the `NETTHING_DATA_DIR` env var), `--interface` and `--json`.

### Privileges and discovery quality

| Mode | Discovery |
|---|---|
| Unprivileged | ICMP where the OS allows it (macOS, most Linux), otherwise TCP probes. MACs are read from the OS ARP cache. mDNS, SSDP and NetBIOS work. |
| Root, or `CAP_NET_RAW` on Linux | Adds an active ARP sweep, which finds phones and IoT devices that ignore ping. |
| Root, or `CAP_NET_BIND_SERVICE` on Linux | Adds DHCP fingerprinting (it listens on UDP port 67). If this machine is itself a DHCP server, the listener stays off. |

To try both from a terminal on Linux without running as root: `sudo setcap 'cap_net_raw,cap_net_bind_service+ep' ./netthing` (repeat after each rebuild).

A device whose MAC vendor shows as plain **Private** isn't using a random MAC. Its maker paid the IEEE to keep its name out of the public registry, so only DHCP, a brand protocol or Bonjour can identify it.

### Other networks (VLANs)

Besides its own network, the agent scans:

- **Other networks its machine is plugged into**, e.g. a Pi on both Ethernet and Wi-Fi. These are swept like the main one, ARP included.
- **The router's other networks.** With `discover_networks` on (the default), the agent pings the addresses routers usually give their other networks (`192.168.20.1`, `10.0.30.1`, ...) with a hop limit of one, so only the router itself can answer. An ISP's modem or anything further away can't be mistaken for one. Add any it misses to `extra_networks`, e.g. `["192.168.20.0/24"]`.

Devices behind the router are found by ping (with TCP probes for those that ignore it) and identified like any other, with two limits. There's no ARP across a router, so they have no MAC address unless they publish a Bonjour workstation record, and the router has to relay mDNS for that (UniFi: *mDNS* in the network settings). A device without a MAC is tracked by its IP address, so it shows up as new if that changes. And the router must let the agent's network reach the other one: networks set to "isolated" stay invisible. The router's own address on each network is listed on the router, not as a separate device.

### Firewall

If the agent's machine runs a firewall, allow these from your LAN: TCP 7878 (app and web UI), UDP 67 (DHCP announcements), UDP 4002 (Govee replies) and UDP 6666–6667 (Tuya broadcasts). With ufw:

```sh
sudo ufw allow from 192.168.1.0/24 to any port 7878 proto tcp
sudo ufw allow in on eth0 to any port 67 proto udp
sudo ufw allow from 192.168.1.0/24 to any port 4002,6666,6667 proto udp
```

Use your own subnet in place of `192.168.1.0/24` and your LAN interface in place of `eth0`. The DHCP rule can't be limited to your subnet, because a device asking for an address doesn't have one yet: its requests come from `0.0.0.0`. The Windows installer adds an equivalent program rule for private networks. Govee devices only answer once **LAN Control** is turned on for them in the Govee Home app.

On Windows the agent runs as SYSTEM through the installer, so ICMP works. ARP data always comes from `arp -a`.

### Configuration

The config lives in `<data dir>/config.json` and is created on first run. These settings can also be edited from the app or web UI:

| Key | Default | |
|---|---|---|
| `listen` | `0.0.0.0:7878` | API/web UI address (edit the file or use `--listen`) |
| `token` | random | API bearer token (`netthing pair --rotate`) |
| `scan_interval_secs` | 300 | Background scan interval, 30 seconds to 7 days (604800) |
| `internet_check_secs` | 60 | Connectivity check interval, 10 seconds to 7 days |
| `offline_after_missed_scans` | 2 | Missed scans before a device is marked offline, 1 to 1000 |
| `alert_new_device` / `alert_internet` | true | Alert toggles |
| `alert_ip_change` | true | Alert when a device moves to another IP address |
| `alert_all_devices` | false | Alert when any known device goes offline/online, not just watched ones |
| `scan_times` | `[]` | Extra scans at these local times, e.g. `["08:00", "18:00"]` |
| `quiet_start` / `quiet_end` | – | Quiet hours, local `HH:MM` (may cross midnight, e.g. `23:00`–`07:00`) |
| `quiet_scan_interval_secs` | 0 | Scan interval during quiet hours; 0 pauses interval scans (fixed `scan_times` still run). At most 7 days |
| `quiet_mute_alerts` | false | Don't send push/ntfy/webhook alerts during quiet hours. They're dropped, not queued; the events are still recorded |
| `port_scan_interval_secs` | 3600 | How often known devices' quick ports are re-probed; new devices are probed at once. At most 7 days |
| `ntfy_url` | – | e.g. `https://ntfy.sh/<secret-topic>` for push notifications when the app is closed. Must be `http://` or `https://` |
| `webhook_url` | – | Each alert event is POSTed here as JSON. Must be `http://` or `https://` |
| `advertise_mdns` | true | Announce the agent over mDNS so the app can find it |
| `interface` | auto | Force a network interface |
| `quick_ports` | 24 common ports | Ports probed on every device during each scan |
| `snmp_community` | `public` | SNMP v2c community for reading switches', printers' and NAS boxes' own link details; `null` turns SNMP off |
| `discover_networks` | true | Find and scan the router's other networks (see [Other networks](#other-networks-vlans)) |
| `bluetooth_scan` | true | Listen for Bluetooth devices for 10 s during each scan (Linux, BlueZ) |
| `extra_networks` | `[]` | Other networks to scan, e.g. `["192.168.20.0/24"]` |
| `public_url` | – | HTTPS address the agent is reachable at from outside (see [Remote access](#remote-access)) |

The agent keeps the latest 50,000 events and deletes older ones.

The data directory defaults to `~/.local/share/netthing` (Linux), `~/Library/Application Support/netthing` (macOS) or `%APPDATA%\netthing` (Windows).

### What it contacts on the internet

There is no netthing server and no telemetry. The agent does contact these third parties:

| Service | For |
|---|---|
| `1.1.1.1`, `8.8.8.8`, `9.9.9.9` | Connectivity checks: a TCP connection to port 53, every `internet_check_secs` |
| `ipinfo.io`, or `api.ipify.org` if that fails | Public IP address, ISP and location, about once an hour |
| `standards-oui.ieee.org` | The MAC vendor list, on first run and with `netthing oui-update` |
| `speed.cloudflare.com` | Speed tests, only when you run one |
| `exp.host` (Expo) | Push alerts, only once a phone is registered. The text, including device names, passes through Expo and then Google or Apple |
| Your `ntfy_url` and `webhook_url` | Alerts, only if set |

### Remote access

Push alerts work anywhere without this. It's only needed to open the app away from home.

1. Put the agent behind an HTTPS reverse proxy (nginx, nginx-proxy-manager, Caddy, Cloudflare Tunnel, ...), forwarding to `http://<agent-ip>:7878` **with WebSocket support on**. The agent pings each WebSocket every 30 seconds so proxies with idle timeouts (nginx 60 s, Cloudflare 100 s) keep it open.
2. Set `public_url` to that address, e.g. `https://netthing.example.com` (More → Agent settings → Remote access, or the web UI).
3. Open the app once on your home network. It learns the public address from the agent, then uses the LAN address whenever that answers and the public one otherwise. The QR code from `netthing pair` includes it too.

The app sends the token in a header (also for the WebSocket), so it never appears in proxy access logs. The web UI can't do that for its WebSocket (`/api/ws`), so it uses `?token=` there; open it through the LAN address. Anyone with the token has full API access from anywhere, including port scans of your LAN. If it ever leaks, run `netthing pair --rotate`.

### API

Every `/api/*` route requires `Authorization: Bearer <token>`. Only the WebSocket, `/api/ws`, also accepts `?token=`.

Two routes need no token. `GET /health` answers `ok`. `GET /health/proof?nonce=<16-128 letters and digits>` returns `{"proof": "..."}`, the hex HMAC-SHA256 of `netthing-proof:<nonce>` keyed with the token. The app asks for it before it sends its token over plain HTTP, so on another network, a machine that happens to have the agent's address doesn't get the token. (It's no defence against an attacker on your own LAN, who can pass the question on to the real agent.) It's refused to proxied requests and to clients outside private address ranges. Agents without this route can't prove themselves, so **update the app and the agent together**.

| Method | Path | |
|---|---|---|
| GET | `/api/status` | Agent, network, internet, scan status, counts |
| POST | `/api/scan` | Start a scan (202) |
| GET | `/api/devices` | All devices |
| GET/PATCH/DELETE | `/api/devices/{id}` | Read, update (`custom_name`, `custom_kind`, `notes`, `known`, `watch`) or forget a device |
| POST | `/api/devices/{id}/wake` | Wake-on-LAN |
| POST | `/api/devices/{id}/ports` | Full port scan of the device |
| POST | `/api/devices/ack-all` | Mark all devices known |
| GET | `/api/devices/{id}/presence?hours=` | When the device was online and offline |
| POST | `/api/devices/self` | The app reports its own phone's model, OS and Wi-Fi link |
| GET | `/api/events?limit=&device=` | Event history |
| GET | `/api/internet` | Refresh public IP / ISP |
| GET | `/api/internet/history?hours=` | Latency, jitter and packet loss over time |
| GET | `/api/upnp` | The router's UPnP status and port forwards |
| GET | `/api/wifi`, `/api/bluetooth` | Wi-Fi networks / Bluetooth devices the agent hears |
| POST | `/api/speedtest`, GET `/api/speedtests` | Run a speed test / list history |
| GET | `/api/security` | Security findings |
| GET/PUT | `/api/settings` | Read / update settings |
| POST/DELETE | `/api/push` | Register / remove a phone's Expo push token: `{"token": "ExponentPushToken[...]"}` |
| POST | `/api/push/test` | Send a test alert to every registered phone; reports any delivery errors |
| POST | `/api/tools/{ping,traceroute,portscan,dns,wol}` | Body `{"host": "..."}` (or `{"mac": "..."}` for `wol`) |
| GET | `/api/ws` | Live event stream (WebSocket) |

## Mobile app

The app is in `mobile/` and uses Expo SDK 58 with Expo Router (TypeScript). One codebase serves iOS, Android and the web.

Its screens are **Devices** (search, filters, live status), **Device detail** (rename, set type, notes, trust, watch, port scan, Wake-on-LAN, history), **Events**, **Internet** (status and speed test), **Tools** and **More** (security check, agent settings, disconnect).

To pair, scan the agent's QR code, or let the app search your Wi-Fi network for agents and enter the token. Scanning the QR code with the phone's own camera also opens the app through the `netthing://pair` deep link.

### Try it on your phone

```sh
cd mobile
npm install
npx expo start               # scan the QR code with Expo Go (Android) or the Camera app (iOS)
```

### Build installable apps

Build in the cloud with [EAS](https://docs.expo.dev/build/introduction/). No Xcode or Android Studio is needed.

```sh
npx eas-cli@latest login
npx eas-cli@latest build --platform android --profile preview   # APK you can sideload
npx eas-cli@latest build --platform ios                         # needs an Apple Developer account
```

### Alerts on the phone

When the app is built with push set up, it registers the phone with the agent, and the agent sends alerts through Expo's push service (Firebase Cloud Messaging on Android). They arrive even when the app is closed, and tapping one about a device opens it. An outage is reported once the connection is back ("Internet restored after 12 min"), since it can't be pushed while the internet is down.

Push needs a free Expo account and Firebase project:

1. In `mobile/`: `npx eas-cli@latest login`, then `npx eas-cli@latest init` (adds the project ID to `app.json`). `app.json` comes with this project's own `owner` and `extra.eas.projectId`; delete both first.
2. In the [Firebase console](https://console.firebase.google.com), create a project, add an Android app with package `com.netthing.app`, and save its `google-services.json` as `mobile/google-services.json` (git-ignored). `app.json` already points to it (`expo.android.googleServicesFile`); remove that line if you build for Android without push.
3. In Firebase **Project settings → Service accounts**, generate a private key, and upload it with `npx eas-cli@latest credentials` → Android → Google Service Account → FCM V1. Don't commit the key.
4. Rebuild the app.

Without push, alerts show as local notifications only while the app is running. Alternatively, set an ntfy topic in **More → Agent settings** and subscribe to it in the ntfy app.

## Development

```sh
cd agent && cargo test                 # unit tests (parsers, classifier, store)
cd mobile && npx tsc --noEmit && npx eslint src
```

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability, and for what the agent does and doesn't protect against.

## License

[MIT](LICENSE). The app in `mobile/` started from Expo's template, whose own MIT notice is kept in [`mobile/LICENSE`](mobile/LICENSE).
