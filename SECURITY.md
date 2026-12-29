# Security

## Reporting a vulnerability

Please report it privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability**. Don't open a public issue for it. Include the version, how to reproduce it and what an attacker gains.

Only the latest release is supported. Fixes go into a new release, not into older ones.

## What to expect from it

netthing is made for a home or small office network where you trust most of what's connected. Know these limits before you run it:

- **The token is full access.** There is one API token and there are no user accounts. Anyone who has it can read the inventory, change the settings, and run scans and pings from inside your network. The pairing QR code contains it, and so does the agent's startup output (the systemd journal, `docker logs`, or `/var/log/netthing.log` on macOS). If it leaks, run `netthing pair --rotate`, restart the agent and pair again.
- **The API is plain HTTP on your LAN.** Anyone who can watch traffic there can read the token and everything else. Before sending the token over HTTP, the app checks that the agent already knows it, so it doesn't hand the token to whatever has the agent's address on some other network. That doesn't stop eavesdropping, or an attacker on your LAN who relays the check to the real agent. The web UI has no such check.
- **Don't port-forward 7878.** For access from outside, put the agent behind an HTTPS reverse proxy, or use a VPN such as WireGuard or Tailscale. See [Remote access](README.md#remote-access).
- **The agent has raw network access.** It needs it for discovery. The systemd service and the Docker image limit it to that, but the macOS and Windows services run as root and SYSTEM. In Docker, mounting the host's D-Bus socket for Bluetooth gives up the container's isolation; it's off by default.
- **What devices say about themselves isn't verified.** Names, models and types come from the devices, so a device can pretend to be another. Don't treat the inventory or its alerts as access control or intrusion detection.
- **Some data goes to third parties**, such as your public IP address and the text of push alerts. See [What it contacts on the internet](README.md#what-it-contacts-on-the-internet).

Only scan networks you own or have permission to test.
