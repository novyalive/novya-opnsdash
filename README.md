# novya-opnsdash

A read-only dashboard for a fleet of [OPNsense](https://opnsense.org) firewalls: health, pending updates, traffic, gateways, system resources and connected devices, for all your firewalls in one place.

![Overview of the fleet](docs/images/overview.png)

- **Read-only by design.** It only sends GET requests to a fixed list of URLs, with a dedicated OPNsense privilege that allows nothing else.
- **Two ways to connect.** *Direct*, when the dashboard can reach the firewall, or *Tunnel*, when the firewall opens an outbound WireGuard tunnel to the dashboard. The tunnel needs no inbound rule on the firewall and no VPN server.
- **Health and events.** Unreachable firewalls, gateways down, full disks, expiring certificates, stale update checks: events open and close on their own, with thresholds you can set for the fleet, a site or a single firewall.
- **Devices.** Who is on each network, with static, DHCP and reserved addresses, and the names your HAProxy publishes for them (optional).
- **Small.** One container, one SQLite file. No external database, no agents, no telemetry.

| | |
|---|---|
| ![A firewall](docs/images/firewall.png) | ![Devices](docs/images/devices.png) |
| ![Events](docs/images/events.png) | ![Pending updates](docs/images/updates.png) |

The data in the screenshots is made up.

> This is an independent project. It is not affiliated with or endorsed by the OPNsense project or Deciso B.V. OPNsense is a trademark of Deciso B.V.

## Requirements

- Firewalls running **OPNsense 25.7 or later**.
- A host with **Docker** or **Podman**, or a **Kubernetes** cluster. Images are built for `amd64` and `arm64`.
- For real use, an HTTPS reverse proxy ([examples](docs/reverse-proxy.md)). The session cookie requires HTTPS; only `http://localhost` works without it.

Keep the web interface on your management network or VPN. Never expose it to the internet.

## Install

Kubernetes: see **[docs/kubernetes.md](docs/kubernetes.md)** (Helm chart or plain YAML).

Docker or Podman: see **[docs/docker.md](docs/docker.md)**.

Then [register a firewall](docs/guide/firewalls.md): the dashboard guides you.

## Documentation

**<https://novyalive.github.io/novya-opnsdash/>**, or [`docs/`](docs/README.md) in this repository: the guide, the installation, the [configuration](docs/configuration.md), backups and [upgrades](docs/upgrading.md).

## Security

- Only GET requests, only to the URLs listed in [`acl/ACL.xml`](acl/ACL.xml). It never starts updates or changes a firewall.
- Every firewall is tied to its certificate's fingerprint. If the certificate changes, polling stops and the API key is not sent until a user approves the new one.
- Password and TOTP are both required. Sessions last 12 hours, or 1 hour without activity. Five wrong attempts block the account for 15 minutes.
- Secrets are encrypted in the database with AES-256-GCM.

Design decisions are in [`docs/adr`](docs/adr). To report a vulnerability see [SECURITY.md](SECURITY.md).

## Limits

- One instance only: SQLite and a single poller, no high availability.
- OPNsense HA/CARP pairs are shown as two separate firewalls.
- Reading HAProxy's published names is **experimental**: tested on generated configurations, less on real ones.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[GNU AGPL v3.0 or later](LICENSE). If you run a modified version for others over a network, you must offer them its source code.
