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

### Docker or Podman

The commands use `docker`; with Podman replace it with `podman`, except where noted.

1. **Create the master key**, once. It encrypts the firewalls' API secrets and the users' TOTP secrets in the database.

   ```sh
   mkdir opnsdash && cd opnsdash
   docker run --rm ghcr.io/novyalive/novya-opnsdash:latest key generate > key
   ```

   The container runs as user 65532, which must be able to read the file. Nobody else should:

   ```sh
   # Docker, or Podman as root
   sudo chown 65532:65532 key && sudo chmod 400 key

   # rootless Podman
   podman unshare chown 65532:65532 key && podman unshare chmod 400 key
   ```

   On systems with SELinux (Fedora, RHEL) add `,Z` to the key volume in the next step: `:ro,Z`, and `:Z` to the backup folder in the commands further down.

2. **Start it.**

   ```sh
   docker run -d --name opnsdash --restart unless-stopped \
     -p 127.0.0.1:8080:8080 \
     -v ./key:/run/secrets/opnsdash_key:ro \
     -v opnsdash-data:/data \
     ghcr.io/novyalive/novya-opnsdash:latest
   ```

   Or download [`compose.yaml`](compose.yaml) into the same folder and run `docker compose up -d`.

3. **Create the first user.** The command prints a temporary password.

   ```sh
   docker exec opnsdash /usr/local/bin/opnsdash user create alice
   ```

4. **Sign in** at `http://localhost:8080`, or at your reverse proxy's address. You choose a new password and set up two-factor authentication. More users can be added in Settings › Users.

   Lost phone: `docker exec opnsdash /usr/local/bin/opnsdash user reset-totp alice`.

5. **Register a firewall** from Firewalls › Register a firewall. The page guides you: with *Direct* it lists the steps to do on the firewall; with *Tunnel* it gives you one command to run there as root.

## Tunnel

For firewalls the dashboard cannot reach, for example behind NAT or only on the internet. The firewall opens a WireGuard tunnel to the dashboard, which can use it only to reach the firewall's web interface.

The firewalls must reach two things from the internet:

- **UDP port 51820**, the tunnel;
- **the registration links** over HTTPS with a publicly trusted certificate: only the path `/r/`, sent to port 8081 ([proxy example](docs/reverse-proxy.md#registration-links)).

Add to the `docker run` above, or uncomment in `compose.yaml`:

```sh
  -p 51820:51820/udp -p 127.0.0.1:8081:8081 \
  -e OPNSDASH_TUNNEL_LISTEN=0.0.0.0:51820 \
  -e OPNSDASH_TUNNEL_ENDPOINT=dash.example.com:51820 \
  -e OPNSDASH_TUNNEL_LINK=https://dash.example.com \
```

The default tunnel network is `10.254.0.0/16`. If it overlaps with one of yours, set `OPNSDASH_TUNNEL_NETWORK` **before** registering the first firewall: it cannot change afterwards. Do not run the container with the host's network: its internal forwards to the firewalls listen on `127.0.0.1`.

## Settings

| Variable | Default in the image | |
|---|---|---|
| `OPNSDASH_LISTEN` | `0.0.0.0:8080` | web interface address and port |
| `OPNSDASH_DB` | `/data/opnsdash.db` | SQLite file |
| `OPNSDASH_KEY_FILE` | `/run/secrets/opnsdash_key` | file with the master key |
| `OPNSDASH_KEY` | | the master key itself, instead of the file |
| `OPNSDASH_TUNNEL_LISTEN` | empty: Tunnel off | UDP address of the tunnel, e.g. `0.0.0.0:51820` |
| `OPNSDASH_TUNNEL_ENDPOINT` | required with the Tunnel | public `host:port` the firewalls connect to |
| `OPNSDASH_TUNNEL_NETWORK` | `10.254.0.0/16` | tunnel network |
| `OPNSDASH_TUNNEL_LINK` | required with the Tunnel | public HTTPS address of the registration links |
| `OPNSDASH_TUNNEL_LINK_LISTEN` | `0.0.0.0:8081` | HTTP address of the registration links |

## Backup and restore

You need **two things, kept in two different places**: the database and the master key. Without the key the API secrets, the TOTP secrets and the tunnel's private key cannot be read. The other way round, whoever steals only the database cannot use your API keys.

If you lose the key, every firewall's API key and every user's TOTP must be set up again. With the Tunnel, the service also refuses to start until you delete the row in the database's `tunnel_key` table; then every Tunnel firewall must be removed, cleaned of its `opnsdash` WireGuard instance and peer, and registered again.

Back up the database while the service runs (do not just copy the file):

```sh
mkdir -p backup
docker run --rm -v opnsdash-data:/data -v ./backup:/backup alpine:3.22 \
  sh -c 'apk add -q sqlite && sqlite3 /data/opnsdash.db ".backup /backup/opnsdash-$(date +%F).db"'
```

Restore, with **the same master key**:

```sh
docker stop opnsdash
docker run --rm -v opnsdash-data:/data -v ./backup:/backup alpine:3.22 sh -c '
  rm -f /data/opnsdash.db-wal /data/opnsdash.db-shm &&
  cp /backup/<file>.db /data/opnsdash.db && chown 65532:65532 /data/opnsdash.db'
docker start opnsdash
```

## Upgrade

Back up, pull the new image, then remove and recreate the container with the same command (with Compose: `docker compose pull && docker compose up -d`). The database is migrated at startup. Going back to an older version means restoring the backup.

An OPNsense upgrade can remove the read-only privilege file from a firewall. The dashboard shows "Limited access" or "Devices privilege lost": run the installation script again (with the Tunnel, use Regenerate credentials).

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
