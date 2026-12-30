# Configuration

The settings are environment variables of the container. On Kubernetes the chart sets them from its [values](../charts/novya-opnsdash/values.yaml).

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

## Tunnel

For firewalls the dashboard cannot reach, for example behind NAT or only on the internet. The firewall opens a WireGuard tunnel to the dashboard, which can use it only to reach the firewall's web interface.

The firewalls must reach two things from the internet:

- **UDP port 51820**, the tunnel;
- **the registration links** over HTTPS with a publicly trusted certificate: only the path `/r/`, sent to port 8081 ([proxy example](reverse-proxy.md#registration-links)).

On Kubernetes the chart sets it up: see [Tunnel](kubernetes.md#tunnel-experimental-on-kubernetes). With Docker add to the `docker run` of [the installation](docker.md), or uncomment in `compose.yaml`:

```sh
  -p 51820:51820/udp -p 127.0.0.1:8081:8081 \
  -e OPNSDASH_TUNNEL_LISTEN=0.0.0.0:51820 \
  -e OPNSDASH_TUNNEL_ENDPOINT=dash.example.com:51820 \
  -e OPNSDASH_TUNNEL_LINK=https://dash.example.com \
```

The default tunnel network is `10.254.0.0/16`. If it overlaps with one of yours, set `OPNSDASH_TUNNEL_NETWORK` **before** registering the first firewall: it cannot change afterwards. Do not run the container with the host's network: its internal forwards to the firewalls listen on `127.0.0.1`.

## Commands

Run them in the container, for example `docker exec opnsdash /usr/local/bin/opnsdash user create alice`:

| | |
|---|---|
| `opnsdash user create <name>` | Creates a user and prints a temporary password |
| `opnsdash user reset-totp <name>` | For a lost phone: the user sets up the code again at the next sign-in |
| `opnsdash key generate` | Prints a new master key. Only for a new installation: with another key the secrets in the database cannot be read |

## What is kept, and for how long

| | |
|---|---|
| Measurements, as read | 48 hours |
| Averages over 5 minutes | 30 days |
| Averages over an hour | 1 year |
| Devices | 90 days after they were last seen |
| Events | Until their firewall is removed |
| Audit log | Always |

Names, addresses and MACs of devices, and the names of users in the audit log, can be personal data. To hold no devices of a firewall, do not grant it the Devices privilege.

## Limits

- One instance only: SQLite and a single poller, no high availability.
- OPNsense HA/CARP pairs are shown as two separate firewalls.
