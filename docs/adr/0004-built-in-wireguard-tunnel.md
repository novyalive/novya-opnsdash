# ADR 0004: firewalls can reach the dashboard through a built-in WireGuard tunnel

A firewall connects in one of two ways:

- **Direct**: the dashboard contacts the firewall's address;
- **Tunnel**: the firewall opens an **outbound** WireGuard tunnel to the dashboard.

WireGuard runs **inside the dashboard's process, in user space**: boringtun for the protocol and smoltcp for TCP. The container needs no privileges (no TUN device, no `NET_ADMIN`) and no separate VPN server.

Inside the tunnel the dashboard calls the firewall's API exactly as with Direct, so [ADR 0001](0001-read-only-and-privileges.md) still applies. On the firewall only native components are used: WireGuard, firewall rules, a user, a group, cron jobs. A static script embedded in the binary creates them.

## Alternatives

- **An agent on the firewall that pushes data**: read-only would depend on our own code, since a local process can ask for updates and installs; the internal data formats also change between versions.
- **An external overlay network**: ties the dashboard to someone else's coordination service.
- **A separate WireGuard server**: one more service to maintain, with network privileges.

## Consequences

- One UDP port is exposed to the internet. WireGuard does not answer packets without a valid key. The main new risk is a bug in boringtun or smoltcp, which run in the process that holds the API keys.
- The script creates two **floating, quick** rules, first in order: pass from the dashboard to the web interface only, then block and log everything else from the dashboard. A rule on the WireGuard group is not enough: an administrator's "pass any" for other peers would win.
- The dashboard forwards each firewall to a port on `127.0.0.1`, so it must not run with the host's network.
- The last endpoint of each firewall is saved and the dashboard starts the handshake after a restart. Otherwise tunnels would stay down for about 3 minutes.
- The dashboard's WireGuard private key is stored encrypted with the master key.
