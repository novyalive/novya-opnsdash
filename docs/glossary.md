# Glossary

**Fleet**: all the registered firewalls.

**Site**: an environment, usually a customer or a location, with one or more firewalls. One level only.

**Firewall**: one standalone OPNsense instance. It belongs to exactly one site.

**Registration**: adding a firewall to the fleet. It succeeds only if version, endpoints and certificate check out.

**Connection**: how the dashboard reaches a firewall, *Direct* or *Tunnel*. The code calls it `transport`.

**Registration link**: the single-use address inside the command to run on a firewall with a Tunnel. It is a secret until used and expires after an hour.

**Approved fingerprint**: the certificate fingerprint the dashboard trusts for a firewall. If it changes, the firewall is blocked until a user approves the new one.

**Full access / Limited access**: whether the dedicated read-only privilege works, or only OPNsense's standard ones, with fewer data.

**Health**: OK, Warning, Critical or Unreachable. A site is as healthy as its worst firewall.

**Threshold**: the value beyond which a measurement changes a firewall's health.

**Event**: a period during which a condition altered a firewall's health.

**Audit log**: the append-only list of sensitive actions done by users.

**Device**: a host, identified by MAC and IP, seen by a firewall on its own networks. *Static*, *DHCP* or *Reserved*.

**Published name**: a host name that a firewall's HAProxy routes to an internal address.

**Last update check**: when the firewall itself last asked its mirror. The dashboard never triggers it.

