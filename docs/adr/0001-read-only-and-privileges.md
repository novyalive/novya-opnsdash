# ADR 0001: the dashboard is read-only and uses dedicated privileges

OPNsense's ACL matches only the URL, not the HTTP method. The standard "System: Firmware" privilege, needed to read the update status, also allows updates, reboots and package installs. "System: Gateways" also allows editing gateways.

So the dashboard only sends GET requests and never asks for those two privileges. It uses custom privileges ([`acl/ACL.xml`](../../acl/ACL.xml)) that list the exact read URLs, with no wildcards. Update checks are run by a cron job on each firewall. Where the privilege is missing, the dashboard falls back to standard read-only privileges and shows "Limited access" instead of failing.

A **second, separate privilege** covers devices (ARP, NDP, Hostwatch, leases): the MAC, IP and name of every host is sensitive, and a site may choose not to grant it. A **third**, optional, reads HAProxy's configuration: see [ADR 0006](0006-published-names-from-haproxy.md).

## Consequences

- The ACL file must be installed on every firewall. It is not part of `config.xml` backups and an upgrade can remove it: the dashboard notices from the 403 responses.
- Update information is as old as the firewall's last scheduled check.
- Privileges go to a group with Source Networks set to the dashboard's address: OPNsense does not apply Source Networks to privileges given directly to a user.
- What a stolen key can still do: `POST api/core/firmware/status` starts an update *check*. It does not install anything, reboot or change the configuration. With the Devices privilege it can read, not modify, the device list.
- GET searches return at most 9999 rows. Beyond that the device list is incomplete, and the dashboard says so.
