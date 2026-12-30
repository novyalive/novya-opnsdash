# Devices

**Devices** lists who is on the networks of the firewalls: name, IP, MAC, vendor, interface, firewall,
and when it was first seen. A firewall's page has the same list for that firewall alone.

They are read every 5 minutes, and only from the firewalls that grant the **Opnsdash: read-only connected
devices** privilege. On the others the dashboard neither reads nor stores them.

- **Online** means seen in the last 30 minutes.
- **New** means first seen in the last 24 hours.
- A device not seen for 90 days is deleted.

The type of its address is one of these:

| | |
|---|---|
| **DHCP** | It has a lease |
| **Reserved** | It has a DHCP reservation |
| **Static** | It is on the network without a lease |

Search by IP, MAC, name, vendor or published name, or press one of the figures at the top to filter by it.

## What you do not see

- **Devices behind another router.** A firewall knows only the networks it is directly connected to.
- **Quiet devices, without Hostwatch.** What a firewall has not talked to for a while disappears from its
  tables. Hostwatch (Interfaces › Neighbors › Automatic discovery on the firewall) also finds
  devices whose traffic does not go through it.
- **Part of very long lists.** A firewall gives at most 9999 rows for each list; the page says when one
  was cut.

## Published names

*Experimental: tested on generated HAProxy configurations, less on real ones.*

Where a firewall runs HAProxy and grants the **Opnsdash: read-only HAProxy** privilege, the **FQDN** column
shows the names HAProxy sends to each address. They are read every 15 minutes.

- An exact name served over HTTPS on port 443 is a link. Other ports, TLS passthrough, suffixes and "any
  other name" are text.
- **HAProxy only** marks an address that has names and is not among the firewall's devices.
- Names that lead to the firewall itself are on its page.
- The names may work only from the internal network or a VPN.
- They come from HAProxy's staged configuration: after a change that was not applied they can differ from
  those in use.
- Names in map files, or matched by prefix, by part of the name or by regular expression, do not appear.

**This privilege reads the whole HAProxy configuration, passwords included.** The dashboard keeps only
names, addresses and ports, but whoever steals the API key could read the rest. Grant it only where the
names are worth it.
