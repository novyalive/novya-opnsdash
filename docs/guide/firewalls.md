# Firewalls

**Firewalls** lists the fleet: each firewall's site, health, version, last poll, access and address.

## Before registering one

The firewall must run OPNsense 25.7 or later. Then decide how the dashboard reaches it:

| | |
|---|---|
| **Direct** | The dashboard contacts the firewall's address: on the same network, over a VPN or through an open port |
| **Tunnel** | The firewall opens an outbound WireGuard tunnel to the dashboard. It needs no inbound rule, static address or dynamic DNS |

The choice appears only where the [Tunnel is on](../configuration.md#tunnel); without it every
firewall is Direct. It cannot be changed later: remove the firewall and register it again.

## Registering with a Direct connection

**Firewalls**, **Register a firewall** leads through it. It takes about ten minutes.

1. **Prepare** the firewall, with the steps the page lists:
   - install the read-only ACL file: download the script and run it from your PC with your own SSH
     credentials, which the dashboard never sees;
   - create the group `opnsdash-readonly` with **Opnsdash: read-only polling** and **System: Deny
     config write**. Add **Opnsdash: read-only connected devices** for the [devices](devices.md) and
     **Opnsdash: read-only HAProxy** for the [published names](devices.md#published-names). In
     **Source Networks** put only the address the dashboard reaches the firewall from;
   - create the user `opnsdash-readonly`, with a scrambled password and in that group only, and
     generate its API key;
   - schedule **Firmware update check** in System › Settings › Cron, every 12 hours: without it the
     [updates](updates.md) stay unknown;
   - if you want, enable Hostwatch, which also finds quiet devices. On a new OPNsense installation it
     may stay off although the GUI shows it on: press **Apply** there, or restart the firewall.
2. **Connect:** site, name, address and API key. Choosing the key file OPNsense gave you fills in the
   last two fields.
3. **Verify:** the dashboard has read the firewall's certificate, and sent nothing yet. Compare the
   fingerprint with the one in System › Trust › Certificates, then **Approve and register**.
4. **Done:** the page shows the checks it made (version, privileges, last update check) and the first
   poll starts.

## Registering with the Tunnel

1. **Prepare:** choose the site and the name. The dashboard reserves an address in the Tunnel for 24
   hours and shows one command.
2. **Run** the command on the firewall as root, in its console or over SSH. It installs the ACL file and
   creates a WireGuard instance and peer, two floating rules, cron jobs, and a user and group named
   `opnsdash`. It touches only what it created, and stops if it finds something of the same name that
   is not its own.
3. **Done:** the page follows the registration by itself, and says when the firewall is in the fleet.

The link in the command works once and for an hour. Until then it is a secret: whoever uses it first
takes the reserved address. The dashboard does not keep it, so once the page is closed only a new one can
be made: **Pending registrations** has **New link** and **Cancel**.

The command does not grant the HAProxy privilege. To have the published names too, end it with
`| sh -s -- --haproxy`.

## A firewall's page

From the top: health, version, access, last poll and address; CPU, memory, disks and temperatures; the
traffic of each interface over 24 hours, 7 or 30 days; the gateways with latency and loss; the
connected devices; the certificate; the updates; the events. A firewall with a Tunnel also shows its
address in it and the last handshake.

**Access** says which privileges answer:

| | |
|---|---|
| **Full access** | The read-only privilege works, and everything can be read |
| **Limited access** | Only OPNsense's own privileges answer, with fewer data: the ACL file is missing or not assigned |
| **Access denied** | The firewall refuses everything: the privileges were removed, or the dashboard's address is not in Source Networks |

An OPNsense update can remove the ACL file. Install it again with the registration script or, with the
Tunnel, with [Regenerate credentials](#changing-the-credentials).

## When the certificate changes

Each firewall is tied to the fingerprint of its certificate. If it changes, the dashboard stops polling
the firewall, sends it no API key, and opens a critical event.

The firewall's page shows both fingerprints. **Approve the new fingerprint** only if you know that the
certificate was renewed or replaced, and after comparing it with the one in System › Trust ›
Certificates. Otherwise **Keep it blocked** and find out why.

## Changing a firewall

Under **Management**, on the firewall's page, change its name, its site and, with a Direct connection,
its address. Its data stays. At a new address the dashboard reads the certificate first, and asks for
your approval if it is not the one it knows.

### Changing the credentials

- **Direct:** generate a new API key on the firewall, then **Replace the API key**. It is tried before it
  is saved.
- **Tunnel:** **Regenerate credentials** gives a command to run on the firewall, which makes a new
  WireGuard key and a new API key. The dashboard changes to them only if its checks succeed. If they fail
  after the firewall has already changed its key, the firewall stays unreachable until you generate a new
  link and run the command again.

## Removing a firewall

**Remove the firewall** asks for its name, and deletes its measurements, events, devices and published
names at once. This cannot be undone. The audit log keeps its entries.

- **Direct:** nothing changes on the firewall. Remove the user, the API key, the group and the ACL file by
  hand.
- **Tunnel:** the page shows a command that removes from the firewall what the registration created.
