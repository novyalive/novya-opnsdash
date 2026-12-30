# Health and events

## The overview

**Overview** is the state of the fleet, or of one site chosen at the top right: how many firewalls need
action, the traffic now, the latency of the gateways, what needs attention and what happened lately.
Below are the trend over 24 hours, 7 or 30 days, the sites and the firewalls.

A firewall is as healthy as its worst open event, and a site as its worst firewall:

| | |
|---|---|
| **OK** | No open event |
| **Warning** | Something to look at, such as a disk filling up or pending updates |
| **Critical** | Something to act on, such as a gateway down |
| **Unreachable** | The firewall does not answer |

## Events

An event opens when a condition occurs and closes by itself when the condition clears. Nobody opens or
closes one by hand. **Events** lists those open and those closed, with how long each lasted.

| Event | Severity | Opens when |
|---|---|---|
| Unreachable | Unreachable | Several polls in a row failed: 3 at the start, about a minute and a half |
| Certificate fingerprint changed | Critical | The certificate is not the approved one, and [polling has stopped](firewalls.md#when-the-certificate-changes) |
| Access denied | Critical | The firewall refuses everything |
| Limited access | Warning | The read-only privilege does not answer |
| Gateway | Critical or Warning | The gateway is down, or has too much latency or loss, as OPNsense judges it |
| Disk | Warning or Critical | The disk is fuller than the threshold |
| Memory | Warning | Memory has been above the threshold for 10 minutes |
| Updates available | Warning | The firewall has [updates](updates.md) to install |
| Last update check too old | Warning | The firewall has not checked for updates for too long |
| Certificate expiring | Warning | The certificate of the firewall's GUI is close to its expiry, or past it |
| Devices privilege lost, HAProxy privilege lost | Warning | A privilege that worked is now refused, usually since an OPNsense update removed the ACL file |

While a firewall is unreachable its other events stay as they were: nothing is known about them until
it answers again.

## Thresholds

**Settings**, **Thresholds** has the values that open events:

| | At the start |
|---|---|
| Disk, warning | 85% |
| Disk, critical | 95% |
| Memory, warning | 90% |
| Update check older than | 48 hours |
| Certificate expires within | 30 days |
| Unreachable after | 3 failed polls |

They hold for the whole fleet. Memory must also stay below its threshold for 10 minutes before its event
closes, so that it does not open and close over and over.

**Add an exception** gives a site or a single firewall its own value. A firewall's exception wins over its
site's, and a site's over the fleet's. Changes hold from the next poll and are in the
[audit log](administration.md#the-audit-log).

The thresholds of gateways are not here: OPNsense has them, in each gateway's settings.
