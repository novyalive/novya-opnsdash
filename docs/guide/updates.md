# Updates

**Updates** says which firewalls have updates to install, how many packages, whether they need a restart,
and when each firewall last checked. The dashboard installs nothing: update from the firewall's own GUI.

| Status | |
|---|---|
| up to date | The last check found nothing |
| *n* packages | Updates within the same series |
| *new* series available | A major upgrade, such as from 26.1 to 26.7 |
| updates pending | There are updates, but with Limited access their details cannot be read |
| unknown | The firewall has no result of a check, for example after a restart |

## The last check

The result is only as fresh as the firewall's own last check, which the dashboard never starts. Schedule
**Firmware update check** in System › Settings › Cron on each firewall, every 12 hours. The Tunnel's
registration does it by itself.

When the last check is older than the [threshold](health.md#thresholds), 48 hours at the start, the
dashboard opens the event **Last update check too old**: look at that cron job.

## After updating a firewall

An OPNsense update can remove the read-only ACL file. If the firewall then shows **Limited access** or a lost
privilege, [install the file again](firewalls.md#a-firewalls-page).
