# Guide

How to work with the dashboard, one page per task:

| | |
|---|---|
| [Firewalls](firewalls.md) | Registering a firewall, its page, changing or removing it, a changed certificate |
| [Health and events](health.md) | The overview, what opens an event, the thresholds and their exceptions |
| [Devices](devices.md) | Who is on each network, and the names HAProxy publishes for them |
| [Updates](updates.md) | Pending updates, and when each firewall last checked for them |
| [Administration](administration.md) | Signing in, users, sites, the audit log |

The words in these pages are those of the [glossary](../glossary.md). Names in bold, such as
**Overview**, are those of the interface.

## What the dashboard does, and does not

It reads. Every 30 seconds it asks each firewall for its state, with GET requests to a fixed list of
addresses. It never changes a firewall, never installs an update and never starts a check for one:
those stay in the firewall's own GUI.

What you change in the dashboard is only its own: which firewalls it follows, the
[thresholds](health.md#thresholds), the sites and the users.

## Finding your way

The tabs at the top lead to the sections: **Overview**, **Firewalls**, **Devices**, **Updates**,
**Events**, **Audit log** and **Settings**.

**Search** (Ctrl K) finds firewalls, sites, devices by IP, MAC or name, published names and pages,
from anywhere. The button at the end of the bar switches between the light and the dark theme.

The pages refresh by themselves. When the dashboard itself does not answer, a page keeps the last data
it had and says so.
