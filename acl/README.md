# Read-only ACL file

The dashboard accesses the firewalls with three custom privileges, defined in `ACL.xml` (ADR 0001 and 0006). They only contain exact URLs, and none of these URLs writes the configuration, restarts or installs anything, not even when called with POST.

| Privilege | What it allows |
|---|---|
| **Opnsdash: read-only polling** (`page-opnsdash-readonly-poll`) | firmware, gateways, traffic, resources |
| **Opnsdash: read-only connected devices** (`page-opnsdash-readonly-devices`) | ARP, NDP, Hostwatch, leases and reservations |
| **Opnsdash: read-only HAProxy** (`page-opnsdash-readonly-haproxy`) | the HAProxy configuration, for published names |

Only the first one is required. **The third one reads the whole `haproxy.conf`, secrets included** (`userlist`, `stats auth`): the dashboard only keeps names, addresses and ports from it, but whoever steals the API key can read all of it.

## Installing on the firewall

From your own PC, with your own SSH credentials. The dashboard keeps no SSH credentials:

```sh
ssh root@<firewall> 'sh -s' < acl/install-acl.sh
```

The script copies the file to `/usr/local/opnsense/mvc/app/models/Opnsdash/Readonly/ACL/ACL.xml` and clears the ACL cache. It can be run again at any time, for example if an OPNsense update removed the file: the dashboard notices from the 403 responses.

Then, in the firewall GUI:
1. Create a group with the privileges "Opnsdash: read-only polling" and "System: Deny config write". If you also want devices, add "Opnsdash: read-only connected devices"; if you want published names, "Opnsdash: read-only HAProxy". Set **Source Networks** to the IP address of the dashboard.
2. Create a user with Scrambled Password, member of that group only, and generate its API key.

## Checking

```sh
OPNSENSE_KEY=... OPNSENSE_SECRET=... acl/verify-acl.sh https://<firewall> full   # or: polling; add --haproxy with the third privilege
```

The script only makes GET requests and checks three things:
- the granted URLs answer 200;
- the URLs of privileges that were not granted answer 403;
- variants (trailing slash, query string, camelCase) and write actions answer 403.

Run it after every OPNsense update.

`install-acl.sh` contains a copy of `ACL.xml`. `node scripts/verify.mjs` checks that the two copies are identical.
