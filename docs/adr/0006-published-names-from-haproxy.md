# ADR 0006: published names are read from HAProxy's configuration

Next to devices we show the **published names**: the host names a firewall's HAProxy routes to an internal address. The only read URL that contains them all is `GET api/haproxy/export/config`, which returns the whole configuration, passwords included (`userlist`, `stats auth`). Therefore:

- it has its **own optional privilege**, with that single URL;
- **the text never leaves the client code**: names, addresses and ports are extracted and the rest is dropped. It is never written to the database, the logs, the errors or the API; a test proves it;
- **the Tunnel script does not grant it by default**: it takes `--haproxy`. Regenerate credentials keeps it if it was there;
- **the audit log records** whether an API key has this privilege.

## Why not other URLs

`settings/search_*` lacks the ACL expressions; `settings/get_*/<uuid>` would need wildcards; `settings/get` contains even more secrets; `export/download/*` includes certificates and private keys and must never be granted.

## Consequences

- A stolen key with this privilege reads all of `haproxy.conf`, secrets included, but not certificates or private keys, and cannot change anything.
- The configuration read is the *staged* one: after a test that was not applied it can differ from the running one.
- Without the plugin OPNsense answers 404 before checking privileges: this is a state of its own, not an error.
- Not shown: names in map files, names matched by prefix, substring or regular expression, and names of frontends that only listen on a Unix socket.
- A name is shown even if its rule has other conditions, such as a path, and even if HAProxy is configured but stopped.
- Limits per firewall (5000 names, one million comparisons) keep a compromised firewall from stalling the others.
