# Documentation

For whoever uses the dashboard:

- [The guide](guide/README.md): registering firewalls, health and events, devices, updates, users
  and thresholds.
- [Glossary](glossary.md): the words the dashboard and these pages use.

For whoever installs and runs it:

- [Installing with Docker or Podman](docker.md) or [on Kubernetes](kubernetes.md), with backups.
- [An HTTPS reverse proxy](reverse-proxy.md) in front of it, which real use needs.
- [Configuration](configuration.md): the settings, the Tunnel, and what is kept for how long.
- [Upgrading](upgrading.md): what changes with each version.
- [The read-only privileges](../acl/README.md) that the dashboard uses on each firewall, and how to
  check them.

For whoever adds to it:

- [Contributing](../CONTRIBUTING.md), and [the decision records](adr/).
- [Reporting a vulnerability](../SECURITY.md).
