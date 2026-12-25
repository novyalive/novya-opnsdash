# Contributing

You need stable Rust, Node 24, Chrome, Chromium or Edge for the interface test, and Docker or Podman for the image.

```sh
cd web && npm ci && npm run build && cd ..     # the binary embeds web/build
OPNSDASH_KEY=$(cargo run -q -- key generate) cargo run
cd web && npm run dev                          # interface with live reload; /api goes to :8080
```

Run every check before opening a pull request:

```sh
node scripts/verify.mjs           # format, lint, tests, build, headless interface test
node scripts/verify.mjs --image   # also builds the image and tries the container
```

- `src/` is the service (poller, API, storage, tunnel), `web/` the interface, `acl/` the files installed on OPNsense, `migrations/` the database.
- Terms are defined in [docs/glossary.md](docs/glossary.md), design decisions in [docs/adr](docs/adr).
- The dashboard stays read-only: a new OPNsense URL must be a GET, must be exact (no wildcards) and must be added to `acl/ACL.xml`; run a test with the real privilege.
- Never edit a released migration: add a new one.
- After changing the Helm chart run `sh scripts/kubernetes-yaml.sh`.
- Use made-up data in tests, issues and screenshots.

Contributions are accepted under the project's license, AGPL-3.0-or-later.
