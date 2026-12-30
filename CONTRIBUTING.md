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

## The documentation site

`site/` makes [the site](https://novyalive.github.io/novya-opnsdash/) of the repository's Markdown files with [Starlight](https://starlight.astro.build/). The files stay where they are, readable on GitHub. `site/settings.mjs` says which files are pages and in which order: add a new page there.

```sh
cd site && npm ci
npm run dev      # after changing a page, npm run pages
npm test
npm run build    # fails on a link to a page or a heading that is not there
```

Each final release publishes it on GitHub Pages (`.github/workflows/docs-site.yml`). To publish it by hand: `gh workflow run docs-site.yml -f version=1.2.3`, or without a version for `main`, which the site then says.

## Releasing a version

A version is released by pushing its tag, `v1.2.3`, on the commit of `main` that sets the version in `Cargo.toml` and in the chart. `.github/workflows/release.yml` then publishes the image, the chart and the GitHub release, whose title and notes are the tag's description. Write the description first, in a file outside the repository:

```markdown
v1.2.3: What the version brings, in one line

### An area of the product
- What changes, for whom, and what they do differently

### Upgrading from 1.1
- What to check or change before and after the upgrade
```

Then make the tag and push it:

```sh
git tag -a --cleanup=whitespace -F notes.md v1.2.3
git push origin v1.2.3
```

Without `--cleanup=whitespace` git takes the lines that start with `#` for comments and drops the headings. A tag without a description, without the title or without notes publishes nothing (`scripts/release-notes.sh`).
