// What the site is called, where it is and which pages it has: the one place that says so.

/** The product's name. */
export const name = 'novya-opnsdash'

/** Where the site is published. */
const url = new URL(process.env.OPNSDASH_DOCS_URL || 'https://novyalive.github.io/novya-opnsdash/')
export const origin = url.origin
/** The path the site is under, without a slash at its end; empty at the top of a domain. */
export const base = url.pathname.replace(/\/+$/, '')

/** The repository, which links to files that are not in the site lead to. */
export const repository = process.env.OPNSDASH_DOCS_REPOSITORY || 'https://github.com/novyalive/novya-opnsdash'

/**
 * The version the site describes, such as 1.2.3, whose tag its files are taken from; without
 * OPNSDASH_DOCS_VERSION, the branch main, which may describe what no release has yet.
 */
export const version = process.env.OPNSDASH_DOCS_VERSION || null

/**
 * The repository's Markdown files the site has, each with the address of its page (the start page's
 * is empty), grouped as the sidebar shows them. `title` replaces the file's first heading.
 */
export const groups = [
  {
    label: 'Using the dashboard',
    pages: [
      { file: 'docs/guide/README.md', slug: 'guide' },
      { file: 'docs/guide/firewalls.md', slug: 'guide/firewalls' },
      { file: 'docs/guide/health.md', slug: 'guide/health' },
      { file: 'docs/guide/devices.md', slug: 'guide/devices' },
      { file: 'docs/guide/updates.md', slug: 'guide/updates' },
      { file: 'docs/guide/administration.md', slug: 'guide/administration' },
    ],
  },
  {
    label: 'Installing and running it',
    pages: [
      { file: 'docs/docker.md', slug: 'docker', title: 'Docker or Podman' },
      { file: 'docs/kubernetes.md', slug: 'kubernetes', title: 'Kubernetes' },
      { file: 'docs/reverse-proxy.md', slug: 'reverse-proxy' },
      { file: 'docs/configuration.md', slug: 'configuration' },
      { file: 'docs/upgrading.md', slug: 'upgrading' },
    ],
  },
  {
    label: 'Reference',
    pages: [
      { file: 'acl/README.md', slug: 'privileges', title: 'Read-only privileges' },
      { file: 'docs/glossary.md', slug: 'glossary' },
    ],
  },
]

export const pages = [{ file: 'docs/README.md', slug: '' }, ...groups.flatMap((group) => group.pages)]
