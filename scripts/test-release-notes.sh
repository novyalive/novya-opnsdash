#!/usr/bin/env bash
# Tests scripts/release-notes.sh, which a release runs, in a throwaway repository: a tag's
# description becomes the release's title and notes as it was written, and a tag without one, or
# whose first line does not name it, writes nothing.
#
# Usage:
#   bash scripts/test-release-notes.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export REPO="$work/repo"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Makes the annotated tag $1 with the description read from standard input, kept as it is.
tag() {
  git -C "$REPO" tag -a --cleanup=whitespace -F - "$1"
}

# Checks that the script refuses the tag $1 (status 1; 2 is a mistake in the arguments) saying $2,
# and writes nothing.
refused() {
  local status=0 output
  output=$(bash "$root/scripts/release-notes.sh" "$1" "$work/refused" 2>&1) || status=$?
  [ "$status" -eq 1 ] || fail "$1: status $status, not 1: $output"
  [[ "$output" == *"$2"* ]] || fail "$1: does not say '$2': $output"
  [ ! -e "$work/refused" ] || fail "$1: refused, but something was written"
}

git init -q "$REPO"
git -C "$REPO" config user.name Test
git -C "$REPO" config user.email test@example.com
git -C "$REPO" config tag.gpgSign false
git -C "$REPO" config commit.gpgSign false
git -C "$REPO" commit -q --allow-empty -m 'A commit, whose message is no release note'

# 1. The title is the first line, and the notes are the rest, headings and code included.
notes=$'### Tickets\n- A `quoted` word, a "$HOME" and a \\ stay as they are\n\n### Upgrading from 1.1\n\n    kept   spaces'
printf 'v1.2.3: Tickets, and more\n\n%s\n' "$notes" | tag v1.2.3
bash "$root/scripts/release-notes.sh" v1.2.3 "$work/notes" > /dev/null
[ "$(cat "$work/notes/title")" = 'v1.2.3: Tickets, and more' ] || fail "title: $(cat "$work/notes/title")"
[ "$(cat "$work/notes/notes.md")" = "$notes" ] || fail "notes: $(cat "$work/notes/notes.md")"
echo "ok 1 - the first line is the title and the rest the notes, as written"

# 2. A pre-release has notes too.
printf 'v1.3.0-rc.1: To try\n\nNot for production.\n' | tag v1.3.0-rc.1
bash "$root/scripts/release-notes.sh" v1.3.0-rc.1 "$work/rc" > /dev/null
[ "$(cat "$work/rc/notes.md")" = 'Not for production.' ] || fail "notes: $(cat "$work/rc/notes.md")"
echo "ok 2 - a pre-release's notes"

# 3. Tags that do not say what the version brings.
git -C "$REPO" tag v2.0.0
refused v2.0.0 'v2.0.0 has no description'
echo 'v2.1.0: Only a title' | tag v2.1.0
refused v2.1.0 'v2.1.0 has a title and no notes'
printf 'v1.2.3: Of another version\n\nNotes.\n' | tag v2.2.0
refused v2.2.0 'does not start with "v2.2.0: "'
printf 'v2.3.0:\n\nNotes.\n' | tag v2.3.0
refused v2.3.0 'does not start with "v2.3.0: "'
refused v9.9.9 'there is no tag v9.9.9'
echo "ok 3 - no description, no notes, another version's title, no title and no tag are refused"

# 4. Mistakes in the arguments.
for args in '' 'v1.2.3' "v1.2.3 $work/refused more"; do
  status=0
  # shellcheck disable=SC2086 # split on purpose
  bash "$root/scripts/release-notes.sh" $args > /dev/null 2>&1 || status=$?
  [ "$status" -eq 2 ] || fail "arguments '$args': status $status, not 2"
done
echo "ok 4 - a missing or a third argument is a mistake (status 2)"

echo "all cases passed"
