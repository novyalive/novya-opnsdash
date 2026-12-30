#!/usr/bin/env bash
# Writes the title and the notes of a version's GitHub release from its tag's description:
# DIR/title, the description's first line, and DIR/notes.md, the rest. The release workflow
# (.github/workflows/release.yml) runs it on a version tag before it publishes anything;
# scripts/test-release-notes.sh tests it in CI. CONTRIBUTING.md (Releasing a version) says how
# to write the description and make the tag.
#
# It refuses, and writes nothing, a tag without a description (git calls it lightweight), one whose
# first line is not "TAG: what the version brings", and one with nothing after that line.
#
# Usage:
#   bash scripts/release-notes.sh TAG DIR
#
# Environment: REPO (the repository that has the tag, this one by default).
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: release-notes.sh TAG DIR" >&2
  exit 2
fi
tag=$1
dir=$2
repo=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}

refuse() {
  echo "release-notes: $*; see Releasing a version in CONTRIBUTING.md" >&2
  exit 1
}

type=$(git -C "$repo" cat-file -t "refs/tags/$tag" 2> /dev/null) || refuse "there is no tag $tag"
[ "$type" = tag ] || refuse "$tag has no description"
title=$(git -C "$repo" for-each-ref "refs/tags/$tag" --format='%(contents:subject)')
notes=$(git -C "$repo" for-each-ref "refs/tags/$tag" --format='%(contents:body)')
[[ "$title" == "$tag: "?* ]] || refuse "the description of $tag does not start with \"$tag: \" and what it brings"
[[ "$notes" == *[![:space:]]* ]] || refuse "$tag has a title and no notes"

mkdir -p "$dir"
printf '%s\n' "$title" > "$dir/title"
printf '%s\n' "$notes" > "$dir/notes.md"
echo "release-notes: $title"
