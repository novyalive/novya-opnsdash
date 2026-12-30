#!/usr/bin/env bash
# Keeps the repository free of data that does not belong in it.
#
# Three checks on data, on contents and on paths:
#   1. denylist: extended regexes, one per line, case-insensitive, read from the file named by
#      $SCAN_DENYLIST or, if unset, by `git config scan.denylist`. The list is private and is
#      never committed. If neither is set, or the file is missing, the scan FAILS; the value
#      `none` skips only this check on purpose (CI, contributors without the list).
#   2. IPv4 addresses: only documentation ranges (RFC 5737), loopback, masks, private ranges
#      (RFC 1918) and a few well-known public addresses and version numbers that the tests use. A dashboard for
#      firewalls needs private addresses in its tests; those of real networks go in the denylist.
#      A number with leading zeros (002.000.094.016) is part of a longer one, not an address.
#   3. e-mail addresses: only reserved domains (RFC 2606/6761), GitHub noreply and the address
#      that OPNsense puts in its packages.
#
# And two on commits (AGENTS.md, Commits): novyadev is the author and the committer, and no
# message credits a coding assistant.
#
# Usage:
#   scripts/scan-clean.sh                 tracked and untracked, not ignored, files
#   scripts/scan-clean.sh --staged        the staged version of the changed files (pre-commit)
#   scripts/scan-clean.sh --message FILE  a commit message (commit-msg)
#   scripts/scan-clean.sh --commit SHA    a commit: message, added lines, paths, author (pre-push)
#   scripts/scan-clean.sh --text STRING   a single string, e.g. a branch or tag name (pre-push)
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

mode=tree
arg=
case "${1:-}" in
  --staged) mode=staged ;;
  --message|--commit|--text) mode=${1#--}; arg=${2:?$1 needs a value} ;;
  '') ;;
  *) echo "scan-clean: unknown option $1" >&2; exit 2 ;;
esac

denylist=${SCAN_DENYLIST:-$(git config --get scan.denylist || true)}
if [ -z "$denylist" ]; then
  echo "scan-clean: no denylist configured" >&2
  echo "scan-clean: run 'git config scan.denylist <path>' or set SCAN_DENYLIST (or 'none' to skip that check)" >&2
  exit 2
fi
patterns=
tmp=$(mktemp)
trap 'rm -f "$tmp" ${patterns:+"$patterns"}' EXIT
if [ "$denylist" != none ]; then
  if [ ! -f "$denylist" ]; then
    echo "scan-clean: denylist not found at $denylist" >&2
    exit 2
  fi
  patterns=$(mktemp)
  grep -vE '^[[:space:]]*(#|$)' "$denylist" > "$patterns" || true
  if [ ! -s "$patterns" ]; then
    echo "scan-clean: denylist $denylist has no patterns" >&2
    exit 2
  fi
fi

ip_re='\b([0-9]{1,3}\.){3}[0-9]{1,3}\b'
ip_ok='(0\.0\.0\.0|127\.[0-9.]+|255\.[0-9.]+|192\.0\.2\.[0-9]+|198\.51\.100\.[0-9]+|203\.0\.113\.[0-9]+|10\.[0-9.]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9.]+|192\.168\.[0-9.]+|169\.254\.0\.0|100\.64\.0\.0|224\.0\.0\.0|240\.0\.0\.0|1\.1\.1\.1|8\.8\.8\.8|1\.2\.3\.4|2\.2\.0\.1|([0-9]+\.)*0[0-9]+(\.[0-9]+)*)'
mail_re='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
mail_ok='@([A-Za-z0-9-]+\.)*(example\.(com|org|net)|example|test|invalid|localhost|users\.noreply\.github\.com)$|:project@opnsense\.org$'

# Who commits: novyadev. The first commit, version 0.1.0, is Novya Live's.
author_ok='375375036+novyadev@users.noreply.github.com'
past_author_ok='novyalive@users.noreply.github.com'
# A line that credits a coding assistant: a trailer such as Co-Authored-By, or its signature.
credit_re='^[[:space:]]*[a-z-]+-by:.*(claude|anthropic)|generated (with|by).*claude'

found=0
report() { echo "$1: $2" >&2; found=1; }

# Reports every violation in the file $2, labelled with $1. Runs in this shell (nothing is
# piped into it), so that report() can set $found.
check_file() {
  local label=$1 file=$2 hits
  if [ -n "$patterns" ]; then
    hits=$(grep -niE -f "$patterns" "$file" || true)
    [ -n "$hits" ] && while IFS= read -r line; do report "$label" "denylist: $line"; done <<< "$hits"
  fi
  hits=$( (grep -noE "$ip_re" "$file" || true) | (grep -vE "^[0-9]+:$ip_ok\$" || true))
  [ -n "$hits" ] && while IFS= read -r line; do report "$label" "ip not allowed: $line"; done <<< "$hits"
  hits=$( (grep -noE "$mail_re" "$file" || true) | (grep -viE "$mail_ok" || true))
  [ -n "$hits" ] && while IFS= read -r line; do report "$label" "e-mail not allowed: $line"; done <<< "$hits"
  return 0
}

# Reports every line of the message in the file $2 that credits a coding assistant.
check_credit() {
  local hits
  hits=$(grep -niE "$credit_re" "$2" || true)
  [ -n "$hits" ] && while IFS= read -r line; do report "$1" "credits a coding assistant: $line"; done <<< "$hits"
  return 0
}

# Checks the file $2 unless it is binary; labelled with $1.
check_text_file() {
  grep -qI . "$2" || return 0
  check_file "$1" "$2"
}

# Checks every file of the working tree, binary ones left out, with one grep for each check: a grep
# for each file takes more than a minute on Windows.
check_tree() {
  local hits
  all_files() { git_q ls-files -z --cached --others --exclude-standard --deduplicate; }
  if [ -n "$patterns" ]; then
    hits=$(all_files | xargs -0 grep -HnIisE -f "$patterns" || true)
    [ -n "$hits" ] && while IFS= read -r line; do report denylist "$line"; done <<< "$hits"
  fi
  hits=$( (all_files | xargs -0 grep -HnIosE "$ip_re" || true) | (grep -vE ":[0-9]+:$ip_ok\$" || true))
  [ -n "$hits" ] && while IFS= read -r line; do report "ip not allowed" "$line"; done <<< "$hits"
  hits=$( (all_files | xargs -0 grep -HnIosE "$mail_re" || true) | (grep -viE "$mail_ok" || true))
  [ -n "$hits" ] && while IFS= read -r line; do report "e-mail not allowed" "$line"; done <<< "$hits"
  return 0
}

git_q() { git -c core.quotepath=off "$@"; }

case "$mode" in
  message)
    grep -v '^#' "$arg" > "$tmp" || true
    check_file "commit message" "$tmp"
    check_credit "commit message" "$tmp"
    ;;
  text)
    printf '%s\n' "$arg" > "$tmp"
    check_file "name" "$tmp"
    ;;
  commit)
    c=$(git rev-parse --verify "$arg^{commit}")
    git log -1 --format=%B "$c" > "$tmp"
    check_file "commit $c message" "$tmp"
    check_credit "commit $c message" "$tmp"
    git_q diff-tree --root --no-commit-id --name-only -r "$c" > "$tmp"
    check_file "commit $c paths" "$tmp"
    # Added lines only: what this commit puts into history. The diff's leading plus sign is removed,
    # so that it does not join the text after it: a line that starts with an at sign followed by a
    # file name would otherwise read as an e-mail address.
    git_q diff-tree --root --no-commit-id -p -U0 --no-color --no-renames -r "$c" \
      | { grep -E '^\+' || true; } | { grep -vE '^\+\+\+ ' || true; } | sed 's/^+//' > "$tmp"
    check_file "commit $c content" "$tmp"
    for who in "$(git log -1 --format=%ae "$c")" "$(git log -1 --format=%ce "$c")"; do
      case "$who" in
        "$author_ok"|"$past_author_ok") ;;
        *) report "commit $c" "author or committer is not novyadev ($author_ok): $who" ;;
      esac
    done
    ;;
  tree|staged)
    if [ "$mode" = staged ]; then
      for ident in GIT_AUTHOR_IDENT GIT_COMMITTER_IDENT; do
        who=$(git var "$ident" | sed 's/^.*<\(.*\)>.*$/\1/')
        [ "$who" = "$author_ok" ] || report "$ident" "is not novyadev ($author_ok): $who"
      done
      files=$(git_q diff --cached --name-only --diff-filter=ACMR)
      printf '%s\n' "$files" > "$tmp"
      check_file "file names" "$tmp"
      while IFS= read -r f; do
        [ -z "$f" ] && continue
        git show ":$f" > "$tmp"
        check_text_file "$f" "$tmp"
      done <<< "$files"
    else
      git_q ls-files --cached --others --exclude-standard --deduplicate > "$tmp"
      check_file "file names" "$tmp"
      while IFS= read -r f; do
        if [ ! -f "$f" ] || [ ! -r "$f" ]; then
          report "$f" "listed by git but not readable (deleted? stage the deletion)"
        fi
      done < "$tmp"
      check_tree
    fi
    ;;
esac

if [ "$found" -ne 0 ]; then
  echo "scan-clean: FAILED" >&2
  exit 1
fi
echo "scan-clean: ok ($mode)"
