#!/bin/sh
# Regenerates deploy/kubernetes/opnsdash.yaml from the Helm chart (default values).
# Blank lines are dropped: their number changes with the Helm version.
set -eu
cd "$(dirname "$0")/.."
{
  echo '# Generated from charts/novya-opnsdash (default values) by scripts/kubernetes-yaml.sh: do not edit.'
  echo '# Install with docs/kubernetes.md, section "Without Helm".'
  helm template opnsdash charts/novya-opnsdash -n opnsdash --set persistence.keep=false |
    grep -v 'helm.sh/\|managed-by\|^# Source' | sed '/^$/d; 1{/^---$/d;}'
} > deploy/kubernetes/opnsdash.yaml
