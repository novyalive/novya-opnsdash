#!/usr/bin/env bash
# opnsdash: checks the matrix of read-only privileges on a real firewall. Useful for testing and
# as a check after an upgrade.
#
#   OPNSENSE_KEY=... OPNSENSE_SECRET=... acl/verify-acl.sh https://firewall [full|polling] [--haproxy] [--insecure]
#
#   full      the user has "Opnsdash: read-only polling" and "Opnsdash: read-only connected devices"
#   polling   the user only has "Opnsdash: read-only polling"
#   --haproxy   the user also has "Opnsdash: read-only HAProxy" (ADR 0006); without it, the script
#               checks that the HAProxy configuration is denied
#   --insecure  accepts a self-signed certificate (test systems only)
#
# It only makes GET requests. The variants that must be refused include write actions (reboot,
# update, flush_arp, del_lease): in OPNsense 25.7 they only act on POST, so even a wrong ACL would
# not start them with a GET. Responses are neither saved nor shown: the HAProxy one has secrets.
#
# Results: 200 for granted URLs (or 404 if the component does not exist in that version, e.g.
# Hostwatch before 25.7.11, or HAProxy without the os-haproxy plugin); 403 for denied ones (or 404:
# no exposure). Exits with 0 only if everything matches.
set -euo pipefail

usage='usage: verify-acl.sh https://firewall [full|polling] [--haproxy] [--insecure]'
url=${1:?$usage}
url=${url%/}
shift
mode=full
haproxy=no
insecure=()
for a in "$@"; do
  case "$a" in
    full|polling) mode=$a ;;
    --haproxy) haproxy=ok ;;
    --insecure) insecure=(-k) ;;
    *) echo "unknown parameter: $a" >&2; echo "$usage" >&2; exit 2 ;;
  esac
done
: "${OPNSENSE_KEY:?missing OPNSENSE_KEY}" "${OPNSENSE_SECRET:?missing OPNSENSE_SECRET}"

POLLING=(
  api/core/firmware/status
  api/core/firmware/running
  api/routes/gateway/status
  api/diagnostics/traffic/interface
  api/diagnostics/interface/get_interface_statistics
  api/diagnostics/system/system_information
  api/diagnostics/system/system_resources
  api/diagnostics/system/system_time
  api/diagnostics/system/system_disk
  api/diagnostics/system/system_temperature
  api/diagnostics/cpu_usage/stream
)
DEVICES=(
  api/diagnostics/interface/get_arp
  api/diagnostics/interface/get_ndp
  api/hostdiscovery/service/search
  api/kea/leases4/search
  api/kea/leases6/search
  api/dnsmasq/leases/search
  api/dhcpv4/leases/search_lease
  api/dhcpv6/leases/search_lease
  api/kea/dhcpv4/search_reservation
  api/kea/dhcpv6/search_reservation
  api/dnsmasq/settings/search_host
)
HAPROXY=(
  api/haproxy/export/config
)
# Variants and actions that no opnsdash privilege may reach.
DENIED=(
  'api/core/firmware/status/'
  'api/core/firmware/status?x=1'
  api/core/firmware/info
  api/core/firmware/update
  api/core/firmware/reboot
  api/core/firmware/upgrade
  api/diagnostics/system/systemResources
  'api/diagnostics/interface/get_arp?resolve=yes'
  'api/diagnostics/interface/get_arp/'
  api/diagnostics/interface/flush_arp
  api/kea/leases4/del_lease/10.0.0.1
  api/dhcpv4/leases/del_lease/10.0.0.1
  api/hostdiscovery/service/stop
  'api/kea/leases4/search/'
  api/routing/settings/search_gateway
  api/core/system/status
  'api/haproxy/export/config/'
  'api/haproxy/export/config?x=1'
  api/haproxy/export/diff
  api/haproxy/export/download/all
  api/haproxy/export/download/config
  api/haproxy/settings/get
  api/haproxy/settings/search_servers
  api/haproxy/settings/get_server
  api/haproxy/service/status
  api/haproxy/service/reconfigure
)

# Credentials go to curl through stdin, not on the command line (visible in ps).
http_code() {
  printf 'user = "%s:%s"\n' "$OPNSENSE_KEY" "$OPNSENSE_SECRET" |
    curl -K - ${insecure[@]+"${insecure[@]}"} -s -o /dev/null -w '%{http_code}' --max-time 8 "$url/$1" || true
}

errors=0
no_plugin=no
row() { printf '%-4s %-3s %-55s %s\n' "$1" "$2" "$3" "$4"; }

check() { # $1 = expected (ok|no), $2 = path
  local result note=""
  c=$(http_code "$2")
  c=${c:0:3}
  case "$1:$c" in
    ok:200)  result=OK ;;
    ok:404)  result=OK; note="component missing in this version" ;;
    no:403)  result=OK ;;
    no:404)  result=OK; note="does not exist (no exposure)" ;;
    *:401)   echo "error: 401, wrong key or secret, or user disabled" >&2; exit 1 ;;
    *)       result=ERR; errors=$((errors + 1)); note="expected $([[ $1 == ok ]] && echo 200 || echo 403)" ;;
  esac
  row "$result" "$c" "$2" "$note"
}

echo "Firewall: $url   expected privileges: $mode$([[ $haproxy == ok ]] && echo ' + haproxy')"
# Outside the Source Networks of the group OPNsense answers 403 to everything (not 401): if even the
# first granted URL gives 403, the problem is almost certainly there, not in the ACL.
first=$(http_code "${POLLING[0]}"); first=${first:0:3}
if [[ $first == 403 ]]; then
  echo "error: 403 also on ${POLLING[0]}: check that the IP you are running from is in the Source Networks of the group, and that the group has \"Opnsdash: read-only polling\"" >&2
  exit 1
fi
echo "== Opnsdash: read-only polling (expected 200)"
for p in "${POLLING[@]}"; do check ok "$p"; done
if [[ $mode == full ]]; then
  echo "== Opnsdash: read-only connected devices (expected 200)"
  for p in "${DEVICES[@]}"; do check ok "$p"; done
else
  echo "== Devices without their privilege (expected 403)"
  for p in "${DEVICES[@]}"; do check no "$p"; done
fi
if [[ $haproxy == ok ]]; then
  echo "== Opnsdash: read-only HAProxy (expected 200)"
else
  echo "== HAProxy configuration without its privilege (expected 403)"
fi
for p in "${HAPROXY[@]}"; do
  check "$haproxy" "$p"
  if [[ $c == 404 ]]; then no_plugin=yes; fi
done
echo "== Variants and actions not granted (expected 403)"
for p in "${DENIED[@]}"; do check no "$p"; done

if ((errors)); then
  echo "✖ $errors unexpected responses" >&2
  exit 1
fi
echo "✔ Privilege matrix as expected"
if [[ $no_plugin == yes ]]; then
  echo "! os-haproxy is not installed: OPNsense answers 404 before looking at privileges, so the HAProxy one was not verified"
fi
