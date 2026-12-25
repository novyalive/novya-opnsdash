#!/bin/sh
# opnsdash: installs on the firewall the ACL file with the three read-only privileges
# ("Opnsdash: read-only polling" and "Opnsdash: read-only connected devices", ADR 0001; "Opnsdash:
# read-only HAProxy", ADR 0006). Installing it grants nothing: privileges are assigned to the group.
#
# Run it on the firewall as root, with your own SSH credentials (the dashboard keeps none):
#
#   ssh root@<firewall> 'sh -s' < install-acl.sh
#
# It can be run as many times as you like, also after an OPNsense update that removed the file.
# It does not touch config.xml: group, user and API key are created from the GUI.
set -eu

DIR=/usr/local/opnsense/mvc/app/models/Opnsdash/Readonly/ACL

version=$(opnsense-version -v 2>/dev/null || echo 0)
# The revision can come right after the minor version: 25.1_4.
major=$(echo "$version" | tr '_' '.' | cut -d. -f1)
minor=$(echo "$version" | tr '_' '.' | cut -d. -f2)
if [ "${major:-0}" -lt 25 ] || { [ "$major" -eq 25 ] && [ "${minor:-0}" -lt 7 ]; }; then
    echo "error: OPNsense $version is not supported, 25.7 or later is required (ADR 0002)" >&2
    exit 1
fi

mkdir -p "$DIR"
tmp="$DIR/.ACL.xml.$$"
cat > "$tmp" <<'OPNSDASH_ACL'
<?xml version="1.0"?>
<!--
  opnsdash: read-only privileges for the dashboard (ADR 0001 and 0006).
  Installed as /usr/local/opnsense/mvc/app/models/Opnsdash/Readonly/ACL/ACL.xml by
  acl/install-acl.sh. Exact patterns only: no "*", no trailing slash, no query string.
  The OPNsense ACL does not tell GET from POST: every URL below was chosen because, even as a
  POST, it does not write the configuration, restart or install anything.
  The HAProxy privilege reads the whole haproxy.conf, secrets included (ADR 0006): it is granted
  separately. Never api/haproxy/export/download, which contains the private keys of certificates.
  File version: 2
-->
<acl>
    <page-opnsdash-readonly-poll>
        <name>Opnsdash: read-only polling</name>
        <patterns>
            <pattern>api/core/firmware/status</pattern>
            <pattern>api/core/firmware/running</pattern>
            <pattern>api/routes/gateway/status</pattern>
            <pattern>api/diagnostics/traffic/interface</pattern>
            <pattern>api/diagnostics/interface/get_interface_statistics</pattern>
            <pattern>api/diagnostics/system/system_information</pattern>
            <pattern>api/diagnostics/system/system_resources</pattern>
            <pattern>api/diagnostics/system/system_time</pattern>
            <pattern>api/diagnostics/system/system_disk</pattern>
            <pattern>api/diagnostics/system/system_temperature</pattern>
            <pattern>api/diagnostics/cpu_usage/stream</pattern>
        </patterns>
    </page-opnsdash-readonly-poll>
    <page-opnsdash-readonly-devices>
        <name>Opnsdash: read-only connected devices</name>
        <patterns>
            <pattern>api/diagnostics/interface/get_arp</pattern>
            <pattern>api/diagnostics/interface/get_ndp</pattern>
            <pattern>api/hostdiscovery/service/search</pattern>
            <pattern>api/kea/leases4/search</pattern>
            <pattern>api/kea/leases6/search</pattern>
            <pattern>api/dnsmasq/leases/search</pattern>
            <pattern>api/dhcpv4/leases/search_lease</pattern>
            <pattern>api/dhcpv6/leases/search_lease</pattern>
            <pattern>api/kea/dhcpv4/search_reservation</pattern>
            <pattern>api/kea/dhcpv6/search_reservation</pattern>
            <pattern>api/dnsmasq/settings/search_host</pattern>
        </patterns>
    </page-opnsdash-readonly-devices>
    <page-opnsdash-readonly-haproxy>
        <name>Opnsdash: read-only HAProxy</name>
        <patterns>
            <pattern>api/haproxy/export/config</pattern>
        </patterns>
    </page-opnsdash-readonly-haproxy>
</acl>
OPNSDASH_ACL
chmod 644 "$tmp"
mv "$tmp" "$DIR/ACL.xml"

# The ACL is cached for one hour: drop the cache so that the privileges show up at once.
rm -f /var/lib/php/tmp/opnsense_acl_cache.json /tmp/opnsense_acl_cache.json

echo "opnsdash ACL installed on OPNsense $version: $DIR/ACL.xml"
echo "sha256: $(sha256 -q "$DIR/ACL.xml")"
