#!/bin/sh
# opnsdash: registers a firewall with a Tunnel connection (ADR 0004 and 0005).
#
# The dashboard serves it from a registration link, inside a function and with the parameters
# already filled in, so that one line is enough on the firewall:
#
#   fetch -qo- https://<dashboard>/r/<token> | sh
#
# Parameters:
#   --dashboard host:port    public UDP endpoint of the dashboard
#   --key <base64>           WireGuard public key of the dashboard
#   --address a.b.c.d        address of the firewall in the Tunnel
#   --dashboard-ip a.b.c.d   address of the dashboard in the Tunnel (default 10.254.0.1)
#   --link <url>             the registration link: the public key of the firewall is sent here
#   --receiver <port>        dashboard port in the Tunnel that receives the credentials
#   --haproxy                adds the "Opnsdash: read-only HAProxy" privilege (ADR 0006): the API key
#                            can read the whole HAProxy configuration, secrets included. A
#                            rotation keeps it; to remove it, take it away from the group
#   --force                  goes on even if enabling WireGuard would start other instances
#   --remove                 removes what the script created (needs --key too)
#
# Order: checks and keys, changing nothing; then the public key goes to the link, which is used up;
# only then the ACL file (function opnsdash_acl, which the dashboard puts before this script) and
# the configuration; last, the credentials (API key, secret, fingerprint) go to the dashboard
# inside the Tunnel. The credentials never leave the Tunnel and are never printed.
#
# It only creates native components, all in config.xml except the ACL file: WireGuard instance and
# peer, two floating rules, cron jobs, user and group "opnsdash". It only touches objects that it
# recognizes as its own: if it finds an object with the same name that it does not recognize, it
# stops before changing anything. It can be run again: it regenerates keys and API key (rotation).
set -eu

DASH=""; KEY=""; ADDR=""; DIP="10.254.0.1"; LINK=""; RCV_PORT=""; REMOVE=0; FORCE=0; HAPROXY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dashboard) DASH="${2:-}"; shift 2 || exit 2;;
    --key) KEY="${2:-}"; shift 2 || exit 2;;
    --address) ADDR="${2:-}"; shift 2 || exit 2;;
    --dashboard-ip) DIP="${2:-}"; shift 2 || exit 2;;
    --link) LINK="${2:-}"; shift 2 || exit 2;;
    --receiver) RCV_PORT="${2:-}"; shift 2 || exit 2;;
    --haproxy) HAPROXY=1; shift;;
    --force) FORCE=1; shift;;
    --remove) REMOVE=1; shift;;
    *) echo "error: unknown parameter: $1" >&2; exit 2;;
  esac
done

# Every parameter ends up in PHP and in config.xml: only strict forms are accepted.
ipv4='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
echo "$KEY" | grep -Eq '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$' || { echo "error: key not valid" >&2; exit 2; }
echo "$DIP" | grep -Eq "$ipv4" || { echo "error: dashboard address not valid" >&2; exit 2; }
HOST=""; PORT=""
if [ "$REMOVE" -eq 0 ]; then
  HOST="${DASH%:*}"; PORT="${DASH##*:}"
  [ "$HOST" != "$DASH" ] || { echo "error: --dashboard needs host:port" >&2; exit 2; }
  echo "$HOST" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' || { echo "error: host not valid" >&2; exit 2; }
  { echo "$PORT" | grep -Eq '^[0-9]{1,5}$' && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]; } || { echo "error: port not valid" >&2; exit 2; }
  echo "$ADDR" | grep -Eq "$ipv4" || { echo "error: address not valid" >&2; exit 2; }
  [ "$ADDR" != "$DIP" ] || { echo "error: the address of the firewall is the one of the dashboard" >&2; exit 2; }
  echo "$LINK" | grep -Eq '^https://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?/r/[0-9a-f]{64}$' || { echo "error: link not valid" >&2; exit 2; }
  { echo "$RCV_PORT" | grep -Eq '^[0-9]{1,5}$' && [ "$RCV_PORT" -ge 1 ] && [ "$RCV_PORT" -le 65535 ]; } || { echo "error: receiver port not valid" >&2; exit 2; }
fi

# First of all: the models used below exist since 25.7 (ADR 0002).
VERSION=$(opnsense-version -v 2>/dev/null || echo 0)
if [ "$REMOVE" -eq 0 ]; then
  # The revision can come right after the minor version: 25.1_4.
  MAJOR=$(echo "$VERSION" | tr '_' '.' | cut -d. -f1); MINOR=$(echo "$VERSION" | tr '_' '.' | cut -d. -f2)
  if [ "${MAJOR:-0}" -lt 25 ] || { [ "$MAJOR" -eq 25 ] && [ "${MINOR:-0}" -lt 7 ]; }; then
    echo "error: OPNsense $VERSION is not supported, 25.7 or later is required" >&2
    echo "No changes made." >&2
    exit 1
  fi
fi

PHP=$(mktemp /tmp/opnsdash-tunnel.XXXXXX)
RESP=$(mktemp /tmp/opnsdash-tunnel.XXXXXX)
CRED=$(mktemp /tmp/opnsdash-tunnel.XXXXXX)
trap 'rm -f "$PHP" "$RESP" "$CRED"' EXIT
# Also with Ctrl+C or a dropped SSH session: FreeBSD sh does not run EXIT on a signal.
trap 'exit 1' HUP INT TERM
cat > "$PHP" <<'__PHP__'
<?php
// Each phase is a separate PHP process: OPNsense keeps the options of relation and interface
// fields in a static cache, so an entry created in one process can only be linked in the next
// one.
//   0  checks, changing nothing
//   1  removes the entries of the script (the group is emptied: see below); then enables
//      WireGuard and creates the "dashboard" peer
//   1b creates the instance linked to the peer and applies (the "wireguard" interface group appears)
//   2  floating rules, cron jobs, user with API key
//   3  group with privileges and Source Networks, applies
require_once('script/load_phalcon.php');
require_once('legacy_bindings.inc');
use OPNsense\Core\Config;
use OPNsense\Core\Backend;

const OPNSDASH_NAME = 'opnsdash';
const PEER = 'opnsdash-dashboard';
// Markers: exact descriptions of the objects created by the script.
const D_USER = 'opnsdash: read-only access via Tunnel';
const D_GROUP = 'opnsdash: read-only access via Tunnel';
const D_PASS = 'opnsdash: dashboard to API';
const D_BLOCK = 'opnsdash: dashboard, everything else blocked';
const D_FIRMWARE = 'opnsdash: update check';
const D_DNS = 'opnsdash: WireGuard DNS renewal';
const D_RESTART = 'opnsdash: hourly Tunnel restart';
const PRIV_HAPROXY = 'page-opnsdash-readonly-haproxy';
const PRIV_ALL = ['page-opnsdash-readonly-poll', 'page-opnsdash-readonly-devices', PRIV_HAPROXY];

$phase = getenv('F_PHASE');
$remove = getenv('F_REMOVE') === '1';
$key = getenv('F_KEY');
$dip = getenv('F_DIP'); $addr = getenv('F_ADDR'); $host = getenv('F_HOST');
$be = new Backend();
Config::getInstance()->lock();

function opnsdash_save($m) {
    $errors = 0;
    foreach ($m->performValidation() as $msg) {
        fwrite(STDERR, get_class($m) . ': ' . $msg->getField() . ': ' . $msg->getMessage() . "\n");
        $errors++;
    }
    if ($errors) { exit(1); }
    $m->serializeToConfig(false, true);
}
function opnsdash_apply($be, $what) {
    if (in_array('wireguard', $what)) {
        $be->configdRun('interface invoke registration');
        $be->configdRun('template reload OPNsense/Wireguard');
        $be->configdpRun('wireguard configure');
    }
    if (in_array('filter', $what)) { $be->configdRun('filter reload'); }
    if (in_array('cron', $what)) { $be->configdRun('cron restart'); }
    if (in_array('auth', $what)) { $be->configdpRun('auth user changed', [OPNSDASH_NAME]); }
}
/** The peer of the script: name and key of the dashboard. */
function our_peer($cli, $key) {
    foreach ($cli->clients->client->iterateItems() as $uuid => $c) {
        if ((string)$c->name === PEER && (string)$c->pubkey === $key) { return $uuid; }
    }
    return null;
}
/** The instance of the script: name, and our peer among its peers. */
function our_instance($srv, $cuuid) {
    foreach ($srv->servers->server->iterateItems() as $uuid => $s) {
        if ((string)$s->name === OPNSDASH_NAME && $cuuid !== null
            && in_array($cuuid, explode(',', (string)$s->peers))) {
            return $uuid;
        }
    }
    return null;
}
function ip_in($ip, $net, $bit) {
    $m = $bit == 0 ? 0 : (~0 << (32 - $bit)) & 0xFFFFFFFF;
    return (ip2long($ip) & $m) === (ip2long($net) & $m);
}

if ($phase === '0') {
    $errors = []; $warnings = [];
    $cli = new \OPNsense\Wireguard\Client();
    $srv = new \OPNsense\Wireguard\Server();
    $cuuid = our_peer($cli, $key);
    $suuid = our_instance($srv, $cuuid);
    foreach ($cli->clients->client->iterateItems() as $uuid => $c) {
        if ((string)$c->name === PEER && $uuid !== $cuuid) {
            $errors[] = "a WireGuard peer \"" . PEER . "\" with another key already exists: remove it by hand or use the dashboard that created it";
        }
    }
    $others = 0; $our_if = '';
    foreach ($srv->servers->server->iterateItems() as $uuid => $s) {
        if ($uuid === $suuid) { $our_if = 'wg' . (string)$s->instance; continue; }
        if ((string)$s->name === OPNSDASH_NAME) {
            $errors[] = "a WireGuard instance \"" . OPNSDASH_NAME . "\" not created by the script already exists";
        }
        if ((string)$s->enabled === '1') { $others++; }
    }
    foreach ((new \OPNsense\Auth\User())->user->iterateItems() as $u) {
        if ((string)$u->name === OPNSDASH_NAME && (string)$u->descr !== D_USER) {
            $errors[] = "a user \"" . OPNSDASH_NAME . "\" not created by the script already exists";
        }
    }
    foreach ((new \OPNsense\Auth\Group())->group->iterateItems() as $g) {
        if ((string)$g->name === OPNSDASH_NAME && (string)$g->description !== D_GROUP) {
            $errors[] = "a group \"" . OPNSDASH_NAME . "\" not created by the script already exists";
        }
    }
    if (!$remove) {
        $gen = new \OPNsense\Wireguard\General();
        if ((string)$gen->enabled !== '1' && $others > 0 && getenv('F_FORCE') !== '1') {
            $errors[] = "WireGuard is off but has $others configured instances: enabling it would start them. Check them, then run again adding --force: fetch -qo- <link> | sh -s -- --force (the link is still valid)";
        }
        // Tunnel network already used by another interface.
        $iface = '';
        foreach (explode("\n", (string)shell_exec('/sbin/ifconfig -a')) as $line) {
            if (preg_match('/^([a-z0-9_.]+):/', $line, $m)) { $iface = $m[1]; continue; }
            if ($iface === $our_if) { continue; }
            if (preg_match('/^\s+inet ([0-9.]+) netmask 0x([0-9a-f]{8})/', $line, $m)) {
                $bit = substr_count(decbin(hexdec($m[2])), '1');
                if ($m[1] === '127.0.0.1') { continue; }
                foreach ([$addr, $dip] as $ip) {
                    if (ip_in($ip, $m[1], $bit)) {
                        $errors[] = "the Tunnel address $ip falls in the network of $iface ($m[1]/$bit)";
                    }
                }
            }
        }
        $route = (string)shell_exec('/sbin/route -n get ' . escapeshellarg($dip) . ' 2>/dev/null');
        if (preg_match('/destination: (\S+)/', $route, $d) && preg_match('/interface: (\S+)/', $route, $i)
            && !in_array($d[1], ['default', '0.0.0.0'], true) && $i[1] !== $our_if) {
            $errors[] = "the dashboard address $dip is already reachable via {$i[1]} (route {$d[1]})";
        }
        // With "Listen interfaces" set, the GUI only listens there (and on lo0): the Tunnel, which
        // is not an assigned interface, would not reach it.
        $webgui = Config::getInstance()->object()->system->webgui;
        if (!empty((string)($webgui->interfaces ?? ''))) {
            $errors[] = "the GUI only listens on the interfaces " . (string)$webgui->interfaces
                . " (System > Settings > Administration > Listen Interfaces): the Tunnel cannot reach it. Set All, then run again";
        }
        $port = (string)($webgui->port ?? '');
        echo "port: " . ($port === '' ? '443' : $port) . "\n";
        foreach ((new \OPNsense\Firewall\Filter())->rules->rule->iterateItems() as $r) {
            $d = (string)$r->description;
            if ($d !== D_PASS && $d !== D_BLOCK && (string)$r->enabled === '1' && (int)(string)$r->sequence <= 2) {
                $warnings[] = "the rule \"$d\" (sequence " . (string)$r->sequence . ") is evaluated before the opnsdash ones: check that it opens nothing to the dashboard";
            }
        }
    }
    // One line per message: the shell must not have to parse JSON.
    foreach ($warnings as $a) { echo "warning: $a\n"; }
    foreach ($errors as $e) { echo "error: $e\n"; }
    exit(0);
}

if ($phase === '1') {
    // First the objects that refer to others: group → user, instance → peer. Only marked objects.
    // In a rotation the group stays, without members: if the script is interrupted before phase 3,
    // the next run finds its privileges again, including the HAProxy one.
    $gm = new \OPNsense\Auth\Group();
    foreach ($gm->group->iterateItems() as $uuid => $g) {
        if ((string)$g->name === OPNSDASH_NAME && (string)$g->description === D_GROUP) {
            if ($remove) { $gm->group->del($uuid); } else { $g->member = ''; }
        }
    }
    opnsdash_save($gm);
    $um = new \OPNsense\Auth\User();
    foreach ($um->user->iterateItems() as $uuid => $u) {
        if ((string)$u->name === OPNSDASH_NAME && (string)$u->descr === D_USER) { $um->user->del($uuid); }
    }
    opnsdash_save($um);
    $fil = new \OPNsense\Firewall\Filter();
    foreach ($fil->rules->rule->iterateItems() as $uuid => $r) {
        if (in_array((string)$r->description, [D_PASS, D_BLOCK], true)) { $fil->rules->rule->del($uuid); }
    }
    opnsdash_save($fil);
    $cron = new \OPNsense\Cron\Cron();
    foreach ($cron->jobs->job->iterateItems() as $uuid => $j) {
        if (in_array((string)$j->description, [D_FIRMWARE, D_DNS, D_RESTART], true)) { $cron->jobs->job->del($uuid); }
    }
    opnsdash_save($cron);
    $cli = new \OPNsense\Wireguard\Client();
    $srv = new \OPNsense\Wireguard\Server();
    $cuuid = our_peer($cli, $key);
    $suuid = our_instance($srv, $cuuid);
    if ($suuid !== null) { $srv->servers->server->del($suuid); opnsdash_save($srv); }
    if ($cuuid !== null) { $cli->clients->client->del($cuuid); opnsdash_save($cli); }
    if ($remove) {
        $others = 0;
        foreach ($srv->servers->server->iterateItems() as $s) { $others++; }
        $gen = new \OPNsense\Wireguard\General();
        if ($others === 0) { $gen->enabled = '0'; opnsdash_save($gen); }
        // The ACL file may also be used by registrations with a Direct connection.
        $acl_in_use = false;
        foreach ($gm->group->iterateItems() as $g) {
            if (array_intersect(PRIV_ALL, explode(',', (string)$g->priv))) { $acl_in_use = true; }
        }
        foreach ($um->user->iterateItems() as $u) {
            if (array_intersect(PRIV_ALL, explode(',', (string)$u->priv))) { $acl_in_use = true; }
        }
        Config::getInstance()->save();
        opnsdash_apply($be, ['wireguard', 'filter', 'cron', 'auth']);
        echo json_encode(['acl_in_use' => $acl_in_use, 'wireguard_off' => $others === 0]), "\n";
        exit(0);
    }
    $gui_port = (string)(Config::getInstance()->object()->system->webgui->port ?? '');
    if ($gui_port === '') { $gui_port = '443'; }
    // First the rules, then the Tunnel: there is never a moment with the Tunnel up and no block.
    // Two floating quick rules, sequence 1 and 2: floating rules come before group and interface
    // rules, and MVC rules come before legacy ones. So a "pass any" rule of the administrator on
    // the WireGuard group (road warriors) opens nothing to the dashboard except the GUI.
    $r = $fil->rules->rule->Add();
    $r->enabled = '1'; $r->sequence = '1';
    $r->action = 'pass';
    $r->quick = '1';
    $r->direction = 'in';
    $r->ipprotocol = 'inet';
    $r->protocol = 'TCP';
    $r->source_net = $dip . '/32';
    $r->destination_net = $addr . '/32';
    $r->destination_port = $gui_port;
    $r->description = D_PASS;
    $r = $fil->rules->rule->Add();
    $r->enabled = '1'; $r->sequence = '2';
    $r->action = 'block';
    $r->quick = '1';
    $r->log = '1';
    $r->direction = 'in';
    $r->ipprotocol = 'inet';
    $r->protocol = 'any';
    $r->source_net = $dip . '/32';
    $r->destination_net = 'any';
    $r->description = D_BLOCK;
    opnsdash_save($fil);

    $gen = new \OPNsense\Wireguard\General(); $gen->enabled = '1'; opnsdash_save($gen);

    $c = $cli->clients->client->Add();
    $c->enabled = '1';
    $c->name = PEER;
    $c->pubkey = $key;
    $c->tunneladdress = $dip . '/32';
    $c->serveraddress = $host;
    $c->serverport = getenv('F_PORT');
    $c->keepalive = '25';
    $cuuid = $c->getAttributes()['uuid'];
    opnsdash_save($cli);
    Config::getInstance()->save();
    echo json_encode(['cuuid' => $cuuid]), "\n";
    exit(0);
}

if ($phase === '1b') {
    $srv = new \OPNsense\Wireguard\Server();
    $s = $srv->servers->server->Add();
    $s->enabled = '1';
    $s->name = OPNSDASH_NAME;
    $s->privkey = getenv('F_PRIV');
    $s->pubkey = getenv('F_PUB');
    $s->tunneladdress = $addr . '/32';
    $s->peers = getenv('F_CUUID');
    opnsdash_save($srv);
    Config::getInstance()->save();
    opnsdash_apply($be, ['filter']);
    opnsdash_apply($be, ['wireguard']);
    exit(0);
}

if ($phase === '2') {
    $srv = new \OPNsense\Wireguard\Server();
    $suuid = our_instance($srv, our_peer(new \OPNsense\Wireguard\Client(), $key));
    // The uuid goes into the cron job below: without it, "wireguard restart" would restart every
    // instance of the firewall each hour.
    if (!preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/', (string)$suuid)) {
        fwrite(STDERR, "error: the WireGuard instance \"" . OPNSDASH_NAME . "\" is gone: run the command again with a new link\n");
        exit(1);
    }
    $gui_port = (string)(Config::getInstance()->object()->system->webgui->port ?? '');
    if ($gui_port === '') { $gui_port = '443'; }

    $cron = new \OPNsense\Cron\Cron();
    $every = function ($minutes, $hours, $command, $description, $params = '') use ($cron) {
        $j = $cron->jobs->job->Add();
        $j->enabled = '1'; $j->minutes = (string)$minutes; $j->hours = $hours;
        $j->days = '*'; $j->months = '*'; $j->weekdays = '*';
        $j->command = $command; $j->parameters = $params; $j->description = $description;
    };
    $every(random_int(0, 59), '*/6', 'firmware poll', D_FIRMWARE);
    // OPNsense resolves the endpoint name only when the Tunnel starts.
    if (!filter_var($host, FILTER_VALIDATE_IP)) {
        $every('*/5', '*', 'wireguard renew', D_DNS);
        // If the name does not resolve while the firewall boots (power comes back and DNS is not
        // there yet), WireGuard refuses the whole configuration and the interface stays without a
        // key: the renewal above only sets the endpoint again and is not enough. Restarting just
        // the instance of the script fixes it. The minute never coincides with the renewal. If DNS
        // is down in that very minute, the Tunnel drops and comes back an hour later: the price.
        $every(5 * random_int(0, 11) + random_int(1, 4), '*', 'wireguard restart', D_RESTART, $suuid);
    }
    opnsdash_save($cron);

    // The interface of the Tunnel: the credentials must only leave from there.
    $wg = '';
    foreach ($srv->servers->server->iterateItems() as $uuid => $s) {
        if ($uuid === $suuid) { $wg = 'wg' . (string)$s->instance; }
    }

    $um = new \OPNsense\Auth\User();
    $u = $um->user->Add();
    $u->name = OPNSDASH_NAME;
    $u->descr = D_USER;
    $u->password = $um->generatePasswordHash(bin2hex(random_bytes(32)));
    $k = $u->apikeys->add();
    opnsdash_save($um);
    Config::getInstance()->save();
    echo json_encode(['key' => $k['key'], 'secret' => $k['secret'], 'gui_port' => $gui_port, 'uid' => (string)$u->uid, 'interface' => $wg]), "\n";
    exit(0);
}

if ($phase === '3') {
    $gm = new \OPNsense\Auth\Group();
    // The previous group, if any: only the HAProxy privilege survives a rotation.
    $g = null;
    foreach ($gm->group->iterateItems() as $x) {
        if ((string)$x->name === OPNSDASH_NAME && (string)$x->description === D_GROUP) { $g = $x; }
    }
    $haproxy = getenv('F_HAPROXY') === '1'
        || ($g !== null && in_array(PRIV_HAPROXY, explode(',', (string)$g->priv), true));
    if ($g === null) { $g = $gm->group->Add(); }
    $g->name = OPNSDASH_NAME;
    $g->description = D_GROUP;
    $g->priv = 'page-opnsdash-readonly-poll,page-opnsdash-readonly-devices,user-config-readonly'
        . ($haproxy ? ',' . PRIV_HAPROXY : '');
    $g->member = getenv('F_UID');
    $g->source_networks = $dip . '/32';
    opnsdash_save($gm);
    Config::getInstance()->save();
    opnsdash_apply($be, ['filter', 'cron', 'auth']);
    exit(0);
}
fwrite(STDERR, "unknown phase\n"); exit(1);
__PHP__

field() { echo "$1" | sed -E "s/.*\"$2\":\"?([^\",}]*)\"?[,}].*/\1/" | sed 's#\\/#/#g'; }
export F_REMOVE="$REMOVE" F_FORCE="$FORCE" F_DIP="$DIP" F_ADDR="$ADDR" F_HOST="$HOST" F_PORT="$PORT" F_KEY="$KEY"

# 0. Checks: nothing changes until they pass.
J0=$(F_PHASE=0 php "$PHP")
echo "$J0" | grep -E '^(warning|error): ' >&2 || true
if [ "$(echo "$J0" | grep -c '^error: ')" -gt 0 ]; then
  echo "No changes made." >&2
  exit 1
fi

# The certificate fingerprint is read before changing anything: without it, no registration.
FINGERPRINT=""
if [ "$REMOVE" -eq 0 ]; then
  GUI_PORT=$(echo "$J0" | sed -n 's/^port: //p')
  FINGERPRINT=$(echo | openssl s_client -connect "127.0.0.1:$GUI_PORT" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//')
  if [ -z "$FINGERPRINT" ]; then
    echo "error: cannot read the GUI certificate on 127.0.0.1:$GUI_PORT" >&2
    echo "No changes made." >&2
    exit 1
  fi
fi

ACL_DIR=/usr/local/opnsense/mvc/app/models/Opnsdash/Readonly/ACL
if [ "$REMOVE" -eq 1 ]; then
  J1=$(F_PHASE=1 php "$PHP")
  # When the firewall boots, OPNsense also creates the system group, which config.xml does not
  # remove. Not "auth sync group": it would also remove groups of others missing from config.xml.
  pw groupdel -n opnsdash 2>/dev/null || true
  if [ "$(field "$J1" acl_in_use)" = "false" ]; then
    rm -f "$ACL_DIR/ACL.xml"
    rmdir "$ACL_DIR" "${ACL_DIR%/ACL}" "${ACL_DIR%/Readonly/ACL}" 2>/dev/null || true
    rm -f /var/lib/php/tmp/opnsense_acl_cache.json /tmp/opnsense_acl_cache.json
    echo "Removed: opnsdash Tunnel, rules, cron jobs, user, group and ACL file."
  else
    echo "Removed: opnsdash Tunnel, rules, cron jobs, user and group."
    echo "The ACL file stays: another group or user needs it (Direct connection)."
  fi
  pfctl -k "$DIP" >/dev/null 2>&1 || true
  exit 0
fi

# The WireGuard keys of the firewall, generated here without changing the configuration: only the
# public one goes to the dashboard.
KP=$(configctl wireguard gen_keypair)
F_PRIV=$(field "$KP" privkey); F_PUB=$(field "$KP" pubkey); KP=""
echo "$F_PUB" | grep -Eq '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$' || { echo "error: could not generate the WireGuard keys" >&2; echo "No changes made." >&2; exit 1; }

# The public key goes to the link: from here on the link is used. On failure nothing changes.
STATUS=$(curl -sS --max-time 30 -o "$RESP" -w '%{http_code}' -H 'Content-Type: application/json' \
  --data "{\"key\":\"$F_PUB\",\"gui_port\":$GUI_PORT}" "$LINK") || STATUS=000
case "$STATUS" in
  200) ;;
  404) echo "error: the link is not valid, has expired or was already used: generate a new one in the dashboard" >&2
       echo "No changes made." >&2; exit 1;;
  000) echo "error: the dashboard does not answer at ${LINK%/r/*}: check that the firewall can reach it over HTTPS" >&2
       echo "No changes made." >&2; exit 1;;
  *) echo "error: the dashboard refused the key ($STATUS): $(head -c 300 "$RESP")" >&2
     echo "No changes made." >&2; exit 1;;
esac

# The link is accepted: from here on the firewall is modified. First the ACL file, which gives the
# group its privileges. No "||": inside a condition the shell would ignore "set -e" and hide errors.
set +e
( set -e; opnsdash_acl )
ACL_STATUS=$?
set -e
if [ "$ACL_STATUS" -ne 0 ]; then
  echo "error: ACL file not installed, the rest of the configuration was not touched" >&2
  echo "The link is already used: once the problem is solved, generate a new link in the dashboard and run the command again." >&2
  exit 1
fi

J1=$(F_PHASE=1 php "$PHP")
F_PHASE=1b F_PRIV="$F_PRIV" F_PUB="$F_PUB" F_CUUID="$(field "$J1" cuuid)" php "$PHP"
F_PRIV=""
J2=$(F_PHASE=2 php "$PHP")
F_PHASE=3 F_UID="$(field "$J2" uid)" F_HAPROXY="$HAPROXY" php "$PHP"
# pf states opened before the new rules would stay valid: close those of the dashboard.
pfctl -k "$DIP" >/dev/null 2>&1 || true

# The credentials go to the dashboard, inside the Tunnel: only root can read the file, which is
# deleted right after.
printf '{"format":1,"opnsense":"%s","key":"%s","secret":"%s","fingerprint":"%s"}' \
  "$VERSION" "$(field "$J2" key)" "$(field "$J2" secret)" "$FINGERPRINT" > "$CRED"
WG=$(field "$J2" interface)
J2=""
echo "Configuration applied. Delivering the credentials to the dashboard in the Tunnel..."
DEADLINE=$(( $(date +%s) + 90 ))
while :; do
  # Only through the WireGuard interface of the script and without a proxy: if the Tunnel is not
  # up, the default route would carry API key and secret outside, in clear text.
  VIA=$(route -n get "$DIP" 2>/dev/null | sed -n 's/^ *interface: *//p') || VIA=""
  if [ -z "$WG" ] || [ "$VIA" != "$WG" ]; then
    STATUS=000
  else
    STATUS=$(curl -q -sS --noproxy '*' --max-time 60 -o "$RESP" -w '%{http_code}' -H 'Content-Type: application/json' \
      --data-binary @"$CRED" "http://$DIP:$RCV_PORT/credentials" 2>/dev/null) || STATUS=000
  fi
  [ "$STATUS" = 000 ] || break
  [ "$(date +%s)" -lt "$DEADLINE" ] || break
  sleep 3
done
rm -f "$CRED"
case "$STATUS" in
  200) cat "$RESP"; exit 0;;
  000) echo "error: the Tunnel to the dashboard did not open within 90 s: check that the firewall can reach $HOST:$PORT over UDP" >&2
       exit 1;;
  *) echo "error: the dashboard did not accept the registration: $(head -c 500 "$RESP")" >&2
     echo "The configuration stays: generate a new link in the dashboard and run the command again." >&2
     exit 1;;
esac
