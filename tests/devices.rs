//! Devices: version matrix on the lab fixtures, merging of sightings, lost privilege, retention.

mod fake_opnsense;

use fake_opnsense::{Behavior, KEY, SECRET, start};
use opnsdash::{
    cipher::Encryptor,
    clock::{Clock, Manual},
    db,
    devices::{self as d, Presences, Saved},
    firewall::{self, NewFirewall},
    key::MasterKey,
    maintenance,
    opnsense::{Privilege, Url},
    poller::Poller,
    sites,
};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc, time::Duration};

fn fixture(v: &str, f: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixture/opnsense")
        .join(v)
        .join(f);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn from_fixture(v: &str) -> Presences {
    let arp = d::from_arp(&fixture(v, "diagnostics__interface__get_arp.json"));
    let ndp = d::from_ndp(&fixture(v, "diagnostics__interface__get_ndp.json"));
    let hw = d::from_hostwatch(&fixture(v, "hostdiscovery__service__search.json"));
    d::presences(&arp, &ndp, hw.as_ref(), &[], &[])
}

fn pairs(p: &Presences) -> Vec<(&str, &str, &str)> {
    p.seen
        .iter()
        .map(|v| (v.mac.as_str(), v.ip.as_str(), v.interface.as_str()))
        .collect()
}

const PC: &str = "02:00:5e:99:00:02";
const ROUTER_WAN: &str = "02:00:5e:99:01:01";
const PC_LL: &str = "fe80::1234:5678:9abc:def0";

/// One block per OPNsense version.
#[test]
fn each_version_uses_the_right_source() {
    // 25.7.0: no Hostwatch (404), ARP + NDP; the firewall's own addresses (permanent MACs) are out.
    let p = from_fixture("25.7");
    assert_eq!(p.source, "arp-ndp");
    assert_eq!(
        pairs(&p),
        [
            (PC, "10.99.0.2", "LAN"),
            (PC, PC_LL, "LAN"),
            (ROUTER_WAN, "172.16.64.1", "WAN"),
        ]
    );
    assert!(p.seen.iter().all(|v| v.first.is_none() && v.last.is_none()));

    // 25.7.11 with Hostwatch: Hostwatch only, interface_name is the device (hn0 → LAN), no dates.
    let p = from_fixture("25.7.11_9");
    assert_eq!(p.source, "hostwatch");
    assert_eq!(pairs(&p), [(PC, PC_LL, "LAN")]);
    assert_eq!((p.seen[0].first, p.seen[0].last), (None, None));

    // 26.1: Hostwatch with first_seen/last_seen as "YYYY-MM-DD hh:mm:ss".
    let p = from_fixture("26.1.2");
    assert_eq!(p.source, "hostwatch");
    assert_eq!(
        pairs(&p),
        [
            (PC, "10.99.0.2", "LAN"),
            (PC, PC_LL, "LAN"),
            (ROUTER_WAN, "172.16.64.1", "WAN"),
        ]
    );
    let pc = &p.seen[0];
    assert_eq!(pc.first, d::parse_hostwatch_date("2026-11-15 14:57:50"));
    assert_eq!(pc.last, d::parse_hostwatch_date("2026-11-15 15:17:55"));

    // 26.7: ISO dates with Z.
    let p = from_fixture("26.7.7");
    assert_eq!(pairs(&p).len(), 3);
    assert_eq!(
        p.seen[0].last,
        d::parse_hostwatch_date("2026-11-15T15:31:22Z")
    );
    assert!(!p.truncated);

    // 26.7 just installed, before the second boot: Hostwatch answers but is not running.
    assert_eq!(from_fixture("26.7-kea").source, "arp-ndp");
    assert_eq!(from_fixture("26.7.11p3-kea").source, "hostwatch");
}

#[test]
fn hostwatch_not_running_or_truncated() {
    let arp = d::from_arp(&fixture("26.7.7", "diagnostics__interface__get_arp.json"));
    let ndp = d::from_ndp(&fixture("26.7.7", "diagnostics__interface__get_ndp.json"));
    // 25.7.11 or later with Hostwatch disabled: "arp-ndp" rows → ARP and NDP are used.
    let down = d::from_hostwatch(&json!({"total": 1, "rowCount": 1, "rows": [
        {"source": "arp-ndp", "interface_name": "hn0", "ether_address": PC, "ip_address": "10.99.0.2"}
    ]}));
    let p = d::presences(&arp, &ndp, down.as_ref(), &[], &[]);
    assert_eq!(p.source, "arp-ndp");
    assert!(pairs(&p).contains(&(PC, "10.99.0.2", "LAN")));
    // total > rowCount: truncated list.
    let truncated = d::from_hostwatch(&json!({"total": 12000, "rowCount": 9999, "rows": [
        {"source": "discovery", "interface_name": "LAN", "ether_address": PC, "ip_address": "10.99.0.2"}
    ]}));
    assert!(d::presences(&arp, &ndp, truncated.as_ref(), &[], &[]).truncated);
    // Incomplete MACs and empty addresses are dropped.
    let odd = d::from_arp(&json!([
        {"mac": "(incomplete)", "ip": "10.0.0.9", "intf": "igc1"},
        {"mac": "AA:BB:CC:DD:EE:FF", "ip": "", "intf": "igc1"},
        {"mac": "AA:BB:CC:DD:EE:FF", "ip": "10.0.0.8", "intf": "igc1", "hostname": "printer", "intf_description": "LAN"}
    ]));
    assert_eq!(odd.len(), 1);
    assert_eq!(
        (odd[0].mac.as_str(), odd[0].name.as_deref()),
        ("aa:bb:cc:dd:ee:ff", Some("printer"))
    );
}

fn saved(first: i64, last: i64, base: bool) -> Saved {
    Saved {
        mac: PC.into(),
        ip: "10.99.0.2".into(),
        interface: "LAN".into(),
        vendor: None,
        name: None,
        kind: Some("static".into()),
        expiry: None,
        first,
        last,
        base,
    }
}

#[test]
fn sightings_keep_the_earliest_and_the_latest() {
    let now = 2_000_000_000;
    let p = |first, last| Presences {
        seen: vec![d::Seen {
            mac: PC.into(),
            ip: "10.99.0.2".into(),
            interface: "LAN".into(),
            vendor: Some("Microsoft".into()),
            name: None,
            first,
            last,
            kind: d::Kind::Static,
            expiry: None,
        }],
        source: "hostwatch",
        truncated: false,
    };
    let key = (PC.to_owned(), "10.99.0.2".to_owned());
    // New with Hostwatch: first from first_seen, last from last_seen (not "now").
    let n = d::merge(
        &HashMap::new(),
        &p(Some(now - 5000), Some(now - 100)),
        now,
        false,
    );
    assert_eq!(
        (n[0].first, n[0].last, n[0].base),
        (now - 5000, now - 100, false)
    );
    // Already known: first = minimum, last = maximum; a Hostwatch that forgot the past
    // (later first_seen) does not move the dashboard's first sighting.
    let before = HashMap::from([(key.clone(), saved(now - 90_000, now - 4000, true))]);
    let n = d::merge(&before, &p(Some(now - 3000), Some(now - 60)), now, false);
    assert_eq!(
        (n[0].first, n[0].last, n[0].base),
        (now - 90_000, now - 60, true)
    );
    // An older last_seen does not move the last sighting back.
    let before = HashMap::from([(key.clone(), saved(now - 9000, now - 10, false))]);
    let n = d::merge(&before, &p(None, Some(now - 500)), now, false);
    assert_eq!(n[0].last, now - 10);
    // Seen right now (ARP): last = now. Nothing changed: nothing to save.
    let n = d::merge(&HashMap::new(), &p(None, None), now, true);
    assert_eq!((n[0].first, n[0].last, n[0].base), (now, now, true));
    let before = HashMap::from([(key, n[0].clone())]);
    assert!(d::merge(&before, &p(None, None), now, false).is_empty());
}

#[test]
fn online_and_new_time_limits() {
    let now = 2_000_000_000;
    assert!(d::online(now - 30 * 60, now));
    assert!(!d::online(now - 30 * 60 - 1, now));
    assert!(d::is_new(now - 24 * 3600, false, now));
    assert!(!d::is_new(now - 24 * 3600 - 1, false, now));
    assert!(
        !d::is_new(now - 60, true, now),
        "the baseline of the first poll is never New"
    );
}

struct Bench {
    db: sqlx::SqlitePool,
    cipher: Encryptor,
    clock: Manual,
    _dir: tempfile::TempDir,
}

async fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    Bench {
        db: db::open(&dir.path().join("d.db")).await.unwrap(),
        cipher: Encryptor::new(&MasterKey::generate()),
        // 2026-11-15 16:00 UTC, right after the 26.7.7 fixtures.
        clock: Manual::a(1_794_758_400),
        _dir: dir,
    }
}

impl Bench {
    async fn register(&self, url: &str) -> i64 {
        let site = sites::create(&self.db, 1, "alice", "Office")
            .await
            .unwrap()
            .unwrap();
        firewall::register(
            &self.db,
            &self.cipher,
            self.clock.now(),
            "alice",
            NewFirewall {
                name: "fw",
                site_id: site,
                url,
                api_key: KEY,
                api_secret: SECRET,
                fingerprint: None,
                tunnel: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .unwrap()
        .id
    }
    fn poller(&self) -> Poller {
        Poller {
            db: self.db.clone(),
            cipher: self.cipher.clone(),
            clock: Arc::new(self.clock.clone()),
            timeout: Duration::from_secs(5),
            jitter_max: Duration::ZERO,
            tunnel: None,
        }
    }
    async fn events(&self) -> Vec<String> {
        // Only the devices' events (the 26.7.7 fixture also has pending updates).
        sqlx::query_scalar(
            "SELECT kind FROM event WHERE closed_at IS NULL AND kind = 'privilege_lost_devices'",
        )
        .fetch_all(&self.db)
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn polled_every_5_minutes_with_a_baseline_and_a_lost_privilege() {
    let codes = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let f = start(
        "26.7.7",
        Behavior {
            codes_variables: codes.clone(),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let id = b.register(&f.url()).await;
    let p = b.poller();
    p.round().await.unwrap();
    let now = b.clock.now();
    let (list, states) = d::list(&b.db, Some(id), now).await.unwrap();
    assert_eq!(
        list.len(),
        3,
        "the PC (IPv4 and link-local) and the WAN router"
    );
    assert!(list.iter().any(|x| x.ip == "10.99.0.2" && x.mac == PC));
    assert!(list.iter().all(|x| !x.is_new), "baseline of the first poll");
    assert_eq!(
        (states[0].privilege.as_deref(), states[0].source.as_deref()),
        (Some("enabled"), Some("hostwatch"))
    );

    let arp = || {
        f.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path == Url::Arp.path())
            .count()
    };
    let before = arp();
    b.clock.advance(240);
    p.round().await.unwrap();
    assert_eq!(arp(), before, "not before 5 minutes");

    // The privilege goes away: lost, with the event; the devices stay.
    codes
        .lock()
        .unwrap()
        .insert(Url::Arp.path().to_owned(), 403);
    b.clock.advance(60);
    p.round().await.unwrap();
    assert_eq!(arp(), before + 1);
    assert_eq!(b.events().await, ["privilege_lost_devices"]);
    assert_eq!(d::list(&b.db, Some(id), now).await.unwrap().0.len(), 3);
    // It comes back: enabled, event closed.
    codes.lock().unwrap().clear();
    b.clock.advance(300);
    p.round().await.unwrap();
    assert!(b.events().await.is_empty());
}

#[tokio::test]
async fn a_403_from_the_start_opens_no_events() {
    let codes: HashMap<String, u16> = Url::ALL
        .iter()
        .filter(|u| u.privilege() == Privilege::Devices)
        .map(|u| (u.path().to_owned(), 403))
        .collect();
    let f = start(
        "26.7.7",
        Behavior {
            codes,
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    let id = b.register(&f.url()).await;
    b.poller().round().await.unwrap();
    assert!(b.events().await.is_empty());
    let (list, states) = d::list(&b.db, Some(id), 0).await.unwrap();
    assert!(list.is_empty());
    assert_eq!(states[0].privilege.as_deref(), Some("not_enabled"));
}

#[tokio::test]
async fn devices_not_seen_for_90_days_are_deleted() {
    let f = start("26.7.7", Behavior::default()).await;
    let b = bench().await;
    b.register(&f.url()).await;
    b.poller().round().await.unwrap();
    let n = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM device")
            .fetch_one(&b.db)
            .await
            .unwrap()
    };
    assert_eq!(n().await, 3);
    let (old, recent): (i64, i64) = sqlx::query_as("SELECT MIN(last), MAX(last) FROM device")
        .fetch_one(&b.db)
        .await
        .unwrap();
    maintenance::round(&b.db, old + 90 * 86_400).await.unwrap();
    assert_eq!(n().await, 3, "at the limit they stay");
    maintenance::round(&b.db, old + 90 * 86_400 + 1)
        .await
        .unwrap();
    assert!(n().await < 3, "the oldest one goes");
    maintenance::round(&b.db, recent + 90 * 86_400 + 1)
        .await
        .unwrap();
    assert_eq!(n().await, 0);
}

/// Before and after 26.7.4, which added `lease_type` to the leases. With the expiries of the five
/// leases, in the order checked below: they change when the fixtures are recorded again, and must
/// be copied from `expire`.
const KEA_VERSIONS: [(&str, [i64; 5]); 2] = [
    (
        "26.7-kea",
        [
            1_798_016_243,
            1_798_016_249,
            1_798_016_257,
            1_798_016_262,
            1_798_016_269,
        ],
    ),
    (
        "26.7.11p3-kea",
        [
            1_798_016_576,
            1_798_016_580,
            1_798_016_583,
            1_798_016_587,
            1_798_016_590,
        ],
    ),
];

fn leases_of(v: &str) -> (Vec<d::Lease>, Vec<d::Reservation>) {
    let mut l = Vec::new();
    for f in [
        "kea__leases4__search.json",
        "kea__leases6__search.json",
        "dnsmasq__leases__search.json",
    ] {
        l.extend(d::from_lease_kea_dnsmasq(&fixture(v, f)));
    }
    for f in [
        "dhcpv4__leases__search_lease.json",
        "dhcpv6__leases__search_lease.json",
    ] {
        l.extend(d::from_lease_isc(&fixture(v, f)));
    }
    let mut p = d::from_reservations_kea(&fixture(v, "kea__dhcpv4__search_reservation.json"));
    p.extend(d::from_reservations_kea(&fixture(
        v,
        "kea__dhcpv6__search_reservation.json",
    )));
    p.extend(d::from_host_dnsmasq(&fixture(
        v,
        "dnsmasq__settings__search_host.json",
    )));
    (l, p)
}

/// The lab's test leases: Kea (tablet), Dnsmasq v4 and v6 (laptop, phone), ISC (printer),
/// Dnsmasq static host (nas).
#[test]
fn leases_of_the_three_dhcp_servers() {
    use d::Kind::*;
    let (l, p) = leases_of("26.1.2");
    let c = |mac: &str, ip: &str| d::classify(mac, ip, &l, &p);
    // Kea
    assert_eq!(
        c("02:00:5e:10:00:03", "10.99.0.151"),
        (Dhcp, Some("tablet-test".into()), Some(1_794_842_593))
    );
    // Dnsmasq v4
    assert_eq!(c("02:00:5e:10:00:01", "10.99.0.150").0, Dhcp);
    assert_eq!(
        c("02:00:5e:10:00:01", "10.99.0.150").1.as_deref(),
        Some("laptop-test")
    );
    // ISC: expiry from "ends"
    let isc = c("02:00:5e:10:00:05", "10.99.0.152");
    assert_eq!((isc.0, isc.1.as_deref()), (Dhcp, Some("printer-test")));
    assert_eq!(isc.2, d::parse_hostwatch_date("2026-11-16 15:23:13"));
    // Without a lease: Static, no name.
    assert_eq!(c("02:00:5e:10:00:99", "10.99.0.99"), (Static, None, None));

    let (l, p) = leases_of("26.7.7");
    let c = |mac: &str, ip: &str| d::classify(mac, ip, &l, &p);
    // Dnsmasq v6 (MAC taken from the DUID) and the same MAC on another IP (link-local).
    assert_eq!(
        c("02:00:5e:10:00:02", "fd00:99::150").1.as_deref(),
        Some("phone-test")
    );
    assert_eq!(
        c("02:00:5e:10:00:02", "fe80::5e:10ff:fe00:2").0,
        Dhcp,
        "matched by MAC"
    );
    // Dnsmasq static host without a lease: still Static, but with the reservation's name.
    assert_eq!(
        c("02:00:5e:10:00:06", "10.99.0.20"),
        (Static, Some("nas-test".into()), None)
    );
}

/// Real Kea leases, taken by test DHCP clients in the lab. The expected values are the lab's
/// configuration: client MACs and names, pools `.100-.149` and `::1000-::1fff`, reservations
/// `.60` and `::60`.
#[test]
fn real_kea_leases() {
    use d::Kind::*;
    for (v, expiries) in KEA_VERSIONS {
        let rows = |f| fixture(v, f)["rows"].as_array().unwrap().clone();
        let v4 = rows("kea__leases4__search.json");
        let v6 = rows("kea__leases6__search.json");
        assert_eq!((v4.len(), v6.len()), (3, 2), "{v}");
        for r in v4.iter().chain(&v6) {
            // Numbers: the CSV strings of 25.7 and 26.1 are gone.
            assert!(r["expire"].is_i64() && r["state"].is_i64(), "{v}: {r}");
        }
        // For v6 Kea gives no MAC, only the DUID: matching is by IP.
        assert!(v6.iter().all(|r| r["hwaddr"] == ""), "{v}: {v6:?}");

        let (lease, reservations) = leases_of(v);
        let seen = d::presences(
            &d::from_arp(&fixture(v, "diagnostics__interface__get_arp.json")),
            &d::from_ndp(&fixture(v, "diagnostics__interface__get_ndp.json")),
            d::from_hostwatch(&fixture(v, "hostdiscovery__service__search.json")).as_ref(),
            &lease,
            &reservations,
        )
        .seen;
        let one = |mac: &str, link_local: bool| {
            let x = seen
                .iter()
                .find(|x| x.mac == mac && x.ip.starts_with("fe80:") == link_local)
                .unwrap_or_else(|| panic!("{v}: {mac} is not among the devices"));
            (x.ip.as_str(), x.kind, x.name.as_deref(), x.expiry)
        };
        let mut expiries = expiries.into_iter();
        let mut check = |mac: &str, from: &str, to: &str, kind: d::Kind, name: Option<&str>| {
            let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
            let (seen, t, n, expiry) = one(mac, false);
            assert!((ip(from)..=ip(to)).contains(&ip(seen)), "{v}: {mac} {seen}");
            assert_eq!((t, n, expiry), (kind, name, expiries.next()), "{v}: {mac}");
        };
        let (p4, p6) = ("10.99.0.60", "fd00:99::60");
        check(
            "02:00:5e:10:00:11",
            "10.99.0.100",
            "10.99.0.149",
            Dhcp,
            Some("laptop-kea"),
        );
        // The reservation's name wins over the one sent by the client.
        check(
            "02:00:5e:10:00:12",
            p4,
            p4,
            Reserved,
            Some("reserved-printer"),
        );
        check(
            "02:00:5e:10:00:13",
            "10.99.0.100",
            "10.99.0.149",
            Dhcp,
            None,
        );
        check(
            "02:00:5e:10:00:14",
            "fd00:99::1000",
            "fd00:99::1fff",
            Dhcp,
            None,
        );
        // Reservation by DUID. Kea writes the name as an FQDN, with the trailing dot.
        check("02:00:5e:10:00:15", p6, p6, Reserved, Some("reserved-nvr"));
        // The link-local of the same device has no lease, and without a MAC nothing links them.
        assert_eq!(one("02:00:5e:10:00:14", true).1, Static, "{v}");

        // Reserved in two ways, each enough alone: the lease says so, or there is a reservation.
        let unmarked: Vec<_> = lease
            .iter()
            .cloned()
            .map(|l| d::Lease {
                reserved: false,
                ..l
            })
            .collect();
        for (mac, ip) in [("02:00:5e:10:00:12", p4), ("02:00:5e:10:00:15", p6)] {
            assert_eq!(d::classify(mac, ip, &lease, &[]).0, Reserved, "{v}");
            assert_eq!(
                d::classify(mac, ip, &unmarked, &reservations).0,
                Reserved,
                "{v}"
            );
        }
    }
}

#[test]
fn reserved_leases_and_matching_by_ip() {
    use d::Kind::*;
    // Dnsmasq v6 without a MAC: matched by IP.
    let l = d::from_lease_kea_dnsmasq(&json!({"rows": [
        {"address": "fd00:99::77", "hostname": "without-mac", "expire": 2000000000, "is_reserved": [], "lease_type": "dynamic"},
        {"address": "10.0.0.5", "hwaddr": "AA:BB:CC:00:00:05", "hostname": "fixed", "expire": "2000000000", "is_reserved": ["hwaddr"]},
        {"address": "10.0.0.6", "hwaddr": "aa:bb:cc:00:00:06", "is_reserved": "1"}
    ]}));
    assert_eq!(
        d::classify("aa:bb:cc:dd:ee:ff", "fd00:99::77", &l, &[]).0,
        Dhcp
    );
    assert_eq!(
        d::classify("aa:bb:cc:dd:ee:ff", "fd00:99::78", &l, &[]).0,
        Static
    );
    assert_eq!(
        d::classify("aa:bb:cc:00:00:05", "10.0.0.5", &l, &[]),
        (Reserved, Some("fixed".into()), Some(2_000_000_000))
    );
    assert_eq!(
        d::classify("aa:bb:cc:00:00:06", "10.0.0.6", &l, &[]).0,
        Reserved,
        "is_reserved \"1\" (25.7)"
    );
    // ISC static, and a dynamic lease with a Kea reservation for the same MAC.
    let isc = d::from_lease_isc(
        &json!({"rows": [{"address": "10.0.0.7", "mac": "aa:bb:cc:00:00:07", "type": "static", "hostname": "nvr", "ends": ""}]}),
    );
    assert_eq!(
        d::classify("aa:bb:cc:00:00:07", "10.0.0.7", &isc, &[]),
        (Reserved, Some("nvr".into()), None)
    );
    let dynamic = d::from_lease_kea_dnsmasq(
        &json!({"rows": [{"address": "10.0.0.8", "hwaddr": "aa:bb:cc:00:00:08", "expire": 5}]}),
    );
    let reservations = d::from_reservations_kea(
        &json!({"rows": [{"hw_address": "aa:bb:cc:00:00:08", "ip_address": "10.0.0.8", "hostname": "till"}]}),
    );
    assert_eq!(
        d::classify("aa:bb:cc:00:00:08", "10.0.0.8", &dynamic, &reservations).0,
        Reserved
    );
    assert_eq!(
        d::classify("aa:bb:cc:00:00:08", "10.0.0.8", &dynamic, &reservations)
            .1
            .as_deref(),
        Some("till")
    );
}

#[tokio::test]
async fn search_by_ip_and_mac_only_with_the_privilege() {
    use opnsdash::search;
    let codes = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let f = start(
        "26.7.7",
        Behavior {
            codes_variables: codes.clone(),
            ..Default::default()
        },
    )
    .await;
    let b = bench().await;
    b.register(&f.url()).await;
    b.poller().round().await.unwrap();
    let now = b.clock.now();
    let r = search::search(&b.db, "10.99.0.2", now).await.unwrap();
    assert_eq!(r.devices.len(), 1);
    assert_eq!(
        (r.devices[0].mac.as_str(), r.devices[0].firewall.as_str()),
        (PC, "fw")
    );
    let r = search::search(&b.db, "02:00:5E:99:01", now).await.unwrap();
    assert_eq!(
        r.devices.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>(),
        ["172.16.64.1"],
        "MAC, case ignored"
    );
    assert!(
        search::search(&b.db, "1", now)
            .await
            .unwrap()
            .devices
            .is_empty(),
        "at least 2 characters"
    );
    // Firewalls by name, sites by name.
    let r = search::search(&b.db, "fw", now).await.unwrap();
    assert_eq!(
        r.firewall
            .iter()
            .map(|x| x.name.as_str())
            .collect::<Vec<_>>(),
        ["fw"]
    );
    let r = search::search(&b.db, "off", now).await.unwrap();
    assert_eq!(
        r.sites.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
        ["Office"]
    );
    assert_eq!(r.firewall.len(), 1, "also through its site");
    // Privilege lost: its devices are no longer found.
    codes
        .lock()
        .unwrap()
        .insert(Url::Arp.path().to_owned(), 403);
    b.clock.advance(300);
    b.poller().round().await.unwrap();
    assert!(
        search::search(&b.db, "10.99.0.2", now)
            .await
            .unwrap()
            .devices
            .is_empty()
    );
}
