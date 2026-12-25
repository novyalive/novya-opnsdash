//! Overview: the state of the fleet, or of a single site, in one response. Health comes from the
//! open events, as everywhere else.

use crate::{
    events,
    health::Severity,
    maintenance::{self, Granularity},
    measurements::metric,
};
use serde::Serialize;
use sqlx::SqlitePool;
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
pub struct MainEvent {
    pub title: String,
    pub details: Option<String>,
    pub severity: Severity,
    pub opened_at: i64,
}

#[derive(Debug, Serialize)]
pub struct FirewallOverview {
    pub id: i64,
    pub name: String,
    pub site_id: Option<i64>,
    pub site: Option<String>,
    pub version: Option<String>,
    pub health: Severity,
    pub access: Option<String>,
    pub open_events: i64,
    /// The most severe open event (the oldest one if tied).
    pub event: Option<MainEvent>,
    /// Inbound WAN: latest value and average over the period (bit/s).
    pub last_wan: Option<f64>,
    pub average_wan: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct SiteOverview {
    pub id: i64,
    pub name: String,
    pub health: Severity,
    pub firewall: i64,
    /// Inbound WAN, sum of its firewalls, for the card (24 h or the chosen period).
    pub wan: Vec<(i64, f64)>,
}

#[derive(Debug, Serialize)]
pub struct RecentEvent {
    pub id: i64,
    pub firewall_id: i64,
    pub firewall: String,
    pub title: String,
    pub severity: Severity,
    pub opened_at: i64,
    pub closed_at: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct Trend {
    /// Seconds between two points.
    pub step: i64,
    pub wan_in: Vec<(i64, f64)>,
    pub wan_out: Vec<(i64, f64)>,
    /// Average latency of all monitored gateways (ms).
    pub latency: Vec<(i64, f64)>,
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub now: i64,
    pub hours: i64,
    pub last_round: Option<i64>,
    pub site: Option<(i64, String)>,
    pub sites: Vec<SiteOverview>,
    pub firewall: Vec<FirewallOverview>,
    pub recent: Vec<RecentEvent>,
    pub trend: Trend,
}

/// Spacing of the trend points: enough for a readable chart.
fn step(hours: i64) -> i64 {
    match Granularity::per_period(hours * 3600) {
        Granularity::Raw => 300,
        Granularity::FiveMinutes => 1800,
        Granularity::Hours => 3 * 3600,
    }
}

/// Average of the samples in each bucket of `b` seconds, so that each firewall has one value per
/// bucket.
fn per_bucket(samples: impl Iterator<Item = (i64, f64)>, b: i64) -> BTreeMap<i64, f64> {
    let mut acc: BTreeMap<i64, (f64, u32)> = BTreeMap::new();
    for (ts, v) in samples {
        let e = acc.entry(ts.div_euclid(b) * b).or_default();
        e.0 += v;
        e.1 += 1;
    }
    acc.into_iter()
        .map(|(k, (s, n))| (k, s / n as f64))
        .collect()
}

fn sum(dest: &mut BTreeMap<i64, f64>, values: &BTreeMap<i64, f64>) {
    for (k, v) in values {
        *dest.entry(*k).or_default() += v;
    }
}

pub async fn compute(
    db: &SqlitePool,
    now: i64,
    site: Option<i64>,
    hours: i64,
) -> anyhow::Result<Overview> {
    let hours = hours.clamp(1, 30 * 24);
    let since = now - hours * 3600;
    let g = Granularity::per_period(hours * 3600);
    let b = step(hours);

    let selected_site = match site {
        Some(i) => crate::sites::name(db, i).await?.map(|n| (i, n)),
        None => None,
    };
    let all = crate::firewall::list(db).await?;
    let selected: Vec<_> = all
        .into_iter()
        .filter(|f| site.is_none() || f.site_id == site)
        .collect();

    let mut firewall = Vec::with_capacity(selected.len());
    let mut wan_in = BTreeMap::new();
    let mut wan_out = BTreeMap::new();
    let mut latencies: Vec<(i64, f64)> = Vec::new();
    let mut wan_per_site: BTreeMap<i64, BTreeMap<i64, f64>> = BTreeMap::new();
    for f in &selected {
        let samples = maintenance::series(
            db,
            f.id,
            &[
                metric::TRAFFIC_IN,
                metric::TRAFFIC_OUT,
                metric::GATEWAY_LATENCY,
            ],
            since,
            g,
        )
        .await?;
        let inbound = per_bucket(
            samples
                .iter()
                .filter(|c| c.1 == metric::TRAFFIC_IN && c.2 == "wan")
                .map(|c| (c.0, c.3)),
            b,
        );
        let outbound = per_bucket(
            samples
                .iter()
                .filter(|c| c.1 == metric::TRAFFIC_OUT && c.2 == "wan")
                .map(|c| (c.0, c.3)),
            b,
        );
        latencies.extend(
            samples
                .iter()
                .filter(|c| c.1 == metric::GATEWAY_LATENCY)
                .map(|c| (c.0, c.3)),
        );
        sum(&mut wan_in, &inbound);
        sum(&mut wan_out, &outbound);
        if let Some(i) = f.site_id {
            sum(wan_per_site.entry(i).or_default(), &inbound);
        }
        let last = samples
            .iter()
            .filter(|c| c.1 == metric::TRAFFIC_IN && c.2 == "wan")
            .max_by_key(|c| c.0)
            .map(|c| c.3);
        let average =
            (!inbound.is_empty()).then(|| inbound.values().sum::<f64>() / inbound.len() as f64);
        let event = sqlx::query_as::<_, (String, String, String, i64, Option<String>)>(
            "SELECT kind, subject, severity, opened_at, details FROM event
              WHERE firewall_id = ? AND closed_at IS NULL
              ORDER BY CASE severity WHEN 'unreachable' THEN 3 WHEN 'critical' THEN 2
               ELSE 1 END DESC, opened_at
              LIMIT 1",
        )
        .bind(f.id)
        .fetch_optional(db)
        .await?
        .map(|(kind, subject, g, opened_at, details)| MainEvent {
            title: events::title(&kind, &subject),
            details,
            severity: Severity::from_code(&g),
            opened_at,
        });
        firewall.push(FirewallOverview {
            id: f.id,
            name: f.name.clone(),
            site_id: f.site_id,
            site: f.site.clone(),
            version: f.version.clone(),
            health: f.health,
            access: f.access.clone(),
            open_events: f.open_events,
            event,
            last_wan: last,
            average_wan: average,
        });
    }
    // Most severe first, then by name.
    firewall.sort_by(|a, b| b.health.cmp(&a.health).then_with(|| a.name.cmp(&b.name)));

    let sites = crate::sites::list(db)
        .await?
        .into_iter()
        .filter(|i| site.is_none_or(|x| x == i.id))
        .map(|i| SiteOverview {
            wan: wan_per_site
                .get(&i.id)
                .map(|m| m.iter().map(|(k, v)| (*k, *v)).collect())
                .unwrap_or_default(),
            id: i.id,
            name: i.name,
            health: i.health,
            firewall: i.firewall,
        })
        .collect();

    let recent = sqlx::query_as::<_, (i64, i64, String, String, String, String, i64, Option<i64>)>(
        "SELECT e.id, e.firewall_id, f.name, e.kind, e.subject, e.severity, e.opened_at, e.closed_at
           FROM event e JOIN firewall f ON f.id = e.firewall_id
          WHERE ?1 IS NULL OR f.site_id = ?1
          ORDER BY MAX(e.opened_at, COALESCE(e.closed_at, 0)) DESC, e.id DESC LIMIT 10",
    )
    .bind(site)
    .fetch_all(db)
    .await?
    .into_iter()
    .map(|(id, firewall_id, firewall, kind, subject, g, opened_at, closed_at)| RecentEvent {
        id,
        firewall_id,
        firewall,
        title: events::title(&kind, &subject),
        severity: Severity::from_code(&g),
        opened_at,
        closed_at,
    })
    .collect();

    let last_round: Option<i64> =
        sqlx::query_scalar("SELECT MAX(last_poll) FROM firewall WHERE ?1 IS NULL OR site_id = ?1")
            .bind(site)
            .fetch_one(db)
            .await?;

    Ok(Overview {
        now,
        hours,
        last_round,
        site: selected_site,
        sites,
        firewall,
        recent,
        trend: Trend {
            step: b,
            wan_in: wan_in.into_iter().collect(),
            wan_out: wan_out.into_iter().collect(),
            latency: per_bucket(latencies.into_iter(), b).into_iter().collect(),
        },
    })
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn buckets_and_sums() {
        let m = per_bucket([(0, 10.0), (100, 20.0), (300, 5.0)].into_iter(), 300);
        assert_eq!(m.into_iter().collect::<Vec<_>>(), [(0, 15.0), (300, 5.0)]);
        let mut s = BTreeMap::from([(0, 1.0)]);
        sum(&mut s, &BTreeMap::from([(0, 2.0), (300, 4.0)]));
        assert_eq!(s.into_iter().collect::<Vec<_>>(), [(0, 3.0), (300, 4.0)]);
        assert_eq!((step(24), step(168), step(720)), (300, 1800, 10_800));
    }
}
