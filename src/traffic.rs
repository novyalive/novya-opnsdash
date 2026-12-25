//! Traffic per interface. OPNsense gives cumulative counters; the rate is Δbytes / Δ`time` between
//! two polls. The sample is dropped, without false spikes, when:
//! - `uptime at attach or stat reset` changes (interface recreated, statistics reset);
//! - a counter goes down (reset, reboot);
//! - the `time` of the firewall does not advance.
//!
//! Rates are saved in `raw_measurement` in bit/s, with the interface (OPNsense key) as subject; the
//! last counter sample stays in `traffic_counter`.

use crate::{
    measurements::metric,
    opnsense::{CounterInterface, Traffic},
};
use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};

/// The previous sample of an interface.
#[derive(Debug, Clone, PartialEq)]
pub struct Previous {
    pub time: f64,
    pub received: u64,
    pub transmitted: u64,
    pub era: Option<String>,
}

/// Rate in bit/s (inbound, outbound), or `None` if the sample must be dropped.
pub fn rate(before: &Previous, time: f64, latest: &CounterInterface) -> Option<(f64, f64)> {
    let dt = time - before.time;
    if dt.is_nan() || dt <= 0.0 || before.era != latest.era {
        return None;
    }
    let received = latest.received.checked_sub(before.received)?;
    let transmitted = latest.transmitted.checked_sub(before.transmitted)?;
    Some((received as f64 * 8.0 / dt, transmitted as f64 * 8.0 / dt))
}

/// A computed rate, to be saved as a measurement.
#[derive(Debug, PartialEq)]
pub struct Rate {
    pub interface: String,
    pub inbound: f64,
    pub outbound: f64,
}

/// Compares with the saved counters, updates them and returns the valid rates.
pub async fn update(
    c: &mut SqliteConnection,
    firewall_id: i64,
    t: &Traffic,
) -> anyhow::Result<Vec<Rate>> {
    let mut rates = Vec::new();
    for i in &t.interfaces {
        let before = sqlx::query_as::<_, (f64, i64, i64, Option<String>)>(
            "SELECT firewall_time, received, transmitted, era FROM traffic_counter
              WHERE firewall_id = ? AND interface = ?",
        )
        .bind(firewall_id)
        .bind(&i.key)
        .fetch_optional(&mut *c)
        .await?
        .map(|(time, r, tr, era)| Previous {
            time,
            received: r as u64,
            transmitted: tr as u64,
            era,
        });
        if let Some((inbound, outbound)) = before.as_ref().and_then(|p| rate(p, t.now, i)) {
            rates.push(Rate {
                interface: i.key.clone(),
                inbound,
                outbound,
            });
        }
        // Same bits in an i64: the reverse conversion above gives back identical values.
        sqlx::query(
            "INSERT INTO traffic_counter (firewall_id, interface, name, firewall_time, received,
             transmitted, era)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (firewall_id, interface) DO UPDATE SET name = excluded.name,
                firewall_time = excluded.firewall_time, received = excluded.received,
                transmitted = excluded.transmitted, era = excluded.era",
        )
        .bind(firewall_id)
        .bind(&i.key)
        .bind(&i.name)
        .bind(t.now)
        .bind(i.received as i64)
        .bind(i.transmitted as i64)
        .bind(&i.era)
        .execute(&mut *c)
        .await?;
    }
    Ok(rates)
}

#[derive(Debug, Serialize, PartialEq)]
pub struct SeriesInterface {
    pub interface: String,
    pub name: String,
    /// (time, inbound bit/s, outbound bit/s), oldest first.
    pub points: Vec<(i64, f64, f64)>,
}

/// The traffic series of a firewall from `since` on, one per interface, at the chosen granularity
/// (rollups give the average of the period).
pub async fn series(
    db: &SqlitePool,
    firewall_id: i64,
    since: i64,
    g: crate::maintenance::Granularity,
) -> anyhow::Result<Vec<SeriesInterface>> {
    let samples = crate::maintenance::series(
        db,
        firewall_id,
        &[metric::TRAFFIC_IN, metric::TRAFFIC_OUT],
        since,
        g,
    )
    .await?;
    let names: std::collections::HashMap<String, String> =
        sqlx::query_as("SELECT interface, name FROM traffic_counter WHERE firewall_id = ?")
            .bind(firewall_id)
            .fetch_all(db)
            .await?
            .into_iter()
            .collect();
    // Samples come sorted by (interface, time): inbound and outbound at the same time become one
    // point.
    let mut out: Vec<SeriesInterface> = Vec::new();
    for (ts, m, interface, v) in samples {
        if out.last().is_none_or(|s| s.interface != interface) {
            out.push(SeriesInterface {
                name: names
                    .get(&interface)
                    .cloned()
                    .unwrap_or_else(|| interface.clone()),
                interface,
                points: Vec::new(),
            });
        }
        let s = out.last_mut().expect("just inserted");
        if s.points.last().is_none_or(|p| p.0 != ts) {
            s.points.push((ts, 0.0, 0.0));
        }
        let p = s.points.last_mut().expect("just inserted");
        if m == metric::TRAFFIC_IN {
            p.1 = v;
        } else {
            p.2 = v;
        }
    }
    // WAN before LAN and the others, as in the OPNsense GUI.
    out.sort_by_key(|s| {
        (
            s.interface != "wan",
            s.interface != "lan",
            s.interface.clone(),
        )
    });
    Ok(out)
}

#[cfg(test)]
mod test {
    use super::*;

    fn counter(received: u64, transmitted: u64, era: &str) -> CounterInterface {
        CounterInterface {
            key: "wan".into(),
            name: "WAN".into(),
            received,
            transmitted,
            era: Some(era.into()),
        }
    }

    fn before(time: f64, received: u64, transmitted: u64, era: &str) -> Previous {
        Previous {
            time,
            received,
            transmitted,
            era: Some(era.into()),
        }
    }

    #[test]
    fn rate_and_dropped_samples() {
        // 30 s, 3,750,000 bytes inbound = 1 Mbit/s.
        let p = before(1000.0, 1_000_000, 500, "2");
        assert_eq!(
            rate(&p, 1030.0, &counter(4_750_000, 500 + 3750, "2")),
            Some((1_000_000.0, 1000.0))
        );
        // Counter went down: a reset, no negative or huge spike.
        assert_eq!(rate(&p, 1030.0, &counter(10, 600, "2")), None);
        assert_eq!(rate(&p, 1030.0, &counter(2_000_000, 400, "2")), None);
        // Interface recreated: different era, even if the counters went up.
        assert_eq!(
            rate(&p, 1030.0, &counter(9_000_000, 9000, "1794000000")),
            None
        );
        // Time stopped or going backwards.
        assert_eq!(rate(&p, 1000.0, &counter(2_000_000, 600, "2")), None);
        assert_eq!(rate(&p, 990.0, &counter(2_000_000, 600, "2")), None);
        // Counters close to the 64-bit maximum: no overflow.
        let high = before(0.0, u64::MAX - 10, 0, "2");
        assert_eq!(
            rate(&high, 1.0, &counter(u64::MAX, 0, "2")),
            Some((80.0, 0.0))
        );
    }
}
