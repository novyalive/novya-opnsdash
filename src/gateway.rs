//! Gateways: state from dpinger through `routes/gateway/status`.
//!
//! - `none` means "online" only if the gateway is monitored (`monitor` or `delay` other than `~`):
//!   OPNsense reports `none` also when dpinger has no data.
//! - `down` / `force_down` → Critical event; `delay`, `loss`, `delay+loss` → Warning.
//! - Latency and loss, when present, are saved as measurements (`gateway_latency` in ms,
//!   `gateway_loss` in %), with the gateway name as subject.

use crate::opnsense::{Error, values};
use serde::Serialize;
use serde_json::Value;
use sqlx::{SqliteConnection, SqlitePool};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Online,
    /// `none` without data from dpinger: it is not known whether it is up.
    NotMonitored,
    Down,
    ForcedDown,
    Latency,
    Loss,
    LatencyLoss,
    /// Any other value (dpinger starting).
    Waiting,
}

impl Status {
    pub fn code(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::NotMonitored => "not_monitored",
            Self::Down => "down",
            Self::ForcedDown => "forced_down",
            Self::Latency => "latency",
            Self::Loss => "loss",
            Self::LatencyLoss => "latency_loss",
            Self::Waiting => "waiting",
        }
    }
    pub fn from_code(c: &str) -> Self {
        match c {
            "online" => Self::Online,
            "not_monitored" => Self::NotMonitored,
            "down" => Self::Down,
            "forced_down" => Self::ForcedDown,
            "latency" => Self::Latency,
            "loss" => Self::Loss,
            "latency_loss" => Self::LatencyLoss,
            _ => Self::Waiting,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Gateway {
    pub name: String,
    pub address: Option<String>,
    pub state: Status,
    /// dpinger average in ms.
    pub latency: Option<f64>,
    pub deviation: Option<f64>,
    /// Percentage of lost packets.
    pub loss: Option<f64>,
}

/// "1.2 ms", "0.0 %", "~" → a number or nothing.
fn measurement(v: &Value, field: &str) -> Option<f64> {
    let t = values::text(v, field)?;
    let t = t.trim().trim_end_matches("ms").trim_end_matches('%').trim();
    if t == "~" || t.is_empty() {
        return None;
    }
    t.parse::<f64>().ok().filter(|x| x.is_finite())
}

fn missing(v: &Value, field: &str) -> bool {
    values::text(v, field).is_none_or(|t| t.trim() == "~" || t.trim().is_empty())
}

/// `{"status": "ok", "items": [{"name": ..., "status": "none", "delay": "1.2 ms", ...}]}`.
pub fn from_json(v: &Value) -> Result<Vec<Gateway>, Error> {
    let items = v
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Format("gateways without items".into()))?;
    Ok(items
        .iter()
        .filter_map(|g| {
            let name = values::text(g, "name")?;
            let monitored = !missing(g, "monitor") || !missing(g, "delay");
            let state = match values::text(g, "status").as_deref() {
                Some("none") if monitored => Status::Online,
                Some("none") => Status::NotMonitored,
                Some("down") => Status::Down,
                Some("force_down") => Status::ForcedDown,
                Some("delay") => Status::Latency,
                Some("loss") => Status::Loss,
                Some("delay+loss") => Status::LatencyLoss,
                _ => Status::Waiting,
            };
            Some(Gateway {
                name,
                address: values::text(g, "address").filter(|a| a.trim() != "~"),
                state,
                latency: measurement(g, "delay"),
                deviation: measurement(g, "stddev"),
                loss: measurement(g, "loss"),
            })
        })
        .collect())
}

/// Replaces the saved gateway state of a firewall with the one just read.
pub async fn save(
    c: &mut SqliteConnection,
    firewall_id: i64,
    now: i64,
    gateway: &[Gateway],
) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM gateway_state WHERE firewall_id = ?")
        .bind(firewall_id)
        .execute(&mut *c)
        .await?;
    for g in gateway {
        sqlx::query(
            // Two gateways with the same name must not lose the whole reading.
            "INSERT OR REPLACE INTO gateway_state (firewall_id, name, address, state, latency,
             deviation, loss, read_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(firewall_id)
        .bind(&g.name)
        .bind(&g.address)
        .bind(g.state.code())
        .bind(g.latency)
        .bind(g.deviation)
        .bind(g.loss)
        .bind(now)
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct GatewayDetail {
    #[serde(flatten)]
    pub gateway: Gateway,
    pub read_at: i64,
    /// Latency of the latest samples (time, ms), oldest first.
    pub latencies: Vec<(i64, f64)>,
}

pub async fn detail(
    db: &SqlitePool,
    firewall_id: i64,
    since: i64,
) -> anyhow::Result<Vec<GatewayDetail>> {
    type R = (
        String,
        Option<String>,
        String,
        Option<f64>,
        Option<f64>,
        Option<f64>,
        i64,
    );
    let rows = sqlx::query_as::<_, R>(
        "SELECT name, address, state, latency, deviation, loss, read_at FROM gateway_state
          WHERE firewall_id = ? ORDER BY name",
    )
    .bind(firewall_id)
    .fetch_all(db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    let mut c = db.acquire().await?;
    for (name, address, state, latency, deviation, loss, read_at) in rows {
        let latencies = crate::measurements::series(
            &mut c,
            firewall_id,
            crate::measurements::metric::GATEWAY_LATENCY,
            &name,
            since,
        )
        .await?;
        out.push(GatewayDetail {
            gateway: Gateway {
                name,
                address,
                state: Status::from_code(&state),
                latency,
                deviation,
                loss,
            },
            read_at,
            latencies,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_json::json;

    #[test]
    fn fixtures_have_no_monitored_gateway() {
        for v in ["25.7", "25.7.11_9", "26.1.2", "26.7.7"] {
            let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixture/opnsense")
                .join(v)
                .join("routes__gateway__status.json");
            let g = from_json(&serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
                .unwrap();
            assert_eq!(g.len(), 2, "{v}");
            // The monitor is off in the fixtures: "none" with "~" is not online.
            assert!(g.iter().all(|x| x.state == Status::NotMonitored), "{v}");
            assert_eq!(g[1].address.as_deref(), Some("172.16.64.1"));
            assert_eq!(g[0].address, None);
        }
    }

    #[test]
    fn dpinger_states() {
        let g = from_json(&json!({"status": "ok", "items": [
            {"name": "WAN", "address": "203.0.113.1", "status": "none", "delay": "1.2 ms",
             "stddev": "0.3 ms", "loss": "0.0 %", "monitor": "203.0.113.1"},
            {"name": "ONLY_MONITOR", "status": "none", "delay": "~", "loss": "~",
             "monitor": "8.8.8.8"},
            {"name": "DOWN", "status": "down", "delay": "~", "loss": "100.0 %",
             "monitor": "1.1.1.1"},
            {"name": "FORCED", "status": "force_down"},
            {"name": "SLOW", "status": "delay", "delay": "350.5 ms", "loss": "0.0 %",
             "monitor": "x"},
            {"name": "LOSES", "status": "loss", "delay": "20 ms", "loss": "25.0 %", "monitor": "x"},
            {"name": "ALL", "status": "delay+loss", "delay": 400, "loss": 30, "monitor": "x"},
            {"name": "OTHER", "status": "pending"},
            {"status": "none"}
        ]}))
        .unwrap();
        let states: Vec<_> = g.iter().map(|x| (x.name.as_str(), x.state)).collect();
        assert_eq!(
            states,
            [
                ("WAN", Status::Online),
                ("ONLY_MONITOR", Status::Online),
                ("DOWN", Status::Down),
                ("FORCED", Status::ForcedDown),
                ("SLOW", Status::Latency),
                ("LOSES", Status::Loss),
                ("ALL", Status::LatencyLoss),
                ("OTHER", Status::Waiting),
            ]
        );
        assert_eq!(
            (g[0].latency, g[0].deviation, g[0].loss),
            (Some(1.2), Some(0.3), Some(0.0))
        );
        assert_eq!((g[2].latency, g[2].loss), (None, Some(100.0)));
        assert_eq!(
            (g[6].latency, g[6].loss),
            (Some(400.0), Some(30.0)),
            "numbers are accepted too"
        );
        assert!(from_json(&json!({"status": "failed"})).is_err());
    }
}
