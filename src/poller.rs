//! Poller: queries the firewalls every 30 s, at most 32 at a time, each with a random delay
//! (jitter) so that they are not all hit at the same instant, with a 10 s timeout.
//!
//! One poll of a firewall:
//! 1. `system_information` decides whether it is reachable: only its failure (no response, timeout,
//!    401, 5xx) counts as a **failed poll**; a 403 here means Access denied;
//! 2. the other families (resources, disks, temperatures, CPU, dedicated privilege) are read in
//!    parallel; an error in one of them leaves that family without fresh data (updates, devices
//!    and published names are read only when due, at longer intervals);
//! 3. measurements, firewall state and events (from `health::evaluate`) are saved in one
//!    transaction.

use crate::{
    cipher::Encryptor,
    clock::Clock,
    events, firewall,
    firmware::{self, Firmware},
    health::{self, Access, Observation},
    measurements::{self, Measurement, metric},
    opnsense::{self, Client, Error, Info, Traffic},
    traffic,
};
use sqlx::SqlitePool;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Semaphore, task::JoinSet};

pub const INTERVAL: Duration = Duration::from_secs(30);
pub const CONCURRENCY_MAX: usize = 32;
pub const JITTER_MAX: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Poller {
    pub db: SqlitePool,
    pub cipher: Encryptor,
    pub clock: Arc<dyn Clock>,
    pub timeout: Duration,
    pub jitter_max: Duration,
    /// The active tunnel: firewalls with a Tunnel connection are reached through its local forward.
    pub tunnel: Option<Arc<crate::transport::ActiveTunnel>>,
}

/// The reading of a poll that did not reach the firewall.
fn failed_reading(e: Error) -> Reading {
    Reading {
        info: Err(e),
        access: None,
        memory: None,
        disks: None,
        temperatures: None,
        cpu: None,
        traffic: None,
        firmware: None,
        cert_expiry: None,
        gateway: None,
        devices: None,
        published_names: None,
    }
}

/// Random delay between 0 and `max`.
pub fn jitter(max: Duration) -> Duration {
    if max.is_zero() {
        return max;
    }
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("system random generator not available");
    Duration::from_nanos(u64::from_le_bytes(b) % max.as_nanos() as u64)
}

/// What a poll saw. `None` = no fresh data for that family.
#[derive(Debug)]
pub struct Reading {
    pub info: Result<Info, Error>,
    pub access: Option<Access>,
    pub memory: Option<f64>,
    pub disks: Option<Vec<(String, f64)>>,
    pub temperatures: Option<Vec<(String, f64)>>,
    pub cpu: Option<f64>,
    pub traffic: Option<Traffic>,
    /// Only when due (every 15 min): `None` in the other rounds.
    pub firmware: Option<Firmware>,
    /// End of the validity of the certificate seen on this connection.
    pub cert_expiry: Option<i64>,
    pub gateway: Option<Vec<crate::gateway::Gateway>>,
    /// Only when due (every 5 min): `None` in the other rounds.
    pub devices: Option<Result<crate::devices::Presences, Error>>,
    /// Only when due (every 15 min): `None` in the other rounds.
    pub published_names: Option<Result<crate::published_names::Extracted, Error>>,
}

/// The families that are not read in every round: which ones are due in this one.
#[derive(Debug, Clone, Copy)]
pub struct Reads {
    pub firmware: bool,
    pub devices: bool,
    pub published_names: bool,
}

impl Reads {
    pub const ALL: Self = Self {
        firmware: true,
        devices: true,
        published_names: true,
    };
}

/// Performs the read, if it is due in this round.
async fn read_if<T>(due: bool, read: impl Future<Output = T>) -> Option<T> {
    if due { Some(read.await) } else { None }
}

/// A full poll, including the families that are not read in every round.
pub async fn read_firewall(c: &Client) -> Reading {
    read_firewall_with(c, Reads::ALL).await
}

/// One poll; `reads` says which slow families to read again.
pub async fn read_firewall_with(c: &Client, reads: Reads) -> Reading {
    let info = c.info().await;
    let cert_expiry = info.as_ref().ok().and_then(|_| c.certificate_expiry());
    match &info {
        Err(Error::Forbidden) => {
            return Reading {
                info,
                access: Some(Access::Denied),
                memory: None,
                disks: None,
                temperatures: None,
                cpu: None,
                traffic: None,
                firmware: None,
                cert_expiry,
                gateway: None,
                devices: None,
                published_names: None,
            };
        }
        Err(_) => {
            return Reading {
                info,
                access: None,
                memory: None,
                disks: None,
                temperatures: None,
                cpu: None,
                traffic: None,
                firmware: None,
                cert_expiry,
                gateway: None,
                devices: None,
                published_names: None,
            };
        }
        Ok(_) => {}
    }
    // In parallel: the CPU alone takes about a second (two events of the stream).
    let (
        memory,
        disks,
        temperatures,
        cpu,
        dedicated,
        traffic,
        fw,
        gateway,
        devices,
        published_names,
    ) = tokio::join!(
        c.memory(),
        c.disks(),
        c.temperatures(),
        c.cpu(),
        c.dedicated_privilege(),
        c.traffic(),
        read_if(reads.firmware, c.firmware()),
        c.gateway(),
        read_if(reads.devices, c.devices()),
        read_if(reads.published_names, c.published_names())
    );
    // Without the dedicated privilege (403): the rough hint from system_information.
    let updates = info.as_ref().ok().and_then(|i| i.updates.clone());
    let firmware = match fw {
        Some(Ok(f)) => Some(f),
        Some(Err(Error::Forbidden)) => Some(firmware::from_info(updates.as_deref())),
        Some(Err(_)) | None => None,
    };
    Reading {
        info,
        access: dedicated
            .ok()
            .map(|d| if d { Access::Full } else { Access::Limited }),
        memory: memory.ok().flatten(),
        disks: disks.ok(),
        temperatures: temperatures.ok(),
        cpu: cpu.ok(),
        traffic: traffic.ok(),
        firmware,
        cert_expiry,
        gateway: gateway.ok(),
        devices,
        published_names,
    }
}

/// Writes from the poller, one at a time and in order of arrival. SQLite has a single writer and no
/// queue: with dozens of writes at once, some would wait for the whole `busy_timeout` without
/// getting a turn, and their reading would be lost.
static WRITES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Which firewalls are being polled now, and how many at once.
#[derive(Clone)]
struct Turns {
    permits: Arc<Semaphore>,
    in_progress: Arc<Mutex<HashSet<i64>>>,
}

impl Default for Turns {
    fn default() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(CONCURRENCY_MAX)),
            in_progress: Arc::default(),
        }
    }
}

/// The turn of a firewall: released when the poll ends, even because of a panic.
struct Turn {
    id: i64,
    in_progress: Arc<Mutex<HashSet<i64>>>,
}

impl Turns {
    fn take(&self, id: i64) -> Option<Turn> {
        self.in_progress.lock().unwrap().insert(id).then(|| Turn {
            id,
            in_progress: self.in_progress.clone(),
        })
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.in_progress.lock().unwrap().remove(&self.id);
    }
}

impl Poller {
    pub fn new(db: SqlitePool, cipher: Encryptor, clock: Arc<dyn Clock>) -> Self {
        Self {
            db,
            cipher,
            clock,
            timeout: opnsense::TIMEOUT,
            jitter_max: JITTER_MAX,
            tunnel: None,
        }
    }

    pub fn with_tunnel(mut self, t: Option<Arc<crate::transport::ActiveTunnel>>) -> Self {
        self.tunnel = t;
        self
    }

    /// Saves a reading: measurements, firewall state, events, all in one transaction.
    /// If the firewall was modified or removed in the meantime, the reading is discarded.
    pub async fn register(&self, fw: &firewall::ToPoll, r: &Reading) -> anyhow::Result<()> {
        let now = self.clock.now();
        let firewall_id = fw.id;
        let _turn = WRITES.lock().await;
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        if !firewall::still_unchanged(&mut tx, fw).await? {
            tracing::info!(firewall = %fw.name,
            "firewall modified during the poll: reading discarded"
            );
            return Ok(());
        }
        // Read at every poll: a change applies from the next poll.
        let thresholds = crate::thresholds::effective(&mut tx, firewall_id).await?;

        let mut m: Vec<Measurement> = Vec::new();
        if let Some(v) = r.cpu {
            m.push(Measurement {
                metric: metric::CPU,
                subject: "",
                value: v,
            });
        }
        if let Some(v) = r.memory {
            m.push(Measurement {
                metric: metric::MEMORY,
                subject: "",
                value: v,
            });
        }
        for (mount, v) in r.disks.iter().flatten() {
            m.push(Measurement {
                metric: metric::DISK,
                subject: mount,
                value: *v,
            });
        }
        for (sensor, v) in r.temperatures.iter().flatten() {
            m.push(Measurement {
                metric: metric::TEMPERATURE,
                subject: sensor,
                value: *v,
            });
        }
        let rate = match &r.traffic {
            Some(t) => traffic::update(&mut tx, firewall_id, t).await?,
            None => Vec::new(),
        };
        for x in &rate {
            m.push(Measurement {
                metric: metric::TRAFFIC_IN,
                subject: &x.interface,
                value: x.inbound,
            });
            m.push(Measurement {
                metric: metric::TRAFFIC_OUT,
                subject: &x.interface,
                value: x.outbound,
            });
        }
        for g in r.gateway.iter().flatten() {
            if let Some(v) = g.latency {
                m.push(Measurement {
                    metric: metric::GATEWAY_LATENCY,
                    subject: &g.name,
                    value: v,
                });
            }
            if let Some(v) = g.loss {
                m.push(Measurement {
                    metric: metric::GATEWAY_LOSS,
                    subject: &g.name,
                    value: v,
                });
            }
        }
        if let Some(g) = &r.gateway {
            crate::gateway::save(&mut tx, firewall_id, now, g).await?;
        }
        // Devices: 200 -> saved and privilege enabled; 403 -> not enabled or lost.
        let devices_privilege = match &r.devices {
            Some(Ok(p)) => {
                crate::devices::save(&mut tx, firewall_id, now, p).await?;
                Some(crate::devices::update_privilege(&mut tx, firewall_id, now, true).await?)
            }
            Some(Err(Error::Forbidden)) => {
                Some(crate::devices::update_privilege(&mut tx, firewall_id, now, false).await?)
            }
            _ => None,
        };
        let haproxy_privilege = match &r.published_names {
            Some(outcome) => {
                crate::published_names::update(&mut tx, firewall_id, now, outcome).await?
            }
            None => None,
        };
        measurements::save(&mut tx, firewall_id, now, &m).await?;

        let (failed_polls, error) =
            firewall::save_contact(&mut tx, firewall_id, now, &r.info, r.access, r.cert_expiry)
                .await?;

        let memory = match r.memory {
            Some(_) => Some(
                measurements::series(
                    &mut tx,
                    firewall_id,
                    metric::MEMORY,
                    "",
                    now - thresholds.memory_duration - 120,
                )
                .await?,
            ),
            None => None,
        };
        if let Some(f) = &r.firmware {
            firmware::save(&mut tx, firewall_id, now, f).await?;
        }
        // The last saved state holds as long as the firewall responds: the age of the check grows
        // even in the rounds that do not read it again.
        let firmware = match &r.info {
            Ok(_) => firmware::read(&mut tx, firewall_id).await?,
            Err(_) => None,
        };
        let observation = Observation {
            failed_polls,
            last_error: error,
            // The poll that finds the changed fingerprint opens the event right away.
            blocked: matches!(r.info, Err(Error::ChangedFingerprint { .. })),
            access: r.access,
            disks: r.disks.clone(),
            memory,
            firmware,
            cert_expiry: r.cert_expiry,
            gateway: r.gateway.clone(),
            devices_privilege,
            haproxy_privilege,
        };
        let open = events::open(&mut tx, firewall_id).await?;
        let (_, delta) = health::evaluate(&observation, &thresholds, &open, now);
        events::apply(&mut tx, firewall_id, now, &delta).await?;
        tx.commit().await?;
        Ok(())
    }

    /// A blocked firewall is not queried, but its health must be kept up to date.
    async fn evaluate_blocked(&self, firewall_id: i64, failed_polls: i64) -> anyhow::Result<()> {
        let now = self.clock.now();
        let _turn = WRITES.lock().await;
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let observation = Observation {
            failed_polls,
            blocked: true,
            ..Default::default()
        };
        let thresholds = crate::thresholds::effective(&mut tx, firewall_id).await?;
        let open = events::open(&mut tx, firewall_id).await?;
        let (_, delta) = health::evaluate(&observation, &thresholds, &open, now);
        events::apply(&mut tx, firewall_id, now, &delta).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Queries a firewall and saves what it saw.
    pub async fn poll(&self, fw: &firewall::ToPoll) {
        let now = self.clock.now();
        let reads = match self.db.acquire().await {
            Ok(mut c) => Reads {
                firmware: firmware::from_read(&mut c, fw.id, now)
                    .await
                    .unwrap_or(true),
                devices: crate::devices::from_read(&mut c, fw.id, now)
                    .await
                    .unwrap_or(true),
                published_names: crate::published_names::from_read(&mut c, fw.id, now)
                    .await
                    .unwrap_or(true),
            },
            Err(_) => Reads::ALL,
        };
        // Tunnel connection: go through the local forward to the GUI inside the tunnel.
        let tunnel = fw.tunnel.as_deref().map(|k| {
            let k = crate::tunnel::key_from_text(k);
            self.tunnel.as_ref().map(|t| (t.clone(), k))
        });
        let url = match &tunnel {
            None => Ok(fw.url.clone()),
            Some(None) => Err(Error::Network(
                "Tunnel connection turned off on the dashboard (OPNSDASH_TUNNEL_LISTEN)".into(),
            )),
            Some(Some((t, k))) => match k.and_then(|k| t.tunnel.state(&k)) {
                Some(s) => Ok(format!("https://{}", s.local)),
                None => Err(Error::Network(
                    "Tunnel connection: firewall not loaded in the tunnel".into(),
                )),
            },
        };
        let mut r = match url.and_then(|u| {
            Client::new(
                &u,
                &fw.api_key,
                &fw.api_secret,
                Some(fw.fingerprint.clone()),
                self.timeout,
            )
        }) {
            Ok(c) => read_firewall_with(&c, reads).await,
            Err(e) => failed_reading(e),
        };
        if let Some(Some((t, Some(k)))) = &tunnel {
            let state = t.tunnel.state(k);
            if let Some(s) = &state
                && let Err(e) = crate::transport::save_state(&self.db, fw.id, s).await
            {
                tracing::error!(firewall = %fw.name, error = %e, "saving the tunnel state");
            }
            // Without the tunnel the local connection still succeeds and then closes: instead of a
            // TLS error, say that the tunnel is down.
            let network_error = matches!(
                r.info,
                Err(Error::Tls(_) | Error::Timeout | Error::Network(_))
            );
            if network_error
                && let Some(m) =
                    crate::transport::tunnel_down(state.as_ref(), std::time::SystemTime::now())
            {
                r.info = Err(Error::Network(m));
            }
        }
        if let Err(e) = &r.info {
            tracing::warn!(firewall = %fw.name, error = %e, "poll without a valid response");
        }
        match &r.published_names {
            Some(Ok(e)) if e.incomplete => {
                tracing::warn!(firewall = %fw.name, names = e.names.len(),
                "published names: configuration too large, list incomplete"
                );
            }
            None | Some(Ok(_) | Err(Error::Forbidden | Error::NotFound)) => {}
            Some(Err(e)) => {
                tracing::warn!(firewall = %fw.name, error = %e, "published names not read");
            }
        }
        if let Err(e) = self.register(fw, &r).await {
            tracing::error!(firewall = %fw.name, error = %e, "saving the reading");
            // Otherwise the firewall would keep its previous health, possibly OK, forever.
            let failed = failed_reading(Error::Format(
                "the dashboard could not save the data it received (see the logs)".into(),
            ));
            if let Err(e) = self.register(fw, &failed).await {
                tracing::error!(firewall = %fw.name, error = %e, "saving the failed poll");
            }
        }
    }

    /// Polls a single firewall right away (after the registration, without waiting for the round).
    pub async fn poll_immediately(&self, id: i64) {
        match firewall::to_poll(&self.db, &self.cipher).await {
            Ok(list) => {
                if let Some(fw) = list.into_iter().find(|f| f.id == id) {
                    self.poll(&fw).await;
                }
            }
            Err(e) => tracing::error!(firewall = id, error = %e, "immediate poll"),
        }
    }

    /// One round over all firewalls, to the end; returns how many were queried.
    pub async fn round(&self) -> anyhow::Result<usize> {
        let mut tasks = self.launch(&Turns::default()).await?;
        let n = tasks.len();
        while tasks.join_next().await.is_some() {}
        Ok(n)
    }

    /// Starts the poll of each firewall, except those whose previous poll is still in progress.
    async fn launch(&self, turns: &Turns) -> anyhow::Result<JoinSet<()>> {
        for (id, failed) in firewall::blocked(&self.db).await? {
            if let Err(e) = self.evaluate_blocked(id, failed).await {
                tracing::error!(firewall = id, error = %e, "health of a blocked firewall");
            }
        }
        let list = firewall::to_poll(&self.db, &self.cipher).await?;
        let mut tasks = JoinSet::new();
        for fw in list {
            let Some(turn) = turns.take(fw.id) else {
                continue;
            };
            let permits = turns.permits.clone();
            let poller = self.clone();
            tasks.spawn(async move {
                let _turn = turn;
                tokio::time::sleep(jitter(poller.jitter_max)).await;
                let _permit = permits.acquire_owned().await.expect("semaphore open");
                poller.poll(&fw).await;
            });
        }
        Ok(tasks)
    }

    /// Starts the background loop: one round right away, then one every `INTERVAL`. A slow or dead
    /// firewall does not delay the others: the next round starts anyway and skips only that one.
    pub fn start(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut t = tokio::time::interval(INTERVAL);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let turns = Turns::default();
            let mut in_progress = JoinSet::new();
            loop {
                t.tick().await;
                while in_progress.try_join_next().is_some() {}
                match self.launch(&turns).await {
                    // The JoinSet ties the tasks to the loop: if the loop stops, they stop.
                    Ok(mut c) => {
                        in_progress.spawn(async move { while c.join_next().await.is_some() {} });
                    }
                    Err(e) => tracing::error!(error = %e, "poller round"),
                }
            }
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn a_firewall_still_being_polled_skips_the_round() {
        let t = Turns::default();
        let first = t.take(1);
        assert!(first.is_some());
        assert!(t.take(1).is_none(), "its poll is still in progress");
        assert!(t.take(2).is_some(), "the others are not affected");
        drop(first);
        assert!(t.take(1).is_some());
    }

    #[test]
    fn default_values() {
        assert_eq!(INTERVAL, Duration::from_secs(30));
        assert_eq!(CONCURRENCY_MAX, 32);
        assert_eq!(opnsense::TIMEOUT, Duration::from_secs(10));
    }

    #[test]
    fn jitter_stays_in_range_and_varies() {
        let max = Duration::from_secs(5);
        let samples: Vec<Duration> = (0..200).map(|_| jitter(max)).collect();
        assert!(samples.iter().all(|d| *d < max));
        let mut distinct = samples.clone();
        distinct.sort();
        distinct.dedup();
        assert!(distinct.len() > 150, "the jitter must vary");
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }
}
