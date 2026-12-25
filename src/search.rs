//! Quick search (Ctrl+K): firewalls, sites, devices and published names. Pages are searched by the
//! frontend. Devices only come from firewalls with the privilege enabled; published names of
//! firewalls without the HAProxy privilege are not in the database.

use crate::health::Severity;
use serde::Serialize;
use sqlx::SqlitePool;

#[derive(Debug, Serialize, PartialEq)]
pub struct Found {
    pub id: i64,
    pub name: String,
    pub detail: Option<String>,
    pub health: Severity,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct DeviceFound {
    pub firewall_id: i64,
    pub firewall: String,
    pub ip: String,
    pub mac: String,
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub online: bool,
}

#[derive(Debug, Serialize, PartialEq, sqlx::FromRow)]
pub struct FoundName {
    pub firewall_id: i64,
    pub firewall: String,
    pub name: String,
    pub kind: String,
    pub port: u16,
    pub web: bool,
    pub address: String,
    /// Leads to the firewall itself: shown in its detail page and not in the Devices page.
    #[sqlx(skip)]
    pub of_firewall: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Results {
    pub firewall: Vec<Found>,
    pub sites: Vec<Found>,
    pub devices: Vec<DeviceFound>,
    pub names: Vec<FoundName>,
}

pub async fn search(db: &SqlitePool, q: &str, now: i64) -> anyhow::Result<Results> {
    let q = q.trim().to_lowercase();
    let firewall = crate::firewall::list(db)
        .await?
        .into_iter()
        .filter(|f| {
            q.is_empty()
                || [
                    f.name.as_str(),
                    f.url.as_str(),
                    f.site.as_deref().unwrap_or(""),
                ]
                .join(" ")
                .to_lowercase()
                .contains(&q)
        })
        .map(|f| Found {
            id: f.id,
            name: f.name,
            detail: f.site,
            health: f.health,
        })
        .collect::<Vec<_>>();
    let mut firewall = firewall;
    firewall.sort_by(|a, b| b.health.cmp(&a.health).then_with(|| a.name.cmp(&b.name)));
    firewall.truncate(8);
    let sites = crate::sites::list(db)
        .await?
        .into_iter()
        .filter(|i| q.is_empty() || i.name.to_lowercase().contains(&q))
        .take(8)
        .map(|i| Found {
            id: i.id,
            detail: Some(match i.firewall {
                1 => "1 firewall".to_owned(),
                n => format!("{n} firewalls"),
            }),
            name: i.name,
            health: i.health,
        })
        .collect();
    let devices = if q.chars().count() < 2 {
        Vec::new()
    } else {
        // instr instead of LIKE: no special characters to escape.
        sqlx::query_as::<_, (i64, String, String, String, Option<String>, Option<String>, i64)>(
            "SELECT d.firewall_id, f.name, d.ip, d.mac, d.name, d.vendor, d.last
               FROM device d JOIN firewall f ON f.id = d.firewall_id
              WHERE f.devices_privilege = 'enabled'
                AND instr(lower(d.ip || ' ' || d.mac || ' ' || COALESCE(d.name, '') || ' ' || COALESCE(d.vendor, '')), ?1) > 0
              ORDER BY d.last DESC, d.ip LIMIT 6",
        )
        .bind(&q)
        .fetch_all(db)
        .await?
        .into_iter()
        .map(|(firewall_id, firewall, ip, mac, name, vendor, last)| DeviceFound {
            firewall_id,
            firewall,
            ip,
            mac,
            name,
            vendor,
            online: crate::devices::online(last, now),
        })
        .collect()
    };
    // A port alone is not a name: `:443` would match them all.
    let names = if q.chars().count() < 2 || q.starts_with(':') {
        Vec::new()
    } else {
        // With a colon the search is on `name:port`, as shown in the page. A whole FQDN also finds
        // the suffix that publishes it (`*` and then the end of the name). One row per name and
        // address, with the port of the row that has the MAX: the typed one, otherwise the link's.
        // The name equal to the query comes first: publishing many names that contain it cannot
        // hide it.
        sqlx::query_as::<_, FoundName>(
            "WITH n AS (
                 SELECT *, name || CASE WHEN instr(?1, ':') > 0 THEN ':' || port ELSE '' END AS searched
                   FROM published_name WHERE kind <> 'default')
             SELECT n.firewall_id, f.name AS firewall, n.name, n.kind, n.port, n.web, n.address,
                    MAX(2 * (n.searched = ?1) + n.web) AS selected
               FROM n JOIN firewall f ON f.id = n.firewall_id
              WHERE instr(n.searched, ?1) > 0
                 OR (n.kind = 'suffix' AND substr(?1, 1 - length(n.searched)) = substr(n.searched, 2))
              GROUP BY n.firewall_id, n.name, n.address
              ORDER BY selected >= 2 DESC, n.name, f.name, n.address LIMIT 6",
        )
        .bind(&q)
        .fetch_all(db)
        .await?
        .into_iter()
        .map(|n| FoundName {
            of_firewall: crate::published_names::is_firewall_itself(&n.address),
            ..n
        })
        .collect()
    };
    Ok(Results {
        firewall,
        sites,
        devices,
        names,
    })
}
