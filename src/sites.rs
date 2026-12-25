//! Sites: creation, renaming, deletion only when empty. Every action goes into the audit log, in
//! the same transaction.

use crate::{
    audit::{self, Action},
    health::Severity,
};
use serde::Serialize;
use sqlx::SqlitePool;

#[derive(Debug, PartialEq, Eq)]
pub enum SiteError {
    NameNotValid,
    Exists,
    NotFound,
    /// Still contains firewalls: they must be moved or removed first.
    NotEmpty(i64),
}

impl std::fmt::Display for SiteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NameNotValid => write!(
                f,
                "name not valid: 1 to 64 characters, no control characters"
            ),
            Self::Exists => write!(f, "a site with this name already exists"),
            Self::NotFound => write!(f, "site not found"),
            Self::NotEmpty(1) => write!(
                f,
                "the site still contains 1 firewall: first move it or remove it from its detail page"
            ),
            Self::NotEmpty(n) => write!(
                f,
                "the site still contains {n} firewalls: first move them or remove them from their detail pages"
            ),
        }
    }
}

impl std::error::Error for SiteError {}

/// Free-form name ("Main office"), trimmed.
pub fn clean_name(name: &str) -> Option<&str> {
    let n = name.trim();
    ((1..=64).contains(&n.chars().count()) && !n.chars().any(char::is_control)).then_some(n)
}

#[derive(Debug, Serialize, PartialEq)]
pub struct SiteList {
    pub id: i64,
    pub name: String,
    pub firewall: i64,
    /// That of its worst firewall.
    pub health: Severity,
}

pub async fn list(db: &SqlitePool) -> anyhow::Result<Vec<SiteList>> {
    let rows = sqlx::query_as::<_, (i64, String, i64, Option<i64>)>(
        "SELECT i.id, i.name,
                (SELECT COUNT(*) FROM firewall f WHERE f.site_id = i.id),
                (SELECT MAX(CASE e.severity WHEN 'unreachable' THEN 3 WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END)
                   FROM event e JOIN firewall f ON f.id = e.firewall_id
                  WHERE f.site_id = i.id AND e.closed_at IS NULL)
           FROM site i ORDER BY i.name COLLATE NOCASE",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, firewall, worst)| SiteList {
            id,
            name,
            firewall,
            health: Severity::from_level(worst),
        })
        .collect())
}

pub async fn name(db: &SqlitePool, id: i64) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar("SELECT name FROM site WHERE id = ?")
        .bind(id)
        .fetch_optional(db)
        .await?)
}

pub async fn create(
    db: &SqlitePool,
    now: i64,
    actor: &str,
    name: &str,
) -> anyhow::Result<Result<i64, SiteError>> {
    let Some(name) = clean_name(name) else {
        return Ok(Err(SiteError::NameNotValid));
    };
    let mut tx = db.begin().await?;
    let r = sqlx::query_scalar::<_, i64>(
        "INSERT INTO site (name, created_at) VALUES (?, ?) RETURNING id",
    )
    .bind(name)
    .bind(now)
    .fetch_one(&mut *tx)
    .await;
    let id = match r {
        Ok(id) => id,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Ok(Err(SiteError::Exists));
        }
        Err(e) => return Err(e.into()),
    };
    audit::register(
        &mut *tx,
        now,
        Some(actor),
        Action::SiteCreated,
        Some(name),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(id))
}

pub async fn rename(
    db: &SqlitePool,
    now: i64,
    actor: &str,
    id: i64,
    new_name: &str,
) -> anyhow::Result<Result<(), SiteError>> {
    let Some(new_name) = clean_name(new_name) else {
        return Ok(Err(SiteError::NameNotValid));
    };
    // IMMEDIATE: it reads and then writes, while the poller writes in parallel.
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let Some(old_name) = sqlx::query_scalar::<_, String>("SELECT name FROM site WHERE id = ?")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Ok(Err(SiteError::NotFound));
    };
    if old_name == new_name {
        return Ok(Ok(()));
    }
    let r = sqlx::query("UPDATE site SET name = ? WHERE id = ?")
        .bind(new_name)
        .bind(id)
        .execute(&mut *tx)
        .await;
    match r {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Ok(Err(SiteError::Exists));
        }
        Err(e) => return Err(e.into()),
    }
    audit::register(
        &mut *tx,
        now,
        Some(actor),
        Action::SiteRenamed,
        Some(new_name),
        Some(&format!("previously named {old_name}")),
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(()))
}

/// Deletes a site only if it contains no firewalls: check and deletion are a single statement,
/// and the foreign key is a second barrier.
pub async fn remove(
    db: &SqlitePool,
    now: i64,
    actor: &str,
    id: i64,
) -> anyhow::Result<Result<(), SiteError>> {
    let mut tx = db.begin().await?;
    let deleted = sqlx::query_scalar::<_, String>(
        "DELETE FROM site
          WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM firewall WHERE site_id = ?1)
          RETURNING name",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(name) = deleted else {
        let firewall: Option<i64> = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM firewall WHERE site_id = i.id)
               FROM site i WHERE i.id = ?",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        return Ok(Err(match firewall {
            Some(n) => SiteError::NotEmpty(n),
            None => SiteError::NotFound,
        }));
    };
    crate::thresholds::remove_scope(&mut tx, crate::thresholds::Scope::Site(id)).await?;
    audit::register(
        &mut *tx,
        now,
        Some(actor),
        Action::SiteDeleted,
        Some(&name),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(()))
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(clean_name("  Main office "), Some("Main office"));
        assert_eq!(
            clean_name("Smith & Co. warehouse"),
            Some("Smith & Co. warehouse")
        );
        assert_eq!(clean_name("   "), None);
        assert_eq!(clean_name("a\nb"), None);
        assert_eq!(clean_name(&"é".repeat(64)), Some("é".repeat(64).as_str()));
        assert_eq!(clean_name(&"x".repeat(65)), None);
    }

    #[tokio::test]
    async fn create_rename_delete() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::open(&dir.path().join("i.db")).await.unwrap();
        let id = create(&db, 10, "alice", "Office").await.unwrap().unwrap();
        assert_eq!(
            create(&db, 11, "alice", "office").await.unwrap(),
            Err(SiteError::Exists),
            "the name is unique regardless of case"
        );
        rename(&db, 12, "bob", id, "Headquarters")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            name(&db, id).await.unwrap().as_deref(),
            Some("Headquarters")
        );
        assert_eq!(
            remove(&db, 13, "alice", id + 1).await.unwrap(),
            Err(SiteError::NotFound)
        );
        remove(&db, 14, "alice", id).await.unwrap().unwrap();
        assert!(list(&db).await.unwrap().is_empty());
        let entries = audit::list(&db, None, 10).await.unwrap();
        let actions: Vec<_> = entries.iter().map(|v| v.action.as_str()).collect();
        assert_eq!(actions, ["site_deleted", "site_renamed", "site_created"]);
        assert_eq!(
            entries[1].details.as_deref(),
            Some("previously named Office")
        );
    }
}
