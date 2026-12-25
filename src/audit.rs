//! Audit log: append-only writes and paginated reads.

use serde::Serialize;
use sqlx::SqlitePool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Access,
    FailedAccess,
    BlockedAccount,
    SignedOut,
    UserCreated,
    UserRemoved,
    RegisteredFirewall,
    TotpReset,
    TotpConfigured,
    SiteCreated,
    SiteRenamed,
    SiteDeleted,
    FirewallRenamed,
    FirewallMoved,
    ChangedAddress,
    ApiKeyReplaced,
    FirewallRemoved,
    ApprovedFingerprint,
    ModifiedThreshold,
    ExceptionSet,
    ExceptionRemoved,
    CredentialsTunnelRegenerated,
}

impl Action {
    pub fn code(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::FailedAccess => "failed_access",
            Self::BlockedAccount => "blocked_account",
            Self::SignedOut => "signed_out",
            Self::UserCreated => "user_created",
            Self::UserRemoved => "user_removed",
            Self::RegisteredFirewall => "registered_firewall",
            Self::TotpReset => "totp_reset",
            Self::TotpConfigured => "totp_set_up",
            Self::SiteCreated => "site_created",
            Self::SiteRenamed => "site_renamed",
            Self::SiteDeleted => "site_deleted",
            Self::FirewallRenamed => "firewall_renamed",
            Self::FirewallMoved => "firewall_moved",
            Self::ChangedAddress => "changed_address",
            Self::ApiKeyReplaced => "api_key_replaced",
            Self::FirewallRemoved => "firewall_removed",
            Self::ApprovedFingerprint => "approved_fingerprint",
            Self::ModifiedThreshold => "modified_threshold",
            Self::ExceptionSet => "exception_set",
            Self::ExceptionRemoved => "exception_removed",
            Self::CredentialsTunnelRegenerated => "credentials_tunnel_regenerated",
        }
    }

    /// The sentence after the name of who acts: "alice signed in".
    pub fn text(code: &str) -> &'static str {
        match code {
            "access" => "signed in",
            "failed_access" => "failed to sign in",
            "blocked_account" => "was locked out after too many attempts",
            "signed_out" => "signed out",
            "user_created" => "created the user",
            "user_removed" => "removed the user",
            "registered_firewall" => "registered the firewall",
            "totp_reset" => "reset the TOTP of",
            "totp_set_up" => "set up TOTP",
            "site_created" => "created the site",
            "site_renamed" => "renamed the site",
            "site_deleted" => "deleted the site",
            "firewall_renamed" => "renamed the firewall",
            "firewall_moved" => "moved the firewall",
            "changed_address" => "changed the address of the firewall",
            "api_key_replaced" => "replaced the API key of the firewall",
            "firewall_removed" => "removed the firewall",
            "approved_fingerprint" => "approved the new fingerprint of the firewall",
            "modified_threshold" => "changed the threshold",
            "exception_set" => "set an exception for",
            "exception_removed" => "removed an exception for",
            "credentials_tunnel_regenerated" => {
                "regenerated the Tunnel credentials of the firewall"
            }
            _ => "performed an action",
        }
    }
}

/// Accepts the pool or a transaction: an action and its entry are saved together.
pub async fn register<'e, E: sqlx::SqliteExecutor<'e>>(
    db: E,
    now: i64,
    user: Option<&str>,
    action: Action,
    subject: Option<&str>,
    details: Option<&str>,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO audit_actions (at, user, action, subject, details) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(now)
    .bind(user)
    .bind(action.code())
    .bind(subject)
    .bind(details)
    .execute(db)
    .await?;
    Ok(())
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Entry {
    pub id: i64,
    pub at: i64,
    /// `None` = command line of the container.
    pub user: Option<String>,
    pub action: String,
    pub text: &'static str,
    pub subject: Option<String>,
    pub details: Option<String>,
}

/// Entries from the most recent; `before_id` is the id of the last entry already shown.
pub async fn list(
    db: &SqlitePool,
    before_id: Option<i64>,
    limit: i64,
) -> anyhow::Result<Vec<Entry>> {
    let rows = sqlx::query_as::<
        _,
        (
            i64,
            i64,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT id, at, user, action, subject, details FROM audit_actions
         WHERE id < ? ORDER BY id DESC LIMIT ?",
    )
    .bind(before_id.unwrap_or(i64::MAX))
    .bind(limit.clamp(1, 500))
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at, user, action, subject, details)| Entry {
            id,
            at,
            user,
            text: Action::text(&action),
            action,
            subject,
            details,
        })
        .collect())
}

#[cfg(test)]
mod test {
    use super::*;

    async fn db() -> (SqlitePool, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (
            crate::db::open(&dir.path().join("r.db")).await.unwrap(),
            dir,
        )
    }

    #[tokio::test]
    async fn the_database_refuses_update_and_delete() {
        let (db, _d) = db().await;
        register(&db, 100, Some("alice"), Action::Access, None, None)
            .await
            .unwrap();
        let e = sqlx::query("UPDATE audit_actions SET user = 'other'")
            .execute(&db)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("cannot be modified"), "{e}");
        let e = sqlx::query("DELETE FROM audit_actions")
            .execute(&db)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("cannot be deleted"), "{e}");
        assert_eq!(list(&db, None, 10).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn lists_pages_from_the_most_recent() {
        let (db, _d) = db().await;
        for i in 0..5 {
            register(&db, 100 + i, Some("alice"), Action::Access, None, None)
                .await
                .unwrap();
        }
        let page = list(&db, None, 2).await.unwrap();
        assert_eq!(page.iter().map(|v| v.at).collect::<Vec<_>>(), [104, 103]);
        let after = list(&db, Some(page[1].id), 2).await.unwrap();
        assert_eq!(after.iter().map(|v| v.at).collect::<Vec<_>>(), [102, 101]);
        assert_eq!(after[0].text, "signed in");
    }
}
