//! SQLite database: opening and migrations at startup.

use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use std::{path::Path, time::Duration};

/// Migrations embedded in the binary (`migrations/` folder).
pub static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Opens (or creates) the database and applies the missing migrations.
pub async fn open(path: &Path) -> anyhow::Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await?;
    MIGRATIONS.run(&pool).await?;
    Ok(pool)
}

#[cfg(test)]
mod test {
    use super::*;

    #[tokio::test]
    async fn creates_and_migrates_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("test.db");

        let pool = open(&file).await.unwrap();
        let created: String =
            sqlx::query_scalar("SELECT value FROM setting WHERE key = 'created_at'")
                .fetch_one(&pool)
                .await
                .unwrap();
        pool.close().await;

        // Second start: migrations are not run again and the data stays.
        let pool = open(&file).await.unwrap();
        let applied: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
        let still: String =
            sqlx::query_scalar("SELECT value FROM setting WHERE key = 'created_at'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(applied, MIGRATIONS.iter().count() as i64);
        assert_eq!(created, still);
    }
}
