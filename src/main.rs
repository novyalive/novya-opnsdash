use clap::{Parser, Subcommand};
use opnsdash::{
    access::Access, cipher::Encryptor, clock, config::Config, db, key::MasterKey, poller::Poller,
    web,
};
use std::{process::ExitCode, sync::Arc};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "opnsdash",
    version,
    about = "Read-only dashboard for a fleet of OPNsense firewalls"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the service (default command).
    Start,
    /// Manage the master key.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Manage the users of the dashboard.
    User {
        #[command(subcommand)]
        action: UserAction,
    },
}

#[derive(Subcommand)]
enum KeyAction {
    /// Print a new master key, to be saved as a Docker secret.
    Generate,
}

#[derive(Subcommand)]
enum UserAction {
    /// Create a user and print their temporary password (to be changed at the first sign-in).
    Create { name: String },
    /// Reset the TOTP of a user (lost phone): they set it up again at the next sign-in.
    ResetTotp { name: String },
}

fn config() -> Result<Config, ExitCode> {
    Config::from_env(|k| std::env::var(k).ok()).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(2)
    })
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();

    let command = Cli::parse().command.unwrap_or(Command::Start);
    if let Command::Key {
        action: KeyAction::Generate,
    } = command
    {
        println!("{}", MasterKey::generate().to_base64());
        return ExitCode::SUCCESS;
    }
    let config = match config() {
        Ok(c) => c,
        Err(code) => return code,
    };
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let outcome = match command {
        Command::Start => rt.block_on(start(config)),
        Command::User { action } => rt.block_on(user(config, action)),
        Command::Key { .. } => unreachable!(),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn access(config: &Config) -> anyhow::Result<(sqlx::SqlitePool, Access)> {
    let pool = db::open(&config.db).await?;
    let cipher = Encryptor::new(&config.key);
    opnsdash::access::check_master_key(&pool, &cipher).await?;
    let access = Access::new(pool.clone(), cipher, Arc::new(clock::System));
    Ok((pool, access))
}

async fn user(config: Config, action: UserAction) -> anyhow::Result<()> {
    let (pool, acc) = access(&config).await?;
    let outcome = match action {
        UserAction::Create { name } => acc.create_user(None, &name).await?.map(|password| {
            println!("User {name} created.");
            println!("Temporary password (shown only now): {password}");
            println!("At the first sign-in {name} chooses a password and sets up TOTP.");
        }),
        UserAction::ResetTotp { name } => acc.reset_totp(None, &name).await?.map(|()| {
            println!(
                "TOTP of {name} reset and sessions closed: they set it up again at the next sign-in."
            );
        }),
    };
    pool.close().await;
    outcome.map_err(Into::into)
}

async fn start(config: Config) -> anyhow::Result<()> {
    let (pool, access) = access(&config).await?;
    tracing::info!(db = %config.db.display(), "database ready");
    if !access.has_users().await? {
        tracing::warn!("no users: create one with `opnsdash user create <name>`");
    }
    let cipher = Encryptor::new(&config.key);
    let tunnel = match &config.tunnel {
        Some(cfg) => {
            let now = clock::Clock::now(&clock::System);
            let t = opnsdash::transport::start(&pool, &cipher, cfg, now).await?;
            // If the Tunnel thread dies, firewalls using the Tunnel silently stop getting data:
            // better to exit, so the container restarts.
            let supervised = t.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    if !supervised.tunnel.alive() {
                        tracing::error!("the Tunnel thread has ended: the service is exiting");
                        std::process::exit(70);
                    }
                }
            });
            Some(t)
        }
        None => None,
    };
    let poller = Poller::new(pool.clone(), cipher.clone(), Arc::new(clock::System))
        .with_tunnel(tunnel.clone());
    if let Some(t) = &tunnel {
        let _ = t.poller.set(poller.clone());
    }
    let cycle = poller.clone().start();
    let maintenance = opnsdash::maintenance::start(pool.clone(), Arc::new(clock::System));
    let state = web::Status {
        db: pool.clone(),
        access,
        cipher,
        poller,
        tunnel,
    };
    // Public port of the registration links (ADR 0005): a separate listener with only the
    // /r/ routes, so the interface is not reachable from there.
    let public = match &config.tunnel {
        Some(cfg) => {
            let l = tokio::net::TcpListener::bind(cfg.link_listen)
                .await
                .map_err(|e| anyhow::anyhow!("link port {}: {e}", cfg.link_listen))?;
            tracing::info!(address = %l.local_addr()?, link = %cfg.link, "registration links listening");
            let app = opnsdash::api_link::router(state.clone());
            Some(tokio::spawn(async move {
                if let Err(e) = axum::serve(l, app).await {
                    tracing::error!(error = %e, "registration link port");
                }
            }))
        }
        None => None,
    };
    let app = web::router(state);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(address = %listener.local_addr()?, "listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(stop_signal())
        .await?;
    cycle.abort();
    maintenance.abort();
    if let Some(p) = public {
        p.abort();
    }
    pool.close().await;
    tracing::info!("stopped");
    Ok(())
}

async fn stop_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}
