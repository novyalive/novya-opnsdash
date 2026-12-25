//! Configuration from environment variables.
//!
//! | Variable | Default | |
//! |---|---|---|
//! | `OPNSDASH_LISTEN` | `127.0.0.1:8080` | address and port |
//! | `OPNSDASH_DB` | `opnsdash.db` | SQLite file |
//! | `OPNSDASH_KEY_FILE` | `/run/secrets/opnsdash_key` | file with the master key |
//! | `OPNSDASH_KEY` | | master key in plain text, instead of the file |
//! | `OPNSDASH_TUNNEL_LISTEN` | (empty: Tunnel off) | UDP address and port of the Tunnel |
//! | `OPNSDASH_TUNNEL_ENDPOINT` | required with the Tunnel | `host:port` that firewalls contact |
//! | `OPNSDASH_TUNNEL_NETWORK` | `10.254.0.0/16` | network of the Tunnel |
//! | `OPNSDASH_TUNNEL_LINK` | required with the Tunnel | public HTTPS URL of the registration links (ADR 0005), e.g. `https://dash.example.com` |
//! | `OPNSDASH_TUNNEL_LINK_LISTEN` | `127.0.0.1:8081` | HTTP port that only serves the registration links, behind the TLS terminator |

use crate::key::{KeyError, MasterKey};
use crate::tunnel::Network;
use std::{fmt, net::SocketAddr, path::PathBuf, time::Duration};

pub const DEFAULT_KEY_FILE: &str = "/run/secrets/opnsdash_key";

#[derive(Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub db: PathBuf,
    pub key: MasterKey,
    /// `None` = Tunnel connection off: only Direct firewalls can be registered.
    pub tunnel: Option<ConfigTunnel>,
}

#[derive(Debug, Clone)]
pub struct ConfigTunnel {
    pub listen: SocketAddr,
    /// Public `host:port`, already validated with the same rules as the registration script.
    pub endpoint: String,
    pub network: Network,
    /// Public URL of the registration links, `https://host[:port]` without a trailing slash. It
    /// ends up in the command pasted into the firewall shell: only strict forms are accepted.
    pub link: String,
    /// Where the port that only serves `/r/` listens (ADR 0005).
    pub link_listen: SocketAddr,
    /// How long the dashboard waits for the credentials after the firewall has used the link.
    pub credentials_timeout: Duration,
}

/// How long the dashboard waits for the credentials after the firewall has used the link: the
/// script configures WireGuard and the user, then delivers them once the Tunnel is up.
pub const CREDENTIALS_TIMEOUT: Duration = Duration::from_secs(180);

/// `https://host[:port]` where host has only letters, digits, dots and hyphens.
pub fn valid_link(l: &str) -> bool {
    let Some(rest) = l.strip_prefix("https://") else {
        return false;
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let h = host.as_bytes();
    (1..=253).contains(&h.len())
        && h[0].is_ascii_alphanumeric()
        && h[h.len() - 1].is_ascii_alphanumeric()
        && h.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'-')
        && port.is_none_or(|p| {
            (1..=5).contains(&p.len())
                && p.bytes().all(|c| c.is_ascii_digit())
                && p.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
        })
}

/// `host:port` as accepted by `acl/register-tunnel.sh`.
pub fn valid_endpoint(e: &str) -> bool {
    let Some((host, port)) = e.rsplit_once(':') else {
        return false;
    };
    let h = host.as_bytes();
    (1..=253).contains(&h.len())
        && h[0].is_ascii_alphanumeric()
        && h[h.len() - 1].is_ascii_alphanumeric()
        && h.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'-')
        && port.len() <= 5
        && port.bytes().all(|c| c.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
}

#[derive(Debug)]
pub enum ConfigError {
    MissingKey { file: String },
    UnreadableKey { file: String, error: std::io::Error },
    KeyNotValid { origin: String, error: KeyError },
    BothKeys,
    ListenNotValid(String),
    TunnelListenNotValid(String),
    TunnelWithoutEndpoint,
    TunnelEndpointNotValid(String),
    TunnelNetworkNotValid(String),
    TunnelWithoutLink,
    TunnelLinkNotValid(String),
    TunnelLinkListenNotValid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey { file } => write!(
                f,
                "master key missing: the service does not start without it. Put it in the file {file} \
                 (Docker secret) or in OPNSDASH_KEY. \
                 To create one: opnsdash key generate"
            ),
            Self::UnreadableKey { file, error } => {
                write!(f, "cannot read the master key from {file}: {error}")
            }
            Self::KeyNotValid { origin, error } => write!(f, "{origin}: {error}"),
            Self::BothKeys => write!(
                f,
                "OPNSDASH_KEY and OPNSDASH_KEY_FILE are both set: use only one"
            ),
            Self::TunnelListenNotValid(v) => write!(
                f,
                "OPNSDASH_TUNNEL_LISTEN not valid: {v:?} (expected address:port, e.g. 0.0.0.0:51820)"
            ),
            Self::TunnelWithoutEndpoint => write!(
                f,
                "OPNSDASH_TUNNEL_LISTEN also needs OPNSDASH_TUNNEL_ENDPOINT: \
                 the public host:port that firewalls contact (e.g. dash.example.com:51820)"
            ),
            Self::TunnelEndpointNotValid(v) => write!(
                f,
                "OPNSDASH_TUNNEL_ENDPOINT not valid: {v:?} (expected host:port, \
                 host with only letters, digits, dots and hyphens)"
            ),
            Self::TunnelNetworkNotValid(e) => write!(f, "OPNSDASH_TUNNEL_NETWORK: {e}"),
            Self::TunnelWithoutLink => write!(
                f,
                "OPNSDASH_TUNNEL_LISTEN also needs OPNSDASH_TUNNEL_LINK: \
                 the public HTTPS URL from which firewalls download the registration script \
                 (e.g. https://dash.example.com)"
            ),
            Self::TunnelLinkNotValid(v) => write!(
                f,
                "OPNSDASH_TUNNEL_LINK not valid: {v:?} (expected https://host or https://host:port, \
                 host with only letters, digits, dots and hyphens, no path)"
            ),
            Self::TunnelLinkListenNotValid(v) => write!(
                f,
                "OPNSDASH_TUNNEL_LINK_LISTEN not valid: {v:?} (expected address:port, e.g. 0.0.0.0:8081)"
            ),
            Self::ListenNotValid(v) => {
                write!(
                    f,
                    "OPNSDASH_LISTEN not valid: {v:?} (expected address:port)"
                )
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Reads the configuration from a function that returns the environment variables,
    /// so tests do not touch the environment of the process.
    pub fn from_env(var: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let listen_text = var("OPNSDASH_LISTEN").unwrap_or_else(|| "127.0.0.1:8080".into());
        let listen = listen_text
            .parse()
            .map_err(|_| ConfigError::ListenNotValid(listen_text.clone()))?;
        let db = PathBuf::from(var("OPNSDASH_DB").unwrap_or_else(|| "opnsdash.db".into()));

        let plain_key = var("OPNSDASH_KEY").filter(|v| !v.trim().is_empty());
        let explicit_file = var("OPNSDASH_KEY_FILE").filter(|v| !v.trim().is_empty());
        let key = match (plain_key, explicit_file) {
            (Some(_), Some(_)) => return Err(ConfigError::BothKeys),
            (Some(text), None) => {
                MasterKey::from_base64(&text).map_err(|error| ConfigError::KeyNotValid {
                    origin: "OPNSDASH_KEY".into(),
                    error,
                })?
            }
            (None, file) => {
                let file = file.unwrap_or_else(|| DEFAULT_KEY_FILE.into());
                let text = match std::fs::read_to_string(&file) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(ConfigError::MissingKey { file });
                    }
                    Err(error) => return Err(ConfigError::UnreadableKey { file, error }),
                };
                MasterKey::from_base64(&text).map_err(|error| ConfigError::KeyNotValid {
                    origin: file.clone(),
                    error,
                })?
            }
        };
        let tunnel = match var("OPNSDASH_TUNNEL_LISTEN").filter(|v| !v.trim().is_empty()) {
            None => None,
            Some(a) => {
                let listen = a
                    .trim()
                    .parse()
                    .map_err(|_| ConfigError::TunnelListenNotValid(a.clone()))?;
                let endpoint = var("OPNSDASH_TUNNEL_ENDPOINT")
                    .map(|e| e.trim().to_owned())
                    .filter(|e| !e.is_empty())
                    .ok_or(ConfigError::TunnelWithoutEndpoint)?;
                if !valid_endpoint(&endpoint) {
                    return Err(ConfigError::TunnelEndpointNotValid(endpoint));
                }
                let network = var("OPNSDASH_TUNNEL_NETWORK")
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "10.254.0.0/16".into())
                    .trim()
                    .parse()
                    .map_err(ConfigError::TunnelNetworkNotValid)?;
                let link = var("OPNSDASH_TUNNEL_LINK")
                    .map(|l| l.trim().trim_end_matches('/').to_owned())
                    .filter(|l| !l.is_empty())
                    .ok_or(ConfigError::TunnelWithoutLink)?;
                if !valid_link(&link) {
                    return Err(ConfigError::TunnelLinkNotValid(link));
                }
                let link_listen_text = var("OPNSDASH_TUNNEL_LINK_LISTEN")
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| "127.0.0.1:8081".into());
                let link_listen = link_listen_text
                    .trim()
                    .parse()
                    .map_err(|_| ConfigError::TunnelLinkListenNotValid(link_listen_text.clone()))?;
                Some(ConfigTunnel {
                    listen,
                    endpoint,
                    network,
                    link,
                    link_listen,
                    credentials_timeout: CREDENTIALS_TIMEOUT,
                })
            }
        };
        Ok(Self {
            listen,
            db,
            key,
            tunnel,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn without_a_key_refuses_with_a_clear_message() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("missing");
        let e =
            Config::from_env(env(&[("OPNSDASH_KEY_FILE", file.to_str().unwrap())])).unwrap_err();
        assert!(matches!(e, ConfigError::MissingKey { .. }));
        assert!(e.to_string().contains("the service does not start"));
    }

    #[test]
    fn reads_the_key_from_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        let k = MasterKey::generate();
        std::fs::write(&file, format!("{}\n", k.to_base64())).unwrap();
        let c = Config::from_env(env(&[("OPNSDASH_KEY_FILE", file.to_str().unwrap())])).unwrap();
        assert_eq!(c.key.bytes(), k.bytes());
        assert_eq!(c.listen.to_string(), "127.0.0.1:8080");
    }

    #[test]
    fn reads_the_key_from_a_variable() {
        let k = MasterKey::generate();
        let c = Config::from_env(env(&[("OPNSDASH_KEY", &k.to_base64())])).unwrap();
        assert_eq!(c.key.bytes(), k.bytes());
    }

    #[test]
    fn refuses_both_keys() {
        let k = MasterKey::generate().to_base64();
        let e = Config::from_env(env(&[("OPNSDASH_KEY", &k), ("OPNSDASH_KEY_FILE", "/x")]))
            .unwrap_err();
        assert!(matches!(e, ConfigError::BothKeys));
    }

    #[test]
    fn refuses_a_key_that_is_not_valid() {
        let e = Config::from_env(env(&[("OPNSDASH_KEY", "short")])).unwrap_err();
        assert!(matches!(e, ConfigError::KeyNotValid { .. }));
    }

    #[test]
    fn tunnel_settings() {
        let k = MasterKey::generate().to_base64();
        let c = Config::from_env(env(&[("OPNSDASH_KEY", &k)])).unwrap();
        assert!(c.tunnel.is_none(), "off by default");
        let c = Config::from_env(env(&[
            ("OPNSDASH_KEY", &k),
            ("OPNSDASH_TUNNEL_LISTEN", "0.0.0.0:51820"),
            ("OPNSDASH_TUNNEL_ENDPOINT", "dash.example.com:51820"),
            ("OPNSDASH_TUNNEL_LINK", "https://dash.example.com/"),
        ]))
        .unwrap();
        let t = c.tunnel.unwrap();
        assert_eq!(t.network.to_string(), "10.254.0.0/16");
        assert_eq!(t.endpoint, "dash.example.com:51820");
        assert_eq!(t.link, "https://dash.example.com", "no trailing slash");
        assert_eq!(t.link_listen.to_string(), "127.0.0.1:8081");
        let e = Config::from_env(env(&[
            ("OPNSDASH_KEY", &k),
            ("OPNSDASH_TUNNEL_LISTEN", "0.0.0.0:51820"),
            ("OPNSDASH_TUNNEL_ENDPOINT", "dash.example.com:51820"),
        ]))
        .unwrap_err();
        assert!(matches!(e, ConfigError::TunnelWithoutLink));
        for bad in [
            "http://dash.example.com",
            "dash.example.com",
            "https://dash.example.com/path",
            "https://dash.example.com:0",
            "https://dash.example.com:99999",
            "https://x;reboot",
            "https://a b",
            "https://-a",
            "https://$(id)",
        ] {
            let e = Config::from_env(env(&[
                ("OPNSDASH_KEY", &k),
                ("OPNSDASH_TUNNEL_LISTEN", "0.0.0.0:51820"),
                ("OPNSDASH_TUNNEL_ENDPOINT", "dash.example.com:51820"),
                ("OPNSDASH_TUNNEL_LINK", bad),
            ]))
            .unwrap_err();
            assert!(matches!(e, ConfigError::TunnelLinkNotValid(_)), "{bad}");
        }
        assert!(valid_link("https://dash.example.com:8443"));
        let e = Config::from_env(env(&[
            ("OPNSDASH_KEY", &k),
            ("OPNSDASH_TUNNEL_LISTEN", "0.0.0.0:51820"),
        ]))
        .unwrap_err();
        assert!(matches!(e, ConfigError::TunnelWithoutEndpoint));
        assert!(!e.to_string().contains("  "), "{e}");
        for bad in [
            "dash.example.com",
            "x;reboot:51820",
            "-a:1",
            "h:0",
            "h:65536",
            "h:12a",
        ] {
            let e = Config::from_env(env(&[
                ("OPNSDASH_KEY", &k),
                ("OPNSDASH_TUNNEL_LISTEN", "0.0.0.0:51820"),
                ("OPNSDASH_TUNNEL_ENDPOINT", bad),
                ("OPNSDASH_TUNNEL_LINK", "https://dash.example.com"),
            ]))
            .unwrap_err();
            assert!(matches!(e, ConfigError::TunnelEndpointNotValid(_)), "{bad}");
            assert!(!e.to_string().contains("  "), "{e}");
        }
        let e = Config::from_env(env(&[
            ("OPNSDASH_KEY", &k),
            ("OPNSDASH_TUNNEL_LISTEN", "0.0.0.0:51820"),
            ("OPNSDASH_TUNNEL_ENDPOINT", "1.2.3.4:51820"),
            ("OPNSDASH_TUNNEL_LINK", "https://1.2.3.4"),
            ("OPNSDASH_TUNNEL_NETWORK", "10.254.0.1/16"),
        ]))
        .unwrap_err();
        assert!(matches!(e, ConfigError::TunnelNetworkNotValid(_)));
    }

    #[test]
    fn refuses_a_listen_address_that_is_not_valid() {
        let k = MasterKey::generate().to_base64();
        let e = Config::from_env(env(&[
            ("OPNSDASH_KEY", &k),
            ("OPNSDASH_LISTEN", "port-8080"),
        ]))
        .unwrap_err();
        assert!(matches!(e, ConfigError::ListenNotValid(_)));
    }
}
