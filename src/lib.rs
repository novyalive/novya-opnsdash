//! opnsdash: read-only dashboard for a fleet of OPNsense firewalls.

pub mod access;
pub mod api_access;
pub mod api_firewall;
pub mod api_link;
pub mod api_sites;
pub mod api_thresholds;
pub mod api_tunnel;
pub mod api_users;
pub mod audit;
pub mod cipher;
pub mod clock;
pub mod config;
pub mod db;
pub mod devices;
pub mod events;
pub mod firewall;
pub mod firmware;
pub mod gateway;
pub mod health;
pub mod key;
pub mod link;
pub mod maintenance;
pub mod measurements;
pub mod opnsense;
pub mod overview;
pub mod poller;
pub mod published_names;
pub mod search;
pub mod sites;
pub mod thresholds;
pub mod totp;
pub mod traffic;
pub mod transport;
pub mod tunnel;
pub mod web;

/// Version of the binary, shown in the interface.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
