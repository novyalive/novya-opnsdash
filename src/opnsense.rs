//! Client for an OPNsense firewall (ADR 0001).
//!
//! - **GET only**, to a **closed list** of URLs (`Url`): there is no way to build another method
//!   or another path. The list matches the patterns of `acl/ACL.xml`.
//! - **Certificate fingerprint** (TOFU): the SHA-256 of the firewall's certificate is compared
//!   with the approved fingerprint. If it differs the connection stops during the handshake,
//!   before any credential is sent. The handshake signatures are verified anyway: whoever
//!   presents the certificate must hold its private key.
//! - **Tolerant deserialization**: OPNsense sometimes sends numbers as strings and omits
//!   fields; values are read with the functions of `values`.

use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Timeout per request.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// The URLs the dashboard can call: all and only the patterns of `acl/ACL.xml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Url {
    // Opnsdash: read-only polling
    FirmwareStatus,
    FirmwareRunning,
    GatewayStatus,
    TrafficInterfaces,
    StatisticsInterfaces,
    SystemInfo,
    SystemResources,
    SystemTime,
    SystemDisks,
    SystemTemperatures,
    CpuStream,
    // Opnsdash: read-only connected devices
    Arp,
    Ndp,
    Hostwatch,
    KeaLease4,
    KeaLease6,
    DnsmasqLease,
    IscLease4,
    IscLease6,
    KeaReservations4,
    KeaReservations6,
    DnsmasqHost,
    // Opnsdash: read-only HAProxy (the response contains secrets: see `Client::published_names`)
    HaproxyConfig,
}

/// The three privileges of `acl/ACL.xml` (ADR 0001 and 0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    Polling,
    Devices,
    Haproxy,
}

/// A firewall may be compromised: its responses are capped, so that it cannot exhaust the
/// dashboard's memory, fill the database or stop the polling of the others.
pub const BODY_MAX: usize = 8 * 1024 * 1024;
const TEXT_MAX: usize = 512;

/// Cuts oversized lists and strings, at every level; tells whether it dropped any entries.
fn trim(v: &mut Value, rows: usize) -> bool {
    let mut removed = false;
    match v {
        Value::Array(a) => {
            removed = a.len() > rows;
            a.truncate(rows);
            for x in a {
                removed |= trim(x, rows);
            }
        }
        Value::Object(m) => {
            // The fields of an object are not rows: the low cap applies only to lists.
            let fields = rows.max(1_000);
            if m.len() > fields || m.keys().any(|k| k.len() > TEXT_MAX) {
                *m = std::mem::take(m)
                    .into_iter()
                    .filter(|(k, _)| k.len() <= TEXT_MAX)
                    .take(fields)
                    .collect();
                removed = true;
            }
            for x in m.values_mut() {
                removed |= trim(x, rows);
            }
        }
        Value::String(s) if s.len() > TEXT_MAX => s.truncate(s.floor_char_boundary(TEXT_MAX)),
        _ => {}
    }
    removed
}

impl Url {
    /// How many entries are accepted in each list of the response.
    fn max_rows(self) -> usize {
        match self {
            Url::GatewayStatus => 128,
            // One sensor per core, one disk per ZFS dataset.
            Url::SystemDisks | Url::SystemTemperatures => 256,
            Url::FirmwareStatus => 5_000,
            u if u.privilege() == Privilege::Devices => 20_000,
            _ => 2_000,
        }
    }

    pub const ALL: [Url; 23] = [
        Url::FirmwareStatus,
        Url::FirmwareRunning,
        Url::GatewayStatus,
        Url::TrafficInterfaces,
        Url::StatisticsInterfaces,
        Url::SystemInfo,
        Url::SystemResources,
        Url::SystemTime,
        Url::SystemDisks,
        Url::SystemTemperatures,
        Url::CpuStream,
        Url::Arp,
        Url::Ndp,
        Url::Hostwatch,
        Url::KeaLease4,
        Url::KeaLease6,
        Url::DnsmasqLease,
        Url::IscLease4,
        Url::IscLease6,
        Url::KeaReservations4,
        Url::KeaReservations6,
        Url::DnsmasqHost,
        Url::HaproxyConfig,
    ];

    /// The privilege of `acl/ACL.xml` that grants it.
    pub fn privilege(self) -> Privilege {
        match self {
            Url::FirmwareStatus
            | Url::FirmwareRunning
            | Url::GatewayStatus
            | Url::TrafficInterfaces
            | Url::StatisticsInterfaces
            | Url::SystemInfo
            | Url::SystemResources
            | Url::SystemTime
            | Url::SystemDisks
            | Url::SystemTemperatures
            | Url::CpuStream => Privilege::Polling,
            Url::Arp
            | Url::Ndp
            | Url::Hostwatch
            | Url::KeaLease4
            | Url::KeaLease6
            | Url::DnsmasqLease
            | Url::IscLease4
            | Url::IscLease6
            | Url::KeaReservations4
            | Url::KeaReservations6
            | Url::DnsmasqHost => Privilege::Devices,
            Url::HaproxyConfig => Privilege::Haproxy,
        }
    }

    /// Exact path: no trailing slash and no query string (the ACL patterns are exact).
    pub fn path(self) -> &'static str {
        match self {
            Url::FirmwareStatus => "api/core/firmware/status",
            Url::FirmwareRunning => "api/core/firmware/running",
            Url::GatewayStatus => "api/routes/gateway/status",
            Url::TrafficInterfaces => "api/diagnostics/traffic/interface",
            Url::StatisticsInterfaces => "api/diagnostics/interface/get_interface_statistics",
            Url::SystemInfo => "api/diagnostics/system/system_information",
            Url::SystemResources => "api/diagnostics/system/system_resources",
            Url::SystemTime => "api/diagnostics/system/system_time",
            Url::SystemDisks => "api/diagnostics/system/system_disk",
            Url::SystemTemperatures => "api/diagnostics/system/system_temperature",
            Url::CpuStream => "api/diagnostics/cpu_usage/stream",
            Url::Arp => "api/diagnostics/interface/get_arp",
            Url::Ndp => "api/diagnostics/interface/get_ndp",
            Url::Hostwatch => "api/hostdiscovery/service/search",
            Url::KeaLease4 => "api/kea/leases4/search",
            Url::KeaLease6 => "api/kea/leases6/search",
            Url::DnsmasqLease => "api/dnsmasq/leases/search",
            Url::IscLease4 => "api/dhcpv4/leases/search_lease",
            Url::IscLease6 => "api/dhcpv6/leases/search_lease",
            Url::KeaReservations4 => "api/kea/dhcpv4/search_reservation",
            Url::KeaReservations6 => "api/kea/dhcpv6/search_reservation",
            Url::DnsmasqHost => "api/dnsmasq/settings/search_host",
            Url::HaproxyConfig => "api/haproxy/export/config",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// 401: wrong API key or secret, or disabled user.
    NotAuthorized,
    /// 403: the privilege for this URL is missing, or the dashboard is outside the group's Source
    /// Networks (OPNsense answers 403, not 401, to an IP that is not allowed).
    Forbidden,
    /// 404: the URL does not exist in this version (e.g. Hostwatch before 25.7.11).
    NotFound,
    Timeout,
    /// TLS error other than the fingerprint (handshake, protocol).
    Tls(String),
    /// The certificate is not the approved one: no credentials were sent.
    ChangedFingerprint {
        seen: String,
    },
    /// The firewall does not answer (connection refused, network).
    Network(String),
    /// Unexpected HTTP response (5xx, other codes).
    Http(u16),
    /// The body is not the expected JSON.
    Format(String),
    /// Firewall address not valid.
    Address(String),
}

impl Error {
    /// Counts as a failed poll: no answer, timeout, 401 or 5xx. A 403 does not.
    pub fn is_failure(&self) -> bool {
        !matches!(self, Error::Forbidden | Error::NotFound)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotAuthorized => {
                write!(f, "401: API key or secret not valid, or user disabled")
            }
            Error::Forbidden => write!(
                f,
                "403: the privilege is missing, or the dashboard is outside the group's Source Networks"
            ),
            Error::NotFound => write!(f, "404: URL not present in this version"),
            Error::Timeout => write!(f, "no response within {} s", TIMEOUT.as_secs()),
            Error::Tls(e) => write!(f, "TLS error: {e}"),
            Error::ChangedFingerprint { seen } => {
                write!(f, "certificate fingerprint changed (seen: {seen})")
            }
            Error::Network(e) => write!(f, "the firewall does not answer: {e}"),
            Error::Http(c) => write!(f, "HTTP response {c}"),
            Error::Format(e) => write!(f, "response not valid: {e}"),
            Error::Address(e) => write!(f, "address not valid: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// SHA-256 of the certificate in uppercase hex separated by ":", as OPNsense shows it.
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Minimal DER reading of an X.509 certificate: only the end of its validity (`notAfter`).
pub mod certificate {
    /// (tag, content, rest).
    fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, b) = b.split_first()?;
        let (&l, b) = b.split_first()?;
        let (len, b) = if l < 0x80 {
            (l as usize, b)
        } else {
            let n = (l & 0x7f) as usize;
            if n == 0 || n > 4 || b.len() < n {
                return None;
            }
            let len = b[..n].iter().fold(0usize, |a, x| (a << 8) | *x as usize);
            (len, &b[n..])
        };
        (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
    }

    fn number(s: &[u8]) -> Option<i64> {
        if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(s).ok()?.parse().ok()
    }

    /// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`), always UTC in DER.
    fn time(tag: u8, s: &[u8]) -> Option<i64> {
        let (year, s) = match tag {
            0x17 => {
                let yy = number(s.get(..2)?)?;
                (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..)?)
            }
            0x18 => (number(s.get(..4)?)?, s.get(4..)?),
            _ => return None,
        };
        if s.len() != 11 || s[10] != b'Z' {
            return None;
        }
        let c = |i: usize| number(&s[i..i + 2]);
        let (month, day, hour, minute, second) = (c(0)?, c(2)?, c(4)?, c(6)?, c(8)?);
        if !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return None;
        }
        Some(crate::clock::epoch(year, month, day, hour, minute, second))
    }

    /// End of validity in Unix seconds.
    pub fn expiry(der: &[u8]) -> Option<i64> {
        let (0x30, cert, _) = tlv(der)? else {
            return None;
        };
        let (0x30, tbs, _) = tlv(cert)? else {
            return None;
        };
        let mut r = tbs;
        if r.first() == Some(&0xA0) {
            r = tlv(r)?.2; // version
        }
        let (0x02, _, r) = tlv(r)? else { return None }; // serial number
        let (0x30, _, r) = tlv(r)? else { return None }; // signature algorithm
        let (0x30, _, r) = tlv(r)? else { return None }; // issuer
        let (0x30, validity, _) = tlv(r)? else {
            return None;
        };
        let (_, _, after) = tlv(validity)?; // notBefore
        let (tag, end, _) = tlv(after)?;
        time(tag, end)
    }
}

/// Certificate read with a bare TLS handshake: no HTTP request, no credentials.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Certificate {
    pub url: String,
    pub fingerprint: String,
    pub expiry: Option<i64>,
}

/// Reads the certificate's fingerprint and expiry before the user approves it: the API key is
/// sent only afterwards, with the fingerprint pinned.
pub async fn read_certificate(url: &str, timeout: Duration) -> Result<Certificate, Error> {
    use std::net::ToSocketAddrs;
    let url = normalize_url(url)?;
    let u = reqwest::Url::parse(&url).map_err(|e| Error::Address(e.to_string()))?;
    let host = u
        .host_str()
        .ok_or_else(|| Error::Address("the host is missing".into()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = u.port().unwrap_or(443);
    tokio::task::spawn_blocking(move || {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let seen = Arc::new(Mutex::new(None));
        let expiry = Arc::new(Mutex::new(None));
        let verify = VerifyFingerprint {
            expected: None,
            seen: seen.clone(),
            expiry: expiry.clone(),
            provider: provider.clone(),
        };
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verify))
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| Error::Address(e.to_string()))?;
        let address = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| Error::Network(e.to_string()))?
            .next()
            .ok_or_else(|| Error::Network("address not resolved".into()))?;
        let mut sock = std::net::TcpStream::connect_timeout(&address, timeout).map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                Error::Timeout
            } else {
                Error::Network(e.to_string())
            }
        })?;
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
        let mut conn = rustls::ClientConnection::new(Arc::new(tls), name)
            .map_err(|e| Error::Tls(e.to_string()))?;
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut sock) {
                // The verifier has already recorded the certificate: that is enough.
                if seen.lock().expect("fingerprint mutex").is_some() {
                    break;
                }
                return Err(match e.kind() {
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => Error::Timeout,
                    _ => Error::Tls(e.to_string()),
                });
            }
        }
        conn.send_close_notify();
        let _ = conn.complete_io(&mut sock);
        let fingerprint = seen
            .lock()
            .expect("fingerprint mutex")
            .clone()
            .ok_or_else(|| Error::Tls("no certificate presented".into()))?;
        let expiry = *expiry.lock().expect("expiry mutex");
        Ok(Certificate {
            url,
            fingerprint,
            expiry,
        })
    })
    .await
    .map_err(|e| Error::Network(e.to_string()))?
}

/// Normalizes an address to `https://host[:port]`, without a path.
pub fn normalize_url(text: &str) -> Result<String, Error> {
    let t = text.trim().trim_end_matches('/');
    let t = t.strip_prefix("https://").unwrap_or(t);
    if t.contains("://") {
        return Err(Error::Address("https only".into()));
    }
    if t.is_empty() || t.contains('/') || t.contains('?') || t.contains('#') || t.contains('@') {
        return Err(Error::Address(
            "enter only the address, e.g. 10.0.0.1 or fw.example.com:8443".into(),
        ));
    }
    let url = format!("https://{t}");
    reqwest::Url::parse(&url).map_err(|e| Error::Address(e.to_string()))?;
    Ok(url)
}

#[derive(Debug)]
struct VerifyFingerprint {
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
    expiry: Arc<Mutex<Option<i64>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for VerifyFingerprint {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The fingerprint is compared, not the name: the default OPNsense certificate has only
        // DNS SANs, and the dashboard reaches the firewall by IP.
        let seen = fingerprint(end_entity.as_ref());
        *self.seen.lock().expect("fingerprint mutex") = Some(seen.clone());
        *self.expiry.lock().expect("expiry mutex") =
            crate::opnsense::certificate::expiry(end_entity.as_ref());
        match &self.expected {
            Some(a) if *a != seen => Err(rustls::Error::General("fingerprint changed".into())),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct Client {
    http: reqwest::Client,
    base: String,
    authorization: String,
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
    expiry: Arc<Mutex<Option<i64>>>,
}

impl Client {
    /// `approved_fingerprint` = `None` only at the first contact of the registration (TOFU).
    pub fn new(
        url: &str,
        api_key: &str,
        api_secret: &str,
        approved_fingerprint: Option<String>,
        timeout: Duration,
    ) -> Result<Self, Error> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let base = normalize_url(url)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let seen = Arc::new(Mutex::new(None));
        let expiry = Arc::new(Mutex::new(None));
        let verify = VerifyFingerprint {
            expected: approved_fingerprint.clone(),
            seen: seen.clone(),
            expiry: expiry.clone(),
            provider: provider.clone(),
        };
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verify))
            .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(timeout)
            .connect_timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| Error::Tls(e.to_string()))?;
        Ok(Self {
            http,
            base,
            authorization: format!(
                "Basic {}",
                STANDARD.encode(format!("{api_key}:{api_secret}"))
            ),
            expected: approved_fingerprint,
            seen,
            expiry,
        })
    }

    /// End of validity of the certificate seen in the last connection (Unix seconds).
    pub fn certificate_expiry(&self) -> Option<i64> {
        *self.expiry.lock().expect("expiry mutex")
    }

    /// Certificate fingerprint seen in the last connection.
    pub fn seen_fingerprint(&self) -> Option<String> {
        self.seen.lock().expect("fingerprint mutex").clone()
    }

    fn classify(&self, e: reqwest::Error) -> Error {
        if let (Some(expected), Some(seen)) = (&self.expected, self.seen_fingerprint())
            && *expected != seen
        {
            return Error::ChangedFingerprint { seen };
        }
        if e.is_timeout() {
            return Error::Timeout;
        }
        let mut chain = Vec::new();
        let mut s: Option<&dyn std::error::Error> = Some(&e);
        while let Some(x) = s {
            chain.push(x.to_string());
            // rustls often arrives inside an io::Error, which does not expose it as source().
            let nested_tls = x
                .downcast_ref::<std::io::Error>()
                .and_then(|io| io.get_ref())
                .is_some_and(|i| i.is::<rustls::Error>());
            if x.is::<rustls::Error>() || nested_tls {
                return Error::Tls(x.to_string());
            }
            s = x.source();
        }
        let text = chain.join(": ");
        // rustls messages that arrive only as text (hyper-util wraps them opaquely).
        let lowercase = text.to_lowercase();
        if [
            "tls",
            "certificate",
            "corrupt message",
            "handshake",
            "alert",
            "invalidcontenttype",
        ]
        .iter()
        .any(|m| lowercase.contains(m))
        {
            Error::Tls(text)
        } else {
            Error::Network(text)
        }
    }

    /// The only way to make a request: GET to a URL of the closed list.
    async fn request(&self, url: Url) -> Result<reqwest::Response, Error> {
        let r = self
            .http
            .get(format!("{}/{}", self.base, url.path()))
            .header(reqwest::header::AUTHORIZATION, &self.authorization)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| self.classify(e))?;
        match r.status().as_u16() {
            200..=299 => Ok(r),
            401 => Err(Error::NotAuthorized),
            403 => Err(Error::Forbidden),
            404 => Err(Error::NotFound),
            c => Err(Error::Http(c)),
        }
    }

    /// Not for the HAProxy configuration, which contains secrets: see `published_names`.
    pub async fn json(&self, url: Url) -> Result<Value, Error> {
        if url.privilege() == Privilege::Haproxy {
            return Err(Error::Format("confidential response: ADR 0006".into()));
        }
        self.read(url).await
    }

    async fn read(&self, url: Url) -> Result<Value, Error> {
        let mut r = self.request(url).await?;
        let mut body = Vec::new();
        while let Some(chunk) = r.chunk().await.map_err(|e| self.classify(e))? {
            if body.len() + chunk.len() > BODY_MAX {
                return Err(Error::Format(format!(
                    "response over {} MB",
                    BODY_MAX / 1024 / 1024
                )));
            }
            body.extend_from_slice(&chunk);
        }
        let mut v = serde_json::from_slice(&body).map_err(|e| Error::Format(e.to_string()))?;
        // The HAProxy configuration is one long string: `published_names` has its own caps.
        if url.privilege() != Privilege::Haproxy && trim(&mut v, url.max_rows()) {
            tracing::warn!(url = url.path(), "oversized response: cut");
        }
        Ok(v)
    }

    /// Version and name from the firewall (`system_information`, polling privilege).
    pub async fn info(&self) -> Result<Info, Error> {
        Info::from_json(&self.json(Url::SystemInfo).await?)
    }

    /// Memory used, in percent (`system_resources`).
    pub async fn memory(&self) -> Result<Option<f64>, Error> {
        Ok(resources::memory(&self.json(Url::SystemResources).await?))
    }

    /// Disk usage per mount point (`system_disk`).
    pub async fn disks(&self) -> Result<Vec<(String, f64)>, Error> {
        Ok(resources::disks(&self.json(Url::SystemDisks).await?))
    }

    /// Temperatures per sensor (`system_temperature`); empty if the system has none.
    pub async fn temperatures(&self) -> Result<Vec<(String, f64)>, Error> {
        Ok(resources::temperatures(
            &self.json(Url::SystemTemperatures).await?,
        ))
    }

    /// CPU usage in percent from `cpu_usage/stream`: the stream never ends; two events are read,
    /// the first is discarded (average since boot) and the connection is closed.
    pub async fn cpu(&self) -> Result<f64, Error> {
        let mut r = self.request(Url::CpuStream).await?;
        let mut text = String::new();
        loop {
            let chunk = r.chunk().await.map_err(|e| self.classify(e))?;
            let Some(chunk) = chunk else {
                return Err(Error::Format(
                    "the CPU stream closed before the second event".into(),
                ));
            };
            text.push_str(&String::from_utf8_lossy(&chunk));
            if let Some(v) = resources::cpu_since_second_event(&text) {
                return v;
            }
            if text.len() > 64 * 1024 {
                return Err(Error::Format("unexpected CPU stream".into()));
            }
        }
    }

    /// Update status from the firewall's cache (`GET core/firmware/status`: never POST, which
    /// would start a check).
    pub async fn firmware(&self) -> Result<crate::firmware::Firmware, Error> {
        Ok(crate::firmware::from_status(
            &self.json(Url::FirmwareStatus).await?,
        ))
    }

    /// Device presence: ARP, NDP and Hostwatch in parallel. A 403 on ARP means the Devices
    /// privilege is missing; Hostwatch may not exist (404 on 25.7).
    pub async fn devices(&self) -> Result<crate::devices::Presences, Error> {
        use crate::devices as d;
        // Leases and reservations of the three DHCP servers: those not in use give empty rows, ISC
        // may not exist (26.1+ without the plugin). An error there only means fewer details.
        let (arp, ndp, hw, k4, k6, dm, i4, i6, r4, r6, hosts) = tokio::join!(
            self.json(Url::Arp),
            self.json(Url::Ndp),
            self.json(Url::Hostwatch),
            self.json(Url::KeaLease4),
            self.json(Url::KeaLease6),
            self.json(Url::DnsmasqLease),
            self.json(Url::IscLease4),
            self.json(Url::IscLease6),
            self.json(Url::KeaReservations4),
            self.json(Url::KeaReservations6),
            self.json(Url::DnsmasqHost)
        );
        let arp = d::from_arp(&arp?);
        let ndp = ndp.map(|v| d::from_ndp(&v)).unwrap_or_default();
        let hw = hw.ok().and_then(|v| d::from_hostwatch(&v));
        let mut lease = Vec::new();
        for v in [k4, k6, dm].into_iter().flatten() {
            lease.extend(d::from_lease_kea_dnsmasq(&v));
        }
        for v in [i4, i6].into_iter().flatten() {
            lease.extend(d::from_lease_isc(&v));
        }
        let mut reservations = Vec::new();
        for v in [r4, r6].into_iter().flatten() {
            reservations.extend(d::from_reservations_kea(&v));
        }
        if let Ok(v) = hosts {
            reservations.extend(d::from_host_dnsmasq(&v));
        }
        Ok(d::presences(&arp, &ndp, hw.as_ref(), &lease, &reservations))
    }

    /// Names published by the firewall's HAProxy (ADR 0006). The configuration text contains
    /// secrets: it never leaves this function, not even in an error. A 403 means the privilege
    /// is missing, a 404 that the os-haproxy plugin is not installed.
    pub async fn published_names(&self) -> Result<crate::published_names::Extracted, Error> {
        let not_valid = || Error::Format("HAProxy configuration not readable".into());
        let v = match self.read(Url::HaproxyConfig).await {
            Err(Error::Format(_)) => return Err(not_valid()),
            r => r?,
        };
        let text = v
            .get("response")
            .and_then(Value::as_str)
            .ok_or_else(not_valid)?;
        Ok(crate::published_names::extract(text))
    }

    /// Gateway status from dpinger (`routes/gateway/status`).
    pub async fn gateway(&self) -> Result<Vec<crate::gateway::Gateway>, Error> {
        crate::gateway::from_json(&self.json(Url::GatewayStatus).await?)
    }

    /// Cumulative traffic counters per interface (`diagnostics/traffic/interface`).
    pub async fn traffic(&self) -> Result<Traffic, Error> {
        resources::traffic(&self.json(Url::TrafficInterfaces).await?)
    }

    /// Does the dedicated privilege "Opnsdash: read-only polling" answer? No standard privilege
    /// covers `core/firmware/running` (neither "Lobby: Dashboard" nor "Reporting: Traffic"), so a
    /// 403 here with `system_information` at 200 means Limited access.
    pub async fn dedicated_privilege(&self) -> Result<bool, Error> {
        match self.json(Url::FirmwareRunning).await {
            Ok(_) => Ok(true),
            Err(Error::Forbidden) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// Counters of an interface at one instant: bytes since attach or since the last reset.
#[derive(Debug, Clone, PartialEq)]
pub struct CounterInterface {
    /// OPNsense key (`lan`, `wan`, `opt1`): stable even if the description changes.
    pub key: String,
    /// Description shown in the GUI (`LAN`, `WAN`, ...).
    pub name: String,
    pub received: u64,
    pub transmitted: u64,
    /// `uptime at attach or stat reset`: if it changes, the counters have restarted.
    pub era: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Traffic {
    /// The firewall's `time` (epoch with microseconds): intervals are measured with this.
    pub now: f64,
    pub interfaces: Vec<CounterInterface>,
}

/// Reads resources from OPNsense responses (tolerant, see `values`).
pub mod resources {
    use super::{Error, values};
    use serde_json::Value;

    pub fn memory(v: &Value) -> Option<f64> {
        let m = v.get("memory")?;
        let total = values::float(m, "total")?;
        let used = values::float(m, "used")?;
        (total > 0.0).then(|| (used / total * 100.0).clamp(0.0, 100.0))
    }

    pub fn disks(v: &Value) -> Vec<(String, f64)> {
        v.get("devices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|d| {
                let mount = values::text(d, "mountpoint")?;
                let pct = values::float(d, "used_pct")?;
                Some((mount, pct))
            })
            .collect()
    }

    /// `[{"device": "dev.cpu.0.temperature", "temperature": "45.0", ...}]` (also accepted with
    /// `device_seq` or `type_translated` missing).
    pub fn temperatures(v: &Value) -> Vec<(String, f64)> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| {
                let name = values::text(t, "device").or_else(|| values::text(t, "type"))?;
                let degrees = values::float(t, "temperature")?;
                Some((name, degrees))
            })
            .collect()
    }

    /// `{"interfaces": {"lan": {"bytes received": "264824", ...}}, "time": 1794753096.67}`.
    /// Counters arrive as strings, but numbers are accepted too. An interface without readable
    /// counters is skipped.
    pub fn traffic(v: &Value) -> Result<super::Traffic, Error> {
        let now =
            values::float(v, "time").ok_or_else(|| Error::Format("traffic without time".into()))?;
        let interfaces = v
            .get("interfaces")
            .and_then(Value::as_object)
            .ok_or_else(|| Error::Format("traffic without interfaces".into()))?
            .iter()
            .filter_map(|(key, i)| {
                Some(super::CounterInterface {
                    key: key.clone(),
                    name: values::text(i, "name").unwrap_or_else(|| key.clone()),
                    received: values::natural(i, "bytes received")?,
                    transmitted: values::natural(i, "bytes transmitted")?,
                    era: values::text(i, "uptime at attach or stat reset"),
                })
            })
            .collect();
        Ok(super::Traffic { now, interfaces })
    }

    /// From the stream's text: the `total` value of the second event, if it has already arrived.
    pub fn cpu_since_second_event(text: &str) -> Option<Result<f64, Error>> {
        // An SSE event ends with an empty line: only blocks already closed count.
        let text = text.replace("\r\n", "\n");
        let mut blocks: Vec<&str> = text.split("\n\n").collect();
        blocks.pop(); // the last piece may be an event that has not fully arrived
        let data: Vec<&str> = blocks
            .iter()
            .filter_map(|b| {
                b.lines()
                    .find_map(|l| l.strip_prefix("data:"))
                    .map(str::trim)
            })
            .collect();
        let second = data.get(1)?;
        let v: Value = match serde_json::from_str(second) {
            Ok(v) => v,
            Err(e) => return Some(Err(Error::Format(format!("CPU event: {e}")))),
        };
        Some(
            values::float(&v, "total")
                .map(|t| t.clamp(0.0, 100.0))
                .ok_or_else(|| Error::Format("CPU event without total".into())),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub name: Option<String>,
    /// E.g. "25.7.11_9".
    pub version: String,
    /// The `updates` string: a rough hint about updates.
    pub updates: Option<String>,
}

impl Info {
    pub fn from_json(v: &Value) -> Result<Self, Error> {
        // "versions": ["OPNsense 25.7.11_9-amd64", "FreeBSD 14.3-RELEASE-p1", ...]
        let version = v
            .get("versions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .find_map(|s| s.strip_prefix("OPNsense "))
            .map(|s| s.split('-').next().unwrap_or(s).trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Format("OPNsense version missing".into()))?;
        Ok(Self {
            name: values::text(v, "name"),
            version,
            updates: values::text(v, "updates"),
        })
    }
}

/// Tolerant reading of OPNsense JSON values: string or number, missing field.
pub mod values {
    use serde_json::Value;

    pub fn text(v: &Value, field: &str) -> Option<String> {
        match v.get(field)? {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    pub fn integer(v: &Value, field: &str) -> Option<i64> {
        match v.get(field)? {
            Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
            Value::String(s) => s.trim().parse::<i64>().ok().or_else(|| {
                s.trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
                    .map(|f| f as i64)
            }),
            Value::Bool(b) => Some(i64::from(*b)),
            _ => None,
        }
    }

    /// Unsigned 64-bit counter: string of digits or JSON number.
    pub fn natural(v: &Value, field: &str) -> Option<u64> {
        match v.get(field)? {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn float(v: &Value, field: &str) -> Option<f64> {
        match v.get(field)? {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
            _ => None,
        }
    }

    /// "1"/"0", 1/0, true/false.
    pub fn boolean(v: &Value, field: &str) -> Option<bool> {
        match v.get(field)? {
            Value::Bool(b) => Some(*b),
            _ => integer(v, field).map(|n| n != 0),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn oversized_responses_are_cut() {
        let mut v = serde_json::json!({
            "rows": vec!["é".repeat(400); 100],
            "x".repeat(600): 1,
            "name": "short"
        });
        assert!(trim(&mut v, 64));
        assert!(!trim(&mut v, 64), "already within limits");
        let rows = v["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 64);
        assert_eq!(rows[0].as_str().unwrap().len(), 512);
        assert_eq!(v.as_object().unwrap().len(), 2);
        assert_eq!(v["name"], "short");
    }

    use serde_json::json;

    #[test]
    fn the_url_list_matches_the_acl_file() {
        let acl = include_str!("../acl/ACL.xml");
        let pattern: Vec<&str> = acl
            .lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix("<pattern>")?
                    .strip_suffix("</pattern>")
            })
            .collect();
        let list: Vec<&str> = Url::ALL.iter().map(|u| u.path()).collect();
        assert_eq!(list, pattern);
        for p in list {
            assert!(
                !p.contains('*') && !p.ends_with('/') && !p.contains('?'),
                "{p}"
            );
        }
    }

    #[test]
    fn version_from_fixture() {
        for (file, expected) in [
            (
                include_str!(
                    "../tests/fixture/opnsense/25.7/diagnostics__system__system_information.json"
                ),
                "25.7",
            ),
            (
                include_str!(
                    "../tests/fixture/opnsense/25.7.11_9/diagnostics__system__system_information.json"
                ),
                "25.7.11_9",
            ),
        ] {
            let v: Value = serde_json::from_str(file).unwrap();
            assert_eq!(Info::from_json(&v).unwrap().version, expected);
        }
        assert!(Info::from_json(&json!({})).is_err());
        assert!(Info::from_json(&json!({"versions": "x"})).is_err());
    }

    #[test]
    fn values_are_read_tolerantly() {
        let v = json!({"a": "42", "b": 42, "c": "4.5", "d": null, "e": "1", "f": true, "g": "x"});
        assert_eq!(values::integer(&v, "a"), Some(42));
        assert_eq!(values::integer(&v, "b"), Some(42));
        assert_eq!(values::integer(&v, "c"), Some(4));
        assert_eq!(values::integer(&v, "d"), None);
        assert_eq!(values::integer(&v, "missing"), None);
        assert_eq!(values::integer(&v, "g"), None);
        assert_eq!(values::float(&v, "c"), Some(4.5));
        assert_eq!(values::text(&v, "b").as_deref(), Some("42"));
        assert_eq!(values::boolean(&v, "e"), Some(true));
        assert_eq!(values::boolean(&v, "f"), Some(true));
        // From real fixtures: total memory as a string, used memory as a number.
        let r: Value = serde_json::from_str(include_str!(
            "../tests/fixture/opnsense/25.7.11_9/diagnostics__system__system_resources.json"
        ))
        .unwrap();
        assert!(values::integer(&r["memory"], "total").unwrap() > 0);
        assert!(values::integer(&r["memory"], "used").unwrap() > 0);
    }

    #[test]
    fn addresses() {
        assert_eq!(normalize_url("10.0.0.1").unwrap(), "https://10.0.0.1");
        assert_eq!(
            normalize_url(" https://fw.example.com:8443/ ").unwrap(),
            "https://fw.example.com:8443"
        );
        for bad in ["http://10.0.0.1", "10.0.0.1/api", "", "a@b", "10.0.0.1?x"] {
            assert!(normalize_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_counts_as_a_failed_poll() {
        assert!(!Error::Forbidden.is_failure());
        assert!(!Error::NotFound.is_failure());
        for e in [
            Error::NotAuthorized,
            Error::Timeout,
            Error::Http(500),
            Error::Network("x".into()),
        ] {
            assert!(e.is_failure(), "{e}");
        }
    }
}

#[cfg(test)]
mod test_resources {
    use super::resources;
    use serde_json::{Value, json};

    fn fixture(version: &str, file: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/tests/fixture/opnsense/{version}/{file}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    #[test]
    fn memory_and_disks_from_fixture() {
        for v in ["25.7", "25.7.11_9", "26.1.2"] {
            let r: Value =
                serde_json::from_str(&fixture(v, "diagnostics__system__system_resources.json"))
                    .unwrap();
            let m = resources::memory(&r).unwrap();
            assert!((10.0..60.0).contains(&m), "{v}: {m}");
            let d: Value =
                serde_json::from_str(&fixture(v, "diagnostics__system__system_disk.json")).unwrap();
            let disks = resources::disks(&d);
            assert_eq!(disks.len(), 1, "{v}");
            assert_eq!(disks[0].0, "/");
        }
        assert_eq!(
            resources::memory(&json!({"memory": {"total": "0", "used": 1}})),
            None
        );
        assert_eq!(resources::memory(&json!({})), None);
    }

    #[test]
    fn expiry_from_certificate() {
        use rustls::pki_types::pem::PemObject;
        // Test certificate (openssl: notAfter=Dec 22 11:26:34 2036 GMT).
        let pem = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixture/tls/test-certificate.pem"),
        )
        .unwrap();
        let der = rustls::pki_types::CertificateDer::from_pem_slice(&pem).unwrap();
        assert_eq!(
            crate::opnsense::certificate::expiry(der.as_ref()),
            Some(2_113_557_994)
        );
        // UTCTime (before 2050) and GeneralizedTime (from 2050), generated with rcgen.
        for (year, expected) in [(2031, 1_930_348_800), (2051, 2_556_144_000)] {
            let mut p =
                rcgen::CertificateParams::new(vec!["OPNsense.internal".to_owned()]).unwrap();
            p.not_after = rcgen::date_time_ymd(
                year,
                if year == 2031 { 3 } else { 1 },
                if year == 2031 { 4 } else { 1 },
            );
            let k = rcgen::KeyPair::generate().unwrap();
            let c = p.self_signed(&k).unwrap();
            assert_eq!(
                crate::opnsense::certificate::expiry(c.der()),
                Some(expected),
                "{year}"
            );
        }
        assert_eq!(
            crate::opnsense::certificate::expiry(b"not a certificate"),
            None
        );
        assert_eq!(
            crate::opnsense::certificate::expiry(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]),
            None
        );
        assert_eq!(crate::opnsense::certificate::expiry(&[]), None);
    }

    #[test]
    fn traffic_from_fixture_and_with_numbers() {
        for v in ["25.7", "25.7.11_9", "26.1.2", "26.7.7"] {
            let t = resources::traffic(
                &serde_json::from_str(&fixture(v, "diagnostics__traffic__interface.json")).unwrap(),
            )
            .unwrap();
            assert!(t.now > 1.7e9, "{v}");
            let keys: Vec<_> = t.interfaces.iter().map(|i| i.key.as_str()).collect();
            assert_eq!(keys, ["lan", "wan"], "{v}");
            assert_eq!(t.interfaces[0].name, "LAN");
            assert!(
                t.interfaces
                    .iter()
                    .all(|i| i.received > 0 && i.era.is_some())
            );
        }
        let t = resources::traffic(&json!({
            "time": 100.5,
            "interfaces": {
                "opt1": {"bytes received": 18446744073709551615u64, "bytes transmitted": 7, "name": "VPN"},
                "route": {"bytes received": "-1", "bytes transmitted": "1"}
            }
        }))
        .unwrap();
        assert_eq!(
            t.interfaces,
            vec![crate::opnsense::CounterInterface {
                key: "opt1".into(),
                name: "VPN".into(),
                received: u64::MAX,
                transmitted: 7,
                era: None
            }]
        );
        assert!(resources::traffic(&json!({"interfaces": {}})).is_err());
    }

    #[test]
    fn temperatures_from_fixture_and_from_sensors() {
        let empty: Value = serde_json::from_str(&fixture(
            "26.1.2",
            "diagnostics__system__system_temperature.json",
        ))
        .unwrap();
        assert!(resources::temperatures(&empty).is_empty());
        // What a device with sensors sends (the fixture VM has none): strings or numbers.
        let t = json!([
            {"device": "dev.cpu.0.temperature", "device_seq": "0", "temperature": "47.0", "type": "cpu", "type_translated": "CPU"},
            {"device": "hw.acpi.thermal.tz0.temperature", "temperature": 29.9, "type": "zone"},
            {"type": "without-degrees"}
        ]);
        assert_eq!(
            resources::temperatures(&t),
            vec![
                ("dev.cpu.0.temperature".to_owned(), 47.0),
                ("hw.acpi.thermal.tz0.temperature".to_owned(), 29.9)
            ]
        );
    }

    #[test]
    fn cpu_discards_the_first_event_and_waits_for_the_second_to_be_complete() {
        let all = fixture("26.1.2", "diagnostics__cpu_usage__stream.txt");
        assert_eq!(
            resources::cpu_since_second_event(&all).unwrap().unwrap(),
            0.0
        );
        let first = "event: message\ndata: {\"total\":69}\n\n";
        assert!(resources::cpu_since_second_event(first).is_none());
        let half = format!("{first}event: message\ndata: {{\"total\":1");
        assert!(resources::cpu_since_second_event(&half).is_none());
        let full = format!("{first}event: message\ndata: {{\"total\":100}}\n\n");
        assert_eq!(
            resources::cpu_since_second_event(&full).unwrap().unwrap(),
            100.0
        );
        let crlf = full.replace('\n', "\r\n");
        assert_eq!(
            resources::cpu_since_second_event(&crlf).unwrap().unwrap(),
            100.0
        );
    }
}
