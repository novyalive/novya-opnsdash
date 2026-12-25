//! OPNsense client against a fake firewall with recorded responses.

mod fake_opnsense;

use fake_opnsense::{Behavior, KEY, SECRET, start};
use opnsdash::opnsense::{Client, Error, Url};
use std::{collections::HashMap, time::Duration};

fn client(url: &str, fingerprint: Option<String>, timeout: Duration) -> Client {
    Client::new(url, KEY, SECRET, fingerprint, timeout).unwrap()
}

#[tokio::test]
async fn only_get_and_only_the_urls_of_the_list() {
    let f = start("25.7.11_9", Behavior::default()).await;
    let c = client(
        &f.url(),
        Some(f.fingerprint.clone()),
        Duration::from_secs(5),
    );
    for u in Url::ALL {
        match u {
            Url::CpuStream => {}
            // Contains secrets: `json` does not return it.
            Url::HaproxyConfig => {
                let _ = c.published_names().await;
            }
            u => {
                let _ = c.json(u).await;
            }
        }
    }
    let r = f.requests.lock().unwrap().clone();
    assert_eq!(r.len(), Url::ALL.len() - 1);
    for (request, url) in r
        .iter()
        .zip(Url::ALL.iter().filter(|u| **u != Url::CpuStream))
    {
        assert_eq!(request.method, "GET");
        assert_eq!(
            request.path,
            url.path(),
            "no query string and no trailing slash"
        );
    }
}

#[tokio::test]
async fn the_first_contact_records_the_fingerprint() {
    let f = start("25.7.11_9", Behavior::default()).await;
    let c = client(&f.url(), None, Duration::from_secs(5));
    let info = c.info().await.unwrap();
    assert_eq!(info.version, "25.7.11_9");
    assert_eq!(info.name.as_deref(), Some("opnsense-lab.internal"));
    assert_eq!(c.seen_fingerprint(), Some(f.fingerprint.clone()));
    // With the right fingerprint it works the same.
    let c = client(
        &f.url(),
        Some(f.fingerprint.clone()),
        Duration::from_secs(5),
    );
    assert_eq!(c.info().await.unwrap().version, "25.7.11_9");
}

#[tokio::test]
async fn with_a_changed_fingerprint_no_credentials_are_sent() {
    let f = start("25.7.11_9", Behavior::default()).await;
    let old = "00:".repeat(31) + "00";
    let c = client(&f.url(), Some(old), Duration::from_secs(5));
    match c.info().await {
        Err(Error::ChangedFingerprint { seen }) => assert_eq!(seen, f.fingerprint),
        other => panic!("expected a changed fingerprint, got {other:?}"),
    }
    assert!(
        f.requests.lock().unwrap().is_empty(),
        "no HTTP request, so no credentials"
    );
}

#[tokio::test]
async fn distinguishes_401_403_404_and_timeout() {
    let f = start(
        "25.7.11_9",
        Behavior {
            codes: HashMap::from([
                (Url::Arp.path().to_owned(), 403),
                (Url::GatewayStatus.path().to_owned(), 503),
            ]),
            delays: HashMap::from([(Url::SystemTime.path().to_owned(), Duration::from_secs(3))]),
            ..Default::default()
        },
    )
    .await;
    let c = client(
        &f.url(),
        Some(f.fingerprint.clone()),
        Duration::from_secs(1),
    );
    assert_eq!(c.json(Url::Arp).await, Err(Error::Forbidden));
    assert_eq!(c.json(Url::GatewayStatus).await, Err(Error::Http(503)));
    assert_eq!(c.json(Url::SystemTime).await, Err(Error::Timeout));
    // The 25.7.11 fixtures have every URL; 25.7 gives a 404 for Hostwatch.
    let f25 = start("25.7", Behavior::default()).await;
    let c25 = client(
        &f25.url(),
        Some(f25.fingerprint.clone()),
        Duration::from_secs(5),
    );
    assert_eq!(c25.json(Url::Hostwatch).await, Err(Error::NotFound));

    let wrong = Client::new(
        &f.url(),
        "other",
        SECRET,
        Some(f.fingerprint.clone()),
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        wrong.json(Url::FirmwareStatus).await,
        Err(Error::NotAuthorized)
    );
}

#[tokio::test]
async fn tls_error_and_firewall_that_does_not_answer() {
    // A plain HTTP server: the TLS handshake fails.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = l.accept().await {
            // Reads the ClientHello and answers in plain text: the client sees non-TLS bytes.
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 2\r\n\r\n{}")
                .await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
    let c = client(&format!("127.0.0.1:{port}"), None, Duration::from_secs(5));
    assert!(
        matches!(c.json(Url::FirmwareStatus).await, Err(Error::Tls(_))),
        "{:?}",
        c.json(Url::FirmwareStatus).await
    );

    // Closed port: network error.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let c = client(&format!("127.0.0.1:{closed}"), None, Duration::from_secs(5));
    assert!(matches!(
        c.json(Url::FirmwareStatus).await,
        Err(Error::Network(_))
    ));
}

#[tokio::test]
async fn cpu_from_a_stream_that_never_ends() {
    // The stream stays open as on OPNsense: the client must close it by itself after the second
    // event, well before the timeout.
    let f = start(
        "26.1.2",
        Behavior {
            stream_step: Some(Duration::from_millis(300)),
            ..Default::default()
        },
    )
    .await;
    let c = client(
        &f.url(),
        Some(f.fingerprint.clone()),
        Duration::from_secs(5),
    );
    let started = std::time::Instant::now();
    let cpu = c.cpu().await.unwrap();
    assert!((0.0..=100.0).contains(&cpu));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // Dedicated privilege: it answers; with the 403 it does not.
    assert!(c.dedicated_privilege().await.unwrap());
    let limited = start(
        "26.1.2",
        Behavior {
            codes: HashMap::from([(Url::FirmwareRunning.path().to_owned(), 403)]),
            ..Default::default()
        },
    )
    .await;
    let c = client(
        &limited.url(),
        Some(limited.fingerprint.clone()),
        Duration::from_secs(5),
    );
    assert!(!c.dedicated_privilege().await.unwrap());
}
