//! ICMP ping (when the OS allows unprivileged ICMP sockets or we have rights),
//! with a TCP-connect fallback so liveness checks work everywhere.

use crate::model::PingResult;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence};

fn icmp_client() -> Option<&'static Client> {
    static CLIENT: OnceLock<Option<Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            Client::new(&Config::builder().kind(ICMP::V4).build())
                .map_err(|e| tracing::info!("ICMP unavailable ({e}); using TCP probes"))
                .ok()
        })
        .as_ref()
}

fn icmp6_client() -> Option<&'static Client> {
    static CLIENT: OnceLock<Option<Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| Client::new(&Config::builder().kind(ICMP::V6).build()).ok())
        .as_ref()
}

/// Ports that are commonly open (or actively refused, which also proves liveness).
const PROBE_PORTS: &[u16] = &[80, 443, 22, 445, 139, 62078, 8080, 554, 53];

/// One round-trip measurement in ms, or None if the host didn't answer.
pub async fn probe(ip: IpAddr, timeout: Duration) -> Option<f64> {
    match icmp_probe(ip, timeout).await {
        Some(rtt) => Some(rtt),
        None => tcp_probe(ip, timeout).await,
    }
}

/// Whether ICMP echo works here; without it `probe` falls back to TCP for every address.
pub fn icmp_available() -> bool {
    icmp_client().is_some()
}

/// ICMP echo only (all pings share one socket); None if unanswered or ICMP isn't available.
pub async fn icmp_probe(ip: IpAddr, timeout: Duration) -> Option<f64> {
    let client = if ip.is_ipv4() { icmp_client() } else { icmp6_client() }?;
    let mut pinger = client.pinger(ip, PingIdentifier(rand::random())).await;
    pinger.timeout(timeout);
    let (_, rtt) = pinger.ping(PingSequence(0), &[0u8; 32]).await.ok()?;
    Some(rtt.as_secs_f64() * 1000.0)
}

/// A TCP connect that either succeeds or is refused (RST) means the host is up.
pub async fn tcp_probe(ip: IpAddr, timeout: Duration) -> Option<f64> {
    let start = Instant::now();
    let attempts = PROBE_PORTS.iter().map(|&port| {
        Box::pin(async move {
            match super::tcp_connect(SocketAddr::new(ip, port), timeout).await {
                Ok(_) => Some(()),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Some(()),
                Err(_) => None,
            }
        })
    });
    let mut pending: Vec<_> = attempts.collect();
    while !pending.is_empty() {
        let (res, _, rest) = futures::future::select_all(pending).await;
        if res.is_some() {
            return Some(start.elapsed().as_secs_f64() * 1000.0);
        }
        pending = rest;
    }
    None
}

pub async fn ping(host: &str, count: u32, interval: Duration) -> anyhow::Result<PingResult> {
    let ip = super::resolve(host).await?;
    let mut samples = Vec::new();
    for i in 0..count {
        if i > 0 {
            tokio::time::sleep(interval).await;
        }
        samples.push(probe(ip, Duration::from_secs(2)).await);
    }
    let ok: Vec<f64> = samples.iter().flatten().copied().collect();
    Ok(PingResult {
        host: format!("{host} ({ip})"),
        sent: count,
        received: ok.len() as u32,
        min_ms: ok.iter().copied().reduce(f64::min),
        max_ms: ok.iter().copied().reduce(f64::max),
        avg_ms: (!ok.is_empty()).then(|| ok.iter().sum::<f64>() / ok.len() as f64),
        samples,
    })
}
