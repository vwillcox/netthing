//! Internet connectivity and ISP information.

use crate::model::InternetInfo;
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

/// Well-known anycast resolvers; we're online if any answers.
const TARGETS: &[IpAddr] = &[
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
];

/// Quick connectivity check; returns latency in ms when online.
pub async fn check() -> Option<f64> {
    let probes = TARGETS.iter().map(|ip| {
        Box::pin(async move {
            // TCP/53 is open on all of these and works without ICMP privileges. Deliberately not
            // `net::tcp_connect`: a busy scan holding the connect slots mustn't look like an outage.
            let start = std::time::Instant::now();
            tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect((*ip, 53)))
                .await
                .ok()?
                .ok()?;
            Some(start.elapsed().as_secs_f64() * 1000.0)
        })
    });
    let mut pending: Vec<_> = probes.collect();
    while !pending.is_empty() {
        let (res, _, rest) = futures::future::select_all(pending).await;
        if res.is_some() {
            return res;
        }
        pending = rest;
    }
    None
}

#[derive(Deserialize)]
struct IpInfo {
    ip: Option<String>,
    org: Option<String>,
    city: Option<String>,
    region: Option<String>,
    country: Option<String>,
}

pub async fn info() -> InternetInfo {
    let latency = check().await;
    let mut out = InternetInfo {
        online: latency.is_some(),
        latency_ms: latency,
        ..Default::default()
    };
    if !out.online {
        return out;
    }
    let Ok(client) = super::http_client() else { return out };
    if let Ok(resp) = client.get("https://ipinfo.io/json").timeout(Duration::from_secs(5)).send().await
        && let Ok(i) = resp.json::<IpInfo>().await {
            out.public_ip = i.ip;
            // ipinfo "org" is "AS1234 Provider Name".
            out.isp = i.org.as_ref().map(|o| o.split_once(' ').map(|(_, n)| n.to_string()).unwrap_or(o.clone()));
            out.org = i.org;
            out.city = i.city;
            out.region = i.region;
            out.country = i.country;
        }
    if out.public_ip.is_none()
        && let Ok(resp) = client.get("https://api.ipify.org").send().await {
            out.public_ip = resp.text().await.ok().map(|s| s.trim().to_string());
        }
    out
}
