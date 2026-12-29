#[cfg(unix)]
pub mod arp_scan;
pub mod arp_table;
pub mod ber;
pub mod bluetooth;
pub mod dhcp;
pub mod http_info;
pub mod internet;
pub mod igd;
pub mod iot;
pub mod lldp;
pub mod mdns;
pub mod ndp;
pub mod netbios;
pub mod ping;
pub mod ports;
pub mod push;
pub mod snmp;
pub mod speedtest;
pub mod subnets;
pub mod smb;
pub mod ssdp;
pub mod tls_info;
pub mod trace;
pub mod wifi;
pub mod wol;

use crate::model::NetworkInfo;
use anyhow::{Result, anyhow};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{LazyLock, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Shared HTTP client for internet services (rustls with the ring provider so it cross-compiles
/// easily for the Pi). Built once: each build re-reads the system CA bundle, and reuse keeps
/// connections pooled.
pub fn http_client() -> Result<reqwest::Client> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    cached_client(&CLIENT, reqwest::Client::builder().timeout(Duration::from_secs(30)))
}

/// Client for asking devices on the LAN about themselves. It doesn't follow redirects: a device
/// bouncing us to its HTTPS admin page (with a self-signed certificate) isn't an answer.
pub fn lan_http_client() -> Result<reqwest::Client> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    cached_client(&CLIENT, reqwest::Client::builder().timeout(Duration::from_secs(5)).redirect(reqwest::redirect::Policy::none()))
}

/// The most a device's reply may be. Descriptions and status pages are a few KB; anything on the
/// LAN can answer, so an endless body mustn't be able to fill the agent's memory.
pub const MAX_LAN_BODY: usize = 256 * 1024;

/// A response body as text, or None if it's over `MAX_LAN_BODY` or breaks off.
pub async fn capped_text(mut res: reqwest::Response) -> Option<String> {
    let mut body = vec![];
    while let Some(chunk) = res.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_LAN_BODY {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(String::from_utf8_lossy(&body).into_owned())
}

/// Text from the network made safe to print to a terminal: control characters (escape sequences
/// can retitle a terminal or worse) are dropped.
pub fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn cached_client(cell: &OnceLock<reqwest::Client>, builder: reqwest::ClientBuilder) -> Result<reqwest::Client> {
    if let Some(c) = cell.get() {
        return Ok(c.clone());
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = builder.user_agent(concat!("netthing/", env!("CARGO_PKG_VERSION"))).build()?;
    Ok(cell.get_or_init(|| client).clone())
}

/// Outbound TCP connects allowed in flight at once, across scans and tools. Probes of silent
/// hosts wait in connect until they time out, so without a cap a sweep's sockets multiply
/// (hosts x ports) past the open-file limit.
const MAX_CONNECTS: usize = 512;

/// A TCP connect that takes a slot under `MAX_CONNECTS`; `timeout` starts once it has one.
pub async fn tcp_connect(addr: SocketAddr, timeout: Duration) -> std::io::Result<tokio::net::TcpStream> {
    static LIMIT: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(MAX_CONNECTS));
    let _slot = LIMIT.acquire().await.expect("the connect limit is never closed");
    tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

/// The agent machine's own connection, as `Device::info` facts (see `connection`).
pub async fn host_link(iface: &netdev::Interface) -> Vec<(&'static str, String)> {
    use netdev::interface::types::InterfaceType as T;
    let source = "this agent's own network interface".to_string();
    match iface.if_type {
        T::Wireless80211 => {
            let mut f = vec![("link_medium", "wifi".into()), ("link_source", source.clone())];
            if let Some(l) = wifi::link(&iface.name).await {
                f.push(("wifi_source", source));
                f.extend(l.ssid.map(|s| ("wifi_ssid", s)));
                f.extend(l.signal_dbm.map(|s| ("wifi_rssi", s.to_string())));
                f.extend(l.rate_mbps.map(|r| ("wifi_link_mbps", r.to_string())));
                f.extend(l.standard.map(|s| ("wifi_standard", s.to_string())));
                if let Some(freq) = l.freq_mhz {
                    f.extend(crate::connection::band_for(freq).map(|b| ("wifi_band", b.to_string())));
                    f.extend(crate::connection::channel_for(freq).map(|c| ("wifi_channel", c.to_string())));
                }
            }
            f
        }
        T::Ethernet | T::GigabitEthernet | T::FastEthernetT | T::FastEthernetFx | T::Ethernet3Megabit => {
            let mut f = vec![("link_medium", "wired".into()), ("link_source", source)];
            f.extend(iface.receive_speed.filter(|s| *s > 0).map(|s| ("link_speed_mbps", (s / 1_000_000).to_string())));
            f
        }
        _ => vec![],
    }
}

pub struct LocalNet {
    pub info: NetworkInfo,
    pub iface: netdev::Interface,
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

impl LocalNet {
    /// All host addresses in the subnet, capped at a /22 (1022 hosts) to keep scans sane.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let prefix = self.prefix.max(22);
        let mask: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let base = u32::from(self.ip) & mask;
        let size = 1u32 << (32 - prefix);
        if size <= 2 {
            return vec![self.ip];
        }
        (1..size - 1).map(|i| Ipv4Addr::from(base + i)).collect()
    }
}

pub fn local_network(name: Option<&str>) -> Result<LocalNet> {
    let iface = match name {
        Some(n) => netdev::get_interfaces()
            .into_iter()
            .find(|i| i.name == n || i.friendly_name.as_deref() == Some(n))
            .ok_or_else(|| anyhow!("interface {n} not found"))?,
        None => netdev::get_default_interface().map_err(|e| anyhow!("no default interface: {e}"))?,
    };
    let net = iface
        .ipv4
        .first()
        .ok_or_else(|| anyhow!("interface {} has no IPv4 address", iface.name))?;
    let ip = net.addr();
    let prefix = net.prefix_len();
    let gateway = iface.gateway.as_ref();
    let info = NetworkInfo {
        interface: iface.friendly_name.clone().unwrap_or_else(|| iface.name.clone()),
        local_ip: ip.to_string(),
        cidr: format!("{}/{}", net.network(), prefix),
        mac: iface.mac_addr.map(|m| m.to_string()),
        gateway_ip: gateway.and_then(|g| g.ipv4.first()).map(|i| i.to_string()),
        gateway_mac: gateway
            .map(|g| g.mac_addr)
            .filter(|m| m.octets() != [0; 6])
            .map(|m| m.to_string()),
        dns_servers: iface.dns_servers.iter().map(|d| d.to_string()).collect(),
        link_speed_mbps: iface.receive_speed.map(|b| b / 1_000_000),
    };
    Ok(LocalNet { info, iface, ip, prefix })
}

pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = Vec::with_capacity(6);
    for p in parts {
        out.push(u8::from_str_radix(p, 16).ok()?);
    }
    if out == [0; 6] || out == [0xff; 6] {
        return None;
    }
    Some(
        out.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// Reverse DNS lookup without blocking the async runtime.
pub async fn reverse_dns(ip: std::net::IpAddr) -> Option<String> {
    let fut = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip).ok());
    match tokio::time::timeout(Duration::from_secs(2), fut).await {
        Ok(Ok(Some(name))) if name != ip.to_string() => Some(name.trim().trim_end_matches('.').to_string()),
        _ => None,
    }
}

pub async fn resolve(host: &str) -> Result<std::net::IpAddr> {
    if let Ok(ip) = host.parse() {
        return Ok(ip);
    }
    let mut addrs = tokio::net::lookup_host((host, 0)).await?;
    let all: Vec<_> = addrs.by_ref().collect();
    all.iter()
        .find(|a| a.is_ipv4())
        .or(all.first())
        .map(|a| a.ip())
        .ok_or_else(|| anyhow!("could not resolve {host}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn endless_bodies_are_refused() {
        use tokio::io::AsyncWriteExt;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", server.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = server.accept().await.unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").await;
            while s.write_all(&[b'a'; 65536]).await.is_ok() {}
        });
        let res = lan_http_client().unwrap().get(url).send().await.unwrap();
        assert_eq!(capped_text(res).await, None);
    }

    #[test]
    fn printable_drops_escape_sequences() {
        assert_eq!(printable("nas\x1b]0;owned\x07\n"), "nas]0;owned");
    }

    #[test]
    fn mac_normalization() {
        assert_eq!(normalize_mac("B8-27-EB-1-2-A").as_deref(), Some("b8:27:eb:01:02:0a"));
        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("(incomplete)"), None);
    }
}
