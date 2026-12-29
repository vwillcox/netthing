//! Which networks to scan: every directly attached LAN, plus networks behind the local router
//! (other VLANs such as an IoT or guest network), either configured or discovered.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Subnet {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    pub fn new(ip: Ipv4Addr, prefix: u8) -> Subnet {
        let prefix = prefix.min(32);
        Subnet { network: Ipv4Addr::from(u32::from(ip) & mask(prefix)), prefix }
    }

    pub fn parse(s: &str) -> Option<Subnet> {
        let (ip, prefix) = s.trim().split_once('/').unwrap_or((s.trim(), "24"));
        Some(Subnet::new(ip.parse().ok()?, prefix.parse().ok().filter(|p| *p <= 32)?))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix) == u32::from(self.network)
    }

    pub fn overlaps(&self, other: &Subnet) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    /// All host addresses, capped at a /22 (1022 hosts) to keep scans sane.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let prefix = self.prefix.max(22);
        let size = 1u32 << (32 - prefix);
        if size <= 2 {
            return vec![self.network];
        }
        let base = u32::from(self.network);
        (1..size - 1).map(|i| Ipv4Addr::from(base + i)).collect()
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }
}

/// Container, VM and VPN interfaces: their "devices" are this machine's own guests.
fn is_virtual(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "lo", "docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "cni", "flannel", "podman", "lxc", "lxd",
        "tun", "tap", "wg", "tailscale", "zt", "utun", "awdl", "llw", "bridge", "anpi", "vEthernet",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Other private IPv4 networks this machine is directly attached to (besides `primary`):
/// a Pi on both Ethernet and Wi-Fi, a PC with a second NIC, ...
pub fn local_extra(primary: &str) -> Vec<(netdev::Interface, Ipv4Addr, Subnet)> {
    let mut out = vec![];
    for iface in netdev::get_interfaces() {
        let label = iface.friendly_name.clone().unwrap_or_else(|| iface.name.clone());
        if iface.name == primary || !iface.is_up() || is_virtual(&iface.name) || is_virtual(&label) {
            continue;
        }
        for net in &iface.ipv4 {
            let ip = net.addr();
            if ip.is_private() && net.prefix_len() >= 16 && net.prefix_len() < 31 {
                out.push((iface.clone(), ip, Subnet::new(ip, net.prefix_len())));
            }
        }
    }
    out
}

/// Every IPv4 network on this machine's interfaces, virtual ones included: none of them is
/// behind the router.
pub fn local_subnets() -> Vec<Subnet> {
    netdev::get_interfaces().iter().flat_map(|i| i.ipv4.iter().map(|n| Subnet::new(n.addr(), n.prefix_len()))).collect()
}

/// Gateway addresses home routers commonly give their other networks.
fn candidate_gateways() -> Vec<Ipv4Addr> {
    let mut v = vec![];
    for x in (0..=10).chain([11, 12, 20, 30, 40, 50, 60, 69, 88, 99, 100, 101, 107, 123, 178, 200, 254]) {
        v.push(Ipv4Addr::new(192, 168, x, 1));
    }
    for x in (0..=10).chain([20, 30, 40, 50, 99, 100]) {
        v.push(Ipv4Addr::new(10, 0, x, 1));
    }
    for x in 1..=10 {
        v.push(Ipv4Addr::new(10, x, 0, 1));
    }
    v.extend([Ipv4Addr::new(10, 10, 10, 1), Ipv4Addr::new(172, 16, 0, 1), Ipv4Addr::new(172, 16, 1, 1)]);
    v
}

/// Which of these addresses are the local router's own: a ping that can't be forwarded (one hop
/// to live) is answered only by the router itself. Empty where the OS doesn't allow ICMP.
pub async fn router_addresses(ips: impl IntoIterator<Item = Ipv4Addr>) -> HashSet<Ipv4Addr> {
    use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence};
    let Ok(client) = Client::new(&Config::builder().kind(ICMP::V4).ttl(1).build()) else {
        return HashSet::new();
    };
    let probes = ips.into_iter().map(|ip| {
        let client = &client;
        async move {
            let mut pinger = client.pinger(IpAddr::V4(ip), PingIdentifier(rand::random())).await;
            pinger.timeout(Duration::from_millis(800));
            pinger.ping(PingSequence(0), &[0u8; 16]).await.ok().map(|_| ip)
        }
    });
    futures::future::join_all(probes).await.into_iter().flatten().collect()
}

/// The local router's other networks (VLANs such as an IoT or guest network), as /24s with the
/// router's address in each. Only the router itself answers, so nothing further away (an ISP's
/// modem, its private ranges) is mistaken for one.
pub async fn discover_routed(exclude: &[Subnet]) -> Vec<(Subnet, Ipv4Addr)> {
    let candidates = candidate_gateways().into_iter().filter(|ip| !exclude.iter().any(|s| s.contains(*ip)));
    let mut found: Vec<(Subnet, Ipv4Addr)> = router_addresses(candidates).await.into_iter().map(|ip| (Subnet::new(ip, 24), ip)).collect();
    found.sort_by_key(|(s, _)| u32::from(s.network));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_contains() {
        let s = Subnet::parse("192.168.1.57/24").unwrap();
        assert_eq!(s.to_string(), "192.168.1.0/24");
        assert!(s.contains(Ipv4Addr::new(192, 168, 1, 200)));
        assert!(!s.contains(Ipv4Addr::new(192, 168, 2, 1)));
        assert_eq!(Subnet::parse("10.0.5.0").unwrap().to_string(), "10.0.5.0/24");
        assert_eq!(Subnet::parse("10.0.0.0/33"), None);
        assert_eq!(Subnet::parse("nonsense"), None);
        assert_eq!(s.hosts().len(), 254);
        assert_eq!(Subnet::parse("10.0.0.0/8").unwrap().hosts().len(), 1022);
        assert!(!Subnet::parse("10.0.0.0/8").unwrap().overlaps(&s));
        assert!(Subnet::parse("192.168.0.0/16").unwrap().overlaps(&s) && s.overlaps(&Subnet::parse("192.168.0.0/16").unwrap()));
    }

    #[test]
    fn skips_virtual_interfaces() {
        assert!(is_virtual("docker0") && is_virtual("br-36973f6d4e0c") && is_virtual("tailscale0"));
        assert!(!is_virtual("eth0") && !is_virtual("wlan0") && !is_virtual("enp5s0"));
    }
}
