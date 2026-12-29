//! IPv6 addresses of devices, from the operating system's neighbour (NDP) cache. A ping to the
//! all-nodes group makes every IPv6 device on the link answer, and answering means first asking
//! for our MAC, which puts it in our cache.

use super::normalize_mac;
use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddrV6};

/// Sends one ICMPv6 echo to ff02::1 on the interface. Needs a raw socket (root or CAP_NET_RAW);
/// without one the cache still holds the devices we've talked to.
pub fn solicit(iface_index: u32) {
    use socket2::{Domain, Protocol, Socket, Type};
    let Ok(sock) = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)) else { return };
    // Echo request; the kernel fills in the ICMPv6 checksum.
    let echo = [128u8, 0, 0, 0, 0x6e, 0x74, 0, 1];
    let dest = SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 0, 0, iface_index);
    let _ = sock.send_to(&echo, &dest.into());
}

/// IPv6 addresses by MAC, most useful first (global, then unique local, then link-local).
pub async fn read() -> HashMap<String, Vec<String>> {
    let (cmd, args): (&str, &[&str]) = if cfg!(target_os = "linux") {
        ("ip", &["-6", "neigh", "show"])
    } else if cfg!(windows) {
        ("netsh", &["interface", "ipv6", "show", "neighbors"])
    } else {
        ("ndp", &["-an"])
    };
    match tokio::process::Command::new(cmd).args(args).output().await {
        Ok(out) => parse(&String::from_utf8_lossy(&out.stdout)),
        Err(_) => HashMap::new(),
    }
}

/// Handles Linux (`fe80::1 dev eth0 lladdr aa:bb:.. router REACHABLE`), macOS
/// (`fe80::1%en0  aa:bb:..  en0 23h59m S R`) and Windows (`fe80::1   aa-bb-..   Reachable`).
fn parse(text: &str) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let addr = tokens.iter().find_map(|t| t.split('%').next()?.parse::<Ipv6Addr>().ok());
        let mac = tokens.iter().find_map(|t| normalize_mac(t));
        let (Some(addr), Some(mac)) = (addr, mac) else { continue };
        // Multicast groups map to 33:33:.. MACs; skip them and the group addresses.
        if addr.is_multicast() || addr.is_unspecified() || mac.starts_with("33:33") {
            continue;
        }
        let list = map.entry(mac).or_default();
        let a = addr.to_string();
        if !list.contains(&a) {
            list.push(a);
        }
    }
    for list in map.values_mut() {
        list.sort_by_key(|a| scope_rank(a));
    }
    map
}

fn scope_rank(a: &str) -> u8 {
    match a.parse::<Ipv6Addr>().map(|a| a.segments()[0]) {
        Ok(s) if s & 0xffc0 == 0xfe80 => 2,
        Ok(s) if s & 0xfe00 == 0xfc00 => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_three_formats() {
        let m = parse(
            "fe80::8e30:66ff:fe00:78 dev eth0 lladdr 8c:30:66:00:00:78 router REACHABLE\n\
             2a02:c7c:1234::1 dev eth0 lladdr 8c:30:66:00:00:78 router STALE\n\
             fd01::5 dev eth0 lladdr 8c:30:66:00:00:78 STALE\n\
             fe80::99 dev eth0 FAILED\n\
             Neighbor                             Linklayer Address  Netif Expire    St Flgs Prbs\n\
             fe80::1c2b:3a4d:5e6f:7081%en0        0:11:22:33:44:55   en0 23h59m58s S\n\
             fe80::abcd                                    aa-bb-cc-dd-ee-ff  Reachable\n\
             ff02::1                                       33-33-00-00-00-01  Permanent\n",
        );
        assert_eq!(m["8c:30:66:00:00:78"], vec!["2a02:c7c:1234::1", "fd01::5", "fe80::8e30:66ff:fe00:78"]);
        assert_eq!(m["00:11:22:33:44:55"], vec!["fe80::1c2b:3a4d:5e6f:7081"]);
        assert_eq!(m["aa:bb:cc:dd:ee:ff"], vec!["fe80::abcd"]);
        assert_eq!(m.len(), 3);
    }
}
