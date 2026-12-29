//! Read the operating system's neighbour (ARP) cache. This works without privileges
//! on every platform: we poke each address (ping / TCP connect) which makes the OS
//! resolve its MAC, then read the cache.

use super::normalize_mac;
use std::collections::HashMap;
use std::net::Ipv4Addr;

pub async fn read() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();

    #[cfg(target_os = "linux")]
    if let Ok(text) = tokio::fs::read_to_string("/proc/net/arp").await {
        // IP address  HW type  Flags  HW address  Mask  Device
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 4 && f[2] != "0x0"
                && let (Ok(ip), Some(mac)) = (f[0].parse(), normalize_mac(f[3])) {
                    map.insert(ip, mac);
                }
        }
        return map;
    }

    let output = if cfg!(windows) {
        tokio::process::Command::new("arp").arg("-a").output().await
    } else {
        tokio::process::Command::new("arp").arg("-an").output().await
    };
    if let Ok(out) = output {
        parse_arp_output(&String::from_utf8_lossy(&out.stdout), &mut map);
    }
    map
}

/// Parses both BSD/macOS (`? (192.168.1.1) at aa:bb:.. on en0`) and
/// Windows (`  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic`) formats.
fn parse_arp_output(text: &str, map: &mut HashMap<Ipv4Addr, String>) {
    for line in text.lines() {
        let tokens: Vec<&str> = line
            .split_whitespace()
            .map(|t| t.trim_matches(|c| c == '(' || c == ')'))
            .collect();
        let ip = tokens.iter().find_map(|t| t.parse::<Ipv4Addr>().ok());
        let mac = tokens.iter().find_map(|t| normalize_mac(t));
        if let (Some(ip), Some(mac)) = (ip, mac)
            && !mac.starts_with("01:00:5e") {
                map.insert(ip, mac);
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mac_and_windows() {
        let mut m = HashMap::new();
        parse_arp_output(
            "? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]\n\
             ? (192.168.1.9) at (incomplete) on en0\n\
             Interface: 192.168.1.20 --- 0x5\n\
               Internet Address      Physical Address      Type\n\
               192.168.1.30          aa-bb-cc-dd-ee-ff     dynamic\n\
               224.0.0.22            01-00-5e-00-00-16     static\n",
            &mut m,
        );
        assert_eq!(m.len(), 2);
        assert_eq!(m[&"192.168.1.1".parse().unwrap()], "00:11:22:33:44:55");
        assert_eq!(m[&"192.168.1.30".parse().unwrap()], "aa:bb:cc:dd:ee:ff");
    }
}
