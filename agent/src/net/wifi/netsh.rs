//! Wi-Fi on Windows, via `netsh wlan`: the link (`show interfaces`) and the networks in the
//! system's latest scan (`show networks mode=bssid`). Windows 11 only answers while Location
//! services are on. Fields are matched by their English labels.

use super::{freq_for, security_label, standard_from_phy, WifiLink, WifiNetwork};

async fn netsh(args: &[&str]) -> Option<String> {
    let out = tokio::process::Command::new("netsh").arg("wlan").args(args).output().await.ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `iface` is the adapter's name ("Wi-Fi") or its GUID, as netdev names it.
pub async fn link(iface: &str) -> Option<WifiLink> {
    parse_link(&netsh(&["show", "interfaces"]).await?, iface)
}

pub async fn scan(iface: &str) -> Option<Vec<WifiNetwork>> {
    let now = chrono::Utc::now();
    let mut networks = parse_scan(&netsh(&["show", "networks", "mode=bssid"]).await?, iface);
    for n in &mut networks {
        n.seen_at = Some(now);
    }
    Some(networks)
}

/// "    Receive rate (Mbps)    : 1201" -> ("Receive rate (Mbps)", "1201").
fn field(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    Some((k.trim(), v.trim()))
}

/// "88%" -> -56 dBm: Windows maps -100..-50 dBm linearly onto 0..100%.
fn signal(v: &str) -> Option<i32> {
    v.trim_end_matches('%').trim().parse::<i32>().ok().map(|q| q / 2 - 100)
}

/// From the "Band" netsh gives (Windows 11), else from the channel: older versions don't do 6 GHz.
fn band(label: Option<&str>, channel: Option<u32>) -> &'static str {
    match label {
        Some(b) if b.starts_with('6') => "6 GHz",
        Some(b) if b.starts_with('5') => "5 GHz",
        Some(b) if b.starts_with('2') => "2.4 GHz",
        _ if channel.is_some_and(|c| c > 14) => "5 GHz",
        _ => "2.4 GHz",
    }
}

fn parse_link(text: &str, iface: &str) -> Option<WifiLink> {
    let wanted = iface.trim_matches(['{', '}']);
    // One block of fields per interface, each starting with its name.
    let mut blocks: Vec<Vec<(&str, &str)>> = vec![];
    for (k, v) in text.lines().filter_map(field) {
        if k == "Name" {
            blocks.push(vec![]);
        }
        if let Some(b) = blocks.last_mut() {
            b.push((k, v));
        }
    }
    let block = blocks.into_iter().find(|b| b.iter().any(|&(k, v)| (k == "Name" || k == "GUID") && v.eq_ignore_ascii_case(wanted)))?;
    let get = |key: &str| block.iter().find(|&&(k, _)| k == key).map(|&(_, v)| v);
    // Only a connected interface has these.
    if get("SSID").is_none() && get("AP BSSID").is_none() {
        return None;
    }
    let channel = get("Channel").and_then(|c| c.parse().ok());
    let rate = |key: &str| get(key).and_then(|r| r.parse::<f64>().ok()).map(|r| r as u32);
    Some(WifiLink {
        ssid: get("SSID").filter(|s| !s.is_empty()).map(str::to_string),
        freq_mhz: channel.map(|c| freq_for(band(get("Band"), channel), c)),
        // Windows 11 also gives the RSSI itself.
        signal_dbm: get("Rssi").and_then(|r| r.parse().ok()).or_else(|| get("Signal").and_then(signal)),
        rate_mbps: rate("Receive rate (Mbps)").max(rate("Transmit rate (Mbps)")),
        standard: get("Radio type").map(standard_from_phy),
    })
}

/// Networks are "SSID n" blocks with their security, each holding "BSSID n" blocks per access point.
fn parse_scan(text: &str, iface: &str) -> Vec<WifiNetwork> {
    let mut out: Vec<WifiNetwork> = vec![];
    let (mut here, mut ssid, mut security) = (false, None::<String>, String::new());
    for (k, v) in text.lines().filter_map(field) {
        match k {
            "Interface name" => here = v.eq_ignore_ascii_case(iface),
            _ if !here => {}
            k if k.starts_with("SSID ") => ssid = Some(v.to_string()).filter(|s| !s.is_empty()),
            "Authentication" => security = security_label(v),
            k if k.starts_with("BSSID ") => out.push(WifiNetwork {
                bssid: Some(v.to_lowercase()),
                ssid: ssid.clone(),
                security: security.clone(),
                ..Default::default()
            }),
            _ => {
                let Some(n) = out.last_mut() else { continue };
                match k {
                    "Signal" => n.signal_dbm = signal(v),
                    "Radio type" => n.standard = standard_from_phy(v),
                    "Band" => n.band = Some(band(Some(v), None)),
                    "Channel" => n.channel = v.parse().ok(),
                    "Connected Stations" => n.stations = v.parse().ok(),
                    // "25 (9 %)": out of 255, then as a percentage.
                    "Channel Utilization" => {
                        n.utilisation_pct = match v.split_once('(') {
                            Some((_, pct)) => pct.trim_end_matches([')', '%', ' ']).parse().ok(),
                            None => v.parse::<u32>().ok().map(|u| u * 100 / 255),
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    for n in &mut out {
        let b = n.band.unwrap_or_else(|| band(None, n.channel));
        n.band = Some(b);
        n.freq_mhz = n.channel.map_or(0, |c| freq_for(b, c));
    }
    out.retain(|n| n.freq_mhz > 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shaped like `netsh wlan show interfaces` on Windows 11.
    const INTERFACES: &str = "
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    GUID                   : 3f1c7a2e-5b8d-4e21-9a77-0c6d2b9e4f10
    Physical address       : 8c:17:59:aa:bb:cc
    Interface type         : Primary
    State                  : connected
    SSID                   : HomeNet
    AP BSSID               : 74:83:c2:11:22:33
    Band                   : 5 GHz
    Channel                : 36
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Connection mode        : Auto Connect
    Receive rate (Mbps)    : 1200.9
    Transmit rate (Mbps)   : 960
    Signal                 : 92%
    Rssi                   : -48
    Profile                : HomeNet

    Hosted network status  : Not available
";

    // Shaped like `netsh wlan show networks mode=bssid` on Windows 11.
    const NETWORKS: &str = "
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 74:83:C2:11:22:33
         Signal             : 88%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36
         Bss Load:
             Connected Stations:        4
             Channel Utilization:       25 (9 %)
             Medium Available Capacity: 31250 (1000000 us/s)
         Basic rates (Mbps) : 6 12 24
         Other rates (Mbps) : 9 18 36 48 54
    BSSID 2                 : 76:83:c2:11:22:33
         Signal             : 70%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 11
         Basic rates (Mbps) : 1 2 5.5 11
         Other rates (Mbps) : 6 9 12 18 24 36 48 54

SSID 2 :
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 9a:00:00:00:00:01
         Signal             : 30%
         Radio type         : 802.11ac
         Channel            : 149
";

    #[test]
    fn link() {
        let l = parse_link(INTERFACES, "Wi-Fi").unwrap();
        assert_eq!(l.ssid.as_deref(), Some("HomeNet"));
        assert_eq!((l.freq_mhz, l.signal_dbm, l.rate_mbps, l.standard), (Some(5180), Some(-48), Some(1200), Some(6)));
        // netdev names the interface by its GUID.
        assert_eq!(parse_link(INTERFACES, "{3F1C7A2E-5B8D-4E21-9A77-0C6D2B9E4F10}"), Some(l));
        assert_eq!(parse_link(INTERFACES, "Ethernet"), None);
        let disconnected = INTERFACES.lines().filter(|l| !l.contains("SSID")).collect::<Vec<_>>().join("\n");
        assert_eq!(parse_link(&disconnected, "Wi-Fi"), None);
    }

    #[test]
    fn scan() {
        let n = parse_scan(NETWORKS, "Wi-Fi");
        assert_eq!(n.len(), 3);
        let a = &n[0];
        assert_eq!((a.bssid.as_deref(), a.ssid.as_deref(), a.security.as_str()), (Some("74:83:c2:11:22:33"), Some("HomeNet"), "WPA2"));
        assert_eq!((a.freq_mhz, a.band, a.channel, a.standard, a.signal_dbm), (5180, Some("5 GHz"), Some(36), 6, Some(-56)));
        assert_eq!((a.stations, a.utilisation_pct), (Some(4), Some(9)));
        let b = &n[1];
        assert_eq!((b.ssid.as_deref(), b.freq_mhz, b.band, b.standard, b.stations), (Some("HomeNet"), 2462, Some("2.4 GHz"), 4, None));
        let hidden = &n[2];
        assert_eq!((hidden.ssid.as_deref(), hidden.security.as_str(), hidden.band, hidden.standard), (None, "Open", Some("5 GHz"), 5));
        assert!(parse_scan(NETWORKS, "Wi-Fi 2").is_empty());
    }
}
