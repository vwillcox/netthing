//! Wi-Fi on Linux, via `iw`: the link the agent is on, and the networks it can hear. Nothing here
//! needs privileges: NetworkManager (or wpa_supplicant) scans every few minutes while the radio is
//! on, and the kernel keeps results for about 30 s, so we watch for "scan finished" events and
//! read the results right after each scan.

use super::{WifiLink, WifiNetwork};
use crate::connection::{band_for, channel_for};
use std::path::PathBuf;

/// `iw` is often in /usr/sbin, which isn't on every service's PATH.
fn iw() -> Option<PathBuf> {
    ["/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
}

async fn run_iw(args: &[&str]) -> Option<String> {
    let out = tokio::process::Command::new(iw()?).args(args).output().await.ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The first wireless interface (Linux sysfs), whether or not it's connected.
pub fn wireless_interface() -> Option<String> {
    let dir = std::fs::read_dir("/sys/class/net").ok()?;
    let mut names: Vec<String> = dir
        .flatten()
        .filter(|e| e.path().join("wireless").exists() || e.path().join("phy80211").exists())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names.into_iter().next()
}

pub async fn link(iface: &str) -> Option<WifiLink> {
    parse_link(&run_iw(&["dev", iface, "link"]).await?)
}

pub async fn scan(iface: &str) -> Option<Vec<WifiNetwork>> {
    let now = chrono::Utc::now();
    let mut networks = parse_scan(&run_iw(&["dev", iface, "scan", "dump"]).await?);
    for n in &mut networks {
        n.seen_at = Some(now - chrono::Duration::milliseconds(n.last_seen_ms.unwrap_or(0) as i64));
    }
    Some(networks)
}

/// Calls `on_scan` after each scan the system makes on `iface`. Returns when `iw` isn't
/// available or exits.
pub async fn watch_scans(iface: &str, mut on_scan: impl FnMut()) {
    use tokio::io::AsyncBufReadExt;
    let Some(iw) = iw() else { return };
    let Ok(mut child) = tokio::process::Command::new(iw)
        .arg("event")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
        return;
    };
    let Some(out) = child.stdout.take() else { return };
    let mut lines = tokio::io::BufReader::new(out).lines();
    let prefix = format!("{iface} ");
    while let Ok(Some(line)) = lines.next_line().await {
        if line.starts_with(&prefix) && line.contains("scan finished") {
            on_scan();
        }
    }
}

fn parse_link(text: &str) -> Option<WifiLink> {
    if !text.starts_with("Connected to") {
        return None;
    }
    let mut l = WifiLink::default();
    for line in text.lines().map(str::trim) {
        let Some((k, v)) = line.split_once(": ") else { continue };
        match k {
            "SSID" => l.ssid = Some(unescape(v)).filter(|s| !s.is_empty()),
            "freq" => l.freq_mhz = v.parse::<f64>().ok().map(|f| f as u32),
            "signal" => l.signal_dbm = leading_number(v).map(|n| n as i32),
            "rx bitrate" | "tx bitrate" => {
                let rate = leading_number(v).map(|n| n as u32);
                l.rate_mbps = l.rate_mbps.max(rate);
                l.standard = l.standard.max(Some(standard_from_rate(v)));
            }
            _ => {}
        }
    }
    Some(l)
}

/// "866.7 MBit/s VHT-MCS 9 80MHz ..." -> 5. Rates without MCS are legacy 802.11a/b/g (0).
fn standard_from_rate(v: &str) -> u8 {
    if v.contains("EHT-MCS") {
        7
    } else if v.contains("HE-MCS") {
        6
    } else if v.contains("VHT-MCS") {
        5
    } else if v.contains("MCS") {
        4
    } else {
        0
    }
}

fn parse_scan(text: &str) -> Vec<WifiNetwork> {
    let mut out = vec![];
    let mut blocks = text.split("\nBSS ").map(|b| b.trim_start_matches("BSS "));
    if !text.starts_with("BSS ") {
        blocks.next();
    }
    for block in blocks {
        if let Some(n) = parse_bss(block) {
            out.push(n);
        }
    }
    out
}

fn parse_bss(block: &str) -> Option<WifiNetwork> {
    let bssid = block.get(..17)?.to_lowercase();
    let mut n = WifiNetwork { bssid: Some(bssid), ..Default::default() };
    let (mut ht, mut vht, mut he, mut eht) = (false, false, false, false);
    let (mut privacy, mut rsn_auth, mut wpa) = (false, None::<String>, false);
    let (mut ht_width, mut vht_width) = (None, None::<u32>);
    let (mut seg1, mut seg2) = (0u32, 0u32);
    let mut section = "";
    for raw in block.lines().skip(1) {
        // One tab: a field or a section header ("HT operation:", or "RSN:\t * Version: 1" with
        // its first item inline). Deeper lines are items ("* key: value") of the current section.
        let top = !raw.starts_with("\t\t");
        let line = raw.trim();
        let (header, item) = if top {
            match line.split_once(":\t") {
                Some((h, rest)) => (Some(h), rest.trim().strip_prefix("* ")),
                None => (line.strip_suffix(':'), None),
            }
        } else {
            (None, line.strip_prefix("* "))
        };
        if top {
            section = header.unwrap_or("");
        }
        match header.unwrap_or("") {
            "HT capabilities" => ht = true,
            "VHT capabilities" => vht = true,
            "WPA" => wpa = true,
            h if h.starts_with("HE capabilities") => he = true,
            h if h.starts_with("EHT capabilities") => eht = true,
            _ => {}
        }
        let field = if top && header.is_none() { Some(line) } else { item };
        let Some((k, v)) = field.and_then(|f| f.split_once(':')) else { continue };
        let (k, v) = (k.trim(), v.trim());
        match (if item.is_some() { section } else { "" }, k) {
            ("", "freq") => n.freq_mhz = v.parse::<f64>().map(|f| f as u32).unwrap_or(0),
            ("", "signal") => n.signal_dbm = leading_number(v).map(|s| s as i32),
            ("", "SSID") => n.ssid = Some(unescape(v)).filter(|s| !s.is_empty() && !s.chars().all(|c| c == '\0')),
            ("", "last seen") if v.ends_with("ms ago") => n.last_seen_ms = leading_number(v).map(|s| s as u64),
            ("", "DS Parameter set") => n.channel = v.rsplit(' ').next().and_then(|c| c.parse().ok()),
            ("", "capability") => privacy = v.contains("Privacy"),
            ("HT operation", "primary channel") => n.channel = n.channel.or(v.parse().ok()),
            ("HT operation", "secondary channel offset") => ht_width = Some(if v == "no secondary" { 20 } else { 40 }),
            ("VHT operation", "channel width") => {
                vht_width = match v.split(' ').next() {
                    Some("1") => Some(80),
                    Some("2" | "3") => Some(160),
                    _ => None,
                }
            }
            ("VHT operation", "center freq segment 1") => seg1 = v.parse().unwrap_or(0),
            ("VHT operation", "center freq segment 2") => seg2 = v.parse().unwrap_or(0),
            ("RSN", "Authentication suites") => rsn_auth = Some(v.to_string()),
            ("BSS Load", "station count") => n.stations = v.parse().ok(),
            ("BSS Load", "channel utilisation") => {
                n.utilisation_pct = v.split_once('/').and_then(|(a, b)| Some(a.parse::<u32>().ok()? * 100 / b.parse::<u32>().ok()?.max(1)))
            }
            _ => {}
        }
    }
    // VHT signals 160 MHz either directly or as 80 MHz with a second segment 8 channels away.
    if vht_width == Some(80) && seg2 != 0 && seg1.abs_diff(seg2) >= 8 {
        vht_width = Some(160);
    }
    n.width_mhz = vht_width.or(ht_width).or(Some(20));
    n.standard = if eht { 7 } else if he { 6 } else if vht { 5 } else if ht { 4 } else { 0 };
    n.band = band_for(n.freq_mhz);
    n.channel = n.channel.or_else(|| channel_for(n.freq_mhz));
    n.security = match rsn_auth.as_deref() {
        Some(a) if a.contains("SAE") && a.contains("PSK") => "WPA2/WPA3".into(),
        Some(a) if a.contains("SAE") => "WPA3".into(),
        Some(a) if a.contains("802.1X") => "WPA2-Enterprise".into(),
        Some(_) => "WPA2".into(),
        None if wpa => "WPA".into(),
        None if privacy => "WEP".into(),
        None => "Open".into(),
    };
    (n.freq_mhz > 0).then_some(n)
}

fn leading_number(v: &str) -> Option<f64> {
    v.split_whitespace().next()?.parse().ok()
}

/// `iw` prints non-printable SSID bytes as \xNN.
fn unescape(v: &str) -> String {
    let mut bytes = Vec::with_capacity(v.len());
    let b = v.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && b.get(i + 1) == Some(&b'x')
            && let Some(n) = v.get(i + 2..i + 4).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                bytes.push(n);
                i += 4;
                continue;
            }
        bytes.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Trimmed from `iw dev wlan0 scan dump` on a Raspberry Pi 4 (iw 6.9).
    const SCAN: &str = "BSS d4:50:39:00:00:99(on wlan0)
\tlast seen: 1399662.492s [boottime]
\tfreq: 2437.0
\tcapability: ESS Privacy SpectrumMgmt ShortSlotTime RadioMeasure (0x1511)
\tsignal: -49.00 dBm
\tlast seen: 1584 ms ago
\tSSID: Neighbour
\tDS Parameter set: channel 6
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Authentication suites: PSK
\tBSS Load:
\t\t * station count: 3
\t\t * channel utilisation: 127/255
\tHT capabilities:
\t\tCapabilities: 0x19ef
\tHT operation:
\t\t * primary channel: 6
\t\t * secondary channel offset: no secondary
\t\t * STA channel width: 20 MHz
\tHE capabilities:
\t\tHE MAC Capabilities (0x000801185018):
BSS 8c:30:66:00:00:7e(on wlan0)
\tfreq: 5580.0
\tcapability: ESS Privacy (0x0011)
\tsignal: -38.00 dBm
\tSSID: HomeNet
\tRSN:\t * Version: 1
\t\t * Authentication suites: PSK SAE
\tHT capabilities:
\tHT operation:
\t\t * primary channel: 116
\t\t * secondary channel offset: above
\tVHT capabilities:
\tVHT operation:
\t\t * channel width: 1 (80 MHz)
\t\t * center freq segment 1: 122
\t\t * center freq segment 2: 114
\tHE capabilities:
\tEHT capabilities:
BSS 92:30:66:00:00:7d(on wlan0)
\tfreq: 2462.0
\tcapability: ESS (0x0001)
\tsignal: -39.00 dBm
\tSSID: \\x00\\x00\\x00
";

    #[test]
    fn scan() {
        let n = parse_scan(SCAN);
        assert_eq!(n.len(), 3);
        let a = &n[0];
        assert_eq!(a.bssid.as_deref(), Some("d4:50:39:00:00:99"));
        assert_eq!((a.ssid.as_deref(), a.freq_mhz, a.band, a.channel), (Some("Neighbour"), 2437, Some("2.4 GHz"), Some(6)));
        assert_eq!((a.width_mhz, a.standard, a.signal_dbm), (Some(20), 6, Some(-49)));
        assert_eq!((a.security.as_str(), a.stations, a.utilisation_pct, a.last_seen_ms), ("WPA2", Some(3), Some(49), Some(1584)));
        let b = &n[1];
        assert_eq!((b.channel, b.width_mhz, b.standard, b.security.as_str()), (Some(116), Some(160), 7, "WPA2/WPA3"));
        let hidden = &n[2];
        assert_eq!((hidden.ssid.as_deref(), hidden.security.as_str(), hidden.channel, hidden.standard), (None, "Open", Some(11), 0));
    }

    #[test]
    fn link() {
        let text = "Connected to 8c:30:66:00:00:7e (on wlan0)
\tSSID: HomeNet
\tfreq: 5580.0
\tsignal: -45 dBm
\trx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2
\ttx bitrate: 1201.0 MBit/s 80MHz HE-MCS 11 HE-NSS 2 HE-GI 0 HE-DCM 0
";
        let l = parse_link(text).unwrap();
        assert_eq!(l.ssid.as_deref(), Some("HomeNet"));
        assert_eq!((l.freq_mhz, l.signal_dbm, l.rate_mbps, l.standard), (Some(5580), Some(-45), Some(1201), Some(6)));
        assert_eq!(parse_link("Not connected.\n"), None);
        assert_eq!(standard_from_rate("54.0 MBit/s"), 0);
        assert_eq!(standard_from_rate("300.0 MBit/s MCS 15 40MHz short GI"), 4);
        assert_eq!(standard_from_rate("2882.4 MBit/s 160MHz EHT-MCS 13 EHT-NSS 2"), 7);
    }

    #[test]
    fn unescapes_ssid() {
        assert_eq!(unescape("Caf\\xc3\\xa9"), "Café");
    }
}
