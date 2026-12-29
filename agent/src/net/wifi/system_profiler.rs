//! Wi-Fi on macOS, via `system_profiler SPAirPortDataType -json` (the `airport` tool went in
//! macOS 14.4): the link, and the networks the system's last scan heard. It gives no BSSIDs, and
//! recent versions withhold network names ("<redacted>") from programs without Location Services
//! access.

use super::{freq_for, security_label, standard_from_phy, WifiLink, WifiNetwork};
use serde_json::Value;

async fn airport_data() -> Option<Value> {
    let out = tokio::process::Command::new("/usr/sbin/system_profiler")
        .args(["SPAirPortDataType", "-json"])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

pub async fn link(iface: &str) -> Option<WifiLink> {
    parse_link(&airport_data().await?, iface)
}

pub async fn scan(iface: &str) -> Option<Vec<WifiNetwork>> {
    let now = chrono::Utc::now();
    let mut networks = parse_scan(&airport_data().await?, iface)?;
    for n in &mut networks {
        n.seen_at = Some(now);
    }
    Some(networks)
}

/// The entry for `iface` ("en0"), unless its radio is off.
fn interface<'a>(data: &'a Value, iface: &str) -> Option<&'a Value> {
    let i = data["SPAirPortDataType"]
        .as_array()?
        .iter()
        .filter_map(|s| s["spairport_airport_interfaces"].as_array())
        .flatten()
        .find(|i| i["_name"] == iface)?;
    (i["spairport_status_information"] != "spairport_status_off").then_some(i)
}

fn parse_link(data: &Value, iface: &str) -> Option<WifiLink> {
    let current = interface(data, iface)?.get("spairport_current_network_information")?;
    let n = parse_network(current)?;
    Some(WifiLink {
        ssid: n.ssid,
        freq_mhz: Some(n.freq_mhz),
        signal_dbm: n.signal_dbm,
        rate_mbps: current["spairport_network_rate"].as_f64().map(|r| r as u32),
        standard: current["spairport_network_phymode"].as_str().map(standard_from_phy),
    })
}

/// The network the agent is on, then the others it heard.
fn parse_scan(data: &Value, iface: &str) -> Option<Vec<WifiNetwork>> {
    let i = interface(data, iface)?;
    let others = i["spairport_airport_other_local_wireless_networks"].as_array().into_iter().flatten();
    Some(i.get("spairport_current_network_information").into_iter().chain(others).filter_map(parse_network).collect())
}

/// One network: `_name` is its name, and "spairport_network_channel" is "149 (5GHz, 80MHz)"
/// (just the number on older versions).
fn parse_network(v: &Value) -> Option<WifiNetwork> {
    let channel_text = match &v["spairport_network_channel"] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let channel: u32 = channel_text.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    let detail = channel_text.split_once('(').map_or("", |(_, d)| d);
    let band = if detail.contains("6GHz") {
        "6 GHz"
    } else if detail.contains("5GHz") || (!detail.contains("2GHz") && channel > 14) {
        "5 GHz"
    } else {
        "2.4 GHz"
    };
    let name = v["_name"].as_str().unwrap_or_default();
    let withheld = name == "<redacted>";
    Some(WifiNetwork {
        ssid: Some(name.to_string()).filter(|s| !s.is_empty() && !withheld),
        name_withheld: withheld,
        freq_mhz: freq_for(band, channel),
        band: Some(band),
        channel: Some(channel),
        width_mhz: detail.split([',', ' ', ')']).find_map(|w| w.strip_suffix("MHz")?.parse().ok()),
        standard: v["spairport_network_phymode"].as_str().map_or(0, standard_from_phy),
        // "-52 dBm / -92 dBm": signal, then noise.
        signal_dbm: v["spairport_signal_noise"].as_str().and_then(|s| s.split_whitespace().next()?.parse().ok()),
        security: v["spairport_security_mode"]
            .as_str()
            .map(|m| security_label(m.trim_start_matches("spairport_security_mode_")))
            .unwrap_or_default(),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shaped like `system_profiler SPAirPortDataType -json` on macOS 14, trimmed.
    const DATA: &str = r#"{"SPAirPortDataType": [{
      "spairport_airport_interfaces": [
        {
          "_name": "en0",
          "spairport_status_information": "spairport_status_connected",
          "spairport_supported_phymodes": "802.11 a/b/g/n/ac/ax",
          "spairport_current_network_information": {
            "_name": "HomeNet",
            "spairport_network_channel": "149 (5GHz, 80MHz)",
            "spairport_network_phymode": "802.11ax",
            "spairport_network_rate": 864,
            "spairport_network_type": "spairport_network_type_station",
            "spairport_security_mode": "spairport_security_mode_wpa3_transition",
            "spairport_signal_noise": "-52 dBm / -92 dBm"
          },
          "spairport_airport_other_local_wireless_networks": [
            {
              "_name": "Neighbour",
              "spairport_network_channel": "6 (2GHz, 20MHz)",
              "spairport_network_phymode": "802.11b/g/n",
              "spairport_security_mode": "spairport_security_mode_wpa2_personal",
              "spairport_signal_noise": "-80 dBm / -94 dBm"
            },
            {
              "_name": "<redacted>",
              "spairport_network_channel": 36,
              "spairport_network_phymode": "802.11a/n/ac",
              "spairport_security_mode": "spairport_security_mode_none"
            }
          ]
        },
        { "_name": "awdl0", "spairport_status_information": "spairport_status_disconnected" }
      ]
    }]}"#;

    #[test]
    fn link_and_scan() {
        let data: Value = serde_json::from_str(DATA).unwrap();
        let l = parse_link(&data, "en0").unwrap();
        assert_eq!(l.ssid.as_deref(), Some("HomeNet"));
        assert_eq!((l.freq_mhz, l.signal_dbm, l.rate_mbps, l.standard), (Some(5745), Some(-52), Some(864), Some(6)));
        assert_eq!(parse_link(&data, "awdl0"), None);

        let n = parse_scan(&data, "en0").unwrap();
        assert_eq!(n.len(), 3);
        assert_eq!((n[0].band, n[0].channel, n[0].width_mhz, n[0].security.as_str()), (Some("5 GHz"), Some(149), Some(80), "WPA2/WPA3"));
        let b = &n[1];
        assert_eq!((b.ssid.as_deref(), b.bssid.as_deref(), b.freq_mhz, b.band), (Some("Neighbour"), None, 2437, Some("2.4 GHz")));
        assert_eq!((b.width_mhz, b.standard, b.signal_dbm, b.security.as_str()), (Some(20), 4, Some(-80), "WPA2"));
        let c = &n[2];
        assert_eq!((c.ssid.as_deref(), c.name_withheld, c.band, c.channel, c.width_mhz), (None, true, Some("5 GHz"), Some(36), None));
        assert_eq!((c.standard, c.signal_dbm, c.security.as_str()), (5, None, "Open"));
    }

    #[test]
    fn radio_off() {
        let data: Value = serde_json::from_str(r#"{"SPAirPortDataType": [{"spairport_airport_interfaces": [
            {"_name": "en0", "spairport_status_information": "spairport_status_off"}]}]}"#).unwrap();
        assert_eq!(parse_scan(&data, "en0"), None);
    }
}
