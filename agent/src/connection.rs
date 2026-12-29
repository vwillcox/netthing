//! Works out how each device is connected (wired or Wi-Fi, speed, Wi-Fi standard) from facts
//! other modules record in `Device::info`, the MAC address and ping timing. Nothing here asks the
//! router: every fact comes from the device itself or from what the agent can observe.
//!
//! Facts, by `info` key:
//! - `link_medium` ("wired"/"wifi"), `link_speed_mbps`, `link_source`: the device's own interface
//!   table (SNMP) or the agent's machine.
//! - `wifi_rssi`, `wifi_ssid`, `wifi_standard`, `wifi_band`, `wifi_channel`, `wifi_link_mbps`,
//!   `wifi_source`: Wi-Fi details the device reported (Kasa, WiZ, Shelly, Tasmota, the phone app).
//! - `wifi_chip`: the radio chip, when a device names it (Tasmota).
//! - `lldp_uplink`: the switch port the agent's machine is plugged into.

use crate::model::{Connection, Device};

/// Makers whose network chips are Wi-Fi only (no Ethernet), as they appear in the IEEE registry.
const WIFI_ONLY_VENDORS: &[&str] = &["espressif", "tuya", "beken", "bouffalo", "realtek semiconductor"];
/// ESP8266/ESP32 radios: 802.11n on 2.4 GHz only. Newer ESP32-C5/C6 parts add Wi-Fi 6.
const ESP_VENDOR: &str = "espressif";
/// Device kinds that don't have an Ethernet port.
const WIFI_ONLY_KINDS: &[&str] = &["phone", "tablet", "watch", "smart_plug", "light"];
/// How many recent ping samples to keep per device.
pub const LATENCY_SAMPLES: usize = 12;

pub fn derive(d: &Device, agent_wired: bool) -> Option<Connection> {
    let info = |k: &str| d.info.get(k).map(String::as_str);
    let num = |k: &str| info(k).and_then(|v| v.parse::<f64>().ok());
    let mut c = Connection {
        speed_mbps: num("link_speed_mbps").or(num("wifi_link_mbps")).map(|v| v as u32),
        wifi_standard: num("wifi_standard").map(|v| v as u8),
        band: info("wifi_band").map(str::to_string),
        channel: num("wifi_channel").map(|v| v as u32),
        signal_dbm: num("wifi_rssi").map(|v| v as i32),
        ssid: info("wifi_ssid").map(str::to_string),
        uplink: info("lldp_uplink").map(str::to_string),
        ..Default::default()
    };
    let vendor = d.vendor.as_deref().unwrap_or("").to_lowercase();
    let kind = d.custom_kind.as_deref().unwrap_or(&d.kind);
    let reported_wifi = ["wifi_rssi", "wifi_standard", "wifi_band", "wifi_link_mbps"].iter().any(|k| info(k).is_some());

    let (medium, confidence, reason) = if let Some(m @ ("wired" | "wifi")) = info("link_medium") {
        (m, "reported", format!("reported by {}", info("link_source").unwrap_or("the device")))
    } else if reported_wifi {
        ("wifi", "reported", format!("reported by {}", info("wifi_source").unwrap_or("the device")))
    } else if d.mac.as_deref().is_some_and(crate::oui::is_randomized) {
        ("wifi", "inferred", "uses a private (randomized) MAC address, which devices only do on Wi-Fi".to_string())
    } else if let Some(v) = WIFI_ONLY_VENDORS.iter().find(|v| vendor.contains(**v)) {
        let maker = d.vendor.as_deref().unwrap_or(v);
        ("wifi", "inferred", format!("{maker} network chips are Wi-Fi only"))
    } else if WIFI_ONLY_KINDS.contains(&kind) {
        ("wifi", "inferred", format!("a {} has no Ethernet port", kind.replace('_', " ")))
    } else if let Some((m, why)) = agent_wired.then(|| from_timing(&d.latency_samples)).flatten() {
        (m, "likely", why)
    } else {
        return None;
    };
    c.medium = medium.to_string();
    c.confidence = confidence.to_string();
    c.reason = reason;
    if c.medium == "wifi" && vendor.contains(ESP_VENDOR) && c.wifi_standard.is_none() {
        let chip = info("wifi_chip").unwrap_or("").to_uppercase();
        if !chip.contains("C5") && !chip.contains("C6") {
            c.wifi_standard = Some(4);
            c.band.get_or_insert_with(|| "2.4 GHz".into());
        }
    }
    Some(c)
}

/// Wired LAN answers in well under a millisecond and evenly; Wi-Fi is slower and spiky (radio
/// power saving, retries). Only meaningful when the agent itself is wired.
fn from_timing(samples: &[f64]) -> Option<(&'static str, String)> {
    if samples.len() < 5 {
        return None;
    }
    let mut s = samples.to_vec();
    s.sort_by(f64::total_cmp);
    let median = s[s.len() / 2];
    let p90 = s[(s.len() * 9 / 10).min(s.len() - 1)];
    if median <= 1.5 && p90 <= 3.0 {
        Some(("wired", format!("answers pings in {median:.1} ms, evenly, like a wired device")))
    } else if median >= 4.0 || p90 >= 30.0 {
        Some(("wifi", format!("answers pings in {median:.0} ms and unevenly, typical of Wi-Fi")))
    } else {
        None
    }
}

/// Wi-Fi standard from the frequency band and the rate tokens `iw`, Android or a device report.
pub fn band_for(freq_mhz: u32) -> Option<&'static str> {
    match freq_mhz {
        2400..=2500 => Some("2.4 GHz"),
        4900..=5899 => Some("5 GHz"),
        5925..=7125 => Some("6 GHz"),
        _ => None,
    }
}

/// Channel number for a centre frequency.
pub fn channel_for(freq_mhz: u32) -> Option<u32> {
    match freq_mhz {
        2484 => Some(14),
        2412..=2472 => Some((freq_mhz - 2407) / 5),
        5000..=5899 => Some((freq_mhz - 5000) / 5),
        5955..=7115 => Some((freq_mhz - 5950) / 5),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(f: impl FnOnce(&mut Device)) -> Device {
        let mut d = Device { mac: Some("b0:81:84:00:00:f0".into()), kind: "unknown".into(), ..Default::default() };
        f(&mut d);
        d
    }

    #[test]
    fn reported_beats_everything() {
        let d = dev(|d| {
            d.vendor = Some("Espressif Inc.".into());
            d.info.insert("link_medium".into(), "wired".into());
            d.info.insert("link_speed_mbps".into(), "2500".into());
            d.info.insert("link_source".into(), "SNMP".into());
        });
        let c = derive(&d, true).unwrap();
        assert_eq!((c.medium.as_str(), c.confidence.as_str(), c.speed_mbps), ("wired", "reported", Some(2500)));
        assert_eq!(c.reason, "reported by SNMP");
    }

    #[test]
    fn device_reported_wifi() {
        let d = dev(|d| {
            d.info.insert("wifi_rssi".into(), "-61".into());
            d.info.insert("wifi_source".into(), "Kasa".into());
        });
        let c = derive(&d, true).unwrap();
        assert_eq!((c.medium.as_str(), c.signal_dbm), ("wifi", Some(-61)));
    }

    #[test]
    fn inferred_from_mac_vendor_and_kind() {
        let random = dev(|d| d.mac = Some("6a:2f:00:11:22:33".into()));
        assert_eq!(derive(&random, true).unwrap().confidence, "inferred");
        let esp = derive(&dev(|d| d.vendor = Some("Espressif Inc.".into())), true).unwrap();
        assert_eq!((esp.medium.as_str(), esp.wifi_standard, esp.band.as_deref()), ("wifi", Some(4), Some("2.4 GHz")));
        let c6 = dev(|d| {
            d.vendor = Some("Espressif Inc.".into());
            d.info.insert("wifi_chip".into(), "ESP32-C6".into());
        });
        assert_eq!(derive(&c6, true).unwrap().wifi_standard, None);
        let phone = derive(&dev(|d| d.kind = "phone".into()), true).unwrap();
        assert_eq!(phone.reason, "a phone has no Ethernet port");
    }

    #[test]
    fn timing() {
        let wired = dev(|d| d.latency_samples = vec![0.3, 0.4, 0.2, 0.5, 0.3, 0.4]);
        assert_eq!(derive(&wired, true).unwrap().medium, "wired");
        assert_eq!(derive(&wired, false), None, "timing is meaningless when the agent is on Wi-Fi");
        let wifi = dev(|d| d.latency_samples = vec![3.0, 85.0, 6.0, 150.0, 4.5]);
        assert_eq!(derive(&wifi, true).unwrap().confidence, "likely");
        let unclear = dev(|d| d.latency_samples = vec![2.0, 2.5, 2.2, 1.9, 2.1]);
        assert_eq!(derive(&unclear, true), None);
        assert_eq!(derive(&dev(|d| d.latency_samples = vec![0.2; 3]), true), None, "too few samples");
    }

    #[test]
    fn bands_and_channels() {
        assert_eq!((band_for(2437), channel_for(2437)), (Some("2.4 GHz"), Some(6)));
        assert_eq!((band_for(5580), channel_for(5580)), (Some("5 GHz"), Some(116)));
        assert_eq!((band_for(5975), channel_for(5975)), (Some("6 GHz"), Some(5)));
        assert_eq!(channel_for(2484), Some(14));
    }
}
