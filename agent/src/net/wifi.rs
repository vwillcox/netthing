//! Wi-Fi details from the agent's own radio: the link the agent is on, and the networks it can
//! hear. Each OS has its own source: `iw` on Linux, `system_profiler` on macOS and `netsh` on
//! Windows. None of them needs privileges; they read what the system's own scans found.

use serde::Serialize;

#[cfg(any(not(any(target_os = "macos", windows)), test))]
#[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
mod iw;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
mod netsh;
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod system_profiler;

#[cfg(not(any(target_os = "macos", windows)))]
pub use iw::{link, scan, watch_scans, wireless_interface};
#[cfg(windows)]
pub use netsh::{link, scan};
#[cfg(target_os = "macos")]
pub use system_profiler::{link, scan};

/// The agent's own Wi-Fi connection.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WifiLink {
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub signal_dbm: Option<i32>,
    /// The better of the receive and transmit rates.
    pub rate_mbps: Option<u32>,
    pub standard: Option<u8>,
}

/// A network heard by the agent's radio.
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct WifiNetwork {
    /// None where the OS doesn't report it (macOS).
    pub bssid: Option<String>,
    /// None for hidden networks, and for names the OS withholds (see `name_withheld`).
    pub ssid: Option<String>,
    /// The OS hides network names from programs without location access (recent macOS).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub name_withheld: bool,
    pub freq_mhz: u32,
    pub band: Option<&'static str>,
    pub channel: Option<u32>,
    pub width_mhz: Option<u32>,
    /// Highest standard the access point advertises: 4 (n) to 7 (be); 0 for older.
    pub standard: u8,
    pub signal_dbm: Option<i32>,
    pub security: String,
    /// Clients on this access point and how busy its channel is, when it advertises them.
    pub stations: Option<u32>,
    pub utilisation_pct: Option<u32>,
    pub last_seen_ms: Option<u64>,
    /// When the agent last heard it (set when results are collected).
    pub seen_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Broadcast by the local router (or another access point with one of its network names).
    pub yours: bool,
}

/// The first wireless interface, as netdev knows it: from SystemConfiguration on macOS ("en0"),
/// and by adapter type on Windows, where it's the adapter's friendly name ("Wi-Fi") as netsh
/// prints it.
#[cfg(any(target_os = "macos", windows))]
pub fn wireless_interface() -> Option<String> {
    use netdev::interface::types::InterfaceType;
    let mut radios: Vec<String> = netdev::get_interfaces()
        .into_iter()
        .filter(|i| i.if_type == InterfaceType::Wireless80211)
        .map(|i| if cfg!(windows) { i.friendly_name.unwrap_or(i.name) } else { i.name })
        .collect();
    radios.sort();
    radios.into_iter().next()
}

/// macOS and Windows have no scan events to follow, so their latest scan results (which the
/// system refreshes every minute or two) are read on a timer instead.
#[cfg(any(target_os = "macos", windows))]
pub async fn watch_scans(_iface: &str, mut on_scan: impl FnMut()) {
    let mut every = tokio::time::interval(std::time::Duration::from_secs(120));
    loop {
        every.tick().await;
        on_scan();
    }
}

/// Centre frequency of a channel in a band.
#[cfg(any(target_os = "macos", windows, test))]
fn freq_for(band: &str, channel: u32) -> u32 {
    match band {
        "2.4 GHz" if channel == 14 => 2484,
        "2.4 GHz" => 2407 + 5 * channel,
        "6 GHz" => 5950 + 5 * channel,
        _ => 5000 + 5 * channel,
    }
}

/// The highest standard in a PHY mode as macOS and Windows name it ("802.11ax", "802.11a/n/ac").
#[cfg(any(target_os = "macos", windows, test))]
fn standard_from_phy(phy: &str) -> u8 {
    let modes = phy.trim().trim_start_matches("802.11").split('/');
    modes.map(|m| match m.trim() { "be" => 7, "ax" => 6, "ac" => 5, "n" => 4, _ => 0 }).max().unwrap_or(0)
}

/// The same security labels as `iw` gives, from macOS's and Windows' names for them
/// ("wpa3_transition", "WPA2-Personal").
#[cfg(any(target_os = "macos", windows, test))]
fn security_label(name: &str) -> String {
    let n = name.to_lowercase();
    let label = if n.contains("enterprise") || n.contains("802.1x") {
        if n.contains("wpa3") { "WPA3-Enterprise" } else { "WPA2-Enterprise" }
    } else if n.contains("transition") || (n.contains("wpa2") && n.contains("wpa3")) {
        "WPA2/WPA3"
    } else if n.contains("wpa3") {
        "WPA3"
    } else if n.contains("wpa2") {
        "WPA2"
    } else if n.contains("wpa") {
        "WPA"
    } else if n.contains("wep") {
        "WEP"
    } else if n.contains("owe") {
        "OWE"
    } else if n == "open" || n == "none" {
        "Open"
    } else {
        name
    };
    label.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phy_and_security_names() {
        assert_eq!(standard_from_phy("802.11ax"), 6);
        assert_eq!(standard_from_phy("802.11a/n/ac"), 5);
        assert_eq!(standard_from_phy("802.11g"), 0);
        assert_eq!(standard_from_phy("802.11be"), 7);
        assert_eq!(security_label("WPA2-Personal"), "WPA2");
        assert_eq!(security_label("wpa3_transition"), "WPA2/WPA3");
        assert_eq!(security_label("wpa2_enterprise"), "WPA2-Enterprise");
        assert_eq!(security_label("Open"), "Open");
        assert_eq!(security_label("none"), "Open");
        assert_eq!((freq_for("2.4 GHz", 6), freq_for("5 GHz", 36), freq_for("6 GHz", 37)), (2437, 5180, 6135));
    }
}
