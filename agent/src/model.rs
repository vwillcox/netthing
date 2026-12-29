use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A device on the local network, keyed by MAC address (or IP when the MAC is unknown).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Device {
    pub id: String,
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    /// Guessed category, e.g. "phone", "printer", "router".
    pub kind: String,
    pub model: Option<String>,
    pub os: Option<String>,
    /// User supplied name; overrides everything else in UIs.
    pub custom_name: Option<String>,
    /// User override for `kind`.
    pub custom_kind: Option<String>,
    pub notes: Option<String>,
    pub online: bool,
    /// Device the user has acknowledged; unknown devices raise "new device" alerts.
    pub known: bool,
    /// Alert when this device goes offline / comes back online.
    pub watch: bool,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub latency_ms: Option<f64>,
    pub open_ports: Vec<u16>,
    /// mDNS / SSDP / NetBIOS service names advertised by the device.
    pub services: Vec<String>,
    /// Extra facts gathered during recognition (TXT records, UPnP descriptions, ...).
    pub info: BTreeMap<String, String>,
    /// Recent ping round trips in ms, newest last; their spread hints at wired vs Wi-Fi.
    pub latency_samples: Vec<f64>,
    /// How the device is connected, derived each scan from `info`, the MAC and ping timing.
    pub connection: Option<Connection>,
    /// IPv6 addresses seen for the device (from the neighbour table).
    pub ipv6: Vec<String>,
    /// The network it was last seen on ("192.168.20.0/24"): the agent's own, or one behind the router.
    pub network: Option<String>,
}

/// How a device reaches the network.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Connection {
    /// "wifi" or "wired".
    pub medium: String,
    /// "reported" (the device, SNMP or the agent says so), "inferred" (hardware or MAC facts)
    /// or "likely" (ping timing).
    pub confidence: String,
    /// Why we think so, for the UI.
    pub reason: String,
    /// Negotiated wired speed, or the Wi-Fi link rate, in Mbit/s.
    pub speed_mbps: Option<u32>,
    /// 4 (802.11n) to 7 (802.11be); 0 for older standards.
    pub wifi_standard: Option<u8>,
    pub band: Option<String>,
    pub channel: Option<u32>,
    pub signal_dbm: Option<i32>,
    pub ssid: Option<String>,
    /// The switch port this device is plugged into, when it announces it (LLDP).
    pub uplink: Option<String>,
}

impl Device {
    pub fn display_name(&self) -> String {
        self.custom_name
            .clone()
            .or_else(|| self.model.clone())
            .or_else(|| self.hostname.clone())
            .or_else(|| self.vendor.clone())
            .or_else(|| self.ip.clone())
            .unwrap_or_else(|| self.id.clone())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    pub ts: DateTime<Utc>,
    /// new_device | online | offline | ip_changed | internet_down | internet_up | scan_complete | speedtest
    pub kind: String,
    pub device_id: Option<String>,
    pub message: String,
    /// Notification title when the user's settings make this event an alert. Set on live
    /// events only (not stored), so the app can show local alerts without its own rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub interface: String,
    pub local_ip: String,
    pub cidr: String,
    pub mac: Option<String>,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub dns_servers: Vec<String>,
    pub link_speed_mbps: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InternetInfo {
    pub public_ip: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub online: bool,
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedTestResult {
    pub ts: DateTime<Utc>,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub latency_ms: f64,
    pub jitter_ms: f64,
    pub server: String,
    /// Median latency while the line was saturated; well above `latency_ms` means bufferbloat.
    #[serde(default)]
    pub loaded_latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub service: String,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResult {
    pub host: String,
    pub sent: u32,
    pub received: u32,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub samples: Vec<Option<f64>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hop {
    pub ttl: u32,
    pub host: Option<String>,
    pub rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub severity: String,
    pub title: String,
    pub detail: String,
}
