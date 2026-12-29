use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Address the HTTP API / web UI listens on.
    pub listen: String,
    /// Bearer token required by the API. Generated on first run.
    pub token: String,
    /// Seconds between background scans.
    pub scan_interval_secs: u64,
    /// Seconds between internet connectivity checks.
    pub internet_check_secs: u64,
    /// Force a specific interface name instead of the default route interface.
    pub interface: Option<String>,
    /// Hosts this many consecutive missed scans are marked offline.
    pub offline_after_missed_scans: u32,
    /// Optional webhook (POSTed JSON) for alerts.
    pub webhook_url: Option<String>,
    /// Optional ntfy.sh (or self hosted ntfy) topic URL for push notifications.
    pub ntfy_url: Option<String>,
    /// Alert when an unknown device joins.
    pub alert_new_device: bool,
    /// Alert on internet outages.
    pub alert_internet: bool,
    /// Ports probed on every device during a full scan.
    pub quick_ports: Vec<u16>,
    /// Advertise the agent over mDNS so the mobile app can find it.
    pub advertise_mdns: bool,
    /// Alert when a device moves to a different IP address.
    pub alert_ip_change: bool,
    /// Alert when any known device goes offline or comes back, not just watched ones.
    pub alert_all_devices: bool,
    /// Quiet hours, local time "HH:MM". Both must be set; the window may cross midnight.
    pub quiet_start: Option<String>,
    pub quiet_end: Option<String>,
    /// Seconds between scans during quiet hours; 0 pauses interval scans.
    pub quiet_scan_interval_secs: u64,
    /// Don't send alerts during quiet hours; they're dropped, not queued (events are still recorded).
    pub quiet_mute_alerts: bool,
    /// Extra scans at these local times ("HH:MM"), quiet hours or not.
    pub scan_times: Vec<String>,
    /// Re-probe ports on already known devices at most this often; new devices are probed at once.
    pub port_scan_interval_secs: u64,
    /// SNMP community to read devices' own interface details with; None turns SNMP off.
    pub snmp_community: Option<String>,
    /// Other networks to scan as well as the agent's own, e.g. "192.168.20.0/24": VLANs behind the
    /// router (an IoT or guest network) that the agent can reach but isn't attached to.
    pub extra_networks: Vec<String>,
    /// Look for the router's other networks itself (they are scanned too, like `extra_networks`).
    pub discover_networks: bool,
    /// List the Bluetooth devices the agent's own radio hears, with each scan (Linux, BlueZ).
    pub bluetooth_scan: bool,
    /// HTTPS address the agent is reachable at from outside (via a reverse proxy), e.g.
    /// "https://netthing.example.com". The app learns it and uses it when away from home.
    pub public_url: Option<String>,
}

/// A day is as slow as any of the background intervals usefully gets; a week leaves room.
pub const MAX_INTERVAL_SECS: u64 = 7 * 24 * 3600;

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:7878".into(),
            token: String::new(),
            scan_interval_secs: 300,
            internet_check_secs: 60,
            interface: None,
            offline_after_missed_scans: 2,
            webhook_url: None,
            ntfy_url: None,
            alert_new_device: true,
            alert_internet: true,
            quick_ports: vec![
                21, 22, 23, 53, 80, 139, 443, 445, 515, 548, 554, 631, 1883, 3389, 5000, 5353,
                7000, 8008, 8009, 8080, 8443, 9100, 32400, 62078,
            ],
            advertise_mdns: true,
            alert_ip_change: true,
            alert_all_devices: false,
            quiet_start: None,
            quiet_end: None,
            quiet_scan_interval_secs: 0,
            quiet_mute_alerts: false,
            scan_times: vec![],
            port_scan_interval_secs: 3600,
            public_url: None,
            snmp_community: Some("public".into()),
            extra_networks: vec![],
            discover_networks: true,
            bluetooth_scan: true,
        }
    }
}

pub fn data_dir(override_dir: Option<&Path>) -> PathBuf {
    match override_dir {
        Some(d) => d.to_path_buf(),
        None => dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("netthing"),
    }
}

impl Config {
    pub fn load_or_create(dir: &Path) -> Result<Config> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = dir.join("config.json");
        let mut cfg: Config = if path.exists() {
            serde_json::from_str(&std::fs::read_to_string(&path)?)
                .with_context(|| format!("parsing {}", path.display()))?
        } else {
            Config::default()
        };
        if let Err(e) = cfg.validate() {
            tracing::warn!("{}: {e}; that setting is ignored until fixed", path.display());
        }
        if cfg.token.is_empty() {
            cfg.token = new_token();
            cfg.save(dir)?;
        } else if !path.exists() {
            cfg.save(dir)?;
        }
        Ok(cfg)
    }

    /// Checks what serde can't. The API refuses an invalid change; a hand edit is only warned about.
    pub fn validate(&self) -> Result<(), String> {
        let times = [&self.quiet_start, &self.quiet_end].into_iter().flatten().chain(&self.scan_times);
        for t in times {
            if crate::schedule::parse_hhmm(t).is_none() {
                return Err(format!("invalid time {t:?}, expected HH:MM"));
            }
        }
        for n in &self.extra_networks {
            if crate::net::subnets::Subnet::parse(n).is_none() {
                return Err(format!("invalid network {n:?}, expected an address and prefix such as 192.168.20.0/24"));
            }
        }
        let ranges = [
            ("scan_interval_secs", self.scan_interval_secs, 30, MAX_INTERVAL_SECS),
            ("internet_check_secs", self.internet_check_secs, 10, MAX_INTERVAL_SECS),
            ("quiet_scan_interval_secs", self.quiet_scan_interval_secs, 0, MAX_INTERVAL_SECS),
            ("port_scan_interval_secs", self.port_scan_interval_secs, 0, MAX_INTERVAL_SECS),
            ("offline_after_missed_scans", self.offline_after_missed_scans.into(), 1, 1000),
        ];
        for (name, value, min, max) in ranges {
            if !(min..=max).contains(&value) {
                return Err(format!("{name} must be between {min} and {max}"));
            }
        }
        for (name, len, max) in [("quick_ports", self.quick_ports.len(), 1024), ("extra_networks", self.extra_networks.len(), 32), ("scan_times", self.scan_times.len(), 48)] {
            if len > max {
                return Err(format!("{name} can have at most {max} entries"));
            }
        }
        for (name, url) in [("webhook URL", &self.webhook_url), ("ntfy URL", &self.ntfy_url)] {
            if url.as_ref().is_some_and(|u| !reqwest::Url::parse(u).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))) {
                return Err(format!("the {name} must be an http:// or https:// address"));
            }
        }
        if self.quiet_start.is_some() != self.quiet_end.is_some() {
            return Err("set both the start and end of quiet hours, or neither".into());
        }
        if let Some(u) = &self.public_url {
            let ok = reqwest::Url::parse(u).is_ok_and(|u| {
                u.scheme() == "https" && u.host_str().is_some_and(|h| !h.is_empty()) && u.query().is_none() && u.fragment().is_none()
            });
            if !ok {
                return Err("the public URL must be an https:// address, e.g. https://netthing.example.com".into());
            }
        }
        Ok(())
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        use std::io::Write;
        // Written beside the real file and moved over it: it holds the token, so it's never
        // readable by others, and losing power half way can't leave a broken config behind.
        let tmp = dir.join("config.json.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dir.join("config.json"))?;
        Ok(())
    }
}

pub fn new_token() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    (0..32)
        .map(|_| {
            let n: u8 = rng.random_range(0..62);
            (match n {
                0..=9 => b'0' + n,
                10..=35 => b'a' + n - 10,
                _ => b'A' + n - 36,
            }) as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ranges_and_urls() {
        assert_eq!(Config::default().validate(), Ok(()));
        let bad = |f: fn(&mut Config)| {
            let mut c = Config::default();
            f(&mut c);
            c.validate().is_err()
        };
        assert!(bad(|c| c.scan_interval_secs = u64::MAX));
        assert!(bad(|c| c.internet_check_secs = 0));
        assert!(bad(|c| c.offline_after_missed_scans = 0));
        assert!(bad(|c| c.quick_ports = vec![80; 2000]));
        assert!(bad(|c| c.webhook_url = Some("file:///etc/passwd".into())));
        assert!(bad(|c| c.public_url = Some("http://example.com".into())));
        assert!(!bad(|c| c.ntfy_url = Some("https://ntfy.sh/topic".into())));
    }

    #[test]
    fn saves_privately_and_reloads() {
        let dir = std::env::temp_dir().join(format!("netthing-config-test-{}", new_token()));
        let first = Config::load_or_create(&dir).unwrap();
        assert_eq!(first.token.len(), 32);
        first.save(&dir).unwrap();
        assert_eq!(Config::load_or_create(&dir).unwrap().token, first.token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("config.json")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(!dir.join("config.json.tmp").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
