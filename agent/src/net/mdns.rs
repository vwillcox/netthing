//! mDNS / DNS-SD (Bonjour) discovery and agent advertisement.

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const AGENT_SERVICE: &str = "_netthing._tcp.local.";

/// Service types worth browsing for device recognition.
const SERVICE_TYPES: &[&str] = &[
    "_services._dns-sd._udp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_companion-link._tcp.local.",
    "_googlecast._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_ipp._tcp.local.",
    "_ipps._tcp.local.",
    "_printer._tcp.local.",
    "_pdl-datastream._tcp.local.",
    "_scanner._tcp.local.",
    "_uscan._tcp.local.",
    "_smb._tcp.local.",
    "_afpovertcp._tcp.local.",
    "_adisk._tcp.local.",
    "_device-info._tcp.local.",
    "_ssh._tcp.local.",
    "_sftp-ssh._tcp.local.",
    "_http._tcp.local.",
    "_https._tcp.local.",
    "_workstation._tcp.local.",
    "_homekit._tcp.local.",
    "_hap._tcp.local.",
    "_hap._udp.local.",
    "_matter._tcp.local.",
    "_matterc._udp.local.",
    "_sonos._tcp.local.",
    "_amzn-wplay._tcp.local.",
    "_hue._tcp.local.",
    "_home-assistant._tcp.local.",
    "_esphomelib._tcp.local.",
    "_androidtvremote2._tcp.local.",
    "_nvstream._tcp.local.",
    "_plexmediasvr._tcp.local.",
    "_sleep-proxy._udp.local.",
    "_meshcop._udp.local.",
    "_rdlink._tcp.local.",
    "_mediaremotetv._tcp.local.",
    "_touch-able._tcp.local.",
    "_daap._tcp.local.",
    "_ptp._tcp.local.",
    "_rfb._tcp.local.",
    "_axis-video._tcp.local.",
    "_octoprint._tcp.local.",
    "_elg._tcp.local.",
    "_shelly._tcp.local.",
    "_nut._tcp.local.",
    "_netthing._tcp.local.",
];

#[derive(Debug, Default, Clone)]
pub struct MdnsHost {
    pub hostname: Option<String>,
    pub services: Vec<String>,
    pub txt: HashMap<String, String>,
}

/// Browse common service types for `duration` and group results by IP.
pub async fn discover(duration: Duration) -> HashMap<IpAddr, MdnsHost> {
    tokio::task::spawn_blocking(move || discover_blocking(duration))
        .await
        .unwrap_or_default()
}

fn discover_blocking(duration: Duration) -> HashMap<IpAddr, MdnsHost> {
    let mut hosts: HashMap<IpAddr, MdnsHost> = HashMap::new();
    let Ok(daemon) = ServiceDaemon::new() else {
        return hosts;
    };
    let mut receivers = Vec::new();
    for ty in SERVICE_TYPES {
        if let Ok(rx) = daemon.browse(ty) {
            receivers.push(rx);
        }
    }
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        let mut got_any = false;
        for rx in &receivers {
            while let Ok(event) = rx.try_recv() {
                got_any = true;
                if let ServiceEvent::ServiceResolved(svc) = event {
                    let service_label = svc
                        .ty_domain
                        .trim_end_matches(".local.")
                        .trim_start_matches('_')
                        .replace("._tcp", "")
                        .replace("._udp", "");
                    let instance = svc
                        .fullname
                        .strip_suffix(&format!(".{}", svc.ty_domain))
                        .unwrap_or(&svc.fullname)
                        .replace("\\032", " ");
                    for addr in &svc.addresses {
                        let ip = addr.to_ip_addr();
                        let entry = hosts.entry(ip).or_default();
                        if entry.hostname.is_none() && !svc.host.is_empty() {
                            // Some devices end their name with stray white space ("hisensetv\n.local.").
                            entry.hostname = Some(svc.host.trim_end_matches('.').trim_end_matches(".local").trim().to_string());
                        }
                        let label = format!("{service_label}: {instance}");
                        if !entry.services.contains(&label) {
                            entry.services.push(label);
                        }
                        for p in svc.txt_properties.iter() {
                            let val = p.val_str();
                            if !val.is_empty() && val.len() < 200 {
                                entry.txt.insert(p.key().to_string(), val.to_string());
                            }
                        }
                    }
                }
            }
        }
        if !got_any {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = daemon.shutdown();
    hosts
}

/// Advertise this agent so mobile apps can find it without typing an IP.
pub fn advertise(ip: IpAddr, port: u16) -> Option<ServiceDaemon> {
    let daemon = ServiceDaemon::new().ok()?;
    let host = hostname();
    let props = [("version", env!("CARGO_PKG_VERSION")), ("path", "/api")];
    let info = ServiceInfo::new(AGENT_SERVICE, &host, &format!("{host}.local."), ip, port, &props[..]).ok()?;
    daemon.register(info).ok()?;
    Some(daemon)
}

/// The MAC address in a workstation record's name ("pi [dc:a6:32:01:02:03]", as Avahi publishes
/// one per interface), when the host has exactly one.
pub fn workstation_mac(services: &[String]) -> Option<String> {
    let macs: std::collections::HashSet<String> = services
        .iter()
        .filter_map(|s| s.strip_prefix("workstation: "))
        .filter_map(|s| s.rsplit_once('[')?.1.strip_suffix(']'))
        .filter_map(super::normalize_mac)
        .collect();
    if macs.len() == 1 { macs.into_iter().next() } else { None }
}

pub fn hostname() -> String {
    dns_lookup::get_hostname()
        .ok()
        .map(|s| s.trim().trim_end_matches(".local").to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "netthing".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workstation_macs() {
        let one = vec!["smb: NAS".to_string(), "workstation: nas [6c:1f:f7:00:00:59]".to_string()];
        assert_eq!(workstation_mac(&one).as_deref(), Some("6c:1f:f7:00:00:59"));
        // The all-zero one is skipped; two real ones are ambiguous.
        let many = vec!["workstation: raspberrypi [00:00:00:00:00:00]".to_string(), "workstation: raspberrypi [dc:a6:32:00:00:63]".to_string(), "workstation: raspberrypi [ce:55:eb:00:00:4f]".to_string()];
        assert_eq!(workstation_mac(&many), None);
    }
}
