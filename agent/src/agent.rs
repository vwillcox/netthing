//! Agent state, the full network scan pipeline and background monitoring.

use crate::classify;
use crate::config::Config;
use crate::connection;
use crate::model::{Device, Event, InternetInfo, NetworkInfo};
use crate::net::{self, dhcp::DhcpInfo, iot::IotHit, ping, subnets::Subnet};
use crate::oui::OuiDb;
use crate::store::Store;
use anyhow::Result;
use chrono::{DateTime, Utc};
use futures::StreamExt;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, broadcast};

#[derive(Debug, Clone, Serialize, Default)]
pub struct ScanStatus {
    pub running: bool,
    pub phase: String,
    pub last_scan: Option<DateTime<Utc>>,
    pub last_duration_secs: Option<f64>,
    pub devices_found: usize,
    pub method: String,
    /// The networks the last scan covered, the agent's own first.
    pub networks: Vec<ScannedNetwork>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScannedNetwork {
    pub cidr: String,
    /// "lan": the agent's own; "attached": another of its interfaces; "routed": behind the router.
    pub kind: &'static str,
    /// The interface for the agent's own networks; "configured" or "discovered" for routed ones.
    pub via: String,
    pub online: usize,
}

/// A network a scan covers.
struct Segment {
    subnet: Subnet,
    kind: &'static str,
    via: String,
    /// Whether the agent's own link to it is wired, so ping timing says something about the
    /// devices' links. Never for routed networks: the router is in the way.
    wired: bool,
}

pub struct Agent {
    pub cfg: RwLock<Config>,
    pub data_dir: PathBuf,
    pub store: Store,
    pub oui: RwLock<OuiDb>,
    pub events: broadcast::Sender<Event>,
    pub status: RwLock<ScanStatus>,
    pub internet: RwLock<InternetInfo>,
    pub network: RwLock<Option<NetworkInfo>>,
    /// DHCP announcements heard since start, by MAC (also persisted into each device's info).
    dhcp: RwLock<HashMap<String, DhcpInfo>>,
    scan_lock: Mutex<()>,
    /// When known devices last had their ports probed (see `port_scan_interval_secs`).
    last_port_sweep: RwLock<Option<Instant>>,
    /// Wakes the scan scheduler so changed settings take effect at once.
    pub schedule_changed: Notify,
    /// The switch port the agent's machine is plugged into, from its LLDP announcements.
    lldp: RwLock<Option<net::lldp::Neighbor>>,
    /// Networks the agent's own radio heard recently, by BSSID.
    wifi_heard: RwLock<HashMap<String, net::wifi::WifiNetwork>>,
    pub wifi: RwLock<Option<WifiScan>>,
    /// What the router said over UPnP at the last scan (None if it doesn't speak UPnP IGD).
    pub igd: RwLock<Option<net::igd::Igd>>,
    /// The router's other networks and its address in each, as last discovered (None: not yet).
    discovered: RwLock<Option<Vec<(Subnet, Ipv4Addr)>>>,
    /// Bluetooth devices heard during the last scan, or why there are none (None: not scanned,
    /// or turned off).
    pub bluetooth: RwLock<Option<Result<BluetoothScan, String>>>,
}

/// How long a network stays listed after the agent last heard it.
const WIFI_KEEP_MINUTES: i64 = 15;

/// How long each scan listens for Bluetooth devices; it runs alongside the rest of the scan.
const BLUETOOTH_LISTEN: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize)]
pub struct BluetoothScan {
    pub adapter: String,
    pub scanned_at: DateTime<Utc>,
    pub devices: Vec<net::bluetooth::BtDevice>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiScan {
    pub interface: String,
    pub scanned_at: DateTime<Utc>,
    pub networks: Vec<net::wifi::WifiNetwork>,
}

/// Finds the devices on a network this machine is attached to: an ARP sweep where raw sockets
/// are allowed, then pings for latency. Returns the round trips and the ARP answers.
async fn sweep_local(iface: String, src: Ipv4Addr, hosts: Vec<Ipv4Addr>, known_ips: &HashSet<Ipv4Addr>) -> (HashMap<Ipv4Addr, f64>, Result<HashMap<Ipv4Addr, String>>) {
    #[cfg(unix)]
    let arp_raw = net::arp_scan::scan(iface, src, hosts.clone()).await;
    #[cfg(not(unix))]
    let arp_raw = {
        let _ = (iface, src);
        Err::<HashMap<Ipv4Addr, String>, _>(anyhow::anyhow!("raw ARP not supported"))
    };
    // Every device on the segment answers ARP, so when the sweep worked only those (and known
    // devices, in case one missed it) are pinged, for latency. Probing the silent rest would only
    // make the kernel broadcast its own ARP for each of them.
    let targets: Vec<Ipv4Addr> = match &arp_raw {
        Ok(found) => hosts.into_iter().filter(|ip| found.contains_key(ip) || known_ips.contains(ip)).collect(),
        Err(_) => hosts,
    };
    (ping_all(targets, |_| true).await, arp_raw)
}

/// Pings each address, with the TCP fallback where `fallback` says so, and returns the round
/// trips of those that answered.
async fn ping_all(targets: Vec<Ipv4Addr>, fallback: impl Fn(Ipv4Addr) -> bool) -> HashMap<Ipv4Addr, f64> {
    futures::stream::iter(targets)
        .map(|ip| {
            let fallback = fallback(ip);
            async move {
                let (addr, timeout) = (IpAddr::V4(ip), Duration::from_millis(900));
                let rtt = if fallback { ping::probe(addr, timeout).await } else { ping::icmp_probe(addr, timeout).await };
                (ip, rtt)
            }
        })
        .buffer_unordered(256)
        .filter_map(|(ip, rtt)| async move { rtt.map(|r| (ip, r)) })
        .collect()
        .await
}

/// What a scan learned about one live address.
struct HostDetails {
    ip: Ipv4Addr,
    rdns: Option<String>,
    netbios: Option<String>,
    /// None when ports weren't re-probed this scan (see `port_scan_interval_secs`).
    ports: Option<Vec<u16>>,
    snmp: Option<net::snmp::SnmpInfo>,
    http: Option<net::http_info::HttpInfo>,
    tls: Option<net::tls_info::TlsInfo>,
    smb: Option<net::smb::SmbInfo>,
}

impl Agent {
    pub fn new(cfg: Config, data_dir: PathBuf) -> Result<Arc<Agent>> {
        let store = Store::open(&data_dir.join("netthing.db"))?;
        let oui = OuiDb::load(&data_dir);
        let (events, _) = broadcast::channel(256);
        Ok(Arc::new(Agent {
            cfg: RwLock::new(cfg),
            data_dir,
            store,
            oui: RwLock::new(oui),
            events,
            status: RwLock::new(ScanStatus::default()),
            internet: RwLock::new(InternetInfo::default()),
            network: RwLock::new(None),
            dhcp: RwLock::new(HashMap::new()),
            scan_lock: Mutex::new(()),
            last_port_sweep: RwLock::new(None),
            schedule_changed: Notify::new(),
            lldp: RwLock::new(None),
            wifi_heard: RwLock::new(HashMap::new()),
            wifi: RwLock::new(None),
            igd: RwLock::new(None),
            discovered: RwLock::new(None),
            bluetooth: RwLock::new(None),
        }))
    }

    fn set_phase(&self, phase: &str) {
        self.status.write().unwrap().phase = phase.to_string();
        tracing::debug!("scan phase: {phase}");
    }

    /// Records an event, pushes it to live subscribers and, if it's an alert, sends notifications.
    pub fn emit(self: &Arc<Self>, kind: &str, device: Option<&Device>, message: &str) {
        let mut event = match self.store.add_event(kind, device.map(|d| d.id.as_str()), message) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("failed to store event: {e}");
                return;
            }
        };
        event.alert = alert_title(&self.cfg.read().unwrap(), kind, device).map(str::to_string);
        tracing::info!("[{kind}] {message}");
        let _ = self.events.send(event.clone());
        if let Some(title) = event.alert.clone() {
            let this = self.clone();
            tokio::spawn(async move { this.deliver(&title, &event).await });
        }
    }

    async fn deliver(&self, title: &str, event: &Event) {
        let (webhook, ntfy, muted) = {
            let c = self.cfg.read().unwrap();
            (c.webhook_url.clone(), c.ntfy_url.clone(), c.quiet_mute_alerts && crate::schedule::quiet_now(&c))
        };
        if muted {
            return;
        }
        // During an outage these fail (and are logged); "Internet restored" says how long it lasted.
        let Ok(client) = net::http_client() else { return };
        if let Some(url) = webhook
            && let Err(e) = client.post(&url).json(event).send().await {
                tracing::warn!("webhook failed: {e}");
            }
        if let Some(url) = ntfy {
            let res = client
                .post(&url)
                .header("Title", title)
                .header("Tags", "satellite")
                .body(event.message.clone())
                .send()
                .await;
            if let Err(e) = res {
                tracing::warn!("ntfy failed: {e}");
            }
        }
        if let Err(e) = self.push(title, event).await {
            tracing::warn!("push failed: {e:#}");
        }
    }

    /// Sends a push notification to every registered phone, forgetting phones that have
    /// uninstalled the app and logging other failures.
    pub async fn push(&self, title: &str, event: &Event) -> Result<net::push::Outcome> {
        let tokens = self.store.push_tokens()?;
        if tokens.is_empty() {
            return Ok(Default::default());
        }
        let out = net::push::send(&net::http_client()?, &tokens, title, event).await?;
        for t in &out.gone {
            tracing::info!("forgetting a phone's push token: the app is no longer registered");
            let _ = self.store.remove_push_token(t);
        }
        for e in &out.errors {
            tracing::warn!("push to a phone failed: {e}");
        }
        Ok(out)
    }

    /// Runs a full discovery scan and merges the result into the device inventory.
    pub async fn scan(self: &Arc<Self>) -> Result<Vec<Device>> {
        let Ok(_guard) = self.scan_lock.try_lock() else {
            anyhow::bail!("a scan is already running");
        };
        let started = Instant::now();
        {
            let mut s = self.status.write().unwrap();
            s.running = true;
        }
        // In a task of its own, so a panic ends this scan and not the scheduler's loop.
        let this = self.clone();
        let result = tokio::spawn(async move { this.scan_inner().await }).await.unwrap_or_else(|e| Err(anyhow::anyhow!("the scan crashed: {e}")));
        {
            let mut s = self.status.write().unwrap();
            s.running = false;
            s.phase = "idle".into();
            if let Ok(devs) = &result {
                s.last_scan = Some(Utc::now());
                s.last_duration_secs = Some(started.elapsed().as_secs_f64());
                s.devices_found = devs.iter().filter(|d| d.online).count();
            }
        }
        if let Ok(devs) = &result {
            let _ = self.events.send(Event {
                id: 0,
                ts: Utc::now(),
                kind: "scan_complete".into(),
                device_id: None,
                message: format!("{} devices online", devs.iter().filter(|d| d.online).count()),
                alert: None,
            });
        }
        result
    }

    async fn scan_inner(self: &Arc<Self>) -> Result<Vec<Device>> {
        let (iface_name, quick_ports, offline_after, port_every, snmp_community, extra_networks, discover, bluetooth) = {
            let c = self.cfg.read().unwrap();
            (
                c.interface.clone(),
                c.quick_ports.clone(),
                c.offline_after_missed_scans,
                c.port_scan_interval_secs,
                c.snmp_community.clone(),
                c.extra_networks.clone(),
                c.discover_networks,
                c.bluetooth_scan,
            )
        };
        // Listening for Bluetooth takes a while but needs nothing else, so it runs alongside.
        let bluetooth = bluetooth.then(|| tokio::spawn(net::bluetooth::scan(BLUETOOTH_LISTEN)));
        let started = Instant::now();
        // Probing every port on every device is most of a scan's cost and ports rarely change, so
        // known devices are re-probed on a slower cycle; new addresses are always probed.
        let port_sweep = self
            .last_port_sweep
            .read()
            .unwrap()
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(port_every));
        let known = self.store.devices()?;
        let known_ids: HashSet<String> = known.iter().map(|d| d.id.clone()).collect();
        let known_ips: HashSet<Ipv4Addr> = known.iter().filter_map(|d| d.ip.as_deref()?.parse().ok()).collect();
        self.set_phase("detecting network");
        let lan = net::local_network(iface_name.as_deref())?;
        *self.network.write().unwrap() = Some(lan.info.clone());
        let hosts = lan.hosts();
        let host_link = net::host_link(&lan.iface).await;
        // Ping timing only says anything about other devices' links when ours is wired.
        let agent_wired = host_link.iter().any(|(k, v)| *k == "link_medium" && v == "wired");
        let mut segments = vec![Segment { subnet: Subnet::new(lan.ip, lan.prefix), kind: "lan", via: lan.info.interface.clone(), wired: agent_wired }];
        let mut attached = vec![];
        for (iface, ip, subnet) in net::subnets::local_extra(&lan.iface.name) {
            if segments.iter().any(|s| s.subnet.overlaps(&subnet)) {
                continue;
            }
            let wired = net::host_link(&iface).await.iter().any(|(k, v)| *k == "link_medium" && v == "wired");
            let via = iface.friendly_name.clone().unwrap_or_else(|| iface.name.clone());
            segments.push(Segment { subnet, kind: "attached", via, wired });
            attached.push((iface.name, ip, subnet));
        }
        let (routed, mut router_ips) = self.routed_networks(&extra_networks, discover, port_sweep).await;
        for (subnet, via) in routed {
            if !segments.iter().any(|s| s.subnet.overlaps(&subnet)) {
                segments.push(Segment { subnet, kind: "routed", via: via.into(), wired: false });
            }
        }
        let segment_of = |ip: Ipv4Addr| segments.iter().find(|s| s.subnet.contains(ip));
        let in_scope = |ip: &Ipv4Addr| segment_of(*ip).is_some();
        let routed_ip = |ip: Ipv4Addr| segment_of(ip).is_some_and(|s| s.kind == "routed");

        self.set_phase("discovering devices");
        net::ndp::solicit(lan.iface.index);
        let mdns_fut = net::mdns::discover(Duration::from_secs(5));
        let ssdp_fut = net::ssdp::discover(Duration::from_secs(4));
        let local_fut = futures::future::join_all(
            std::iter::once((lan.iface.name.clone(), lan.ip, hosts.clone()))
                .chain(attached.iter().map(|(name, ip, subnet)| (name.clone(), *ip, subnet.hosts())))
                .map(|(name, ip, hosts)| sweep_local(name, ip, hosts, &known_ips)),
        );
        // No ARP across the router, so every address there gets a ping. The TCP fallback for
        // hosts that ignore pings costs several connects per address, so between port sweeps
        // only known addresses get it.
        let routed_hosts: Vec<Ipv4Addr> = segments.iter().filter(|s| s.kind == "routed").flat_map(|s| s.subnet.hosts()).collect();
        let full = port_sweep || !ping::icmp_available();
        let routed_fut = ping_all(routed_hosts, |ip| full || known_ips.contains(&ip));

        let (mdns, ssdp, local, mut latencies) = tokio::join!(mdns_fut, ssdp_fut, local_fut, routed_fut);
        let mut macs = net::arp_table::read().await;
        let mut method = None;
        for (found, arp_raw) in local {
            latencies.extend(found);
            let m = match arp_raw {
                Ok(found) => {
                    macs.extend(found);
                    "arp+icmp+mdns+ssdp"
                }
                Err(e) => {
                    tracing::debug!("raw ARP scan unavailable: {e}");
                    "icmp/tcp+arp-cache+mdns+ssdp"
                }
            };
            // The agent's own network's comes first.
            method.get_or_insert(m);
        }
        self.status.write().unwrap().method = method.unwrap_or_default().into();

        // Every address that answered anything.
        let mut live: HashSet<Ipv4Addr> = HashSet::new();
        live.extend(latencies.keys().copied());
        live.extend(macs.keys().copied().filter(in_scope));
        for ip in mdns.keys().chain(ssdp.keys()) {
            if let IpAddr::V4(v4) = ip
                && in_scope(v4) {
                    live.insert(*v4);
                }
        }
        // This machine is listed once, at its address on its main network.
        live.retain(|ip| !attached.iter().any(|(_, own, _)| own == ip));
        live.insert(lan.ip);
        if let Some(own_mac) = &lan.info.mac {
            macs.insert(lan.ip, own_mac.to_lowercase());
        }
        let gateway_ip: Option<Ipv4Addr> = lan.info.gateway_ip.as_deref().and_then(|g| g.parse().ok());
        if let Some(g) = gateway_ip {
            live.insert(g);
            if let Some(m) = &lan.info.gateway_mac {
                macs.entry(g).or_insert_with(|| m.to_lowercase());
            }
        }
        // The router answers on each of its networks too. Those addresses belong to the gateway's
        // record, not devices of their own.
        let routed_live: Vec<Ipv4Addr> = live.iter().copied().filter(|ip| routed_ip(*ip)).collect();
        if !routed_live.is_empty() {
            router_ips.extend(net::subnets::router_addresses(routed_live).await);
        }
        router_ips.retain(|ip| routed_ip(*ip));
        live.retain(|ip| !router_ips.contains(ip));
        // There's no ARP across the router, but a host's workstation record (when the router
        // relays mDNS) carries its MAC: a lasting identity, and a maker.
        for ip in live.iter().filter(|ip| routed_ip(**ip)) {
            if let Some(mac) = mdns.get(&IpAddr::V4(*ip)).and_then(|m| net::mdns::workstation_mac(&m.services)) {
                macs.entry(*ip).or_insert(mac);
            }
        }

        self.set_phase("identifying devices");
        let quick_ports = Arc::new(quick_ports);
        let targets: Vec<Ipv4Addr> = live.iter().copied().filter(|ip| *ip != lan.ip).collect();
        let broadcast = net::wol::subnet_broadcast(lan.ip, lan.prefix);
        let iot_fut = net::iot::discover(broadcast, &targets, Duration::from_secs(6));
        let details_fut = futures::stream::iter(live.iter().copied())
                .map(|ip| {
                    let ports = quick_ports.clone();
                    let community = snmp_community.clone();
                    // Keyed like the device record (MAC, or IP when none), so a new device on a
                    // reused address is probed. Device self-reports (SNMP, HTTP) follow the same
                    // slower cycle as ports.
                    let id = macs.get(&ip).cloned().unwrap_or_else(|| format!("ip:{ip}"));
                    let probe_ports = port_sweep || !known_ids.contains(&id);
                    async move {
                        let addr = IpAddr::V4(ip);
                        let ports_fut = async {
                            if !probe_ports {
                                return (None, None, None, None);
                            }
                            let open: Vec<u16> =
                                net::ports::scan(addr, &ports, Duration::from_millis(600), false).await.into_iter().map(|p| p.port).collect();
                            let tls_port = [443, 8443].into_iter().find(|p| open.contains(p));
                            let (http, tls, smb) = tokio::join!(
                                async { if open.contains(&80) { Some(net::http_info::probe(ip).await) } else { None } },
                                async { if let Some(p) = tls_port { net::tls_info::probe(ip, p).await } else { None } },
                                async { if open.contains(&445) { net::smb::probe(ip).await } else { None } },
                            );
                            (Some(open), http, tls, smb)
                        };
                        let snmp_fut = async {
                            match (&community, probe_ports) {
                                (Some(c), true) => net::snmp::query(ip, c).await,
                                _ => None,
                            }
                        };
                        let (rdns, netbios, (ports, http, tls, smb), snmp) =
                            tokio::join!(net::reverse_dns(addr), net::netbios::query_name(addr), ports_fut, snmp_fut);
                        HostDetails { ip, rdns, netbios, ports, snmp, http, tls, smb }
                    }
                })
                .buffer_unordered(48)
                .collect::<Vec<HostDetails>>();
        // The router's UPnP gateway service, if it has one (prefer the default gateway).
        let gateway_services = ssdp
            .iter()
            .filter(|(_, u)| u.is_igd && !u.services.is_empty())
            .max_by_key(|(ip, _)| gateway_ip.map(IpAddr::V4) == Some(**ip))
            .map(|(_, u)| u.services.clone());
        let igd_fut = async {
            match &gateway_services {
                Some(s) => net::igd::query(s).await,
                None => None,
            }
        };
        let (details, iot, ipv6, igd) = tokio::join!(details_fut, iot_fut, net::ndp::read(), igd_fut);
        *self.igd.write().unwrap() = igd;
        let dhcp_heard = self.dhcp.read().unwrap().clone();

        self.set_phase("updating inventory");
        let now = Utc::now();
        let mut existing: HashMap<String, Device> =
            self.store.devices()?.into_iter().map(|d| (d.id.clone(), d)).collect();
        let initial_inventory = existing.is_empty();
        let mut seen_ids = HashSet::new();

        for HostDetails { ip, rdns, netbios: nb_name, ports: open_ports, snmp, http, tls, smb } in details {
            let mac = macs.get(&ip).cloned();
            // A known device answering without a MAC this time (sleepy IoT gear is often slow to
            // ARP) is still that device, not a new one.
            let ip_s = ip.to_string();
            let id = mac.clone().unwrap_or_else(|| {
                existing
                    .values()
                    .find(|d| d.mac.is_some() && d.ip.as_deref() == Some(ip_s.as_str()))
                    .map(|d| d.id.clone())
                    .unwrap_or_else(|| format!("ip:{ip}"))
            });
            // A device first seen without a MAC may now have one; migrate it.
            if mac.is_some()
                && let Some(old) = existing.remove(&format!("ip:{ip}")) {
                    let _ = self.store.delete_device(&old.id);
                    existing.entry(id.clone()).or_insert(Device { id: id.clone(), ..old });
                }
            seen_ids.insert(id.clone());
            let is_new = !existing.contains_key(&id);
            let mut d = existing.remove(&id).unwrap_or_else(|| Device {
                id: id.clone(),
                first_seen: now,
                kind: String::new(),
                ..Default::default()
            });
            let was_online = d.online && !is_new;
            let old_ip = d.ip.clone();

            if mac.is_some() {
                d.mac = mac.clone();
            }
            d.ip = Some(ip.to_string());
            d.online = true;
            d.last_seen = now;
            d.latency_ms = latencies.get(&ip).copied().or(d.latency_ms);
            if let Some(&rtt) = latencies.get(&ip) {
                d.latency_samples.push(rtt);
                let excess = d.latency_samples.len().saturating_sub(connection::LATENCY_SAMPLES);
                d.latency_samples.drain(..excess);
            }
            if let Some(m) = &d.mac {
                d.vendor = self.oui.read().unwrap().lookup(m).or(d.vendor.take());
                if let Some(info) = dhcp_heard.get(m) {
                    apply_dhcp(&mut d, info);
                }
            }
            if let Some(hit) = iot.get(&ip) {
                apply_iot(&mut d, hit);
            }
            // What web and file servers say about themselves is re-read along with the ports; drop
            // the last answers so a server that has gone quiet doesn't keep its old title.
            if open_ports.is_some() {
                d.info.retain(|k, _| !["http_", "tls_", "smb_"].iter().any(|p| k.starts_with(p)));
            }
            let mut facts = vec![];
            if let Some(h) = http {
                facts.extend(h.facts);
                if let Some(label) = h.service.filter(|l| !d.services.contains(l)) {
                    d.services.push(label);
                }
            }
            if let Some(t) = &tls {
                facts.extend(t.facts());
                // Plain HTTP's page wins: over HTTPS it's often only a login form.
                for (k, v) in t.page.facts() {
                    if !facts.iter().any(|(f, _)| *f == k) {
                        facts.push((k, v));
                    }
                }
            }
            if let Some(s) = &smb {
                facts.extend(s.facts());
            }
            for (k, v) in facts {
                d.info.insert(k.into(), v);
            }
            if let Some(s) = snmp {
                apply_snmp(&mut d, &s);
            }
            if let Some(v6) = d.mac.as_ref().and_then(|m| ipv6.get(m)) {
                d.ipv6 = v6.clone();
            }
            // IEEE "Private" registrations hide the maker; a brand protocol may have told us.
            if matches!(d.vendor.as_deref(), None | Some("Private"))
                && let Some(v) = d.info.get("lan_vendor") {
                    d.vendor = Some(v.clone());
                }
            let ipa = IpAddr::V4(ip);
            if let Some(m) = mdns.get(&ipa) {
                d.hostname = m.hostname.clone().or(d.hostname.take());
                d.services = m.services.clone();
                for (k, v) in &m.txt {
                    // Keys are the device's choice: they can't pose as facts we worked out
                    // ourselves, nor pile up without end.
                    if !is_own_fact(k) && (d.info.len() < MAX_FACTS || d.info.contains_key(k)) {
                        d.info.insert(k.clone(), v.clone());
                    }
                }
            } else {
                d.services.retain(|s| s.starts_with("upnp") || s.starts_with("netbios") || IOT_PROTOCOLS.iter().any(|p| s.starts_with(p)));
            }
            if let Some(u) = ssdp.get(&ipa) {
                if let Some(n) = &u.friendly_name {
                    d.info.insert("upnp_name".into(), n.clone());
                    let label = format!("upnp: {n}");
                    if !d.services.contains(&label) {
                        d.services.push(label);
                    }
                }
                if let Some(m) = &u.model_name {
                    let full = match &u.manufacturer {
                        Some(mf) if !m.to_lowercase().contains(&mf.to_lowercase()) => format!("{mf} {m}"),
                        _ => m.clone(),
                    };
                    d.info.insert("upnp_model".into(), full);
                }
                if let Some(s) = &u.server {
                    d.info.insert("upnp_server".into(), s.clone());
                }
                if u.is_igd {
                    d.info.insert("upnp_igd".into(), "true".into());
                }
            }
            if let Some(n) = nb_name {
                d.info.insert("netbios_name".into(), n.clone());
                if d.hostname.is_none() {
                    d.hostname = Some(n);
                }
            }
            // Windows often has NetBIOS turned off, but its SMB server still gives its name.
            if d.hostname.is_none() {
                d.hostname = d.info.get("smb_name").cloned();
            }
            if d.hostname.is_none() {
                d.hostname = d
                    .info
                    .get("dhcp_hostname")
                    .filter(|h| !net::dhcp::is_generic_hostname(h))
                    .cloned()
                    .or(rdns)
                    .or_else(|| d.info.get("tls_name").filter(|n| net::tls_info::hostname_like(n)).cloned());
            }
            // SDK placeholder names ("espressif") arrive via DHCP, mDNS or the router's DNS; they
            // say nothing about the device, so fall back to the vendor instead.
            if d.hostname.as_deref().is_some_and(net::dhcp::is_generic_hostname) {
                d.hostname = None;
            }
            if let Some(p) = open_ports {
                d.open_ports = p;
            }
            let is_gateway = Some(ip) == gateway_ip;
            // Both flags follow the agent: it may move to another machine or network.
            if is_gateway {
                d.info.insert("gateway".into(), "true".into());
                let mut also: Vec<Ipv4Addr> = router_ips.iter().copied().collect();
                also.sort();
                if also.is_empty() {
                    d.info.remove("router_addresses");
                } else {
                    d.info.insert("router_addresses".into(), also.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(", "));
                }
            } else {
                d.info.remove("gateway");
                d.info.remove("router_addresses");
            }
            d.network = segment_of(ip).map(|s| s.subnet.to_string());
            if ip == lan.ip {
                d.info.insert("this_device".into(), "true".into());
                d.hostname.get_or_insert_with(net::mdns::hostname);
                for (k, v) in &host_link {
                    d.info.insert((*k).into(), v.clone());
                }
                match self.lldp.read().unwrap().as_ref() {
                    Some(n) => d.info.insert("lldp_uplink".into(), n.summary()),
                    None => d.info.remove("lldp_uplink"),
                };
            } else {
                d.info.remove("this_device");
            }
            tidy(&mut d);
            // Recognition is re-derived each scan from the facts gathered so far.
            d.kind.clear();
            d.model = None;
            d.os = None;
            classify::classify(&mut d, is_gateway);
            d.connection = connection::derive(&d, segment_of(ip).is_some_and(|s| s.wired));

            if is_new {
                // The very first scan populates the inventory silently.
                if initial_inventory {
                    d.known = true;
                }
                self.store.save_device(&d, Some(0))?;
                if !d.known {
                    self.emit(
                        "new_device",
                        Some(&d),
                        &format!("New device: {} ({}, {})", d.display_name(), d.ip.as_deref().unwrap_or("?"), d.vendor.as_deref().unwrap_or("unknown vendor")),
                    );
                }
            } else {
                self.store.save_scanned(&mut d, 0)?;
                if !was_online {
                    self.emit("online", Some(&d), &format!("{} is back online", d.display_name()));
                }
                if old_ip.is_some() && old_ip != d.ip {
                    self.emit(
                        "ip_changed",
                        Some(&d),
                        &format!("{} changed IP {} -> {}", d.display_name(), old_ip.unwrap_or_default(), d.ip.as_deref().unwrap_or("?")),
                    );
                }
            }
        }

        // Anything not seen this time gets closer to "offline".
        for (_, mut d) in existing {
            if seen_ids.contains(&d.id) || !d.online {
                continue;
            }
            let missed = self.store.missed_scans(&d.id)? + 1;
            if missed >= offline_after {
                d.online = false;
                d.latency_ms = None;
                self.store.save_scanned(&mut d, missed)?;
                self.emit("offline", Some(&d), &format!("{} went offline", d.display_name()));
            } else {
                self.store.save_scanned(&mut d, missed)?;
            }
        }

        if port_sweep {
            *self.last_port_sweep.write().unwrap() = Some(started);
        }
        self.scan_wifi(&lan).await;
        let mut all = self.store.devices()?;
        sort_devices(&mut all);
        let heard = match bluetooth {
            Some(task) => Some(task.await.map_err(anyhow::Error::from).and_then(|r| r)),
            None => None,
        };
        self.publish_bluetooth(heard, &all);
        let networks = segments
            .iter()
            .map(|s| ScannedNetwork {
                cidr: s.subnet.to_string(),
                kind: s.kind,
                via: s.via.clone(),
                online: all.iter().filter(|d| d.online && d.ip.as_deref().and_then(|i| i.parse().ok()).is_some_and(|ip| s.subnet.contains(ip))).count(),
            })
            .collect();
        self.status.write().unwrap().networks = networks;
        Ok(all)
    }

    /// The networks behind the router to scan: configured ones, plus (when enabled) the router's
    /// others, rediscovered on the port-probe cycle. Also the router's address in each it found.
    async fn routed_networks(&self, configured: &[String], discover: bool, refresh: bool) -> (Vec<(Subnet, &'static str)>, HashSet<Ipv4Addr>) {
        let mut out: Vec<(Subnet, &'static str)> = configured.iter().filter_map(|n| Subnet::parse(n)).map(|s| (s, "configured")).collect();
        let mut router = HashSet::new();
        if !discover {
            return (out, router);
        }
        let cached = self.discovered.read().unwrap().clone();
        let found = match cached {
            Some(found) if !refresh => found,
            _ => {
                let found = net::subnets::discover_routed(&net::subnets::local_subnets()).await;
                if !found.is_empty() {
                    tracing::info!("the router's other networks: {}", found.iter().map(|(s, _)| s.to_string()).collect::<Vec<_>>().join(", "));
                }
                *self.discovered.write().unwrap() = Some(found.clone());
                found
            }
        };
        for (subnet, gateway) in found {
            router.insert(gateway);
            if !out.iter().any(|(o, _)| o.overlaps(&subnet)) {
                out.push((subnet, "discovered"));
            }
        }
        (out, router)
    }

    /// A device announced itself over DHCP: remember it and update its record right away.
    fn on_dhcp(&self, info: DhcpInfo) {
        tracing::debug!("DHCP from {}: {:?}", info.mac, info);
        let updated = self.store.update_device(&info.mac, |d| {
            apply_dhcp(d, &info);
            if d.hostname.is_none() {
                d.hostname = info.hostname.clone().filter(|h| !net::dhcp::is_generic_hostname(h));
            }
            d.kind.clear();
            d.model = None;
            d.os = None;
            let is_gateway = d.info.contains_key("gateway");
            tidy(d);
            classify::classify(d, is_gateway);
        });
        if let Err(e) = updated {
            tracing::warn!("saving DHCP details: {e:#}");
        }
        let mut heard = self.dhcp.write().unwrap();
        // Any machine can announce made-up MACs; what matters is already in the device records.
        if heard.len() >= MAX_DHCP_HEARD && !heard.contains_key(&info.mac) {
            heard.clear();
        }
        heard.insert(info.mac.clone(), info);
    }

    /// Adds the radio's latest scan results to what it has heard recently.
    async fn collect_wifi(&self, iface: &str) {
        let Some(found) = net::wifi::scan(iface).await else { return };
        let cutoff = Utc::now() - chrono::Duration::minutes(WIFI_KEEP_MINUTES);
        let mut heard = self.wifi_heard.write().unwrap();
        // Without BSSIDs (macOS) one scan's networks can't be told apart from the next's, so the
        // latest scan replaces them.
        heard.retain(|key, _| !key.starts_with('#'));
        for (i, n) in found.into_iter().enumerate() {
            heard.insert(n.bssid.clone().unwrap_or_else(|| format!("#{i}")), n);
        }
        heard.retain(|_, n| n.seen_at.is_some_and(|t| t > cutoff));
    }

    /// Publishes what the Bluetooth listen heard, named and matched with LAN devices.
    fn publish_bluetooth(&self, heard: Option<Result<net::bluetooth::Heard>>, lan: &[Device]) {
        let result = heard.map(|h| match h {
            Ok(h) => {
                let oui = self.oui.read().unwrap();
                let mut devices: Vec<net::bluetooth::BtDevice> = h
                    .adverts
                    .iter()
                    .map(|a| {
                        let mut d = net::bluetooth::describe(a, |mac| oui.lookup(mac));
                        d.same_as = (!d.random_address).then(|| next_mac_device(&d.address, lan)).flatten();
                        d
                    })
                    .collect();
                devices.sort_by(|a, b| b.connected.cmp(&a.connected).then(b.signal_dbm.cmp(&a.signal_dbm)));
                Ok(BluetoothScan { adapter: h.adapter, scanned_at: Utc::now(), devices })
            }
            Err(e) => {
                tracing::debug!("no Bluetooth scan: {e:#}");
                Err(e.to_string())
            }
        });
        *self.bluetooth.write().unwrap() = result;
    }

    /// Publishes the networks the agent's own radio has heard.
    async fn scan_wifi(&self, lan: &net::LocalNet) {
        let Some(iface) = net::wifi::wireless_interface() else { return };
        self.collect_wifi(&iface).await;
        let mut networks: Vec<net::wifi::WifiNetwork> = self.wifi_heard.read().unwrap().values().cloned().collect();
        if networks.is_empty() {
            return;
        }
        // "Yours": broadcast by the router (BSSIDs are its MAC with the first byte varied), or
        // sharing a name with one that is, or a name a device here reported being on.
        let gateway = lan.info.gateway_mac.as_deref().map(|m| m.to_lowercase());
        let tail = |mac: &str| mac.get(3..14).map(str::to_string);
        let gateway_tail = gateway.as_deref().and_then(tail);
        let from_router = |n: &net::wifi::WifiNetwork| gateway_tail.is_some() && n.bssid.as_deref().and_then(tail) == gateway_tail;
        let mut names: HashSet<String> = self.store.devices().unwrap_or_default().into_iter().filter_map(|d| d.info.get("wifi_ssid").cloned()).collect();
        for n in &networks {
            if from_router(n) {
                names.extend(n.ssid.clone());
            }
        }
        for n in &mut networks {
            n.yours = from_router(n) || n.ssid.as_ref().is_some_and(|s| names.contains(s));
        }
        networks.sort_by(|a, b| b.yours.cmp(&a.yours).then(b.signal_dbm.cmp(&a.signal_dbm)));
        *self.wifi.write().unwrap() = Some(WifiScan { interface: iface, scanned_at: Utc::now(), networks });
    }

    /// Background loops: periodic scans, DHCP listening and internet monitoring.
    pub fn spawn_monitors(self: &Arc<Self>) {
        #[cfg(target_os = "linux")]
        if let Ok(lan) = net::local_network(self.cfg.read().unwrap().interface.as_deref()) {
            let this = self.clone();
            if let Err(e) = net::lldp::listen(&lan.iface.name, move |n| *this.lldp.write().unwrap() = Some(n)) {
                tracing::debug!("not listening for LLDP: {e}");
            }
        }
        if let Some(iface) = net::wifi::wireless_interface() {
            let this = self.clone();
            tokio::spawn(async move {
                let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
                let watch = net::wifi::watch_scans(&iface, move || {
                    let _ = tx.try_send(());
                });
                let collect = async {
                    while rx.recv().await.is_some() {
                        this.collect_wifi(&iface).await;
                    }
                };
                tokio::join!(watch, collect);
            });
        }

        let this = self.clone();
        tokio::spawn(async move {
            let a = this.clone();
            if let Err(e) = net::dhcp::listen(move |info| a.on_dhcp(info)).await {
                tracing::info!(
                    "not listening for DHCP ({e}); run as root/administrator, or grant CAP_NET_BIND_SERVICE, to learn device names when they join"
                );
            }
        });

        let this = self.clone();
        tokio::spawn(async move {
            let mut last: Option<chrono::NaiveDateTime> = None;
            loop {
                let now = chrono::Local::now().naive_local();
                let plan = crate::schedule::plan(&this.cfg.read().unwrap(), now, last);
                if plan.due {
                    last = Some(now);
                    if let Err(e) = this.scan().await {
                        tracing::warn!("scan failed: {e:#}");
                    }
                    continue;
                }
                // Sleep until the plan's next moment, re-planning early if settings change. The
                // wake time is on the wall clock, so a clock change or suspend is caught within
                // the hour cap.
                let wait = (plan.wake_at - now).to_std().unwrap_or(Duration::from_secs(1));
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = this.schedule_changed.notified() => {}
                }
            }
        });

        let this = self.clone();
        tokio::spawn(async move {
            let mut was_online: Option<bool> = None;
            let mut down_since: Option<DateTime<Utc>> = None;
            // None: due. (Not an hour ago: Windows can't express times before it started.)
            let mut last_full: Option<Instant> = None;
            loop {
                // Refresh ISP details hourly, otherwise just check connectivity.
                let mut info = if last_full.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
                    last_full = Some(Instant::now());
                    net::internet::info().await
                } else {
                    let latency = net::internet::check().await;
                    let mut i = this.internet.read().unwrap().clone();
                    i.online = latency.is_some();
                    i.latency_ms = latency;
                    i
                };
                if !info.online {
                    // One lost probe isn't an outage: confirm before alerting.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if let Some(latency) = net::internet::check().await {
                        info.online = true;
                        info.latency_ms = Some(latency);
                    }
                }
                let online = info.online;
                if let Err(e) = this.store.add_internet_sample(if online { info.latency_ms } else { None }) {
                    tracing::warn!("recording the internet check: {e:#}");
                }
                *this.internet.write().unwrap() = info;
                match (was_online, online) {
                    (Some(true), false) => {
                        down_since = Some(Utc::now());
                        this.emit("internet_down", None, "Internet connection lost");
                    }
                    (Some(false), true) => {
                        let mins = down_since
                            .map(|t| (Utc::now() - t).num_seconds() as f64 / 60.0)
                            .unwrap_or(0.0);
                        this.emit("internet_up", None, &format!("Internet restored after {mins:.1} min"));
                        last_full = None; // public IP may have changed
                    }
                    _ => {}
                }
                was_online = Some(online);
                let secs = this.cfg.read().unwrap().internet_check_secs.max(10);
                tokio::time::sleep(Duration::from_secs(secs)).await;
            }
        });
    }
}

/// The notification title when the user's settings make this event an alert.
fn alert_title(c: &Config, kind: &str, device: Option<&Device>) -> Option<&'static str> {
    let device_status = c.alert_all_devices || device.is_some_and(|d| d.watch);
    let (wanted, title) = match kind {
        "new_device" => (c.alert_new_device, "New device on your network"),
        "internet_down" => (c.alert_internet, "Internet is down"),
        "internet_up" => (c.alert_internet, "Internet restored"),
        "ip_changed" => (c.alert_ip_change, "Device changed address"),
        "online" => (device_status, "Device online"),
        "offline" => (device_status, "Device offline"),
        _ => (false, ""),
    };
    wanted.then_some(title)
}

/// The LAN device whose MAC is next to a Bluetooth address from the same vendor block: gadgets
/// get consecutive addresses for their radios (a Pi's Bluetooth is its Wi-Fi MAC + 1, an ESP32's
/// its base MAC + 2), so it's most likely the same device.
fn next_mac_device(address: &str, lan: &[Device]) -> Option<net::bluetooth::SameAs> {
    let split = |mac: &str| -> Option<(String, u32)> {
        let (vendor, rest) = (mac.get(..8)?.to_lowercase(), mac.get(9..)?);
        Some((vendor, u32::from_str_radix(&rest.replace(':', ""), 16).ok()?))
    };
    let (vendor, n) = split(address)?;
    lan.iter()
        .filter_map(|d| {
            let (v, m) = split(d.mac.as_deref()?)?;
            (v == vendor && m.abs_diff(n) <= 3).then_some((m.abs_diff(n), d))
        })
        .min_by_key(|(gap, _)| *gap)
        .map(|(_, d)| net::bluetooth::SameAs { id: d.id.clone(), name: d.display_name() })
}

pub fn sort_devices(devs: &mut [Device]) {
    devs.sort_by(|a, b| {
        b.online.cmp(&a.online).then_with(|| {
            let ip = |d: &Device| d.ip.as_deref().and_then(|i| i.parse::<Ipv4Addr>().ok()).map(u32::from).unwrap_or(u32::MAX);
            ip(a).cmp(&ip(b))
        })
    });
}

const IOT_PROTOCOLS: &[&str] = &["kasa:", "wiz:", "yeelight:", "govee:", "tuya:"];

/// Facts kept per device; TXT records beyond this are ignored.
const MAX_FACTS: usize = 128;

/// DHCP announcements remembered between scans.
const MAX_DHCP_HEARD: usize = 2048;

/// Whether an `info` key is one the agent sets itself, rather than a device's TXT record.
fn is_own_fact(k: &str) -> bool {
    const PREFIXES: &[&str] = &["app_", "dhcp_", "http_", "lan_", "link_", "lldp_", "netbios_", "smb_", "snmp_", "tls_", "upnp_", "wifi_"];
    matches!(k, "gateway" | "this_device" | "kind_hint" | "router_addresses") || PREFIXES.iter().any(|p| k.starts_with(p))
}

/// Everything a device says about itself is its own choice of bytes: drop control characters and
/// cut what's too long to be real.
fn tidy(d: &mut Device) {
    let clean = |s: &mut String, max: usize| {
        if s.len() > max || s.chars().any(char::is_control) {
            *s = net::printable(s).trim().chars().take(max).collect();
        }
    };
    if let Some(h) = &mut d.hostname {
        clean(h, 253);
    }
    d.hostname.take_if(|h| h.is_empty());
    d.info.retain(|k, _| k.len() <= 100 && !k.chars().any(char::is_control));
    d.info.values_mut().for_each(|v| clean(v, 500));
    d.services.truncate(64);
    d.services.iter_mut().for_each(|s| clean(s, 200));
}

fn apply_dhcp(d: &mut Device, info: &DhcpInfo) {
    let fields = [
        ("dhcp_hostname", &info.hostname),
        ("dhcp_vendor_class", &info.vendor_class),
        ("dhcp_fingerprint", &info.fingerprint),
        ("dhcp_fqdn", &info.fqdn),
    ];
    for (k, v) in fields {
        if let Some(v) = v {
            d.info.insert(k.into(), v.clone());
        }
    }
}

/// What the device's own SNMP agent says: its name and description, and the medium and speed of
/// the interface it reaches us on.
fn apply_snmp(d: &mut Device, s: &net::snmp::SnmpInfo) {
    let fields = [("snmp_name", &s.sys_name), ("snmp_description", &s.sys_descr)];
    for (k, v) in fields {
        if let Some(v) = v {
            d.info.insert(k.into(), v.chars().take(200).collect());
        }
    }
    if let Some(link) = s.link_for(d.mac.as_deref()) {
        d.info.insert("link_medium".into(), link.medium().unwrap_or("wired").into());
        d.info.insert("link_source".into(), "the device (SNMP)".into());
        match link.speed_mbps.filter(|_| link.medium() == Some("wired")) {
            Some(speed) => d.info.insert("link_speed_mbps".into(), speed.to_string()),
            None => d.info.remove("link_speed_mbps"),
        };
    }
}

fn apply_iot(d: &mut Device, hit: &IotHit) {
    d.info.insert("lan_vendor".into(), hit.vendor.into());
    if let Some(r) = hit.rssi {
        d.info.insert("wifi_rssi".into(), r.to_string());
        d.info.insert("wifi_source".into(), hit.vendor.into());
    }
    if let Some(m) = &hit.model {
        d.info.insert("lan_model".into(), m.clone());
    }
    if let Some(n) = &hit.name {
        d.info.insert("lan_name".into(), n.clone());
    }
    if let Some(k) = hit.kind {
        d.info.insert("kind_hint".into(), k.into());
    }
    let label = format!("{}: {}", hit.protocol, hit.model.as_deref().unwrap_or(hit.vendor));
    if !d.services.contains(&label) {
        d.services.push(label);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_text_is_tidied() {
        let mut d = Device { hostname: Some("tv\x1b[2J".into()), services: vec!["x: y".into(); 100], ..Default::default() };
        d.info.insert("fn".into(), "a".repeat(10_000));
        d.info.insert("bad\nkey".into(), "x".into());
        tidy(&mut d);
        assert_eq!((d.hostname.as_deref(), d.services.len(), d.info["fn"].len(), d.info.len()), (Some("tv[2J"), 64, 500, 1));
        assert!(is_own_fact("gateway") && is_own_fact("wifi_ssid") && !is_own_fact("md") && !is_own_fact("model"));
    }

    #[test]
    fn bluetooth_next_to_lan_mac() {
        let device = |id: &str, mac: &str| Device { id: id.into(), mac: Some(mac.into()), hostname: Some(id.into()), ..Default::default() };
        let lan = [device("pi", "dc:a6:32:00:00:10"), device("other-pi", "dc:a6:32:00:00:30"), device("shelly", "c8:2b:96:12:34:54")];
        assert_eq!(next_mac_device("dc:a6:32:00:00:11", &lan).map(|s| s.id), Some("pi".into()));
        // An ESP32's Bluetooth is two along from its Wi-Fi.
        assert_eq!(next_mac_device("C8:2B:96:12:34:56", &lan).map(|s| s.id), Some("shelly".into()));
        assert_eq!(next_mac_device("dc:a6:32:00:00:20", &lan), None);
        assert_eq!(next_mac_device("dc:a6:33:00:00:11", &lan), None);
    }
}
