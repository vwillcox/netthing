//! HTTP API, WebSocket event stream and the embedded web UI.

use crate::agent::{Agent, sort_devices};
use crate::model::{Device, SecurityFinding};
use crate::net;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

type AppState = Arc<Agent>;

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found".into())
}

type ApiResult<T> = Result<Json<T>, ApiError>;

pub fn router(agent: AppState) -> Router {
    let api = Router::new()
        .route("/status", get(status))
        .route("/scan", post(scan))
        .route("/devices", get(devices))
        .route("/devices/ack-all", post(ack_all))
        .route("/devices/self", post(report_self))
        .route("/devices/{id}", get(device).patch(update_device).delete(delete_device))
        .route("/devices/{id}/wake", post(wake_device))
        .route("/devices/{id}/ports", post(device_ports))
        .route("/devices/{id}/presence", get(device_presence))
        .route("/events", get(events))
        .route("/internet", get(internet))
        .route("/internet/history", get(internet_history))
        .route("/upnp", get(upnp))
        .route("/speedtest", post(speedtest))
        .route("/speedtests", get(speedtests))
        .route("/wifi", get(wifi))
        .route("/bluetooth", get(bluetooth))
        .route("/security", get(security))
        .route("/settings", get(get_settings).put(put_settings))
        .route("/push", post(push_register).delete(push_unregister))
        .route("/push/test", post(push_test))
        .route("/tools/ping", post(tool_ping))
        .route("/tools/traceroute", post(tool_trace))
        .route("/tools/portscan", post(tool_portscan))
        .route("/tools/wol", post(tool_wol))
        .route("/tools/dns", post(tool_dns))
        .route("/ws", get(ws))
        .layer(middleware::from_fn_with_state(agent.clone(), auth));

    Router::new()
        .route("/", get(|| async { Html(include_str!("web/index.html")) }))
        .route(
            "/manifest.webmanifest",
            get(|| async { ([(header::CONTENT_TYPE, "application/manifest+json")], include_str!("web/manifest.webmanifest")) }),
        )
        .route(
            "/icon.svg",
            get(|| async { ([(header::CONTENT_TYPE, "image/svg+xml")], include_str!("web/icon.svg")) }),
        )
        .route("/health", get(|| async { "ok" }))
        .route("/health/proof", get(health_proof))
        .nest("/api", api)
        .layer(middleware::from_fn(browser_headers))
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(agent)
}

/// Limits what a browser lets the web UI do, should a device's name ever smuggle in markup: no
/// scripts or connections from elsewhere, and no framing by another site.
async fn browser_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; manifest-src 'self'; \
             connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    for (name, value) in headers {
        res.headers_mut().insert(name, header::HeaderValue::from_static(value));
    }
    res
}

#[derive(Deserialize)]
struct ProofQuery {
    nonce: String,
}

/// Shows that this is the agent the app paired with: an HMAC of the app's nonce under the token.
/// The app asks before it sends the token over plain HTTP, since on another network a stranger's
/// machine can have the agent's address. Only direct clients on private addresses get an answer,
/// so such a stranger can't fetch one through the agent's public address.
async fn health_proof(State(a): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(q): Query<ProofQuery>) -> ApiResult<Value> {
    if !(16..=128).contains(&q.nonce.len()) || !q.nonce.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(bad("the nonce must be 16 to 128 letters and digits"));
    }
    let proxied = ["x-forwarded-for", "x-real-ip", "forwarded", "via", "cf-connecting-ip"].iter().any(|h| headers.contains_key(*h));
    if proxied || !is_private(peer.ip()) {
        return Err(ApiError(StatusCode::FORBIDDEN, "only available on the local network".into()));
    }
    let proof = prove(&a.cfg.read().unwrap().token, &q.nonce);
    Ok(Json(json!({ "proof": proof })))
}

fn prove(token: &str, nonce: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, token.as_bytes());
    let tag = ring::hmac::sign(&key, format!("netthing-proof:{nonce}").as_bytes());
    tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        // 100.64/10 is what Tailscale gives its machines.
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || (v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Bearer token auth. Browsers can't set headers on WebSockets, so there (and only there, as
/// addresses end up in logs and histories) `?token=` works too.
async fn auth(State(agent): State<AppState>, req: Request, next: Next) -> Response {
    let expected = agent.cfg.read().unwrap().token.clone();
    let header_token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    // Nested routers see the path without "/api".
    let query_token = req.uri().query().filter(|_| req.uri().path() == "/ws").and_then(|q| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix("token="))
            .map(str::to_string)
    });
    let ok = header_token
        .or(query_token)
        .is_some_and(|t| constant_time_eq(t.as_bytes(), expected.as_bytes()));
    if !ok {
        return ApiError(StatusCode::UNAUTHORIZED, "invalid or missing token".into()).into_response();
    }
    next.run(req).await
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn status(State(a): State<AppState>) -> ApiResult<Value> {
    let devices = a.store.devices()?;
    let (public_url, quiet_now) = {
        let c = a.cfg.read().unwrap();
        (c.public_url.clone(), crate::schedule::quiet_now(&c))
    };
    Ok(Json(json!({
        "agent": {
            "name": net::mdns::hostname(),
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "oui_entries": a.oui.read().unwrap().len(),
            "public_url": public_url,
        },
        "scan": *a.status.read().unwrap(),
        "network": *a.network.read().unwrap(),
        "internet": *a.internet.read().unwrap(),
        "counts": {
            "total": devices.len(),
            "online": devices.iter().filter(|d| d.online).count(),
            "unknown": devices.iter().filter(|d| !d.known).count(),
        },
        "schedule": {
            "quiet_now": quiet_now,
            "push_phones": a.store.push_token_count()?,
        }
    })))
}

async fn scan(State(a): State<AppState>) -> impl IntoResponse {
    if a.status.read().unwrap().running {
        return (StatusCode::CONFLICT, Json(json!({ "error": "scan already running" })));
    }
    let agent = a.clone();
    tokio::spawn(async move {
        if let Err(e) = agent.scan().await {
            tracing::warn!("scan failed: {e:#}");
        }
    });
    (StatusCode::ACCEPTED, Json(json!({ "started": true })))
}

async fn devices(State(a): State<AppState>) -> ApiResult<Vec<Device>> {
    let mut d = a.store.devices()?;
    sort_devices(&mut d);
    Ok(Json(d))
}

async fn device(State(a): State<AppState>, Path(id): Path<String>) -> ApiResult<Device> {
    a.store.device(&id)?.map(Json).ok_or_else(not_found)
}

#[derive(Deserialize)]
struct DevicePatch {
    custom_name: Option<String>,
    custom_kind: Option<String>,
    notes: Option<String>,
    known: Option<bool>,
    watch: Option<bool>,
}

/// Empty strings clear an override.
fn opt(s: String) -> Option<String> {
    let t = s.trim().to_string();
    (!t.is_empty()).then_some(t)
}

async fn update_device(
    State(a): State<AppState>,
    Path(id): Path<String>,
    Json(p): Json<DevicePatch>,
) -> ApiResult<Device> {
    let custom_kind = p.custom_kind.map(opt);
    if let Some(Some(k)) = &custom_kind
        && !crate::classify::KINDS.contains(&k.as_str()) {
            return Err(bad(format!("unknown kind {k}")));
        }
    let updated = a.store.update_device(&id, |d| {
        if let Some(v) = p.custom_name {
            d.custom_name = opt(v);
        }
        if let Some(v) = custom_kind {
            d.kind = v.clone().unwrap_or_else(|| d.kind.clone());
            d.custom_kind = v;
        }
        if let Some(v) = p.notes {
            d.notes = opt(v);
        }
        if let Some(v) = p.known {
            d.known = v;
        }
        if let Some(v) = p.watch {
            d.watch = v;
        }
    })?;
    updated.map(Json).ok_or_else(not_found)
}

async fn delete_device(State(a): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    if a.store.delete_device(&id)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found())
    }
}

#[derive(Deserialize)]
struct SelfReport {
    /// The phone's address on the home network, to find its device record.
    ip: String,
    wifi: Option<WifiReport>,
    model: Option<String>,
    os: Option<String>,
}

#[derive(Deserialize)]
struct WifiReport {
    /// 4 (n) to 7 (be), 0 for older.
    standard: Option<u8>,
    freq_mhz: Option<u32>,
    rssi: Option<i32>,
    link_mbps: Option<u32>,
    ssid: Option<String>,
}

/// The app describes the phone it runs on: its Wi-Fi link (Android reports the standard, band,
/// signal and link rate) and model.
async fn report_self(State(a): State<AppState>, Json(r): Json<SelfReport>) -> ApiResult<Device> {
    let devices = a.store.devices()?;
    let agent_wired = devices.iter().any(|x| x.info.contains_key("this_device") && x.info.get("link_medium").is_some_and(|m| m == "wired"));
    let id = devices
        .into_iter()
        .find(|d| d.online && d.ip.as_deref() == Some(r.ip.as_str()))
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no online device has that address yet".into()))?
        .id;
    let updated = a.store.update_device(&id, |d| describe_self(d, r, agent_wired))?;
    updated.map(Json).ok_or_else(not_found)
}

fn describe_self(d: &mut Device, r: SelfReport, agent_wired: bool) {
    let mut set = |k: &str, v: Option<String>| match v.and_then(opt) {
        Some(v) => {
            d.info.insert(k.into(), v.chars().take(100).collect());
        }
        None => {
            d.info.remove(k);
        }
    };
    if let Some(w) = r.wifi {
        set("wifi_standard", w.standard.map(|s| s.to_string()));
        set("wifi_band", w.freq_mhz.and_then(crate::connection::band_for).map(str::to_string));
        set("wifi_channel", w.freq_mhz.and_then(crate::connection::channel_for).map(|c| c.to_string()));
        set("wifi_rssi", w.rssi.map(|x| x.to_string()));
        set("wifi_link_mbps", w.link_mbps.filter(|m| *m > 0).map(|m| m.to_string()));
        set("wifi_ssid", w.ssid);
        set("wifi_source", Some("the netthing app on this phone".into()));
    }
    set("app_model", r.model);
    set("app_os", r.os);
    d.kind.clear();
    d.model = None;
    d.os = None;
    let is_gateway = d.info.contains_key("gateway");
    crate::classify::classify(d, is_gateway);
    d.connection = crate::connection::derive(d, agent_wired);
}

async fn ack_all(State(a): State<AppState>) -> ApiResult<Value> {
    let mut n = 0;
    for d in a.store.devices()?.iter().filter(|d| !d.known) {
        a.store.update_device(&d.id, |d| d.known = true)?;
        n += 1;
    }
    Ok(Json(json!({ "acknowledged": n })))
}

fn broadcast_addr(a: &Agent) -> Option<Ipv4Addr> {
    let n = a.network.read().unwrap().clone()?;
    let (ip, prefix) = n.cidr.split_once('/')?;
    Some(net::wol::subnet_broadcast(ip.parse().ok()?, prefix.parse().ok()?))
}

async fn wake_device(State(a): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let d = a.store.device(&id)?.ok_or_else(not_found)?;
    let mac = d.mac.ok_or_else(|| bad("device has no known MAC address"))?;
    net::wol::wake(&mac, broadcast_addr(&a)).await?;
    Ok(Json(json!({ "sent": true, "mac": mac })))
}

async fn device_ports(State(a): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let d = a.store.device(&id)?.ok_or_else(not_found)?;
    let ip: IpAddr = d
        .ip
        .as_deref()
        .and_then(|i| i.parse().ok())
        .ok_or_else(|| bad("device has no IP"))?;
    let results = net::ports::scan(ip, net::ports::TOP_PORTS, Duration::from_millis(1200), true).await;
    // The scan takes a while; add to the device as it is now, not as it was.
    a.store.update_device(&id, |d| {
        d.open_ports.extend(results.iter().map(|r| r.port));
        d.open_ports.sort_unstable();
        d.open_ports.dedup();
    })?;
    Ok(Json(json!({ "ip": ip, "ports": results })))
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<u32>,
    device: Option<String>,
}

async fn events(State(a): State<AppState>, Query(q): Query<EventsQuery>) -> ApiResult<Value> {
    Ok(Json(json!(a.store.events(q.limit.unwrap_or(100).min(1000), q.device.as_deref())?)))
}

#[derive(Deserialize)]
struct HoursQuery {
    hours: Option<i64>,
}

/// Connection quality from the per-minute checks, in 96 buckets over the last `hours` (24).
async fn internet_history(State(a): State<AppState>, Query(q): Query<HoursQuery>) -> ApiResult<Value> {
    let hours = q.hours.unwrap_or(24).clamp(1, crate::store::INTERNET_HISTORY_DAYS * 24);
    let now = chrono::Utc::now();
    let start = now - chrono::Duration::hours(hours);
    let samples = a.store.internet_samples(start)?;
    Ok(Json(json!(crate::history::quality(&samples, start, now, 96))))
}

/// When the device was online over the last `hours` (24, up to a week).
async fn device_presence(State(a): State<AppState>, Path(id): Path<String>, Query(q): Query<HoursQuery>) -> ApiResult<Value> {
    let d = a.store.device(&id)?.ok_or_else(not_found)?;
    let now = chrono::Utc::now();
    let start = now - chrono::Duration::hours(q.hours.unwrap_or(24).clamp(1, 24 * 7));
    let mut events: Vec<(chrono::DateTime<chrono::Utc>, bool)> = a
        .store
        .events(5000, Some(&id))?
        .into_iter()
        .filter(|e| e.kind == "online" || e.kind == "offline")
        .map(|e| (e.ts, e.kind == "online"))
        .collect();
    events.reverse();
    let segments = crate::history::presence(&events, d.first_seen, d.online, start, now);
    let known: i64 = segments.iter().filter(|s| matches!(s.state, "online" | "offline")).map(|s| (s.to - s.from).num_seconds()).sum();
    let up: i64 = segments.iter().filter(|s| s.state == "online").map(|s| (s.to - s.from).num_seconds()).sum();
    let uptime_pct = (known > 0).then(|| up as f64 * 100.0 / known as f64);
    Ok(Json(json!({ "from": start, "to": now, "segments": segments, "uptime_pct": uptime_pct })))
}

/// What the router reports over UPnP: the internet link and port forwards devices opened.
async fn upnp(State(a): State<AppState>) -> Json<Value> {
    match a.igd.read().unwrap().as_ref() {
        Some(igd) => Json(json!({ "available": true, "gateway": igd })),
        None => Json(json!({
            "available": false,
            "reason": "The router doesn't offer UPnP (Internet Gateway Device), or it's switched off. That's the safer setting: with it on, any device can open ports to the internet.",
        })),
    }
}

async fn internet(State(a): State<AppState>) -> ApiResult<Value> {
    let info = net::internet::info().await;
    *a.internet.write().unwrap() = info.clone();
    Ok(Json(json!(info)))
}

async fn speedtest(State(a): State<AppState>) -> ApiResult<Value> {
    let r = net::speedtest::run().await?;
    a.store.add_speedtest(&r)?;
    a.emit(
        "speedtest",
        None,
        &format!("Speed test: {:.1} Mbps down / {:.1} Mbps up, {:.0} ms", r.download_mbps, r.upload_mbps, r.latency_ms),
    );
    Ok(Json(json!(r)))
}

async fn speedtests(State(a): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!(a.store.speedtests(50)?)))
}

async fn security(State(a): State<AppState>) -> ApiResult<Vec<SecurityFinding>> {
    let mut out = Vec::new();
    let mut push = |sev: &str, title: String, detail: &str| {
        out.push(SecurityFinding { severity: sev.into(), title, detail: detail.into() })
    };
    let devices = a.store.devices()?;
    for d in &devices {
        let name = d.display_name();
        let p = |port: u16| d.open_ports.contains(&port);
        let gw = d.info.contains_key("gateway");
        if p(23) {
            push("high", format!("Telnet open on {name}"), "Telnet sends passwords in clear text. Disable it and use SSH.");
        }
        if p(21) {
            push("medium", format!("FTP open on {name}"), "FTP is unencrypted; prefer SFTP.");
        }
        if p(7547) && gw {
            push("medium", "TR-069 management port reachable on router".into(), "Remote ISP management (TR-069/CWMP) is exposed on the LAN side.");
        }
        if d.info.get("upnp_igd").is_some_and(|v| v == "true") {
            push("medium", format!("UPnP port forwarding enabled on {name}"), "Any device on the network can open ports to the internet. Disable UPnP if you don't need it.");
        }
        if let Some(igd) = a.igd.read().unwrap().as_ref().filter(|_| gw) {
            for m in igd.mappings.iter().filter(|m| m.enabled) {
                let owner = devices.iter().find(|x| x.ip.as_deref() == Some(m.internal_client.as_str())).map(|x| x.display_name()).unwrap_or_else(|| m.internal_client.clone());
                let why = m.description.as_deref().map(|d| format!(" (\"{d}\")")).unwrap_or_default();
                push(
                    "medium",
                    format!("Port {}/{} is open to the internet for {owner}", m.external_port, m.protocol),
                    &format!("{owner} asked the router over UPnP to forward this port{why}. Anything on the internet can reach it."),
                );
            }
        }
        if p(3389) {
            push("low", format!("Remote Desktop open on {name}"), "Make sure RDP is not forwarded to the internet and uses NLA.");
        }
        if p(5555) {
            push("high", format!("Android debug bridge open on {name}"), "ADB over network allows full control of the device.");
        }
        if p(2375) {
            push("high", format!("Unauthenticated Docker API on {name}"), "Port 2375 gives root-equivalent access to the host.");
        }
        if p(6379) || p(11211) || p(27017) || p(9200) {
            push("medium", format!("Database service exposed on {name}"), "Redis/Memcached/MongoDB/Elasticsearch often run without authentication.");
        }
        if gw && p(80) && !p(443) {
            push("low", "Router admin page uses plain HTTP".into(), "Credentials typed into the router admin page can be sniffed on the LAN.");
        }
    }
    let unknown = devices.iter().filter(|d| !d.known).count();
    if unknown > 0 {
        push("info", format!("{unknown} unrecognised device(s)"), "Review new devices and mark the ones you trust as known.");
    }
    if let Some(n) = a.network.read().unwrap().as_ref()
        && n.dns_servers.is_empty() {
            push("info", "No DNS servers detected".into(), "");
        }
    let rank = |s: &str| match s { "high" => 0, "medium" => 1, "low" => 2, _ => 3 };
    out.sort_by_key(|f| rank(&f.severity));
    Ok(Json(out))
}

/// Networks the agent's own radio can hear (radio on; see `net::wifi`).
async fn wifi(State(a): State<AppState>) -> Json<Value> {
    const NEEDS: &str = if cfg!(windows) {
        "On Windows it needs the radio switched on (it doesn't need to be connected) and Location services on (Settings › Privacy & security › Location), which netsh needs to list networks."
    } else if cfg!(target_os = "macos") {
        "On macOS it needs the radio switched on; it doesn't need to be connected."
    } else {
        "On Linux it needs a wireless interface, the radio switched on (it doesn't need to be connected) and the iw tool."
    };
    match a.wifi.read().unwrap().as_ref() {
        Some(scan) => Json(json!({ "available": true, "scan": scan })),
        None => Json(json!({
            "available": false,
            "reason": format!("This agent's machine has no Wi-Fi radio it can read, or the radio is off. {NEEDS}"),
        })),
    }
}

/// Bluetooth devices the agent's own radio heard during the last scan.
async fn bluetooth(State(a): State<AppState>) -> Json<Value> {
    let reason = match a.bluetooth.read().unwrap().as_ref() {
        Some(Ok(scan)) => return Json(json!({ "available": true, "scan": scan })),
        Some(Err(why)) => format!("No Bluetooth scan: {why}."),
        None if !a.cfg.read().unwrap().bluetooth_scan => "Bluetooth scanning is turned off in the settings.".into(),
        None => "No Bluetooth scan yet; it runs with each network scan.".into(),
    };
    Json(json!({ "available": false, "reason": reason }))
}

async fn get_settings(State(a): State<AppState>) -> ApiResult<Value> {
    let mut v = serde_json::to_value(&*a.cfg.read().unwrap()).map_err(anyhow::Error::from)?;
    v.as_object_mut().unwrap().remove("token");
    Ok(Json(v))
}

async fn put_settings(State(a): State<AppState>, Json(mut patch): Json<Value>) -> ApiResult<Value> {
    let obj = patch.as_object_mut().ok_or_else(|| bad("expected an object"))?;
    // Token and listen address can only be changed on the host itself.
    obj.remove("token");
    obj.remove("listen");
    let mut current = serde_json::to_value(&*a.cfg.read().unwrap()).map_err(anyhow::Error::from)?;
    for (k, v) in obj.iter() {
        if current.get(k).is_none() {
            return Err(bad(format!("unknown setting {k}")));
        }
        current[k] = v.clone();
    }
    let new_cfg: crate::config::Config =
        serde_json::from_value(current).map_err(|e| bad(format!("invalid settings: {e}")))?;
    new_cfg.validate().map_err(bad)?;
    // Don't persist a `--listen` given on the command line.
    let mut on_disk = new_cfg.clone();
    on_disk.listen = crate::config::Config::load_or_create(&a.data_dir)?.listen;
    on_disk.save(&a.data_dir)?;
    *a.cfg.write().unwrap() = new_cfg;
    a.schedule_changed.notify_one();
    get_settings(State(a)).await
}

#[derive(Deserialize)]
struct PushReq {
    token: String,
}

async fn push_register(State(a): State<AppState>, Json(r): Json<PushReq>) -> ApiResult<Value> {
    if !net::push::is_valid_token(&r.token) {
        return Err(bad("not an Expo push token"));
    }
    a.store.add_push_token(&r.token)?;
    Ok(Json(json!({ "registered": true })))
}

/// Sends a test alert to every registered phone and reports what Expo said.
async fn push_test(State(a): State<AppState>) -> ApiResult<Value> {
    let phones = a.store.push_token_count()?;
    if phones == 0 {
        return Err(bad("no phones are registered for push; open the app on the phone first"));
    }
    let event = crate::model::Event {
        id: 0,
        ts: chrono::Utc::now(),
        kind: "test".into(),
        device_id: None,
        message: "Test alert: push notifications from your netthing agent are working.".into(),
        alert: None,
    };
    let out = a.push("netthing test", &event).await?;
    Ok(Json(json!({ "phones": phones, "not_registered": out.gone.len(), "errors": out.errors })))
}

async fn push_unregister(State(a): State<AppState>, Json(r): Json<PushReq>) -> ApiResult<Value> {
    Ok(Json(json!({ "removed": a.store.remove_push_token(&r.token)? })))
}

#[derive(Deserialize)]
struct HostReq {
    host: String,
    count: Option<u32>,
    ports: Option<Vec<u16>>,
}

/// Rejects anything that isn't a plausible hostname or IP before it reaches resolvers/tools.
fn check_host(h: &str) -> Result<&str, ApiError> {
    let h = h.trim();
    let valid = !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('-')
        && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:_".contains(c));
    if valid { Ok(h) } else { Err(bad("invalid host")) }
}

async fn tool_ping(Json(r): Json<HostReq>) -> ApiResult<Value> {
    let host = check_host(&r.host)?;
    let res = net::ping::ping(host, r.count.unwrap_or(5).clamp(1, 50), Duration::from_millis(500)).await?;
    Ok(Json(json!(res)))
}

async fn tool_trace(Json(r): Json<HostReq>) -> ApiResult<Value> {
    let host = check_host(&r.host)?;
    Ok(Json(json!(net::trace::trace(host, 30).await?)))
}

async fn tool_portscan(Json(r): Json<HostReq>) -> ApiResult<Value> {
    let host = check_host(&r.host)?;
    let ip = net::resolve(host).await?;
    let ports = r.ports.unwrap_or_else(|| net::ports::TOP_PORTS.to_vec());
    if ports.len() > 65535 {
        return Err(bad("too many ports"));
    }
    let res = net::ports::scan(ip, &ports, Duration::from_millis(1200), true).await;
    Ok(Json(json!({ "ip": ip, "ports": res })))
}

#[derive(Deserialize)]
struct WolReq {
    mac: String,
}

async fn tool_wol(State(a): State<AppState>, Json(r): Json<WolReq>) -> ApiResult<Value> {
    net::wol::wake(&r.mac, broadcast_addr(&a)).await.map_err(|e| bad(e.to_string()))?;
    Ok(Json(json!({ "sent": true })))
}

async fn tool_dns(Json(r): Json<HostReq>) -> ApiResult<Value> {
    let host = check_host(&r.host)?.to_string();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Json(json!({ "query": host, "ptr": net::reverse_dns(ip).await })));
    }
    let addrs: Vec<String> = tokio::net::lookup_host((host.as_str(), 0))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map(|a| a.ip().to_string())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(Json(json!({ "query": host, "addresses": addrs })))
}

async fn ws(State(a): State<AppState>, upgrade: WebSocketUpgrade) -> Response {
    upgrade.on_upgrade(move |socket| ws_loop(a, socket))
}

async fn ws_loop(a: AppState, mut socket: WebSocket) {
    let mut rx = a.events.subscribe();
    // Reverse proxies (nginx, Cloudflare) close WebSockets that are quiet for about a minute.
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.tick().await;
    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            ev = rx.recv() => match ev {
                Ok(ev) => {
                    let text = serde_json::to_string(&ev).unwrap_or_default();
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            },
            msg = socket.recv() => match msg {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_matches_a_known_hmac() {
        // printf 'netthing-proof:abcdefgh12345678' | openssl dgst -sha256 -hmac secret
        assert_eq!(prove("secret", "abcdefgh12345678"), "3aca851d817de5004ade07957291071aa81b17d195c4842393feedeefcde5b2b");
    }

    #[test]
    fn private_addresses() {
        for ip in ["10.0.0.5", "192.168.1.2", "127.0.0.1", "100.100.1.1", "::1", "fd00::1", "fe80::1", "::ffff:192.168.1.2"] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.200.1.1", "2001:db8::1", "::ffff:8.8.8.8"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn hosts_reach_tools_only_when_plausible() {
        assert!(check_host("nas.local").is_ok() && check_host("fe80::1").is_ok());
        for h in ["", "-oProxyCommand=x", "a b", "a;b", "$(id)", "http://x/"] {
            assert!(check_host(h).is_err(), "{h}");
        }
    }
}
