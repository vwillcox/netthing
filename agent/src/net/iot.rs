//! Local discovery protocols of popular smart-home brands.
//!
//! Cheap Wi-Fi plugs, switches and bulbs rarely advertise over mDNS or UPnP, but most brands
//! have their own LAN discovery that reports the exact model:
//!
//! | Brand          | How                                                              |
//! |----------------|------------------------------------------------------------------|
//! | TP-Link Kasa   | XOR-obfuscated JSON `get_sysinfo` to UDP 9999                    |
//! | WiZ            | JSON `getSystemConfig` to UDP 38899                              |
//! | Yeelight       | SSDP-style `wifi_bulb` search on 239.255.255.250:1982            |
//! | Govee          | JSON `scan` to 239.255.255.250:4001, replies arrive on UDP 4002  |
//! |                | (only for devices with "LAN Control" enabled in the Govee app)   |
//! | Tuya / Smart Life (and the many brands built on it) | devices broadcast on UDP 6666/6667 every few seconds |
//!
//! We probe both the subnet broadcast address and every live host directly: replies to a
//! broadcast come from an address we never sent to, which host firewalls often drop.

use aes::Aes128;
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use serde_json::Value;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

#[derive(Debug, Clone, PartialEq)]
pub struct IotHit {
    pub protocol: &'static str,
    pub vendor: &'static str,
    pub model: Option<String>,
    pub name: Option<String>,
    pub kind: Option<&'static str>,
    /// Wi-Fi signal in dBm, when the device reports it (Kasa, WiZ).
    pub rssi: Option<i32>,
}

const MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

pub async fn discover(broadcast: Ipv4Addr, targets: &[Ipv4Addr], wait: Duration) -> HashMap<Ipv4Addr, IotHit> {
    let to = |port: u16, group: Ipv4Addr| -> Vec<SocketAddrV4> {
        std::iter::once(SocketAddrV4::new(group, port))
            .chain(targets.iter().map(|ip| SocketAddrV4::new(*ip, port)))
            .collect()
    };
    let deadline = Instant::now() + wait;
    let govee_scan = br#"{"msg":{"cmd":"scan","data":{"account_topic":"reserve"}}}"#;
    let kasa_query = kasa_crypt(br#"{"system":{"get_sysinfo":{}}}"#, true);
    let yeelight_search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1982\r\nMAN: \"ssdp:discover\"\r\nST: wifi_bulb\r\n";
    let (kasa, wiz, wiz_pilot, yeelight, govee, tuya_a, tuya_b) = tokio::join!(
        probe(&kasa_query, to(9999, broadcast), None, deadline),
        probe(br#"{"method":"getSystemConfig","params":{}}"#, to(38899, broadcast), None, deadline),
        // getPilot carries the bulb's Wi-Fi signal; getSystemConfig its model.
        probe(br#"{"method":"getPilot","params":{}}"#, to(38899, broadcast), None, deadline),
        probe(yeelight_search, to(1982, MULTICAST), None, deadline),
        probe(govee_scan, to(4001, MULTICAST), Some(4002), deadline),
        listen(6666, deadline),
        listen(6667, deadline),
    );
    let mut hits = HashMap::new();
    let mut add = |replies: Vec<(Ipv4Addr, Vec<u8>)>, parse: fn(&[u8]) -> Option<(Option<Ipv4Addr>, IotHit)>| {
        for (src, data) in replies {
            if let Some((ip, hit)) = parse(&data) {
                hits.entry(ip.unwrap_or(src)).or_insert(hit);
            }
        }
    };
    add(kasa, parse_kasa);
    add(wiz, parse_wiz);
    add(yeelight, parse_yeelight);
    add(govee, parse_govee);
    add(tuya_a, parse_tuya);
    add(tuya_b, parse_tuya);
    for (src, data) in wiz_pilot {
        let rssi = json(&data).and_then(|v| v.get("result")?.get("rssi")?.as_i64());
        if let (Some(hit), Some(r)) = (hits.get_mut(&src).filter(|h| h.protocol == "wiz"), rssi) {
            hit.rssi = Some(r as i32);
        }
    }
    hits
}

/// Send `payload` to every destination and collect replies until the deadline.
/// With `reply_port`, replies are expected on that fixed local port instead of the sending socket.
async fn probe(payload: &[u8], dests: Vec<SocketAddrV4>, reply_port: Option<u16>, deadline: Instant) -> Vec<(Ipv4Addr, Vec<u8>)> {
    let Ok(send) = bind(0) else { return vec![] };
    let recv = match reply_port {
        Some(p) => match bind(p) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::debug!("cannot listen on UDP {p}: {e}");
                return vec![];
            }
        },
        None => None,
    };
    for d in dests {
        let _ = send.send_to(payload, d).await;
    }
    collect(recv.as_ref().unwrap_or(&send), deadline).await
}

async fn listen(port: u16, deadline: Instant) -> Vec<(Ipv4Addr, Vec<u8>)> {
    match bind(port) {
        Ok(s) => collect(&s, deadline).await,
        Err(e) => {
            tracing::debug!("cannot listen on UDP {port}: {e}");
            vec![]
        }
    }
}

async fn collect(sock: &UdpSocket, deadline: Instant) -> Vec<(Ipv4Addr, Vec<u8>)> {
    let mut out = vec![];
    let mut buf = vec![0u8; 4096];
    // Enough for every device to answer several times, but a flood can't fill the memory.
    while out.len() < 4096
        && let Ok(Ok((n, SocketAddr::V4(src)))) = timeout_at(deadline, sock.recv_from(&mut buf)).await {
        out.push((*src.ip(), buf[..n].to_vec()));
    }
    out
}

/// UDP socket that can share its port with other listeners (e.g. Home Assistant) and broadcast.
fn bind(port: u16) -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    // macOS/BSD need SO_REUSEPORT to share a port; on Linux it would load-balance unicast instead.
    #[cfg(all(unix, not(target_os = "linux")))]
    s.set_reuse_port(true)?;
    s.set_broadcast(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    UdpSocket::from_std(s.into())
}

fn json(data: &[u8]) -> Option<Value> {
    serde_json::from_slice(data).ok()
}

fn str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

/// Kasa's "encryption": each byte XORed with the previous ciphertext byte, seeded with 171.
fn kasa_crypt(data: &[u8], encrypt: bool) -> Vec<u8> {
    let mut key = 171u8;
    data.iter()
        .map(|&b| {
            let out = key ^ b;
            key = if encrypt { out } else { b };
            out
        })
        .collect()
}

fn parse_kasa(data: &[u8]) -> Option<(Option<Ipv4Addr>, IotHit)> {
    let v = json(&kasa_crypt(data, false))?;
    let info = v.get("system")?.get("get_sysinfo")?;
    let ty = str_field(info, "type").or_else(|| str_field(info, "mic_type")).unwrap_or_default().to_uppercase();
    let kind = if ty.contains("BULB") || ty.contains("LIGHT") {
        Some("light")
    } else if ty.contains("PLUG") || ty.contains("SWITCH") {
        Some("smart_plug")
    } else {
        None
    };
    let model = str_field(info, "model").map(|m| format!("TP-Link Kasa {m}"));
    let rssi = info.get("rssi").and_then(Value::as_i64).map(|r| r as i32);
    Some((None, IotHit { protocol: "kasa", vendor: "TP-Link", model, name: str_field(info, "alias"), kind, rssi }))
}

fn parse_wiz(data: &[u8]) -> Option<(Option<Ipv4Addr>, IotHit)> {
    let v = json(data)?;
    let module = str_field(v.get("result")?, "moduleName")?;
    let kind = if module.to_uppercase().contains("SOCKET") { "smart_plug" } else { "light" };
    Some((None, IotHit { protocol: "wiz", vendor: "WiZ", model: Some(format!("WiZ {module}")), name: None, kind: Some(kind), rssi: None }))
}

fn parse_yeelight(data: &[u8]) -> Option<(Option<Ipv4Addr>, IotHit)> {
    let text = std::str::from_utf8(data).ok()?;
    let header = |name: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim().eq_ignore_ascii_case(name) && !v.trim().is_empty()).then(|| v.trim().to_string())
        })
    };
    let model = header("model")?;
    // Location: yeelight://10.0.0.5:55443
    let ip = header("location")
        .and_then(|l| l.rsplit("//").next().and_then(|h| h.split(':').next()).and_then(|h| h.parse().ok()));
    Some((ip, IotHit { protocol: "yeelight", vendor: "Yeelight", model: Some(format!("Yeelight {model}")), name: header("name"), kind: Some("light"), rssi: None }))
}

fn parse_govee(data: &[u8]) -> Option<(Option<Ipv4Addr>, IotHit)> {
    let v = json(data)?;
    let d = v.get("msg")?.get("data")?;
    let sku = str_field(d, "sku")?;
    let ip = str_field(d, "ip").and_then(|s| s.parse().ok());
    Some((ip, IotHit { protocol: "govee", vendor: "Govee", model: Some(format!("Govee {sku}")), name: None, kind: None, rssi: None }))
}

/// md5("yGAdlopoPVldABfn"): the fixed key Tuya devices use for their UDP 6667 broadcasts.
const TUYA_UDP_KEY: [u8; 16] = [0x6c, 0x1e, 0xc8, 0xe2, 0xbb, 0x9b, 0xb5, 0x9a, 0xb5, 0x0b, 0x0d, 0xaf, 0x64, 0x9b, 0x41, 0x0a];

fn parse_tuya(data: &[u8]) -> Option<(Option<Ipv4Addr>, IotHit)> {
    // 0x000055AA | seq | cmd | len | retcode | payload | crc | 0x0000AA55
    if data.len() < 28 || data[..4] != [0, 0, 0x55, 0xaa] {
        return None;
    }
    let body = &data[20..data.len() - 8];
    let v = json(body).or_else(|| json(&aes_ecb_decrypt(body)?))?;
    let ip = str_field(&v, "ip").and_then(|s| s.parse().ok());
    let model = str_field(&v, "productKey").map(|k| format!("Tuya device ({k})"));
    Some((ip, IotHit { protocol: "tuya", vendor: "Tuya", model, name: None, kind: None, rssi: None }))
}

fn aes_ecb_decrypt(data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }
    let cipher = Aes128::new(GenericArray::from_slice(&TUYA_UDP_KEY));
    let mut out = data.to_vec();
    for block in out.chunks_mut(16) {
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
    }
    let pad = *out.last()? as usize;
    if !(1..=16).contains(&pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;

    #[test]
    fn kasa_sysinfo() {
        let reply = kasa_crypt(
            br#"{"system":{"get_sysinfo":{"alias":"Kettle","model":"HS110(UK)","type":"IOT.SMARTPLUGSWITCH","rssi":-63}}}"#,
            true,
        );
        let (_, hit) = parse_kasa(&reply).unwrap();
        assert_eq!(hit.model.as_deref(), Some("TP-Link Kasa HS110(UK)"));
        assert_eq!(hit.name.as_deref(), Some("Kettle"));
        assert_eq!(hit.kind, Some("smart_plug"));
        assert_eq!(hit.rssi, Some(-63));
    }

    #[test]
    fn wiz_yeelight_govee() {
        let (_, w) = parse_wiz(br#"{"method":"getSystemConfig","result":{"mac":"a8bb50000000","moduleName":"ESP10_SOCKET_06"}}"#).unwrap();
        assert_eq!(w.kind, Some("smart_plug"));

        let y = b"HTTP/1.1 200 OK\r\nLocation: yeelight://10.0.0.5:55443\r\nmodel: color\r\nname: Desk\r\n";
        let (ip, y) = parse_yeelight(y).unwrap();
        assert_eq!(ip, Some(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(y.model.as_deref(), Some("Yeelight color"));

        let (ip, g) = parse_govee(br#"{"msg":{"cmd":"scan","data":{"ip":"10.0.0.6","device":"1F:80","sku":"H6008"}}}"#).unwrap();
        assert_eq!(ip, Some(Ipv4Addr::new(10, 0, 0, 6)));
        assert_eq!(g.model.as_deref(), Some("Govee H6008"));
    }

    #[test]
    fn tuya_encrypted_broadcast() {
        let json = br#"{"ip":"10.0.0.40","gwId":"bf123","productKey":"keyabc","version":"3.3"}"#;
        let mut body = json.to_vec();
        let pad = 16 - body.len() % 16;
        body.extend(std::iter::repeat_n(pad as u8, pad));
        let cipher = Aes128::new(GenericArray::from_slice(&TUYA_UDP_KEY));
        for block in body.chunks_mut(16) {
            cipher.encrypt_block(GenericArray::from_mut_slice(block));
        }
        let mut pkt = vec![0, 0, 0x55, 0xaa, 0, 0, 0, 0, 0, 0, 0, 0x13, 0, 0, 0, 0, 0, 0, 0, 0];
        pkt.extend(&body);
        pkt.extend([0, 0, 0, 0, 0, 0, 0xaa, 0x55]);
        let (ip, hit) = parse_tuya(&pkt).unwrap();
        assert_eq!(ip, Some(Ipv4Addr::new(10, 0, 0, 40)));
        assert_eq!(hit.model.as_deref(), Some("Tuya device (keyabc)"));
    }
}
