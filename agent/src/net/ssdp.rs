//! SSDP / UPnP discovery. Sends an M-SEARCH and fetches each device description
//! to learn friendly name, manufacturer and model.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

#[derive(Debug, Default, Clone)]
pub struct UpnpDevice {
    pub server: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_type: Option<String>,
    pub is_igd: bool,
    /// (serviceType, absolute controlURL) from the description, for SOAP calls (see `igd`).
    pub services: Vec<(String, String)>,
}

/// Addresses kept from one search; far more than a home network has.
const MAX_RESPONDERS: usize = 1024;

pub async fn discover(duration: Duration) -> HashMap<IpAddr, UpnpDevice> {
    let mut out: HashMap<IpAddr, UpnpDevice> = HashMap::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return out;
    };
    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    let target: SocketAddr = "239.255.255.250:1900".parse().unwrap();
    for _ in 0..2 {
        let _ = sock.send_to(msg.as_bytes(), target).await;
    }

    let mut locations: HashMap<IpAddr, String> = HashMap::new();
    let deadline = Instant::now() + duration;
    let mut buf = [0u8; 2048];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Ok(Ok((n, from))) = tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await else {
            break;
        };
        if out.len() >= MAX_RESPONDERS && !out.contains_key(&from.ip()) {
            continue;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        let entry = out.entry(from.ip()).or_default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once(':') else { continue };
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "server" => entry.server = Some(v.to_string()),
                "location" if on_host(v, from.ip()) => {
                    locations.entry(from.ip()).or_insert_with(|| v.to_string());
                }
                "st" | "nt" if v.contains("InternetGatewayDevice") || v.contains("WANIPConnection") => {
                    entry.is_igd = true
                }
                _ => {}
            }
        }
    }

    if let Ok(client) = super::lan_http_client() {
        let fetches = locations.into_iter().map(|(ip, url)| {
            let client = client.clone();
            async move {
                let location = url.clone();
                let res = client.get(&url).timeout(Duration::from_secs(3)).send().await.ok()?;
                let text = super::capped_text(res).await?;
                Some((ip, text, location))
            }
        });
        for (ip, xml, url) in futures::future::join_all(fetches).await.into_iter().flatten() {
            let d = out.entry(ip).or_default();
            d.friendly_name = xml_tag(&xml, "friendlyName");
            d.manufacturer = xml_tag(&xml, "manufacturer");
            d.model_name = xml_tag(&xml, "modelName");
            d.model_number = xml_tag(&xml, "modelNumber");
            d.device_type = xml_tag(&xml, "deviceType");
            if xml.contains("InternetGatewayDevice") {
                d.is_igd = true;
                d.services = services(&xml, &url, ip);
            }
        }
    }
    out
}

/// Whether `url` is plain HTTP on `ip` itself. Anything on the LAN can answer a search, so a reply
/// only gets us to talk to the device that sent it, never to a third party (or to this machine).
fn on_host(url: &str, ip: IpAddr) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| u.scheme() == "http" && u.host_str().and_then(|h| h.parse::<IpAddr>().ok()) == Some(ip))
}

/// Every `<service>`'s type and control URL, resolved against URLBase or the description's URL.
/// Only those on the device itself.
fn services(xml: &str, location: &str, ip: IpAddr) -> Vec<(String, String)> {
    let base = xml_tag(xml, "URLBase").unwrap_or_else(|| location.to_string());
    let Ok(base) = reqwest::Url::parse(&base) else { return vec![] };
    xml.split("<service>")
        .skip(1)
        .filter_map(|block| {
            let block = block.split("</service>").next()?;
            let control = base.join(&xml_tag(block, "controlURL")?).ok()?;
            // The type goes into a header and an XML attribute.
            let ty = xml_tag(block, "serviceType")?;
            (on_host(control.as_str(), ip) && ty.chars().all(|c| c.is_ascii_alphanumeric() || ":-_.".contains(c))).then(|| (ty, control.to_string()))
        })
        .take(32)
        .collect()
}

/// First occurrence of `<tag>value</tag>`; good enough for UPnP descriptions and SOAP replies.
pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find("</")? + start;
    let v = xml[start..end]
        .trim()
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">");
    (!v.is_empty()).then_some(v)
}

#[cfg(test)]
mod tests {
    #[test]
    fn xml() {
        let x = "<root><device><friendlyName>Living Room TV</friendlyName><manufacturer>LG &amp; Co</manufacturer></device></root>";
        assert_eq!(super::xml_tag(x, "friendlyName").as_deref(), Some("Living Room TV"));
        assert_eq!(super::xml_tag(x, "manufacturer").as_deref(), Some("LG & Co"));
        assert_eq!(super::xml_tag(x, "modelName"), None);
    }

    #[test]
    fn igd_services() {
        let x = "<root><device><serviceList>\
            <service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/ctl/CmnIfCfg</controlURL></service>\
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>http://10.0.0.1:5000/ctl/IPConn</controlURL></service>\
            </serviceList></device></root>";
        let s = super::services(x, "http://10.0.0.1:5000/rootDesc.xml", "10.0.0.1".parse().unwrap());
        assert_eq!(s[0], ("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1".into(), "http://10.0.0.1:5000/ctl/CmnIfCfg".into()));
        assert_eq!(s[1].1, "http://10.0.0.1:5000/ctl/IPConn");
        // A description can't point us at another machine.
        assert_eq!(super::services(x, "http://10.0.0.66/desc.xml", "10.0.0.66".parse().unwrap()).len(), 1);
    }

    #[test]
    fn only_the_responder_itself() {
        let ip = "192.168.1.9".parse().unwrap();
        assert!(super::on_host("http://192.168.1.9:49152/desc.xml", ip));
        for url in ["http://127.0.0.1:7878/", "http://192.168.1.1/", "https://192.168.1.9/", "http://192.168.1.9@evil.example/", "http://evil.example/", "file:///etc/passwd"] {
            assert!(!super::on_host(url, ip), "{url}");
        }
    }
}
