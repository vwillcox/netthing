//! Asks devices with a web server about themselves. Shelly and Tasmota firmware answer with their
//! model and Wi-Fi details (network, signal, channel, mode); anything else gets its front page's
//! title and server software noted.

use serde_json::Value;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Facts for `Device::info` (keys as in `connection` and `agent::apply_iot`), plus a service label.
#[derive(Debug, Default, PartialEq)]
pub struct HttpInfo {
    pub facts: Vec<(&'static str, String)>,
    pub service: Option<String>,
}

/// What a web server's front page says about it.
#[derive(Debug, Default, PartialEq)]
pub struct Page {
    pub title: Option<String>,
    /// The `Server` header ("lighttpd/1.4.59", "Microsoft-IIS/10.0").
    pub server: Option<String>,
}

impl Page {
    /// From a raw HTTP/1.1 response (headers and the start of the body).
    pub fn from_response(raw: &[u8]) -> Page {
        let text = String::from_utf8_lossy(raw);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let server = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("server"))
            .map(|(_, v)| v.trim().to_string());
        // Only a page that loaded has a title worth keeping, not an error or a redirect.
        let ok = head.split(' ').nth(1).is_some_and(|code| code.starts_with('2'));
        Page { title: if ok { title_of(body) } else { None }, server: server.filter(|s| !s.is_empty()) }
    }

    pub fn facts(&self) -> Vec<(&'static str, String)> {
        let mut f = vec![];
        f.extend(self.title.clone().map(|t| ("http_title", t)));
        f.extend(self.server.clone().map(|s| ("http_server", s.chars().take(100).collect())));
        f
    }
}

/// The text of the `<title>` element, with entities and white space tidied.
pub fn title_of(html: &str) -> Option<String> {
    // ASCII lowercasing keeps byte offsets, so positions found in `lower` apply to `html`.
    let lower = html.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let raw = html[start..end].split_whitespace().collect::<Vec<_>>().join(" ");
    let t = [("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&#39;", "'"), ("&#039;", "'"), ("&nbsp;", " ")]
        .iter()
        .fold(raw, |t, (from, to)| t.replace(from, to));
    let t: String = t.trim().chars().take(100).collect();
    Some(t).filter(|t| !t.is_empty())
}

pub async fn probe(ip: Ipv4Addr) -> HttpInfo {
    let Ok(client) = super::lan_http_client() else { return HttpInfo::default() };
    let get = |path: &str| {
        let req = client.get(format!("http://{ip}{path}")).timeout(Duration::from_secs(3));
        async move { serde_json::from_str::<Value>(&super::capped_text(req.send().await.ok()?.error_for_status().ok()?).await?).ok() }
    };
    if let Some(shelly) = get("/shelly").await {
        let gen2 = shelly.get("gen").and_then(Value::as_u64).is_some_and(|g| g >= 2);
        let wifi = if gen2 { get("/rpc/Wifi.GetStatus").await } else { get("/status").await.and_then(|s| s.get("wifi_sta").cloned()) };
        if let Some(info) = parse_shelly(&shelly, wifi.as_ref()) {
            return info;
        }
    }
    if let Some(info) = get("/cm?cmnd=Status%200").await.and_then(|v| parse_tasmota(&v)) {
        return info;
    }
    let page = async {
        let mut resp = client.get(format!("http://{ip}/")).timeout(Duration::from_secs(3)).send().await.ok()?;
        let server = resp.headers().get(reqwest::header::SERVER).and_then(|v| v.to_str().ok()).map(|s| s.trim().to_string());
        let mut body = vec![];
        if resp.status().is_success() {
            while body.len() < 64 * 1024 {
                match resp.chunk().await {
                    Ok(Some(c)) => body.extend_from_slice(&c),
                    _ => break,
                }
            }
        }
        Some(Page { title: title_of(&String::from_utf8_lossy(&body)), server: server.filter(|s| !s.is_empty()) })
    };
    HttpInfo { facts: page.await.map(|p| p.facts()).unwrap_or_default(), service: None }
}

fn s(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(x) => Some(x.trim().to_string()).filter(|x| !x.is_empty()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_shelly(dev: &Value, wifi: Option<&Value>) -> Option<HttpInfo> {
    // Gen1: {"type":"SHSW-1","mac":...}; Gen2+: {"model":"SNSW-001X16EU","gen":2,"app":"Plus1",...}
    let model = s(dev, "app").or_else(|| s(dev, "model")).or_else(|| s(dev, "type"))?;
    s(dev, "mac")?;
    let mut f = vec![("lan_vendor", "Shelly".to_string()), ("lan_model", format!("Shelly {model}"))];
    let upper = model.to_uppercase();
    let kind = if ["BULB", "RGBW", "DUO", "VINTAGE", "DIMMER"].iter().any(|k| upper.contains(k)) { "light" } else { "smart_plug" };
    f.push(("kind_hint", kind.into()));
    if let Some(n) = s(dev, "name") {
        f.push(("lan_name", n));
    }
    if let Some(w) = wifi {
        if let Some(rssi) = s(w, "rssi") {
            f.push(("wifi_rssi", rssi));
            f.push(("wifi_source", "Shelly".into()));
        }
        if let Some(ssid) = s(w, "ssid") {
            f.push(("wifi_ssid", ssid));
        }
    }
    Some(HttpInfo { facts: f, service: Some(format!("shelly: {model}")) })
}

fn parse_tasmota(v: &Value) -> Option<HttpInfo> {
    let status = v.get("Status")?;
    v.get("StatusNET")?;
    let mut f = vec![("wifi_source", "Tasmota".to_string())];
    let name = s(status, "DeviceName").or_else(|| status.get("FriendlyName")?.get(0)?.as_str().map(str::to_string));
    if let Some(n) = name.filter(|n| !n.eq_ignore_ascii_case("tasmota")) {
        f.push(("lan_name", n));
    }
    if let Some(hw) = v.get("StatusFWR").and_then(|fw| s(fw, "Hardware")) {
        f.push(("wifi_chip", hw));
    }
    if let Some(w) = v.get("StatusSTS").and_then(|st| st.get("Wifi")) {
        for (key, field) in [("wifi_ssid", "SSId"), ("wifi_rssi", "Signal"), ("wifi_channel", "Channel")] {
            if let Some(x) = s(w, field) {
                f.push((key, x));
            }
        }
        if let Some(ch) = w.get("Channel").and_then(Value::as_u64) {
            f.push(("wifi_band", if ch <= 14 { "2.4 GHz" } else { "5 GHz" }.into()));
        }
        // "11n", "11ax", ...
        let standard = match s(w, "Mode").as_deref() {
            Some("11be") => Some("7"),
            Some("11ax") => Some("6"),
            Some("11ac") => Some("5"),
            Some("11n") => Some("4"),
            Some("11g" | "11b" | "11a") => Some("0"),
            _ => None,
        };
        if let Some(st) = standard {
            f.push(("wifi_standard", st.into()));
        }
    }
    Some(HttpInfo { facts: f, service: Some("tasmota".into()) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn get<'a>(i: &'a HttpInfo, k: &str) -> Option<&'a str> {
        i.facts.iter().find(|(key, _)| *key == k).map(|(_, v)| v.as_str())
    }

    #[test]
    fn shelly_gen1_and_gen2() {
        let g1 = parse_shelly(&json!({"type": "SHSW-1", "mac": "A4CF12F45678", "auth": false}), Some(&json!({"connected": true, "ssid": "Home", "rssi": -58}))).unwrap();
        assert_eq!((get(&g1, "lan_model"), get(&g1, "wifi_rssi"), get(&g1, "wifi_ssid")), (Some("Shelly SHSW-1"), Some("-58"), Some("Home")));
        let g2 = parse_shelly(&json!({"name": "Porch", "model": "SNSW-001X16EU", "gen": 2, "app": "Plus1", "mac": "E465B8000000"}), None).unwrap();
        assert_eq!((get(&g2, "lan_model"), get(&g2, "lan_name"), get(&g2, "kind_hint")), (Some("Shelly Plus1"), Some("Porch"), Some("smart_plug")));
        assert_eq!(parse_shelly(&json!({"error": "not found"}), None), None);
    }

    #[test]
    fn page_titles() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\nContent-Type: text/html\r\n\r\n<html><head><TITLE>\n  Pi-hole &amp; friends\n</TITLE></head>";
        assert_eq!(Page::from_response(raw), Page { title: Some("Pi-hole & friends".into()), server: Some("lighttpd/1.4.59".into()) });
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: https://10.0.0.1/\r\nserver: nginx\r\n\r\n<title>302 Found</title>";
        assert_eq!(Page::from_response(redirect), Page { title: None, server: Some("nginx".into()) });
        assert_eq!(title_of("<title></title>"), None);
        assert_eq!(title_of("<title lang=\"en\">Synology DiskStation</title>").as_deref(), Some("Synology DiskStation"));
    }

    #[test]
    fn tasmota() {
        let v = json!({
            "Status": {"Module": 1, "DeviceName": "Kitchen plug", "FriendlyName": ["Kitchen plug"]},
            "StatusNET": {"Hostname": "kitchen-1234", "IPAddress": "10.0.0.50"},
            "StatusFWR": {"Version": "14.1.0", "Hardware": "ESP8266EX"},
            "StatusSTS": {"Wifi": {"AP": 1, "SSId": "Home", "Channel": 6, "Mode": "11n", "RSSI": 100, "Signal": -44}}
        });
        let t = parse_tasmota(&v).unwrap();
        assert_eq!((get(&t, "lan_name"), get(&t, "wifi_chip")), (Some("Kitchen plug"), Some("ESP8266EX")));
        assert_eq!((get(&t, "wifi_rssi"), get(&t, "wifi_channel"), get(&t, "wifi_band"), get(&t, "wifi_standard")), (Some("-44"), Some("6"), Some("2.4 GHz"), Some("4")));
        assert_eq!(parse_tasmota(&json!({"WARNING": "Need user=<username>&password=<password>"})), None);
    }
}
