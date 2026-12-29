//! Heuristic device recognition: combines vendor, hostname, mDNS services,
//! UPnP descriptions and open ports into a device type, model and OS guess.

use crate::model::Device;

pub const KINDS: &[&str] = &[
    "router", "access_point", "switch", "computer", "laptop", "server", "nas", "phone", "tablet",
    "tv", "media_player", "speaker", "game_console", "printer", "camera", "smart_home", "smart_plug", "light",
    "thermostat", "iot", "raspberry_pi", "virtual_machine", "watch", "unknown",
];

fn has(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hay.contains(n))
}

/// Whole words only, for free text such as page titles, where a short needle ("ios") can sit
/// inside an unrelated word ("kiosk").
pub(crate) fn has_word(hay: &str, needles: &[&str]) -> bool {
    // A needle's own punctuation ("desktop-", "hap:") is boundary enough on that side.
    let edge = |outside: Option<char>, inside: Option<char>| outside.is_none_or(|c| !c.is_alphanumeric()) || inside.is_some_and(|c| !c.is_alphanumeric());
    needles.iter().any(|n| {
        hay.match_indices(n)
            .any(|(i, _)| edge(hay[..i].chars().next_back(), n.chars().next()) && edge(hay[i + n.len()..].chars().next(), n.chars().next_back()))
    })
}

pub fn classify(d: &mut Device, is_gateway: bool) {
    let vendor = d.vendor.clone().unwrap_or_default().to_lowercase();
    let host = d.hostname.clone().unwrap_or_default().to_lowercase();
    let services = d.services.join(" ").to_lowercase();
    let model_hint = d
        .info
        .get("lan_model")
        .or_else(|| d.info.get("model"))
        .or_else(|| d.info.get("md"))
        .or_else(|| d.info.get("upnp_model"))
        .cloned()
        .unwrap_or_default()
        .to_lowercase();
    // What the device says about itself: DHCP, brand protocols, the netthing app.
    let extra = ["dhcp_hostname", "dhcp_vendor_class", "lan_vendor", "app_model", "app_os"]
        .iter()
        .filter_map(|k| d.info.get(*k))
        .map(|s| s.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    let all = format!("{vendor} {host} {services} {model_hint} {extra}");
    // Free text from its web pages, certificate and file server: matched by whole words.
    let text = ["http_title", "http_server", "tls_name", "tls_org", "tls_issuer", "smb_os"]
        .iter()
        .filter_map(|k| d.info.get(*k))
        .map(|s| s.to_lowercase())
        .collect::<Vec<_>>()
        .join(" | ");
    let matches = |needles: &[&str]| has(&all, needles) || has_word(&text, needles);
    // Brand LAN protocols (Kasa, WiZ, ...) say outright whether they are a plug or a bulb.
    let kind_hint = d.info.get("kind_hint").cloned();
    let ports = &d.open_ports;
    let port = |p: u16| ports.contains(&p);

    // Model: prefer explicit model strings from brand protocols, mDNS TXT and UPnP. Not the
    // netthing app's: a phone's model code ("SM-F956B") would push aside the name its owner gave it.
    if d.model.is_none() {
        d.model = ["lan_model", "upnp_model", "md", "ty", "usb_MDL"]
            .iter()
            .filter_map(|k| d.info.get(*k))
            .find(|m| plausible_model(m))
            .cloned()
            .or_else(|| {
                // Samba advertises "MacSamba" so Finder shows an icon; it says nothing of the hardware.
                d.info
                    .get("model")
                    .filter(|m| plausible_model(m) && !m.eq_ignore_ascii_case("macsamba"))
                    .map(|m| apple_model_name(m).unwrap_or(m).to_string())
            });
    }

    let kind = if is_gateway {
        "router"
    } else if d.info.contains_key("this_device") {
        "computer"
    } else if let Some(k) = kind_hint.as_deref().filter(|k| KINDS.contains(k)) {
        k
    } else if has(&vendor, &["vmware", "virtualbox", "qemu", "kvm", "parallels", "hyper-v"]) {
        "virtual_machine"
    } else if has(&vendor, &["raspberry pi"]) || has(&host, &["raspberrypi"]) {
        "raspberry_pi"
    } else if matches(&["ipp", "printer", "pdl-datastream", "jetdirect", "laserjet", "officejet", "deskjet", "epson", "brother", "kyocera", "ricoh", "lexmark", "xerox"])
        || port(9100) || port(631) || port(515)
    {
        "printer"
    } else if matches(&["googlecast", "chromecast", "roku", "appletv", "apple tv", "mediaremotetv", "androidtv", "fire tv", "nvidia shield", "nvstream"]) {
        if matches(&["tv", "bravia", "webos", "tizen", "vizio", "hisense", "tcl"]) && !matches(&["appletv", "apple tv", "chromecast", "roku", "streamer", "stick"]) {
            "tv"
        } else {
            "media_player"
        }
    } else if matches(&["sonos", "spotify-connect", "bose", "homepod", "audioaccessory", "echo", "amzn-wplay", "raop"]) && !matches(&["macbook", "imac", "iphone", "ipad", "mac mini", "mac studio", "mac pro", "mac1", "macmini"]) {
        "speaker"
    } else if matches(&["samsung tv", "lg webos", "bravia", "smart tv", "[tv]", "webostv", "tizen", "vizio", "hisense"]) {
        "tv"
    } else if matches(&["usw-", "unifi switch", "managed switch", "procurve", "catalyst", "tl-sg", "netgear gs"]) {
        "switch"
    } else if matches(&["playstation", "xbox", "nintendo", "switch-"]) {
        "game_console"
    } else if matches(&["hikvision", "dahua", "axis-video", "reolink", "amcrest", "wyze", "arlo", "ring doorbell", "camera", "ipcam"]) || port(554) || port(37777) {
        "camera"
    } else if matches(&["hue", "lifx", "wiz", "nanoleaf", "yeelight"]) {
        "light"
    } else if matches(&["nest", "ecobee", "tado", "thermostat"]) {
        "thermostat"
    } else if matches(&["synology", "qnap", "netgear readynas", "truenas", "unraid", "adisk", "western digital", "wd my", "drobo"]) {
        "nas"
    } else if matches(&["ubiquiti", "unifi", "eero", "orbi", "deco", "access point", "mesh"]) {
        "access_point"
    } else if matches(&["smart plug", "plug", "outlet", "wall switch", "smart switch", "light switch", "dimmer", "relay", "wemo", "meross", "sonoff", "shelly", "tapo", "kasa", "kp303", "kp115", "hs100", "hs110"]) {
        "smart_plug"
    } else if matches(&["homekit", "hap:", "matter", "tuya", "esphome", "espressif", "tasmota", "home-assistant", "smartthings", "philips lighting", "belkin", "govee", "ihoment"]) {
        "smart_home"
    } else if matches(&["iphone", "android", "pixel", "galaxy", "oneplus", "xiaomi", "redmi", "huawei", "oppo", "motorola", "phone", "fold", "flip"]) || port(62078) {
        "phone"
    } else if matches(&["ipad", "tablet", "kindle", "fire hd"]) {
        "tablet"
    } else if matches(&["watch"]) {
        "watch"
    } else if matches(&["macbook", "laptop", "notebook", "thinkpad", "xps"]) {
        "laptop"
    } else if matches(&["imac", "mac mini", "macmini", "macpro", "desktop-", "workstation", "-pc", "windows"]) || port(3389) || port(445) || port(548) {
        "computer"
    } else if matches(&["proxmox", "esxi", "server", "docker", "kubernetes"]) || port(22) && !port(80) {
        "server"
    } else if has(&vendor, &["cisco", "juniper", "aruba", "mikrotik", "netgear", "tp-link", "d-link", "zyxel", "avm", "fritz"]) && (port(80) || port(443)) {
        "access_point"
    } else if vendor.contains("private (randomized") {
        // Randomized MACs are almost always phones, tablets or laptops.
        "phone"
    } else if has(&vendor, &["espressif", "tuya", "shenzhen", "hui zhou gaoshengda", "azurewave", "murata"])
        || d.info.get("dhcp_fingerprint").is_some_and(|f| crate::net::dhcp::os_from_fingerprint(f).is_some())
    {
        // Microcontroller firmware: a smart-home gadget of some kind.
        "iot"
    } else {
        "unknown"
    };
    d.kind = d.custom_kind.clone().unwrap_or_else(|| kind.to_string());

    if d.os.is_none() {
        d.os = if let Some(os) = d.info.get("app_os") {
            Some(os.clone())
        } else if matches(&["iphone", "ipad"]) || has_word(&format!("{all} | {text}"), &["ios"]) || port(62078) {
            Some("iOS".into())
        } else if matches(&["macbook", "imac", "mac mini", "macos", "afpovertcp"]) {
            Some("macOS".into())
        } else if matches(&["android", "pixel", "galaxy"]) || port(5555) {
            Some("Android".into())
        } else if let Some(os) = d.info.get("smb_os") {
            Some(os.clone())
        } else if matches(&["windows", "desktop-", "laptop-"]) || port(3389) || port(135) {
            Some("Windows".into())
        } else if matches(&["raspberry", "ubuntu", "debian", "linux", "openwrt"]) || d.kind == "raspberry_pi" {
            Some("Linux".into())
        } else {
            d.info
                .get("dhcp_vendor_class")
                .and_then(|v| crate::net::dhcp::os_from_vendor_class(v))
                .or_else(|| d.info.get("dhcp_fingerprint").and_then(|f| crate::net::dhcp::os_from_fingerprint(f)))
                .map(String::from)
        };
    }
}

/// TXT records reuse keys like `md` for opaque ids; require something human readable.
fn plausible_model(m: &str) -> bool {
    let letters = m.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let hex_id = m.len() >= 12 && m.chars().all(|c| c.is_ascii_hexdigit());
    letters >= 2 && !hex_id && m.len() <= 64
}

/// Apple mDNS `model=` identifiers -> marketing family.
fn apple_model_name(id: &str) -> Option<&'static str> {
    let id_l = id.to_lowercase();
    Some(if id_l.starts_with("macbookpro") {
        "MacBook Pro"
    } else if id_l.starts_with("macbookair") {
        "MacBook Air"
    } else if id_l.starts_with("macbook") {
        "MacBook"
    } else if id_l.starts_with("imac") {
        "iMac"
    } else if id_l.starts_with("macmini") {
        "Mac mini"
    } else if id_l.starts_with("macpro") {
        "Mac Pro"
    } else if id_l.starts_with("mac1") {
        "Mac (Apple silicon)"
    } else if id_l.starts_with("appletv") {
        "Apple TV"
    } else if id_l.starts_with("audioaccessory") {
        "HomePod"
    } else if id_l.starts_with("iphone") {
        "iPhone"
    } else if id_l.starts_with("ipad") {
        "iPad"
    } else if id_l.starts_with("watch") {
        "Apple Watch"
    } else {
        return None;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(vendor: &str, host: &str, services: &[&str], ports: &[u16]) -> Device {
        Device {
            vendor: Some(vendor.into()),
            hostname: Some(host.into()),
            services: services.iter().map(|s| s.to_string()).collect(),
            open_ports: ports.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn recognises_common_devices() {
        let mut d = dev("Brother Industries", "brn123", &["ipp: Brother HL-L2350DW"], &[631]);
        classify(&mut d, false);
        assert_eq!(d.kind, "printer");

        let mut d = dev("Apple, Inc.", "Johns-iPhone", &[], &[62078]);
        classify(&mut d, false);
        assert_eq!(d.kind, "phone");
        assert_eq!(d.os.as_deref(), Some("iOS"));

        let mut d = dev("Raspberry Pi Trading", "pi4", &[], &[22]);
        classify(&mut d, false);
        assert_eq!(d.kind, "raspberry_pi");

        let mut d = dev("Google", "", &["googlecast: Living Room"], &[8009]);
        classify(&mut d, false);
        assert_eq!(d.kind, "media_player");

        let mut d = dev("Whatever", "", &[], &[]);
        classify(&mut d, true);
        assert_eq!(d.kind, "router");
        let mut d = dev("TP-Link", "Tapo_Plug_P110", &[], &[]);
        classify(&mut d, false);
        assert_eq!(d.kind, "smart_plug");

        // A maker-less device running microcontroller firmware.
        let mut d = dev("Private", "", &[], &[]);
        d.info.insert("dhcp_fingerprint".into(), "1,3,28,6".into());
        classify(&mut d, false);
        assert_eq!(d.kind, "iot");
        assert_eq!(d.os.as_deref(), Some("Embedded (lwIP)"));

        // Only the DHCP vendor class gives this one away.
        let mut d = dev("Private", "", &[], &[]);
        d.info.insert("dhcp_vendor_class".into(), "MSFT 5.0".into());
        classify(&mut d, false);
        assert_eq!(d.os.as_deref(), Some("Windows"));

        // A brand protocol's answer beats vendor guesswork.
        let mut d = dev("Espressif Inc.", "", &["wiz: WiZ ESP10_SOCKET_06"], &[]);
        d.info.insert("lan_model".into(), "WiZ ESP10_SOCKET_06".into());
        d.info.insert("kind_hint".into(), "smart_plug".into());
        classify(&mut d, false);
        assert_eq!(d.kind, "smart_plug");
        assert_eq!(d.model.as_deref(), Some("WiZ ESP10_SOCKET_06"));
    }

    #[test]
    fn self_reported_phone() {
        let mut d = dev("Private (randomized MAC)", "", &[], &[]);
        d.info.insert("app_model".into(), "samsung SM-F956B".into());
        d.info.insert("app_os".into(), "Android 16".into());
        classify(&mut d, false);
        assert_eq!((d.kind.as_str(), d.model.as_deref(), d.os.as_deref()), ("phone", None, Some("Android 16")));
    }

    #[test]
    fn free_text_matches_whole_words() {
        // "Kiosk" isn't iOS, in a page title or a service name.
        let mut d = dev("", "nas", &["spotify-connect: Kiosk"], &[22, 80]);
        d.info.insert("http_title".into(), "Kiosk dashboard".into());
        classify(&mut d, false);
        assert_eq!(d.os, None);
        assert!(has_word("unifi os | nginx", &["unifi"]) && has_word("my desktop-pc", &["desktop-"]) && !has_word("kiosk", &["ios"]));

        // A UniFi switch's management address, across the router (no MAC, so no vendor).
        let mut d = dev("", "USW-Flex-2.localdomain", &[], &[22]);
        classify(&mut d, false);
        assert_eq!(d.kind, "switch");
    }

    #[test]
    fn self_described_servers() {
        // A Windows PC with NetBIOS off, known only from its SMB server.
        let mut d = dev("Micro-Star International", "", &[], &[445]);
        d.info.insert("smb_os".into(), "Windows 11 (build 26100)".into());
        classify(&mut d, false);
        assert_eq!((d.kind.as_str(), d.os.as_deref()), ("computer", Some("Windows 11 (build 26100)")));

        // A NAS whose web page and certificate give it away.
        let mut d = dev("Private", "", &[], &[443]);
        d.info.insert("tls_org".into(), "Synology Inc.".into());
        classify(&mut d, false);
        assert_eq!(d.kind, "nas");
    }

    #[test]
    fn apple_model() {
        let mut d = dev("Apple", "studio", &["device-info: studio"], &[]);
        d.info.insert("model".into(), "MacBookPro18,3".into());
        classify(&mut d, false);
        assert_eq!(d.model.as_deref(), Some("MacBook Pro"));
    }

    #[test]
    fn samba_placeholder_model() {
        let mut d = dev("Raspberry Pi Trading Ltd", "raspberrypi", &["device-info: RASPBERRYPI"], &[445]);
        d.info.insert("model".into(), "MacSamba".into());
        classify(&mut d, false);
        assert_eq!((d.model, d.kind.as_str()), (None, "raspberry_pi"));
    }
}
