//! Bluetooth devices the agent's own radio hears: names, makers and what kind of thing each is,
//! from their advertisements. Read from BlueZ on Linux (see `bluez`); other systems aren't
//! supported yet. Nothing connects to the devices.

use crate::classify::has_word;
use serde::Serialize;

#[cfg(target_os = "linux")]
mod bluez;
#[cfg(target_os = "linux")]
pub use bluez::scan;

/// Nothing to read Bluetooth with here yet.
#[cfg(not(target_os = "linux"))]
pub async fn scan(_listen: std::time::Duration) -> anyhow::Result<Heard> {
    anyhow::bail!("Bluetooth scanning needs BlueZ, so for now only agents on Linux can do it")
}

/// What one listen found.
pub struct Heard {
    /// The adapter it listened with, e.g. "hci0".
    pub adapter: String,
    pub adverts: Vec<Advert>,
}

/// What the system's Bluetooth stack knows about a device it heard.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Advert {
    pub address: String,
    /// A private address, which the device changes every so often.
    pub random: bool,
    pub name: Option<String>,
    /// The stack's own icon name for it ("audio-headphones", "phone").
    pub icon: Option<String>,
    /// Classic Bluetooth's class of device.
    pub class: Option<u32>,
    /// Bluetooth LE's appearance value.
    pub appearance: Option<u16>,
    pub rssi: Option<i16>,
    pub paired: bool,
    pub connected: bool,
    /// Manufacturer data by company ID.
    pub manufacturer: Vec<(u16, Vec<u8>)>,
    /// Service UUIDs it advertises or sends data for.
    pub uuids: Vec<String>,
}

/// A device as the API lists it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BtDevice {
    /// Lower case, like the LAN devices' MACs.
    pub address: String,
    /// The device changes this address every so often, so it may be listed more than once.
    pub random_address: bool,
    pub name: Option<String>,
    /// Same names as LAN devices' kinds where they overlap, plus headphones, input, tracker,
    /// health, sensor and beacon.
    pub kind: Option<&'static str>,
    pub maker: Option<String>,
    /// Services and features it announces, e.g. "Find My", "Heart rate".
    pub services: Vec<&'static str>,
    pub signal_dbm: Option<i32>,
    /// Paired or connected with the agent's own machine.
    pub paired: bool,
    pub connected: bool,
    /// The LAN device whose MAC is next to this address, most likely the same gadget.
    pub same_as: Option<SameAs>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SameAs {
    pub id: String,
    pub name: String,
}

/// Bluetooth SIG company IDs (from the assigned numbers): (id, short name, chip maker). A chip
/// maker's ID says little about the product, so a brand or the address's OUI wins over it.
const COMPANIES: &[(u16, &str, bool)] = &[
    (0x0001, "Nokia", false),
    (0x0002, "Intel", true),
    (0x0006, "Microsoft", false),
    (0x0008, "Motorola", false),
    (0x000A, "Qualcomm", true),
    (0x000D, "Texas Instruments", true),
    (0x000F, "Broadcom", true),
    (0x001D, "Qualcomm", true),
    (0x0030, "STMicroelectronics", true),
    (0x003A, "Panasonic", false),
    (0x003C, "BlackBerry", false),
    (0x0040, "Epson", false),
    (0x0046, "MediaTek", true),
    (0x004C, "Apple", false),
    (0x0055, "Plantronics", false),
    (0x0057, "Harman", false),
    (0x0058, "Vizio", false),
    (0x0059, "Nordic Semiconductor", true),
    (0x005D, "Realtek", true),
    (0x0065, "HP", false),
    (0x0067, "GN Hearing", false),
    (0x006B, "Polar", false),
    (0x0075, "Samsung", false),
    (0x0076, "Creative", false),
    (0x0078, "Nike", false),
    (0x0087, "Garmin", false),
    (0x0089, "GN Hearing", false),
    (0x0094, "Airoha", true),
    (0x009E, "Bose", false),
    (0x009F, "Suunto", false),
    (0x00BA, "Starkey", false),
    (0x00C4, "LG", false),
    (0x00CC, "Beats", false),
    (0x00CE, "Eve", false),
    (0x00D0, "Dexcom", false),
    (0x00D1, "Polar", false),
    (0x00D6, "Timex", false),
    (0x00D7, "Qualcomm", true),
    (0x00D9, "Turtle Beach", false),
    (0x00E0, "Google", false),
    (0x0103, "Bang & Olufsen", false),
    (0x012D, "Sony", false),
    (0x0131, "Cypress", true),
    (0x0157, "Huami (Amazfit)", false),
    (0x0171, "Amazon", false),
    (0x018E, "Google", false),
    (0x01AB, "Meta", false),
    (0x01DA, "Logitech", false),
    (0x020B, "Jaguar Land Rover", false),
    (0x022B, "Tesla", false),
    (0x027D, "Huawei", false),
    (0x02B2, "Oura", false),
    (0x02E5, "Espressif", true),
    (0x0304, "Oura", false),
    (0x038F, "Xiaomi", false),
    (0x03FF, "Withings", false),
    (0x0494, "Sennheiser", false),
    (0x0499, "Ruuvi", false),
    (0x0553, "Nintendo", false),
    (0x058E, "Meta", false),
    (0x05A7, "Sonos", false),
    (0x060F, "Philips Hue", false),
    (0x067C, "Tile", false),
    (0x072F, "OnePlus", false),
    (0x0768, "Peloton", false),
    (0x079A, "Oppo", false),
    (0x07C9, "Skullcandy", false),
    (0x0837, "vivo", false),
    (0x0BA9, "Shelly", false),
];

/// A 16-bit service UUID: (uuid, label, maker it belongs to, kind it suggests).
type Service = (u16, Option<&'static str>, Option<&'static str>, Option<&'static str>);

/// Standard SIG services first, then companies' member UUIDs.
const SERVICES: &[Service] = &[
    (0x1108, Some("Headset"), None, Some("headphones")),
    (0x110B, Some("Audio"), None, None),
    (0x111E, Some("Hands-free"), None, Some("headphones")),
    (0x1124, Some("Input"), None, Some("input")),
    (0x1808, Some("Glucose"), None, Some("health")),
    (0x1809, Some("Thermometer"), None, Some("health")),
    (0x180D, Some("Heart rate"), None, Some("health")),
    (0x1810, Some("Blood pressure"), None, Some("health")),
    (0x1812, Some("Input"), None, Some("input")),
    (0x1814, Some("Running sensor"), None, Some("health")),
    (0x1816, Some("Cycling sensor"), None, Some("health")),
    (0x1818, Some("Cycling power"), None, Some("health")),
    (0x181A, Some("Environment sensor"), None, Some("sensor")),
    (0x181D, Some("Weight scale"), None, Some("health")),
    (0x1826, Some("Fitness machine"), None, Some("health")),
    (0x184E, Some("LE Audio"), None, None),
    (0x1850, Some("LE Audio"), None, None),
    (0x1854, Some("Hearing aid"), None, Some("health")),
    (0xFC6A, None, Some("Sonos"), Some("speaker")),
    (0xFC6B, None, Some("Sonos"), Some("speaker")),
    (0xFC8F, None, Some("Bose"), None),
    (0xFC94, None, Some("Apple"), None),
    (0xFCA0, None, Some("Apple"), None),
    (0xFCB2, None, Some("Apple"), None),
    (0xFCD2, Some("BTHome"), None, Some("sensor")),
    (0xFCDC, None, Some("Amazon"), None),
    (0xFD41, None, Some("Amazon"), None),
    (0xFD43, None, Some("Apple"), None),
    (0xFD44, None, Some("Apple"), None),
    (0xFD5A, Some("SmartThings Find"), Some("Samsung"), None),
    (0xFD6F, Some("Exposure Notification"), None, Some("phone")),
    (0xFD84, Some("Tile"), Some("Tile"), Some("tracker")),
    (0xFDD2, None, Some("Bose"), None),
    (0xFDDF, None, Some("Harman"), None),
    (0xFE00, None, Some("Amazon"), None),
    (0xFE03, None, Some("Amazon"), None),
    (0xFE07, None, Some("Sonos"), Some("speaker")),
    (0xFE0F, None, Some("Philips Hue"), Some("light")),
    (0xFE15, None, Some("Amazon"), None),
    (0xFE1F, None, Some("Garmin"), None),
    (0xFE21, None, Some("Bose"), None),
    (0xFE2C, Some("Google Fast Pair"), None, None),
    (0xFE33, Some("Chipolo"), Some("Chipolo"), Some("tracker")),
    (0xFE61, None, Some("Logitech"), None),
    (0xFE65, Some("Chipolo"), Some("Chipolo"), Some("tracker")),
    (0xFE78, None, Some("HP"), None),
    (0xFE95, Some("Xiaomi MiBeacon"), Some("Xiaomi"), None),
    (0xFEAA, Some("Eddystone"), None, Some("beacon")),
    (0xFEB9, None, Some("LG"), None),
    (0xFEBE, None, Some("Bose"), None),
    (0xFEEC, Some("Tile"), Some("Tile"), Some("tracker")),
    (0xFEED, Some("Tile"), Some("Tile"), Some("tracker")),
];

/// Kinds a service is sure about, unlike, say, Exposure Notification on a phone.
const SURE_KINDS: &[&str] = &["tracker", "beacon"];

/// "0000180d-0000-1000-8000-00805f9b34fb" -> 0x180D, for UUIDs on the Bluetooth base.
fn short_uuid(uuid: &str) -> Option<u16> {
    let u = uuid.to_lowercase();
    let rest = u.strip_prefix("0000")?;
    if rest.get(4..)? != "-0000-1000-8000-00805f9b34fb" {
        return None;
    }
    u16::from_str_radix(rest.get(..4)?, 16).ok()
}

/// Apple's Continuity messages: type, length, payload, repeated.
fn apple_types(data: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    let mut i = 0;
    while i + 1 < data.len() {
        out.push(data[i]);
        i += 2 + data[i + 1] as usize;
    }
    out
}

/// Bluetooth LE appearance: its category is the top ten bits.
fn appearance_kind(a: u16) -> Option<&'static str> {
    Some(match a >> 6 {
        0x01 => "phone",
        0x02 => "computer",
        0x03 => "watch",
        0x05 | 0x28 => "tv",
        0x06 | 0x0B | 0x0F => "input",
        0x08 | 0x09 => "tracker",
        0x0A | 0x27 => "media_player",
        0x0C..=0x0E | 0x10..=0x12 | 0x29 | 0x31 | 0x32 | 0x34..=0x37 => "health",
        0x15 => "sensor",
        0x16 | 0x1F => "light",
        0x21 => "speaker",
        0x25 => "headphones",
        0x2A => "game_console",
        _ => return None,
    })
}

/// Classic Bluetooth's class of device: major class in bits 8-12, minor in bits 2-7.
fn class_kind(class: u32) -> Option<&'static str> {
    let minor = (class >> 2) & 0x3f;
    Some(match (class >> 8) & 0x1f {
        1 => match minor {
            3 => "laptop",
            7 => "tablet",
            _ => "computer",
        },
        2 => "phone",
        4 => match minor {
            1 | 2 | 6 => "headphones",
            5 | 7 | 10 => "speaker",
            9 | 11 => "media_player",
            12 | 13 => "camera",
            14 | 15 => "tv",
            18 => "game_console",
            _ => return None,
        },
        5 => "input",
        6 if class & 0x80 != 0 => "printer",
        6 if class & 0x20 != 0 => "camera",
        7 if minor == 1 => "watch",
        9 => "health",
        _ => return None,
    })
}

/// BlueZ's icon names, worked out from the class or appearance.
fn icon_kind(icon: &str) -> Option<&'static str> {
    Some(match icon {
        "phone" => "phone",
        "computer" => "computer",
        "audio-headphones" | "audio-headset" => "headphones",
        "audio-card" => "speaker",
        "video-display" => "tv",
        "multimedia-player" => "media_player",
        "printer" => "printer",
        "camera-photo" | "camera-video" => "camera",
        i if i.starts_with("input-") => "input",
        _ => return None,
    })
}

fn name_kind(name: &str) -> Option<&'static str> {
    let n = name.to_lowercase();
    let any = |needles: &[&str]| needles.iter().any(|w| n.contains(w));
    Some(if any(&["airtag", "smarttag", "chipolo"]) || has_word(&n, &["tile"]) {
        "tracker"
    } else if any(&["airpods", "buds", "headphone", "headset", "wh-1000", "wf-1000", "jabra", "beats", "quietcomfort", "soundcore liberty"]) {
        "headphones"
    } else if any(&["watch", "fitbit", "amazfit", "mi band", "mi smart band"]) {
        "watch"
    } else if any(&["[tv]", "bravia", "fire tv", "firetv", "chromecast", "roku"]) || has_word(&n, &["tv"]) {
        "tv"
    } else if any(&["speaker", "soundbar", "sonos", "jbl", "homepod", "soundlink", "boom"]) || has_word(&n, &["echo"]) {
        "speaker"
    } else if any(&["keyboard", "mouse", "mx master", "mx keys", "controller", "gamepad", "dualsense", "dualshock", "joy-con", "trackpad", "remote"]) {
        "input"
    } else if any(&["ipad", "galaxy tab"]) {
        "tablet"
    } else if any(&["iphone", "galaxy s", "galaxy z", "galaxy a", "pixel", "oneplus", "phone"]) {
        "phone"
    } else if any(&["macbook", "laptop", "thinkpad"]) {
        "laptop"
    } else if any(&["imac", "mac mini", "desktop"]) {
        "computer"
    } else if any(&["bulb", "lamp", "light", "govee", "nanoleaf"]) || has_word(&n, &["hue"]) {
        "light"
    } else if any(&["printer", "deskjet", "officejet", "laserjet"]) {
        "printer"
    } else if any(&["thermo", "hygro", "ruuvi", "sensor"]) {
        "sensor"
    } else {
        return None;
    })
}

/// Names a device and works out its kind and maker from what it advertises. `oui` looks up a
/// MAC's vendor, for devices on a fixed (public) address.
pub fn describe(a: &Advert, oui: impl Fn(&str) -> Option<String>) -> BtDevice {
    let mut services: Vec<&'static str> = vec![];
    let mut sure = None;
    let (mut hinted, mut member_maker) = (None, None);
    for &(id, ref data) in &a.manufacturer {
        let types = if id == 0x004C { apple_types(data) } else { vec![] };
        for t in types {
            let (kind, label) = match t {
                0x02 => (Some("beacon"), "iBeacon"),
                0x07 => (Some("headphones"), "AirPods or Beats"),
                0x09 => (Some("media_player"), "AirPlay"),
                0x12 => (Some("tracker"), "Find My"),
                0x0C | 0x0F | 0x10 => (None, "Apple Continuity"),
                _ => continue,
            };
            sure = sure.or(kind);
            services.push(label);
        }
        // Windows 10 and 11 PCs (and Xboxes) announce themselves for Microsoft's device sharing.
        if id == 0x0006 && data.first() == Some(&0x01) {
            sure = sure.or(Some("computer"));
        }
    }
    let mut uuids: Vec<u16> = a.uuids.iter().filter_map(|u| short_uuid(u)).collect();
    uuids.sort();
    uuids.dedup();
    for (_, label, maker, kind) in SERVICES.iter().filter(|s| uuids.contains(&s.0)) {
        services.extend(label);
        member_maker = member_maker.or(*maker);
        match kind {
            Some(k) if SURE_KINDS.contains(k) => sure = sure.or(Some(*k)),
            Some(k) => hinted = hinted.or(Some(*k)),
            None => {}
        }
    }
    services.dedup();

    let name = a.name.clone().filter(|n| !n.trim().is_empty());
    let kind = sure
        .or_else(|| a.appearance.and_then(appearance_kind))
        .or_else(|| a.class.and_then(class_kind))
        .or_else(|| name.as_deref().and_then(name_kind))
        .or_else(|| a.icon.as_deref().and_then(icon_kind))
        .or(hinted);

    let company = |chip: bool| a.manufacturer.iter().find_map(|(id, _)| COMPANIES.iter().find(|c| c.0 == *id && c.2 == chip)).map(|c| c.1.to_string());
    let address = a.address.to_lowercase();
    let maker = company(false)
        .or(member_maker.map(str::to_string))
        .or_else(|| (!a.random).then(|| oui(&address)).flatten())
        .or_else(|| company(true));

    BtDevice {
        address,
        random_address: a.random,
        name,
        kind,
        maker,
        services,
        signal_dbm: a.rssi.map(i32::from),
        paired: a.paired,
        connected: a.connected,
        same_as: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(short: u16) -> String {
        format!("0000{short:04x}-0000-1000-8000-00805f9b34fb")
    }

    fn no_oui(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn apple_find_my_and_airpods() {
        // An AirTag away from its owner: random address, no name, Find My only.
        let tag = Advert { address: "D4:0A:11:22:33:44".into(), random: true, rssi: Some(-71), manufacturer: vec![(0x004C, vec![0x12, 0x02, 0x00, 0x01])], ..Default::default() };
        let d = describe(&tag, no_oui);
        assert_eq!((d.kind, d.maker.as_deref(), d.services.as_slice()), (Some("tracker"), Some("Apple"), &["Find My"][..]));
        assert_eq!((d.address.as_str(), d.random_address, d.signal_dbm), ("d4:0a:11:22:33:44", true, Some(-71)));

        // AirPods with the case open: Proximity Pairing, then Nearby Info in the same advert.
        let pods = Advert { manufacturer: vec![(0x004C, vec![0x07, 0x01, 0x00, 0x10, 0x01, 0x00])], ..Default::default() };
        let d = describe(&pods, no_oui);
        assert_eq!((d.kind, d.services.as_slice()), (Some("headphones"), &["AirPods or Beats", "Apple Continuity"][..]));
    }

    #[test]
    fn standards_then_names() {
        // Appearance 0x0941: wearable audio, earbud.
        let buds = Advert { name: Some("Galaxy Buds2 Pro".into()), appearance: Some(0x0941), manufacturer: vec![(0x0075, vec![1])], ..Default::default() };
        assert_eq!((describe(&buds, no_oui).kind, describe(&buds, no_oui).maker.as_deref()), (Some("headphones"), Some("Samsung")));
        // Classic class 0x240404: audio/video, wearable headset.
        let headset = Advert { class: Some(0x240404), ..Default::default() };
        assert_eq!(describe(&headset, no_oui).kind, Some("headphones"));
        // Class 0x5a020c: phone, smartphone.
        assert_eq!(describe(&Advert { class: Some(0x5a020c), ..Default::default() }, no_oui).kind, Some("phone"));
        let tv = Advert { name: Some("[TV] Samsung 7 Series (55)".into()), ..Default::default() };
        assert_eq!(describe(&tv, no_oui).kind, Some("tv"));
        // "Tile" as a word, not inside one.
        assert_eq!(name_kind("Hostile Takeover"), None);
        assert_eq!(name_kind("Echo Dot-4KD"), Some("speaker"));
    }

    #[test]
    fn services_and_makers() {
        let hrm = Advert { address: "C8:2B:96:01:02:03".into(), uuids: vec![uuid(0x180D), uuid(0x180F)], ..Default::default() };
        let d = describe(&hrm, |mac| mac.starts_with("c8:2b:96").then(|| "Espressif".to_string()));
        assert_eq!((d.kind, d.services.as_slice(), d.maker.as_deref()), (Some("health"), &["Heart rate"][..], Some("Espressif")));
        // A chip maker's company ID loses to the address's own vendor, and a random address has none.
        let sensor = Advert { address: "A4:C1:38:00:00:01".into(), manufacturer: vec![(0x0059, vec![])], uuids: vec![uuid(0x181A)], ..Default::default() };
        assert_eq!(describe(&sensor, |_| Some("Telink".into())).maker.as_deref(), Some("Telink"));
        assert_eq!(describe(&Advert { random: true, ..sensor.clone() }, |_| Some("Telink".into())).maker.as_deref(), Some("Nordic Semiconductor"));
        let tile = Advert { uuids: vec![uuid(0xFEED)], name: Some("Galaxy Watch".into()), ..Default::default() };
        assert_eq!((describe(&tile, no_oui).kind, describe(&tile, no_oui).maker.as_deref()), (Some("tracker"), Some("Tile")));
        // Windows' device-sharing beacon.
        assert_eq!(describe(&Advert { manufacturer: vec![(0x0006, vec![0x01, 0x09, 0x20])], ..Default::default() }, no_oui).kind, Some("computer"));
        assert_eq!(short_uuid("0000fe2c-0000-1000-8000-00805f9b34fb"), Some(0xFE2C));
        assert_eq!(short_uuid("6e400001-b5a3-f393-e0a9-e50e24dcca9e"), None);
    }
}
