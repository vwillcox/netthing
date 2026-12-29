//! MAC address vendor (OUI) lookup.
//!
//! Sources, first match wins:
//! 1. `<data_dir>/oui.csv` downloaded from the IEEE with `netthing oui-update`
//! 2. Databases commonly shipped by the OS (nmap, hwdata, ieee-data)
//! 3. A small built-in table of common consumer vendors

use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;

const IEEE_URLS: &[&str] = &[
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
];

const SYSTEM_DBS: &[&str] = &[
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/local/share/nmap/nmap-mac-prefixes",
    "/opt/homebrew/share/nmap/nmap-mac-prefixes",
    "/usr/share/hwdata/oui.txt",
    "/usr/share/misc/oui.txt",
    "/usr/share/ieee-data/oui.csv",
];

const BUILTIN: &[(&str, &str)] = &[
    ("000C29", "VMware"),
    ("005056", "VMware"),
    ("080027", "Oracle VirtualBox"),
    ("525400", "QEMU/KVM"),
    ("B827EB", "Raspberry Pi Foundation"),
    ("DCA632", "Raspberry Pi Trading"),
    ("E45F01", "Raspberry Pi Trading"),
    ("D83ADD", "Raspberry Pi Trading"),
    ("2CCF67", "Raspberry Pi Trading"),
    ("28CDC1", "Raspberry Pi Trading"),
    ("001788", "Philips Lighting (Hue)"),
    ("ECB5FA", "Philips Lighting (Hue)"),
    ("000E58", "Sonos"),
    ("5CAAFD", "Sonos"),
    ("00000C", "Cisco"),
    ("00E04C", "Realtek"),
    ("001132", "Synology"),
    ("00089B", "QNAP"),
    ("240AC4", "Espressif (IoT)"),
    ("A4CF12", "Espressif (IoT)"),
    ("CC50E3", "Espressif (IoT)"),
    ("84F3EB", "Espressif (IoT)"),
    ("BCDDC2", "Espressif (IoT)"),
    ("D073D5", "LIFX"),
    ("0017AB", "Nintendo"),
    ("0050F2", "Microsoft"),
    ("ACDE48", "Apple (private)"),
];

pub struct OuiDb {
    /// Prefix (uppercase hex, no separators; 6, 7 or 9 nibbles) -> vendor.
    map: HashMap<String, String>,
}

/// Locally administered addresses are randomised, e.g. phone and laptop privacy MACs on Wi-Fi.
/// Accepts any MAC spelling (colons, dashes or bare hex).
pub fn is_randomized(mac: &str) -> bool {
    let hex = norm_hex(mac);
    hex.get(..2).and_then(|b| u8::from_str_radix(b, 16).ok()).is_some_and(|first| first & 0x02 != 0)
}

fn norm_hex(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

impl OuiDb {
    pub fn load(data_dir: &Path) -> OuiDb {
        let mut map = HashMap::new();
        for (p, v) in BUILTIN {
            map.insert(norm_hex(p), v.to_string());
        }
        for path in SYSTEM_DBS {
            if let Ok(text) = std::fs::read_to_string(path) {
                parse_any(&text, &mut map);
            }
        }
        if let Ok(text) = std::fs::read_to_string(data_dir.join("oui.csv")) {
            parse_any(&text, &mut map);
        }
        OuiDb { map }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn lookup(&self, mac: &str) -> Option<String> {
        let hex = norm_hex(mac);
        if hex.len() < 6 {
            return None;
        }
        if is_randomized(&hex) {
            return Some("Private (randomized MAC)".into());
        }
        for len in [9, 7, 6] {
            if hex.len() >= len
                && let Some(v) = self.map.get(&hex[..len]) {
                    return Some(v.clone());
                }
        }
        None
    }
}

fn parse_any(text: &str, map: &mut HashMap<String, String>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("MA-") {
            // IEEE CSV: Registry,Assignment,"Organization Name",Address
            let mut fields = csv_fields(rest);
            if fields.len() >= 3 {
                let prefix = norm_hex(&fields.remove(1));
                let org = fields.remove(1);
                if !prefix.is_empty() && !org.is_empty() {
                    map.insert(prefix, org);
                }
            }
        } else if line.contains("(hex)") {
            // hwdata oui.txt: "00-00-0C   (hex)		Cisco Systems, Inc"
            let mut parts = line.splitn(2, "(hex)");
            let prefix = norm_hex(parts.next().unwrap_or(""));
            let org = parts.next().unwrap_or("").trim();
            if prefix.len() == 6 && !org.is_empty() {
                map.insert(prefix, org.to_string());
            }
        } else if let Some((p, org)) = line.split_once(char::is_whitespace) {
            // nmap-mac-prefixes: "00000C Cisco Systems"
            let prefix = norm_hex(p);
            // hwdata also has "B0BE76     (base 16)		Vendor" lines.
            let org = org.trim().trim_start_matches("(base 16)").trim();
            if prefix.len() == 6 && prefix.len() == p.len() && !org.is_empty() {
                map.insert(prefix, org.to_string());
            }
        }
    }
}

fn csv_fields(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(String::new()),
            _ => out.last_mut().unwrap().push(c),
        }
    }
    out.iter().map(|s| s.trim().to_string()).collect()
}

/// Download the IEEE registries into `<data_dir>/oui.csv`.
pub async fn update(data_dir: &Path) -> Result<usize> {
    let client = crate::net::http_client()?;
    let mut all = String::new();
    for url in IEEE_URLS {
        let text = client.get(*url).send().await?.error_for_status()?.text().await?;
        for line in text.lines().skip(1) {
            // Rows already start with the "MA-L/MA-M/MA-S" registry the parser keys on.
            all.push_str(line);
            all.push('\n');
        }
    }
    std::fs::create_dir_all(data_dir)?;
    std::fs::write(data_dir.join("oui.csv"), &all)?;
    let mut map = HashMap::new();
    parse_any(&all, &mut map);
    Ok(map.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_formats() {
        let mut m = HashMap::new();
        parse_any("MA-L,00000C,Cisco Systems Inc,\"170 West Tasman Dr. San Jose CA US 95134\"\nMA-S,70B3D5F2F,\"Acme, Ltd\",Somewhere\n00-17-88   (hex)\t\tPhilips Lighting BV\n001788     (base 16)\t\tPhilips Lighting BV\n001122 Cimsys\n", &mut m);
        assert_eq!(m["00000C"], "Cisco Systems Inc");
        assert_eq!(m["70B3D5F2F"], "Acme, Ltd");
        assert_eq!(m["001788"], "Philips Lighting BV");
        assert_eq!(m["001122"], "Cimsys");
    }

    #[test]
    fn randomized_mac() {
        let db = OuiDb { map: HashMap::new() };
        assert_eq!(db.lookup("da:a1:19:00:00:01").as_deref(), Some("Private (randomized MAC)"));
    }
}
