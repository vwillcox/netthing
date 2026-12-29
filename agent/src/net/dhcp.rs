//! Passive DHCP listener.
//!
//! Devices broadcast DHCP DISCOVER/REQUEST packets whenever they join the network or reconnect.
//! Those packets carry the device's own hostname (option 12), a vendor class such as
//! `android-dhcp-14` or `MSFT 5.0` (option 60) and the list of options it asks for (option 55),
//! which identifies the DHCP client implementation. The router sees these anyway; we just listen.
//! We never reply, so the real DHCP server is unaffected.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DhcpInfo {
    pub mac: String,
    pub hostname: Option<String>,
    pub vendor_class: Option<String>,
    /// Option 55 parameter request list, comma separated (the DHCP "fingerprint").
    pub fingerprint: Option<String>,
    pub fqdn: Option<String>,
    pub requested_ip: Option<Ipv4Addr>,
}

const MAGIC: [u8; 4] = [99, 130, 83, 99];

/// Parse a BOOTP/DHCP payload sent by a client. Returns None for server replies and junk.
pub fn parse(p: &[u8]) -> Option<DhcpInfo> {
    // op=1 (BOOTREQUEST), htype=1 (Ethernet), hlen=6
    if p.len() < 240 || p[0] != 1 || p[1] != 1 || p[2] != 6 || p[236..240] != MAGIC {
        return None;
    }
    let mac = p[28..34].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    let ciaddr = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let mut info = DhcpInfo { mac, ..Default::default() };
    if !ciaddr.is_unspecified() {
        info.requested_ip = Some(ciaddr);
    }
    let mut msg_type = 0u8;
    let mut i = 240;
    while i < p.len() {
        let code = p[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let Some(&len) = p.get(i + 1) else { break };
        let Some(v) = p.get(i + 2..i + 2 + len as usize) else { break };
        match code {
            53 if len == 1 => msg_type = v[0],
            12 => info.hostname = text(v),
            60 => info.vendor_class = text(v),
            55 => info.fingerprint = Some(v.iter().map(u8::to_string).collect::<Vec<_>>().join(",")),
            // Client FQDN: flags, rcode1, rcode2, then the name (ASCII when the E flag is clear).
            81 if len > 3 && v[0] & 0x04 == 0 => info.fqdn = text(&v[3..]),
            50 if len == 4 => info.requested_ip = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            _ => {}
        }
        i += 2 + len as usize;
    }
    // DISCOVER, REQUEST and INFORM come from clients.
    matches!(msg_type, 1 | 3 | 8).then_some(info)
}

fn text(v: &[u8]) -> Option<String> {
    let s: String = String::from_utf8_lossy(v)
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    (!s.is_empty()).then_some(s)
}

/// Placeholder names that SDKs send when the product doesn't set one. Not worth showing as a name.
pub fn is_generic_hostname(h: &str) -> bool {
    // The router's DNS may append its local domain: "espressif.localdomain".
    let h = h.split('.').next().unwrap_or_default().to_lowercase();
    h == "espressif" || h == "localhost" || h == "lwip" || h == "unknown" || h.is_empty()
}

/// Firmware family from the option 55 request list, for the few lists that are unambiguous.
pub fn os_from_fingerprint(fp: &str) -> Option<&'static str> {
    match fp {
        // lwIP's default request list, as used by ESP-IDF and most microcontroller SDKs.
        "1,3,28,6" => Some("Embedded (lwIP)"),
        _ => None,
    }
}

/// Rough OS from the vendor class identifier.
pub fn os_from_vendor_class(vc: &str) -> Option<&'static str> {
    let v = vc.to_lowercase();
    if v.starts_with("msft") {
        Some("Windows")
    } else if v.starts_with("android-dhcp") {
        Some("Android")
    } else if v.contains("linux") || v.starts_with("dhcpcd") || v.starts_with("udhcp") {
        Some("Linux")
    } else {
        None
    }
}

/// Listen for client DHCP broadcasts on UDP port 67 and hand each one to `on_packet`.
///
/// Binding port 67 needs root/administrator on macOS and Linux (or `CAP_NET_BIND_SERVICE`).
/// It also fails when this machine is itself a DHCP server; we never steal packets from one.
pub async fn listen(on_packet: impl Fn(DhcpInfo) + Send + 'static) -> anyhow::Result<()> {
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:67").await?;
    let mut buf = vec![0u8; 1500];
    loop {
        let (n, _) = sock.recv_from(&mut buf).await?;
        if let Some(info) = parse(&buf[..n]) {
            on_packet(info);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(options: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 240];
        p[0] = 1;
        p[1] = 1;
        p[2] = 6;
        p[28..34].copy_from_slice(&[0xd0, 0xc9, 0x07, 0x00, 0x00, 0xa2]);
        p[236..240].copy_from_slice(&MAGIC);
        p.extend_from_slice(options);
        p.push(255);
        p
    }

    #[test]
    fn parses_client_request() {
        let mut opts = vec![53, 1, 3, 50, 4, 10, 0, 0, 84, 55, 4, 1, 3, 6, 15];
        opts.extend([12, 8]);
        opts.extend(b"Plug-00A");
        opts.extend([60, 16]);
        opts.extend(b"android-dhcp-14\0");
        let i = parse(&packet(&opts)).unwrap();
        assert_eq!(i.mac, "d0:c9:07:00:00:a2");
        assert_eq!(i.hostname.as_deref(), Some("Plug-00A"));
        assert_eq!(i.vendor_class.as_deref(), Some("android-dhcp-14"));
        assert_eq!(i.fingerprint.as_deref(), Some("1,3,6,15"));
        assert_eq!(i.requested_ip, Some(Ipv4Addr::new(10, 0, 0, 84)));
        assert_eq!(os_from_vendor_class("android-dhcp-14"), Some("Android"));
        assert!(is_generic_hostname("espressif"));
        assert!(is_generic_hostname("Espressif.localdomain"));
        assert!(!is_generic_hostname("unifi.localdomain"));
        assert_eq!(os_from_fingerprint("1,3,28,6"), Some("Embedded (lwIP)"));
    }

    #[test]
    fn ignores_server_replies_and_truncated_options() {
        // OFFER (type 2) is the server talking.
        assert_eq!(parse(&packet(&[53, 1, 2])), None);
        let mut p = packet(&[53, 1, 1, 12, 200]);
        p.pop();
        assert!(parse(&p).is_some_and(|i| i.hostname.is_none()));
        assert_eq!(parse(&[1, 2, 3]), None);
    }
}
