//! NetBIOS node status query (UDP/137) — recovers Windows / Samba machine names.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

pub async fn query_name(ip: IpAddr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    // Header: id, flags=0, qdcount=1; question: "*" encoded, type NBSTAT (0x21), class IN.
    let mut pkt = vec![0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20];
    pkt.extend_from_slice(b"CK");
    pkt.extend(std::iter::repeat_n(b'A', 30));
    pkt.extend_from_slice(&[0x00, 0x00, 0x21, 0x00, 0x01]);
    sock.send_to(&pkt, SocketAddr::new(ip, 137)).await.ok()?;
    let mut buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_millis(700), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_response(&buf[..n])
}

fn parse_response(buf: &[u8]) -> Option<String> {
    // Skip header (12) + name (34) + type/class/ttl/rdlength (10) = 56, then name count.
    let count = *buf.get(56)? as usize;
    for i in 0..count {
        let off = 57 + i * 18;
        let entry = buf.get(off..off + 18)?;
        let suffix = entry[15];
        let flags = entry[16];
        // Unique (non-group) workstation name.
        if suffix == 0x00 && flags & 0x80 == 0 {
            let name = String::from_utf8_lossy(&entry[..15]).trim().to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn parse() {
        let mut buf = vec![0u8; 57];
        buf[56] = 1;
        let mut entry = b"DESKTOP-ABC    ".to_vec();
        entry.extend_from_slice(&[0x00, 0x04, 0x00]);
        buf.extend(entry);
        assert_eq!(super::parse_response(&buf).as_deref(), Some("DESKTOP-ABC"));
    }
}
