//! Wake-on-LAN magic packets.

use anyhow::{Result, anyhow};
use std::net::Ipv4Addr;
use tokio::net::UdpSocket;

pub async fn wake(mac: &str, broadcast: Option<Ipv4Addr>) -> Result<()> {
    let mac = super::normalize_mac(mac).ok_or_else(|| anyhow!("invalid MAC address"))?;
    let bytes: Vec<u8> = mac.split(':').map(|b| u8::from_str_radix(b, 16).unwrap()).collect();
    let mut packet = vec![0xffu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&bytes);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.set_broadcast(true)?;
    let mut targets = vec![Ipv4Addr::BROADCAST];
    if let Some(b) = broadcast {
        targets.push(b);
    }
    for t in targets {
        for port in [9, 7] {
            sock.send_to(&packet, (t, port)).await?;
        }
    }
    Ok(())
}

/// Directed broadcast address of the local subnet.
pub fn subnet_broadcast(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    Ipv4Addr::from(u32::from(ip) | !mask)
}
