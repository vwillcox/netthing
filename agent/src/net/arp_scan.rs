//! Active ARP sweep using a raw datalink socket. Finds devices that ignore ping
//! (most phones, many IoT devices). Needs root or CAP_NET_RAW; callers fall back
//! to ping + OS ARP cache when it fails.

use anyhow::{Result, anyhow};
use pnet_datalink::{Channel, MacAddr, NetworkInterface};
use pnet_packet::Packet;
use pnet_packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet_packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub async fn scan(
    iface_name: String,
    src_ip: Ipv4Addr,
    targets: Vec<Ipv4Addr>,
) -> Result<HashMap<Ipv4Addr, String>> {
    tokio::task::spawn_blocking(move || scan_blocking(&iface_name, src_ip, &targets)).await?
}

fn scan_blocking(
    iface_name: &str,
    src_ip: Ipv4Addr,
    targets: &[Ipv4Addr],
) -> Result<HashMap<Ipv4Addr, String>> {
    let iface: NetworkInterface = pnet_datalink::interfaces()
        .into_iter()
        .find(|i| i.name == iface_name)
        .ok_or_else(|| anyhow!("interface {iface_name} not found"))?;
    let src_mac = iface.mac.ok_or_else(|| anyhow!("interface has no MAC"))?;
    let config = pnet_datalink::Config {
        read_timeout: Some(Duration::from_millis(100)),
        ..Default::default()
    };
    let (mut tx, mut rx) = match pnet_datalink::channel(&iface, config)? {
        Channel::Ethernet(tx, rx) => (tx, rx),
        _ => return Err(anyhow!("unsupported channel type")),
    };

    // Two passes to catch devices that drop the first request while waking up.
    for _ in 0..2 {
        for target in targets {
            let mut buf = [0u8; 42];
            let mut eth = MutableEthernetPacket::new(&mut buf).unwrap();
            eth.set_destination(MacAddr::broadcast());
            eth.set_source(src_mac);
            eth.set_ethertype(EtherTypes::Arp);
            let mut arp_buf = [0u8; 28];
            let mut arp = MutableArpPacket::new(&mut arp_buf).unwrap();
            arp.set_hardware_type(ArpHardwareTypes::Ethernet);
            arp.set_protocol_type(EtherTypes::Ipv4);
            arp.set_hw_addr_len(6);
            arp.set_proto_addr_len(4);
            arp.set_operation(ArpOperations::Request);
            arp.set_sender_hw_addr(src_mac);
            arp.set_sender_proto_addr(src_ip);
            arp.set_target_hw_addr(MacAddr::zero());
            arp.set_target_proto_addr(*target);
            eth.set_payload(arp.packet());
            if let Some(Err(e)) = tx.send_to(eth.packet(), None) {
                return Err(e.into());
            }
            // Pace the sweep so cheap switches / Wi-Fi APs don't drop frames.
            std::thread::sleep(Duration::from_micros(500));
        }
    }

    let mut found = HashMap::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let Ok(frame) = rx.next() else { continue };
        let Some(eth) = EthernetPacket::new(frame) else { continue };
        if eth.get_ethertype() != EtherTypes::Arp {
            continue;
        }
        let Some(arp) = ArpPacket::new(eth.payload()) else { continue };
        if arp.get_operation() == ArpOperations::Reply {
            let mac = arp.get_sender_hw_addr();
            found.insert(arp.get_sender_proto_addr(), mac.to_string().to_lowercase());
        }
    }
    Ok(found)
}
