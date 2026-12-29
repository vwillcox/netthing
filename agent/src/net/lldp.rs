//! LLDP: switches, and many routers and access points, announce themselves on each wired port
//! about every 30 s. Listening tells us which switch and port the agent's machine is plugged
//! into. Linux only; needs CAP_NET_RAW, like the ARP sweep.

// Only the Linux listener parses frames.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

/// What the device at the other end of the agent's cable says about itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Neighbor {
    pub chassis: Option<String>,
    pub port: Option<String>,
    pub port_desc: Option<String>,
    pub system_name: Option<String>,
    pub system_desc: Option<String>,
    pub mgmt_ip: Option<String>,
}

impl Neighbor {
    /// e.g. "Dream Router 7, port 3".
    pub fn summary(&self) -> String {
        let name = self.system_name.as_deref().or(self.chassis.as_deref()).unwrap_or("switch");
        match self.port_desc.as_deref().or(self.port.as_deref()) {
            Some(p) if p.to_lowercase().starts_with("port") => format!("{name}, {p}"),
            Some(p) => format!("{name}, port {p}"),
            None => name.to_string(),
        }
    }
}

/// Parses an LLDPDU (the frame payload after the Ethernet header).
pub fn parse(pdu: &[u8]) -> Option<Neighbor> {
    let mut n = Neighbor::default();
    let mut i = 0;
    while i + 2 <= pdu.len() {
        let header = u16::from_be_bytes([pdu[i], pdu[i + 1]]);
        let (kind, len) = (header >> 9, (header & 0x1ff) as usize);
        let v = pdu.get(i + 2..i + 2 + len)?;
        i += 2 + len;
        match kind {
            0 => break,
            1 => n.chassis = id(v),
            2 => n.port = id(v),
            4 => n.port_desc = text(v),
            5 => n.system_name = text(v),
            6 => n.system_desc = text(v),
            // Management address: length (incl. subtype), subtype 1 = IPv4, address.
            8 if v.len() >= 6 && v[0] == 5 && v[1] == 1 => n.mgmt_ip = Some(format!("{}.{}.{}.{}", v[2], v[3], v[4], v[5])),
            _ => {}
        }
    }
    n.chassis.is_some().then_some(n)
}

/// Chassis / port ID: a subtype byte, then a MAC (subtypes 3 and 4) or text.
fn id(v: &[u8]) -> Option<String> {
    let (&subtype, rest) = v.split_first()?;
    if matches!(subtype, 3 | 4) && rest.len() == 6 {
        return Some(rest.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"));
    }
    text(rest)
}

fn text(v: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(v).trim_matches(char::from(0)).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Listens on `iface` in a background thread, calling `on_neighbor` for each announcement.
#[cfg(target_os = "linux")]
pub fn listen(iface: &str, on_neighbor: impl Fn(Neighbor) + Send + 'static) -> std::io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // From <linux/if_packet.h>; libc doesn't define these.
    const SOL_PACKET: libc::c_int = 263;
    const PACKET_ADD_MEMBERSHIP: libc::c_int = 1;
    const PACKET_MR_MULTICAST: libc::c_ushort = 0;
    #[repr(C)]
    struct PacketMreq {
        mr_ifindex: libc::c_int,
        mr_type: libc::c_ushort,
        mr_alen: libc::c_ushort,
        mr_address: [u8; 8],
    }
    let err = std::io::Error::last_os_error;
    let name = std::ffi::CString::new(iface).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let proto = (libc::ETH_P_LLDP as u16).to_be();
    // SAFETY: plain socket syscalls on a descriptor we own; structs are fully initialised.
    unsafe {
        let ifindex = libc::if_nametoindex(name.as_ptr());
        if ifindex == 0 {
            return Err(err());
        }
        let raw = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto as libc::c_int);
        if raw < 0 {
            return Err(err());
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let mut addr: libc::sockaddr_ll = std::mem::zeroed();
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = proto;
        addr.sll_ifindex = ifindex as i32;
        let len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        if libc::bind(fd.as_raw_fd(), &addr as *const _ as *const libc::sockaddr, len) < 0 {
            return Err(err());
        }
        // LLDP goes to the "nearest bridge" group address, which the NIC drops unless we join it.
        let mreq = PacketMreq { mr_ifindex: ifindex as i32, mr_type: PACKET_MR_MULTICAST, mr_alen: 6, mr_address: [0x01, 0x80, 0xc2, 0, 0, 0x0e, 0, 0] };
        let mlen = std::mem::size_of::<PacketMreq>() as libc::socklen_t;
        if libc::setsockopt(fd.as_raw_fd(), SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq as *const _ as *const libc::c_void, mlen) < 0 {
            return Err(err());
        }
        std::thread::Builder::new().name("lldp".into()).spawn(move || {
            let mut buf = [0u8; 1600];
            loop {
                let n = libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
                if n < 0 {
                    break;
                }
                // Skip the 14-byte Ethernet header.
                if let Some(neighbor) = buf.get(14..n as usize).and_then(parse) {
                    on_neighbor(neighbor);
                }
            }
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(kind: u16, v: &[u8]) -> Vec<u8> {
        let mut out = ((kind << 9) | v.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(v);
        out
    }

    #[test]
    fn parses_announcement() {
        let mut pdu = vec![];
        pdu.extend(tlv(1, &[4, 0x8c, 0x30, 0x66, 0x00, 0x00, 0x78]));
        pdu.extend(tlv(2, b"\x05eth3"));
        pdu.extend(tlv(3, &[0, 120]));
        pdu.extend(tlv(4, b"Port 3"));
        pdu.extend(tlv(5, b"Dream Router 7"));
        pdu.extend(tlv(8, &[5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 1, 0]));
        pdu.extend(tlv(0, &[]));
        let n = parse(&pdu).unwrap();
        assert_eq!(n.chassis.as_deref(), Some("8c:30:66:00:00:78"));
        assert_eq!((n.port.as_deref(), n.mgmt_ip.as_deref()), (Some("eth3"), Some("10.0.0.1")));
        assert_eq!(n.summary(), "Dream Router 7, Port 3");
        assert_eq!(Neighbor { chassis: Some("sw1".into()), port: Some("7".into()), ..Default::default() }.summary(), "sw1, port 7");
        assert_eq!(parse(&tlv(4, b"no chassis")), None);
        assert_eq!(parse(&[0, 9, 1]), None, "truncated TLV");
    }
}
