//! Minimal SNMP v2c client: enough to read a device's name, description and interface table
//! (type, speed, MAC, up/down). Printers, NAS boxes, managed switches and some routers answer
//! with the default read-only community "public"; everything else just doesn't reply.

use super::ber::{Reader, tlv};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::net::UdpSocket;

const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
const IF_ENTRY: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1];
const IF_HIGH_SPEED: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15];
// ifEntry columns.
const IF_DESCR: u32 = 2;
const IF_TYPE: u32 = 3;
const IF_SPEED: u32 = 5;
const IF_PHYS_ADDRESS: u32 = 6;
const IF_OPER_STATUS: u32 = 8;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct SnmpInfo {
    pub sys_descr: Option<String>,
    pub sys_name: Option<String>,
    pub interfaces: Vec<Interface>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Interface {
    pub index: u32,
    pub descr: Option<String>,
    /// IANA ifType: 6 Ethernet, 71 802.11, 24 loopback, ...
    pub if_type: u32,
    pub speed_mbps: Option<u64>,
    pub mac: Option<String>,
    pub up: bool,
}

impl Interface {
    /// "wired" or "wifi" for physical interface types.
    pub fn medium(&self) -> Option<&'static str> {
        match self.if_type {
            6 | 62 | 69 | 117 => Some("wired"),
            71 => Some("wifi"),
            _ => None,
        }
    }
}

impl SnmpInfo {
    /// The interface the device reaches us on: the one with its MAC, else its only physical
    /// interface that's up.
    pub fn link_for(&self, mac: Option<&str>) -> Option<&Interface> {
        let physical: Vec<&Interface> = self.interfaces.iter().filter(|i| i.up && i.medium().is_some()).collect();
        mac.and_then(|m| physical.iter().find(|i| i.mac.as_deref() == Some(m)).copied())
            .or_else(|| (physical.len() == 1).then(|| physical[0]))
    }
}

pub async fn query(ip: Ipv4Addr, community: &str) -> Option<SnmpInfo> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.connect((ip, 161)).await.ok()?;
    let sys = request(&sock, community, Pdu::Get, &[SYS_DESCR, SYS_NAME]).await?;
    let mut info = SnmpInfo::default();
    for (oid, v) in sys {
        match oid.as_slice() {
            SYS_DESCR => info.sys_descr = v.text(),
            SYS_NAME => info.sys_name = v.text(),
            _ => {}
        }
    }
    let mut ifaces: std::collections::BTreeMap<u32, Interface> = Default::default();
    let columns = [IF_DESCR, IF_TYPE, IF_SPEED, IF_PHYS_ADDRESS, IF_OPER_STATUS];
    for col in columns.map(|c| [IF_ENTRY, &[c]].concat()).iter().map(Vec::as_slice).chain([IF_HIGH_SPEED]) {
        for (oid, v) in walk(&sock, community, col).await {
            let Some(&index) = oid.last() else { continue };
            let i = ifaces.entry(index).or_insert_with(|| Interface { index, ..Default::default() });
            match (col == IF_HIGH_SPEED, col.last().copied()) {
                (true, _) => {
                    if let Some(s) = v.uint().filter(|s| *s > 0) {
                        i.speed_mbps = Some(s);
                    }
                }
                (_, Some(IF_DESCR)) => i.descr = v.text(),
                (_, Some(IF_TYPE)) => i.if_type = v.uint().unwrap_or(0) as u32,
                // ifSpeed saturates at 4.29 Gbit/s; ifHighSpeed (walked last) wins when present.
                (_, Some(IF_SPEED)) => i.speed_mbps = v.uint().filter(|s| *s > 0).map(|s| s / 1_000_000),
                (_, Some(IF_PHYS_ADDRESS)) => i.mac = v.mac(),
                (_, Some(IF_OPER_STATUS)) => i.up = v.uint() == Some(1),
                _ => {}
            }
        }
    }
    info.interfaces = ifaces.into_values().collect();
    Some(info)
}

/// Every varbind under `prefix`, via GETBULK (a few round trips at most).
async fn walk(sock: &UdpSocket, community: &str, prefix: &[u32]) -> Vec<(Vec<u32>, Value)> {
    let mut out = vec![];
    let mut next = prefix.to_vec();
    for _ in 0..8 {
        let Some(batch) = request(sock, community, Pdu::GetBulk(16), &[&next]).await else { break };
        let mut done = batch.is_empty();
        for (oid, v) in batch {
            if !oid.starts_with(prefix) || matches!(v, Value::EndOfMib) {
                done = true;
                break;
            }
            next = oid.clone();
            out.push((oid, v));
        }
        if done {
            break;
        }
    }
    out
}

#[derive(Clone, Copy)]
enum Pdu {
    Get,
    GetBulk(u32),
}

async fn request(sock: &UdpSocket, community: &str, pdu: Pdu, oids: &[&[u32]]) -> Option<Vec<(Vec<u32>, Value)>> {
    let id = rand::random::<u32>() & 0x7fff_ffff;
    sock.send(&encode(community, pdu, id, oids)).await.ok()?;
    let mut buf = vec![0u8; 65_535];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    loop {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await.ok()?.ok()?;
        if let Some((rid, varbinds)) = decode(&buf[..n])
            && rid == id {
                return Some(varbinds);
            }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i64),
    Uint(u64),
    Bytes(Vec<u8>),
    Null,
    EndOfMib,
    Other,
}

impl Value {
    fn text(&self) -> Option<String> {
        let Value::Bytes(b) = self else { return None };
        let s = String::from_utf8_lossy(b).trim_matches(char::from(0)).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    fn uint(&self) -> Option<u64> {
        match self {
            Value::Uint(u) => Some(*u),
            Value::Int(i) => u64::try_from(*i).ok(),
            _ => None,
        }
    }

    fn mac(&self) -> Option<String> {
        let Value::Bytes(b) = self else { return None };
        (b.len() == 6 && b.iter().any(|x| *x != 0)).then(|| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":"))
    }
}

// --- BER encoding ---

fn int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    // Minimal two's-complement form.
    let mut start = 0;
    while start < 7 && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0) || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0)) {
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

fn oid(parts: &[u32]) -> Vec<u8> {
    let mut body = vec![(parts[0] * 40 + parts[1]) as u8];
    for &p in &parts[2..] {
        let mut chunk = vec![(p & 0x7f) as u8];
        let mut rest = p >> 7;
        while rest > 0 {
            chunk.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        body.extend(chunk.into_iter().rev());
    }
    tlv(0x06, &body)
}

fn encode(community: &str, pdu: Pdu, id: u32, oids: &[&[u32]]) -> Vec<u8> {
    let varbinds: Vec<u8> = oids.iter().flat_map(|o| tlv(0x30, &[oid(o), tlv(0x05, &[])].concat())).collect();
    let (tag, a, b) = match pdu {
        Pdu::Get => (0xa0, 0, 0),
        Pdu::GetBulk(max) => (0xa5, 0, max as i64),
    };
    let body = [int(id as i64), int(a), int(b), tlv(0x30, &varbinds)].concat();
    tlv(0x30, &[int(1), tlv(0x04, community.as_bytes()), tlv(tag, &body)].concat())
}

// --- BER decoding ---

fn read_int(b: &[u8]) -> i64 {
    let init = if b.first().is_some_and(|x| x & 0x80 != 0) { -1 } else { 0 };
    b.iter().take(8).fold(init, |acc, x| acc << 8 | *x as i64)
}

fn read_oid(b: &[u8]) -> Vec<u32> {
    let Some((&first, rest)) = b.split_first() else { return vec![] };
    let mut out = vec![(first / 40) as u32, (first % 40) as u32];
    let mut acc = 0u32;
    for &x in rest {
        acc = acc << 7 | (x & 0x7f) as u32;
        if x & 0x80 == 0 {
            out.push(acc);
            acc = 0;
        }
    }
    out
}

/// A GetResponse: its request id and varbinds.
fn decode(msg: &[u8]) -> Option<(u32, Vec<(Vec<u32>, Value)>)> {
    let (_, body) = Reader::new(msg).next()?;
    let mut r = Reader::new(body);
    r.next()?; // version
    r.next()?; // community
    let (tag, pdu) = r.next()?;
    if tag != 0xa2 {
        return None;
    }
    let mut p = Reader::new(pdu);
    let id = read_int(p.next()?.1) as u32;
    let error = read_int(p.next()?.1);
    p.next()?; // error index
    if error != 0 {
        return Some((id, vec![]));
    }
    let (_, list) = p.next()?;
    let mut vbs = Reader::new(list);
    let mut out = vec![];
    while let Some((_, vb)) = vbs.next() {
        let mut v = Reader::new(vb);
        let (_, o) = v.next()?;
        let (t, val) = v.next()?;
        let value = match t {
            0x02 => Value::Int(read_int(val)),
            0x41 | 0x42 | 0x43 | 0x46 => Value::Uint(val.iter().take(8).fold(0u64, |acc, x| acc << 8 | *x as u64)),
            0x04 | 0x40 => Value::Bytes(val.to_vec()),
            0x05 => Value::Null,
            0x82 => Value::EndOfMib,
            _ => Value::Other,
        };
        out.push((read_oid(o), value));
    }
    Some((id, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_get() {
        // GET sysDescr.0 with community "public", request id 1: a well-known byte sequence.
        let msg = encode("public", Pdu::Get, 1, &[SYS_DESCR]);
        let expected = [
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02,
            0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ];
        assert_eq!(msg, expected);
        assert_eq!(oid(&[1, 3, 6, 1, 4, 1, 2021]), vec![0x06, 0x07, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x8f, 0x65]);
        assert_eq!(int(128), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(int(-1), vec![0x02, 0x01, 0xff]);
    }

    #[test]
    fn decodes_response() {
        let vb = |o: &[u32], v: Vec<u8>| tlv(0x30, &[oid(o), v].concat());
        let varbinds = [
            vb(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 2], tlv(0x04, &[0x00, 0x11, 0x32, 0xaa, 0xbb, 0xcc])),
            vb(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 2], tlv(0x42, &[0x3b, 0x9a, 0xca, 0x00])),
            vb(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 1], tlv(0x82, &[])),
        ]
        .concat();
        let pdu = [int(42), int(0), int(0), tlv(0x30, &varbinds)].concat();
        let msg = tlv(0x30, &[int(1), tlv(0x04, b"public"), tlv(0xa2, &pdu)].concat());
        let (id, vbs) = decode(&msg).unwrap();
        assert_eq!(id, 42);
        assert_eq!(vbs[0].1.mac().as_deref(), Some("00:11:32:aa:bb:cc"));
        assert_eq!(vbs[1].1.uint(), Some(1_000_000_000));
        assert_eq!(vbs[2].1, Value::EndOfMib);
    }

    #[test]
    fn picks_the_link() {
        let i = |index, if_type, mac: &str, up| Interface { index, if_type, mac: Some(mac.into()), up, speed_mbps: Some(1000), descr: None };
        let info = SnmpInfo {
            interfaces: vec![i(1, 24, "00:00:00:00:00:01", true), i(2, 6, "00:11:32:aa:bb:cc", true), i(3, 71, "00:11:32:aa:bb:cd", false)],
            ..Default::default()
        };
        assert_eq!(info.link_for(Some("00:11:32:aa:bb:cc")).map(|i| i.index), Some(2));
        assert_eq!(info.link_for(None).map(|i| i.index), Some(2), "the only physical interface that's up");
    }
}
