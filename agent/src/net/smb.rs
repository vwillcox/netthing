//! Asks an SMB server (Windows file sharing, Samba, most NAS boxes) who it is. The NTLM challenge
//! that opens a login carries the computer and domain names and, from Windows, its version and
//! build. The exchange stops there: no credentials are sent, so no failed logon is recorded.

use super::ber::tlv;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// SMB 2.0.2 to 3.0.2; 3.1.1 would need negotiate contexts and adds nothing here.
const DIALECTS: [u16; 4] = [0x0202, 0x0210, 0x0300, 0x0302];
const NTLMSSP: &[u8] = b"NTLMSSP\0";
const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const NTLMSSP_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
const NEGOTIATE_VERSION: u32 = 0x0200_0000;

#[derive(Debug, Default, PartialEq)]
pub struct SmbInfo {
    /// NetBIOS computer name ("DESKTOP-ABC123").
    pub computer: Option<String>,
    pub dns_computer: Option<String>,
    /// NetBIOS domain or workgroup.
    pub domain: Option<String>,
    pub dns_domain: Option<String>,
    /// Major, minor and build. Samba says 6.1 with build 0, which isn't a Windows release.
    pub version: Option<(u8, u8, u16)>,
}

impl SmbInfo {
    pub fn os(&self) -> Option<String> {
        let (major, minor, build) = self.version?;
        if build == 0 {
            return None;
        }
        let name = match (major, minor) {
            (10, _) if build >= 22000 => "Windows 11",
            (10, _) if build == 20348 => "Windows Server 2022",
            (10, _) => "Windows 10",
            (6, 3) => "Windows 8.1",
            (6, 2) => "Windows 8",
            (6, 1) => "Windows 7",
            (6, 0) => "Windows Vista",
            (5, _) => "Windows XP",
            _ => return None,
        };
        Some(format!("{name} (build {build})"))
    }

    pub fn facts(&self) -> Vec<(&'static str, String)> {
        let same = |a: &Option<String>, b: &Option<String>| a.as_deref().zip(b.as_deref()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
        let mut f = vec![];
        f.extend(self.computer.clone().map(|c| ("smb_name", c)));
        if !same(&self.dns_computer, &self.computer) {
            f.extend(self.dns_computer.clone().map(|c| ("smb_dns_name", c)));
        }
        // A machine outside a domain gives its own name as the domain.
        let domain = self.dns_domain.clone().or_else(|| self.domain.clone());
        if !same(&domain, &self.computer) && !same(&domain, &self.dns_computer) {
            f.extend(domain.map(|d| ("smb_domain", d)));
        }
        f.extend(self.os().map(|o| ("smb_os", o)));
        f
    }
}

pub async fn probe(ip: Ipv4Addr) -> Option<SmbInfo> {
    let mut s = super::tcp_connect(SocketAddr::new(IpAddr::V4(ip), 445), Duration::from_secs(2)).await.ok()?;
    let talk = async {
        let neg = exchange(&mut s, &negotiate()).await?;
        if neg.get(..4)? != b"\xfeSMB" || neg.get(8..12)? != [0; 4] {
            return None;
        }
        let reply = exchange(&mut s, &session_setup(&spnego(&ntlm_negotiate()))).await?;
        let at = reply.windows(NTLMSSP.len()).position(|w| w == NTLMSSP)?;
        parse_challenge(&reply[at..])
    };
    tokio::time::timeout(Duration::from_secs(3), talk).await.ok().flatten()
}

/// One request and its reply, each framed with the 4-byte NetBIOS session header.
async fn exchange(s: &mut TcpStream, msg: &[u8]) -> Option<Vec<u8>> {
    let len = msg.len() as u32;
    let mut frame = vec![0, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    frame.extend_from_slice(msg);
    s.write_all(&frame).await.ok()?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.ok()?;
    let n = (head[1] as usize) << 16 | (head[2] as usize) << 8 | head[3] as usize;
    if n > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0; n];
    s.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

fn header(command: u16, message_id: u64) -> Vec<u8> {
    let mut h = b"\xfeSMB".to_vec();
    h.extend_from_slice(&64u16.to_le_bytes());
    // Credit charge, status.
    h.extend_from_slice(&[0; 6]);
    h.extend_from_slice(&command.to_le_bytes());
    // One credit requested.
    h.extend_from_slice(&1u16.to_le_bytes());
    // Flags, next command.
    h.extend_from_slice(&[0; 8]);
    h.extend_from_slice(&message_id.to_le_bytes());
    // Process id, tree id, session id, signature.
    h.extend_from_slice(&[0; 32]);
    h
}

fn negotiate() -> Vec<u8> {
    let mut m = header(0, 0);
    m.extend_from_slice(&36u16.to_le_bytes());
    m.extend_from_slice(&(DIALECTS.len() as u16).to_le_bytes());
    // Signing enabled, reserved, capabilities.
    m.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    m.extend_from_slice(b"netthing-client\0");
    // Client start time.
    m.extend_from_slice(&[0; 8]);
    for d in DIALECTS {
        m.extend_from_slice(&d.to_le_bytes());
    }
    m
}

fn session_setup(token: &[u8]) -> Vec<u8> {
    let mut m = header(1, 1);
    m.extend_from_slice(&25u16.to_le_bytes());
    // Flags, signing enabled, capabilities, channel.
    m.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    // The security buffer follows the 64-byte header and 24-byte body.
    m.extend_from_slice(&88u16.to_le_bytes());
    m.extend_from_slice(&(token.len() as u16).to_le_bytes());
    // Previous session id.
    m.extend_from_slice(&[0; 8]);
    m.extend_from_slice(token);
    m
}

fn ntlm_negotiate() -> Vec<u8> {
    let mut m = NTLMSSP.to_vec();
    m.extend_from_slice(&1u32.to_le_bytes());
    // Unicode, OEM, request target, sign, LM key, NTLM, always sign, extended session security,
    // version, 128-bit, key exchange, 56-bit: what Windows itself sends.
    m.extend_from_slice(&0xe208_8297u32.to_le_bytes());
    // Empty domain and workstation fields.
    m.extend_from_slice(&[0; 16]);
    // Version 10.0 build 19041, NTLM revision 15.
    m.extend_from_slice(&[10, 0, 0x61, 0x4a, 0, 0, 0, 15]);
    m
}

/// A SPNEGO NegTokenInit offering NTLMSSP with the given first token.
fn spnego(token: &[u8]) -> Vec<u8> {
    let mech_types = tlv(0xa0, &tlv(0x30, &tlv(0x06, NTLMSSP_OID)));
    let mech_token = tlv(0xa2, &tlv(0x04, token));
    tlv(0x60, &[tlv(0x06, SPNEGO_OID), tlv(0xa0, &tlv(0x30, &[mech_types, mech_token].concat()))].concat())
}

fn parse_challenge(m: &[u8]) -> Option<SmbInfo> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(m.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(m.get(o..o + 4)?.try_into().ok()?));
    if u32_at(8)? != 2 {
        return None;
    }
    let mut info = SmbInfo::default();
    // The version sits before the payload, which starts with the target name.
    if u32_at(20)? & NEGOTIATE_VERSION != 0 && u32_at(16)? >= 56 {
        let v = m.get(48..52)?;
        info.version = Some((v[0], v[1], u16::from_le_bytes([v[2], v[3]])));
    }
    let (len, off) = (u16_at(40)? as usize, u32_at(44)? as usize);
    let mut pairs = m.get(off..off + len).unwrap_or_default();
    while pairs.len() >= 4 {
        let id = u16::from_le_bytes([pairs[0], pairs[1]]);
        let n = u16::from_le_bytes([pairs[2], pairs[3]]) as usize;
        let Some(value) = pairs.get(4..4 + n) else { break };
        let text = String::from_utf16_lossy(&value.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
        let text = Some(text.trim().to_string()).filter(|t| !t.is_empty());
        match id {
            0 => break,
            1 => info.computer = text,
            2 => info.domain = text,
            3 => info.dns_computer = text,
            4 => info.dns_domain = text,
            _ => {}
        }
        pairs = &pairs[4 + n..];
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn challenge(version: [u8; 8], pairs: &[(u16, &str)]) -> Vec<u8> {
        let target = utf16("WORKGROUP");
        let mut av: Vec<u8> = pairs.iter().flat_map(|(id, v)| [id.to_le_bytes().to_vec(), (utf16(v).len() as u16).to_le_bytes().to_vec(), utf16(v)].concat()).collect();
        av.extend_from_slice(&[0; 4]);
        let mut m = NTLMSSP.to_vec();
        m.extend_from_slice(&2u32.to_le_bytes());
        m.extend_from_slice(&(target.len() as u16).to_le_bytes());
        m.extend_from_slice(&(target.len() as u16).to_le_bytes());
        m.extend_from_slice(&56u32.to_le_bytes());
        m.extend_from_slice(&0xe28a_8215u32.to_le_bytes());
        m.extend_from_slice(&[0x11; 8]);
        m.extend_from_slice(&[0; 8]);
        m.extend_from_slice(&(av.len() as u16).to_le_bytes());
        m.extend_from_slice(&(av.len() as u16).to_le_bytes());
        m.extend_from_slice(&((56 + target.len()) as u32).to_le_bytes());
        m.extend_from_slice(&version);
        m.extend(target);
        m.extend(av);
        m
    }

    #[test]
    fn windows_challenge() {
        let m = challenge([10, 0, 0x00, 0x66, 0, 0, 0, 15], &[(2, "GAMING-PC"), (1, "GAMING-PC"), (4, "Gaming-PC"), (3, "Gaming-PC"), (7, "\0\0\0\0")]);
        let info = parse_challenge(&m).unwrap();
        assert_eq!(info.version, Some((10, 0, 26112)));
        assert_eq!(info.facts(), vec![("smb_name", "GAMING-PC".to_string()), ("smb_os", "Windows 11 (build 26112)".to_string())]);
    }

    #[test]
    fn samba_in_a_domain() {
        let m = challenge([6, 1, 0, 0, 0, 0, 0, 15], &[(1, "NAS"), (2, "HOME"), (3, "nas.home.arpa"), (4, "home.arpa")]);
        let facts = parse_challenge(&m).unwrap().facts();
        assert_eq!(facts, vec![("smb_name", "NAS".into()), ("smb_dns_name", "nas.home.arpa".into()), ("smb_domain", "home.arpa".into())]);
    }

    #[test]
    fn requests_are_well_formed() {
        assert_eq!(header(0, 0).len(), 64);
        assert_eq!(negotiate().len(), 64 + 36 + 2 * DIALECTS.len());
        let token = spnego(&ntlm_negotiate());
        // A single [APPLICATION 0] element wrapping the whole token.
        assert_eq!((token[0], token[1] as usize + 2), (0x60, token.len()));
        assert_eq!(session_setup(&token).len(), 88 + token.len());
        assert_eq!(parse_challenge(&ntlm_negotiate()), None);
    }
}
