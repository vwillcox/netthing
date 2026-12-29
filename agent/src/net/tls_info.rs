//! Reads the certificate a device's HTTPS server presents (its names and organisation), then its
//! front page's title. Devices use self-signed certificates, so nothing is verified: the
//! certificate is only read, and nothing is sent but a plain `GET /`.

use super::ber::Reader;
use super::http_info::Page;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CN: &[u8] = &[0x55, 0x04, 0x03];
const ORG: &[u8] = &[0x55, 0x04, 0x0a];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

#[derive(Debug, Default, PartialEq)]
pub struct Cert {
    pub common_name: Option<String>,
    pub org: Option<String>,
    /// DNS names from the subject alternative names.
    pub dns_names: Vec<String>,
    /// The issuer's organisation or name, when another party signed it.
    pub issuer: Option<String>,
}

#[derive(Debug, Default, PartialEq)]
pub struct TlsInfo {
    pub cert: Cert,
    pub page: Page,
}

impl TlsInfo {
    /// Facts for `Device::info`; the page's title and server are left to the caller, which may
    /// have them from plain HTTP already.
    pub fn facts(&self) -> Vec<(&'static str, String)> {
        let c = &self.cert;
        let name = c.common_name.clone().or_else(|| c.dns_names.first().cloned());
        let others: Vec<&str> = c.dns_names.iter().map(String::as_str).filter(|n| Some(*n) != name.as_deref()).collect();
        let mut f = vec![];
        f.extend(name.map(|n| ("tls_name", n)));
        f.extend(c.org.clone().map(|o| ("tls_org", o)));
        f.extend(c.issuer.clone().map(|i| ("tls_issuer", i)));
        if !others.is_empty() {
            f.push(("tls_alt_names", others.join(", ")));
        }
        f.into_iter().map(|(k, v)| (k, v.chars().take(200).collect())).collect()
    }
}

/// Whether a certificate name could be the device's host name (not a wildcard, an address or a
/// placeholder).
pub fn hostname_like(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    name.len() <= 253
        && name.chars().any(|c| c.is_ascii_alphabetic())
        && labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && name.parse::<IpAddr>().is_err()
        && !super::dhcp::is_generic_hostname(name)
}

pub async fn probe(ip: Ipv4Addr, port: u16) -> Option<TlsInfo> {
    let tcp = super::tcp_connect(SocketAddr::new(IpAddr::V4(ip), port), Duration::from_secs(2)).await.ok()?;
    let handshake = connector().connect(ServerName::IpAddress(IpAddr::V4(ip).into()), tcp);
    let mut tls = tokio::time::timeout(Duration::from_secs(3), handshake).await.ok()?.ok()?;
    let cert = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).and_then(|c| parse_cert(c)).unwrap_or_default();
    let req = format!("GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: netthing/{}\r\nAccept: text/html\r\nConnection: close\r\n\r\n", env!("CARGO_PKG_VERSION"));
    let mut page = Page::default();
    if tls.write_all(req.as_bytes()).await.is_ok() {
        let mut buf = vec![];
        let mut chunk = [0u8; 8192];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        // Up to the title; servers that ignore "Connection: close" hit the deadline instead.
        while buf.len() < 64 * 1024 && !buf.to_ascii_lowercase().windows(8).any(|w| w == b"</title>") {
            match tokio::time::timeout_at(deadline, tls.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        page = Page::from_response(&buf);
    }
    Some(TlsInfo { cert, page })
}

fn connector() -> tokio_rustls::TlsConnector {
    static CONFIG: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        Arc::new(config)
    });
    tokio_rustls::TlsConnector::from(CONFIG.clone())
}

/// Accepts any certificate, but still checks the handshake signatures so the session is sound.
#[derive(Debug)]
struct AnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

// --- X.509: just the subject, issuer and subject alternative names ---

fn parse_cert(der: &[u8]) -> Option<Cert> {
    let (_, cert) = Reader::new(der).next()?;
    let (_, tbs) = Reader::new(cert).next()?;
    let mut r = Reader::new(tbs);
    // [0] version (absent in v1), serial, signature algorithm, issuer, validity, subject, key.
    if r.next()?.0 == 0xa0 {
        r.next()?;
    }
    r.next()?;
    let (_, issuer) = r.next()?;
    r.next()?;
    let (_, subject) = r.next()?;
    r.next()?;
    let mut dns_names = vec![];
    while let Some((tag, content)) = r.next() {
        if tag == 0xa3 {
            dns_names = san_dns_names(content).unwrap_or_default();
        }
    }
    let org = name_attr(subject, ORG);
    let common_name = name_attr(subject, CN);
    let issuer = name_attr(issuer, ORG).or_else(|| name_attr(issuer, CN)).filter(|i| *i != org.clone().or(common_name.clone()).unwrap_or_default());
    Some(Cert { common_name, org, dns_names, issuer })
}

/// The first value of an attribute type in a Name (a sequence of sets of type-value pairs).
fn name_attr(name: &[u8], oid: &[u8]) -> Option<String> {
    let mut rdns = Reader::new(name);
    while let Some((_, rdn)) = rdns.next() {
        let mut pairs = Reader::new(rdn);
        while let Some((_, pair)) = pairs.next() {
            let mut p = Reader::new(pair);
            let (_, kind) = p.next()?;
            let (tag, value) = p.next()?;
            if kind == oid {
                return text(tag, value);
            }
        }
    }
    None
}

fn text(tag: u8, v: &[u8]) -> Option<String> {
    let s = if tag == 0x1e {
        // BMPString: UTF-16BE.
        String::from_utf16_lossy(&v.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(v).into_owned()
    };
    Some(s.trim().to_string()).filter(|s| !s.is_empty())
}

fn san_dns_names(extensions: &[u8]) -> Option<Vec<String>> {
    let (_, list) = Reader::new(extensions).next()?;
    let mut exts = Reader::new(list);
    while let Some((_, ext)) = exts.next() {
        let mut e = Reader::new(ext);
        if e.next()?.1 != SUBJECT_ALT_NAME {
            continue;
        }
        let mut value = e.next()?;
        // The optional "critical" flag.
        if value.0 == 0x01 {
            value = e.next()?;
        }
        let (_, names) = Reader::new(value.1).next()?;
        let mut g = Reader::new(names);
        let mut out = vec![];
        // dNSName is [2] IA5String.
        while let Some((tag, n)) = g.next() {
            if tag == 0x82 {
                out.push(String::from_utf8_lossy(n).into_owned());
            }
        }
        return Some(out);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::ber::tlv;

    fn rdn(oid: &[u8], tag: u8, value: &str) -> Vec<u8> {
        tlv(0x31, &tlv(0x30, &[tlv(0x06, oid), tlv(tag, value.as_bytes())].concat()))
    }

    fn cert(issuer: &[u8], subject: &[u8], extensions: Option<Vec<u8>>) -> Vec<u8> {
        let alg = tlv(0x30, &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
        let mut tbs = [tlv(0xa0, &tlv(0x02, &[2])), tlv(0x02, &[0x01, 0x23]), alg.clone(), tlv(0x30, issuer), tlv(0x30, &[]), tlv(0x30, subject), tlv(0x30, &[])].concat();
        if let Some(e) = extensions {
            tbs.extend(tlv(0xa3, &tlv(0x30, &e)));
        }
        tlv(0x30, &[tlv(0x30, &tbs), alg, tlv(0x03, &[0])].concat())
    }

    #[test]
    fn reads_names() {
        let subject = [rdn(ORG, 0x0c, "Synology Inc."), rdn(CN, 0x13, "nas.home.arpa")].concat();
        let san = tlv(0x30, &[tlv(0x06, SUBJECT_ALT_NAME), tlv(0x04, &tlv(0x30, &[tlv(0x82, b"nas.home.arpa"), tlv(0x87, &[10, 0, 0, 5]), tlv(0x82, b"nas")].concat()))].concat());
        let der = cert(&rdn(CN, 0x0c, "Synology Inc. CA"), &subject, Some(san));
        let c = parse_cert(&der).unwrap();
        assert_eq!(c, Cert { common_name: Some("nas.home.arpa".into()), org: Some("Synology Inc.".into()), dns_names: vec!["nas.home.arpa".into(), "nas".into()], issuer: Some("Synology Inc. CA".into()) });
        let facts = TlsInfo { cert: c, page: Page::default() }.facts();
        assert_eq!(facts.iter().find(|(k, _)| *k == "tls_alt_names").map(|(_, v)| v.as_str()), Some("nas"));

        // Self-signed: the issuer is the subject, so it isn't repeated.
        let c = parse_cert(&cert(&rdn(CN, 0x0c, "UDR7"), &rdn(CN, 0x0c, "UDR7"), None)).unwrap();
        assert_eq!((c.common_name.as_deref(), c.issuer), (Some("UDR7"), None));
    }

    #[test]
    fn host_names() {
        assert!(hostname_like("nas.home.arpa"));
        assert!(hostname_like("NPI3C5A8D"));
        assert!(!hostname_like("*.plex.direct"));
        assert!(!hostname_like("10.0.0.5"));
        assert!(!hostname_like("localhost"));
        assert!(!hostname_like("Synology Inc."));
    }
}
