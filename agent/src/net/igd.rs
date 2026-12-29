//! UPnP Internet Gateway Device queries: what the router says about the internet connection and
//! which ports devices have asked it to forward. Standard UPnP, so it works with any router that
//! has UPnP switched on (many ship with it on; some, like UniFi, default to off).

use super::ssdp::xml_tag;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Igd {
    pub external_ip: Option<String>,
    /// "Connected", "Disconnected", ...
    pub status: Option<String>,
    pub uptime_secs: Option<u64>,
    /// "DSL", "Ethernet", "Cable", "POTS", ...
    pub access_type: Option<String>,
    /// The router's link to the ISP, in bit/s (the line rate, not a speed test).
    pub max_up_bps: Option<u64>,
    pub max_down_bps: Option<u64>,
    pub mappings: Vec<PortMapping>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct PortMapping {
    pub protocol: String,
    pub external_port: u16,
    pub internal_client: String,
    pub internal_port: u16,
    pub enabled: bool,
    pub description: Option<String>,
    /// Allowed source address; None for any.
    pub remote_host: Option<String>,
    /// 0 for permanent.
    pub lease_secs: u64,
}

const CONNECTION_SERVICES: &[&str] = &["WANIPConnection", "WANPPPConnection"];
const MAX_MAPPINGS: u16 = 128;

/// Queries the gateway's WAN services (from `ssdp::UpnpDevice::services`).
pub async fn query(services: &[(String, String)]) -> Option<Igd> {
    let find = |names: &[&str]| services.iter().find(|(t, _)| names.iter().any(|n| t.contains(n)));
    let conn = find(CONNECTION_SERVICES);
    let common = find(&["WANCommonInterfaceConfig"]);
    if conn.is_none() && common.is_none() {
        return None;
    }
    let mut igd = Igd::default();
    if let Some((ty, url)) = conn {
        if let Some(r) = soap(url, ty, "GetExternalIPAddress", "").await {
            igd.external_ip = xml_tag(&r, "NewExternalIPAddress");
        }
        if let Some(r) = soap(url, ty, "GetStatusInfo", "").await {
            igd.status = xml_tag(&r, "NewConnectionStatus");
            igd.uptime_secs = xml_tag(&r, "NewUptime").and_then(|u| u.parse().ok());
        }
        for i in 0..MAX_MAPPINGS {
            let args = format!("<NewPortMappingIndex>{i}</NewPortMappingIndex>");
            // A SOAP fault (SpecifiedArrayIndexInvalid) ends the list.
            let Some(r) = soap(url, ty, "GetGenericPortMappingEntry", &args).await else { break };
            match parse_mapping(&r) {
                Some(m) => igd.mappings.push(m),
                None => break,
            }
        }
    }
    if let Some((ty, url)) = common
        && let Some(r) = soap(url, ty, "GetCommonLinkProperties", "").await {
            igd.access_type = xml_tag(&r, "NewWANAccessType");
            igd.max_up_bps = xml_tag(&r, "NewLayer1UpstreamMaxBitRate").and_then(|v| v.parse().ok()).filter(|v| *v > 0);
            igd.max_down_bps = xml_tag(&r, "NewLayer1DownstreamMaxBitRate").and_then(|v| v.parse().ok()).filter(|v| *v > 0);
        }
    Some(igd)
}

async fn soap(url: &str, service: &str, action: &str, args: &str) -> Option<String> {
    let body = format!(
        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{service}">{args}</u:{action}></s:Body></s:Envelope>"#
    );
    let res = super::lan_http_client()
        .ok()?
        .post(url)
        .header("Content-Type", r#"text/xml; charset="utf-8""#)
        .header("SOAPAction", format!(r#""{service}#{action}""#))
        .body(body)
        .send()
        .await
        .ok()?;
    if !res.status().is_success() {
        return None;
    }
    super::capped_text(res).await
}

fn parse_mapping(r: &str) -> Option<PortMapping> {
    Some(PortMapping {
        protocol: xml_tag(r, "NewProtocol")?.to_uppercase(),
        external_port: xml_tag(r, "NewExternalPort")?.parse().ok()?,
        internal_client: xml_tag(r, "NewInternalClient")?,
        internal_port: xml_tag(r, "NewInternalPort").and_then(|p| p.parse().ok()).unwrap_or(0),
        enabled: xml_tag(r, "NewEnabled").is_none_or(|e| e == "1" || e.eq_ignore_ascii_case("true")),
        description: xml_tag(r, "NewPortMappingDescription"),
        remote_host: xml_tag(r, "NewRemoteHost"),
        lease_secs: xml_tag(r, "NewLeaseDuration").and_then(|l| l.parse().ok()).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_entry() {
        let r = r#"<?xml version="1.0"?><s:Envelope><s:Body><u:GetGenericPortMappingEntryResponse>
            <NewRemoteHost></NewRemoteHost><NewExternalPort>3074</NewExternalPort><NewProtocol>udp</NewProtocol>
            <NewInternalPort>3074</NewInternalPort><NewInternalClient>10.0.0.30</NewInternalClient><NewEnabled>1</NewEnabled>
            <NewPortMappingDescription>Xbox (3074)</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration>
            </u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#;
        let m = parse_mapping(r).unwrap();
        assert_eq!((m.protocol.as_str(), m.external_port, m.internal_client.as_str(), m.internal_port), ("UDP", 3074, "10.0.0.30", 3074));
        assert_eq!((m.enabled, m.description.as_deref(), m.remote_host, m.lease_secs), (true, Some("Xbox (3074)"), None, 3600));
        assert_eq!(parse_mapping("<s:Fault><errorCode>713</errorCode></s:Fault>"), None);
    }
}
