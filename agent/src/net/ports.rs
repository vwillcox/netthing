//! TCP connect port scanner with light banner grabbing.

use crate::model::PortResult;
use futures::StreamExt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TOP_PORTS: &[u16] = &[
    20, 21, 22, 23, 25, 53, 67, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 139, 143, 161, 179,
    389, 427, 443, 445, 465, 500, 515, 548, 554, 587, 623, 631, 636, 873, 902, 993, 995, 1080,
    1194, 1433, 1521, 1723, 1883, 1900, 2049, 2082, 2083, 2181, 2375, 2376, 3000, 3128, 3268,
    3306, 3389, 3478, 3689, 4000, 4443, 4567, 5000, 5001, 5060, 5222, 5353, 5357, 5432, 5555,
    5672, 5900, 5901, 5985, 6000, 6379, 6443, 6667, 7000, 7001, 7070, 7547, 7878, 8000, 8001,
    8008, 8009, 8060, 8080, 8081, 8086, 8088, 8123, 8181, 8200, 8291, 8443, 8554, 8728, 8883,
    8888, 9000, 9001, 9080, 9090, 9100, 9200, 9443, 9999, 10000, 10001, 11211, 16992, 17500,
    19999, 27017, 32400, 37777, 49152, 49153, 50000, 51413, 62078,
];

pub fn service_name(port: u16) -> &'static str {
    match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 465 | 587 => "smtp",
        53 => "dns",
        67 => "dhcp",
        69 => "tftp",
        80 | 81 | 8000 | 8008 | 8080 | 8081 | 8888 | 9080 => "http",
        88 => "kerberos",
        110 | 995 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        137 | 139 => "netbios",
        143 | 993 => "imap",
        161 => "snmp",
        179 => "bgp",
        389 | 636 | 3268 => "ldap",
        443 | 4443 | 8443 | 9443 => "https",
        445 => "smb",
        500 => "ipsec",
        515 => "printer (lpd)",
        548 => "afp",
        554 | 8554 => "rtsp",
        623 => "ipmi",
        631 => "ipp (printing)",
        873 => "rsync",
        902 => "vmware",
        1194 => "openvpn",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        1883 => "mqtt",
        8883 => "mqtt-tls",
        1900 => "upnp",
        2049 => "nfs",
        2375 | 2376 => "docker",
        3000 => "http-dev",
        3306 => "mysql",
        3389 => "rdp",
        3689 => "daap (itunes)",
        5000 | 5001 => "upnp/synology",
        5060 => "sip",
        5222 => "xmpp",
        5353 => "mdns",
        5357 => "wsd",
        5432 => "postgres",
        5555 => "adb",
        5672 => "amqp",
        5900 | 5901 => "vnc",
        5985 => "winrm",
        6379 => "redis",
        6443 => "kubernetes",
        7000 => "airplay",
        7547 => "tr-069",
        7878 => "netthing",
        8009 => "chromecast",
        8060 => "roku",
        8086 => "influxdb",
        8123 => "home-assistant",
        8291 | 8728 => "mikrotik",
        9000 => "portainer/php",
        9090 => "prometheus/cockpit",
        9100 => "printer (jetdirect)",
        9200 => "elasticsearch",
        10000 => "webmin",
        11211 => "memcached",
        16992 => "intel-amt",
        17500 => "dropbox",
        27017 => "mongodb",
        32400 => "plex",
        37777 => "dahua-dvr",
        51413 => "bittorrent",
        62078 => "apple-sync (iphone)",
        _ => "unknown",
    }
}

pub async fn scan(ip: IpAddr, ports: &[u16], timeout: Duration, banners: bool) -> Vec<PortResult> {
    let mut results: Vec<PortResult> = futures::stream::iter(ports.iter().copied())
        .map(|port| async move {
            let addr = SocketAddr::new(ip, port);
            let stream = super::tcp_connect(addr, timeout).await.ok()?;
            let banner = if banners { grab_banner(stream, port).await } else { None };
            Some(PortResult {
                port,
                service: service_name(port).to_string(),
                banner,
            })
        })
        .buffer_unordered(128)
        .filter_map(|r| async { r })
        .collect()
        .await;
    results.sort_by_key(|r| r.port);
    results
}

async fn grab_banner(mut stream: tokio::net::TcpStream, port: u16) -> Option<String> {
    let http = matches!(service_name(port), "http" | "http-dev" | "home-assistant" | "plex" | "chromecast" | "roku");
    if http {
        let _ = stream
            .write_all(b"HEAD / HTTP/1.0\r\nUser-Agent: netthing\r\n\r\n")
            .await;
    }
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_millis(800), stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&buf[..n]);
    if http {
        // Report the Server header (most informative single line).
        if let Some(server) = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("server:"))
        {
            return Some(server[7..].trim().to_string());
        }
    }
    let line = text.lines().next()?.trim();
    let clean: String = line.chars().filter(|c| !c.is_control()).take(120).collect();
    (!clean.is_empty()).then_some(clean)
}
