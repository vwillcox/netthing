//! Traceroute via the platform tool (traceroute / tracepath / tracert), which already
//! has the privileges or tricks needed for TTL-limited probes on each OS.

use crate::model::Hop;
use anyhow::{Result, anyhow};
use std::net::IpAddr;
use tokio::process::Command;

pub async fn trace(host: &str, max_hops: u32) -> Result<Vec<Hop>> {
    // Validate input before handing it to an external program.
    let ip: IpAddr = super::resolve(host).await?;
    let ip = ip.to_string();
    let hops = max_hops.to_string();
    let candidates: Vec<(&str, Vec<&str>)> = if cfg!(windows) {
        vec![("tracert", vec!["-d", "-w", "1000", "-h", &hops, &ip])]
    } else {
        vec![
            ("traceroute", vec!["-n", "-q", "1", "-w", "1", "-m", &hops, &ip]),
            ("tracepath", vec!["-n", "-m", &hops, &ip]),
        ]
    };
    for (prog, args) in candidates {
        if let Ok(out) = Command::new(prog).args(&args).output().await {
            let text = String::from_utf8_lossy(&out.stdout);
            let parsed = parse(&text);
            if !parsed.is_empty() {
                return Ok(parsed);
            }
        }
    }
    Err(anyhow!("no traceroute tool available (install traceroute or iputils-tracepath)"))
}

fn parse(text: &str) -> Vec<Hop> {
    let mut hops: Vec<Hop> = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(ttl) = tokens.first().and_then(|t| t.trim_end_matches(':').trim_end_matches('?').parse::<u32>().ok()) else {
            continue;
        };
        // tracepath prints a hop more than once; keep the first line that names a host.
        if let Some(last) = hops.last()
            && last.ttl == ttl {
                if last.host.is_some() {
                    continue;
                }
                hops.pop();
            }
        let host = tokens[1..]
            .iter()
            .map(|t| t.trim_matches(|c| c == '[' || c == ']' || c == '(' || c == ')'))
            .find(|t| t.parse::<IpAddr>().is_ok())
            .map(str::to_string);
        let mut rtt = None;
        for (i, t) in tokens.iter().enumerate() {
            let num = t.trim_end_matches("ms").trim_start_matches('<');
            let is_ms = t.ends_with("ms") || tokens.get(i + 1).is_some_and(|n| *n == "ms");
            if is_ms
                && let Ok(v) = num.parse::<f64>() {
                    rtt = Some(v);
                    break;
                }
        }
        hops.push(Hop { ttl, host, rtt_ms: rtt });
    }
    hops
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_traceroute_and_tracert() {
        let t = "traceroute to 1.1.1.1 (1.1.1.1), 30 hops max\n 1  192.168.1.1  1.234 ms\n 2  *\n 3  1.1.1.1  9.8 ms\n";
        let h = super::parse(t);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].host.as_deref(), Some("192.168.1.1"));
        assert_eq!(h[1].host, None);
        assert_eq!(h[2].rtt_ms, Some(9.8));
        let w = "  1    <1 ms    <1 ms    <1 ms  192.168.0.1\n  2    12 ms    11 ms    12 ms  10.0.0.1\n";
        let h = super::parse(w);
        assert_eq!(h[0].rtt_ms, Some(1.0));
        assert_eq!(h[1].host.as_deref(), Some("10.0.0.1"));
        let p = " 1?: [LOCALHOST]  pmtu 1500\n 1:  192.168.1.1  0.5ms\n 1:  192.168.1.1  0.4ms\n 2:  8.8.8.8  10.1ms reached\n";
        let h = super::parse(p);
        assert_eq!(h.len(), 2);
    }
}
