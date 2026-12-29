//! Internet speed test against Cloudflare's public speed test endpoints.

use crate::model::SpeedTestResult;
use anyhow::{Result, anyhow};
use futures::StreamExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const BASE: &str = "https://speed.cloudflare.com";
const STREAMS: usize = 4;
const PHASE: Duration = Duration::from_secs(8);

pub async fn run() -> Result<SpeedTestResult> {
    let client = super::http_client()?;

    // Latency: time-to-first-byte of tiny requests (first one warms the connection).
    let mut lat = Vec::new();
    for i in 0..11 {
        let start = Instant::now();
        client.get(format!("{BASE}/__down?bytes=0")).send().await?.error_for_status()?;
        if i > 0 {
            lat.push(start.elapsed().as_secs_f64() * 1000.0);
        }
    }
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let latency = lat[lat.len() / 2];
    let jitter = lat.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (lat.len() - 1) as f64;

    let (download, mut loaded) = tokio::join!(measure(|bytes, deadline| {
        let client = client.clone();
        async move {
            while Instant::now() < deadline {
                let resp = client.get(format!("{BASE}/__down?bytes=25000000")).send().await?;
                let mut body = resp.bytes_stream();
                while let Some(chunk) = body.next().await {
                    bytes.fetch_add(chunk?.len() as u64, Ordering::Relaxed);
                    if Instant::now() >= deadline {
                        break;
                    }
                }
            }
            Ok(())
        }
    }), latency_under_load());
    let download = download?;

    let payload = Arc::new(vec![0u8; 4_000_000]);
    let (upload, loaded_up) = tokio::join!(measure(|bytes, deadline| {
        let client = client.clone();
        let payload = payload.clone();
        async move {
            while Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let res = client
                    .post(format!("{BASE}/__up"))
                    .timeout(remaining + Duration::from_secs(1))
                    .body(payload.as_ref().clone())
                    .send()
                    .await;
                // Partially-sent uploads at the deadline don't count.
                if res.is_ok_and(|r| r.status().is_success()) {
                    bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
            }
            Ok(())
        }
    }), latency_under_load());
    let upload = upload?;
    loaded.extend(loaded_up);
    loaded.sort_by(f64::total_cmp);

    Ok(SpeedTestResult {
        ts: chrono::Utc::now(),
        download_mbps: download,
        upload_mbps: upload,
        latency_ms: latency,
        jitter_ms: jitter,
        server: "Cloudflare (speed.cloudflare.com)".into(),
        loaded_latency_ms: loaded.get(loaded.len() / 2).copied(),
    })
}

/// Connection round trips sampled every 300 ms while a phase saturates the line.
async fn latency_under_load() -> Vec<f64> {
    let deadline = Instant::now() + PHASE;
    let mut samples = vec![];
    while Instant::now() < deadline {
        if let Some(ms) = super::internet::check().await {
            samples.push(ms);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    samples
}

/// Runs `STREAMS` workers for `PHASE` and returns throughput in Mbit/s.
async fn measure<F, Fut>(worker: F) -> Result<f64>
where
    F: Fn(Arc<AtomicU64>, Instant) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let bytes = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let deadline = start + PHASE;
    let handles: Vec<_> = (0..STREAMS)
        .map(|_| tokio::spawn(worker(bytes.clone(), deadline)))
        .collect();
    let mut errors = 0;
    for h in handles {
        if !matches!(h.await, Ok(Ok(()))) {
            errors += 1;
        }
    }
    let total = bytes.load(Ordering::Relaxed);
    if total == 0 && errors > 0 {
        return Err(anyhow!("speed test failed: no data transferred"));
    }
    let secs = start.elapsed().as_secs_f64().max(PHASE.as_secs_f64());
    Ok(total as f64 * 8.0 / secs / 1_000_000.0)
}
