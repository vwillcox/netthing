//! Summaries over recorded history: connection quality from the per-minute internet checks, and
//! when a device was online from its online/offline events.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

#[derive(Debug, Serialize, PartialEq)]
pub struct Bucket {
    pub ts: DateTime<Utc>,
    pub checks: usize,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Share of checks that failed, 0-100.
    pub loss_pct: f64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Quality {
    pub checks: usize,
    pub avg_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    /// Mean change between consecutive successful checks.
    pub jitter_ms: Option<f64>,
    pub loss_pct: f64,
    pub buckets: Vec<Bucket>,
}

/// Groups checks from `start` to `end` into `count` equal buckets.
pub fn quality(samples: &[(DateTime<Utc>, Option<f64>)], start: DateTime<Utc>, end: DateTime<Utc>, count: usize) -> Quality {
    let span = (end - start).num_milliseconds().max(1) as f64;
    let mut groups: Vec<Vec<Option<f64>>> = vec![vec![]; count];
    for (ts, latency) in samples.iter().filter(|(ts, _)| *ts >= start && *ts <= end) {
        let i = (((*ts - start).num_milliseconds() as f64 / span) * count as f64) as usize;
        groups[i.min(count - 1)].push(*latency);
    }
    let step = Duration::milliseconds((span / count as f64) as i64);
    let buckets = groups
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let ok: Vec<f64> = g.iter().flatten().copied().collect();
            Bucket {
                ts: start + step * i as i32,
                checks: g.len(),
                avg_ms: mean(&ok),
                max_ms: ok.iter().copied().reduce(f64::max),
                loss_pct: loss(g),
            }
        })
        .collect();
    let all: Vec<Option<f64>> = samples.iter().filter(|(ts, _)| *ts >= start).map(|(_, l)| *l).collect();
    let mut ok: Vec<f64> = all.iter().flatten().copied().collect();
    let jitter = mean(&ok.windows(2).map(|w| (w[1] - w[0]).abs()).collect::<Vec<_>>());
    let avg = mean(&ok);
    ok.sort_by(f64::total_cmp);
    let p95 = (!ok.is_empty()).then(|| ok[((ok.len() * 95) / 100).min(ok.len() - 1)]);
    Quality { checks: all.len(), avg_ms: avg, p95_ms: p95, jitter_ms: jitter, loss_pct: loss(&all), buckets }
}

fn mean(v: &[f64]) -> Option<f64> {
    (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
}

fn loss(v: &[Option<f64>]) -> f64 {
    if v.is_empty() { 0.0 } else { v.iter().filter(|l| l.is_none()).count() as f64 * 100.0 / v.len() as f64 }
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Segment {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// "online", "offline", "unknown" (it came back at a time we didn't record) or "unseen"
    /// (before the device first appeared).
    pub state: &'static str,
}

/// When a device was online between `start` and `now`, from its online/offline events (oldest
/// first, any age). "Offline" has always been recorded for every device, but "online" only for
/// watched ones in older history, so an offline spell with no recorded return ends "unknown".
pub fn presence(events: &[(DateTime<Utc>, bool)], first_seen: DateTime<Utc>, online_now: bool, start: DateTime<Utc>, now: DateTime<Utc>) -> Vec<Segment> {
    // Transitions: the time and the state from then on.
    let mut changes: Vec<(DateTime<Utc>, &'static str)> = vec![(first_seen.min(now), "online")];
    for (i, (ts, online)) in events.iter().enumerate() {
        if *online {
            changes.push((*ts, "online"));
        } else {
            changes.push((*ts, "offline"));
            // Offline again later (or online now) with no "online" between: when it returned is unknown.
            let next = events.get(i + 1);
            if (next.is_some_and(|(_, on)| !on) || (next.is_none() && online_now))
                && let Some(last) = changes.last_mut() {
                    last.1 = "unknown";
                }
        }
    }
    let mut out: Vec<Segment> = vec![];
    let mut state = if first_seen > start { "unseen" } else { "online" };
    let mut from = start;
    for (ts, next) in changes {
        if ts <= start {
            state = next;
            continue;
        }
        if ts >= now {
            break;
        }
        push(&mut out, from, ts, state);
        from = ts;
        state = next;
    }
    push(&mut out, from, now, state);
    out
}

fn push(out: &mut Vec<Segment>, from: DateTime<Utc>, to: DateTime<Utc>, state: &'static str) {
    if to <= from {
        return;
    }
    match out.last_mut() {
        Some(last) if last.state == state => last.to = to,
        _ => out.push(Segment { from, to, state }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(min: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap() + Duration::minutes(min)
    }

    #[test]
    fn buckets_and_summary() {
        let samples = vec![(t(0), Some(10.0)), (t(1), Some(20.0)), (t(30), None), (t(31), Some(14.0))];
        let q = quality(&samples, t(0), t(60), 2);
        assert_eq!((q.checks, q.buckets.len()), (4, 2));
        assert_eq!((q.buckets[0].checks, q.buckets[0].avg_ms, q.buckets[0].max_ms), (2, Some(15.0), Some(20.0)));
        assert_eq!((q.buckets[1].loss_pct, q.loss_pct), (50.0, 25.0));
        assert_eq!(q.buckets[1].ts, t(30));
        assert_eq!(q.jitter_ms, Some(8.0));
        assert_eq!(q.p95_ms, Some(20.0));
    }

    #[test]
    fn timeline() {
        let seg = |s: &[Segment]| s.iter().map(|x| (x.from, x.to, x.state)).collect::<Vec<_>>();
        // Recorded both ways: an offline spell between two known times.
        let p = presence(&[(t(10), false), (t(20), true)], t(-100), true, t(0), t(60));
        assert_eq!(seg(&p), vec![(t(0), t(10), "online"), (t(10), t(20), "offline"), (t(20), t(60), "online")]);
        // No events at all: online throughout. First seen inside the window: unseen before.
        assert_eq!(seg(&presence(&[], t(30), true, t(0), t(60))), vec![(t(0), t(30), "unseen"), (t(30), t(60), "online")]);
        // Older history: offline recorded, return not, and it's online now.
        let p = presence(&[(t(10), false)], t(-100), true, t(0), t(60));
        assert_eq!(seg(&p), vec![(t(0), t(10), "online"), (t(10), t(60), "unknown")]);
        // Still offline now.
        let p = presence(&[(t(10), false)], t(-100), false, t(0), t(60));
        assert_eq!(p.last().unwrap().state, "offline");
        // State carried in from before the window.
        let p = presence(&[(t(-5), false), (t(5), true)], t(-100), true, t(0), t(60));
        assert_eq!(seg(&p), vec![(t(0), t(5), "offline"), (t(5), t(60), "online")]);
    }
}
