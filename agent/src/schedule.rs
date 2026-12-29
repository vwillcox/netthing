//! When background scans run: an interval, slower (or paused) during quiet hours, plus fixed
//! times of day. Works on local wall-clock time so "23:00" means what the user expects.

use crate::config::Config;
use chrono::{Duration, NaiveDateTime, NaiveTime};

pub fn parse_hhmm(s: &str) -> Option<NaiveTime> {
    NaiveTime::parse_from_str(s.trim(), "%H:%M").ok()
}

/// The quiet window, when both ends are set and valid.
fn quiet_window(cfg: &Config) -> Option<(NaiveTime, NaiveTime)> {
    let start = parse_hhmm(cfg.quiet_start.as_deref()?)?;
    let end = parse_hhmm(cfg.quiet_end.as_deref()?)?;
    (start != end).then_some((start, end))
}

pub fn in_quiet_hours(cfg: &Config, now: NaiveDateTime) -> bool {
    let Some((start, end)) = quiet_window(cfg) else { return false };
    let t = now.time();
    if start < end { t >= start && t < end } else { t >= start || t < end }
}

pub fn quiet_now(cfg: &Config) -> bool {
    in_quiet_hours(cfg, chrono::Local::now().naive_local())
}

/// The first moment strictly after `after` whose time of day is `at`.
fn next_at(after: NaiveDateTime, at: NaiveTime) -> NaiveDateTime {
    let today = after.date().and_time(at);
    if today > after { today } else { today + Duration::days(1) }
}

#[derive(Debug, PartialEq)]
pub struct Plan {
    /// Start a scan now.
    pub due: bool,
    /// When to look again if nothing happens sooner (a settings change wakes the loop early).
    pub wake_at: NaiveDateTime,
}

/// Decides whether a scan is due at `now`, given when the last background scan started.
pub fn plan(cfg: &Config, now: NaiveDateTime, last: Option<NaiveDateTime>) -> Plan {
    // 0 during quiet hours pauses interval scans; otherwise scans are at least 30 s apart.
    let interval = match (in_quiet_hours(cfg, now), cfg.quiet_scan_interval_secs) {
        (true, 0) => None,
        (true, q) => Some(q),
        (false, _) => Some(cfg.scan_interval_secs),
    }
    .map(|s| Duration::seconds(s.clamp(30, crate::config::MAX_INTERVAL_SECS) as i64));
    let interval_next = interval.map(|iv| last.map_or(now, |l| l + iv));
    let times: Vec<NaiveTime> = cfg.scan_times.iter().filter_map(|t| parse_hhmm(t)).collect();
    // A fixed time that passed since the last scan (or the last minute, at startup).
    let since = last.unwrap_or(now - Duration::minutes(1));
    let fixed_due = times.iter().any(|t| next_at(since, *t) <= now);

    let due = fixed_due || interval_next.is_some_and(|t| t <= now);
    // Wake at the next interval scan, fixed time or quiet-hours boundary, and at least hourly.
    let mut wake_at = now + Duration::hours(1);
    let mut consider = |t: NaiveDateTime| {
        if t > now && t < wake_at {
            wake_at = t;
        }
    };
    if let Some(t) = interval_next {
        consider(t);
    }
    for t in &times {
        consider(next_at(now, *t));
    }
    if let Some((start, end)) = quiet_window(cfg) {
        consider(next_at(now, start));
        consider(next_at(now, end));
    }
    Plan { due, wake_at }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(&format!("2026-10-23 {s}"), "%Y-%m-%d %H:%M").unwrap()
    }

    fn cfg() -> Config {
        Config { scan_interval_secs: 300, ..Default::default() }
    }

    #[test]
    fn interval() {
        let c = cfg();
        assert!(plan(&c, at("10:00"), None).due);
        let p = plan(&c, at("10:02"), Some(at("10:00")));
        assert_eq!(p, Plan { due: false, wake_at: at("10:05") });
        assert!(plan(&c, at("10:05"), Some(at("10:00"))).due);
    }

    #[test]
    fn quiet_hours_cross_midnight() {
        let mut c = cfg();
        c.quiet_start = Some("23:00".into());
        c.quiet_end = Some("07:00".into());
        assert!(in_quiet_hours(&c, at("23:30")) && in_quiet_hours(&c, at("03:00")));
        assert!(!in_quiet_hours(&c, at("07:00")) && !in_quiet_hours(&c, at("22:59")));
        // Paused: nothing due overnight, and the loop sleeps until quiet hours end.
        let p = plan(&c, at("03:00"), Some(at("02:00")));
        assert!(!p.due);
        assert_eq!(p.wake_at, at("04:00")); // capped at an hour
        let p = plan(&c, at("06:30"), Some(at("02:00")));
        assert_eq!(p.wake_at, at("07:00"));
        // Slowed instead of paused.
        c.quiet_scan_interval_secs = 1800;
        assert!(plan(&c, at("03:00"), Some(at("02:30"))).due);
        assert!(!plan(&c, at("03:00"), Some(at("02:45"))).due);
        // A wake just before quiet hours starts lands on the boundary.
        assert_eq!(plan(&c, at("22:58"), Some(at("22:57"))).wake_at, at("23:00"));
    }

    #[test]
    fn fixed_times() {
        let mut c = cfg();
        c.scan_times = vec!["08:00".into(), "bogus".into()];
        c.quiet_start = Some("00:00".into());
        c.quiet_end = Some("23:59".into());
        // Interval scanning is paused, but the fixed time still runs.
        assert!(!plan(&c, at("07:59"), Some(at("07:00"))).due);
        assert_eq!(plan(&c, at("07:30"), Some(at("07:00"))).wake_at, at("08:00"));
        assert!(plan(&c, at("08:00"), Some(at("07:00"))).due);
        assert!(!plan(&c, at("08:01"), Some(at("08:00"))).due);
    }

    #[test]
    fn invalid_or_empty_quiet_hours_are_ignored() {
        let mut c = cfg();
        c.quiet_start = Some("25:00".into());
        c.quiet_end = Some("07:00".into());
        assert!(!in_quiet_hours(&c, at("03:00")));
        c.quiet_start = Some("07:00".into());
        assert!(!in_quiet_hours(&c, at("07:00")));
    }
}
