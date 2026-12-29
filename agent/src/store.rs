//! SQLite persistence for devices, events and speed test history.

use crate::model::{Device, Event, SpeedTestResult};
use anyhow::Result;
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::Mutex;

/// How long connectivity checks are kept.
pub const INTERNET_HISTORY_DAYS: i64 = 7;

/// How many events are kept; a flapping device would otherwise grow the database for ever.
const MAX_EVENTS: i64 = 50_000;

/// Phones that can be registered for push.
const MAX_PUSH_TOKENS: usize = 50;

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let conn = Connection::open(path)?;
        // The inventory is nobody else's business; SQLite gives its side files the same mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn memory() -> Result<Store> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Store> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                missed_scans INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                kind TEXT NOT NULL,
                device_id TEXT,
                message TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS events_device ON events(device_id);
             CREATE TABLE IF NOT EXISTS speedtests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                data TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS push_tokens (
                token TEXT PRIMARY KEY,
                added TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS internet_samples (
                ts TEXT NOT NULL,
                latency_ms REAL
             );
             CREATE INDEX IF NOT EXISTS internet_samples_ts ON internet_samples(ts);",
        )?;
        Ok(Store { conn: Mutex::new(conn) })
    }

    pub fn devices(&self) -> Result<Vec<Device>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT data FROM devices")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn device(&self, id: &str) -> Result<Option<Device>> {
        let conn = self.conn.lock().unwrap();
        let data: Option<String> = conn
            .query_row("SELECT data FROM devices WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        Ok(data.map(|d| serde_json::from_str(&d)).transpose()?)
    }

    /// Saves a device. `missed` is the consecutive-missed-scans counter (None leaves it alone).
    pub fn save_device(&self, d: &Device, missed: Option<u32>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let data = serde_json::to_string(d)?;
        match missed {
            Some(m) => conn.execute(
                "INSERT INTO devices (id, data, missed_scans) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET data = excluded.data, missed_scans = excluded.missed_scans",
                params![d.id, data, m],
            )?,
            None => conn.execute(
                "INSERT INTO devices (id, data) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET data = excluded.data",
                params![d.id, data],
            )?,
        };
        Ok(())
    }

    /// Changes a device in place, without losing what someone else saves in the meantime.
    /// None if there's no such device.
    pub fn update_device(&self, id: &str, change: impl FnOnce(&mut Device)) -> Result<Option<Device>> {
        let conn = self.conn.lock().unwrap();
        let data: Option<String> = conn.query_row("SELECT data FROM devices WHERE id = ?1", [id], |r| r.get(0)).optional()?;
        let Some(data) = data else { return Ok(None) };
        let mut d: Device = serde_json::from_str(&data)?;
        change(&mut d);
        conn.execute("UPDATE devices SET data = ?2 WHERE id = ?1", params![id, serde_json::to_string(&d)?])?;
        Ok(Some(d))
    }

    /// Saves what a scan found. The user may have edited the device while the scan ran, so the
    /// fields that are theirs are taken from the database.
    pub fn save_scanned(&self, d: &mut Device, missed: u32) -> Result<()> {
        if let Some(now) = self.device(&d.id)? {
            d.custom_name = now.custom_name;
            d.notes = now.notes;
            d.known = now.known;
            d.watch = now.watch;
            if d.custom_kind != now.custom_kind {
                d.kind = now.custom_kind.clone().unwrap_or(now.kind);
                d.custom_kind = now.custom_kind;
            }
        }
        self.save_device(d, Some(missed))
    }

    pub fn missed_scans(&self, id: &str) -> Result<u32> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row("SELECT missed_scans FROM devices WHERE id = ?1", [id], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }

    pub fn delete_device(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM devices WHERE id = ?1", [id])? > 0)
    }

    pub fn add_event(&self, kind: &str, device_id: Option<&str>, message: &str) -> Result<Event> {
        let conn = self.conn.lock().unwrap();
        let ts = Utc::now();
        conn.execute(
            "INSERT INTO events (ts, kind, device_id, message) VALUES (?1, ?2, ?3, ?4)",
            params![ts.to_rfc3339(), kind, device_id, message],
        )?;
        let id = conn.last_insert_rowid();
        conn.execute("DELETE FROM events WHERE id <= ?1", [id - MAX_EVENTS])?;
        Ok(Event {
            id,
            ts,
            kind: kind.into(),
            device_id: device_id.map(str::to_string),
            message: message.into(),
            alert: None,
        })
    }

    pub fn events(&self, limit: u32, device_id: Option<&str>) -> Result<Vec<Event>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, ts, kind, device_id, message FROM events
             WHERE ?1 IS NULL OR device_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![device_id, limit], |r| {
            let ts: String = r.get(1)?;
            Ok(Event {
                id: r.get(0)?,
                ts: chrono::DateTime::parse_from_rfc3339(&ts)
                    .map(|t| t.with_timezone(&Utc))
                    .unwrap_or_default(),
                kind: r.get(2)?,
                device_id: r.get(3)?,
                message: r.get(4)?,
                alert: None,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Remembers a phone's push token (re-registering is a no-op). The oldest make room.
    pub fn add_push_token(&self, token: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO push_tokens (token, added) VALUES (?1, ?2)",
            params![token, Utc::now().to_rfc3339()],
        )?;
        conn.execute(
            "DELETE FROM push_tokens WHERE token NOT IN (SELECT token FROM push_tokens ORDER BY added DESC, rowid DESC LIMIT ?1)",
            [MAX_PUSH_TOKENS as i64],
        )?;
        Ok(())
    }

    pub fn remove_push_token(&self, token: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM push_tokens WHERE token = ?1", [token])? > 0)
    }

    pub fn push_tokens(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT token FROM push_tokens")?;
        Ok(stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
    }

    pub fn push_token_count(&self) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM push_tokens", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    /// Records one connectivity check (None latency = it failed), keeping a week of them.
    pub fn add_internet_sample(&self, latency_ms: Option<f64>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now();
        conn.execute("INSERT INTO internet_samples (ts, latency_ms) VALUES (?1, ?2)", params![now.to_rfc3339(), latency_ms])?;
        let cutoff = (now - chrono::Duration::days(INTERNET_HISTORY_DAYS)).to_rfc3339();
        conn.execute("DELETE FROM internet_samples WHERE ts < ?1", [cutoff])?;
        Ok(())
    }

    /// Checks since `since`, oldest first.
    pub fn internet_samples(&self, since: chrono::DateTime<Utc>) -> Result<Vec<(chrono::DateTime<Utc>, Option<f64>)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT ts, latency_ms FROM internet_samples WHERE ts >= ?1 ORDER BY ts")?;
        let rows = stmt.query_map([since.to_rfc3339()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<f64>>(1)?)))?;
        let mut out = vec![];
        for row in rows {
            let (ts, latency) = row?;
            if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&ts) {
                out.push((t.with_timezone(&Utc), latency));
            }
        }
        Ok(out)
    }

    pub fn add_speedtest(&self, s: &SpeedTestResult) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("INSERT INTO speedtests (data) VALUES (?1)", [serde_json::to_string(s)?])?;
        Ok(())
    }

    pub fn speedtests(&self, limit: u32) -> Result<Vec<SpeedTestResult>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT data FROM speedtests ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = Store::memory().unwrap();
        let d = Device {
            id: "aa:bb:cc:dd:ee:ff".into(),
            kind: "phone".into(),
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            ..Default::default()
        };
        s.save_device(&d, Some(0)).unwrap();
        s.save_device(&d, Some(3)).unwrap();
        assert_eq!(s.devices().unwrap().len(), 1);
        assert_eq!(s.missed_scans(&d.id).unwrap(), 3);
        s.add_event("new_device", Some(&d.id), "hello").unwrap();
        s.add_event("internet_down", None, "down").unwrap();
        assert_eq!(s.events(10, None).unwrap().len(), 2);
        assert_eq!(s.events(10, Some(&d.id)).unwrap().len(), 1);
        assert!(s.delete_device(&d.id).unwrap());
    }

    #[test]
    fn internet_samples() {
        let s = Store::memory().unwrap();
        s.add_internet_sample(Some(12.5)).unwrap();
        s.add_internet_sample(None).unwrap();
        let got = s.internet_samples(Utc::now() - chrono::Duration::minutes(1)).unwrap();
        assert_eq!(got.iter().map(|(_, l)| *l).collect::<Vec<_>>(), vec![Some(12.5), None]);
    }

    #[test]
    fn push_tokens() {
        let s = Store::memory().unwrap();
        s.add_push_token("ExponentPushToken[a]").unwrap();
        s.add_push_token("ExponentPushToken[a]").unwrap();
        s.add_push_token("ExponentPushToken[b]").unwrap();
        assert_eq!(s.push_token_count().unwrap(), 2);
        assert!(s.remove_push_token("ExponentPushToken[a]").unwrap());
        assert_eq!(s.push_tokens().unwrap(), vec!["ExponentPushToken[b]".to_string()]);
    }

    #[test]
    fn a_scan_keeps_edits_made_while_it_ran() {
        let s = Store::memory().unwrap();
        let mut scanned = Device { id: "aa".into(), kind: "tv".into(), ..Default::default() };
        s.save_device(&scanned, Some(0)).unwrap();
        s.update_device("aa", |d| {
            d.custom_name = Some("Bedroom".into());
            d.custom_kind = Some("speaker".into());
            d.known = true;
        })
        .unwrap()
        .unwrap();
        scanned.ip = Some("192.168.1.5".into());
        s.save_scanned(&mut scanned, 0).unwrap();
        let d = s.device("aa").unwrap().unwrap();
        assert_eq!((d.custom_name.as_deref(), d.kind.as_str(), d.known, d.ip.as_deref()), (Some("Bedroom"), "speaker", true, Some("192.168.1.5")));
        assert!(s.update_device("missing", |_| {}).unwrap().is_none());
    }

    #[test]
    fn push_tokens_are_capped() {
        let s = Store::memory().unwrap();
        for i in 0..MAX_PUSH_TOKENS + 5 {
            s.add_push_token(&format!("ExponentPushToken[{i}]")).unwrap();
        }
        assert_eq!(s.push_token_count().unwrap(), MAX_PUSH_TOKENS);
    }
}
