//! Push notifications to the mobile app through Expo's push service (which relays to Firebase
//! Cloud Messaging on Android and APNs on iOS). Phones register their Expo push token with us.

use crate::model::Event;
use anyhow::Result;
use serde::Deserialize;
use serde_json::json;

const SEND_URL: &str = "https://exp.host/--/api/v2/push/send";

pub fn is_valid_token(t: &str) -> bool {
    let inner = t
        .strip_prefix("ExponentPushToken[")
        .or_else(|| t.strip_prefix("ExpoPushToken["))
        .and_then(|r| r.strip_suffix(']'));
    inner.is_some_and(|i| !i.is_empty() && i.len() <= 200 && i.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)))
}

#[derive(Deserialize)]
struct Response {
    #[serde(default)]
    data: Vec<Ticket>,
}

#[derive(Deserialize)]
struct Ticket {
    status: String,
    message: Option<String>,
    details: Option<TicketDetails>,
}

#[derive(Deserialize)]
struct TicketDetails {
    error: Option<String>,
}

#[derive(Default)]
pub struct Outcome {
    /// Tokens Expo says are no longer registered (the app was uninstalled or its token rotated);
    /// the caller should forget them.
    pub gone: Vec<String>,
    /// Other per-phone failures, e.g. missing Firebase credentials on the Expo project.
    pub errors: Vec<String>,
}

/// Sends `event` to every token.
pub async fn send(client: &reqwest::Client, tokens: &[String], title: &str, event: &Event) -> Result<Outcome> {
    let mut out = Outcome::default();
    // Expo accepts up to 100 messages per request.
    for chunk in tokens.chunks(100) {
        let messages: Vec<_> = chunk
            .iter()
            .map(|to| {
                json!({
                    "to": to,
                    "title": title,
                    "body": event.message,
                    "sound": "default",
                    "priority": "high",
                    "channelId": "alerts",
                    "data": { "kind": event.kind, "device_id": event.device_id, "event_id": event.id },
                })
            })
            .collect();
        let res: Response = client.post(SEND_URL).json(&messages).send().await?.error_for_status()?.json().await?;
        for (token, ticket) in chunk.iter().zip(res.data) {
            if ticket.status == "ok" {
                continue;
            }
            match ticket.details.and_then(|d| d.error).as_deref() {
                Some("DeviceNotRegistered") => out.gone.push(token.clone()),
                other => out.errors.push(format!("{} ({})", ticket.message.unwrap_or_default(), other.unwrap_or("?"))),
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_format() {
        assert!(is_valid_token("ExponentPushToken[xxxxxxxxxxxxxxxxxxxxxx]"));
        assert!(is_valid_token("ExpoPushToken[abc-DEF_123]"));
        assert!(!is_valid_token("ExponentPushToken[]"));
        assert!(!is_valid_token("ExponentPushToken[a b]"));
        assert!(!is_valid_token("https://example.com"));
    }
}
