//! WebSocket text-frame codec (`type:id:name?json_payload`).

use serde_json::Value;

use crate::constants::PROTOCOL_VERSION;
use crate::models::{SendRequest, TransferStatus};

/// Parsed MTA WebSocket message (`action` or `ack`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsMessage {
    pub msg_type: String,
    pub id: u32,
    pub name: String,
    pub payload: Option<Value>,
}

impl WsMessage {
    /// Parse `"type:id:name"` or `"type:id:name?json"` from wire text.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (head, json_part) = match text.split_once('?') {
            Some((h, j)) => (h, Some(j)),
            None => (text, None),
        };
        let mut parts = head.splitn(4, ':');
        let msg_type = parts.next()?.trim();
        let id_str = parts.next()?.trim();
        let name = parts.next()?.trim();
        if parts.next().is_some()
            || msg_type.is_empty()
            || name.is_empty()
            || !msg_type
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return None;
        }
        let id: u32 = id_str.parse().ok()?;
        let payload = match json_part {
            Some(j) if !j.is_empty() => Some(serde_json::from_str(j).ok()?),
            _ => None,
        };
        Some(Self {
            msg_type: msg_type.to_owned(),
            id,
            name: name.to_owned(),
            payload,
        })
    }

    /// Serialize to `"type:id:name"` or `"type:id:name?json"`.
    #[must_use]
    pub fn serialize(&self) -> String {
        match &self.payload {
            Some(payload) => format!("{}:{}:{}?{}", self.msg_type, self.id, self.name, payload),
            None => format!("{}:{}:{}", self.msg_type, self.id, self.name),
        }
    }

    /// Build an `"ack"` response preserving `id` and `name`.
    #[must_use]
    pub fn make_ack(&self, response_payload: Option<Value>) -> Self {
        Self {
            msg_type: "ack".to_owned(),
            id: self.id,
            name: self.name.clone(),
            payload: response_payload,
        }
    }
}

#[must_use]
pub fn make_version_negotiation(msg_id: u32, version: u32) -> WsMessage {
    WsMessage {
        msg_type: "action".to_owned(),
        id: msg_id,
        name: "versionNegotiation".to_owned(),
        payload: Some(serde_json::json!({
            "version": version,
            "versions": [PROTOCOL_VERSION],
        })),
    }
}

#[must_use]
pub fn make_send_request(msg_id: u32, req: &SendRequest) -> WsMessage {
    WsMessage {
        msg_type: "action".to_owned(),
        id: msg_id,
        name: "sendRequest".to_owned(),
        payload: serde_json::to_value(req).ok(),
    }
}

#[must_use]
pub fn make_status(msg_id: u32, status: &TransferStatus) -> WsMessage {
    WsMessage {
        msg_type: "action".to_owned(),
        id: msg_id,
        name: "status".to_owned(),
        payload: serde_json::to_value(status).ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_codec_roundtrip() {
        let msg = make_version_negotiation(0, 1);
        let wire = msg.serialize();
        let parsed = WsMessage::parse(&wire).expect("parse");
        assert_eq!(parsed, msg);

        let ack_no_payload = WsMessage::parse("ack:1:sendRequest").expect("parse");
        assert!(ack_no_payload.payload.is_none());
        assert_eq!(ack_no_payload.serialize(), "ack:1:sendRequest");
    }
}
