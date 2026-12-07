//! Sans-IO receiver WebSocket state machine (used for tests & future receive paths).

use crate::constants::{PROTOCOL_VERSION, STATUS_OK, STATUS_USER_REFUSE};
use crate::models::{SendRequest, TransferStatus};
use crate::ws::{WsMessage, make_status};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverState {
    WaitingVersion,
    WaitingSendRequest,
    WaitingUserAccept,
    Transferring,
    Completed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverEvent {
    VersionNegotiated { version: u32, thread_limit: u32 },
    SendRequestReceived { request: SendRequest },
    TextReceived { text: String, task_id: String },
    StatusReceived(TransferStatus),
    ProtocolError(String),
}

/// Pure Sans-IO MTA receiver state machine.
#[derive(Debug, Clone)]
pub struct ReceiverProtocol {
    pub server_host: String,
    pub server_port: u16,
    pub state: ReceiverState,
    pub version: u32,
    pub thread_limit: u32,
    send_request: Option<SendRequest>,
    next_msg_id: u32,
}

impl ReceiverProtocol {
    #[must_use]
    pub fn new(server_host: impl Into<String>, server_port: u16) -> Self {
        Self {
            server_host: server_host.into(),
            server_port,
            state: ReceiverState::WaitingVersion,
            version: PROTOCOL_VERSION,
            thread_limit: 5,
            send_request: None,
            next_msg_id: 99,
        }
    }

    fn alloc_msg_id(&mut self) -> u32 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        id
    }

    pub fn on_ws_message(&mut self, msg: &WsMessage) -> (Option<ReceiverEvent>, Option<WsMessage>) {
        if msg.msg_type != "action" {
            return (None, None);
        }
        let name_lower = msg.name.to_ascii_lowercase();
        match name_lower.as_str() {
            "versionnegotiation" => {
                let in_ver = msg
                    .payload
                    .as_ref()
                    .and_then(|v| v.get("version"))
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(1);
                self.version = self.version.min(in_ver);
                self.state = ReceiverState::WaitingSendRequest;
                let ack = msg.make_ack(Some(serde_json::json!({
                    "version": self.version,
                    "threadLimit": self.thread_limit,
                })));
                (
                    Some(ReceiverEvent::VersionNegotiated {
                        version: self.version,
                        thread_limit: self.thread_limit,
                    }),
                    Some(ack),
                )
            }
            "sendrequest" => {
                let Some(payload) = &msg.payload else {
                    self.state = ReceiverState::Failed;
                    return (
                        Some(ReceiverEvent::ProtocolError(
                            "sendRequest missing payload".to_owned(),
                        )),
                        Some(msg.make_ack(None)),
                    );
                };
                let Ok(req) = serde_json::from_value::<SendRequest>(payload.clone()) else {
                    self.state = ReceiverState::Failed;
                    return (
                        Some(ReceiverEvent::ProtocolError(
                            "invalid sendRequest payload".to_owned(),
                        )),
                        Some(msg.make_ack(None)),
                    );
                };
                self.send_request = Some(req.clone());
                self.state = ReceiverState::WaitingUserAccept;
                let event = if let Some(text) = req.cat_share_text.clone() {
                    ReceiverEvent::TextReceived {
                        text,
                        task_id: req.task_id,
                    }
                } else {
                    ReceiverEvent::SendRequestReceived { request: req }
                };
                (Some(event), Some(msg.make_ack(None)))
            }
            "status" => {
                let Some(payload) = &msg.payload else {
                    return (
                        Some(ReceiverEvent::ProtocolError(
                            "status missing payload".to_owned(),
                        )),
                        Some(msg.make_ack(None)),
                    );
                };
                let Ok(st) = serde_json::from_value::<TransferStatus>(payload.clone()) else {
                    return (
                        Some(ReceiverEvent::ProtocolError(
                            "invalid status payload".to_owned(),
                        )),
                        Some(msg.make_ack(None)),
                    );
                };
                if st.status_type == STATUS_USER_REFUSE {
                    self.state = ReceiverState::Failed;
                }
                (
                    Some(ReceiverEvent::StatusReceived(st)),
                    Some(msg.make_ack(None)),
                )
            }
            _ => (None, Some(msg.make_ack(None))),
        }
    }

    #[must_use]
    pub fn accept_transfer(&mut self) -> Option<String> {
        let req = self.send_request.as_ref()?;
        self.state = ReceiverState::Transferring;
        Some(format!(
            "https://{}:{}/download?taskId={}",
            self.server_host, self.server_port, req.task_id
        ))
    }

    #[must_use]
    pub fn reject_transfer(&mut self) -> WsMessage {
        let task_id = self
            .send_request
            .as_ref()
            .map_or_else(String::new, |r| r.task_id.clone());
        self.state = ReceiverState::Failed;
        make_status(
            self.alloc_msg_id(),
            &TransferStatus {
                task_id: task_id.clone(),
                id: task_id,
                status_type: STATUS_USER_REFUSE,
                reason: "user refuse".to_owned(),
            },
        )
    }

    #[must_use]
    pub fn send_ok(&mut self) -> WsMessage {
        let task_id = self
            .send_request
            .as_ref()
            .map_or_else(String::new, |r| r.task_id.clone());
        self.state = ReceiverState::Completed;
        // Match the compact form that OPPO/vivo receivers send and MIUI accepts:
        // `action:0:status?{"taskId":...,"type":1}`. The richer CatShare payload is merely
        // acked, leaving the sender waiting, so the later socket close becomes a 127 cancel.
        WsMessage {
            msg_type: "action".to_owned(),
            id: 0,
            name: "status".to_owned(),
            payload: Some(serde_json::json!({ "taskId": task_id, "type": STATUS_OK })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::FileSpec;
    use crate::sender::{SenderEvent, SenderProtocol, SenderState};

    #[test]
    fn sender_and_receiver_complete_handshake_and_refusal() {
        let files = vec![FileSpec {
            name: "photo.jpg".to_owned(),
            size: 1024,
            mime_type: "image/jpeg".to_owned(),
            text_content: None,
        }];
        let mut sender = SenderProtocol::new("WinPC", files);
        let mut receiver = ReceiverProtocol::new("192.168.137.1", 8443);

        let initial = sender.start_handshake();
        let (re, r_ack) = receiver.on_ws_message(&initial[0]);
        assert!(matches!(re, Some(ReceiverEvent::VersionNegotiated { .. })));

        let (se, s_next) = sender.on_ws_message(&r_ack.expect("ack"));
        assert!(matches!(se, Some(SenderEvent::VersionAcked { version: 1 })));

        let req_msg = s_next.expect("sendRequest");
        let (re2, r_ack2) = receiver.on_ws_message(&req_msg);
        assert!(matches!(
            re2,
            Some(ReceiverEvent::SendRequestReceived { .. })
        ));

        let (se2, _) = sender.on_ws_message(&r_ack2.expect("ack2"));
        assert!(matches!(se2, Some(SenderEvent::RequestSent { .. })));
        assert_eq!(sender.state, SenderState::WaitingDownload);

        let url = receiver.accept_transfer().expect("url");
        assert!(url.contains(&sender.task_id));

        let ok_msg = receiver.send_ok();
        assert_eq!(ok_msg.id, 0);
        assert_eq!(ok_msg.name, "status");
        assert_eq!(
            ok_msg.payload,
            Some(serde_json::json!({ "taskId": sender.task_id, "type": STATUS_OK }))
        );
        let (se3, ok_ack) = sender.on_ws_message(&ok_msg);
        assert!(matches!(se3, Some(SenderEvent::TransferCompleted { .. })));
        assert!(ok_ack.is_some());
        assert_eq!(sender.state, SenderState::Completed);

        // User-refuse check on a second sender
        let mut sender2 = SenderProtocol::new(
            "WinPC",
            vec![FileSpec {
                name: "a.bin".to_owned(),
                size: 10,
                mime_type: "application/octet-stream".to_owned(),
                text_content: None,
            }],
        );
        let reject = receiver.reject_transfer();
        let (se_rej, _) = sender2.on_ws_message(&reject);
        assert!(matches!(se_rej, Some(SenderEvent::TransferRejected { .. })));
        assert_eq!(sender2.state, SenderState::Rejected);
    }
}
