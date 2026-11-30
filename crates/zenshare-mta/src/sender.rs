//! Sans-IO sender WebSocket state machine.

use crate::constants::{PROTOCOL_VERSION, STATUS_OK, STATUS_USER_REFUSE};
use crate::models::{FileSpec, SendRequest, TransferStatus, generate_sender_id, generate_task_id};
use crate::ws::{WsMessage, make_send_request, make_version_negotiation};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderState {
    Initial,
    SentVersion,
    SentRequest,
    WaitingDownload,
    Transferring,
    Completed,
    Rejected,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SenderEvent {
    VersionAcked { version: u32 },
    RequestSent { task_id: String },
    TransferStarted { task_id: String },
    TransferCompleted { task_id: String },
    TransferRejected { reason: String },
    TransferStatusOther { status_type: i32, reason: String },
    ProtocolError(String),
}

/// Pure Sans-IO MTA sender state machine driving `/websocket`.
#[derive(Debug, Clone)]
pub struct SenderProtocol {
    pub device_name: String,
    pub sender_id: String,
    pub task_id: String,
    pub state: SenderState,
    pub version: u32,
    files: Vec<FileSpec>,
    next_msg_id: u32,
}

impl SenderProtocol {
    #[must_use]
    pub fn new(device_name: impl Into<String>, files: Vec<FileSpec>) -> Self {
        Self::with_sender_id(device_name, generate_sender_id(), files)
    }

    #[must_use]
    pub fn with_sender_id(
        device_name: impl Into<String>,
        sender_id: impl Into<String>,
        files: Vec<FileSpec>,
    ) -> Self {
        Self {
            device_name: device_name.into(),
            sender_id: sender_id.into(),
            task_id: generate_task_id(),
            state: SenderState::Initial,
            version: PROTOCOL_VERSION,
            files,
            next_msg_id: 0,
        }
    }

    fn alloc_msg_id(&mut self) -> u32 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        id
    }

    #[must_use]
    pub fn start_handshake(&mut self) -> Vec<WsMessage> {
        self.state = SenderState::SentVersion;
        let id = self.alloc_msg_id();
        vec![make_version_negotiation(id, self.version)]
    }

    fn build_send_request(&self) -> SendRequest {
        let total_size: u64 = self.files.iter().map(|f| f.size).sum();
        let file_count = self.files.len();
        let mime_type = if file_count == 1 {
            self.files[0].mime_type.clone()
        } else {
            let first = self
                .files
                .first()
                .map_or("application/octet-stream", |f| f.mime_type.as_str());
            if self.files.iter().all(|f| f.mime_type == first) {
                first.to_owned()
            } else {
                "*/*".to_owned()
            }
        };
        let cat_share_text = if file_count == 1 {
            self.files[0].text_content.clone()
        } else {
            None
        };
        let file_name = self
            .files
            .first()
            .map_or_else(String::new, |f| f.name.clone());

        SendRequest {
            task_id: self.task_id.clone(),
            id: self.task_id.clone(),
            sender_id: self.sender_id.clone(),
            sender_name: self.device_name.clone(),
            file_name,
            mime_type,
            file_count,
            total_size,
            thumbnail: None,
            cat_share_text,
        }
    }

    /// Feed an incoming WebSocket message and return `(Option<SenderEvent>, Option<WsMessage>)`.
    pub fn on_ws_message(&mut self, msg: &WsMessage) -> (Option<SenderEvent>, Option<WsMessage>) {
        let name_lower = msg.name.to_ascii_lowercase();
        match msg.msg_type.as_str() {
            "ack" => match name_lower.as_str() {
                "versionnegotiation" => {
                    let acked_ver = msg
                        .payload
                        .as_ref()
                        .and_then(|v| v.get("version"))
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(1);
                    self.version = self.version.min(acked_ver);
                    let req = self.build_send_request();
                    let req_msg = make_send_request(self.alloc_msg_id(), &req);
                    self.state = SenderState::SentRequest;
                    (
                        Some(SenderEvent::VersionAcked {
                            version: self.version,
                        }),
                        Some(req_msg),
                    )
                }
                "sendrequest" => {
                    self.state = SenderState::WaitingDownload;
                    (
                        Some(SenderEvent::RequestSent {
                            task_id: self.task_id.clone(),
                        }),
                        None,
                    )
                }
                _ => (None, None),
            },
            "action" => {
                if name_lower == "status" {
                    let Some(payload) = &msg.payload else {
                        self.state = SenderState::Failed;
                        return (
                            Some(SenderEvent::ProtocolError(
                                "status has no payload".to_owned(),
                            )),
                            Some(msg.make_ack(None)),
                        );
                    };
                    let Ok(status) = serde_json::from_value::<TransferStatus>(payload.clone())
                    else {
                        self.state = SenderState::Failed;
                        return (
                            Some(SenderEvent::ProtocolError(
                                "invalid status payload".to_owned(),
                            )),
                            Some(msg.make_ack(None)),
                        );
                    };
                    let event = if status.status_type == STATUS_USER_REFUSE {
                        self.state = SenderState::Rejected;
                        SenderEvent::TransferRejected {
                            reason: status.reason.clone(),
                        }
                    } else if status.status_type == STATUS_OK {
                        self.state = SenderState::Completed;
                        SenderEvent::TransferCompleted {
                            task_id: self.task_id.clone(),
                        }
                    } else {
                        self.state = SenderState::Failed;
                        SenderEvent::TransferStatusOther {
                            status_type: status.status_type,
                            reason: status.reason.clone(),
                        }
                    };
                    return (Some(event), Some(msg.make_ack(None)));
                }
                (None, Some(msg.make_ack(None)))
            }
            _ => (None, None),
        }
    }

    pub fn on_download_started(&mut self) -> SenderEvent {
        self.state = SenderState::Transferring;
        SenderEvent::TransferStarted {
            task_id: self.task_id.clone(),
        }
    }

    #[must_use]
    pub fn check_task_id(&self, task_id: &str) -> bool {
        self.task_id == task_id
    }
}
