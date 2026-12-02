//! Generation-stamped observable application state cell shared across UI, tray, and orchestrator.

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::watch;
use zenshare_mta::{RadioStatus, ReceiveHealth, ScanHealth};

use crate::config::Config;
use crate::history::TransferRecord;
use crate::model::{
    ActiveTransfer, AppSnapshot, AppStatus, IncomingTransferPrompt, PeerRecord, PendingSendIntent,
};

/// Single authoritative observable snapshot held in-process and watched by UI & tray.
pub struct ObservableState {
    tx: watch::Sender<AppSnapshot>,
    generation: AtomicU64,
}

impl ObservableState {
    #[must_use]
    pub fn new(app_version: String, config: Config, history: Vec<TransferRecord>) -> Self {
        let (tx, _) = watch::channel(AppSnapshot {
            status: AppStatus {
                app_version,
                scan: ScanHealth::Idle,
                receive: ReceiveHealth::Idle,
                radio: RadioStatus::default(),
                launch_at_login: config.launch_at_login,
                show_in_tray: config.show_in_tray,
            },
            peers: Vec::new(),
            pending_intent: None,
            incoming_prompt: None,
            active_transfer: None,
            history,
            config,
        });
        Self {
            tx,
            generation: AtomicU64::new(1),
        }
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn snapshot(&self) -> AppSnapshot {
        self.tx.borrow().clone()
    }

    pub fn read<R>(&self, f: impl FnOnce(&AppSnapshot) -> R) -> R {
        let state = self.tx.borrow();
        f(&state)
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<AppSnapshot> {
        self.tx.subscribe()
    }

    fn update(&self, mutate: impl FnOnce(&mut AppSnapshot) -> bool) {
        self.tx.send_if_modified(|snap| {
            if !mutate(snap) {
                return false;
            }
            self.generation.fetch_add(1, Ordering::AcqRel);
            true
        });
    }

    pub fn set_scan_and_radio(&self, scan: ScanHealth, radio: RadioStatus) {
        self.update(|snap| {
            if snap.status.scan == scan && snap.status.radio == radio {
                return false;
            }
            snap.status.scan = scan;
            snap.status.radio = radio;
            true
        });
    }

    pub fn set_receive_health(&self, receive: ReceiveHealth) {
        self.update(|snap| {
            if snap.status.receive == receive {
                return false;
            }
            snap.status.receive = receive;
            true
        });
    }

    pub fn set_incoming_prompt(&self, prompt: Option<IncomingTransferPrompt>) {
        self.update(|snap| {
            if snap.incoming_prompt == prompt {
                return false;
            }
            snap.incoming_prompt = prompt;
            true
        });
    }

    pub fn set_peers(&self, peers: Vec<PeerRecord>) {
        self.update(|snap| {
            if snap.peers == peers {
                return false;
            }
            snap.peers = peers;
            true
        });
    }

    pub fn set_pending_intent(&self, intent: Option<PendingSendIntent>) {
        self.update(|snap| {
            if snap.pending_intent == intent {
                return false;
            }
            snap.pending_intent = intent;
            true
        });
    }

    pub fn set_active_transfer(&self, transfer: Option<ActiveTransfer>) {
        self.update(|snap| {
            if snap.active_transfer == transfer {
                return false;
            }
            snap.active_transfer = transfer;
            true
        });
    }

    pub fn set_history(&self, history: Vec<TransferRecord>) {
        self.update(|snap| {
            if snap.history == history {
                return false;
            }
            snap.history = history;
            true
        });
    }

    pub fn set_config(&self, config: Config) {
        self.update(|snap| {
            if snap.config == config
                && snap.status.launch_at_login == config.launch_at_login
                && snap.status.show_in_tray == config.show_in_tray
            {
                return false;
            }
            snap.status.launch_at_login = config.launch_at_login;
            snap.status.show_in_tray = config.show_in_tray;
            snap.config = config;
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_writes_do_not_bump_generation() {
        let obs = ObservableState::new("0.1.0-mock".to_owned(), Config::default(), Vec::new());
        assert_eq!(obs.generation(), 1);

        obs.set_peers(Vec::new());
        assert_eq!(obs.generation(), 1);

        obs.set_scan_and_radio(ScanHealth::Scanning, RadioStatus::default());
        assert_eq!(obs.generation(), 2);
    }
}
