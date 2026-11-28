//! Generation-stamped observable agent state cell modeled on `openlogi_agent_core::observable`.

use tokio::sync::watch;
use zenshare_core::config::Config;
use zenshare_core::history::TransferRecord;
use zenshare_ipc::{
    ActiveTransfer, AgentSnapshot, AgentStatus, Generation, OBSERVE_HOLD, Observation,
    PROTOCOL_VERSION, PeerRecord, PendingSendIntent, RadioStatus, ScanHealth,
};

/// Single authoritative observable snapshot held by the agent and observed by all clients.
pub struct ObservableState {
    tx: watch::Sender<Observation>,
}

impl ObservableState {
    #[must_use]
    pub fn new(agent_version: String, config: Config, history: Vec<TransferRecord>) -> Self {
        let (tx, _) = watch::channel(Observation {
            generation: 1,
            snapshot: AgentSnapshot {
                status: AgentStatus {
                    protocol_version: PROTOCOL_VERSION,
                    agent_version,
                    scan: ScanHealth::Idle,
                    radio: RadioStatus::default(),
                    launch_at_login: config.launch_at_login,
                    show_in_tray: config.show_in_tray,
                },
                peers: Vec::new(),
                pending_intent: None,
                active_transfer: None,
                history,
                config,
            },
        });
        Self { tx }
    }

    #[must_use]
    pub fn snapshot(&self) -> AgentSnapshot {
        self.tx.borrow().snapshot.clone()
    }

    pub fn read<R>(&self, f: impl FnOnce(&AgentSnapshot) -> R) -> R {
        let state = self.tx.borrow();
        f(&state.snapshot)
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<Observation> {
        self.tx.subscribe()
    }

    /// Wait until snapshot generation differs from `since` or [`OBSERVE_HOLD`] elapses.
    pub async fn observe(&self, since: Generation) -> Observation {
        let mut rx = self.tx.subscribe();
        let changed = rx.wait_for(|state| state.generation != since);
        match tokio::time::timeout(OBSERVE_HOLD, changed).await {
            Ok(Ok(state)) => state.clone(),
            Ok(Err(_)) | Err(_) => self.tx.borrow().clone(),
        }
    }

    fn update(&self, mutate: impl FnOnce(&mut AgentSnapshot) -> bool) {
        self.tx.send_if_modified(|state| {
            if !mutate(&mut state.snapshot) {
                return false;
            }
            state.generation = state.generation.saturating_add(1);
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

    #[tokio::test(start_paused = true)]
    async fn unchanged_writes_do_not_bump_generation() {
        let obs = ObservableState::new("0.1.0-mock".to_owned(), Config::default(), Vec::new());
        let first = obs.observe(0).await;
        assert_eq!(first.generation, 1);

        obs.set_peers(Vec::new());
        assert_eq!(obs.subscribe().borrow().generation, 1);

        obs.set_scan_and_radio(ScanHealth::Scanning, RadioStatus::default());
        assert_eq!(obs.subscribe().borrow().generation, 2);
    }
}
