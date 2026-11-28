//! tarpc IPC server backing `zenshare_ipc::Agent`.

use std::path::PathBuf;
use std::sync::Arc;

use futures::StreamExt as _;
use interprocess::local_socket::traits::tokio::Listener as _;
use tarpc::context::Context;
use tarpc::server::{BaseChannel, Channel as _};
use tokio::sync::mpsc;
use tracing::{info, warn};
use zenshare_agent_core::intent_batcher::IntentBatcher;
use zenshare_agent_core::observable::ObservableState;
use zenshare_agent_core::orchestrator::Orchestrator;
use zenshare_ipc::{
    Agent, AgentStatus, ClientKind, ConfigCommandError, Generation, Observation, PROTOCOL_VERSION,
    TransferCommandError, transport,
};

use crate::ShutdownReason;

#[derive(Clone)]
pub struct AgentServer {
    orchestrator: Orchestrator,
    observable: Arc<ObservableState>,
    batcher: IntentBatcher,
    shutdown_tx: mpsc::UnboundedSender<ShutdownReason>,
    demo: bool,
}

pub async fn serve(
    orchestrator: Orchestrator,
    observable: Arc<ObservableState>,
    batcher: IntentBatcher,
    shutdown_tx: mpsc::UnboundedSender<ShutdownReason>,
    demo: bool,
) {
    let listener = match transport::bind() {
        Ok(l) => l,
        Err(err) => {
            warn!(error = %err, "Failed binding agent IPC socket/pipe");
            return;
        }
    };
    info!("Agent IPC server listening");

    let server = AgentServer {
        orchestrator,
        observable,
        batcher,
        shutdown_tx,
        demo,
    };

    loop {
        match listener.accept().await {
            Ok(stream) => {
                let channel = BaseChannel::with_defaults(transport::wrap(stream));
                let handler = server.clone();
                tokio::spawn(async move {
                    channel
                        .execute(handler.serve())
                        .for_each(|resp| async move {
                            tokio::spawn(resp);
                        })
                        .await;
                });
            }
            Err(err) => {
                warn!(error = %err, "IPC accept error");
            }
        }
    }
}

impl Agent for AgentServer {
    fn protocol_version(self, _: Context) -> impl std::future::Future<Output = u32> {
        std::future::ready(PROTOCOL_VERSION)
    }

    async fn declare_client(self, _: Context, kind: ClientKind) {
        info!(?kind, "IPC client connected");
    }

    fn status(self, _: Context) -> impl std::future::Future<Output = AgentStatus> {
        std::future::ready(self.observable.read(|snap| snap.status.clone()))
    }

    async fn request_shutdown(self, _: Context) {
        let _ = self.shutdown_tx.send(ShutdownReason::Quit);
    }

    async fn observe(self, _: Context, since: Generation) -> Observation {
        self.observable.observe(since).await
    }

    async fn set_scanning(self, _: Context, enabled: bool) {
        self.orchestrator.set_scanning(enabled).await;
    }

    async fn enqueue_send_intent(self, _: Context, paths: Vec<PathBuf>) -> u64 {
        self.batcher.enqueue(paths).await
    }

    async fn clear_send_intent(self, _: Context) {
        self.observable.set_pending_intent(None);
    }

    async fn send_files(
        self,
        _: Context,
        peer_key: String,
        paths: Vec<PathBuf>,
    ) -> Result<u64, TransferCommandError> {
        self.orchestrator.send_files(peer_key, paths).await
    }

    async fn cancel_transfer(
        self,
        _: Context,
        transfer_id: u64,
    ) -> Result<(), TransferCommandError> {
        self.orchestrator.cancel_transfer(transfer_id).await
    }

    async fn update_remembered_device(
        self,
        _: Context,
        peer_key: String,
        alias: Option<String>,
        pinned: bool,
    ) -> Result<(), ConfigCommandError> {
        self.orchestrator
            .update_remembered_device(peer_key, alias, pinned)
            .await
    }

    async fn forget_device(self, _: Context, peer_key: String) -> Result<(), ConfigCommandError> {
        self.orchestrator.forget_device(peer_key).await
    }

    async fn reload_config(self, _: Context) -> Result<(), ConfigCommandError> {
        let cfg = self.orchestrator.reload_config().await?;
        zenshare_ui::set_locale(cfg.language.as_deref());
        #[cfg(target_os = "windows")]
        if !self.demo {
            crate::autostart_windows::reconcile(cfg.launch_at_login);
        }
        #[cfg(not(target_os = "windows"))]
        let _ = self.demo;
        Ok(())
    }
}
