//! Single source of truth for connecting to the agent, checking protocol skew, and observing state.

use std::cmp::Ordering;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use tarpc::client::{self, RpcError};
use tarpc::context::{self, Context};

use crate::{
    AgentClient, AgentStatus, ClientKind, Generation, OBSERVE_HOLD, Observation, PROTOCOL_VERSION,
    transport,
};

/// Total budget for reaching the pipe/socket and finishing the handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Extra grace beyond [`OBSERVE_HOLD`] for tarpc's request deadline.
const OBSERVE_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("could not reach the agent IPC endpoint: {0}")]
    Endpoint(#[from] std::io::Error),
    #[error("agent did not complete IPC handshake: {0}")]
    Handshake(#[from] RpcError),
    #[error(transparent)]
    Skew(#[from] ProtocolSkew),
    #[error("agent IPC handshake timed out after {}s", HANDSHAKE_TIMEOUT.as_secs())]
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolSkew {
    #[error("agent speaks protocol v{agent}, older than client v{PROTOCOL_VERSION}")]
    AgentOlder { agent: u32 },
    #[error("agent speaks protocol v{agent}, newer than client v{PROTOCOL_VERSION}")]
    AgentNewer { agent: u32 },
}

impl ProtocolSkew {
    pub fn check(agent: u32) -> Result<(), Self> {
        match agent.cmp(&PROTOCOL_VERSION) {
            Ordering::Less => Err(Self::AgentOlder { agent }),
            Ordering::Greater => Err(Self::AgentNewer { agent }),
            Ordering::Equal => Ok(()),
        }
    }
}

/// Connect, verify protocol version, and declare `kind` within [`HANDSHAKE_TIMEOUT`].
pub async fn connect_as(kind: ClientKind) -> Result<AgentClient, ConnectError> {
    connect_with(open(), kind).await
}

/// Probe the running agent's protocol version without declaring a client.
pub async fn probe_version() -> Result<u32, ConnectError> {
    probe_with(open()).await
}

/// Probe the running agent's status without declaring a client.
pub async fn probe_status() -> Result<AgentStatus, ConnectError> {
    probe_status_with(open()).await
}

/// Ask a running agent to shut down cleanly.
pub async fn request_shutdown() -> Result<(), ConnectError> {
    request_shutdown_with(open()).await
}

async fn open() -> Result<AgentClient, ConnectError> {
    let stream = transport::connect().await?;
    Ok(AgentClient::new(client::Config::default(), transport::wrap(stream)).spawn())
}

async fn within_timeout<T>(
    seq: impl Future<Output = Result<T, ConnectError>>,
) -> Result<T, ConnectError> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, seq)
        .await
        .unwrap_or(Err(ConnectError::Timeout))
}

async fn check_version(client: &AgentClient) -> Result<(), ConnectError> {
    let version = client.protocol_version(context::current()).await?;
    ProtocolSkew::check(version)?;
    Ok(())
}

pub(crate) async fn connect_with(
    open: impl Future<Output = Result<AgentClient, ConnectError>>,
    kind: ClientKind,
) -> Result<AgentClient, ConnectError> {
    within_timeout(async {
        let client = open.await?;
        check_version(&client).await?;
        client.declare_client(context::current(), kind).await?;
        Ok(client)
    })
    .await
}

async fn probe_with(
    open: impl Future<Output = Result<AgentClient, ConnectError>>,
) -> Result<u32, ConnectError> {
    within_timeout(async {
        let client = open.await?;
        Ok(client.protocol_version(context::current()).await?)
    })
    .await
}

async fn probe_status_with(
    open: impl Future<Output = Result<AgentClient, ConnectError>>,
) -> Result<AgentStatus, ConnectError> {
    within_timeout(async {
        let client = open.await?;
        check_version(&client).await?;
        Ok(client.status(context::current()).await?)
    })
    .await
}

async fn request_shutdown_with(
    open: impl Future<Output = Result<AgentClient, ConnectError>>,
) -> Result<(), ConnectError> {
    within_timeout(async {
        let client = open.await?;
        check_version(&client).await?;
        client.request_shutdown(context::current()).await?;
        Ok(())
    })
    .await
}

#[must_use]
fn observe_context() -> Context {
    let mut ctx = context::current();
    ctx.deadline = Instant::now() + OBSERVE_HOLD + OBSERVE_GRACE;
    ctx
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ledger {
    seen: Generation,
}

impl Ledger {
    #[must_use]
    pub const fn new() -> Self {
        Self { seen: 0 }
    }

    #[must_use]
    pub const fn seen(self) -> Generation {
        self.seen
    }

    pub fn accept(&mut self, obs: Observation) -> Option<Observation> {
        if obs.generation <= self.seen {
            return None;
        }
        self.seen = obs.generation;
        Some(obs)
    }
}

type InFlight = Pin<Box<dyn Future<Output = Result<Observation, RpcError>> + Send>>;

/// Stateful connection-scoped observer keeping one `observe` request in flight.
pub struct Observer {
    client: AgentClient,
    ledger: Ledger,
    in_flight: InFlight,
}

impl Observer {
    #[must_use]
    pub fn state(client: AgentClient) -> Self {
        let ledger = Ledger::new();
        let in_flight = arm_observe(&client, ledger.seen());
        Self {
            client,
            ledger,
            in_flight,
        }
    }

    #[must_use]
    pub fn client(&self) -> &AgentClient {
        &self.client
    }

    /// Wait for the next observation (`Ok(Some)` on change, `Ok(None)` on heartbeat/stale).
    pub async fn next(&mut self) -> Result<Option<Observation>, RpcError> {
        let answer = (&mut self.in_flight).await;
        let fresh = answer.map(|obs| self.ledger.accept(obs));
        self.in_flight = arm_observe(&self.client, self.ledger.seen());
        fresh
    }
}

fn arm_observe(client: &AgentClient, since: Generation) -> InFlight {
    let client = client.clone();
    Box::pin(async move { client.observe(observe_context(), since).await })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::in_memory_agent;
    use crate::{AgentRequest, AgentResponse};

    #[tokio::test]
    async fn matching_agent_declares_client_while_skewed_refuses() {
        let declared = Arc::new(Mutex::new(Vec::new()));
        let seen = declared.clone();
        let ok_client = in_memory_agent(
            move |req| {
                let seen = seen.clone();
                Box::pin(async move {
                    match req {
                        AgentRequest::ProtocolVersion {} => {
                            Ok(AgentResponse::ProtocolVersion(PROTOCOL_VERSION))
                        }
                        AgentRequest::DeclareClient { kind } => {
                            seen.lock().expect("lock").push(kind);
                            Ok(AgentResponse::DeclareClient(()))
                        }
                        other => panic!("unexpected: {other:?}"),
                    }
                })
            },
            std::future::pending(),
        );
        connect_with(std::future::ready(Ok(ok_client)), ClientKind::Gui)
            .await
            .expect("matching version connects");
        assert_eq!(*declared.lock().expect("lock"), [ClientKind::Gui]);

        let skewed_client = in_memory_agent(
            |req| {
                Box::pin(async move {
                    match req {
                        AgentRequest::ProtocolVersion {} => {
                            Ok(AgentResponse::ProtocolVersion(PROTOCOL_VERSION + 1))
                        }
                        other => panic!("unexpected after skew: {other:?}"),
                    }
                })
            },
            std::future::pending(),
        );
        let err = connect_with(std::future::ready(Ok(skewed_client)), ClientKind::Cli)
            .await
            .expect_err("skew rejected");
        assert!(matches!(
            err,
            ConnectError::Skew(ProtocolSkew::AgentNewer { .. })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_endpoint_times_out() {
        let silent = in_memory_agent(|_| Box::pin(std::future::pending()), std::future::pending());
        let err = connect_with(std::future::ready(Ok(silent)), ClientKind::Gui)
            .await
            .expect_err("timeout expected");
        assert!(matches!(err, ConnectError::Timeout));
    }
}
