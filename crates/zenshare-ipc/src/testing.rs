//! In-memory tarpc test harness modeled on `openlogi_ipc::testing`.

use std::future::Future;

use futures::StreamExt as _;
use tarpc::ServerError;
use tarpc::client;
use tarpc::context::Context;
use tarpc::server::{BaseChannel, Channel as _};

use crate::{AgentClient, AgentRequest, AgentResponse};

/// Spawn an in-memory tarpc [`AgentClient`] wired to an arbitrary request handler.
pub fn in_memory_agent<F, Fut>(
    handler: F,
    _keepalive: impl Future<Output = ()> + Send + 'static,
) -> AgentClient
where
    F: Fn(AgentRequest) -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = Result<AgentResponse, ServerError>> + Send + 'static,
{
    let (client_transport, server_transport) = tarpc::transport::channel::unbounded();
    let server = BaseChannel::with_defaults(server_transport);
    let serve = tarpc::server::serve(move |_ctx: Context, req: AgentRequest| {
        let h = handler.clone();
        async move { h(req).await }
    });
    tokio::spawn(async move {
        server
            .execute(serve)
            .for_each(|resp| async move {
                tokio::spawn(resp);
            })
            .await;
    });
    AgentClient::new(client::Config::default(), client_transport).spawn()
}
