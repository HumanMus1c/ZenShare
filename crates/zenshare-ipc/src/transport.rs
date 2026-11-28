//! Cross-platform local-socket transport (Windows named pipe / Unix domain socket).

use std::io;

use interprocess::local_socket::ListenerOptions;
use interprocess::local_socket::tokio::prelude::*;
use interprocess::local_socket::tokio::{Listener, Stream};
use serde::{Serialize, de::DeserializeOwned};
use tarpc::serde_transport::Transport;
use tarpc::tokio_serde::formats::Bincode;

/// Resolve the agent's local IPC endpoint name.
pub fn endpoint_name() -> io::Result<interprocess::local_socket::Name<'static>> {
    #[cfg(unix)]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName as _};
        let path = zenshare_core::paths::runtime_dir()
            .map_err(|e| io::Error::other(e.to_string()))?
            .join("agent.sock");
        path.to_fs_name::<GenericFilePath>()
    }
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericNamespaced, ToNsName as _};
        if let Ok(custom) = std::env::var("ZENSHARE_IPC_PIPE")
            && !custom.trim().is_empty()
        {
            return custom.to_ns_name::<GenericNamespaced>();
        }
        "zenshare-agent.sock".to_ns_name::<GenericNamespaced>()
    }
}

/// Bind the agent's IPC listener.
pub fn bind() -> io::Result<Listener> {
    #[cfg(unix)]
    if let Ok(dir) = zenshare_core::paths::runtime_dir() {
        std::fs::create_dir_all(dir)?;
    }
    ListenerOptions::new()
        .name(endpoint_name()?)
        .try_overwrite(true)
        .create_tokio()
}

/// Connect a client stream to the agent's IPC endpoint.
pub async fn connect() -> io::Result<Stream> {
    Stream::connect(endpoint_name()?).await
}

/// Wrap a connected local-socket stream in a bincode-framed tarpc transport.
#[must_use]
pub fn wrap<Item, SinkItem>(
    stream: Stream,
) -> Transport<Stream, Item, SinkItem, Bincode<Item, SinkItem>>
where
    Item: DeserializeOwned,
    SinkItem: Serialize,
{
    Transport::from((stream, Bincode::default()))
}
