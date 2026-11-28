//! IPC contract, local-socket transport, and client handshake policy.

pub mod client;
pub mod ipc;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
pub mod transport;

pub use ipc::*;
