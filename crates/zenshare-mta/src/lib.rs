//! Pure Sans-IO Mutual Transfer Alliance (MTA) protocol implementation and shared domain types.

pub mod archive;
pub mod ble;
pub mod brand;
pub mod constants;
pub mod crypto;
pub mod models;
pub mod nearby_share;
pub mod oppo_oshare;
pub mod receiver;
pub mod sender;
pub mod types;
pub mod ws;
pub mod xiaomi_mishare;

pub use brand::OemBrand;
pub use types::{
    PeerPresence, ProtocolKind, RadioStatus, ReceiveHealth, ScanHealth, TransferPhase,
};
