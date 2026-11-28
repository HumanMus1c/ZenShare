//! Protocol constants aligned with CatShare / ZenShare and mtapy.

use uuid::{Uuid, uuid};

/// Primary BLE advertisement service UUID (`00003331-0000-1000-8000-008123456789`).
pub const ADV_SERVICE_UUID: Uuid = uuid!("00003331-0000-1000-8000-008123456789");

/// Alternate standard Bluetooth base UUID (`00003331-0000-1000-8000-00805f9b34fb`) observed on some OEMs.
pub const ADV_SERVICE_UUID_ALT: Uuid = uuid!("00003331-0000-1000-8000-00805f9b34fb");

/// Primary GATT service UUID (`00009955-0000-1000-8000-00805f9b34fb`).
pub const GATT_SERVICE_UUID: Uuid = uuid!("00009955-0000-1000-8000-00805f9b34fb");

/// GATT characteristic UUID for reading peer [`DeviceInfo`](crate::models::DeviceInfo).
pub const CHAR_STATUS_UUID: Uuid = uuid!("00009954-0000-1000-8000-00805f9b34fb");

/// GATT characteristic UUID for writing encrypted [`P2pInfo`](crate::models::P2pInfo).
pub const CHAR_P2P_UUID: Uuid = uuid!("00009953-0000-1000-8000-00805f9b34fb");

/// 16-bit Service Data UUID carrying scan response device name + sender ID (`0xFFFF`).
pub const SCAN_RESPONSE_SERVICE_DATA_UUID16: u16 = 0xFFFF;

/// Fixed 16-byte AES-256-CTR IV used by MTA (`"0102030405060708"`).
pub const AES_IV: [u8; 16] = *b"0102030405060708";

/// AD Type for 16-bit Service Data in BLE advertisement sections.
pub const AD_TYPE_SERVICE_DATA_16: u8 = 0x16;

/// MTA WebSocket protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// WebSocket status types.
pub const STATUS_OK: i32 = 1;
pub const STATUS_ERROR: i32 = 2;
pub const STATUS_USER_REFUSE: i32 = 3;

/// Default CatShare compatibility version advertised in P2P/DeviceInfo payloads.
pub const CATSHARE_COMPAT_VERSION: i32 = 1;
