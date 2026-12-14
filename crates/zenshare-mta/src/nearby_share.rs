//! Pure Sans-IO Google Nearby Share / Quick Share protocol primitives:
//! mDNS service name & TXT `n=` endpoint-info codecs, UKEY2 ECDH-P256 + SHA-512 key
//! exchange, AES-256-CBC + HMAC-SHA256 `SecureMessage` framing, and protobuf wire types.

use std::path::Path;

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut as _, BlockEncryptMut as _, KeyIvInit as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::rand_core::OsRng;
use p256::elliptic_curve::sec1::{FromEncodedPoint as _, ToEncodedPoint as _};
pub use p256::{EncodedPoint, PublicKey, SecretKey};
use prost::Message as _;
use sha2::{Digest as _, Sha256, Sha512};
use thiserror::Error;

/// DNS-SD service type advertised and browsed by Google Nearby Share / Quick Share over Wi-Fi LAN.
pub const NEARBY_MDNS_SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";
/// Google Fast Initiation BLE 16-bit Service UUID used to wake nearby Quick Share receivers.
pub const NEARBY_FAST_INIT_UUID16: u16 = 0xFE2C;
/// Secondary Nearby Connections / Quick Share BLE advertisement 16-bit Service UUID (`0xFEF3`).
pub const NEARBY_BLE_ADV_UUID16: u16 = 0xFEF3;
/// Minimal Fast Initiation V1 Notify payload: Model ID (`0xFC128E`) + Notify header (`0x00`) + TX power (`0x42`).
pub const NEARBY_FAST_INIT_NOTIFY_V1: [u8; 5] = [0xFC, 0x12, 0x8E, 0x00, 0x42];
/// Maximum serialized length of a single length-prefixed Nearby Connections frame (5 MiB).
pub const MAX_FRAME_LEN: usize = 5 * 1024 * 1024;
/// File payload chunk size matching official Quick Share (`512 KiB`).
pub const FILE_CHUNK_BYTES: usize = 512 * 1024;
/// Next-protocol identifier negotiated inside `Ukey2ClientInit`.
pub const UKEY2_NEXT_PROTOCOL: &str = "AES_256_CBC-HMAC_SHA256";

const UKEY2_NEXT_SALT_HEX: &str =
    "82AA55A0D397F88346CA1CEE8D3909B95F13FA7DEB1D4AB38376B8256DA85510";
const D2D_KEY_SALT_HEX: &str = "BF9D2A53C63616D75DB0A7165B91C1EF73E537F2427405FA23610A4BE657642E";
const AES_256_KEY_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// Errors surfaced by the Sans-IO Nearby Share / Quick Share codec and UKEY2 state machine.
#[derive(Debug, Error)]
pub enum NearbyProtoError {
    #[error("invalid Nearby Share frame: {0}")]
    InvalidFrame(String),
    #[error("protobuf decode failed: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("UKEY2 handshake failed: {0}")]
    Ukey2(String),
    #[error("encryption or HMAC failed: {0}")]
    Crypto(String),
}

/// Device form-factor advertised in Nearby Share mDNS TXT and `ConnectionRequestFrame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NearbyDeviceType {
    #[default]
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Laptop = 3,
}

impl NearbyDeviceType {
    #[must_use]
    pub const fn from_raw(value: u8) -> Self {
        match value {
            1 => Self::Phone,
            2 => Self::Tablet,
            3 => Self::Laptop,
            _ => Self::Unknown,
        }
    }
}

/// Encode the 10-byte Nearby Share mDNS instance name for a 4-byte `endpoint_id`.
#[must_use]
pub fn encode_mdns_service_name(endpoint_id: [u8; 4]) -> String {
    let mut raw = [0u8; 10];
    raw[0] = 0x23;
    raw[1..5].copy_from_slice(&endpoint_id);
    raw[5..8].copy_from_slice(&[0xFC, 0x9F, 0x5E]);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Decode a 4-byte `endpoint_id` from a Nearby Share mDNS instance or fullname.
#[must_use]
pub fn decode_mdns_endpoint_id(instance_or_fullname: &str) -> Option<[u8; 4]> {
    let label = instance_or_fullname
        .split('.')
        .next()
        .unwrap_or(instance_or_fullname);
    let raw = URL_SAFE_NO_PAD.decode(label).ok()?;
    if raw.len() != 10 || raw[0] != 0x23 || raw[5..8] != [0xFC, 0x9F, 0x5E] {
        return None;
    }
    raw[1..5].try_into().ok()
}

/// Encode binary `EndpointInfo` (`version/visibility/device_type` + 16 random bytes + len + UTF-8 name).
#[must_use]
pub fn encode_endpoint_info(
    device_type: NearbyDeviceType,
    device_name: &str,
    random16: [u8; 16],
) -> Vec<u8> {
    let truncated = truncate_utf8_bytes(device_name.trim(), u8::MAX as usize);
    let name_bytes = truncated.as_bytes();
    let mut out = Vec::with_capacity(1 + 16 + 1 + name_bytes.len());
    out.push(((device_type as u8) & 0x07) << 1);
    out.extend_from_slice(&random16);
    out.push(u8::try_from(name_bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(name_bytes);
    out
}

/// Encode the URL-safe base64 `n=` TXT record advertised over `_FC9F5ED42C8A._tcp.local.`.
#[must_use]
pub fn encode_mdns_txt_n(
    device_type: NearbyDeviceType,
    device_name: &str,
    random16: [u8; 16],
) -> String {
    URL_SAFE_NO_PAD.encode(encode_endpoint_info(device_type, device_name, random16))
}

/// Decode binary `EndpointInfo` carried in `ConnectionRequestFrame.endpoint_info` or mDNS `n=`.
pub fn decode_endpoint_info(bytes: &[u8]) -> Result<(NearbyDeviceType, String), NearbyProtoError> {
    if bytes.len() < 18 {
        return Err(NearbyProtoError::InvalidFrame(
            "endpoint_info shorter than 18 bytes".to_owned(),
        ));
    }
    let device_type = NearbyDeviceType::from_raw((bytes[0] >> 1) & 0x07);
    let name_len = usize::from(bytes[17]);
    if bytes.len() < 18 + name_len {
        return Err(NearbyProtoError::InvalidFrame(
            "endpoint_info truncated before end of device name".to_owned(),
        ));
    }
    let name = std::str::from_utf8(&bytes[18..18 + name_len])
        .map_err(|e| NearbyProtoError::InvalidFrame(format!("device name is not UTF-8: {e}")))?;
    Ok((device_type, name.to_owned()))
}

/// Decode the URL-safe base64 `n=` TXT record from Nearby Share mDNS discovery.
pub fn decode_mdns_txt_n(encoded: &str) -> Result<(NearbyDeviceType, String), NearbyProtoError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.trim())
        .map_err(|e| NearbyProtoError::InvalidFrame(format!("invalid base64 n= TXT: {e}")))?;
    decode_endpoint_info(&decoded)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Hand-derived `prost` wire structures matching Google Nearby Share proto2 definitions.
pub mod proto {
    pub mod ukey {
        pub const TYPE_ALERT: i32 = 1;
        pub const TYPE_CLIENT_INIT: i32 = 2;
        pub const TYPE_SERVER_INIT: i32 = 3;
        pub const TYPE_CLIENT_FINISH: i32 = 4;
        pub const CIPHER_P256_SHA512: i32 = 100;

        pub const ALERT_BAD_MESSAGE_TYPE: i32 = 2;
        pub const ALERT_BAD_MESSAGE_DATA: i32 = 4;
        pub const ALERT_BAD_VERSION: i32 = 100;
        pub const ALERT_BAD_RANDOM: i32 = 101;
        pub const ALERT_BAD_HANDSHAKE_CIPHER: i32 = 102;
        pub const ALERT_BAD_NEXT_PROTOCOL: i32 = 103;

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct Ukey2Message {
            #[prost(int32, optional, tag = "1")]
            pub message_type: Option<i32>,
            #[prost(bytes = "vec", optional, tag = "2")]
            pub message_data: Option<Vec<u8>>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct Ukey2Alert {
            #[prost(int32, optional, tag = "1")]
            pub r#type: Option<i32>,
            #[prost(string, optional, tag = "2")]
            pub error_message: Option<String>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct CipherCommitment {
            #[prost(int32, optional, tag = "1")]
            pub handshake_cipher: Option<i32>,
            #[prost(bytes = "vec", optional, tag = "2")]
            pub commitment: Option<Vec<u8>>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct Ukey2ClientInit {
            #[prost(int32, optional, tag = "1")]
            pub version: Option<i32>,
            #[prost(bytes = "vec", optional, tag = "2")]
            pub random: Option<Vec<u8>>,
            #[prost(message, repeated, tag = "3")]
            pub cipher_commitments: Vec<CipherCommitment>,
            #[prost(string, optional, tag = "4")]
            pub next_protocol: Option<String>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct Ukey2ServerInit {
            #[prost(int32, optional, tag = "1")]
            pub version: Option<i32>,
            #[prost(bytes = "vec", optional, tag = "2")]
            pub random: Option<Vec<u8>>,
            #[prost(int32, optional, tag = "3")]
            pub handshake_cipher: Option<i32>,
            #[prost(bytes = "vec", optional, tag = "4")]
            pub public_key: Option<Vec<u8>>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct Ukey2ClientFinished {
            #[prost(bytes = "vec", optional, tag = "1")]
            pub public_key: Option<Vec<u8>>,
        }
    }

    pub mod securemessage {
        pub const SIG_HMAC_SHA256: i32 = 1;
        pub const ENC_AES_256_CBC: i32 = 2;
        pub const KEY_TYPE_EC_P256: i32 = 1;

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct SecureMessage {
            #[prost(bytes = "vec", required, tag = "1")]
            pub header_and_body: Vec<u8>,
            #[prost(bytes = "vec", required, tag = "2")]
            pub signature: Vec<u8>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct Header {
            #[prost(int32, required, tag = "1")]
            pub signature_scheme: i32,
            #[prost(int32, required, tag = "2")]
            pub encryption_scheme: i32,
            #[prost(bytes = "vec", optional, tag = "3")]
            pub verification_key_id: Option<Vec<u8>>,
            #[prost(bytes = "vec", optional, tag = "4")]
            pub decryption_key_id: Option<Vec<u8>>,
            #[prost(bytes = "vec", optional, tag = "5")]
            pub iv: Option<Vec<u8>>,
            #[prost(bytes = "vec", optional, tag = "6")]
            pub public_metadata: Option<Vec<u8>>,
            #[prost(uint32, optional, tag = "7", default = "0")]
            pub associated_data_length: Option<u32>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct HeaderAndBody {
            #[prost(message, required, tag = "1")]
            pub header: Header,
            #[prost(bytes = "vec", required, tag = "2")]
            pub body: Vec<u8>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct EcP256PublicKey {
            #[prost(bytes = "vec", required, tag = "1")]
            pub x: Vec<u8>,
            #[prost(bytes = "vec", required, tag = "2")]
            pub y: Vec<u8>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct GenericPublicKey {
            #[prost(int32, required, tag = "1")]
            pub r#type: i32,
            #[prost(message, optional, tag = "2")]
            pub ec_p256_public_key: Option<EcP256PublicKey>,
        }
    }

    pub mod securegcm {
        pub const TYPE_DEVICE_TO_DEVICE_MESSAGE: i32 = 13;

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct DeviceToDeviceMessage {
            #[prost(bytes = "vec", optional, tag = "1")]
            pub message: Option<Vec<u8>>,
            #[prost(int32, optional, tag = "2")]
            pub sequence_number: Option<i32>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct GcmMetadata {
            #[prost(int32, required, tag = "1")]
            pub r#type: i32,
            #[prost(int32, optional, tag = "2", default = "0")]
            pub version: Option<i32>,
        }
    }

    pub mod offline {
        pub const VERSION_V1: i32 = 1;
        pub const FT_CONNECTION_REQUEST: i32 = 1;
        pub const FT_CONNECTION_RESPONSE: i32 = 2;
        pub const FT_PAYLOAD_TRANSFER: i32 = 3;
        pub const FT_KEEP_ALIVE: i32 = 5;
        pub const FT_DISCONNECTION: i32 = 6;

        pub const MEDIUM_WIFI_LAN: i32 = 5;
        pub const RESPONSE_ACCEPT: i32 = 1;
        pub const RESPONSE_REJECT: i32 = 2;
        pub const OS_WINDOWS: i32 = 3;

        pub const PACKET_DATA: i32 = 1;
        pub const PAYLOAD_BYTES: i32 = 1;
        pub const PAYLOAD_FILE: i32 = 2;
        pub const CHUNK_LAST: i32 = 1;

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct OfflineFrame {
            #[prost(int32, optional, tag = "1")]
            pub version: Option<i32>,
            #[prost(message, optional, tag = "2")]
            pub v1: Option<V1Frame>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct V1Frame {
            #[prost(int32, optional, tag = "1")]
            pub r#type: Option<i32>,
            #[prost(message, optional, tag = "2")]
            pub connection_request: Option<ConnectionRequestFrame>,
            #[prost(message, optional, tag = "3")]
            pub connection_response: Option<ConnectionResponseFrame>,
            #[prost(message, optional, tag = "4")]
            pub payload_transfer: Option<PayloadTransferFrame>,
            #[prost(message, optional, tag = "6")]
            pub keep_alive: Option<KeepAliveFrame>,
            #[prost(message, optional, tag = "7")]
            pub disconnection: Option<DisconnectionFrame>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct ConnectionRequestFrame {
            #[prost(string, optional, tag = "1")]
            pub endpoint_id: Option<String>,
            #[prost(bytes = "vec", optional, tag = "2")]
            pub endpoint_name: Option<Vec<u8>>,
            #[prost(bytes = "vec", optional, tag = "3")]
            pub handshake_data: Option<Vec<u8>>,
            #[prost(int32, optional, tag = "4")]
            pub nonce: Option<i32>,
            #[prost(int32, repeated, packed = "false", tag = "5")]
            pub mediums: Vec<i32>,
            #[prost(bytes = "vec", optional, tag = "6")]
            pub endpoint_info: Option<Vec<u8>>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct OsInfo {
            #[prost(int32, optional, tag = "1")]
            pub r#type: Option<i32>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct ConnectionResponseFrame {
            #[prost(int32, optional, tag = "1")]
            pub status: Option<i32>,
            #[prost(bytes = "vec", optional, tag = "2")]
            pub handshake_data: Option<Vec<u8>>,
            #[prost(int32, optional, tag = "3")]
            pub response: Option<i32>,
            #[prost(message, optional, tag = "4")]
            pub os_info: Option<OsInfo>,
            #[prost(int32, optional, tag = "5")]
            pub multiplex_socket_bitmask: Option<i32>,
            #[prost(int32, optional, tag = "6")]
            pub nearby_connections_version: Option<i32>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct PayloadHeader {
            #[prost(int64, optional, tag = "1")]
            pub id: Option<i64>,
            #[prost(int32, optional, tag = "2")]
            pub r#type: Option<i32>,
            #[prost(int64, optional, tag = "3")]
            pub total_size: Option<i64>,
            #[prost(bool, optional, tag = "4")]
            pub is_sensitive: Option<bool>,
            #[prost(string, optional, tag = "5")]
            pub file_name: Option<String>,
            #[prost(string, optional, tag = "6")]
            pub parent_folder: Option<String>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct PayloadChunk {
            #[prost(int32, optional, tag = "1")]
            pub flags: Option<i32>,
            #[prost(int64, optional, tag = "2")]
            pub offset: Option<i64>,
            #[prost(bytes = "vec", optional, tag = "3")]
            pub body: Option<Vec<u8>>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct PayloadTransferFrame {
            #[prost(int32, optional, tag = "1")]
            pub packet_type: Option<i32>,
            #[prost(message, optional, tag = "2")]
            pub payload_header: Option<PayloadHeader>,
            #[prost(message, optional, tag = "3")]
            pub payload_chunk: Option<PayloadChunk>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct KeepAliveFrame {
            #[prost(bool, optional, tag = "1")]
            pub ack: Option<bool>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct DisconnectionFrame {
            #[prost(bool, optional, tag = "1")]
            pub request_safe_to_disconnect: Option<bool>,
            #[prost(bool, optional, tag = "2")]
            pub ack_safe_to_disconnect: Option<bool>,
        }
    }

    pub mod sharing {
        pub const VERSION_V1: i32 = 1;
        pub const FT_INTRODUCTION: i32 = 1;
        pub const FT_RESPONSE: i32 = 2;
        pub const FT_PAIRED_KEY_ENCRYPTION: i32 = 3;
        pub const FT_PAIRED_KEY_RESULT: i32 = 4;
        pub const FT_CANCEL: i32 = 6;

        pub const FILE_UNKNOWN: i32 = 0;
        pub const FILE_IMAGE: i32 = 1;
        pub const FILE_VIDEO: i32 = 2;
        pub const FILE_APP: i32 = 3;
        pub const FILE_AUDIO: i32 = 4;

        pub const TEXT_URL: i32 = 2;
        pub const TEXT_WIFI_CREDENTIALS_UNKNOWN: i32 = 0;

        pub const RESP_ACCEPT: i32 = 1;
        pub const RESP_REJECT: i32 = 2;
        pub const RESP_UNSUPPORTED: i32 = 4;
        pub const PKR_UNABLE: i32 = 3;

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct FileMetadata {
            #[prost(string, optional, tag = "1")]
            pub name: Option<String>,
            #[prost(int32, optional, tag = "2", default = "0")]
            pub r#type: Option<i32>,
            #[prost(int64, optional, tag = "3")]
            pub payload_id: Option<i64>,
            #[prost(int64, optional, tag = "4")]
            pub size: Option<i64>,
            #[prost(string, optional, tag = "5", default = "application/octet-stream")]
            pub mime_type: Option<String>,
            #[prost(int64, optional, tag = "6")]
            pub id: Option<i64>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct TextMetadata {
            #[prost(string, optional, tag = "2")]
            pub text_title: Option<String>,
            #[prost(int32, optional, tag = "3", default = "0")]
            pub r#type: Option<i32>,
            #[prost(int64, optional, tag = "4")]
            pub payload_id: Option<i64>,
            #[prost(int64, optional, tag = "5")]
            pub size: Option<i64>,
            #[prost(int64, optional, tag = "6")]
            pub id: Option<i64>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct WifiCredentialsMetadata {
            #[prost(string, optional, tag = "2")]
            pub ssid: Option<String>,
            #[prost(int32, optional, tag = "3", default = "0")]
            pub security_type: Option<i32>,
            #[prost(int64, optional, tag = "4")]
            pub payload_id: Option<i64>,
            #[prost(int64, optional, tag = "5")]
            pub id: Option<i64>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct IntroductionFrame {
            #[prost(message, repeated, tag = "1")]
            pub file_metadata: Vec<FileMetadata>,
            #[prost(message, repeated, tag = "2")]
            pub text_metadata: Vec<TextMetadata>,
            #[prost(string, optional, tag = "3")]
            pub required_package: Option<String>,
            #[prost(message, repeated, tag = "4")]
            pub wifi_credentials_metadata: Vec<WifiCredentialsMetadata>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct ConnectionResponseFrame {
            #[prost(int32, optional, tag = "1")]
            pub status: Option<i32>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct PairedKeyEncryptionFrame {
            #[prost(bytes = "vec", optional, tag = "1")]
            pub signed_data: Option<Vec<u8>>,
            #[prost(bytes = "vec", optional, tag = "2")]
            pub secret_id_hash: Option<Vec<u8>>,
            #[prost(bytes = "vec", optional, tag = "3")]
            pub optional_signed_data: Option<Vec<u8>>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct PairedKeyResultFrame {
            #[prost(int32, optional, tag = "1")]
            pub status: Option<i32>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct V1Frame {
            #[prost(int32, optional, tag = "1")]
            pub r#type: Option<i32>,
            #[prost(message, optional, tag = "2")]
            pub introduction: Option<IntroductionFrame>,
            #[prost(message, optional, tag = "3")]
            pub connection_response: Option<ConnectionResponseFrame>,
            #[prost(message, optional, tag = "4")]
            pub paired_key_encryption: Option<PairedKeyEncryptionFrame>,
            #[prost(message, optional, tag = "5")]
            pub paired_key_result: Option<PairedKeyResultFrame>,
        }

        #[derive(Clone, PartialEq, prost::Message)]
        pub struct Frame {
            #[prost(int32, optional, tag = "1")]
            pub version: Option<i32>,
            #[prost(message, optional, tag = "2")]
            pub v1: Option<V1Frame>,
        }
    }
}

/// Encode an unsigned big-endian P-256 coordinate as a minimal big-endian signed two's-complement byte slice.
#[must_use]
pub fn encode_p256_coord_twos_complement(coord: &[u8]) -> Vec<u8> {
    let first_nonzero = coord.iter().position(|&b| b != 0);
    let Some(idx) = first_nonzero else {
        return vec![0];
    };
    let trimmed = &coord[idx..];
    if trimmed[0] & 0x80 != 0 {
        let mut out = Vec::with_capacity(trimmed.len() + 1);
        out.push(0);
        out.extend_from_slice(trimmed);
        out
    } else {
        trimmed.to_vec()
    }
}

/// Decode a big-endian signed two's-complement P-256 coordinate back into a 32-byte unsigned scalar.
pub fn decode_p256_coord_twos_complement(bytes: &[u8]) -> Result<[u8; 32], NearbyProtoError> {
    if bytes.is_empty() {
        return Err(NearbyProtoError::Ukey2("empty P-256 coordinate".to_owned()));
    }
    if bytes[0] & 0x80 != 0 {
        return Err(NearbyProtoError::Ukey2(
            "negative P-256 coordinate".to_owned(),
        ));
    }
    let stripped = if bytes.len() > 32 && bytes[0] == 0 {
        &bytes[bytes.len() - 32..]
    } else {
        bytes
    };
    if stripped.len() > 32 {
        return Err(NearbyProtoError::Ukey2(
            "P-256 coordinate exceeds 32 bytes".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    out[32 - stripped.len()..].copy_from_slice(stripped);
    Ok(out)
}

/// Encode an EC P-256 public key into UKEY2's `GenericPublicKey`.
pub fn encode_p256_public_key(
    public_key: &PublicKey,
) -> Result<proto::securemessage::GenericPublicKey, NearbyProtoError> {
    let point = public_key.to_encoded_point(false);
    let x = point
        .x()
        .ok_or_else(|| NearbyProtoError::Ukey2("missing P-256 X coordinate".to_owned()))?;
    let y = point
        .y()
        .ok_or_else(|| NearbyProtoError::Ukey2("missing P-256 Y coordinate".to_owned()))?;
    Ok(proto::securemessage::GenericPublicKey {
        r#type: proto::securemessage::KEY_TYPE_EC_P256,
        ec_p256_public_key: Some(proto::securemessage::EcP256PublicKey {
            x: encode_p256_coord_twos_complement(x),
            y: encode_p256_coord_twos_complement(y),
        }),
    })
}

/// Decode UKEY2's `GenericPublicKey` into a validated NIST P-256 `PublicKey`.
pub fn decode_p256_public_key(
    key: &proto::securemessage::GenericPublicKey,
) -> Result<PublicKey, NearbyProtoError> {
    if key.r#type != proto::securemessage::KEY_TYPE_EC_P256 {
        return Err(NearbyProtoError::Ukey2(format!(
            "unsupported public key type: {}",
            key.r#type
        )));
    }
    let ec = key
        .ec_p256_public_key
        .as_ref()
        .ok_or_else(|| NearbyProtoError::Ukey2("missing ec_p256_public_key".to_owned()))?;
    let x = decode_p256_coord_twos_complement(&ec.x)?;
    let y = decode_p256_coord_twos_complement(&ec.y)?;
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..65].copy_from_slice(&y);
    let encoded = EncodedPoint::from_bytes(sec1)
        .map_err(|e| NearbyProtoError::Ukey2(format!("invalid SEC1 point: {e}")))?;
    Option::from(PublicKey::from_encoded_point(&encoded))
        .ok_or_else(|| NearbyProtoError::Ukey2("peer P-256 point not on curve".to_owned()))
}

/// Compute Google Nearby Share's 4-digit pairing PIN from the UKEY2 auth string.
#[must_use]
pub fn to_four_digit_pin(auth_bytes: &[u8]) -> String {
    const MODULO: i32 = 9973;
    const MULTIPLIER: i32 = 31;

    let mut hash: i32 = 0;
    let mut multiplier: i32 = 1;
    for &byte in auth_bytes {
        let signed = i32::from(i8::from_be_bytes([byte]));
        hash = (hash + signed * multiplier) % MODULO;
        multiplier = (multiplier * MULTIPLIER) % MODULO;
    }
    format!("{:04}", hash.abs())
}

fn hkdf_expand_32(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<[u8; AES_256_KEY_LEN], NearbyProtoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; AES_256_KEY_LEN];
    hk.expand(info, &mut out)
        .map_err(|e| NearbyProtoError::Crypto(format!("HKDF expand failed: {e}")))?;
    Ok(out)
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], NearbyProtoError> {
    if hex_str.len() != 64 {
        return Err(NearbyProtoError::Crypto(
            "invalid hex salt length".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in hex_str.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|e| NearbyProtoError::Crypto(format!("invalid UTF-8 hex salt: {e}")))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|e| NearbyProtoError::Crypto(format!("invalid hex byte: {e}")))?;
    }
    Ok(out)
}

/// Local endpoint role during a UKEY2 handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ukey2Role {
    /// Outbound initiator sending `Ukey2ClientInit` and receiving `Ukey2ServerInit`.
    Client,
    /// Inbound responder receiving `Ukey2ClientInit` and sending `Ukey2ServerInit`.
    Server,
}

/// Authenticated and encrypted `SecureMessage` session derived from UKEY2.
#[derive(Debug)]
pub struct D2dSessionCipher {
    encrypt_key: [u8; AES_256_KEY_LEN],
    send_hmac_key: [u8; AES_256_KEY_LEN],
    decrypt_key: [u8; AES_256_KEY_LEN],
    recv_hmac_key: [u8; AES_256_KEY_LEN],
    pin_code: String,
    send_seq: i32,
    recv_seq: i32,
}

impl D2dSessionCipher {
    /// Derive directional AES-256-CBC + HMAC-SHA256 keys and the 4-digit PIN from UKEY2 handshake frames.
    pub fn derive(
        role: Ukey2Role,
        local_secret: &SecretKey,
        peer_public: &PublicKey,
        client_init_wire: &[u8],
        server_init_wire: &[u8],
    ) -> Result<Self, NearbyProtoError> {
        let shared = diffie_hellman(local_secret.to_nonzero_scalar(), peer_public.as_affine());
        let derived_secret = Sha256::digest(shared.raw_secret_bytes());

        let mut ukey_info = Vec::with_capacity(client_init_wire.len() + server_init_wire.len());
        ukey_info.extend_from_slice(client_init_wire);
        ukey_info.extend_from_slice(server_init_wire);

        let auth_string = hkdf_expand_32(b"UKEY2 v1 auth", &derived_secret, &ukey_info)?;
        let next_secret = hkdf_expand_32(b"UKEY2 v1 next", &derived_secret, &ukey_info)?;

        let next_salt = decode_hex_32(UKEY2_NEXT_SALT_HEX)?;
        let d2d_client = hkdf_expand_32(&next_salt, &next_secret, b"client")?;
        let d2d_server = hkdf_expand_32(&next_salt, &next_secret, b"server")?;

        let key_salt = decode_hex_32(D2D_KEY_SALT_HEX)?;
        let client_enc = hkdf_expand_32(&key_salt, &d2d_client, b"ENC:2")?;
        let client_sig = hkdf_expand_32(&key_salt, &d2d_client, b"SIG:1")?;
        let server_enc = hkdf_expand_32(&key_salt, &d2d_server, b"ENC:2")?;
        let server_sig = hkdf_expand_32(&key_salt, &d2d_server, b"SIG:1")?;

        let (encrypt_key, send_hmac_key, decrypt_key, recv_hmac_key) = match role {
            Ukey2Role::Client => (client_enc, client_sig, server_enc, server_sig),
            Ukey2Role::Server => (server_enc, server_sig, client_enc, client_sig),
        };

        Ok(Self {
            encrypt_key,
            send_hmac_key,
            decrypt_key,
            recv_hmac_key,
            pin_code: to_four_digit_pin(&auth_string),
            send_seq: 0,
            recv_seq: 0,
        })
    }

    /// 4-digit confirmation code derived from the UKEY2 auth string.
    #[must_use]
    pub fn pin_code(&self) -> &str {
        &self.pin_code
    }

    /// Wrap and encrypt an [`proto::offline::OfflineFrame`] as a serialized `SecureMessage`.
    pub fn encrypt_offline_frame(
        &mut self,
        frame: &proto::offline::OfflineFrame,
        iv: [u8; 16],
    ) -> Result<Vec<u8>, NearbyProtoError> {
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or_else(|| NearbyProtoError::Crypto("sequence number overflow".to_owned()))?;
        let d2d = proto::securegcm::DeviceToDeviceMessage {
            message: Some(frame.encode_to_vec()),
            sequence_number: Some(self.send_seq),
        };
        let plaintext = d2d.encode_to_vec();

        let mut buf = vec![0u8; plaintext.len() + 16];
        buf[..plaintext.len()].copy_from_slice(&plaintext);
        let ciphertext = Aes256CbcEnc::new(&self.encrypt_key.into(), &iv.into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .map_err(|e| NearbyProtoError::Crypto(format!("AES-256-CBC encrypt failed: {e}")))?
            .to_vec();

        let metadata = proto::securegcm::GcmMetadata {
            r#type: proto::securegcm::TYPE_DEVICE_TO_DEVICE_MESSAGE,
            version: Some(1),
        };
        let header_and_body = proto::securemessage::HeaderAndBody {
            header: proto::securemessage::Header {
                signature_scheme: proto::securemessage::SIG_HMAC_SHA256,
                encryption_scheme: proto::securemessage::ENC_AES_256_CBC,
                verification_key_id: None,
                decryption_key_id: None,
                iv: Some(iv.to_vec()),
                public_metadata: Some(metadata.encode_to_vec()),
                associated_data_length: None,
            },
            body: ciphertext,
        };
        let hb_bytes = header_and_body.encode_to_vec();

        let mut mac = HmacSha256::new_from_slice(&self.send_hmac_key)
            .map_err(|e| NearbyProtoError::Crypto(format!("HMAC init failed: {e}")))?;
        mac.update(&hb_bytes);
        let signature = mac.finalize().into_bytes().to_vec();

        let smsg = proto::securemessage::SecureMessage {
            header_and_body: hb_bytes,
            signature,
        };
        Ok(smsg.encode_to_vec())
    }

    /// Verify HMAC-SHA256, decrypt AES-256-CBC, validate sequence number, and decode `OfflineFrame`.
    pub fn decrypt_secure_message(
        &mut self,
        raw: &[u8],
    ) -> Result<proto::offline::OfflineFrame, NearbyProtoError> {
        let smsg = proto::securemessage::SecureMessage::decode(raw)?;
        let mut mac = HmacSha256::new_from_slice(&self.recv_hmac_key)
            .map_err(|e| NearbyProtoError::Crypto(format!("HMAC init failed: {e}")))?;
        mac.update(&smsg.header_and_body);
        mac.verify_slice(&smsg.signature)
            .map_err(|_| NearbyProtoError::Crypto("SecureMessage HMAC mismatch".to_owned()))?;

        let hb = proto::securemessage::HeaderAndBody::decode(smsg.header_and_body.as_slice())?;
        let iv_slice = hb
            .header
            .iv
            .as_deref()
            .ok_or_else(|| NearbyProtoError::Crypto("SecureMessage missing IV".to_owned()))?;
        let iv: [u8; 16] = iv_slice
            .try_into()
            .map_err(|_| NearbyProtoError::Crypto("SecureMessage IV is not 16 bytes".to_owned()))?;

        let mut buf = hb.body;
        let plaintext = Aes256CbcDec::new(&self.decrypt_key.into(), &iv.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|e| NearbyProtoError::Crypto(format!("AES-256-CBC decrypt failed: {e}")))?;

        let d2d = proto::securegcm::DeviceToDeviceMessage::decode(plaintext)?;
        let expected_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or_else(|| NearbyProtoError::Crypto("sequence number overflow".to_owned()))?;
        let actual_seq = d2d.sequence_number.unwrap_or_default();
        if actual_seq != expected_seq {
            return Err(NearbyProtoError::Crypto(format!(
                "unexpected D2D sequence number {actual_seq}, expected {expected_seq}"
            )));
        }
        self.recv_seq = expected_seq;

        let msg_bytes = d2d.message.as_deref().unwrap_or_default();
        Ok(proto::offline::OfflineFrame::decode(msg_bytes)?)
    }
}

/// Generate an ephemeral NIST P-256 keypair for a UKEY2 session.
#[must_use]
pub fn generate_ukey2_keypair() -> (SecretKey, PublicKey) {
    let secret = SecretKey::random(&mut OsRng);
    let public = secret.public_key();
    (secret, public)
}

/// Build `(client_init_wire, client_finish_wire)` for an outbound UKEY2 initiator.
pub fn build_ukey2_client_init(
    client_pub: &PublicKey,
    random32: [u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), NearbyProtoError> {
    let encoded_pk = encode_p256_public_key(client_pub)?.encode_to_vec();
    let client_finish_wire = proto::ukey::Ukey2Message {
        message_type: Some(proto::ukey::TYPE_CLIENT_FINISH),
        message_data: Some(
            proto::ukey::Ukey2ClientFinished {
                public_key: Some(encoded_pk),
            }
            .encode_to_vec(),
        ),
    }
    .encode_to_vec();
    let commitment = Sha512::digest(&client_finish_wire).to_vec();

    let client_init_wire = proto::ukey::Ukey2Message {
        message_type: Some(proto::ukey::TYPE_CLIENT_INIT),
        message_data: Some(
            proto::ukey::Ukey2ClientInit {
                version: Some(1),
                random: Some(random32.to_vec()),
                cipher_commitments: vec![proto::ukey::CipherCommitment {
                    handshake_cipher: Some(proto::ukey::CIPHER_P256_SHA512),
                    commitment: Some(commitment),
                }],
                next_protocol: Some(UKEY2_NEXT_PROTOCOL.to_owned()),
            }
            .encode_to_vec(),
        ),
    }
    .encode_to_vec();

    Ok((client_init_wire, client_finish_wire))
}

/// Validate an incoming `Ukey2ClientInit` frame and build `(expected_commitment, server_init_wire)`.
pub fn handle_ukey2_client_init(
    client_init_wire: &[u8],
    server_pub: &PublicKey,
    random32: [u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), NearbyProtoError> {
    let msg = proto::ukey::Ukey2Message::decode(client_init_wire)?;
    if msg.message_type != Some(proto::ukey::TYPE_CLIENT_INIT) {
        return Err(NearbyProtoError::Ukey2(format!(
            "expected UKEY2 ClientInit, got {:?}",
            msg.message_type
        )));
    }
    let init =
        proto::ukey::Ukey2ClientInit::decode(msg.message_data.as_deref().unwrap_or_default())?;
    if init.version != Some(1) {
        return Err(NearbyProtoError::Ukey2(format!(
            "unsupported UKEY2 version {:?}",
            init.version
        )));
    }
    if init.random.as_deref().map_or(0, <[u8]>::len) != 32 {
        return Err(NearbyProtoError::Ukey2(
            "UKEY2 ClientInit random length != 32".to_owned(),
        ));
    }
    if init.next_protocol.as_deref() != Some(UKEY2_NEXT_PROTOCOL) {
        return Err(NearbyProtoError::Ukey2(format!(
            "unsupported UKEY2 next_protocol {:?}",
            init.next_protocol
        )));
    }
    let commitment = init
        .cipher_commitments
        .into_iter()
        .find(|c| c.handshake_cipher == Some(proto::ukey::CIPHER_P256_SHA512))
        .and_then(|c| c.commitment)
        .ok_or_else(|| NearbyProtoError::Ukey2("missing P256_SHA512 commitment".to_owned()))?;

    let server_init_wire = proto::ukey::Ukey2Message {
        message_type: Some(proto::ukey::TYPE_SERVER_INIT),
        message_data: Some(
            proto::ukey::Ukey2ServerInit {
                version: Some(1),
                random: Some(random32.to_vec()),
                handshake_cipher: Some(proto::ukey::CIPHER_P256_SHA512),
                public_key: Some(encode_p256_public_key(server_pub)?.encode_to_vec()),
            }
            .encode_to_vec(),
        ),
    }
    .encode_to_vec();

    Ok((commitment, server_init_wire))
}

/// Complete an outbound UKEY2 client handshake from `Ukey2ServerInit` wire bytes.
pub fn finish_ukey2_client_handshake(
    client_secret: &SecretKey,
    client_init_wire: &[u8],
    server_init_wire: &[u8],
) -> Result<D2dSessionCipher, NearbyProtoError> {
    let msg = proto::ukey::Ukey2Message::decode(server_init_wire)?;
    if msg.message_type != Some(proto::ukey::TYPE_SERVER_INIT) {
        return Err(NearbyProtoError::Ukey2(format!(
            "expected UKEY2 ServerInit, got {:?}",
            msg.message_type
        )));
    }
    let init =
        proto::ukey::Ukey2ServerInit::decode(msg.message_data.as_deref().unwrap_or_default())?;
    if init.version != Some(1) {
        return Err(NearbyProtoError::Ukey2(format!(
            "unsupported UKEY2 server version {:?}",
            init.version
        )));
    }
    if init.random.as_deref().map_or(0, <[u8]>::len) != 32 {
        return Err(NearbyProtoError::Ukey2(
            "UKEY2 ServerInit random length != 32".to_owned(),
        ));
    }
    if init.handshake_cipher != Some(proto::ukey::CIPHER_P256_SHA512) {
        return Err(NearbyProtoError::Ukey2(format!(
            "unsupported UKEY2 handshake_cipher {:?}",
            init.handshake_cipher
        )));
    }
    let gpk = proto::securemessage::GenericPublicKey::decode(
        init.public_key.as_deref().unwrap_or_default(),
    )?;
    let server_pub = decode_p256_public_key(&gpk)?;
    D2dSessionCipher::derive(
        Ukey2Role::Client,
        client_secret,
        &server_pub,
        client_init_wire,
        server_init_wire,
    )
}

/// Complete an inbound UKEY2 server handshake by verifying the client finish commitment.
pub fn finish_ukey2_server_handshake(
    server_secret: &SecretKey,
    expected_commitment: &[u8],
    client_init_wire: &[u8],
    server_init_wire: &[u8],
    client_finish_wire: &[u8],
) -> Result<D2dSessionCipher, NearbyProtoError> {
    if Sha512::digest(client_finish_wire).as_slice() != expected_commitment {
        return Err(NearbyProtoError::Ukey2(
            "UKEY2 ClientFinish commitment mismatch".to_owned(),
        ));
    }
    let msg = proto::ukey::Ukey2Message::decode(client_finish_wire)?;
    if msg.message_type != Some(proto::ukey::TYPE_CLIENT_FINISH) {
        return Err(NearbyProtoError::Ukey2(format!(
            "expected UKEY2 ClientFinish, got {:?}",
            msg.message_type
        )));
    }
    let finish =
        proto::ukey::Ukey2ClientFinished::decode(msg.message_data.as_deref().unwrap_or_default())?;
    let gpk = proto::securemessage::GenericPublicKey::decode(
        finish.public_key.as_deref().unwrap_or_default(),
    )?;
    let client_pub = decode_p256_public_key(&gpk)?;
    D2dSessionCipher::derive(
        Ukey2Role::Server,
        server_secret,
        &client_pub,
        client_init_wire,
        server_init_wire,
    )
}

/// Map a file extension to MIME string and Nearby Share `FileMetadata::Type`.
#[must_use]
pub fn infer_mime_and_file_type(path: &Path) -> (&'static str, i32) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("jpg" | "jpeg") => ("image/jpeg", proto::sharing::FILE_IMAGE),
        Some("png") => ("image/png", proto::sharing::FILE_IMAGE),
        Some("gif") => ("image/gif", proto::sharing::FILE_IMAGE),
        Some("webp") => ("image/webp", proto::sharing::FILE_IMAGE),
        Some("heic" | "heif") => ("image/heic", proto::sharing::FILE_IMAGE),
        Some("mp4" | "m4v") => ("video/mp4", proto::sharing::FILE_VIDEO),
        Some("mov") => ("video/quicktime", proto::sharing::FILE_VIDEO),
        Some("mkv") => ("video/x-matroska", proto::sharing::FILE_VIDEO),
        Some("webm") => ("video/webm", proto::sharing::FILE_VIDEO),
        Some("mp3") => ("audio/mpeg", proto::sharing::FILE_AUDIO),
        Some("wav") => ("audio/wav", proto::sharing::FILE_AUDIO),
        Some("flac") => ("audio/flac", proto::sharing::FILE_AUDIO),
        Some("m4a" | "aac") => ("audio/mp4", proto::sharing::FILE_AUDIO),
        Some("ogg") => ("audio/ogg", proto::sharing::FILE_AUDIO),
        Some("apk") => (
            "application/vnd.android.package-archive",
            proto::sharing::FILE_APP,
        ),
        Some("pdf") => ("application/pdf", proto::sharing::FILE_UNKNOWN),
        Some("txt") => ("text/plain", proto::sharing::FILE_UNKNOWN),
        Some("zip") => ("application/zip", proto::sharing::FILE_UNKNOWN),
        _ => ("application/octet-stream", proto::sharing::FILE_UNKNOWN),
    }
}

/// Wrap an inner `sharing.nearby.Frame` inside a `PayloadType::Bytes` `OfflineFrame` pair
/// (data chunk + `LAST_CHUNK` marker), matching Google Nearby Share framing.
#[must_use]
pub fn wrap_sharing_frame_chunks(
    frame: &proto::sharing::Frame,
    payload_id: i64,
) -> [proto::offline::OfflineFrame; 2] {
    let bytes = frame.encode_to_vec();
    let total_size = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    let header = proto::offline::PayloadHeader {
        id: Some(payload_id),
        r#type: Some(proto::offline::PAYLOAD_BYTES),
        total_size: Some(total_size),
        is_sensitive: Some(false),
        file_name: None,
        parent_folder: None,
    };

    let data_frame = proto::offline::OfflineFrame {
        version: Some(proto::offline::VERSION_V1),
        v1: Some(proto::offline::V1Frame {
            r#type: Some(proto::offline::FT_PAYLOAD_TRANSFER),
            connection_request: None,
            connection_response: None,
            payload_transfer: Some(proto::offline::PayloadTransferFrame {
                packet_type: Some(proto::offline::PACKET_DATA),
                payload_header: Some(header.clone()),
                payload_chunk: Some(proto::offline::PayloadChunk {
                    flags: Some(0),
                    offset: Some(0),
                    body: Some(bytes),
                }),
            }),
            keep_alive: None,
            disconnection: None,
        }),
    };

    let last_frame = proto::offline::OfflineFrame {
        version: Some(proto::offline::VERSION_V1),
        v1: Some(proto::offline::V1Frame {
            r#type: Some(proto::offline::FT_PAYLOAD_TRANSFER),
            connection_request: None,
            connection_response: None,
            payload_transfer: Some(proto::offline::PayloadTransferFrame {
                packet_type: Some(proto::offline::PACKET_DATA),
                payload_header: Some(header),
                payload_chunk: Some(proto::offline::PayloadChunk {
                    flags: Some(proto::offline::CHUNK_LAST),
                    offset: Some(total_size),
                    body: Some(Vec::new()),
                }),
            }),
            keep_alive: None,
            disconnection: None,
        }),
    };

    [data_frame, last_frame]
}

#[cfg(test)]
mod tests {
    use p256::SecretKey;
    use p256::elliptic_curve::rand_core::OsRng;
    use prost::Message as _;
    use sha2::{Digest as _, Sha512};

    use super::{
        D2dSessionCipher, NearbyDeviceType, Ukey2Role, decode_mdns_endpoint_id, decode_mdns_txt_n,
        decode_p256_public_key, encode_mdns_service_name, encode_mdns_txt_n,
        encode_p256_coord_twos_complement, encode_p256_public_key, proto,
        wrap_sharing_frame_chunks,
    };

    #[test]
    fn mdns_name_and_endpoint_info_roundtrip() {
        let endpoint_id = [0x41, 0x42, 0x43, 0x44];
        let svc_name = encode_mdns_service_name(endpoint_id);
        assert_eq!(decode_mdns_endpoint_id(&svc_name), Some(endpoint_id));
        assert_eq!(
            decode_mdns_endpoint_id(&format!("{svc_name}._FC9F5ED42C8A._tcp.local.")),
            Some(endpoint_id)
        );
        assert_eq!(decode_mdns_endpoint_id("invalid-name"), None);

        let txt_n = encode_mdns_txt_n(NearbyDeviceType::Laptop, "ZenShare-PC", [7u8; 16]);
        let (dt, name) = decode_mdns_txt_n(&txt_n).expect("decode n=");
        assert_eq!(dt, NearbyDeviceType::Laptop);
        assert_eq!(name, "ZenShare-PC");
    }

    #[test]
    fn p256_twos_complement_handles_leading_zero_and_sign_bit() {
        let high_bit = [0x80u8; 32];
        let enc = encode_p256_coord_twos_complement(&high_bit);
        assert_eq!(enc.len(), 33);
        assert_eq!(enc[0], 0x00);

        let low_leading_zero = {
            let mut arr = [0x11u8; 32];
            arr[0] = 0x00;
            arr[1] = 0x22;
            arr
        };
        let enc2 = encode_p256_coord_twos_complement(&low_leading_zero);
        assert_eq!(enc2.len(), 31);
        assert_eq!(enc2[0], 0x22);
    }

    fn build_test_ukey2_messages(
        client_pub: &p256::PublicKey,
        server_pub: &p256::PublicKey,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let client_finish = proto::ukey::Ukey2Message {
            message_type: Some(proto::ukey::TYPE_CLIENT_FINISH),
            message_data: Some(
                proto::ukey::Ukey2ClientFinished {
                    public_key: Some(
                        encode_p256_public_key(client_pub)
                            .expect("encode client pk")
                            .encode_to_vec(),
                    ),
                }
                .encode_to_vec(),
            ),
        };
        let client_finish_wire = client_finish.encode_to_vec();
        let commitment = Sha512::digest(&client_finish_wire).to_vec();

        let client_init_wire = proto::ukey::Ukey2Message {
            message_type: Some(proto::ukey::TYPE_CLIENT_INIT),
            message_data: Some(
                proto::ukey::Ukey2ClientInit {
                    version: Some(1),
                    random: Some(vec![0x33; 32]),
                    cipher_commitments: vec![proto::ukey::CipherCommitment {
                        handshake_cipher: Some(proto::ukey::CIPHER_P256_SHA512),
                        commitment: Some(commitment),
                    }],
                    next_protocol: Some(super::UKEY2_NEXT_PROTOCOL.to_owned()),
                }
                .encode_to_vec(),
            ),
        }
        .encode_to_vec();

        let server_init_wire = proto::ukey::Ukey2Message {
            message_type: Some(proto::ukey::TYPE_SERVER_INIT),
            message_data: Some(
                proto::ukey::Ukey2ServerInit {
                    version: Some(1),
                    random: Some(vec![0x44; 32]),
                    handshake_cipher: Some(proto::ukey::CIPHER_P256_SHA512),
                    public_key: Some(
                        encode_p256_public_key(server_pub)
                            .expect("encode server pk")
                            .encode_to_vec(),
                    ),
                }
                .encode_to_vec(),
            ),
        }
        .encode_to_vec();

        (client_init_wire, server_init_wire, client_finish_wire)
    }

    #[test]
    fn ukey2_client_and_server_derive_same_pin_and_roundtrip_encrypted_frames() {
        let client_secret = SecretKey::random(&mut OsRng);
        let client_pub = client_secret.public_key();
        let server_secret = SecretKey::random(&mut OsRng);
        let server_pub = server_secret.public_key();

        let (client_init_wire, server_init_wire, client_finish_wire) =
            build_test_ukey2_messages(&client_pub, &server_pub);
        let client_init = proto::ukey::Ukey2Message::decode(client_init_wire.as_slice()).unwrap();
        let parsed_init = proto::ukey::Ukey2ClientInit::decode(
            client_init.message_data.as_deref().unwrap_or_default(),
        )
        .unwrap();
        assert_eq!(
            Sha512::digest(&client_finish_wire).as_slice(),
            parsed_init.cipher_commitments[0]
                .commitment
                .as_deref()
                .unwrap_or_default()
        );

        let server_init = proto::ukey::Ukey2Message::decode(server_init_wire.as_slice()).unwrap();
        let decoded_server_pk = decode_p256_public_key(
            &proto::securemessage::GenericPublicKey::decode(
                proto::ukey::Ukey2ServerInit::decode(
                    server_init.message_data.as_deref().unwrap_or_default(),
                )
                .expect("server init")
                .public_key
                .as_deref()
                .unwrap_or_default(),
            )
            .expect("gpk"),
        )
        .expect("server pk");

        let mut client_cipher = D2dSessionCipher::derive(
            Ukey2Role::Client,
            &client_secret,
            &decoded_server_pk,
            &client_init_wire,
            &server_init_wire,
        )
        .expect("client cipher");

        let mut server_cipher = D2dSessionCipher::derive(
            Ukey2Role::Server,
            &server_secret,
            &client_pub,
            &client_init_wire,
            &server_init_wire,
        )
        .expect("server cipher");

        assert_eq!(client_cipher.pin_code(), server_cipher.pin_code());
        assert_eq!(client_cipher.pin_code().len(), 4);

        let sharing_msg = proto::sharing::Frame {
            version: Some(proto::sharing::VERSION_V1),
            v1: Some(proto::sharing::V1Frame {
                r#type: Some(proto::sharing::FT_PAIRED_KEY_RESULT),
                introduction: None,
                connection_response: None,
                paired_key_encryption: None,
                paired_key_result: Some(proto::sharing::PairedKeyResultFrame {
                    status: Some(proto::sharing::PKR_UNABLE),
                }),
            }),
        };
        let [data_frame, _last_frame] = wrap_sharing_frame_chunks(&sharing_msg, 42);

        let encrypted = client_cipher
            .encrypt_offline_frame(&data_frame, [0x55; 16])
            .expect("encrypt");
        let decrypted = server_cipher
            .decrypt_secure_message(&encrypted)
            .expect("decrypt");
        assert_eq!(decrypted, data_frame);

        let mut tampered = encrypted.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        assert!(server_cipher.decrypt_secure_message(&tampered).is_err());
        assert!(server_cipher.decrypt_secure_message(&encrypted).is_err());
    }
}
