//! Golden bincode wire-format tests ensuring append-only stability.

use zenshare_core::brand::OemBrand;
use zenshare_ipc::{
    AgentRequest, ClientKind, PROTOCOL_VERSION, PeerPresence, PeerRecord, ProtocolKind,
    TransferCommandError, TransferPhase,
};

#[test]
fn protocol_version_constant_is_pinned() {
    assert_eq!(PROTOCOL_VERSION, 1);
}

#[test]
fn bincode_variant_indices_stay_append_only() {
    use tarpc::tokio_serde::Serializer as _;
    let mut ser = tarpc::tokio_serde::formats::Bincode::<AgentRequest, AgentRequest>::default();
    let req = AgentRequest::ProtocolVersion {};
    let bytes = std::pin::Pin::new(&mut ser)
        .serialize(&req)
        .expect("serialize");
    // Variant 0 in bincode DefaultOptions encodes as a single byte 0x00.
    assert_eq!(&bytes[..], &[0x00]);

    let kind_bytes = bincode::serialize(&ClientKind::Gui).expect("bincode");
    assert_eq!(kind_bytes, vec![0, 0, 0, 0]);

    let peer = PeerRecord {
        key: "ble:00:11:22:33:44:55".to_owned(),
        name: "Phone".to_owned(),
        alias: None,
        brand: OemBrand::Xiaomi,
        brand_id: Some(31),
        protocol: ProtocolKind::Mta,
        presence: PeerPresence::Online,
        supports_5ghz: true,
        rssi: Some(-55),
        pinned: false,
        remembered: false,
        last_seen_unix: 100,
        last_transfer_unix: None,
        transfer_count: 0,
    };
    let encoded = bincode::serialize(&peer).expect("serialize peer");
    let decoded: PeerRecord = bincode::deserialize(&encoded).expect("deserialize peer");
    assert_eq!(decoded, peer);

    let phase_bytes = bincode::serialize(&TransferPhase::Transferring).expect("phase");
    assert_eq!(phase_bytes, vec![5, 0, 0, 0]);

    let err_bytes = bincode::serialize(&TransferCommandError::Busy).expect("err");
    assert_eq!(err_bytes, vec![0, 0, 0, 0]);
}
