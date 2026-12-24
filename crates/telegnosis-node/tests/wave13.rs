use telegnosis_node::Node;
use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{
    build_beacon_payload, build_message, now_ms, MessageType, PROTOCOL_VERSION,
};

#[test]
fn beacon_count_u64_max_saturates_without_overflow_panic() {
    let dir = tempfile::tempdir().unwrap();
    let sender = Identity::generate();
    let mut n = Node::create(dir.path()).unwrap();
    let pk = n.identity().public;
    let mk_beacon = |seq: u32| {
        build_message(
            MessageType::Beacon,
            build_beacon_payload(PROTOCOL_VERSION, 1, [1u8; 8], 0, 0),
            &sender,
            Some(pk),
            0,
            60_000,
            seq,
            now_ms(),
        )
        .unwrap()
        .to_wire_bytes()
    };
    n.ingest_inbound(&mk_beacon(1)).unwrap();

    let state_path = dir.path().join("state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    v["peers"][0]["beacon_count"] = serde_json::json!(u64::MAX);
    std::fs::write(&state_path, serde_json::to_vec(&v).unwrap()).unwrap();

    let mut reopened = Node::open(dir.path()).unwrap();
    assert!(reopened.ingest_inbound(&mk_beacon(2)).is_ok());
    assert_eq!(reopened.peers[0].beacon_count, u64::MAX);
}
