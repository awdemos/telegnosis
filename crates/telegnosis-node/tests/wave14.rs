use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{build_ack_payload, build_message, now_ms, MessageType};

#[test]
fn ack_for_sent_ids_without_sent_dests_binding_is_rejected_not_accepted() {
    let a_dir = tempfile::tempdir().unwrap();
    let mut a = telegnosis_node::Node::create(a_dir.path()).unwrap();
    a.rate_limit_per_minute = 10_000;

    // Send one direct message so msg_id recorded in sent_ids/sent_dests and outbox.
    let dest_id = Identity::generate();
    struct L;
    impl telegnosis_transport::Transport for L {
        fn info(&self) -> telegnosis_transport::TransportInfo {
            telegnosis_transport::TransportInfo {
                name: "l".into(),
                mtu: 4096,
                full_duplex: true,
                unidirectional: false,
                capabilities: vec![],
            }
        }
        fn status(&self) -> telegnosis_transport::LinkStatus {
            telegnosis_transport::LinkStatus::Up
        }
        async fn mtu(&self) -> usize {
            4096
        }
        async fn send(&mut self, _f: &[u8]) -> Result<(), telegnosis_transport::TransportError> {
            Ok(())
        }
        async fn recv(&mut self) -> Result<Option<Vec<u8>>, telegnosis_transport::TransportError> {
            Ok(None)
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        a.send_text(
            &mut L,
            &telegnosis_node::PeerRef::PublicKey(dest_id.public),
            "hi",
        )
        .await
        .unwrap();
    });
    // Clear outbox manually so entry is only in sent_ids/sent_dests, then strip sent_dests to simulate legacy file.
    a.clear_outbox().unwrap();
    let state_path = a_dir.path().join("state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert!(!v["sent_ids"].as_array().unwrap().is_empty());
    v["sent_dests"] = serde_json::json!([]);
    std::fs::write(&state_path, serde_json::to_vec(&v).unwrap()).unwrap();

    let mut reopened = telegnosis_node::Node::open(a_dir.path()).unwrap();
    let acked_id = hex::decode(v["sent_ids"][0].as_str().unwrap()).unwrap();
    let mut id16 = [0u8; 16];
    id16.copy_from_slice(&acked_id);
    let mallory = Identity::generate();
    let forged_ack = build_message(
        MessageType::Ack,
        build_ack_payload(id16, 0).unwrap(),
        &mallory,
        Some(reopened.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    assert!(reopened.ingest_inbound(&forged_ack).is_err());
    assert_eq!(reopened.inbox.len(), 0);
}
