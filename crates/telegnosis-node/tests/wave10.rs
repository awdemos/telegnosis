use std::sync::{Arc, Mutex};

use telegnosis_node::{IngestOutcome, Node, PeerRef};
use telegnosis_protocol::{build_ack_payload, build_message, decode_envelope, now_ms, MessageType};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

struct CapLink {
    mtu: usize,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for CapLink {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "cap".into(),
            mtu: self.mtu,
            full_duplex: true,
            unidirectional: false,
            capabilities: vec![],
        }
    }
    fn status(&self) -> LinkStatus {
        LinkStatus::Up
    }
    async fn mtu(&self) -> usize {
        self.mtu
    }
    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        self.sent.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn valid_ack_clears_outbox_even_when_inbound_budget_exhausted() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let mut a = Node::create(a_dir.path()).unwrap();
    let mut b = Node::create(b_dir.path()).unwrap();
    a.rate_limit_per_minute = 10_000;

    let mut link = CapLink {
        mtu: 4096,
        sent: Arc::new(Mutex::new(Vec::new())),
    };
    let a_pk = a.identity().public;
    let b_pk = b.identity().public;
    a.send_text(&mut link, &PeerRef::PublicKey(b_pk), "need ack")
        .await
        .unwrap();
    assert_eq!(a.outbox.len(), 1);
    let wire = link.sent.lock().unwrap()[0].clone();
    b.ingest_inbound(&wire).unwrap();
    let inner_id = decode_envelope(&wire).unwrap().header.msg_id;

    // Build valid status=0 ACK signed by B (original recipient of A's message).
    let ack = build_message(
        MessageType::Ack,
        build_ack_payload(inner_id, 0).unwrap(),
        b.identity(),
        Some(a_pk),
        0,
        60_000,
        5,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();

    // Exhaust A's inbound write budget with 1 filler Text from B.
    a.inbound_rate_per_minute = 2;
    a.inbound_burst = 1;
    let filler = build_message(
        MessageType::Text,
        b"filler".to_vec(),
        b.identity(),
        Some(a_pk),
        0,
        60_000,
        9,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    assert!(matches!(
        a.ingest_inbound(&filler).unwrap(),
        IngestOutcome::Delivered(_)
    ));

    let ack_res = a.ingest_inbound(&ack).unwrap();
    assert!(matches!(ack_res, IngestOutcome::Delivered(_)));
    assert!(
        a.outbox.is_empty(),
        "valid ACK must free outbox under inbound budget pressure"
    );
    assert!(
        Node::open(a_dir.path()).unwrap().outbox.is_empty(),
        "outbox clear must be persisted to disk"
    );

    // Fresh unknown-target ACKs cannot write state.json unbudgeted.
    let other_ack = build_message(
        MessageType::Ack,
        build_ack_payload([0x11u8; 16], 0).unwrap(),
        b.identity(),
        Some(a_pk),
        0,
        60_000,
        10,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let before = std::fs::read(a_dir.path().join("state.json")).unwrap();
    assert!(a.ingest_inbound(&other_ack).is_err()); // UnknownAck rejected
    let after = std::fs::read(a_dir.path().join("state.json")).unwrap();
    assert_eq!(before, after);
}

#[test]
fn long_peer_name_rejected_and_transport_label_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    assert!(n.upsert_peer([5u8; 32], Some("z".repeat(300))).is_err());
    assert!(Node::open(dir.path()).unwrap().peers.is_empty());

    let mut n = Node::open(dir.path()).unwrap();
    n.transport_label = "L".repeat(30_000);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut link = CapLink {
            mtu: 4096,
            sent: Arc::new(Mutex::new(Vec::new())),
        };
        n.send_text(&mut link, &PeerRef::PublicKey([7u8; 32]), "hi")
            .await
            .unwrap();
    });
    assert!(n.outbox[0].transport_label.len() <= 128);
    let mut reopened = Node::open(dir.path()).unwrap();
    assert_eq!(reopened.outbox.len(), 1);
    reopened
        .upsert_peer([8u8; 32], Some("short".into()))
        .unwrap();
}
