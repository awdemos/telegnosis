use std::sync::{Arc, Mutex};
use std::time::Duration;

use telegnosis_node::{IngestOutcome, Node, PeerRef};
use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{
    build_ack_payload, build_message, decode_envelope, now_ms, MessageType, FLAG_ACK_REQUESTED,
};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

struct SlowMemLink {
    mtu: usize,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    delay_ms: u64,
}

impl Transport for SlowMemLink {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "slow-mem".into(),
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
        if self.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        }
        self.sent.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn send_payload_ack_type_never_requests_ack_or_enters_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    n.rate_limit_per_minute = 10_000;
    let mut link = SlowMemLink {
        mtu: 4096,
        sent: Arc::new(Mutex::new(Vec::new())),
        delay_ms: 0,
    };
    n.send_payload(
        &mut link,
        &PeerRef::PublicKey([0x22u8; 32]),
        MessageType::Ack,
        build_ack_payload([7u8; 16], 0).unwrap(),
    )
    .await
    .unwrap();
    assert!(
        n.outbox.is_empty(),
        "Ack sent via generic API must not ARQ-box"
    );
    let frames = link.sent.lock().unwrap();
    assert_eq!(frames.len(), 1);
    let env = decode_envelope(&frames[0]).unwrap();
    assert_eq!(env.header.msg_type, MessageType::Ack);
    assert_eq!(env.header.flags & FLAG_ACK_REQUESTED, 0);
}

#[test]
fn invalid_acks_do_not_spend_inbound_persistence_budget() {
    let dir = tempfile::tempdir().unwrap();
    let mut recv = Node::create(dir.path()).unwrap();
    recv.inbound_rate_per_minute = 5;
    recv.inbound_burst = 5;
    let sender = Identity::generate();
    let rpk = recv.identity().public;
    let now = now_ms();

    for i in 0..6u32 {
        let ack = build_message(
            MessageType::Ack,
            build_ack_payload([0xEEu8; 16], 0).unwrap(),
            &sender,
            Some(rpk),
            0,
            60_000,
            i,
            now,
        )
        .unwrap()
        .to_wire_bytes();
        assert!(recv.ingest_inbound(&ack).is_err());
    }

    for i in 0..5u32 {
        let txt = build_message(
            MessageType::Text,
            format!("ok {i}").into_bytes(),
            &sender,
            Some(rpk),
            0,
            60_000,
            100 + i,
            now_ms(),
        )
        .unwrap()
        .to_wire_bytes();
        assert!(matches!(
            recv.ingest_inbound(&txt).unwrap(),
            IngestOutcome::Delivered(_)
        ));
    }
    assert_eq!(recv.inbox.len(), 5);
}

#[tokio::test(flavor = "current_thread")]
async fn active_retry_lease_prevents_second_handle_duplicate_send_during_batch() {
    let dir = tempfile::tempdir().unwrap();
    let mut h1 = Node::create(dir.path()).unwrap();
    let mut h2 = Node::open(dir.path()).unwrap();
    for h in [&mut h1, &mut h2] {
        h.transport_label = "sim".into();
        h.base_backoff_ms = 1;
        h.max_attempts = 10;
        h.rate_limit_per_minute = 10_000;
    }
    let mut fast1 = SlowMemLink {
        mtu: 256,
        sent: Arc::new(Mutex::new(Vec::new())),
        delay_ms: 0,
    };
    h1.send_text(
        &mut fast1,
        &PeerRef::PublicKey([0x33u8; 32]),
        &"z".repeat(700),
    )
    .await
    .unwrap();
    assert!(h1.outbox.len() == 1 && h1.outbox[0].frames.len() >= 2);
    tokio::time::sleep(Duration::from_millis(20)).await;

    let slow_sent1: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let slow_sent2: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let mut slow1 = SlowMemLink {
        mtu: 256,
        sent: slow_sent1.clone(),
        delay_ms: 40,
    };
    let mut slow2 = SlowMemLink {
        mtu: 256,
        sent: slow_sent2.clone(),
        delay_ms: 40,
    };

    let (r1, r2) = tokio::join!(h1.retry_outbox(&mut slow1), async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        h2.retry_outbox(&mut slow2).await
    });
    assert!(r1.unwrap() >= 2);
    assert_eq!(
        r2.unwrap(),
        0,
        "second handle must not pick actively leased entry"
    );
    assert!(slow_sent1.lock().unwrap().len() >= 2);
    assert_eq!(slow_sent2.lock().unwrap().len(), 0);
}
