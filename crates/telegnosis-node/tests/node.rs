use std::str::FromStr;

use telegnosis_core::sampler::SamplerKind;
use telegnosis_core::seed::Seed;
use telegnosis_node::{Node, NodeError, PeerRef};
use telegnosis_protocol::{build_message, build_text_payload, now_ms, MessageType};
use telegnosis_transport::{loopback_pair, LinkStatus, Transport, TransportError, TransportInfo};

struct TestLink {
    mtu: usize,
    outbox: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    fail_send: bool,
}

impl TestLink {
    fn new(mtu: usize) -> (Self, std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let queue = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        (
            Self {
                mtu,
                outbox: queue.clone(),
                fail_send: false,
            },
            queue,
        )
    }
}

impl Transport for TestLink {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "test-link".into(),
            mtu: self.mtu,
            full_duplex: true,
            unidirectional: false,
            capabilities: vec![],
        }
    }
    fn status(&self) -> LinkStatus {
        if self.fail_send {
            LinkStatus::Down
        } else {
            LinkStatus::Up
        }
    }
    async fn mtu(&self) -> usize {
        self.mtu
    }
    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if self.fail_send {
            return Err(TransportError::LinkDown);
        }
        if frame.len() > self.mtu {
            return Err(TransportError::Unavailable("over mtu".into()));
        }
        self.outbox.lock().expect("lock").push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

fn pubkey_ref(node: &Node) -> PeerRef {
    PeerRef::PublicKey(node.identity().public)
}

#[test]
fn create_refuses_overwrite_and_sets_0600() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let node = Node::create(tmp.path()).expect("create");
    assert!(tmp.path().join("identity.secret").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tmp.path().join("identity.secret"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let err = Node::create(tmp.path()).expect_err("must refuse overwrite");
    assert!(matches!(err, NodeError::IdentityExists(_)));
    let reopened = Node::open(tmp.path()).expect("reopen");
    assert_eq!(reopened.identity().public, node.identity().public);
    assert_eq!(reopened.fingerprint_hex().len(), 16);
}

#[tokio::test]
async fn text_delivery_persists_inbox_and_replay_across_restart() {
    let dir_a = tempfile::tempdir().expect("a");
    let dir_b = tempfile::tempdir().expect("b");
    let mut a = Node::create(dir_a.path()).expect("a");
    let mut b = Node::create(dir_b.path()).expect("b");
    b.upsert_peer(a.identity().public, Some("alice".into()))
        .expect("upsert");

    let (mut tr_a, mut tr_b) = loopback_pair("a", "b");
    let outcome = a
        .send_text(&mut tr_a, &pubkey_ref(&b), "hello satellite")
        .await
        .expect("send");
    assert_eq!(outcome.sent_copies, 1);
    assert!(outcome.error.is_none());

    let frame = telegnosis_transport::Transport::recv(&mut tr_b)
        .await
        .expect("recv")
        .expect("frame");
    let complete = b.handle_inbound(&frame).expect("inbound");
    assert_eq!(complete, Some(frame.clone()));
    assert_eq!(b.inbox.len(), 1);
    assert_eq!(b.peers.len(), 1);
    assert_eq!(b.peers[0].name.as_deref(), Some("alice"));

    drop(b);
    let mut b2 = Node::open(dir_b.path()).expect("reopen b");
    assert_eq!(b2.inbox.len(), 1);
    let err = b2.handle_inbound(&frame).expect_err("replay must fail");
    assert!(matches!(
        err,
        NodeError::Protocol(telegnosis_protocol::ProtocolError::Duplicate)
    ));
    assert_eq!(b2.inbox.len(), 1);

    let listed = &b2.inbox[0];
    assert_eq!(listed.envelope_hex.len(), frame.len() * 2);
}

#[tokio::test]
async fn fingerprint_recipient_and_receive_authz() {
    let dir_a = tempfile::tempdir().expect("a");
    let dir_b = tempfile::tempdir().expect("b");
    let mut a = Node::create(dir_a.path()).expect("a");
    let mut b = Node::create(dir_b.path()).expect("b");

    let fp_hex = b.fingerprint_hex();
    let peer_ref = PeerRef::from_str(&fp_hex).expect("parse fingerprint");
    let (mut probe_link, _probe_q) = TestLink::new(512);
    let unknown = a.send_text(&mut probe_link, &peer_ref, "hi").await;
    assert!(matches!(unknown, Err(NodeError::UnknownPeer(_))));

    a.upsert_peer(b.identity().public, Some("bob".into()))
        .expect("upsert");
    let to_fp = PeerRef::from_str(&fp_hex).expect("parse fp");
    let (mut link_a, queue) = TestLink::new(512);
    a.send_text(&mut link_a, &to_fp, "via fingerprint")
        .await
        .expect("send via fingerprint");
    let frames = queue.lock().expect("lock").clone();
    assert_eq!(frames.len(), 1);
    assert_eq!(
        b.handle_inbound(&frames[0]).expect("inbound b"),
        Some(frames[0].clone())
    );

    let tmp_s = tempfile::tempdir().expect("s");
    let stranger = Node::create(tmp_s.path()).expect("stranger");
    let wrong_dest_msg = build_message(
        MessageType::Text,
        build_text_payload("not for you"),
        a.identity(),
        Some(stranger.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .expect("build");
    let wire = wrong_dest_msg.to_wire_bytes();
    let err = b.handle_inbound(&wire).expect_err("wrong dest rejected");
    assert!(matches!(err, NodeError::UnauthorizedRecipient));
    assert_eq!(b.inbox.len(), 1);
}

#[tokio::test]
async fn rate_limit_enforced_across_restart() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dest_dir = tempfile::tempdir().expect("dest");
    let dest = Node::create(dest_dir.path()).expect("dest node");
    let mut node = Node::create(tmp.path()).expect("node");
    node.rate_limit_per_minute = 2;
    let (mut link, _q) = TestLink::new(512);
    node.send_text(&mut link, &pubkey_ref(&dest), "one")
        .await
        .expect("first");
    node.send_text(&mut link, &pubkey_ref(&dest), "two")
        .await
        .expect("second");
    let third = node.send_text(&mut link, &pubkey_ref(&dest), "three").await;
    assert!(matches!(third, Err(NodeError::RateLimited { limit: 2 })));

    drop(node);
    let mut reopened = Node::open(tmp.path()).expect("reopen");
    reopened.rate_limit_per_minute = 2;
    let after_restart = reopened
        .send_text(&mut link, &pubkey_ref(&dest), "again")
        .await;
    assert!(matches!(
        after_restart,
        Err(NodeError::RateLimited { limit: 2 })
    ));
}

#[tokio::test]
async fn fragmentation_reassembly_out_of_order_and_duplicate() {
    let dir_a = tempfile::tempdir().expect("a");
    let dir_b = tempfile::tempdir().expect("b");
    let mut a = Node::create(dir_a.path()).expect("a");
    let mut b = Node::create(dir_b.path()).expect("b");
    let (mut link_a, queue) = TestLink::new(240);

    let long_text = "telegnosis-over-low-bandwidth-link-".repeat(30);
    assert!(long_text.len() < telegnosis_protocol::MAX_PAYLOAD_LEN);
    let outcome = a
        .send_text(&mut link_a, &pubkey_ref(&b), &long_text)
        .await
        .expect("send fragmented");
    let mut frames = queue.lock().expect("lock").clone();
    assert!(
        frames.len() > 3,
        "expected multiple fragments, got {}",
        frames.len()
    );
    assert!(frames.iter().all(|f| f.len() <= 240));
    assert_eq!(outcome.sent_copies, frames.len());
    assert!(outcome.error.is_none());

    let duplicate_outer = frames[0].clone();
    frames.reverse();
    let mut completed = Vec::new();
    for f in &frames {
        if let Some(w) = b.handle_inbound(f).expect("fragment accepted") {
            completed.push(w);
        }
    }
    // Re-delivered lone outer fragment after completion is buffered harmlessly (or ignored);
    // it can never create a second inbox entry without passing inner replay validation.
    let _ = b
        .handle_inbound(&duplicate_outer)
        .expect("lone re-delivered fragment buffered harmlessly");
    assert_eq!(b.inbox.len(), 1);
    assert_eq!(
        completed.len(),
        1,
        "must deliver exactly one complete message"
    );
    let dup_err = b
        .handle_inbound(&completed[0])
        .expect_err("inner replay rejected");
    assert!(matches!(
        dup_err,
        NodeError::Protocol(telegnosis_protocol::ProtocolError::Duplicate)
    ));
    assert_eq!(b.inbox.len(), 1);
    let decoded = telegnosis_protocol::decode_envelope(&completed[0]).expect("decode");
    assert_eq!(String::from_utf8(decoded.payload).expect("utf8"), long_text);
}

#[tokio::test]
async fn send_seed_fragmented_and_reassembled() {
    let dir_a = tempfile::tempdir().expect("a");
    let dir_b = tempfile::tempdir().expect("b");
    let mut a = Node::create(dir_a.path()).expect("a");
    let mut b = Node::create(dir_b.path()).expect("b");
    let (mut link, queue) = TestLink::new(230);
    let seed = Seed::new(0.285, 0.01, 1.0).expect("seed");
    a.send_seed(
        &mut link,
        &pubkey_ref(&b),
        &seed,
        SamplerKind::RuleOfThirds,
        1,
    )
    .await
    .expect("send seed");
    let frames = queue.lock().expect("lock").clone();
    for f in &frames {
        let _ = b.handle_inbound(f).expect("handle");
    }
    assert_eq!(b.inbox.len(), 1);
}

#[tokio::test]
async fn outbox_retries_persist_and_expire() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dest_dir = tempfile::tempdir().expect("dest");
    let dest = Node::create(dest_dir.path()).expect("dest node");
    let mut node = Node::create(tmp.path()).expect("node");
    node.base_backoff_ms = 0;

    let (mut link, queue) = TestLink::new(512);
    link.fail_send = true;
    let outcome = node
        .send_text(&mut link, &pubkey_ref(&dest), "queued while link down")
        .await
        .expect("send returns outcome with queued error");
    assert!(outcome.error.is_some());
    assert_eq!(outcome.sent_copies, 0);
    assert_eq!(node.outbox.len(), 1);
    assert_eq!(node.outbox[0].attempts, 1);

    drop(node);
    let mut reopened = Node::open(tmp.path()).expect("reopen");
    reopened.base_backoff_ms = 0;
    assert_eq!(reopened.outbox.len(), 1);

    let (mut good_link, _good_q) = TestLink::new(512);
    good_link.outbox = queue.clone();
    let sent = reopened.retry_outbox(&mut good_link).await.expect("retry");
    assert_eq!(sent, 1);
    assert_eq!(
        reopened.outbox.len(),
        1,
        "unacknowledged entry stays queued until ACKed"
    );
    assert_eq!(queue.lock().expect("lock").len(), 1);

    let ack_payload = telegnosis_protocol::build_ack_payload(
        hex::decode(&outcome.msg_id_hex)
            .unwrap()
            .try_into()
            .unwrap(),
        0,
    )
    .unwrap();
    let ack_wire = telegnosis_protocol::build_message(
        telegnosis_protocol::MessageType::Ack,
        ack_payload,
        dest.identity(),
        Some(reopened.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    reopened.handle_inbound(&ack_wire).expect("ack accepted");
    assert!(
        reopened.outbox.is_empty(),
        "ACK removes matching outbox entry"
    );

    let (mut failing, _fail_q) = TestLink::new(512);
    failing.fail_send = true;
    reopened.max_attempts = 2;
    reopened
        .send_text(&mut failing, &pubkey_ref(&dest), "will expire")
        .await
        .expect("send queued");
    reopened.retry_outbox(&mut failing).await.expect("retry 1");
    reopened.retry_outbox(&mut failing).await.expect("retry 2");
    let expired_entries = reopened.outbox.iter().filter(|e| e.expired).count();
    assert_eq!(
        expired_entries, 1,
        "expired entries are marked, not dropped"
    );
}

#[test]
fn ack_for_unknown_message_is_rejected() {
    let tmp = tempfile::tempdir().expect("tmp");
    let mut node = Node::create(tmp.path()).expect("node");
    let other = Node::create(tempfile::tempdir().expect("o").path()).expect("other");
    let ack = telegnosis_protocol::build_ack_payload([9u8; 16], 0).unwrap();
    let msg = build_message(
        MessageType::Ack,
        ack,
        other.identity(),
        Some(node.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .expect("build ack");
    let err = node
        .handle_inbound(&msg.to_wire_bytes())
        .expect_err("unknown ack rejected");
    assert!(matches!(err, NodeError::UnknownAck));
}

#[test]
fn corrupt_and_bad_signature_rejected_without_inbox_entry() {
    let tmp = tempfile::tempdir().expect("tmp");
    let mut node = Node::create(tmp.path()).expect("node");
    let mut wire = build_message(
        MessageType::Text,
        b"test".to_vec(),
        node.identity(),
        Some(node.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .expect("build")
    .to_wire_bytes();
    wire[40] ^= 1;
    assert!(node.handle_inbound(&wire).is_err());
    assert!(node.inbox.is_empty());
}
