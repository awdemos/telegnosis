use std::str::FromStr;
use std::sync::{Arc, Mutex};

use telegnosis_node::{Node, NodeError, PeerRef};
use telegnosis_protocol::crypto::{sign_identity, Identity};
use telegnosis_protocol::{
    build_ack_payload, build_message, decode_envelope, encode_envelope, now_ms, validate_received,
    MessageHeader, MessageType, ProtocolError, FLAG_FRAGMENT,
};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

struct TestLink {
    mtu: usize,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    fail_after: Option<usize>,
}

impl TestLink {
    fn new(mtu: usize) -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                mtu,
                sent: sent.clone(),
                fail_after: None,
            },
            sent,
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
        LinkStatus::Up
    }
    async fn mtu(&self) -> usize {
        self.mtu
    }
    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        let mut s = self.sent.lock().expect("lock");
        if let Some(limit) = self.fail_after {
            if s.len() >= limit {
                return Err(TransportError::LinkDown);
            }
        }
        if frame.len() > self.mtu {
            return Err(TransportError::Unavailable("over mtu".into()));
        }
        s.push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

fn to_pk(n: &Node) -> PeerRef {
    PeerRef::PublicKey(n.identity().public)
}

fn build_outer_fragment(
    sender: &Identity,
    template: &MessageHeader,
    group_msg_id: [u8; 16],
    index: u16,
    total: u16,
    chunk: &[u8],
) -> Vec<u8> {
    let mut fh = template.clone();
    fh.flags |= FLAG_FRAGMENT;
    fh.msg_id = group_msg_id;
    fh.msg_id[14..16].copy_from_slice(&index.to_le_bytes());
    fh.sender = sender.public;
    let payload = {
        let mut p = Vec::with_capacity(4 + chunk.len());
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&total.to_le_bytes());
        p.extend_from_slice(chunk);
        p
    };
    fh.payload_len = payload.len() as u32;
    let sig = sign_identity(&fh.encode_header_bytes(), &payload, sender);
    encode_envelope(&fh, &payload, sig)
}

#[tokio::test]
async fn cross_sender_fragment_injection_cannot_poison_victim_group() {
    let da = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let mut a = Node::create(da.path()).unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let (mut link_a, sent_q) = TestLink::new(240);
    let long_text = "fragmented message body for cross-sender attack ".repeat(12);
    a.send_text(&mut link_a, &to_pk(&b), &long_text)
        .await
        .expect("send");
    let victim_frames = sent_q.lock().unwrap().clone();
    assert!(victim_frames.len() > 4);

    // Attacker observes victim outer header and tries to inject junk into missing slots.
    let attacker = Identity::generate();
    let env0 = decode_envelope(&victim_frames[0]).unwrap();
    let mut attacker_frames = Vec::new();
    for idx in 0..(victim_frames.len() as u16) {
        attacker_frames.push(build_outer_fragment(
            &attacker,
            &env0.header,
            env0.header.msg_id,
            idx,
            env0.header.msg_id.len() as u16, // bogus total (16 != real total)
            b"junk-chunk",
        ));
    }

    // Interleave attacker frames before victim frames.
    let mut completed = None;
    for af in &attacker_frames {
        let _ = b.handle_inbound(af);
    }
    for vf in &victim_frames {
        if let Some(w) = b.handle_inbound(vf).expect("victim fragment accepted") {
            completed = Some(w);
        }
    }
    let wire = completed.expect("victim message still reassembles cleanly");
    let (_, payload) = validate_received(&wire, now_ms(), None).unwrap();
    assert_eq!(String::from_utf8(payload).unwrap(), long_text);
    assert_eq!(b.inbox.len(), 1);
}

#[tokio::test]
async fn malformed_fragment_flood_cannot_evict_replay_or_poison_disk() {
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let sender = Identity::generate();

    let victim = build_message(
        MessageType::Text,
        b"victim message".to_vec(),
        &sender,
        Some(b.identity().public),
        0,
        3_600_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    b.handle_inbound(&victim).expect("victim delivered");
    assert_eq!(b.inbox.len(), 1);

    // Malformed fragments (payload < 4 bytes) from a valid attacker key. Each is
    // independently rejected pre-state; 64 proves no replay/eviction/disk mutation.
    for i in 0..64u32 {
        let mut h = MessageHeader {
            version: 1,
            msg_type: MessageType::Text,
            flags: FLAG_FRAGMENT,
            msg_id: i.to_le_bytes().repeat(4).try_into().unwrap(),
            session_id: [3u8; 8],
            seq: i,
            sender: sender.public,
            dest: b.identity().public,
            created_ms: now_ms(),
            expires_ms: now_ms() + 60_000,
            payload_len: 1,
        };
        h.msg_id = [0u8; 16];
        h.msg_id[0..4].copy_from_slice(&i.to_le_bytes());
        let p = vec![0xAAu8]; // too short for parse_fragment
        h.payload_len = 1;
        let sig = sign_identity(&h.encode_header_bytes(), &p, &sender);
        let frame = encode_envelope(&h, &p, sig);
        let _ = b.handle_inbound(&frame);
    }

    // Live node still rejects replay of victim M1.
    assert!(matches!(
        b.handle_inbound(&victim),
        Err(NodeError::Protocol(ProtocolError::Duplicate))
    ));
    drop(b);
    let b2 = Node::open(db.path()).expect("reopen");
    assert_eq!(b2.inbox.len(), 1, "no junk inbox entries persisted");
}

#[test]
fn concurrent_node_handles_do_not_clobber_state_or_tmp_files() {
    let dir = tempfile::tempdir().unwrap();
    let seed_node = Node::create(dir.path()).unwrap();
    let sender_secret = seed_node.identity().secret;
    let sender_id = Identity::from_secret(sender_secret);
    let dest_pk = sender_id.public;
    drop(seed_node);

    let num_threads = 4usize;
    let per_thread = 15usize;
    let dir_path = dir.path().to_path_buf();
    std::thread::scope(|s| {
        for t in 0..num_threads {
            let d = dir_path.clone();
            let secret = sender_secret;
            s.spawn(move || {
                let sender_id = Identity::from_secret(secret);
                let mut handle = Node::open(&d).expect("open handle");
                for j in 0..per_thread {
                    let msg = build_message(
                        MessageType::Text,
                        format!("thread {t} msg {j}").into_bytes(),
                        &sender_id,
                        Some(dest_pk),
                        0,
                        3_600_000,
                        (t * 100 + j) as u32,
                        now_ms(),
                    )
                    .unwrap()
                    .to_wire_bytes();
                    handle
                        .handle_inbound(&msg)
                        .expect("handle_inbound in thread");
                }
            });
        }
    });

    let reopened = Node::open(dir.path()).expect("final open");
    assert_eq!(
        reopened.inbox.len(),
        num_threads * per_thread,
        "inbox must contain every message from all concurrent handles"
    );
    // No stray temp files left behind.
    let tmp_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(tmp_files.is_empty(), "stray tmp files: {tmp_files:?}");
}

#[cfg(unix)]
#[test]
fn persist_failure_rolls_back_memory_so_redelivery_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Node::create(dir.path()).unwrap();
    let sender = Identity::generate();
    let msg = build_message(
        MessageType::Text,
        b"durable".to_vec(),
        &sender,
        Some(b.identity().public),
        0,
        3_600_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();

    // Replace state.json with a directory so atomic rename fails on all POSIX systems.
    std::fs::remove_file(dir.path().join("state.json")).unwrap();
    std::fs::create_dir(dir.path().join("state.json")).unwrap();
    assert!(
        b.handle_inbound(&msg).is_err(),
        "persist failure surfaces Err"
    );
    assert_eq!(b.inbox.len(), 0, "memory rolled back after failed persist");

    std::fs::remove_dir(dir.path().join("state.json")).unwrap();
    let delivered = b.handle_inbound(&msg).expect("redelivery now succeeds");
    assert!(delivered.is_some());
    assert_eq!(Node::open(dir.path()).unwrap().inbox.len(), 1);
}

#[tokio::test]
async fn peers_growth_capped_and_malformed_payloads_not_stored() {
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();

    // Malformed typed payloads rejected before peer/inbox creation.
    for (mt, payload) in [
        (MessageType::Text, vec![0xFF, 0xFE]),
        (MessageType::SeedAnnouncement, vec![1, 2, 3]),
        (MessageType::Ack, vec![0u8; 3]),
        (MessageType::Error, vec![1, 0xFF]),
    ] {
        let msg = build_message(
            mt,
            payload,
            &Identity::generate(),
            None,
            0,
            60_000,
            1,
            now_ms(),
        )
        .unwrap()
        .to_wire_bytes();
        assert!(b.handle_inbound(&msg).is_err());
    }
    assert!(b.inbox.is_empty());
    assert!(b.peers.is_empty());

    // Peers cap enforced across distinct senders.
    for i in 0..260u32 {
        let id = Identity::generate();
        let msg = build_message(
            MessageType::Text,
            b"ping".to_vec(),
            &id,
            Some(b.identity().public),
            0,
            60_000,
            i,
            now_ms(),
        )
        .unwrap()
        .to_wire_bytes();
        b.handle_inbound(&msg).expect("valid from new peer");
    }
    assert!(b.peers.len() <= 256);
    let reopened = Node::open(db.path()).unwrap();
    assert!(reopened.peers.len() <= 256);
    assert_eq!(reopened.inbox.len(), 260);
}

#[tokio::test]
async fn outbox_full_checked_before_any_frames_sent() {
    let dir = tempfile::tempdir().unwrap();
    let dest = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    let n0 = Node::create(dir.path()).unwrap();
    drop(n0);
    let fixture: Vec<telegnosis_node::OutboxEntry> = (0..256)
        .map(|i| outbox_fixture_entry(i, dest.identity().public))
        .collect();
    write_outbox_fixture(dir.path(), &fixture);
    let mut n = Node::open(dir.path()).unwrap();
    n.rate_limit_per_minute = 1_000;
    assert_eq!(n.outbox.len(), 256);

    let (mut partial_link, sent_q) = TestLink::new(240);
    partial_link.fail_after = Some(2); // would fail after emitting 2 fragments
    let res = n
        .send_text(&mut partial_link, &to_pk(&dest), &"x".repeat(1_500))
        .await;
    assert!(matches!(res, Err(NodeError::OutboxFull)));
    assert!(
        sent_q.lock().unwrap().is_empty(),
        "no fragments may be emitted when outbox cannot queue retries"
    );
}

#[tokio::test]
async fn ack_clears_outbox_and_unknown_ack_leaves_no_trace() {
    let db = tempfile::tempdir().unwrap();
    let da = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let a = Node::create(da.path()).unwrap();

    let (mut down_link, _q) = TestLink::new(512);
    down_link.fail_after = Some(0);
    b.base_backoff_ms = 60_000;
    let outcome = b
        .send_text(&mut down_link, &to_pk(&a), "queued awaiting ack")
        .await
        .unwrap();
    assert_eq!(b.outbox.len(), 1);

    let ack = build_ack_payload(
        hex::decode(&outcome.msg_id_hex)
            .unwrap()
            .try_into()
            .unwrap(),
        0,
    )
    .unwrap();
    let ack_wire = build_message(
        MessageType::Ack,
        ack,
        a.identity(),
        Some(b.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    b.handle_inbound(&ack_wire).expect("valid ack accepted");
    assert!(b.outbox.is_empty(), "ACK must clear matching outbox entry");

    let bad_ack = build_ack_payload([0x77u8; 16], 0).unwrap();
    let bad_wire = build_message(
        MessageType::Ack,
        bad_ack,
        a.identity(),
        Some(b.identity().public),
        0,
        60_000,
        2,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let before_inbox = b.inbox.len();
    assert!(matches!(
        b.handle_inbound(&bad_wire),
        Err(NodeError::UnknownAck)
    ));
    assert_eq!(b.inbox.len(), before_inbox);
    let reopened = Node::open(db.path()).unwrap();
    assert_eq!(reopened.inbox.len(), before_inbox);
}

#[tokio::test]
async fn clock_rollback_rate_lockout_and_unknown_peer_budget() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::create(dir.path()).unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let dest = Node::create(dest_dir.path()).unwrap();

    // Seed future timestamps directly in state.json.
    let future = now_ms() + 3_600_000;
    let state_json = serde_json::json!({
        "seq": 0,
        "peers": [],
        "inbox": [],
        "outbox": [],
        "seen_ids": [],
        "sent_ids": [],
        "send_times": [future, future]
    });
    std::fs::write(
        dir.path().join("state.json"),
        serde_json::to_vec(&state_json).unwrap(),
    )
    .unwrap();

    drop(n);
    let mut n = Node::open(dir.path()).unwrap();
    n.rate_limit_per_minute = 1;

    // Unknown peer must not consume budget either.
    let unknown_fp = PeerRef::from_str("abcdabcdabcdabcd").unwrap();
    let (mut link, _q) = TestLink::new(512);
    assert!(matches!(
        n.send_text(&mut link, &unknown_fp, "nope").await,
        Err(NodeError::UnknownPeer(_))
    ));
    // Now a single valid send must succeed despite future timestamps and prior unknown attempt.
    n.send_text(&mut link, &to_pk(&dest), "should pass")
        .await
        .expect("send succeeds after rollback/future cleanup");
}

#[tokio::test]
async fn fragment_limit_error_consumes_no_rate_budget_and_4096_payload_at_mtu256_reported_cleanly()
{
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    let dest = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    n.rate_limit_per_minute = 1;
    let (mut link256, _q) = TestLink::new(256);

    let text = "x".repeat(telegnosis_protocol::MAX_PAYLOAD_LEN);
    let err = n.send_text(&mut link256, &to_pk(&dest), &text).await;
    assert!(matches!(err, Err(NodeError::FragmentLimitExceeded { .. })));

    // Rate budget must NOT have been consumed by the rejected 4096-byte attempt.
    n.send_text(&mut link256, &to_pk(&dest), "small fits")
        .await
        .expect("rate budget still available");
}

/// Transport that returns Ok(()) on every send but silently drops the calls at
/// `drop_calls` indices (simulating RF loss after the transport accepts a frame).
struct SilentDropLink {
    mtu: usize,
    call_idx: usize,
    drop_calls: std::collections::HashSet<usize>,
    outbox: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for SilentDropLink {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "silent-drop".into(),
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
        let idx = self.call_idx;
        self.call_idx += 1;
        if self.drop_calls.contains(&idx) {
            return Ok(()); // silent RF drop
        }
        self.outbox.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

#[tokio::test]
async fn partial_silent_fragment_loss_recovered_by_arq_retry_and_ack() {
    let da = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let mut a = Node::create(da.path()).unwrap();
    let mut b = Node::create(db.path()).unwrap();
    a.base_backoff_ms = 0; // immediate retry eligibility for test

    let queue = Arc::new(Mutex::new(Vec::new()));
    let mut link = SilentDropLink {
        mtu: 240,
        call_idx: 0,
        drop_calls: [1usize].into_iter().collect(), // fragment index 1 silently dropped
        outbox: queue.clone(),
    };

    let text = "silent loss recovery payload ".repeat(25);
    let outcome = a
        .send_text(&mut link, &to_pk(&b), &text)
        .await
        .expect("send");
    // Transport returned Ok(()) on every call, so sender thinks all were handed off.
    assert!(outcome.error.is_none());
    assert!(outcome.sent_copies > 1);

    let first_pass: Vec<Vec<u8>> = std::mem::take(&mut *queue.lock().unwrap());
    assert!(first_pass.len() > 3);
    let mut completed = None;
    for f in &first_pass {
        if let Some(w) = b.handle_inbound(f).expect("first pass fragments") {
            completed = Some(w);
        }
    }
    assert!(
        completed.is_none(),
        "missing fragment must prevent completion on first pass"
    );

    // ARQ retry retransmits the message; missing fragment arrives, group completes.
    let retried = a.retry_outbox(&mut link).await.expect("retry_outbox");
    assert!(retried > 0, "at least one frame retransmitted");
    let second_pass: Vec<Vec<u8>> = std::mem::take(&mut *queue.lock().unwrap());
    for f in &second_pass {
        if let Some(w) = b.handle_inbound(f).expect("second pass fragments") {
            completed = Some(w);
        }
    }
    let wire = completed.expect("message completed after ARQ retry");
    let (_, payload) = validate_received(&wire, now_ms(), None).unwrap();
    assert_eq!(String::from_utf8(payload).unwrap(), text);
    assert_eq!(b.inbox.len(), 1);

    // B sends an ACK back over a clean link and A clears its outbox.
    let mut clean = SilentDropLink {
        mtu: 512,
        call_idx: 0,
        drop_calls: Default::default(),
        outbox: queue.clone(),
    };
    b.send_ack(
        &mut clean,
        a.identity().public,
        telegnosis_protocol::decode_envelope(&wire)
            .unwrap()
            .header
            .msg_id,
    )
    .await
    .expect("send_ack");
    let ack_frame = {
        let mut q = queue.lock().unwrap();
        q.pop().expect("ack queued")
    };
    a.handle_inbound(&ack_frame).expect("ack handled");
    assert!(
        a.outbox.is_empty(),
        "outbox cleared after end-to-end ARQ ack"
    );
}

fn outbox_fixture_entry(i: usize, dest: [u8; 32]) -> telegnosis_node::OutboxEntry {
    telegnosis_node::OutboxEntry {
        msg_id_hex: format!("{i:032x}"),
        frames: vec![{
            static FX: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
            FX.get_or_init(|| {
                build_message(
                    MessageType::Text,
                    b"fx".to_vec(),
                    &Identity::generate(),
                    None,
                    0,
                    3_600_000,
                    1,
                    now_ms(),
                )
                .unwrap()
                .to_wire_bytes()
            })
            .clone()
        }],
        attempts: 1,
        next_retry_ms: now_ms() + 60_000_000,
        last_error: None,
        expired: false,
        created_ms: now_ms(),
        transport_label: String::new(),
        dest,
        claim_token: 0,
        claim_until_ms: 0,
        max_attempts: 4,
    }
}

fn write_outbox_fixture(dir: &std::path::Path, entries: &[telegnosis_node::OutboxEntry]) {
    let p = dir.join("state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["outbox"] = serde_json::to_value(entries).unwrap();
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
}
