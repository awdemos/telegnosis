use std::sync::{Arc, Mutex};

use telegnosis_node::{Node, NodeError, PeerRef};
use telegnosis_protocol::crypto::{sign_identity, Identity};
use telegnosis_protocol::{
    build_ack_payload, build_message, decode_envelope, encode_envelope, now_ms, MessageHeader,
    MessageType, FLAG_FRAGMENT,
};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

fn to_pk(n: &Node) -> PeerRef {
    PeerRef::PublicKey(n.identity().public)
}

struct MemoryLink {
    mtu: usize,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MemoryLink {
    fn new(mtu: usize) -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let f = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                mtu,
                frames: f.clone(),
            },
            f,
        )
    }
}

impl Transport for MemoryLink {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "mem".into(),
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
        if frame.len() > self.mtu {
            return Err(TransportError::Unavailable("over mtu".into()));
        }
        self.frames.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

fn make_ack(signer: &Identity, dest: Option<[u8; 32]>, acked: [u8; 16], status: u8) -> Vec<u8> {
    build_message(
        MessageType::Ack,
        build_ack_payload(acked, status).unwrap(),
        signer,
        dest,
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes()
}

#[tokio::test]
async fn forged_ack_from_unrelated_key_broadcast_or_status1_never_clears_outbox() {
    let da = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let dm = tempfile::tempdir().unwrap();
    let mut a = Node::create(da.path()).unwrap();
    let b = Node::create(db.path()).unwrap();
    let mallory = Node::create(dm.path()).unwrap();
    a.rate_limit_per_minute = 100;

    let (mut link, _q) = MemoryLink::new(512);
    let out = a
        .send_text(&mut link, &to_pk(&b), "secret to B")
        .await
        .unwrap();
    assert_eq!(a.outbox.len(), 1);
    let acked_id: [u8; 16] = hex::decode(&out.msg_id_hex).unwrap().try_into().unwrap();

    // 1. ACK signed by Mallory (not B).
    let m_ack = make_ack(mallory.identity(), Some(a.identity().public), acked_id, 0);
    assert!(matches!(
        a.handle_inbound(&m_ack),
        Err(NodeError::InvalidAck(_))
    ));
    assert_eq!(a.outbox.len(), 1, "forged ACK must not clear outbox");

    // 2. Broadcast ACK signed by B.
    let b_bcast = make_ack(b.identity(), None, acked_id, 0);
    assert!(matches!(
        a.handle_inbound(&b_bcast),
        Err(NodeError::InvalidAck(_))
    ));
    assert_eq!(a.outbox.len(), 1);

    // 3. Error status=1 ACK from B.
    let b_err = make_ack(b.identity(), Some(a.identity().public), acked_id, 1);
    assert!(matches!(
        a.handle_inbound(&b_err),
        Err(NodeError::InvalidAck(_))
    ));
    assert_eq!(a.outbox.len(), 1);

    // Forged ACKs left no inbox/replay trace on disk.
    assert!(a.inbox.is_empty());
    assert_eq!(Node::open(da.path()).unwrap().inbox.len(), 0);

    // 4. Legitimate status=0 ACK from B to A clears it.
    let b_ok = make_ack(b.identity(), Some(a.identity().public), acked_id, 0);
    a.handle_inbound(&b_ok).expect("legit ack accepted");
    assert!(a.outbox.is_empty());
}

#[tokio::test]
async fn concurrent_phase3_cannot_exceed_256_outbox_cap() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Node::create(dir.path()).unwrap();
    let dest_pk = [0x42u8; 32];
    drop(seed);
    let fixture: Vec<telegnosis_node::OutboxEntry> = (0..255)
        .map(|i| telegnosis_node::OutboxEntry {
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
            dest: dest_pk,
            claim_token: 0,
            claim_until_ms: 0,
            max_attempts: 4,
        })
        .collect();
    let state_path = dir.path().join("state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    v["outbox"] = serde_json::to_value(&fixture).unwrap();
    std::fs::write(&state_path, serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(Node::open(dir.path()).unwrap().outbox.len(), 255);

    let dir_path = dir.path().to_path_buf();
    let ok_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::scope(|s| {
        for _ in 0..16 {
            let d = dir_path.clone();
            let ok_c = ok_count.clone();
            s.spawn(move || {
                let mut h = Node::open(&d).unwrap();
                h.rate_limit_per_minute = 100_000;
                h.base_backoff_ms = 60_000;
                h.max_attempts = 4;
                let mut link = MemoryLink::new(512).0;
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                if rt
                    .block_on(h.send_text(&mut link, &PeerRef::PublicKey(dest_pk), "race"))
                    .is_ok()
                {
                    ok_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
    });
    let final_node = Node::open(dir.path()).unwrap();
    assert!(
        final_node.outbox.len() <= 256,
        "outbox exceeded 256: {}",
        final_node.outbox.len()
    );
    assert_eq!(final_node.outbox.len(), 256);
    // Only 1 of the 16 concurrent sends could take the final 256th slot.
    assert_eq!(ok_count.load(std::sync::atomic::Ordering::Relaxed), 1);

    // Verify hex string frame serialization in JSON (compact, not numeric byte arrays).
    let raw = std::fs::read_to_string(dir.path().join("state.json")).unwrap();
    assert!(
        raw.contains("\"frames\":[\""),
        "expected hex string frames in state.json"
    );
}

#[tokio::test]
async fn early_ack_during_phase2_is_not_resurrected_by_send_phase3() {
    let dir = tempfile::tempdir().unwrap();
    let a = Node::create(dir.path()).unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let b = Node::create(b_dir.path()).unwrap();
    let dir_a = dir.path().to_path_buf();
    let pk_b = b.identity().public;
    drop(a);

    // Transport that on its first send builds a valid ACK via a second handle and feeds it to B->A.
    struct AckDuringSend {
        mtu: usize,
        other: Arc<Mutex<Node>>,
        a_dir: std::path::PathBuf,
        b_id: Identity,
        a_pk: [u8; 32],
        sent: usize,
        fail_on_second: bool,
    }
    impl Transport for AckDuringSend {
        fn info(&self) -> TransportInfo {
            TransportInfo {
                name: "ack-link".into(),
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
        async fn send(&mut self, _frame: &[u8]) -> Result<(), TransportError> {
            self.sent += 1;
            // On first frame of our new message, look up the Phase-1 reserved inner msg_id
            // on disk and inject a valid recipient ACK before remaining frames are sent.
            if self.sent == 1 {
                let a_pk = self.a_pk;
                let latest_id = {
                    let disk_view = Node::open(&self.a_dir).unwrap();
                    disk_view.outbox.last().map(|e| e.msg_id_hex.clone())
                };
                if let Some(id_hex) = latest_id {
                    let id: [u8; 16] = hex::decode(id_hex).unwrap().try_into().unwrap();
                    let ack = make_ack(&self.b_id, Some(a_pk), id, 0);
                    let mut h = self.other.lock().unwrap();
                    h.handle_inbound(&ack).unwrap();
                }
            }
            if self.fail_on_second && self.sent == 2 {
                return Err(TransportError::LinkDown);
            }
            Ok(())
        }
        async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
            Ok(None)
        }
    }

    for fail_second in [false, true] {
        let a = Node::open(&dir_a).unwrap();
        let pk_a = a.identity().public;
        drop(a);
        let other_handle = Node::open(&dir_a).unwrap();
        let mut node_a = Node::open(&dir_a).unwrap();
        node_a.rate_limit_per_minute = 1_000;
        let mut link = AckDuringSend {
            mtu: 240, // small mtu so long text fragments into >= 2 frames for fail_second case
            other: Arc::new(Mutex::new(other_handle)),
            a_dir: dir_a.clone(),
            b_id: b.identity().clone(),
            a_pk: pk_a,
            sent: 0,
            fail_on_second: fail_second,
        };
        let text = if fail_second {
            "fragmented text that will ack on first frame then fail".repeat(6)
        } else {
            "unfragmented ack race".into()
        };
        let _ = node_a
            .send_text(&mut link, &PeerRef::PublicKey(pk_b), &text)
            .await
            .unwrap();
        let reloaded = Node::open(&dir_a).unwrap();
        assert!(
            reloaded.outbox.is_empty(),
            "early ACK must not be undone by Phase 3 push"
        );
    }
}

#[tokio::test]
async fn retry_claim_lease_prevents_double_pick_under_slow_phase2() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    n.base_backoff_ms = 0; // initial retry entry due immediately at send time
    n.max_attempts = 10;
    let dest = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    let (mut link, q) = MemoryLink::new(512);
    n.send_text(&mut link, &to_pk(&dest), "lease test")
        .await
        .unwrap();
    assert_eq!(n.outbox[0].attempts, 1);
    let dir_path = dir.path().to_path_buf();
    drop(n);

    struct SlowLink {
        mtu: usize,
        q: Arc<Mutex<Vec<Vec<u8>>>>,
        delay_ms: u64,
    }
    impl Transport for SlowLink {
        fn info(&self) -> TransportInfo {
            TransportInfo {
                name: "slow".into(),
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
        async fn send(&mut self, f: &[u8]) -> Result<(), TransportError> {
            tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
            self.q.lock().unwrap().push(f.to_vec());
            Ok(())
        }
        async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
            Ok(None)
        }
    }

    let t1 = tokio::spawn({
        let d = dir_path.clone();
        let q = q.clone();
        async move {
            let mut h = Node::open(d).unwrap();
            h.base_backoff_ms = 10;
            h.max_attempts = 10;
            let mut slow = SlowLink {
                mtu: 512,
                q,
                delay_ms: 400,
            };
            h.retry_outbox(&mut slow).await.unwrap()
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let sent_by_second = {
        let mut h2 = Node::open(&dir_path).unwrap();
        h2.base_backoff_ms = 10;
        h2.max_attempts = 10;
        let mut fast = MemoryLink::new(512).0;
        h2.retry_outbox(&mut fast).await.unwrap()
    };
    let sent_by_first = t1.await.unwrap();
    assert_eq!(sent_by_first, 1, "first caller retried 1 frame");
    assert_eq!(
        sent_by_second, 0,
        "second caller must NOT double-pick claimed entry"
    );
    let reloaded = Node::open(&dir_path).unwrap();
    assert_eq!(
        reloaded.outbox[0].attempts, 2,
        "attempts incremented exactly once"
    );
}

#[test]
fn same_sender_session_reuse_interleaved_groups_isolated_by_msgid_prefix() {
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let sender = Identity::generate();

    // Two distinct inner messages sharing the SAME session_id, each needing 2 fragments.
    let mk_inner = |text: &str, sid: [u8; 8]| -> SignedInner {
        let payload = text.as_bytes().to_vec();
        let mut h = MessageHeader {
            version: 1,
            msg_type: MessageType::Text,
            flags: 0,
            msg_id: [0u8; 16],
            session_id: sid,
            seq: 1,
            sender: sender.public,
            dest: b.identity().public,
            created_ms: now_ms(),
            expires_ms: now_ms() + 60_000,
            payload_len: payload.len() as u32,
        };
        // deterministic distinct msg_id via fixed bytes derived from text
        for (i, byte) in text.bytes().take(16).enumerate() {
            h.msg_id[i] = byte;
        }
        h.msg_id[0] = h.msg_id[0].wrapping_add(1);
        let sig = sign_identity(&h.encode_header_bytes(), &payload, &sender);
        let wire = encode_envelope(&h, &payload, sig);
        SignedInner { header: h, wire }
    };
    let sid = [0x55u8; 8];
    let m1 = mk_inner("MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM", sid);
    let m2 = mk_inner("NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN", sid);
    assert_ne!(m1.header.msg_id, m2.header.msg_id);

    let mk_outer_frag = |inner: &SignedInner, idx: u16, total: u16| -> Vec<u8> {
        let mid = inner.wire.len().div_ceil(2);
        let chunks = [&inner.wire[..mid], &inner.wire[mid..]];
        let chunk = chunks[idx as usize];
        let mut fh = inner.header.clone();
        fh.flags |= FLAG_FRAGMENT;
        fh.msg_id[0] ^= 0xFF;
        fh.msg_id[14..16].copy_from_slice(&idx.to_le_bytes());
        let p = telegnosis_protocol::serialize_fragment(idx, total, chunk);
        fh.payload_len = p.len() as u32;
        let sig = sign_identity(&fh.encode_header_bytes(), &p, &sender);
        encode_envelope(&fh, &p, sig)
    };
    // Interleave across M1 and M2.
    let order = vec![
        mk_outer_frag(&m1, 0, 2),
        mk_outer_frag(&m2, 1, 2),
        mk_outer_frag(&m2, 0, 2),
        mk_outer_frag(&m1, 1, 2),
    ];
    let mut got = Vec::new();
    for f in &order {
        if let Some(w) = b.handle_inbound(f).expect("fragment accepted") {
            got.push(w);
        }
    }
    assert_eq!(
        got.len(),
        2,
        "both M1 and M2 should reassemble cleanly despite interleaving"
    );
    assert_eq!(b.inbox.len(), 2);
}

struct SignedInner {
    header: MessageHeader,
    wire: Vec<u8>,
}

#[tokio::test]
async fn send_ack_seq_monotonic_across_transactions() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    let (mut link, q) = MemoryLink::new(512);
    for i in 0..4u8 {
        n.send_ack(&mut link, [0x33; 32], [i; 16]).await.unwrap();
        n.upsert_peer([0x55; 32], None).unwrap(); // triggers reload from disk
    }
    let seqs: Vec<u32> = q
        .lock()
        .unwrap()
        .iter()
        .map(|f| decode_envelope(f).unwrap().header.seq)
        .collect();
    let mut dedup = seqs.clone();
    dedup.sort_unstable();
    dedup.dedup();
    assert_eq!(
        seqs.len(),
        dedup.len(),
        "seq values must be unique and monotonic: {seqs:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn state_permissions_normalized_and_non_regular_files_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("private-node");
    let mut n = Node::create(&dir).unwrap();
    let mode = |p: std::path::PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode(dir.join("state.json")),
        0o600,
        "state.json must be 0600"
    );
    assert_eq!(mode(dir.clone()), 0o700, "created node dir must be 0700");
    std::fs::set_permissions(
        dir.join("state.json"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    n.upsert_peer([0x11; 32], None).unwrap();
    assert_eq!(mode(dir.join("state.json")), 0o600, "persist restores 0600");

    // Symlink to /dev/zero is rejected immediately as non-regular file (no OOM).
    std::fs::remove_file(dir.join("state.json")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", dir.join("state.json")).unwrap();
    assert!(Node::open(&dir).is_err());
}

#[tokio::test]
async fn expiry_horizon_and_loaded_state_normalization() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    let sender = Identity::generate();
    let long_ttl = 100 * 365 * 24 * 3600 * 1000u64;
    let wire = build_message(
        MessageType::Text,
        b"century".to_vec(),
        &sender,
        Some(n.identity().public),
        0,
        long_ttl,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    assert!(
        n.handle_inbound(&wire).is_err(),
        "default node rejects century expiry horizon"
    );
    n.max_accepted_ttl_ms = long_ttl + 10_000;
    assert!(n
        .handle_inbound(&wire)
        .expect("raised horizon accepts")
        .is_some());

    // Oversized loaded peers/outbox normalized down to caps.
    let mut state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("state.json")).unwrap())
            .unwrap();
    let peer_arr = serde_json::Value::Array((0..400).map(|i| serde_json::json!({"public_key": vec![i as u8; 32], "fingerprint_hex": "", "name": null, "last_seen_ms": i, "beacon_count": 0})).collect());
    state["peers"] = peer_arr;
    std::fs::write(
        dir.path().join("state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
    let n2 = Node::open(dir.path()).unwrap();
    assert!(
        n2.peers.len() <= 256,
        "loaded peers normalized to <=256, got {}",
        n2.peers.len()
    );
}

#[tokio::test]
async fn single_attacker_owner_cannot_evict_victim_partial_group() {
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let alice = Identity::generate();
    let mallory = Identity::generate();

    let inner = build_message(
        MessageType::Text,
        b"hi".to_vec(),
        &alice,
        Some(b.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let inner_sid = decode_envelope(&inner).unwrap().header.session_id;
    let b_pub = b.identity().public;
    let mk_frag = |signer: &Identity, sid: u8, idx: u16, total: u16, chunk: &[u8]| -> Vec<u8> {
        let mut h = MessageHeader {
            version: 1,
            msg_type: MessageType::Text,
            flags: FLAG_FRAGMENT,
            msg_id: [sid; 16],
            session_id: if signer.public == alice.public {
                inner_sid
            } else {
                [sid; 8]
            },
            seq: 1,
            sender: signer.public,
            dest: b_pub,
            created_ms: now_ms(),
            expires_ms: now_ms() + 60_000,
            payload_len: (4 + chunk.len()) as u32,
        };
        h.msg_id[14..16].copy_from_slice(&idx.to_le_bytes());
        let p = telegnosis_protocol::serialize_fragment(idx, total, chunk);
        let sig = sign_identity(&h.encode_header_bytes(), &p, signer);
        encode_envelope(&h, &p, sig)
    };
    // Alice sends index 0 of a real 2-fragment inner envelope (payload chunk arbitrary here since we test group survival;
    // deliver index 0 and index 1 chunks that form a valid inner wire).
    let mid = inner.len() / 2;
    b.handle_inbound(&mk_frag(&alice, 9, 0, 2, &inner[..mid]))
        .unwrap();
    // Mallory floods 64 distinct session_ids (index 0, total 2).
    for s in 0..64u8 {
        let _ = b.handle_inbound(&mk_frag(&mallory, s.wrapping_add(1), 0, 2, b"junk-chunk"));
    }
    // Alice's index 1 arrives -> completes Alice's message cleanly.
    let done = b
        .handle_inbound(&mk_frag(&alice, 9, 1, 2, &inner[mid..]))
        .unwrap();
    assert!(
        done.is_some(),
        "victim group must survive attacker fragment flood"
    );
    assert_eq!(b.inbox.len(), 1);
}

#[test]
fn ingest_outcome_distinguishes_duplicate_for_reak_and_handle_inbound_compat_kept() {
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let sender = Identity::generate();
    let wire = build_message(
        MessageType::Text,
        b"ack me twice".to_vec(),
        &sender,
        Some(b.identity().public),
        telegnosis_protocol::FLAG_ACK_REQUESTED,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();

    let first = b.ingest_inbound(&wire).unwrap();
    assert!(matches!(
        first,
        telegnosis_node::IngestOutcome::Delivered(_)
    ));
    assert_eq!(b.inbox.len(), 1);

    // Second identical frame -> ingest_inbound reports Duplicate with original wire (re-ACKable).
    let second = b.ingest_inbound(&wire).unwrap();
    match second {
        telegnosis_node::IngestOutcome::Duplicate(w) => {
            assert_eq!(w, wire);
            let h = decode_envelope(&w).unwrap().header;
            assert!(h.flags & telegnosis_protocol::FLAG_ACK_REQUESTED != 0);
        }
        other => panic!("expected Duplicate outcome, got {other:?}"),
    }
    assert_eq!(b.inbox.len(), 1, "duplicate not inserted into inbox");
    assert_eq!(Node::open(db.path()).unwrap().inbox.len(), 1);

    // Compatibility wrapper still returns Err(Duplicate) for callers expecting it.
    assert!(matches!(
        b.handle_inbound(&wire),
        Err(NodeError::Protocol(
            telegnosis_protocol::ProtocolError::Duplicate
        ))
    ));
}

#[test]
fn outer_horizon_and_encrypted_flags_rejected_at_node_ingest() {
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let sender = Identity::generate();

    // Plaintext payload marked FLAG_ENCRYPTED must be rejected by plaintext-only node.
    let flagged = build_message(
        MessageType::Text,
        b"plain but flagged encrypted".to_vec(),
        &sender,
        Some(b.identity().public),
        telegnosis_protocol::FLAG_ENCRYPTED,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    assert!(b.handle_inbound(&flagged).is_err());
    assert!(b.inbox.is_empty());

    // Outer fragment with 10-day horizon rejected before buffering.
    let mut fh = MessageHeader {
        version: 1,
        msg_type: MessageType::Text,
        flags: FLAG_FRAGMENT,
        msg_id: [1u8; 16],
        session_id: [2u8; 8],
        seq: 1,
        sender: sender.public,
        dest: b.identity().public,
        created_ms: now_ms(),
        expires_ms: now_ms() + 10 * 24 * 3600 * 1000,
        payload_len: 6,
    };
    fh.msg_id[14..16].copy_from_slice(&0u16.to_le_bytes());
    let p = telegnosis_protocol::serialize_fragment(0, 2, b"ab");
    fh.payload_len = p.len() as u32;
    let sig = sign_identity(&fh.encode_header_bytes(), &p, &sender);
    let outer = encode_envelope(&fh, &p, sig);
    assert!(
        b.handle_inbound(&outer).is_err(),
        "outer 10-day horizon rejected"
    );
}

#[tokio::test]
async fn per_entry_max_attempts_not_clobbered_by_other_handle_policy() {
    let dir = tempfile::tempdir().unwrap();
    let dest = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    let mut a = Node::create(dir.path()).unwrap();
    a.max_attempts = 10;
    a.base_backoff_ms = 0;
    let (mut link, _q) = MemoryLink::new(512);
    a.send_text(&mut link, &to_pk(&dest), "long budget")
        .await
        .unwrap();
    drop(a);

    // Handle B has small max_attempts = 2 and runs a retry; entry's own policy (10) must win.
    let mut b_handle = Node::open(dir.path()).unwrap();
    b_handle.max_attempts = 2;
    b_handle.base_backoff_ms = 0;
    b_handle
        .retry_outbox(&mut MemoryLink::new(512).0)
        .await
        .unwrap();
    drop(b_handle);

    let reopened = Node::open(dir.path()).unwrap();
    assert_eq!(reopened.outbox.len(), 1);
    assert!(
        !reopened.outbox[0].expired,
        "other handle must not expire entry with higher policy"
    );
    assert_eq!(reopened.outbox[0].max_attempts, 10);
}

#[test]
fn state_tmp_orphans_swept_under_lock_and_open_trims_hex_secret() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    let orphan = dir
        .path()
        .join(format!(".state.json.{}.999.tmp", std::process::id()));
    std::fs::write(&orphan, b"orphan tmp bytes").unwrap();
    n.upsert_peer([0x12; 32], None).unwrap();
    assert!(
        !orphan.exists(),
        "orphan state tmp swept during locked transaction"
    );

    // Hex identity.secret with trailing newline is accepted by Node::open.
    let hex_key = hex::encode(n.identity().secret);
    std::fs::write(dir.path().join("identity.secret"), format!("{hex_key}\n")).unwrap();
    let reopened = Node::open(dir.path()).expect("trimmed hex secret opens");
    assert_eq!(reopened.identity().public, n.identity().public);
}
