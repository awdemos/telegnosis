use std::str::FromStr;
use std::sync::{Arc, Barrier, Mutex};

use telegnosis_node::{IngestOutcome, Node, NodeError, PeerRef};
use telegnosis_protocol::crypto::{sign_identity, Identity};
use telegnosis_protocol::{
    build_ack_payload, build_message, decode_envelope, encode_envelope, now_ms, MessageType,
    FLAG_ACK_REQUESTED,
};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

struct MemLink {
    mtu: usize,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    fail: bool,
}

impl MemLink {
    fn new(mtu: usize) -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let f = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                mtu,
                frames: f.clone(),
                fail: false,
            },
            f,
        )
    }
}

impl Transport for MemLink {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "mem4".into(),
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
        if self.fail {
            return Err(TransportError::LinkDown);
        }
        self.frames.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

fn to_pk(n: &Node) -> PeerRef {
    PeerRef::PublicKey(n.identity().public)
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

#[test]
fn cross_sender_msgid_collision_cannot_shadow_or_suppress_victim_payload() {
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let alice = Identity::generate();
    let eve = Identity::generate();

    let alice_inner = build_message(
        MessageType::Text,
        b"Alice real payload".to_vec(),
        &alice,
        Some(b.identity().public),
        FLAG_ACK_REQUESTED,
        60_000,
        1,
        now_ms(),
    )
    .unwrap();
    let shared_msg_id = alice_inner.header.msg_id;

    // Eve crafts her own signed inner message reusing Alice's msg_id and delivers FIRST.
    let eve_wire = build_message(
        MessageType::Text,
        b"Eve replacement".to_vec(),
        &eve,
        Some(b.identity().public),
        FLAG_ACK_REQUESTED,
        60_000,
        1,
        now_ms(),
    )
    .unwrap();
    let mut eh = eve_wire.header.clone();
    eh.msg_id = shared_msg_id;
    let p = build_text_for_test("Eve replacement");
    eh.payload_len = p.len() as u32;
    let sig = sign_identity(&eh.encode_header_bytes(), &p, &eve);
    let eve_frame = encode_envelope(&eh, &p, sig);

    assert!(matches!(
        b.ingest_inbound(&eve_frame).unwrap(),
        IngestOutcome::Delivered(_)
    ));
    // Alice's genuine frame with SAME msg_id must STILL be delivered (not shadowed as Duplicate)!
    let a_res = b.ingest_inbound(&alice_inner.to_wire_bytes()).unwrap();
    assert!(
        matches!(a_res, IngestOutcome::Delivered(_)),
        "cross-sender same msg_id must NOT dedup Alice"
    );
    assert_eq!(b.inbox.len(), 2);

    // A second copy of Alice's own frame IS a same-sender duplicate -> Duplicate outcome for re-ACK.
    let a_dup = b.ingest_inbound(&alice_inner.to_wire_bytes()).unwrap();
    assert!(matches!(a_dup, IngestOutcome::Duplicate(_)));
    assert_eq!(b.inbox.len(), 2);
}

fn build_text_for_test(s: &str) -> Vec<u8> {
    telegnosis_protocol::build_text_payload(s)
}

#[tokio::test]
async fn post_clear_acks_enforce_status_and_original_signer() {
    let da = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let mut a = Node::create(da.path()).unwrap();
    let b = Node::create(db.path()).unwrap();
    let mallory = Identity::generate();
    a.rate_limit_per_minute = 100;
    a.base_backoff_ms = 60_000;

    let (mut link, _q) = MemLink::new(512);
    let out = a.send_text(&mut link, &to_pk(&b), "hi B").await.unwrap();
    let acked: [u8; 16] = hex::decode(&out.msg_id_hex).unwrap().try_into().unwrap();

    // Clear outbox via B's real ACK.
    let ok_ack = make_ack(b.identity(), Some(a.identity().public), acked, 0);
    a.handle_inbound(&ok_ack).expect("valid ack clears");
    assert!(a.outbox.is_empty());

    let before_inbox = a.inbox.len();
    // 1. Wrong signer with status 0 after entry cleared -> rejected via recorded dest.
    let forged = make_ack(&mallory, Some(a.identity().public), acked, 0);
    assert!(matches!(
        a.handle_inbound(&forged),
        Err(NodeError::InvalidAck(_))
    ));
    // 2. status = 1 from B -> rejected.
    let status1 = make_ack(b.identity(), Some(a.identity().public), acked, 1);
    assert!(matches!(
        a.handle_inbound(&status1),
        Err(NodeError::InvalidAck(_))
    ));
    // 3. status = 77 from B -> rejected by canonical schema/status bound.
    let status77 = build_message(
        MessageType::Ack,
        {
            let mut v = acked.to_vec();
            v.push(77);
            v
        },
        b.identity(),
        Some(a.identity().public),
        0,
        60_000,
        2,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    assert!(a.handle_inbound(&status77).is_err());
    assert_eq!(
        a.inbox.len(),
        before_inbox,
        "no forged ACKs persisted in inbox"
    );
}

#[tokio::test]
async fn ack_token_bucket_duplicate_cooldown_and_seq_block_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    n.ack_rate_per_minute = 60;
    n.ack_burst = 2;
    let (mut link, q) = MemLink::new(512);

    assert!(n.send_ack(&mut link, [1u8; 32], [10; 16]).await.unwrap());
    assert!(n.send_ack(&mut link, [1u8; 32], [11; 16]).await.unwrap());
    assert!(!n.send_ack(&mut link, [1u8; 32], [12; 16]).await.unwrap());
    assert_eq!(
        q.lock().unwrap().len(),
        2,
        "suppressed ACK never touches transport"
    );

    let d2 = tempfile::tempdir().unwrap();
    let mut n2 = Node::create(d2.path()).unwrap();
    n2.ack_rate_per_minute = 100_000;
    n2.ack_burst = 100;
    let (mut l2, q2) = MemLink::new(512);
    assert!(n2.send_reack(&mut l2, [2u8; 32], [99; 16]).await.unwrap());
    assert!(
        !n2.send_reack(&mut l2, [2u8; 32], [99; 16]).await.unwrap(),
        "500ms duplicate cooldown suppresses immediate repeat"
    );
    assert!(
        n2.send_reack(&mut l2, [2u8; 32], [100; 16]).await.unwrap(),
        "different msg_id not throttled by per-key cooldown"
    );
    assert_eq!(q2.lock().unwrap().len(), 2);

    let d3 = tempfile::tempdir().unwrap();
    let mut n3 = Node::create(d3.path()).unwrap();
    n3.ack_rate_per_minute = 10_000_000;
    n3.ack_burst = 200;
    let (mut l3, q3) = MemLink::new(512);
    for i in 0..70u8 {
        assert!(n3.send_ack(&mut l3, [3u8; 32], [i; 16]).await.unwrap());
        if i % 5 == 0 {
            n3.upsert_peer([0x77; 32], None).unwrap();
        }
    }
    let seqs: Vec<u32> = q3
        .lock()
        .unwrap()
        .iter()
        .map(|f| decode_envelope(f).unwrap().header.seq)
        .collect();
    for w in seqs.windows(2) {
        assert!(w[1] > w[0], "seq must strictly increase: {seqs:?}");
    }
}

#[tokio::test]
async fn broadcast_never_enters_arq_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    n.base_backoff_ms = 0;
    let (mut link, q) = MemLink::new(512);
    let out = n
        .send_text(&mut link, &PeerRef::PublicKey([0u8; 32]), "broadcast msg")
        .await
        .unwrap();
    assert_eq!(out.sent_copies, 1);
    assert!(
        n.outbox.is_empty(),
        "broadcast must not be tracked as unacknowledged ARQ entry"
    );
    let r = n.retry_outbox(&mut link).await.unwrap();
    assert_eq!(r, 0);
    assert_eq!(
        q.lock().unwrap().len(),
        1,
        "broadcast never retransmitted by ARQ"
    );
}

#[tokio::test]
async fn aborted_retry_task_drop_releases_claims_for_immediate_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    n.base_backoff_ms = 0;
    let dest = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    let (mut down, _dq) = MemLink::new(512);
    down.fail = true;
    n.send_text(&mut down, &to_pk(&dest), "retry me")
        .await
        .unwrap();
    drop(n);

    struct SlowOkLink {
        mtu: usize,
        started: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Transport for SlowOkLink {
        fn info(&self) -> TransportInfo {
            TransportInfo {
                name: "slowok".into(),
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
        async fn send(&mut self, _: &[u8]) -> Result<(), TransportError> {
            self.started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            Ok(())
        }
        async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
            Ok(None)
        }
    }

    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handle = tokio::spawn({
        let d = dir.path().to_path_buf();
        let started = started.clone();
        async move {
            let mut n = Node::open(&d).unwrap();
            n.base_backoff_ms = 0;
            let mut slow = SlowOkLink { mtu: 512, started };
            let _ = n.retry_outbox(&mut slow).await;
            // Keep n alive only until future end; abort drops future & n -> Drop releases claims.
        }
    });
    for _ in 0..100 {
        if started.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        started.load(std::sync::atomic::Ordering::SeqCst),
        "retry entered Phase 2 with claim"
    );
    handle.abort();
    let _ = handle.await;

    // Fresh handle on dir must see claims already released by Drop (or call release directly).
    let mut fresh = Node::open(dir.path()).unwrap();
    let st_raw = std::fs::read_to_string(dir.path().join("state.json")).unwrap();
    assert!(
        st_raw.contains("\"claim_token\":0"),
        "claim tokens released on abort/drop: {st_raw}"
    );
    fresh.base_backoff_ms = 0;
    let retried = fresh.retry_outbox(&mut MemLink::new(512).0).await.unwrap();
    assert_eq!(
        retried, 1,
        "retries resume immediately after dropped claim release"
    );
}

#[test]
fn concurrent_create_locks_and_never_mismatches_public_and_refuses_state_wipe() {
    for round in 0..30 {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("n");
        let barrier = Arc::new(Barrier::new(2));
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for _ in 0..2 {
                let d = dir.clone();
                let b = barrier.clone();
                handles.push(s.spawn(move || {
                    b.wait();
                    Node::create(&d)
                }));
            }
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let ok = results.iter().filter(|r| r.is_ok()).count();
            assert_eq!(ok, 1, "round {round}: exactly one create wins");
        });
        let n = Node::open(&dir).unwrap();
        let pub_file = std::fs::read_to_string(dir.join("identity.public")).unwrap();
        assert_eq!(
            pub_file.trim(),
            hex::encode(n.identity().public),
            "round {round}: identity.public matches installed secret"
        );

        // Empty (no user data) state after lost secret is safely self-healed.
        std::fs::remove_file(dir.join("identity.secret")).unwrap();
        assert!(
            Node::create(&dir).is_ok(),
            "empty default leftover state self-heals"
        );

        // Once non-empty user data exists, deleting secret then create must refuse and preserve state.
        let n_empty = Node::open(&dir).unwrap();
        let sender = Identity::generate();
        let msg = build_message(
            MessageType::Text,
            b"user data".to_vec(),
            &sender,
            Some(n_empty.identity().public),
            0,
            60_000,
            1,
            now_ms(),
        )
        .unwrap()
        .to_wire_bytes();
        drop(n_empty);
        let mut n_open = Node::open(&dir).unwrap();
        n_open.handle_inbound(&msg).unwrap();
        drop(n_open);
        std::fs::remove_file(dir.join("identity.secret")).unwrap();
        let before_state = std::fs::read_to_string(dir.join("state.json")).unwrap();
        assert!(matches!(
            Node::create(&dir),
            Err(NodeError::StateAlreadyExists(_))
        ));
        assert_eq!(
            std::fs::read_to_string(dir.join("state.json")).unwrap(),
            before_state,
            "non-empty user state.json never wiped"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn fifo_special_files_rejected_without_blocking_or_sticking_lock() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::create(dir.path()).unwrap();
    drop(n);
    let secret_path = dir.path().join("identity.secret");
    let saved_secret = std::fs::read(&secret_path).unwrap();
    std::fs::remove_file(&secret_path).unwrap();
    // SAFETY: mkfifo on a valid C string path in our temp dir.
    let cpath = std::ffi::CString::new(secret_path.to_str().unwrap()).unwrap();
    unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
    let start = std::time::Instant::now();
    assert!(Node::open(dir.path()).is_err(), "FIFO identity rejected");
    assert!(
        start.elapsed() < std::time::Duration::from_millis(500),
        "FIFO open did not block"
    );

    // Restore secret (remove FIFO first), replace state.json with FIFO.
    std::fs::remove_file(&secret_path).unwrap();
    std::fs::write(&secret_path, &saved_secret).unwrap();
    let state_path = dir.path().join("state.json");
    let saved_state = std::fs::read(&state_path).unwrap();
    std::fs::remove_file(&state_path).unwrap();
    let cpath2 = std::ffi::CString::new(state_path.to_str().unwrap()).unwrap();
    unsafe { libc::mkfifo(cpath2.as_ptr(), 0o600) };
    let start2 = std::time::Instant::now();
    let mut reopened_check = Node::open(dir.path());
    assert!(start2.elapsed() < std::time::Duration::from_millis(500));
    if let Ok(ref mut node) = reopened_check {
        // Even if open succeeded (state.json missing? FIFO present -> read_state_file rejects), transaction must fail fast.
        assert!(node.upsert_peer([1u8; 32], None).is_err());
    }
    std::fs::remove_file(&state_path).unwrap();
    std::fs::write(&state_path, &saved_state).unwrap();
    let mut n2 = Node::open(dir.path()).unwrap();
    n2.upsert_peer([2u8; 32], None)
        .expect("lock released and transactions work after FIFO removal");
}

#[cfg(unix)]
#[test]
fn open_does_not_chmod_already_0600_secret_and_preserves_ctime() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let n = Node::create(dir.path()).unwrap();
    drop(n);
    let sp = dir.path().join("identity.secret");
    let mode = std::fs::metadata(&sp).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let ctime_before = std::fs::metadata(&sp).unwrap().ctime();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let _ = Node::open(dir.path()).unwrap();
    let ctime_after = std::fs::metadata(&sp).unwrap().ctime();
    assert_eq!(
        ctime_before, ctime_after,
        "already-0600 secret must not be chmodded on open"
    );
}

#[test]
fn peer_ref_from_str_sanity() {
    let n = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    let s = hex::encode(n.identity().public);
    assert_eq!(
        PeerRef::from_str(&s).unwrap(),
        PeerRef::PublicKey(n.identity().public)
    );
}
