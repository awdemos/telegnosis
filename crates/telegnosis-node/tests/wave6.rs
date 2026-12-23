use std::sync::{Arc, Mutex};

use telegnosis_node::{IngestOutcome, Node, NodeError, PeerRef};
use telegnosis_protocol::crypto::{sign_identity, Identity};
use telegnosis_protocol::{
    build_message, decode_envelope, encode_envelope, fragment_group_prefix, now_ms, MessageHeader,
    MessageType, FLAG_FRAGMENT,
};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

struct Link {
    mtu: usize,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    fail: bool,
    delay_ms: u64,
}

impl Link {
    fn new(mtu: usize) -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let f = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                mtu,
                frames: f.clone(),
                fail: false,
                delay_ms: 0,
            },
            f,
        )
    }
}

impl Transport for Link {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "w6".into(),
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
            tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
        }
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

fn outbox_entry_fixture(i: usize, dest: [u8; 32], next_ms: u64) -> telegnosis_node::OutboxEntry {
    telegnosis_node::OutboxEntry {
        msg_id_hex: format!("{i:032x}"),
        frames: vec![{
            static FRAME: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
            FRAME
                .get_or_init(|| {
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
        next_retry_ms: next_ms,
        last_error: None,
        expired: false,
        created_ms: now_ms(),
        transport_label: String::new(),
        dest,
        claim_token: 0,
        claim_until_ms: 0,
        max_attempts: 10,
    }
}

fn write_outbox(dir: &std::path::Path, entries: &[telegnosis_node::OutboxEntry]) {
    let p = dir.join("state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["outbox"] = serde_json::to_value(entries).unwrap();
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
}

#[tokio::test]
async fn seq_cursor_rollback_after_outboxfull_never_duplicates_across_handles() {
    let dir2 = tempfile::tempdir().unwrap();
    let dest = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    let a2 = Node::create(dir2.path()).unwrap();
    drop(a2);

    let full: Vec<_> = (0..256)
        .map(|i| outbox_entry_fixture(i, dest.identity().public, now_ms() + 60_000_000))
        .collect();
    write_outbox(dir2.path(), &full);

    let mut h2 = Node::open(dir2.path()).unwrap();
    h2.ack_rate_per_minute = 10_000_000;
    h2.ack_burst = 500;
    h2.rate_limit_per_minute = 10_000;
    assert!(matches!(
        h2.send_text(&mut Link::new(512).0, &to_pk(&dest), "fail")
            .await,
        Err(NodeError::OutboxFull)
    ));

    let mut emitted_seqs = Vec::new();
    for i in 0..70u8 {
        let (mut l, q) = Link::new(512);
        assert!(h2.send_ack(&mut l, [3u8; 32], [i; 16]).await.unwrap());
        for f in q.lock().unwrap().iter() {
            emitted_seqs.push(decode_envelope(f).unwrap().header.seq);
        }
    }

    write_outbox(dir2.path(), &[]);
    let mut hb = Node::open(dir2.path()).unwrap();
    hb.rate_limit_per_minute = 10_000;
    hb.max_attempts = 10;
    let (mut lb, qb) = Link::new(512);
    hb.send_text(&mut lb, &to_pk(&dest), "from other handle")
        .await
        .unwrap();
    let b_seqs: Vec<u32> = qb
        .lock()
        .unwrap()
        .iter()
        .map(|f| decode_envelope(f).unwrap().header.seq)
        .collect();

    let mut all = emitted_seqs.clone();
    all.extend(b_seqs);
    let unique: std::collections::HashSet<u32> = all.iter().copied().collect();
    assert_eq!(
        unique.len(),
        all.len(),
        "zero duplicate seqs after failed tx + concurrent handles: {all:?}"
    );
    for w in emitted_seqs.windows(2) {
        assert!(
            w[1] > w[0],
            "ACK seqs strictly monotonic without wrap-back: {emitted_seqs:?}"
        );
    }
}

#[tokio::test]
async fn legacy_raw_seen_ids_migrate_to_scoped_keys_using_inbox_sender() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Node::create(dir.path()).unwrap();
    let sender = Identity::generate();
    let wire = build_message(
        MessageType::Text,
        b"replay across upgrade".to_vec(),
        &sender,
        Some(b.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let raw_id = decode_envelope(&wire).unwrap().header.msg_id;
    b.handle_inbound(&wire).unwrap();
    drop(b);

    // Convert persisted state.json into pre-Wave-4 legacy form (raw msg_id pair, no replay_version).
    let p = dir.path().join("state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("replay_version");
    v["seen_ids"] = serde_json::json!(vec![(hex::encode(raw_id), now_ms())]);
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();

    let mut reopened = Node::open(dir.path()).unwrap();
    let out = reopened.ingest_inbound(&wire).expect("inbound ok");
    assert!(
        matches!(out, IngestOutcome::Duplicate(_)),
        "legacy persisted seen raw msg_id migrated to scoped key and blocks replay"
    );

    // Persist normalizes to replay_version 2 and scoped keys -> survives another restart.
    reopened.upsert_peer([9u8; 32], None).unwrap();
    drop(reopened);
    let mut b3 = Node::open(dir.path()).unwrap();
    assert!(matches!(
        b3.ingest_inbound(&wire).unwrap(),
        IngestOutcome::Duplicate(_)
    ));
    let v2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(v2["replay_version"], 2);
}

#[test]
fn loaded_outbox_drops_empty_or_non_envelope_frames() {
    let dir = tempfile::tempdir().unwrap();
    let _n = Node::create(dir.path()).unwrap();
    let p = dir.path().join("state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["outbox"] = serde_json::json!([
        {"msg_id_hex": "a".repeat(32), "frames": [""], "attempts": 1, "next_retry_ms": 0, "expired": false, "created_ms": 1},
        {"msg_id_hex": "b".repeat(32), "frames": ["abcd"], "attempts": 1, "next_retry_ms": 0, "expired": false, "created_ms": 1}
    ]);
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let n = Node::open(dir.path()).unwrap();
    assert!(
        n.outbox.is_empty(),
        "0-byte or non-envelope loaded frames rejected on load"
    );
}

#[test]
fn legacy_and_canonical_frames_still_parse_via_direct_visitors() {
    let dir = tempfile::tempdir().unwrap();
    let _n = Node::create(dir.path()).unwrap();
    let p = dir.path().join("state.json");
    let valid_frame = build_message(
        MessageType::Text,
        b"hi".to_vec(),
        &Identity::generate(),
        None,
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["outbox"] = serde_json::json!([
        {"msg_id_hex": "a".repeat(32), "frames": [valid_frame], "attempts": 1, "next_retry_ms": 0, "expired": false, "created_ms": 1}
    ]);
    // Legacy numeric array frames also supported:
    v["outbox"][0]["frames"] = serde_json::json!(vec![valid_frame.clone()]);
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let n = Node::open(dir.path()).unwrap();
    assert_eq!(n.outbox.len(), 1, "legacy raw Vec<u8> frame deserializes");
}

#[test]
fn nested_bomb_in_untagged_fields_does_not_overflow_small_stack() {
    // Crash-isolated child process probe so a stack overflow fails cleanly instead of aborting runner.
    let exe = std::env::current_exe().unwrap();
    let status = std::process::Command::new(exe)
        .args([
            "deep_nest_probe_ignored_helper",
            "--exact",
            "--include-ignored",
            "--nocapture",
        ])
        .status()
        .expect("run child probe");
    assert!(
        status.success(),
        "child deep-nest probe failed with {status}"
    );
}

#[test]
#[ignore]
fn deep_nest_probe_ignored_helper() {
    let dir = tempfile::tempdir().unwrap();
    let _n = Node::create(dir.path()).unwrap();
    let path = dir.path().join("state.json");
    // Build nested sequence bomb to depth 120 (below serde recursion limit 128).
    let mut nested = String::from("\"00\"");
    for _ in 0..120 {
        nested = format!("[{nested}]");
    }
    let raw = format!(
        "{{\"outbox\":[{{\"msg_id_hex\":\"{}\",\"frames\":[{nested}],\"attempts\":1}}]}}",
        "00".repeat(16)
    );
    std::fs::write(&path, raw).unwrap();

    let handle = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || {
            // Small stack (128KB) thread: old untagged Content buffering overflowed stack here.
            let r = Node::open(path.parent().unwrap());
            assert!(
                r.is_err(),
                "deeply nested invalid frames must be rejected cleanly, not accepted"
            );
        })
        .unwrap();
    handle
        .join()
        .expect("small stack thread must not stack-overflow");
}

#[tokio::test]
async fn hashed_fragment_group_prefix_separates_msgids_differing_in_last_2_bytes() {
    let sender = Identity::generate();
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();

    let mut m1_id = [0x11u8; 16];
    let mut m2_id = [0x11u8; 16];
    m1_id[14] = 1;
    m1_id[15] = 0;
    m2_id[14] = 2;
    m2_id[15] = 0;
    assert_ne!(
        fragment_group_prefix(&m1_id, &[9u8; 8]),
        fragment_group_prefix(&m2_id, &[9u8; 8])
    );

    let mk_inner = |mid: [u8; 16], text: &str| {
        let payload = text.as_bytes().to_vec();
        let h = MessageHeader {
            version: 1,
            msg_type: MessageType::Text,
            flags: 0,
            msg_id: mid,
            session_id: [9u8; 8],
            seq: 1,
            sender: sender.public,
            dest: [0u8; 32],
            created_ms: now_ms(),
            expires_ms: now_ms() + 60_000,
            payload_len: payload.len() as u32,
        };
        let sig = sign_identity(&h.encode_header_bytes(), &payload, &sender);
        encode_envelope(&h, &payload, sig)
    };
    let w1 = mk_inner(m1_id, "first message content AAAAAAAAAA");
    let w2 = mk_inner(m2_id, "second message content BBBBBBBBBB");

    let wrap = |inner_wire: &[u8], inner_hdr: &MessageHeader, idx: u16| {
        let chunk_len = inner_wire.len().div_ceil(2);
        let chunk = if idx == 0 {
            &inner_wire[..chunk_len]
        } else {
            &inner_wire[chunk_len..]
        };
        let gp = fragment_group_prefix(&inner_hdr.msg_id, &inner_hdr.session_id);
        let mut fh = inner_hdr.clone();
        fh.flags = (fh.flags & !telegnosis_protocol::FLAG_ACK_REQUESTED) | FLAG_FRAGMENT;
        fh.msg_id[..14].copy_from_slice(&gp);
        fh.msg_id[14..16].copy_from_slice(&idx.to_le_bytes());
        let p = telegnosis_protocol::serialize_fragment(idx, 2, chunk);
        fh.payload_len = p.len() as u32;
        let sig = sign_identity(&fh.encode_header_bytes(), &p, &sender);
        encode_envelope(&fh, &p, sig)
    };
    let h1 = decode_envelope(&w1).unwrap().header;
    let h2 = decode_envelope(&w2).unwrap().header;
    // Interleave A0, B0, A1, B1 -> both must complete cleanly with exact inner wires.
    let seq = vec![
        wrap(&w1, &h1, 0),
        wrap(&w2, &h2, 0),
        wrap(&w1, &h1, 1),
        wrap(&w2, &h2, 1),
    ];
    let mut completed = Vec::new();
    for f in &seq {
        if let Some(w) = b.ingest_inbound(f).unwrap().into_opt() {
            completed.push(w);
        }
    }
    assert_eq!(
        completed.len(),
        2,
        "both structured-prefix messages reassembled without collision"
    );
    assert!(completed.contains(&w1) && completed.contains(&w2));
}

trait OutcomeOpt {
    fn into_opt(self) -> Option<Vec<u8>>;
}
impl OutcomeOpt for IngestOutcome {
    fn into_opt(self) -> Option<Vec<u8>> {
        match self {
            IngestOutcome::Delivered(w) | IngestOutcome::Duplicate(w) => Some(w),
            IngestOutcome::BufferedFragment => None,
        }
    }
}

#[tokio::test]
async fn retry_batch_wall_budget_stops_starting_new_entries_and_releases_unprocessed() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::create(dir.path()).unwrap();
    let dest_pk = [0x42u8; 32];
    drop(n);
    // 6 due 1-frame entries.
    let entries: Vec<_> = (0..6)
        .map(|i| outbox_entry_fixture(i, dest_pk, 0))
        .collect();
    write_outbox(dir.path(), &entries);

    let mut n = Node::open(dir.path()).unwrap();
    n.base_backoff_ms = 10;
    n.max_attempts = 10;
    let mut slow_fail = Link {
        mtu: 512,
        frames: Arc::new(Mutex::new(Vec::new())),
        fail: true,
        delay_ms: 600,
    };
    let start = std::time::Instant::now();
    let sent = n.retry_outbox(&mut slow_fail).await.unwrap();
    assert_eq!(sent, 0, "failing link sent 0 frames");
    assert!(
        start.elapsed() < std::time::Duration::from_millis(1_200),
        "batch budget stops starting new entries after first slow entry: {:?}",
        start.elapsed()
    );

    // Reopen disk: only first entry's attempts incremented (1->2), unprocessed others released with attempts==1 and claim_token 0.
    let n_disk = Node::open(dir.path()).unwrap();
    assert_eq!(n_disk.outbox.len(), 6);
    assert_eq!(n_disk.outbox[0].attempts, 2);
    assert_eq!(
        n_disk.outbox[1].attempts, 1,
        "unprocessed entry not charged an attempt"
    );
    for e in &n_disk.outbox {
        assert_eq!(e.claim_token, 0, "no lease left behind after budget break");
    }
}
