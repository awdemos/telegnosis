use std::sync::Arc;
use std::sync::Mutex;

use telegnosis_node::{Node, NodeError, PeerRef};
use telegnosis_protocol::crypto::{sign_identity, Identity};
use telegnosis_protocol::{
    build_message, decode_envelope, encode_envelope, now_ms, MessageType, FLAG_FRAGMENT,
};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

struct Link {
    mtu: usize,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    fail: bool,
    corrupt_state_dir: Arc<Mutex<Option<std::path::PathBuf>>>,
}

impl Link {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            frames: Arc::new(Mutex::new(Vec::new())),
            fail: false,
            corrupt_state_dir: Arc::new(Mutex::new(None)),
        }
    }
}

impl Transport for Link {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "w5".into(),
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
        // Simulate Phase 2 side effect that breaks subsequent Phase 3 persist_state (rename over dir fails).
        if let Some(dir) = self.corrupt_state_dir.lock().unwrap().take() {
            let sp = dir.join("state.json");
            let _ = std::fs::remove_file(&sp);
            let _ = std::fs::create_dir(&sp);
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

#[tokio::test]
async fn seq_block_high_water_not_double_incremented_and_remaining_wrap_safe() {
    let dir = tempfile::tempdir().unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    let mut l = Link::new(512);
    let dest = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    for i in 0..3u8 {
        n.send_text(
            &mut l,
            &PeerRef::PublicKey(dest.identity().public),
            &format!("m{i}"),
        )
        .await
        .unwrap();
    }
    let seqs: Vec<u32> = l
        .frames
        .lock()
        .unwrap()
        .iter()
        .map(|f| decode_envelope(f).unwrap().header.seq)
        .collect();
    assert_eq!(seqs, vec![0, 1, 2]);
    let st: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("state.json")).unwrap())
            .unwrap();
    assert_eq!(
        st["seq"].as_u64().unwrap(),
        64,
        "persisted seq equals exact reserved block high-water 64 (not 65+)"
    );

    // Wrap-near-u32::MAX boundary never panics and never loops forever.
    let mut v = st;
    v["seq"] = serde_json::json!(u32::MAX as u64 - 2);
    std::fs::write(
        dir.path().join("state.json"),
        serde_json::to_vec(&v).unwrap(),
    )
    .unwrap();
    let mut n2 = Node::open(dir.path()).unwrap();
    n2.ack_rate_per_minute = 100_000;
    n2.ack_burst = 20;
    for i in 0..5u8 {
        let _ = n2.send_ack(&mut l, [1u8; 32], [i; 16]).await.unwrap();
    }
}

#[tokio::test]
async fn owned_claims_intact_on_phase3_persist_failure_then_released() {
    let dir = tempfile::tempdir().unwrap();
    let dest = Node::create(tempfile::tempdir().unwrap().path()).unwrap();
    let mut n = Node::create(dir.path()).unwrap();
    n.base_backoff_ms = 0;
    let mut down = Link::new(512);
    down.fail = true;
    for i in 0..2 {
        n.send_text(
            &mut down,
            &PeerRef::PublicKey(dest.identity().public),
            &format!("due {i}"),
        )
        .await
        .unwrap();
    }
    assert_eq!(n.outbox.len(), 2);

    // Backup state.json before retry; fail Phase 3 persistence by replacing state.json with a directory during Phase 2.
    let backup = std::fs::read(dir.path().join("state.json")).unwrap();
    let mut l = Link::new(512);
    *l.corrupt_state_dir.lock().unwrap() = Some(dir.path().to_path_buf());
    let r = n.retry_outbox(&mut l).await;
    assert!(
        r.is_err(),
        "Phase 3 persist must fail when state.json replaced by directory"
    );

    // Recover disk state.json for cleanup and verify owned_claims still remembered our claims.
    std::fs::remove_dir(dir.path().join("state.json")).unwrap();
    std::fs::write(dir.path().join("state.json"), &backup).unwrap();

    // Now release_owned_claims MUST clear the persisted claim tokens (not forgotten via memory rollback divergence).
    n.release_owned_claims()
        .expect("release owned claims succeeds");
    let st_raw = std::fs::read_to_string(dir.path().join("state.json")).unwrap();
    assert!(
        st_raw.contains("\"claim_token\":0"),
        "persisted claim tokens released after transient Phase 3 persist failure"
    );
    let st_v: serde_json::Value = serde_json::from_str(&st_raw).unwrap();
    for e in st_v["outbox"].as_array().unwrap() {
        assert_eq!(e["claim_token"].as_u64().unwrap(), 0);
    }
}

#[test]
fn create_partial_default_self_heal_and_nonempty_protection_and_secret_tmp_sweep() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("n1");
    std::fs::create_dir_all(&dir).unwrap();
    // Simulate killed create after writing identity.public and default state.json (and secret tmp orphan).
    std::fs::write(dir.join("identity.public"), b"orphan pubkey\n").unwrap();
    std::fs::write(dir.join("state.json"), b"{\"seq\":0}").unwrap();
    std::fs::write(dir.join(".identity.secret.99999.0.tmp"), [7u8; 32]).unwrap();

    let n = Node::create(&dir).expect("partial default leftover self-healed into clean create");
    assert!(dir.join("identity.secret").exists());
    let orphans: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|f| f.ends_with(".tmp"))
        .collect();
    assert!(
        orphans.is_empty(),
        "secret/state temp orphans swept under lock: {orphans:?}"
    );

    // Now plant 3 fake secret tmp orphans and verify with_transaction sweeps them.
    for i in 0..3 {
        std::fs::write(
            dir.join(format!(".identity.secret.88888.{i}.tmp")),
            [9u8; 32],
        )
        .unwrap();
    }
    let mut n_tx = Node::open(&dir).unwrap();
    n_tx.upsert_peer([1u8; 32], None).unwrap();
    let orphans_after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|f| f.ends_with(".tmp"))
        .collect();
    assert!(
        orphans_after.is_empty(),
        "sweep_secret_tmp_files in with_transaction removed all: {orphans_after:?}"
    );

    // Put real inbox data and delete secret -> create refuses and preserves non-empty state.
    let sender = Identity::generate();
    let wire = build_message(
        MessageType::Text,
        b"keep me".to_vec(),
        &sender,
        Some(n.identity().public),
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    drop(n_tx);
    let mut n_use = Node::open(&dir).unwrap();
    n_use.handle_inbound(&wire).unwrap();
    drop(n_use);
    std::fs::remove_file(dir.join("identity.secret")).unwrap();
    let before = std::fs::read(dir.join("state.json")).unwrap();
    assert!(matches!(
        Node::create(&dir),
        Err(NodeError::StateAlreadyExists(_))
    ));
    assert_eq!(
        std::fs::read(dir.join("state.json")).unwrap(),
        before,
        "non-empty user state preserved"
    );
}

#[test]
fn outer_inner_fragment_type_and_session_mismatch_rejected() {
    let db = tempfile::tempdir().unwrap();
    let mut b = Node::create(db.path()).unwrap();
    let alice = Identity::generate();
    let relay = Identity::generate();
    let inner = build_message(
        MessageType::Text,
        b"inner payload".to_vec(),
        &alice,
        None,
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap();
    let wire = inner.to_wire_bytes();
    let mid = wire.len() / 2;
    let chunks = [&wire[..mid], &wire[mid..]];

    let mk =
        |idx: u16, outer_type: MessageType, outer_sid: [u8; 8], outer_mid_byte: u8| -> Vec<u8> {
            let mut fh = inner.header.clone();
            fh.flags |= FLAG_FRAGMENT;
            fh.msg_type = outer_type;
            fh.session_id = outer_sid;
            fh.msg_id = [outer_mid_byte; 16];
            fh.msg_id[14..16].copy_from_slice(&idx.to_le_bytes());
            fh.sender = relay.public; // relay-signed outer envelope allowed
            let p = telegnosis_protocol::serialize_fragment(idx, 2, chunks[idx as usize]);
            fh.payload_len = p.len() as u32;
            let sig = sign_identity(&fh.encode_header_bytes(), &p, &relay);
            encode_envelope(&fh, &p, sig)
        };

    // Case 1: mismatched outer session_id on completion -> rejected, no inbox.
    b.handle_inbound(&mk(0, MessageType::Text, inner.header.session_id, 7))
        .unwrap();
    assert!(
        b.handle_inbound(&mk(1, MessageType::Text, [0xEE; 8], 7))
            .is_err(),
        "session mismatch rejected"
    );
    assert!(b.inbox.is_empty());

    // Case 2: mismatched outer msg_type (Ack) -> rejected.
    let dc = tempfile::tempdir().unwrap();
    let mut c = Node::create(dc.path()).unwrap();
    c.handle_inbound(&mk(0, MessageType::Ack, inner.header.session_id, 8))
        .unwrap();
    assert!(
        c.handle_inbound(&mk(1, MessageType::Ack, inner.header.session_id, 8))
            .is_err(),
        "msg_type mismatch rejected"
    );
    assert!(c.inbox.is_empty());

    // Case 3: consistent outer fields but relay outer sender -> accepted (store-and-forward supported).
    let dd = tempfile::tempdir().unwrap();
    let mut d = Node::create(dd.path()).unwrap();
    d.handle_inbound(&mk(0, MessageType::Text, inner.header.session_id, 9))
        .unwrap();
    assert!(d
        .handle_inbound(&mk(1, MessageType::Text, inner.header.session_id, 9))
        .unwrap()
        .is_some());
    assert_eq!(d.inbox.len(), 1);
}
