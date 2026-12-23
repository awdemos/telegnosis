use std::fs;
use std::sync::{Arc, Mutex};

use telegnosis_node::{IngestOutcome, Node, PeerRef};
use telegnosis_protocol::crypto::sign_identity;
use telegnosis_protocol::{decode_envelope, encode_envelope};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

struct CaptureLink {
    mtu: usize,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for CaptureLink {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: "capture".into(),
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
        self.frames.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

#[test]
fn existing_empty_state_json_fails_closed_in_open_handle_transactions() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = Node::create(dir.path()).unwrap();
    h.upsert_peer([7u8; 32], Some("seven".into())).unwrap();
    let state_path = dir.path().join("state.json");
    let good_bytes = fs::read(&state_path).unwrap();

    fs::write(&state_path, b"").unwrap();
    assert!(h.upsert_peer([8u8; 32], Some("eight".into())).is_err());
    assert!(Node::open(dir.path()).is_err());
    assert!(fs::read(&state_path).unwrap().is_empty());

    fs::write(&state_path, &good_bytes).unwrap();
    let reopened = Node::open(dir.path()).unwrap();
    assert!(reopened.peers.iter().any(|p| p.public_key == [7u8; 32]));
    assert!(!reopened.peers.iter().any(|p| p.public_key == [8u8; 32]));
}

#[tokio::test(flavor = "current_thread")]
async fn bogus_persisted_inbox_and_oversized_vectors_bounded_and_filtered() {
    let sender_dir = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let mut sender = Node::create(sender_dir.path()).unwrap();
    let mut recv = Node::create(recv_dir.path()).unwrap();
    let rpk = recv.identity().public;
    let mut link = CaptureLink {
        mtu: 4096,
        frames: Arc::new(Mutex::new(Vec::new())),
    };
    sender.max_frame_size = 4096;
    sender
        .send_text(&mut link, &PeerRef::PublicKey(rpk), "real inbox message")
        .await
        .unwrap();
    let sent = link.frames.lock().unwrap().clone();
    recv.ingest_inbound(&sent[0]).unwrap();

    let state_path = recv_dir.path().join("state.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    let mut bogus: Vec<serde_json::Value> = (0..1_024)
        .map(|_| serde_json::json!({"envelope_hex": "zz", "received_ms": 1}))
        .collect();
    bogus.extend(v["inbox"].as_array().unwrap().clone());
    v["inbox"] = serde_json::Value::Array(bogus);
    v["send_times"] = serde_json::json!(vec![1u64; 50_000]);
    let seen: Vec<String> = (0..20_000).map(|i| format!("{i:032x}")).collect();
    v["seen_ids"] = serde_json::json!(seen);
    fs::write(&state_path, serde_json::to_vec(&v).unwrap()).unwrap();

    let mut reopened = Node::open(recv_dir.path()).unwrap();
    assert_eq!(reopened.inbox.len(), 1);
    assert_ne!(reopened.inbox[0].envelope_hex, "zz");
    reopened.upsert_peer([9u8; 32], None).unwrap();

    let disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(disk["inbox"].as_array().unwrap().len(), 1);
    assert!(disk["send_times"].as_array().unwrap().len() <= 4_096);
    assert!(disk["seen_ids"].as_array().unwrap().len() <= 8_192);
}

#[tokio::test(flavor = "current_thread")]
async fn fragment_sibling_outer_metadata_checked_without_corrupting_group() {
    let sender_dir = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let mut sender = Node::create(sender_dir.path()).unwrap();
    let mut recv = Node::create(recv_dir.path()).unwrap();
    let rpk = recv.identity().public;
    let frames_arc: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let mut link = CaptureLink {
        mtu: 256,
        frames: frames_arc.clone(),
    };
    sender.max_frame_size = 256;
    sender
        .send_text(&mut link, &PeerRef::PublicKey(rpk), &"x".repeat(700))
        .await
        .unwrap();
    let frames = frames_arc.lock().unwrap().clone();
    assert!(
        frames.len() >= 2,
        "expected fragmented text, got {}",
        frames.len()
    );

    assert!(matches!(
        recv.ingest_inbound(&frames[0]).unwrap(),
        IngestOutcome::BufferedFragment
    ));
    let env1 = decode_envelope(&frames[1]).unwrap();
    let mut bad_h = env1.header.clone();
    bad_h.session_id[0] ^= 0xFF;
    let bad_sig = sign_identity(
        &bad_h.encode_header_bytes(),
        &env1.payload,
        sender.identity(),
    );
    let bad_outer = encode_envelope(&bad_h, &env1.payload, bad_sig);
    assert!(recv.ingest_inbound(&bad_outer).is_err());

    let mut delivered = false;
    for f in &frames[1..] {
        if let Ok(IngestOutcome::Delivered(w)) = recv.ingest_inbound(f) {
            let (_, payload) =
                telegnosis_protocol::validate_received(&w, telegnosis_protocol::now_ms(), None)
                    .unwrap();
            let text = telegnosis_protocol::parse_text(&payload).unwrap();
            assert_eq!(text, "x".repeat(700));
            delivered = true;
        }
    }
    assert!(
        delivered,
        "original group must still reassemble after bad sibling rejected"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn broadcast_outer_dest_cannot_wrap_unicast_inner() {
    let sender_dir = tempfile::tempdir().unwrap();
    let recv_dir = tempfile::tempdir().unwrap();
    let mut sender = Node::create(sender_dir.path()).unwrap();
    let mut recv = Node::create(recv_dir.path()).unwrap();
    let rpk = recv.identity().public;
    let frames_arc: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let mut link = CaptureLink {
        mtu: 256,
        frames: frames_arc.clone(),
    };
    sender.max_frame_size = 256;
    sender
        .send_text(&mut link, &PeerRef::PublicKey(rpk), &"y".repeat(700))
        .await
        .unwrap();
    let frames = frames_arc.lock().unwrap().clone();
    assert!(frames.len() >= 2);

    let mut saw_err = false;
    for f in &frames {
        let env = decode_envelope(f).unwrap();
        let mut fh = env.header.clone();
        fh.dest = [0u8; 32];
        let sig = sign_identity(&fh.encode_header_bytes(), &env.payload, sender.identity());
        let wire = encode_envelope(&fh, &env.payload, sig);
        match recv.ingest_inbound(&wire) {
            Ok(IngestOutcome::Delivered(_)) => {
                panic!("broadcast outer wrapping unicast inner must not deliver")
            }
            Ok(_) => {}
            Err(_) => saw_err = true,
        }
    }
    assert!(
        saw_err,
        "completion with outer dest != inner dest must be rejected"
    );
}
