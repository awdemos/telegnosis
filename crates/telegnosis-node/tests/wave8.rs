use std::sync::{Arc, Mutex};
use std::time::Duration;

use telegnosis_node::{IngestOutcome, Node, NodeError, PeerRef};
use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{build_message, now_ms, MessageType};
use telegnosis_transport::{LinkStatus, Transport, TransportError, TransportInfo};

struct MemLink {
    mtu: usize,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for MemLink {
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
        self.sent.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }
}

fn mem_link() -> MemLink {
    MemLink {
        mtu: 4096,
        sent: Arc::new(Mutex::new(Vec::new())),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn label_mismatched_outbox_expires_by_message_ttl_and_clear_outbox_persists() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = Node::create(dir.path()).unwrap();
    node.rate_limit_per_minute = 10_000;
    node.base_backoff_ms = 10;
    node.ttl_ms = 600;
    node.transport_label = "radio-a".into();

    let mut link = mem_link();
    for i in 0..3 {
        node.send_text(
            &mut link,
            &PeerRef::PublicKey([0x44u8; 32]),
            &format!("msg {i}"),
        )
        .await
        .unwrap();
    }
    assert_eq!(node.outbox.len(), 3);

    node.transport_label = "radio-b".into();
    std::thread::sleep(Duration::from_millis(700));
    node.retry_outbox(&mut link).await.unwrap();
    assert!(node.outbox.iter().all(|e| e.expired));

    // Next send evicts expired entries (regardless of their old transport label) and succeeds.
    node.ttl_ms = 60_000;
    node.send_text(&mut link, &PeerRef::PublicKey([0x44u8; 32]), "after ttl")
        .await
        .unwrap();
    assert_eq!(node.outbox.len(), 1);
    assert!(!node.outbox[0].expired);

    assert_eq!(node.clear_outbox().unwrap(), 1);
    assert!(Node::open(dir.path()).unwrap().outbox.is_empty());
    assert!(node.outbox.is_empty());
}

#[test]
fn inbound_rate_budget_throttles_fresh_writes_not_duplicates_and_zero_disables() {
    let dir = tempfile::tempdir().unwrap();
    let mut recv = Node::create(dir.path()).unwrap();
    recv.inbound_rate_per_minute = 5;
    recv.inbound_burst = 5;
    let sender = Identity::generate();
    let pk = recv.identity().public;

    let wires: Vec<Vec<u8>> = (0..10u32)
        .map(|i| {
            build_message(
                MessageType::Text,
                format!("flood {i}").into_bytes(),
                &sender,
                Some(pk),
                0,
                60_000,
                i,
                now_ms(),
            )
            .unwrap()
            .to_wire_bytes()
        })
        .collect();

    for w in &wires[..5] {
        assert!(matches!(
            recv.ingest_inbound(w).unwrap(),
            IngestOutcome::Delivered(_)
        ));
    }
    for w in &wires[5..] {
        assert!(matches!(
            recv.ingest_inbound(w),
            Err(NodeError::RateLimited { .. })
        ));
    }
    assert_eq!(recv.inbox.len(), 5);

    for w in &wires[..5] {
        assert!(matches!(
            recv.ingest_inbound(w).unwrap(),
            IngestOutcome::Duplicate(_)
        ));
    }

    recv.inbound_rate_per_minute = 0;
    for w in &wires[5..] {
        assert!(matches!(
            recv.ingest_inbound(w).unwrap(),
            IngestOutcome::Delivered(_)
        ));
    }
    assert_eq!(recv.inbox.len(), 10);
}

#[cfg(unix)]
#[test]
fn create_bounded_lock_symlink_secret_and_lone_public_protection() {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{symlink, PermissionsExt};

    let parent = tempfile::tempdir().unwrap();
    let locked_dir = parent.path().join("locked");
    std::fs::create_dir_all(&locked_dir).unwrap();
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(locked_dir.join("node.lock"))
        .unwrap();
    lock_file.lock().unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let d = locked_dir.clone();
    std::thread::spawn(move || {
        let _ = tx.send(Node::create(d).is_err());
    });
    let finished = rx.recv_timeout(Duration::from_secs(13)).unwrap_or(false);
    assert!(
        finished,
        "Node::create must not block indefinitely on held lock"
    );
    drop(lock_file);

    let target_dir = parent.path().join("target-node");
    let real = Node::create(&target_dir).unwrap();
    drop(real);
    let target_secret = target_dir.join("identity.secret");
    fs_set_mode(&target_secret, 0o644);

    let link_dir = parent.path().join("link-node");
    std::fs::create_dir_all(&link_dir).unwrap();
    symlink(&target_secret, link_dir.join("identity.secret")).unwrap();
    assert!(
        Node::open(&link_dir).is_err(),
        "symlinked identity.secret must be refused via O_NOFOLLOW"
    );
    let target_mode = std::fs::metadata(&target_secret)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(
        target_mode & 0o777,
        0o644,
        "opening symlinked secret must never chmod its target"
    );

    let heal_dir = parent.path().join("lone-public");
    std::fs::create_dir_all(&heal_dir).unwrap();
    let note = b"IMPORTANT OPERATOR NOTE";
    std::fs::write(heal_dir.join("identity.public"), note).unwrap();
    assert!(matches!(
        Node::create(&heal_dir),
        Err(NodeError::StateAlreadyExists(_))
    ));
    assert_eq!(
        std::fs::read(heal_dir.join("identity.public")).unwrap(),
        note
    );
}

#[cfg(unix)]
fn fs_set_mode(p: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}
