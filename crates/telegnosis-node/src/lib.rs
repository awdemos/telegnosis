//! Persistent node orchestration for Telegnosis Link.
//!
//! Owns the Ed25519 identity (mode 0600), peers, inbox, bounded outbox retries,
//! persisted replay protection, sliding-window send rate limiting, and MTU
//! fragmentation/reassembly. Mutable state lives in `state.json` and every state
//! update runs inside a short exclusive `node.lock` transaction that reloads disk
//! state first and writes via a unique temp file + fsync + atomic rename. Network
//! sends happen outside the lock.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use telegnosis_core::sampler::SamplerKind;
use telegnosis_core::seed::Seed;
use telegnosis_protocol::crypto::{fingerprint8, sign_identity, Identity};
use telegnosis_protocol::{
    build_ack_payload, build_message, build_seed_payload, build_text_payload, encode_envelope,
    now_ms, parse_ack, parse_fragment, serialize_fragment, validate_payload_schema,
    validate_received, MessageHeader, MessageType, ProtocolError, Reassembler, ReplayGuard,
    SignedMessage, FLAG_ACK_REQUESTED, FLAG_FRAGMENT, HEADER_LEN, MAX_PAYLOAD_LEN,
};
use telegnosis_transport::Transport;
use thiserror::Error;

const SIGNATURE_LEN: usize = 64;
const CRC_LEN: usize = 4;
const FRAGMENT_HEADER_LEN: usize = 4;
const FRAME_OVERHEAD: usize = HEADER_LEN + SIGNATURE_LEN + CRC_LEN + FRAGMENT_HEADER_LEN;

const DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 10;
const DEFAULT_MAX_FRAME_SIZE: usize = 4096;
const DEFAULT_MAX_ATTEMPTS: u32 = 4;
const DEFAULT_BASE_BACKOFF_MS: u64 = 1_000;
const DEFAULT_TTL_MS: u64 = 24 * 60 * 60 * 1_000;
const REPLAY_CAPACITY: usize = 8_192;
const MAX_INBOX_ENTRIES: usize = 1_024;
const MAX_PEERS: usize = 256;
const MAX_OUTBOX_ENTRIES: usize = 256;
const MAX_SENT_IDS: usize = 512;
const RATE_WINDOW_MS: u64 = 60_000;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("identity already exists at {0} (refusing to overwrite)")]
    IdentityExists(PathBuf),
    #[error("identity file missing at {0}")]
    IdentityMissing(PathBuf),
    #[error("identity file must be 32 raw bytes or 64 hex characters")]
    InvalidIdentityFile,
    #[error("unknown peer '{0}' (use a 64-hex public key or a known peer's 16-hex fingerprint)")]
    UnknownPeer(String),
    #[error("recipient is not this node or broadcast")]
    UnauthorizedRecipient,
    #[error("send rate limit exceeded ({limit} per minute)")]
    RateLimited { limit: u32 },
    #[error("outbox is full (max 256 active entries)")]
    OutboxFull,
    #[error("frame size budget {0} bytes is too small for fragmentation")]
    FrameBudgetTooSmall(usize),
    #[error("payload needs {needed} fragments, exceeding max 64 at frame budget {budget} bytes")]
    FragmentLimitExceeded { needed: usize, budget: usize },
    #[error("message too large for reassembly or payload limit")]
    MessageTooLarge,
    #[error("ack references an unknown sent message id")]
    UnknownAck,
    #[error("invalid peer reference: {0}")]
    InvalidPeerRef(String),
    #[error("transport error: {0}")]
    Transport(String),
}

/// A peer destination: full public key or 16-hex-character fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerRef {
    PublicKey([u8; 32]),
    Fingerprint([u8; 8]),
}

impl FromStr for PeerRef {
    type Err = NodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            let bytes = hex::decode(s).map_err(|e| NodeError::InvalidPeerRef(e.to_string()))?;
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&bytes);
            return Ok(PeerRef::PublicKey(pk));
        }
        if s.len() == 16 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            let bytes = hex::decode(s).map_err(|e| NodeError::InvalidPeerRef(e.to_string()))?;
            let mut fp = [0u8; 8];
            fp.copy_from_slice(&bytes);
            return Ok(PeerRef::Fingerprint(fp));
        }
        Err(NodeError::InvalidPeerRef(format!(
            "expected 64-char hex public key or 16-char fingerprint, got {} chars",
            s.len()
        )))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Peer {
    pub public_key: [u8; 32],
    pub fingerprint_hex: String,
    pub name: Option<String>,
    pub last_seen_ms: u64,
    pub beacon_count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboxEntry {
    pub envelope_hex: String,
    pub received_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub msg_id_hex: String,
    pub frames: Vec<Vec<u8>>,
    pub attempts: u32,
    pub next_retry_ms: u64,
    pub last_error: Option<String>,
    pub expired: bool,
    pub created_ms: u64,
    #[serde(default)]
    pub transport_label: String,
}

#[derive(Clone, Debug)]
pub struct SendOutcome {
    pub msg_id_hex: String,
    pub session_id_hex: String,
    pub sent_copies: usize,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct PersistedState {
    seq: u32,
    peers: Vec<Peer>,
    inbox: Vec<InboxEntry>,
    outbox: Vec<OutboxEntry>,
    seen_ids: Vec<(String, u64)>,
    sent_ids: Vec<String>,
    send_times: Vec<u64>,
}

struct StateSnapshot {
    seq: u32,
    peers: Vec<Peer>,
    inbox: Vec<InboxEntry>,
    outbox: Vec<OutboxEntry>,
    sent_ids: Vec<String>,
    send_times: Vec<u64>,
    replay: ReplayGuard,
}

impl StateSnapshot {
    fn from_node(n: &Node) -> Self {
        Self {
            seq: n.seq,
            peers: n.peers.clone(),
            inbox: n.inbox.clone(),
            outbox: n.outbox.clone(),
            sent_ids: n.sent_ids.clone(),
            send_times: n.send_times.clone(),
            replay: n.replay.clone(),
        }
    }

    fn restore(self, n: &mut Node) {
        n.seq = self.seq;
        n.peers = self.peers;
        n.inbox = self.inbox;
        n.outbox = self.outbox;
        n.sent_ids = self.sent_ids;
        n.send_times = self.send_times;
        n.replay = self.replay;
    }
}

pub struct Node {
    dir: PathBuf,
    identity: Identity,
    pub rate_limit_per_minute: u32,
    pub max_frame_size: usize,
    pub max_attempts: u32,
    pub base_backoff_ms: u64,
    pub ttl_ms: u64,
    /// Logical transport label used to avoid retrying entries over a different transport.
    pub transport_label: String,
    pub peers: Vec<Peer>,
    pub inbox: Vec<InboxEntry>,
    pub outbox: Vec<OutboxEntry>,
    seq: u32,
    replay: ReplayGuard,
    sent_ids: Vec<String>,
    send_times: Vec<u64>,
    reassembler: Reassembler,
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node")
            .field("dir", &self.dir)
            .field("public_key", &hex::encode(self.identity.public))
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .field("peers", &self.peers.len())
            .field("inbox", &self.inbox.len())
            .field("outbox", &self.outbox.len())
            .finish()
    }
}

impl Node {
    pub fn create(dir: impl AsRef<Path>) -> Result<Self, NodeError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let secret_path = dir.join("identity.secret");
        if secret_path.exists() {
            return Err(NodeError::IdentityExists(secret_path));
        }
        let identity = Identity::generate();
        match write_secret_0600(&secret_path, &identity.secret) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(NodeError::IdentityExists(secret_path));
            }
            Err(e) => return Err(NodeError::Io(e)),
        }
        write_atomic(
            &dir.join("identity.public"),
            format!("{}\n", hex::encode(identity.public)).as_bytes(),
        )?;
        let state = PersistedState::default();
        write_state_file(&dir, &state)?;
        Ok(Self::from_parts(dir, identity, state))
    }

    pub fn open(dir: impl AsRef<Path>) -> Result<Self, NodeError> {
        let dir = dir.as_ref().to_path_buf();
        let secret_path = dir.join("identity.secret");
        if !secret_path.exists() {
            return Err(NodeError::IdentityMissing(secret_path));
        }
        let raw = fs::read(&secret_path)?;
        let secret: [u8; 32] = if raw.len() == 32 {
            raw.try_into().map_err(|_| NodeError::InvalidIdentityFile)?
        } else if raw.len() == 64 && raw.iter().all(|b| b.is_ascii_hexdigit()) {
            let decoded = hex::decode(&raw).map_err(|_| NodeError::InvalidIdentityFile)?;
            decoded
                .try_into()
                .map_err(|_| NodeError::InvalidIdentityFile)?
        } else {
            return Err(NodeError::InvalidIdentityFile);
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600))?;
        }
        let identity = Identity::from_secret(secret);
        let state = read_state_file(&dir)?;
        Ok(Self::from_parts(dir, identity, state))
    }

    fn from_parts(dir: PathBuf, identity: Identity, state: PersistedState) -> Self {
        let mut node = Self {
            dir,
            identity,
            rate_limit_per_minute: DEFAULT_RATE_LIMIT_PER_MINUTE,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            base_backoff_ms: DEFAULT_BASE_BACKOFF_MS,
            ttl_ms: DEFAULT_TTL_MS,
            transport_label: String::new(),
            peers: Vec::new(),
            inbox: Vec::new(),
            outbox: Vec::new(),
            seq: 0,
            replay: ReplayGuard::new(REPLAY_CAPACITY),
            sent_ids: Vec::new(),
            send_times: Vec::new(),
            reassembler: Reassembler::new(64),
        };
        node.apply_persisted(state);
        node
    }

    fn apply_persisted(&mut self, state: PersistedState) {
        let mut replay = ReplayGuard::new(REPLAY_CAPACITY);
        for (id_hex, ts) in &state.seen_ids {
            if let Ok(bytes) = hex::decode(id_hex) {
                if bytes.len() == 16 {
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&bytes);
                    let _ = replay.check(id, *ts);
                }
            }
        }
        self.seq = state.seq;
        self.peers = state.peers;
        self.inbox = state.inbox;
        self.outbox = state.outbox;
        self.sent_ids = state.sent_ids;
        self.send_times = state.send_times;
        self.replay = replay;
    }

    fn reload_from_disk(&mut self) -> Result<(), NodeError> {
        let state = read_state_file(&self.dir)?;
        self.apply_persisted(state);
        Ok(())
    }

    fn persist_state(&self) -> Result<(), NodeError> {
        let seen_ids: Vec<(String, u64)> = self
            .replay
            .iter()
            .map(|(id, ts)| (hex::encode(id), ts))
            .collect();
        let state = PersistedState {
            seq: self.seq,
            peers: self.peers.clone(),
            inbox: self.inbox.clone(),
            outbox: self.outbox.clone(),
            seen_ids,
            sent_ids: self.sent_ids.clone(),
            send_times: self.send_times.clone(),
        };
        write_state_file(&self.dir, &state)
    }

    /// Run `f` atomically against fresh on-disk state under an exclusive lock.
    /// The boolean in `Ok((value, persist))` controls whether state is written.
    /// On `Err` or write failure, in-memory state is rolled back to the reloaded
    /// snapshot and nothing is written. Never call with network I/O inside `f`.
    fn with_transaction<R>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<(R, bool), NodeError>,
    ) -> Result<R, NodeError> {
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join("node.lock"))?;
        lock_file.lock()?;
        let outcome = (|| {
            self.reload_from_disk()?;
            let before = StateSnapshot::from_node(self);
            match f(self) {
                Ok((value, should_persist)) => {
                    if should_persist {
                        if let Err(e) = self.persist_state() {
                            before.restore(self);
                            return Err(e);
                        }
                    }
                    Ok(value)
                }
                Err(e) => {
                    before.restore(self);
                    Err(e)
                }
            }
        })();
        let _ = lock_file.unlock();
        outcome
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn fingerprint_hex(&self) -> String {
        hex::encode(fingerprint8(&self.identity.public))
    }

    pub fn upsert_peer(
        &mut self,
        public_key: [u8; 32],
        name: Option<String>,
    ) -> Result<(), NodeError> {
        let now = now_ms();
        self.with_transaction(|node| {
            node.upsert_peer_at(public_key, name, now);
            Ok(((), true))
        })
    }

    fn upsert_peer_at(&mut self, public_key: [u8; 32], name: Option<String>, now: u64) {
        if let Some(p) = self.peers.iter_mut().find(|p| p.public_key == public_key) {
            if name.is_some() {
                p.name = name;
            }
            p.last_seen_ms = now;
            return;
        }
        if self.peers.len() >= MAX_PEERS {
            if let Some((oldest_idx, _)) = self
                .peers
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.last_seen_ms)
            {
                self.peers.remove(oldest_idx);
            }
        }
        self.peers.push(Peer {
            public_key,
            fingerprint_hex: hex::encode(fingerprint8(&public_key)),
            name,
            last_seen_ms: now,
            beacon_count: 0,
        });
    }

    fn resolve_dest(&self, to: &PeerRef) -> Result<[u8; 32], NodeError> {
        match to {
            PeerRef::PublicKey(pk) => Ok(*pk),
            PeerRef::Fingerprint(fp) => self
                .peers
                .iter()
                .find(|p| fingerprint8(&p.public_key) == *fp)
                .map(|p| p.public_key)
                .ok_or_else(|| NodeError::UnknownPeer(hex::encode(fp))),
        }
    }

    fn rate_limited(&self, now: u64) -> bool {
        self.send_times
            .iter()
            .filter(|t| **t <= now && now - **t < RATE_WINDOW_MS)
            .count()
            >= self.rate_limit_per_minute as usize
    }

    pub async fn send_text<T: Transport>(
        &mut self,
        transport: &mut T,
        to: &PeerRef,
        text: &str,
    ) -> Result<SendOutcome, NodeError> {
        let payload = build_text_payload(text);
        self.send_payload(transport, to, MessageType::Text, payload)
            .await
    }

    pub async fn send_seed<T: Transport>(
        &mut self,
        transport: &mut T,
        to: &PeerRef,
        seed: &Seed,
        sampler: SamplerKind,
        count: u32,
    ) -> Result<SendOutcome, NodeError> {
        let payload = build_seed_payload(seed, sampler, count);
        self.send_payload(transport, to, MessageType::SeedAnnouncement, payload)
            .await
    }

    pub async fn send_payload<T: Transport>(
        &mut self,
        transport: &mut T,
        to: &PeerRef,
        msg_type: MessageType,
        payload: Vec<u8>,
    ) -> Result<SendOutcome, NodeError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(NodeError::MessageTooLarge);
        }
        let _ = self.retry_outbox(transport).await?;
        let mtu = transport.mtu().await;

        // Phase 1: validate, rate-limit, and reserve seq/sent_ids under lock BEFORE network I/O.
        let (msg, frames) = self.with_transaction(|node| {
            let now = now_ms();
            let dest = node.resolve_dest(to)?;
            if node.rate_limited(now) {
                return Err(NodeError::RateLimited {
                    limit: node.rate_limit_per_minute,
                });
            }
            let seq = node.seq;
            let flags = if dest == [0u8; 32] {
                0
            } else {
                FLAG_ACK_REQUESTED
            };
            let msg = build_message(
                msg_type,
                payload.clone(),
                &node.identity,
                Some(dest),
                flags,
                node.ttl_ms,
                seq,
                now,
            )?;
            let wire = msg.to_wire_bytes();
            let budget = mtu.min(node.max_frame_size);
            let frames = build_frames_for_budget(&msg, &wire, budget, &node.identity)?;

            if node.outbox.len() >= MAX_OUTBOX_ENTRIES {
                node.evict_expired_outbox();
            }
            if node.outbox.len() >= MAX_OUTBOX_ENTRIES {
                return Err(NodeError::OutboxFull);
            }

            node.seq = node.seq.wrapping_add(1);
            node.send_times
                .retain(|t| *t <= now && now - *t < RATE_WINDOW_MS);
            node.send_times.push(now);
            node.sent_ids.push(hex::encode(msg.header.msg_id));
            if node.sent_ids.len() > MAX_SENT_IDS {
                let excess = node.sent_ids.len() - MAX_SENT_IDS;
                node.sent_ids.drain(0..excess);
            }
            Ok(((msg, frames), true))
        })?;

        let msg_id_hex = hex::encode(msg.header.msg_id);
        let session_id_hex = hex::encode(msg.header.session_id);

        // Phase 2: network I/O outside the lock.
        let (sent, error) = send_frames(transport, &frames).await;

        // Phase 3: track for ARQ retransmission until ACKed (or expired), also on full
        // transport-Ok handoff because lossy/RF links can drop frames silently.
        let frames_for_retry = frames.clone();
        self.with_transaction(|node| {
            if node.outbox.len() >= MAX_OUTBOX_ENTRIES {
                node.evict_expired_outbox();
            }
            let now = now_ms();
            node.outbox.push(OutboxEntry {
                msg_id_hex: msg_id_hex.clone(),
                frames: frames_for_retry,
                attempts: 1,
                next_retry_ms: now.saturating_add(backoff_ms(node.base_backoff_ms, 1)),
                last_error: error.clone(),
                expired: node.max_attempts <= 1,
                created_ms: now,
                transport_label: node.transport_label.clone(),
            });
            Ok(((), true))
        })?;

        Ok(SendOutcome {
            msg_id_hex,
            session_id_hex,
            sent_copies: sent,
            error,
        })
    }

    /// Send a standalone signed Ack for a received inner message without
    /// consuming user message rate-limit budget. Never queues ACKs for retries.
    pub async fn send_ack<T: Transport>(
        &mut self,
        transport: &mut T,
        to: [u8; 32],
        acked_msg_id: [u8; 16],
    ) -> Result<(), NodeError> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let payload = build_ack_payload(acked_msg_id, 0);
        let msg = build_message(
            MessageType::Ack,
            payload,
            &self.identity,
            Some(to),
            0,
            self.ttl_ms,
            seq,
            now_ms(),
        )?;
        let wire = msg.to_wire_bytes();
        let mtu = transport.mtu().await;
        if wire.len() > mtu {
            return Err(NodeError::FrameBudgetTooSmall(mtu));
        }
        transport
            .send(&wire)
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))
    }

    fn evict_expired_outbox(&mut self) {
        self.outbox.retain(|e| !e.expired);
    }

    pub async fn retry_outbox<T: Transport>(
        &mut self,
        transport: &mut T,
    ) -> Result<usize, NodeError> {
        // Phase 1: reserve due entries under lock so concurrent callers do not double-pick them.
        let batch = self.with_transaction(|node| {
            let now = now_ms();
            let mut due_ids = Vec::new();
            for e in &mut node.outbox {
                if e.expired || e.frames.is_empty() || e.next_retry_ms > now {
                    continue;
                }
                if !e.transport_label.is_empty()
                    && !node.transport_label.is_empty()
                    && e.transport_label != node.transport_label
                {
                    continue;
                }
                let next_att = e.attempts.saturating_add(1);
                e.next_retry_ms = now.saturating_add(backoff_ms(node.base_backoff_ms, next_att));
                due_ids.push((e.msg_id_hex.clone(), e.frames.clone()));
            }
            let persist = !due_ids.is_empty();
            Ok((due_ids, persist))
        })?;

        if batch.is_empty() {
            return Ok(0);
        }

        // Phase 2: send outside lock.
        let mut results = Vec::with_capacity(batch.len());
        for (id_hex, frames) in &batch {
            let (sent, err) = send_frames(transport, frames).await;
            results.push((id_hex.clone(), sent, err));
        }

        // Phase 3: apply outcomes.
        let now = now_ms();
        let delivered_frames = self.with_transaction(|node| {
            let mut delivered_frames = 0usize;
            for (id_hex, sent, err) in &results {
                if let Some(e) = node.outbox.iter_mut().find(|e| &e.msg_id_hex == id_hex) {
                    // Entries stay queued until an Ack arrives or max attempts reached.
                    e.attempts = e.attempts.saturating_add(1);
                    e.last_error = err.clone();
                    e.next_retry_ms =
                        now.saturating_add(backoff_ms(node.base_backoff_ms, e.attempts));
                    e.expired = e.attempts >= node.max_attempts;
                    delivered_frames += *sent;
                }
            }
            Ok((delivered_frames, true))
        })?;

        Ok(delivered_frames)
    }

    /// Validate and record an inbound frame. Returns the complete inner
    /// envelope bytes when a full message is ready, or `None` for buffered
    /// fragments. Partial fragments never touch the replay guard or disk; replay
    /// and inbox updates commit atomically together only after all checks pass.
    pub fn handle_inbound(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, NodeError> {
        let now = now_ms();
        self.reassembler
            .evict_stale(now, self.ttl_ms.min(3_600_000));
        let (header, payload) = validate_received(frame, now, None)?;

        if !header.is_broadcast() && header.dest != self.identity.public {
            return Err(NodeError::UnauthorizedRecipient);
        }

        let (complete_wire, inner_header, inner_payload) = if header.flags & FLAG_FRAGMENT != 0 {
            let frag = parse_fragment(&payload)?;
            let msg_id_index = u16::from_le_bytes([header.msg_id[14], header.msg_id[15]]);
            if msg_id_index != frag.index {
                return Err(ProtocolError::Malformed("fragment index/msg_id mismatch").into());
            }
            // Namespace group by verified outer sender fingerprint and session_id.
            let mut group_key = [0u8; 16];
            group_key[..8].copy_from_slice(&fingerprint8(&header.sender));
            group_key[8..].copy_from_slice(&header.session_id);
            match self
                .reassembler
                .add_fragment(group_key, frag.index, frag.total, frag.chunk, now)?
            {
                Some(wire) => {
                    let (ih, ip) = validate_received(&wire, now, None)?;
                    if !ih.is_broadcast() && ih.dest != self.identity.public {
                        return Err(NodeError::UnauthorizedRecipient);
                    }
                    (wire, ih, ip)
                }
                None => return Ok(None),
            }
        } else {
            (frame.to_vec(), header, payload)
        };

        validate_payload_schema(inner_header.msg_type, &inner_payload)?;

        self.with_transaction(|node| {
            if node.replay.contains(&inner_header.msg_id) {
                return Err(ProtocolError::Duplicate.into());
            }
            if inner_header.msg_type == MessageType::Ack {
                let (acked_id, _status) = parse_ack(&inner_payload)?;
                let ack_hex = hex::encode(acked_id);
                if !node.sent_ids.contains(&ack_hex) {
                    return Err(NodeError::UnknownAck);
                }
                node.outbox.retain(|e| e.msg_id_hex != ack_hex);
            }
            node.replay.check(inner_header.msg_id, now)?;
            let sender = inner_header.sender;
            node.upsert_peer_at(sender, None, now);
            if matches!(
                inner_header.msg_type,
                MessageType::Beacon | MessageType::Capability
            ) {
                if let Some(p) = node.peers.iter_mut().find(|p| p.public_key == sender) {
                    p.beacon_count += 1;
                }
            }
            node.inbox.push(InboxEntry {
                envelope_hex: hex::encode(&complete_wire),
                received_ms: now,
            });
            if node.inbox.len() > MAX_INBOX_ENTRIES {
                let excess = node.inbox.len() - MAX_INBOX_ENTRIES;
                node.inbox.drain(0..excess);
            }
            Ok(((), true))
        })?;

        Ok(Some(complete_wire))
    }

    pub fn record_inbound(&mut self, frame: Vec<u8>) -> Result<(), NodeError> {
        self.handle_inbound(&frame).map(|_| ())
    }
}

fn build_frames_for_budget(
    msg: &SignedMessage,
    wire: &[u8],
    budget: usize,
    identity: &Identity,
) -> Result<Vec<Vec<u8>>, NodeError> {
    if wire.len() <= budget {
        return Ok(vec![wire.to_vec()]);
    }
    if budget <= FRAME_OVERHEAD {
        return Err(NodeError::FrameBudgetTooSmall(budget));
    }
    let frame_payload_limit = budget - (HEADER_LEN + SIGNATURE_LEN + CRC_LEN);
    let fragments =
        telegnosis_protocol::fragment_payload(wire, frame_payload_limit).map_err(|e| match e {
            ProtocolError::Malformed(_) => NodeError::FragmentLimitExceeded {
                needed: wire.len().div_ceil(budget - FRAME_OVERHEAD),
                budget,
            },
            other => NodeError::Protocol(other),
        })?;
    let mut out = Vec::with_capacity(fragments.len());
    for f in fragments {
        let mut fh: MessageHeader = msg.header.clone();
        fh.flags |= FLAG_FRAGMENT;
        fh.msg_id[0] ^= 0xFF;
        fh.msg_id[14..16].copy_from_slice(&f.index.to_le_bytes());
        fh.payload_len = (4 + f.chunk.len()) as u32;
        let header_bytes = fh.encode_header_bytes();
        let frag_payload = serialize_fragment(f.index, f.total, &f.chunk);
        let sig = sign_identity(&header_bytes, &frag_payload, identity);
        out.push(encode_envelope(&fh, &frag_payload, sig));
    }
    Ok(out)
}

async fn send_frames<T: Transport>(
    transport: &mut T,
    frames: &[Vec<u8>],
) -> (usize, Option<String>) {
    let mut sent = 0;
    for frame in frames {
        match transport.send(frame).await {
            Ok(()) => sent += 1,
            Err(e) => return (sent, Some(e.to_string())),
        }
    }
    (sent, None)
}

fn backoff_ms(base_ms: u64, attempts: u32) -> u64 {
    let shift = attempts.min(8);
    base_ms.saturating_mul(1u64 << shift)
}

fn read_state_file(dir: &Path) -> Result<PersistedState, NodeError> {
    let path = dir.join("state.json");
    if !path.exists() {
        return Ok(PersistedState::default());
    }
    let bytes = fs::read(&path)?;
    if bytes.is_empty() {
        return Err(NodeError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "state.json is empty",
        )));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn write_state_file(dir: &Path, state: &PersistedState) -> Result<(), NodeError> {
    let bytes = serde_json::to_vec(state)?;
    write_atomic(&dir.join("state.json"), &bytes)
}

fn write_secret_0600(path: &Path, secret: &[u8; 32]) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(secret)?;
    file.sync_all()?;
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), NodeError> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state.json".to_string());
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));
    let write_result = (|| -> Result<(), std::io::Error> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(NodeError::Io(e));
    }
    if let Some(parent) = path.parent() {
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(())
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Node>();
};
