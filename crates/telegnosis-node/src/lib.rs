//! Persistent node orchestration for Telegnosis Link.
//!
//! Owns the Ed25519 identity (mode 0600), peers, inbox, bounded outbox retries,
//! persisted replay protection, sliding-window send rate limiting, and MTU
//! fragmentation/reassembly. All mutable state lives in one atomically replaced
//! `state.json` file so inbox and replay seen-IDs cannot diverge on restart.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use telegnosis_core::sampler::SamplerKind;
use telegnosis_core::seed::Seed;
use telegnosis_protocol::crypto::{fingerprint8, sign_identity, Identity};
use telegnosis_protocol::{
    build_message, build_seed_payload, build_text_payload, encode_envelope, now_ms, parse_ack,
    parse_fragment, serialize_fragment, validate_received, MessageHeader, MessageType,
    ProtocolError, Reassembler, ReplayGuard, SignedMessage, FLAG_FRAGMENT, HEADER_LEN,
    MAX_PAYLOAD_LEN,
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
const MAX_OUTBOX_ENTRIES: usize = 256;
const MAX_SENT_IDS: usize = 512;
const RATE_WINDOW_MS: u64 = 60_000;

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
    #[error("outbox is full (max 256 entries)")]
    OutboxFull,
    #[error("frame size budget {0} bytes is too small for fragmentation")]
    FrameBudgetTooSmall(usize),
    #[error("message too large for reassembly or payload limit")]
    MessageTooLarge,
    #[error("ack references an unknown sent message id")]
    UnknownAck,
    #[error("invalid peer reference: {0}")]
    InvalidPeerRef(String),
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
}

#[derive(Clone, Debug)]
pub struct SendOutcome {
    pub msg_id_hex: String,
    pub session_id_hex: String,
    pub sent_copies: usize,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct PersistedState {
    seq: u32,
    peers: Vec<Peer>,
    inbox: Vec<InboxEntry>,
    outbox: Vec<OutboxEntry>,
    seen_ids: Vec<(String, u64)>,
    sent_ids: Vec<String>,
    send_times: Vec<u64>,
}

pub struct Node {
    dir: PathBuf,
    identity: Identity,
    pub rate_limit_per_minute: u32,
    pub max_frame_size: usize,
    pub max_attempts: u32,
    pub base_backoff_ms: u64,
    pub ttl_ms: u64,
    pub peers: Vec<Peer>,
    pub inbox: Vec<InboxEntry>,
    pub outbox: Vec<OutboxEntry>,
    seq: u32,
    replay: ReplayGuard,
    seen_log: Vec<(String, u64)>,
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
        write_secret_0600(&secret_path, &identity.secret)?;
        write_atomic(
            &dir.join("identity.public"),
            format!("{}\n", hex::encode(identity.public)).as_bytes(),
        )?;
        Self::persist_fresh(&dir, &identity)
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
        let state_path = dir.join("state.json");
        let state: PersistedState = if state_path.exists() {
            serde_json::from_slice(&fs::read(&state_path)?)?
        } else {
            PersistedState::default()
        };
        Ok(Self::from_parts(dir, identity, state))
    }

    fn from_parts(dir: PathBuf, identity: Identity, state: PersistedState) -> Self {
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
        Self {
            dir,
            identity,
            rate_limit_per_minute: DEFAULT_RATE_LIMIT_PER_MINUTE,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            base_backoff_ms: DEFAULT_BASE_BACKOFF_MS,
            ttl_ms: DEFAULT_TTL_MS,
            peers: state.peers,
            inbox: state.inbox,
            outbox: state.outbox,
            seq: state.seq,
            replay,
            seen_log: state.seen_ids,
            sent_ids: state.sent_ids,
            send_times: state.send_times,
            reassembler: Reassembler::new(64),
        }
    }

    fn persist_fresh(dir: &Path, identity: &Identity) -> Result<Self, NodeError> {
        let node = Self::from_parts(
            dir.to_path_buf(),
            identity.clone(),
            PersistedState::default(),
        );
        node.persist()?;
        Ok(node)
    }

    fn persist(&self) -> Result<(), NodeError> {
        let state = PersistedState {
            seq: self.seq,
            peers: self.peers.clone(),
            inbox: self.inbox.clone(),
            outbox: self.outbox.clone(),
            seen_ids: self.seen_log.clone(),
            sent_ids: self.sent_ids.clone(),
            send_times: self.send_times.clone(),
        };
        let bytes = serde_json::to_vec(&state)?;
        write_atomic(&self.dir.join("state.json"), &bytes)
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
        self.upsert_peer_at(public_key, name, now);
        self.persist()
    }

    fn upsert_peer_at(&mut self, public_key: [u8; 32], name: Option<String>, now: u64) {
        if let Some(p) = self.peers.iter_mut().find(|p| p.public_key == public_key) {
            if name.is_some() {
                p.name = name;
            }
            p.last_seen_ms = now;
        } else {
            self.peers.push(Peer {
                public_key,
                fingerprint_hex: hex::encode(fingerprint8(&public_key)),
                name,
                last_seen_ms: now,
                beacon_count: 0,
            });
        }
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

    fn check_rate_limit(&mut self, now: u64) -> Result<(), NodeError> {
        self.send_times
            .retain(|t| now.saturating_sub(*t) < RATE_WINDOW_MS);
        if self.send_times.len() >= self.rate_limit_per_minute as usize {
            return Err(NodeError::RateLimited {
                limit: self.rate_limit_per_minute,
            });
        }
        self.send_times.push(now);
        Ok(())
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
        let now = now_ms();
        self.check_rate_limit(now)?;
        self.retry_outbox(transport).await?;

        let dest = self.resolve_dest(to)?;
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);

        let msg = build_message(
            msg_type,
            payload,
            &self.identity,
            Some(dest),
            0,
            self.ttl_ms,
            seq,
            now,
        )?;
        if msg.payload.len() > MAX_PAYLOAD_LEN {
            return Err(NodeError::MessageTooLarge);
        }
        let msg_id_hex = hex::encode(msg.header.msg_id);
        let session_id_hex = hex::encode(msg.header.session_id);
        self.sent_ids.push(msg_id_hex.clone());
        if self.sent_ids.len() > MAX_SENT_IDS {
            let excess = self.sent_ids.len() - MAX_SENT_IDS;
            self.sent_ids.drain(0..excess);
        }

        let wire = msg.to_wire_bytes();
        let budget = (transport.mtu().await).min(self.max_frame_size);
        let frames = build_frames_for_budget(&msg, &wire, budget, &self.identity)?;
        let (sent, error) = send_frames(transport, &frames).await;

        if sent < frames.len() {
            if self.outbox.len() >= MAX_OUTBOX_ENTRIES {
                self.evict_expired_outbox();
            }
            if self.outbox.len() >= MAX_OUTBOX_ENTRIES {
                self.persist()?;
                return Err(NodeError::OutboxFull);
            }
            let base_backoff = self.base_backoff_ms;
            self.outbox.push(OutboxEntry {
                msg_id_hex: msg_id_hex.clone(),
                frames: frames[sent..].to_vec(),
                attempts: 1,
                next_retry_ms: now + backoff_ms(base_backoff, 1),
                last_error: error.clone(),
                expired: self.max_attempts <= 1,
                created_ms: now,
            });
        }
        self.persist()?;
        Ok(SendOutcome {
            msg_id_hex,
            session_id_hex,
            sent_copies: sent,
            error,
        })
    }

    fn evict_expired_outbox(&mut self) -> bool {
        let before = self.outbox.len();
        self.outbox.retain(|e| !e.expired);
        self.outbox.len() < before
    }

    pub async fn retry_outbox<T: Transport>(
        &mut self,
        transport: &mut T,
    ) -> Result<usize, NodeError> {
        let now = now_ms();
        let base_backoff = self.base_backoff_ms;
        let max_attempts = self.max_attempts;
        let mut delivered_frames = 0usize;
        let mut i = 0;
        while i < self.outbox.len() {
            if self.outbox[i].expired || self.outbox[i].next_retry_ms > now {
                i += 1;
                continue;
            }
            let frames = self.outbox[i].frames.clone();
            let (sent, err) = send_frames(transport, &frames).await;
            delivered_frames += sent;
            self.outbox[i].frames.drain(0..sent);
            if self.outbox[i].frames.is_empty() {
                self.outbox.remove(i);
                continue;
            }
            self.outbox[i].attempts += 1;
            self.outbox[i].last_error = err;
            self.outbox[i].next_retry_ms = now + backoff_ms(base_backoff, self.outbox[i].attempts);
            self.outbox[i].expired = self.outbox[i].attempts >= max_attempts;
            i += 1;
        }
        self.persist()?;
        Ok(delivered_frames)
    }

    /// Validate and record an inbound frame. Returns the complete inner
    /// envelope bytes when a full message is ready (immediately for unfragmented
    /// frames, or once the last fragment arrives), or `None` for buffered fragments.
    pub fn handle_inbound(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, NodeError> {
        let now = now_ms();
        self.reassembler
            .evict_stale(now, self.ttl_ms.min(3_600_000));
        let (header, payload) = validate_received(frame, now, Some(&mut self.replay))?;
        self.record_seen(&header.msg_id, now);

        if !header.is_broadcast() && header.dest != self.identity.public {
            self.persist()?;
            return Err(NodeError::UnauthorizedRecipient);
        }

        let (inner_header, inner_payload, complete_wire) = if header.flags & FLAG_FRAGMENT != 0 {
            let frag = parse_fragment(&payload)?;
            let mut group_key = header.msg_id;
            group_key[14..16].copy_from_slice(&0u16.to_le_bytes());
            match self
                .reassembler
                .add_fragment(group_key, frag.index, frag.total, frag.chunk, now)?
            {
                Some(wire) => {
                    let (h, p) = validate_received(&wire, now, Some(&mut self.replay))?;
                    if !h.is_broadcast() && h.dest != self.identity.public {
                        self.persist()?;
                        return Err(NodeError::UnauthorizedRecipient);
                    }
                    self.record_seen(&h.msg_id, now);
                    (h, p, wire)
                }
                None => {
                    self.persist()?;
                    return Ok(None);
                }
            }
        } else {
            (header, payload, frame.to_vec())
        };

        if inner_header.msg_type == MessageType::Ack {
            let (acked_id, _status) = parse_ack(&inner_payload)?;
            let ack_hex = hex::encode(acked_id);
            if !self.sent_ids.contains(&ack_hex) {
                self.persist()?;
                return Err(NodeError::UnknownAck);
            }
        }

        let sender = inner_header.sender;
        self.upsert_peer_at(sender, None, now);
        if matches!(
            inner_header.msg_type,
            MessageType::Beacon | MessageType::Capability
        ) {
            if let Some(p) = self.peers.iter_mut().find(|p| p.public_key == sender) {
                p.beacon_count += 1;
            }
        }
        self.inbox.push(InboxEntry {
            envelope_hex: hex::encode(&complete_wire),
            received_ms: now,
        });
        if self.inbox.len() > MAX_INBOX_ENTRIES {
            let excess = self.inbox.len() - MAX_INBOX_ENTRIES;
            self.inbox.drain(0..excess);
        }
        self.persist()?;
        Ok(Some(complete_wire))
    }

    pub fn record_inbound(&mut self, frame: Vec<u8>) -> Result<(), NodeError> {
        self.handle_inbound(&frame).map(|_| ())
    }

    fn record_seen(&mut self, msg_id: &[u8; 16], ts: u64) {
        self.seen_log.push((hex::encode(msg_id), ts));
        if self.seen_log.len() > REPLAY_CAPACITY {
            let excess = self.seen_log.len() - REPLAY_CAPACITY;
            self.seen_log.drain(0..excess);
        }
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
    let fragments = telegnosis_protocol::fragment_payload(wire, frame_payload_limit)?;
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

fn write_secret_0600(path: &Path, secret: &[u8; 32]) -> Result<(), NodeError> {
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
    let tmp = path.with_extension("tmp");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Node>();
};
