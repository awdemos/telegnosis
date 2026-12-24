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
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use telegnosis_core::sampler::SamplerKind;
use telegnosis_core::seed::Seed;
use telegnosis_protocol::crypto::{fingerprint8, sign_identity, Identity};
use telegnosis_protocol::{
    build_ack_payload, build_message, build_seed_payload, build_text_payload, decode_envelope,
    encode_envelope, now_ms, parse_ack, parse_fragment, serialize_fragment,
    validate_payload_schema, validate_received, MessageHeader, MessageType, ProtocolError,
    Reassembler, ReplayGuard, SignedMessage, FLAG_ACK_REQUESTED, FLAG_ENCRYPTED, FLAG_FRAGMENT,
    HEADER_LEN, MAX_ENVELOPE_LEN, MAX_FRAGMENTS, MAX_PAYLOAD_LEN,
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
const MAX_INBOX_HEX_BYTES: usize = 2 * 1024 * 1024;
const MAX_PEERS: usize = 256;
const MAX_OUTBOX_ENTRIES: usize = 256;
const MAX_OUTBOX_BYTES: usize = 8 * 1024 * 1024;
const MAX_SENT_IDS: usize = 512;
const RATE_WINDOW_MS: u64 = 60_000;
const CLAIM_LEASE_MS: u64 = 30_000;
const RETRY_PHASE2_BUDGET_MS: u64 = 5_000;
const DEFAULT_INBOUND_RATE_PER_MINUTE: u32 = 240;
const DEFAULT_INBOUND_BURST: u32 = 512;
const MAX_OUTBOX_ENTRY_AGE_MS: u64 = 24 * 60 * 60 * 1_000;
const CREATE_LOCK_TIMEOUT_MS: u64 = 10_000;
const MAX_RETRY_BATCH_ENTRIES: usize = 4;
const MAX_RETRY_BATCH_FRAMES: usize = 64;
const MAX_STATE_FILE_BYTES: u64 = 24 * 1024 * 1024;
const SEQ_BLOCK_SIZE: u32 = 64;
const REACK_COOLDOWN_MS: u64 = 500;
const DEFAULT_ACK_RATE_PER_MINUTE: u32 = 90;
const DEFAULT_ACK_BURST: u32 = 8;
const DEFAULT_LOCK_TIMEOUT_MS: u64 = 2_000;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static CLAIM_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    #[error("invalid ack: {0}")]
    InvalidAck(String),
    #[error("identity/public/state files exist without identity.secret (blocking file: {0}; refusing to overwrite or wipe); move the blocking file aside or use a fresh directory")]
    StateAlreadyExists(PathBuf),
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Peer {
    pub public_key: [u8; 32],
    pub fingerprint_hex: String,
    pub name: Option<String>,
    pub last_seen_ms: u64,
    pub beacon_count: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InboxEntry {
    pub envelope_hex: String,
    pub received_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboxEntry {
    pub msg_id_hex: String,
    #[serde(
        default,
        serialize_with = "serialize_frames",
        deserialize_with = "deserialize_frames"
    )]
    pub frames: Vec<Vec<u8>>,
    pub attempts: u32,
    pub next_retry_ms: u64,
    pub last_error: Option<String>,
    pub expired: bool,
    pub created_ms: u64,
    pub transport_label: String,
    pub dest: [u8; 32],
    pub claim_token: u64,
    pub claim_until_ms: u64,
    /// Per-entry retry policy set at creation so other handles cannot change it.
    pub max_attempts: u32,
}

/// Outcome of ingesting a frame, distinguishing fresh delivery from re-ACKable duplicates.
#[derive(Clone, Debug)]
pub enum IngestOutcome {
    Delivered(Vec<u8>),
    BufferedFragment,
    Duplicate(Vec<u8>),
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn entry_wire_expired(e: &OutboxEntry, now: u64) -> bool {
    e.frames
        .first()
        .and_then(|f| decode_envelope(f).ok())
        .map(|env| now >= env.header.expires_ms)
        .unwrap_or(false)
}

fn entry_max_attempts(e: &OutboxEntry, node_default: u32) -> u32 {
    if e.max_attempts == 0 {
        node_default.max(1)
    } else {
        e.max_attempts
    }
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
    #[serde(default, deserialize_with = "deserialize_peers")]
    peers: Vec<Peer>,
    #[serde(default, deserialize_with = "deserialize_inbox")]
    inbox: Vec<InboxEntry>,
    #[serde(default, deserialize_with = "deserialize_outbox")]
    outbox: Vec<OutboxEntry>,
    #[serde(default, deserialize_with = "deserialize_seen_ids")]
    seen_ids: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_sent_ids")]
    sent_ids: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_sent_dests")]
    sent_dests: Vec<(String, [u8; 32])>,
    #[serde(default, deserialize_with = "deserialize_send_times")]
    send_times: Vec<u64>,
    #[serde(default)]
    replay_version: u32,
}

#[derive(Serialize)]
struct StateView<'a> {
    seq: u32,
    peers: &'a [Peer],
    inbox: &'a [InboxEntry],
    outbox: &'a [OutboxEntry],
    seen_ids: SeenIdsSer<'a>,
    sent_ids: &'a [String],
    sent_dests: &'a [(String, [u8; 32])],
    send_times: &'a [u64],
    replay_version: u32,
}

struct SeenIdsSer<'a>(&'a ReplayGuard);

impl Serialize for SeenIdsSer<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for (id, _) in self.0.iter() {
            seq.serialize_element(&HexBytesSer(&id))?;
        }
        seq.end()
    }
}

struct HexBytesSer<'a>(&'a [u8]);

impl Serialize for HexBytesSer<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 64];
        let n = self.0.len().min(32);
        for (i, b) in self.0[..n].iter().enumerate() {
            buf[2 * i] = HEX[(b >> 4) as usize];
            buf[2 * i + 1] = HEX[(b & 0x0f) as usize];
        }
        let text = std::str::from_utf8(&buf[..2 * n]).map_err(serde::ser::Error::custom)?;
        s.serialize_str(text)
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
    /// Maximum remaining validity horizon accepted on inbound messages (bounds replay window).
    pub max_accepted_ttl_ms: u64,
    /// Logical transport label used to avoid retrying entries over a different transport.
    pub transport_label: String,
    pub peers: Vec<Peer>,
    pub inbox: Vec<InboxEntry>,
    pub outbox: Vec<OutboxEntry>,
    seq: u32,
    seq_next: u32,
    seq_remaining: u32,
    replay: ReplayGuard,
    sent_ids: Vec<String>,
    sent_dests: Vec<(String, [u8; 32])>,
    send_times: Vec<u64>,
    reassembler: Reassembler,
    pub ack_rate_per_minute: u32,
    pub ack_burst: u32,
    /// Max newly persisted inbound messages per minute per handle (0 = unlimited).
    pub inbound_rate_per_minute: u32,
    pub inbound_burst: u32,
    inbound_tokens: f64,
    inbound_last_ms: u64,
    ack_tokens: f64,
    ack_last_ms: u64,
    recent_reacks: std::collections::HashMap<[u8; 16], u64>,
    owned_claims: Vec<u64>,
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_existed = dir.exists();
            fs::create_dir_all(&dir)?;
            if !dir_existed {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            }
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&dir)?;
        // Hold exclusive node.lock for the whole creation so concurrent `init` runs
        // serialize and a loser never overwrites winner's public/state files. Bounded
        // wait so `init` never blocks indefinitely on a wedged lock holder.
        let lock_file = open_and_lock_exclusive(&dir, CREATE_LOCK_TIMEOUT_MS)?;
        let outcome = (|| -> Result<Self, NodeError> {
            let secret_path = dir.join("identity.secret");
            if secret_path.exists() || fs::symlink_metadata(&secret_path).is_ok() {
                return Err(NodeError::IdentityExists(secret_path));
            }
            sweep_state_tmp_files(&dir);
            sweep_secret_tmp_files(&dir);
            let state_p = dir.join("state.json");
            let public_p = dir.join("identity.public");
            let pub_exists = public_p.exists() || fs::symlink_metadata(&public_p).is_ok();
            let state_exists = state_p.exists() || fs::symlink_metadata(&state_p).is_ok();
            if pub_exists || state_exists {
                // Self-heal leftover partial create ONLY when no secret exists (checked above)
                // and state.json is provably default-empty (or missing alongside only a 0-byte
                // identity.public). Never wipe a lone non-empty identity.public file.
                let state_empty = if !state_exists {
                    pub_exists
                        && fs::metadata(&public_p)
                            .map(|m| m.is_file() && m.len() == 0)
                            .unwrap_or(false)
                } else {
                    provably_empty_state(&state_p)
                };
                if !state_empty {
                    let p = if pub_exists {
                        public_p.clone()
                    } else {
                        state_p.clone()
                    };
                    return Err(NodeError::StateAlreadyExists(p));
                }
                let _ = fs::remove_file(&public_p);
                let _ = fs::remove_file(&state_p);
                fsync_parent(&dir);
            }
            let identity = Identity::generate();
            let state = PersistedState {
                replay_version: 2,
                ..PersistedState::default()
            };
            // Install secret FIRST: after it exists, Node::open always works (defaults state.json).
            match write_secret_0600(&secret_path, &identity.secret) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(NodeError::IdentityExists(secret_path));
                }
                Err(e) => return Err(NodeError::Io(e)),
            }
            let rest = (|| -> Result<(), NodeError> {
                write_atomic(
                    &public_p,
                    format!("{}\n", hex::encode(identity.public)).as_bytes(),
                )?;
                write_state_file(&dir, &state)?;
                Ok(())
            })();
            if let Err(e) = rest {
                // Clean up only files this call created so a failed create never bricks retries.
                let _ = fs::remove_file(&secret_path);
                let _ = fs::remove_file(&public_p);
                let _ = fs::remove_file(&state_p);
                fsync_parent(&dir);
                return Err(e);
            }
            Ok(Self::from_parts(dir.clone(), identity, state))
        })();
        let _ = lock_file.unlock();
        outcome
    }

    pub fn open(dir: impl AsRef<Path>) -> Result<Self, NodeError> {
        let dir = dir.as_ref().to_path_buf();
        let secret_path = dir.join("identity.secret");
        if fs::symlink_metadata(&secret_path).is_err() {
            return Err(NodeError::IdentityMissing(secret_path));
        }
        let mut secret_file = open_regular_nonblocking(&secret_path)?;
        let mut raw = Vec::new();
        std::io::Read::by_ref(&mut secret_file)
            .take(1025)
            .read_to_end(&mut raw)
            .map_err(NodeError::Io)?;
        if raw.len() > 1024 {
            return Err(NodeError::InvalidIdentityFile);
        }
        let secret: [u8; 32] = if raw.len() == 32 {
            raw.try_into().map_err(|_| NodeError::InvalidIdentityFile)?
        } else {
            let text = std::str::from_utf8(&raw)
                .map_err(|_| NodeError::InvalidIdentityFile)?
                .trim();
            if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(NodeError::InvalidIdentityFile);
            }
            let decoded = hex::decode(text).map_err(|_| NodeError::InvalidIdentityFile)?;
            decoded
                .try_into()
                .map_err(|_| NodeError::InvalidIdentityFile)?
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Only chmod when group/other bits are set: avoids failing on read-only mounts
            // or ACL-shared files and avoids touching ctime on normal opens.
            let mode = secret_file.metadata()?.permissions().mode();
            if mode & 0o077 != 0 {
                secret_file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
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
            max_accepted_ttl_ms: DEFAULT_TTL_MS,
            transport_label: String::new(),
            peers: Vec::new(),
            inbox: Vec::new(),
            outbox: Vec::new(),
            seq: 0,
            seq_next: 0,
            seq_remaining: 0,
            replay: ReplayGuard::new(REPLAY_CAPACITY),
            sent_ids: Vec::new(),
            sent_dests: Vec::new(),
            send_times: Vec::new(),
            reassembler: Reassembler::new(64),
            ack_rate_per_minute: DEFAULT_ACK_RATE_PER_MINUTE,
            ack_burst: DEFAULT_ACK_BURST,
            inbound_rate_per_minute: DEFAULT_INBOUND_RATE_PER_MINUTE,
            inbound_burst: DEFAULT_INBOUND_BURST,
            inbound_tokens: DEFAULT_INBOUND_BURST as f64,
            inbound_last_ms: now_ms(),
            ack_tokens: DEFAULT_ACK_BURST as f64,
            ack_last_ms: now_ms(),
            recent_reacks: std::collections::HashMap::new(),
            owned_claims: Vec::new(),
        };
        node.apply_persisted(state);
        node.seq_next = node.seq;
        node.seq_remaining = 0;
        node
    }

    fn apply_persisted(&mut self, state: PersistedState) {
        let now = now_ms();
        let mut replay = ReplayGuard::new(REPLAY_CAPACITY);
        if state.replay_version >= 2 {
            for id_hex in &state.seen_ids {
                if let Ok(bytes) = hex::decode(id_hex) {
                    if bytes.len() == 16 {
                        let mut id = [0u8; 16];
                        id.copy_from_slice(&bytes);
                        let _ = replay.check(id, now);
                    }
                }
            }
        } else {
            // Legacy pre-scoped keys: recover sender from persisted inbox to migrate to scoped keys.
            let mut senders_by_id: std::collections::HashMap<[u8; 16], [u8; 32]> =
                std::collections::HashMap::new();
            for e in &state.inbox {
                if let Ok(bytes) = hex::decode(&e.envelope_hex) {
                    if let Ok(env) = decode_envelope(&bytes) {
                        senders_by_id
                            .entry(env.header.msg_id)
                            .or_insert(env.header.sender);
                    }
                }
            }
            for id_hex in &state.seen_ids {
                if let Ok(bytes) = hex::decode(id_hex) {
                    if bytes.len() == 16 {
                        let mut raw_id = [0u8; 16];
                        raw_id.copy_from_slice(&bytes);
                        if let Some(sender) = senders_by_id.get(&raw_id) {
                            let _ = replay
                                .check(telegnosis_protocol::scoped_msg_key(sender, &raw_id), now);
                        }
                    }
                }
            }
        }

        // Peers: deduplicate by key and cap at MAX_PEERS (keep most recent entries).
        let mut peers: Vec<Peer> = Vec::new();
        let mut seen_pk = std::collections::HashSet::new();
        for p in state.peers.into_iter().rev() {
            if seen_pk.insert(p.public_key) {
                peers.push(p);
                if peers.len() >= MAX_PEERS {
                    break;
                }
            }
        }
        peers.reverse();

        // Inbox: keep newest entries within count and hex byte caps.
        let mut inbox: Vec<InboxEntry> = Vec::new();
        let mut inbox_hex_bytes = 0usize;
        for e in state.inbox.into_iter().rev() {
            let l = e.envelope_hex.len();
            if !valid_loaded_inbox_entry(&e)
                || inbox.len() >= MAX_INBOX_ENTRIES
                || inbox_hex_bytes.saturating_add(l) > MAX_INBOX_HEX_BYTES
            {
                break;
            }
            inbox_hex_bytes += l;
            inbox.push(e);
        }
        inbox.reverse();

        // Outbox: drop structurally invalid entries, cap count and total decoded frame bytes.
        let mut outbox: Vec<OutboxEntry> = Vec::new();
        let mut outbox_bytes = 0usize;
        for e in state.outbox.into_iter().rev() {
            let e_bytes: usize = e.frames.iter().map(|f| f.len()).sum();
            if !valid_loaded_outbox_entry(&e) {
                continue;
            }
            if outbox.len() >= MAX_OUTBOX_ENTRIES
                || outbox_bytes.saturating_add(e_bytes) > MAX_OUTBOX_BYTES
            {
                break;
            }
            outbox_bytes += e_bytes;
            outbox.push(e);
        }
        outbox.reverse();

        self.seq = state.seq;
        self.peers = peers;
        self.inbox = inbox;
        self.outbox = outbox;
        let mut sent_ids = state.sent_ids;
        if sent_ids.len() > MAX_SENT_IDS {
            sent_ids.drain(0..sent_ids.len() - MAX_SENT_IDS);
        }
        let mut sent_dests = state.sent_dests;
        if sent_dests.len() > MAX_SENT_IDS {
            sent_dests.drain(0..sent_dests.len() - MAX_SENT_IDS);
        }
        sent_dests.retain(|(id, _)| sent_ids.contains(id));
        self.sent_ids = sent_ids;
        self.sent_dests = sent_dests;
        let mut send_times = state.send_times;
        if send_times.len() > 4_096 {
            send_times.drain(0..send_times.len() - 4_096);
        }
        self.send_times = send_times;
        self.replay = replay;
    }

    fn persist_state(&self) -> Result<(), NodeError> {
        let view = StateView {
            seq: self.seq,
            peers: &self.peers,
            inbox: &self.inbox,
            outbox: &self.outbox,
            seen_ids: SeenIdsSer(&self.replay),
            sent_ids: &self.sent_ids,
            sent_dests: &self.sent_dests,
            send_times: &self.send_times,
            replay_version: 2,
        };
        let bytes = serde_json::to_vec(&view)?;
        if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
            return Err(NodeError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "serialized state exceeds size limit",
            )));
        }
        write_atomic(&self.dir.join("state.json"), &bytes)
    }

    /// Run `f` atomically against fresh on-disk state under an exclusive lock.
    /// The boolean in `Ok((value, persist))` controls whether state is written.
    /// On `Err` or write failure, in-memory state is restored from the raw state.json
    /// bytes read under the lock and nothing new is written. Network I/O never runs here.
    fn with_transaction<R>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<(R, bool), NodeError>,
    ) -> Result<R, NodeError> {
        self.with_transaction_timeout(DEFAULT_LOCK_TIMEOUT_MS, f)
    }

    fn with_transaction_timeout<R>(
        &mut self,
        lock_timeout_ms: u64,
        f: impl FnOnce(&mut Self) -> Result<(R, bool), NodeError>,
    ) -> Result<R, NodeError> {
        let lock_file = open_and_lock_exclusive(&self.dir, lock_timeout_ms)?;
        sweep_state_tmp_files(&self.dir);
        sweep_secret_tmp_files(&self.dir);
        let outcome = (|| {
            let state_path = self.dir.join("state.json");
            let state_exists = state_path.exists();
            let raw_before = if state_exists {
                read_bounded(&state_path, MAX_STATE_FILE_BYTES)?
            } else {
                Vec::new()
            };
            if state_exists && raw_before.is_empty() {
                return Err(NodeError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "state.json is empty",
                )));
            }
            let loaded: PersistedState = if raw_before.is_empty() {
                PersistedState::default()
            } else {
                serde_json::from_slice(&raw_before)?
            };
            self.apply_persisted(loaded);
            let saved_seq_cursor = (self.seq_next, self.seq_remaining);
            let restore_prev = |node: &mut Self| {
                let prev: PersistedState = if raw_before.is_empty() {
                    PersistedState {
                        replay_version: 2,
                        ..PersistedState::default()
                    }
                } else {
                    serde_json::from_slice(&raw_before).map_err(NodeError::Json)?
                };
                node.apply_persisted(prev);
                node.seq_next = saved_seq_cursor.0;
                node.seq_remaining = saved_seq_cursor.1;
                Ok::<(), NodeError>(())
            };
            match f(self) {
                Ok((value, should_persist)) => {
                    if should_persist {
                        if let Err(e) = self.persist_state() {
                            restore_prev(self)?;
                            return Err(e);
                        }
                    }
                    Ok(value)
                }
                Err(e) => {
                    restore_prev(self)?;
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
        if name.as_ref().map(|n| n.len() > 256).unwrap_or(false) {
            return Err(NodeError::InvalidPeerRef(
                "peer name exceeds 256 bytes".into(),
            ));
        }
        let now = now_ms();
        self.with_transaction(|node| {
            node.upsert_peer_at(public_key, name, now);
            Ok(((), true))
        })
    }

    fn upsert_peer_at(&mut self, public_key: [u8; 32], name: Option<String>, now: u64) {
        let name = name.map(|s| truncate_utf8(&s, 256));
        if let Some(p) = self.peers.iter_mut().find(|p| p.public_key == public_key) {
            if name.is_some() {
                p.name = name;
            }
            p.last_seen_ms = now;
            return;
        }
        while self.peers.len() >= MAX_PEERS {
            let Some((oldest_idx, _)) = self
                .peers
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.last_seen_ms)
            else {
                break;
            };
            self.peers.remove(oldest_idx);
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

    fn allow_inbound(&mut self, now: u64) -> bool {
        if self.inbound_rate_per_minute == 0 {
            return true;
        }
        let burst = self.inbound_burst.max(1) as f64;
        let elapsed_ms = now.saturating_sub(self.inbound_last_ms);
        self.inbound_last_ms = now;
        self.inbound_tokens = (self.inbound_tokens
            + elapsed_ms as f64 * (self.inbound_rate_per_minute as f64 / RATE_WINDOW_MS as f64))
            .min(burst);
        if self.inbound_tokens < 1.0 {
            return false;
        }
        self.inbound_tokens -= 1.0;
        true
    }

    fn rate_limited(&self, now: u64) -> bool {
        self.send_times
            .iter()
            .filter(|t| **t <= now && now - **t < RATE_WINDOW_MS)
            .count()
            >= self.rate_limit_per_minute as usize
    }

    fn alloc_seq_local(&mut self) -> (u32, bool) {
        if self.seq_remaining > 0 {
            let s = self.seq_next;
            self.seq_next = self.seq_next.wrapping_add(1);
            self.seq_remaining -= 1;
            (s, false)
        } else {
            let block = SEQ_BLOCK_SIZE.min(u32::MAX.wrapping_sub(self.seq).max(1));
            let start = self.seq;
            self.seq = self.seq.wrapping_add(block);
            self.seq_next = start.wrapping_add(1);
            self.seq_remaining = block.saturating_sub(1);
            (start, true)
        }
    }

    fn consume_ack_token(&mut self, now: u64) -> bool {
        if self.ack_rate_per_minute == 0 {
            return false;
        }
        let elapsed_s = now.saturating_sub(self.ack_last_ms) as f64 / 1000.0;
        self.ack_last_ms = now;
        let refill = elapsed_s * (self.ack_rate_per_minute as f64 / 60.0);
        let burst = self.ack_burst.max(1) as f64;
        self.ack_tokens = (self.ack_tokens + refill).min(burst);
        if self.ack_tokens < 1.0 {
            return false;
        }
        self.ack_tokens -= 1.0;
        true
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
        let payload = build_seed_payload(seed, sampler, count)?;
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
        let mtu = transport.mtu().await;

        // Phase 1: validate rate limit and frame budget, then reserve outbox slot, seq,
        // rate token, and sent_ids atomically BEFORE emitting any frames.
        let (msg, frames) = self.with_transaction(|node| {
            let now = now_ms();
            let dest = node.resolve_dest(to)?;
            if node.rate_limited(now) {
                return Err(NodeError::RateLimited {
                    limit: node.rate_limit_per_minute,
                });
            }
            let is_broadcast_dest = dest == [0u8; 32];
            let is_ack_type = msg_type == MessageType::Ack;
            let (seq, _reserved_new) = node.alloc_seq_local();
            let flags = if is_broadcast_dest || is_ack_type {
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

            let msg_id_hex = hex::encode(msg.header.msg_id);
            // Broadcasts and Ack envelopes never get ARQ entries (neither is ACKed by
            // compliant receivers, so ARQ boxing them would guarantee futile retries).
            if !is_broadcast_dest && !is_ack_type {
                node.evict_expired_outbox(now);
                let new_bytes: usize = frames.iter().map(|f| f.len()).sum();
                if node.outbox.len() >= MAX_OUTBOX_ENTRIES
                    || node.outbox_frame_bytes().saturating_add(new_bytes) > MAX_OUTBOX_BYTES
                {
                    return Err(NodeError::OutboxFull);
                }
                node.outbox.push(OutboxEntry {
                    msg_id_hex: msg_id_hex.clone(),
                    frames: frames.clone(),
                    attempts: 1,
                    next_retry_ms: now.saturating_add(backoff_ms(node.base_backoff_ms, 1)),
                    last_error: None,
                    expired: node.max_attempts <= 1,
                    created_ms: now,
                    transport_label: truncate_utf8(&node.transport_label, 128),
                    dest,
                    claim_token: 0,
                    claim_until_ms: 0,
                    max_attempts: node.max_attempts,
                });
            }

            node.send_times
                .retain(|t| *t <= now && now - *t < RATE_WINDOW_MS);
            node.send_times.push(now);
            node.sent_ids.push(msg_id_hex.clone());
            node.sent_dests.push((msg_id_hex, dest));
            if node.sent_ids.len() > MAX_SENT_IDS {
                let excess = node.sent_ids.len() - MAX_SENT_IDS;
                node.sent_ids.drain(0..excess);
            }
            if node.sent_dests.len() > MAX_SENT_IDS {
                let excess = node.sent_dests.len() - MAX_SENT_IDS;
                node.sent_dests.drain(0..excess);
            }
            Ok(((msg, frames), true))
        })?;

        let msg_id_hex = hex::encode(msg.header.msg_id);
        let session_id_hex = hex::encode(msg.header.session_id);

        // Phase 2: send OUR initial frames first (never delayed behind an outbox backlog,
        // and RateLimited/OutboxFull above returned before any wire emission).
        let (sent, error) = send_frames(transport, &frames, None).await;

        // Best-effort small retry batch for OLDER due entries after our send succeeded.
        if error.is_none() {
            let _ = self
                .retry_outbox_excluding(transport, Some(&msg_id_hex))
                .await;
        }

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
    ) -> Result<bool, NodeError> {
        self.send_ack_impl(transport, to, acked_msg_id, false).await
    }

    /// Re-ACK for a duplicate ARQ retransmission: applies a per-message cooldown
    /// (500ms) in addition to the global outbound ACK token bucket. Returns Ok(true)
    /// if an ACK frame was sent, Ok(false) if suppressed by budget/cooldown.
    pub async fn send_reack<T: Transport>(
        &mut self,
        transport: &mut T,
        to: [u8; 32],
        acked_msg_id: [u8; 16],
    ) -> Result<bool, NodeError> {
        self.send_ack_impl(transport, to, acked_msg_id, true).await
    }

    async fn send_ack_impl<T: Transport>(
        &mut self,
        transport: &mut T,
        to: [u8; 32],
        acked_msg_id: [u8; 16],
        is_reack: bool,
    ) -> Result<bool, NodeError> {
        let now = now_ms();
        if is_reack {
            let key = telegnosis_protocol::scoped_msg_key(&to, &acked_msg_id);
            self.recent_reacks
                .retain(|_, ts| now.saturating_sub(*ts) < 10_000);
            if self.recent_reacks.len() > 2_048 {
                if let Some(oldest_key) = self
                    .recent_reacks
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| *k)
                {
                    self.recent_reacks.remove(&oldest_key);
                }
            }
            if let Some(last) = self.recent_reacks.get(&key) {
                if now.saturating_sub(*last) < REACK_COOLDOWN_MS {
                    return Ok(false);
                }
            }
            self.recent_reacks.insert(key, now);
        }
        if !self.consume_ack_token(now) {
            return Ok(false);
        }

        let mtu = transport.mtu().await;
        let msg = self.with_transaction(|node| {
            let ack_wire_len = HEADER_LEN + 64 + 4 + 17;
            if ack_wire_len > mtu {
                return Err(NodeError::FrameBudgetTooSmall(mtu));
            }
            let (seq, reserved_new_block) = node.alloc_seq_local();
            let payload = build_ack_payload(acked_msg_id, 0)?;
            let msg = build_message(
                MessageType::Ack,
                payload,
                &node.identity,
                Some(to),
                0,
                node.ttl_ms,
                seq,
                now_ms(),
            )?;
            // Persist seq block high-water only when a new 64-block was reserved.
            Ok((msg, reserved_new_block))
        })?;
        let wire = msg.to_wire_bytes();
        transport
            .send(&wire)
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        Ok(true)
    }

    /// Best-effort release of outbox claim tokens owned by this handle (used by Drop
    /// and graceful listener shutdown on SIGINT so restarts never wait out leases).
    pub fn release_owned_claims(&mut self) -> Result<(), NodeError> {
        self.release_owned_claims_with_timeout(DEFAULT_LOCK_TIMEOUT_MS)
    }

    fn release_owned_claims_with_timeout(&mut self, lock_timeout_ms: u64) -> Result<(), NodeError> {
        if self.owned_claims.is_empty() {
            return Ok(());
        }
        let res = self.with_transaction_timeout(lock_timeout_ms, |node| {
            let mut changed = false;
            let owned = node.owned_claims.clone();
            for e in &mut node.outbox {
                if e.claim_token != 0 && owned.contains(&e.claim_token) {
                    e.claim_token = 0;
                    e.claim_until_ms = 0;
                    changed = true;
                }
            }
            Ok(((), changed))
        });
        if res.is_ok() {
            self.owned_claims.clear();
        }
        res
    }

    fn refresh_expired_outbox_flags(&mut self, now: u64) -> bool {
        let mut changed = false;
        for e in &mut self.outbox {
            if !e.expired
                && (e.attempts >= entry_max_attempts(e, self.max_attempts)
                    || entry_wire_expired(e, now)
                    || (e.created_ms != 0
                        && now.saturating_sub(e.created_ms) > MAX_OUTBOX_ENTRY_AGE_MS))
            {
                e.expired = true;
                changed = true;
            }
        }
        changed
    }

    fn evict_expired_outbox(&mut self, now: u64) {
        self.refresh_expired_outbox_flags(now);
        self.outbox.retain(|e| !e.expired);
    }

    /// Remove all pending outbox entries (operator maintenance command). Returns count removed.
    pub fn clear_outbox(&mut self) -> Result<usize, NodeError> {
        let removed = self.with_transaction(|node| {
            let n = node.outbox.len();
            node.outbox.clear();
            Ok((n, n > 0))
        })?;
        self.owned_claims.clear();
        Ok(removed)
    }

    fn outbox_frame_bytes(&self) -> usize {
        self.outbox
            .iter()
            .flat_map(|e| e.frames.iter().map(|f| f.len()))
            .sum()
    }

    fn is_entry_due(&self, e: &OutboxEntry, now: u64, exclude_id: Option<&str>) -> bool {
        if e.expired
            || e.frames.is_empty()
            || entry_wire_expired(e, now)
            || e.attempts >= entry_max_attempts(e, self.max_attempts)
            || e.next_retry_ms > now
        {
            return false;
        }
        if e.claim_token != 0 && e.claim_until_ms > now {
            return false;
        }
        if let Some(ex) = exclude_id {
            if e.msg_id_hex == ex {
                return false;
            }
        }
        e.transport_label.is_empty()
            || self.transport_label.is_empty()
            || e.transport_label == self.transport_label
    }

    pub async fn retry_outbox<T: Transport>(
        &mut self,
        transport: &mut T,
    ) -> Result<usize, NodeError> {
        self.retry_outbox_excluding(transport, None).await
    }

    /// Retry a small bounded slice of due outbox entries (at most 4 entries and 64 frames
    /// per call) with token leases sized above worst-case slice write time. Bounded slices
    /// guarantee Phase 2 finishes well inside the lease and listeners return to recv() fast.
    async fn retry_outbox_excluding<T: Transport>(
        &mut self,
        transport: &mut T,
        exclude_id: Option<&str>,
    ) -> Result<usize, NodeError> {
        let batch = self.with_transaction(|node| {
            let now = now_ms();
            let len_before = node.outbox.len();
            let flags_changed = node.refresh_expired_outbox_flags(now);
            let mut due = Vec::new();
            let mut batch_frames = 0usize;
            for idx in 0..node.outbox.len() {
                if due.len() >= MAX_RETRY_BATCH_ENTRIES {
                    break;
                }
                if !node.is_entry_due(&node.outbox[idx], now, exclude_id) {
                    continue;
                }
                let flen = node.outbox[idx].frames.len();
                if !due.is_empty() && batch_frames.saturating_add(flen) > MAX_RETRY_BATCH_FRAMES {
                    continue;
                }
                batch_frames += flen;
                let token = next_claim_token();
                let e = &mut node.outbox[idx];
                e.claim_token = token;
                e.claim_until_ms = now.saturating_add(CLAIM_LEASE_MS);
                due.push((e.msg_id_hex.clone(), token, e.frames.clone()));
            }
            let persist = !due.is_empty() || flags_changed || node.outbox.len() != len_before;
            Ok((due, persist))
        })?;

        for (_, token, _) in &batch {
            self.owned_claims.push(*token);
        }

        if batch.is_empty() {
            return Ok(0);
        }

        // Phase 2: send outside lock; circuit-break after 3 consecutive first-frame failures
        // so a dead modem is not hammered across the whole batch.
        let mut results: std::collections::HashMap<u64, (usize, Option<String>)> =
            std::collections::HashMap::with_capacity(batch.len());
        let mut consecutive_failures = 0usize;
        let batch_started = std::time::Instant::now();
        let batch_send_deadline =
            batch_started + std::time::Duration::from_millis(RETRY_PHASE2_BUDGET_MS);
        for (idx, (_id_hex, token, frames)) in batch.iter().enumerate() {
            // At most ~1.5s serial write deadline per entry, and stop starting new entries once
            // the batch has run >=500ms so jammed links never stall listen retries for seconds.
            if idx > 0 && batch_started.elapsed() >= std::time::Duration::from_millis(500) {
                break;
            }
            let (sent, err) = send_frames(transport, frames, Some(batch_send_deadline)).await;
            if sent == 0 && err.is_some() {
                consecutive_failures += 1;
            } else {
                consecutive_failures = 0;
            }
            results.insert(*token, (sent, err));
            if consecutive_failures >= 3 {
                break;
            }
        }
        let delivered_frames: usize = results.values().map(|(s, _)| *s).sum();

        // Phase 3: update processed entries and release unprocessed claimed entries, only
        // while our claim token still matches (never clobber another handle's lease or ACK).
        let now = now_ms();
        self.with_transaction(|node| {
            let mut changed = false;
            for (_id_hex, token, _frames) in &batch {
                if let Some(e) = node
                    .outbox
                    .iter_mut()
                    .find(|e| e.claim_token != 0 && e.claim_token == *token)
                {
                    e.claim_token = 0;
                    e.claim_until_ms = 0;
                    if let Some((_sent, err)) = results.get(token) {
                        e.attempts = e.attempts.saturating_add(1);
                        e.last_error = err.as_deref().map(|s| truncate_utf8(s, 512));
                        e.next_retry_ms =
                            now.saturating_add(backoff_ms(node.base_backoff_ms, e.attempts));
                        e.expired = e.expired
                            || e.attempts >= entry_max_attempts(e, node.max_attempts)
                            || entry_wire_expired(e, now);
                    } else {
                        // Unprocessed due to circuit break: defer retry modestly without consuming an attempt.
                        e.next_retry_ms =
                            now.saturating_add(node.base_backoff_ms.max(1_000).saturating_mul(2));
                    }
                    changed = true;
                }
            }
            Ok(((), changed))
        })?;

        let batch_tokens: Vec<u64> = batch.iter().map(|(_, t, _)| *t).collect();
        self.owned_claims.retain(|t| !batch_tokens.contains(t));
        Ok(delivered_frames)
    }

    pub fn handle_inbound(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, NodeError> {
        match self.ingest_inbound(frame)? {
            IngestOutcome::Delivered(w) => Ok(Some(w)),
            IngestOutcome::BufferedFragment => Ok(None),
            IngestOutcome::Duplicate(_) => Err(ProtocolError::Duplicate.into()),
        }
    }

    /// Like `handle_inbound` but returns `Duplicate(wire)` (without re-inserting into
    /// inbox or replay) so transport-aware callers such as `listen` can re-send an ACK
    /// for a duplicate ARQ retransmission of a message that already requested one.
    pub fn ingest_inbound(&mut self, frame: &[u8]) -> Result<IngestOutcome, NodeError> {
        let now = now_ms();
        self.reassembler
            .evict_stale(now, self.ttl_ms.min(3_600_000));
        let (header, payload) = validate_received(frame, now, None)?;

        if !header.is_broadcast() && header.dest != self.identity.public {
            return Err(NodeError::UnauthorizedRecipient);
        }
        if header.expires_ms.saturating_sub(now) > self.max_accepted_ttl_ms {
            return Err(
                ProtocolError::Malformed("outer expiry horizon exceeds local maximum").into(),
            );
        }
        if header.flags & FLAG_ENCRYPTED != 0 {
            return Err(
                ProtocolError::Malformed("node ingest handles plaintext envelopes only").into(),
            );
        }

        let (complete_wire, inner_header, inner_payload) = if header.flags & FLAG_FRAGMENT != 0 {
            let frag = parse_fragment(&payload)?;
            let msg_id_index = u16::from_le_bytes([header.msg_id[14], header.msg_id[15]]);
            if msg_id_index != frag.index {
                return Err(ProtocolError::Malformed("fragment index/msg_id mismatch").into());
            }
            let mut group_id = header.msg_id;
            group_id[14..16].copy_from_slice(&[0u8; 2]);
            let owner = fingerprint8(&header.sender);
            let outer_meta = (header.msg_type.to_u8(), header.session_id, header.dest);
            match self.reassembler.add_fragment_with_meta(
                group_id,
                owner,
                frag,
                now,
                Some(outer_meta),
            )? {
                Some(wire) => {
                    let (ih, ip) = validate_received(&wire, now, None)?;
                    if !ih.is_broadcast() && ih.dest != self.identity.public {
                        return Err(NodeError::UnauthorizedRecipient);
                    }
                    if header.msg_type != ih.msg_type
                        || header.session_id != ih.session_id
                        || header.dest != ih.dest
                    {
                        return Err(ProtocolError::Malformed(
                            "outer fragment msg_type/session_id/dest mismatch with inner envelope",
                        )
                        .into());
                    }
                    (wire, ih, ip)
                }
                None => return Ok(IngestOutcome::BufferedFragment),
            }
        } else {
            (frame.to_vec(), header, payload)
        };

        if inner_header.flags & (FLAG_FRAGMENT | FLAG_ENCRYPTED) != 0 {
            return Err(ProtocolError::Malformed("invalid inner message flags").into());
        }
        validate_payload_schema(inner_header.msg_type, &inner_payload)?;
        if inner_header.expires_ms.saturating_sub(now) > self.max_accepted_ttl_ms {
            return Err(
                ProtocolError::Malformed("message expiry horizon exceeds local maximum").into(),
            );
        }

        let scoped_key =
            telegnosis_protocol::scoped_msg_key(&inner_header.sender, &inner_header.msg_id);
        let inserted = self.with_transaction(|node| {
            if node.replay.contains(&scoped_key) {
                return Ok((false, false));
            }
            if inner_header.msg_type == MessageType::Ack {
                let (acked_id, status) = parse_ack(&inner_payload)?;
                let ack_hex = hex::encode(acked_id);
                if inner_header.is_broadcast() || status != 0 {
                    return Err(NodeError::InvalidAck(
                        "broadcast or nonzero-status ack refused".into(),
                    ));
                }
                if let Some(entry) = node.outbox.iter().find(|e| e.msg_id_hex == ack_hex) {
                    if entry.dest != inner_header.sender {
                        return Err(NodeError::InvalidAck(
                            "ack signer is not original recipient".into(),
                        ));
                    }
                } else if let Some((_, recorded_dest)) =
                    node.sent_dests.iter().find(|(id, _)| id == &ack_hex)
                {
                    if *recorded_dest != inner_header.sender {
                        return Err(NodeError::InvalidAck(
                            "ack signer is not original recipient".into(),
                        ));
                    }
                } else {
                    // Never accept an ACK without a verified recipient binding in
                    // outbox or sent_dests (legacy sent_ids-only entries lack dest binding).
                    return Err(NodeError::UnknownAck);
                }
                let has_target = node.outbox.iter().any(|e| e.msg_id_hex == ack_hex);
                let allow_write = node.allow_inbound(now);
                if !allow_write && !has_target {
                    // No outbox slot to free and inbound write budget exhausted:
                    // make no state mutation and persist nothing.
                    return Ok((false, false));
                }
                node.outbox.retain(|e| e.msg_id_hex != ack_hex);
                node.replay.check(scoped_key, now)?;
                let sender = inner_header.sender;
                node.upsert_peer_at(sender, None, now);
                if allow_write {
                    node.inbox.push(InboxEntry {
                        envelope_hex: hex::encode(&complete_wire),
                        received_ms: now,
                    });
                    while node.inbox.len() > MAX_INBOX_ENTRIES
                        || node.inbox_hex_bytes() > MAX_INBOX_HEX_BYTES
                    {
                        if node.inbox.is_empty() {
                            break;
                        }
                        node.inbox.remove(0);
                    }
                }
                return Ok((true, true));
            }
            if !node.allow_inbound(now) {
                return Err(NodeError::RateLimited {
                    limit: node.inbound_rate_per_minute,
                });
            }
            node.replay.check(scoped_key, now)?;
            let sender = inner_header.sender;
            node.upsert_peer_at(sender, None, now);
            if matches!(
                inner_header.msg_type,
                MessageType::Beacon | MessageType::Capability
            ) {
                if let Some(p) = node.peers.iter_mut().find(|p| p.public_key == sender) {
                    p.beacon_count = p.beacon_count.saturating_add(1);
                }
            }
            node.inbox.push(InboxEntry {
                envelope_hex: hex::encode(&complete_wire),
                received_ms: now,
            });
            while node.inbox.len() > MAX_INBOX_ENTRIES
                || node.inbox_hex_bytes() > MAX_INBOX_HEX_BYTES
            {
                if node.inbox.is_empty() {
                    break;
                }
                node.inbox.remove(0);
            }
            Ok((true, true))
        })?;

        if inserted {
            Ok(IngestOutcome::Delivered(complete_wire))
        } else {
            Ok(IngestOutcome::Duplicate(complete_wire))
        }
    }

    fn inbox_hex_bytes(&self) -> usize {
        self.inbox.iter().map(|e| e.envelope_hex.len()).sum()
    }

    pub fn record_inbound(&mut self, frame: Vec<u8>) -> Result<(), NodeError> {
        self.handle_inbound(&frame).map(|_| ())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if !self.owned_claims.is_empty() {
            let _ = self.release_owned_claims_with_timeout(DEFAULT_LOCK_TIMEOUT_MS);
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
        fh.flags = (msg.header.flags & !FLAG_ACK_REQUESTED) | FLAG_FRAGMENT;
        let group_prefix =
            telegnosis_protocol::fragment_group_prefix(&msg.header.msg_id, &msg.header.session_id);
        fh.msg_id[..14].copy_from_slice(&group_prefix);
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
    deadline: Option<std::time::Instant>,
) -> (usize, Option<String>) {
    let mut sent = 0;
    for frame in frames {
        if deadline
            .map(|d| std::time::Instant::now() >= d)
            .unwrap_or(false)
        {
            return (sent, Some("retry batch send budget reached".to_string()));
        }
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

fn next_claim_token() -> u64 {
    let n = CLAIM_COUNTER.fetch_add(1, Ordering::Relaxed);
    let raw = now_ms()
        ^ ((std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ (n.wrapping_mul(0xBF58_476D_1CE4_E5B9));
    if raw == 0 {
        1
    } else {
        raw
    }
}

fn open_regular_nonblocking(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK prevents blocking in open(2) on FIFOs; O_NOFOLLOW refuses symlinks;
        // is_file() then rejects non-regular files.
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

fn open_and_lock_exclusive(dir: &Path, timeout_ms: u64) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .mode(0o600);
    }
    let file = opts.open(dir.join("node.lock"))?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "node.lock is not a regular file",
        ));
    }
    if timeout_ms == 0 {
        file.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "node.lock is currently held by another process",
            ),
            std::fs::TryLockError::Error(e) => e,
        })?;
        return Ok(file);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("timed out after {timeout_ms}ms waiting for node.lock"),
                    ));
                }
                // Small jittered sleep desynchronizes concurrent try_lock waiters.
                let jitter_ms = 1 + (TMP_COUNTER.fetch_add(1, Ordering::Relaxed) % 4);
                std::thread::sleep(std::time::Duration::from_millis(jitter_ms));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

fn fsync_parent(path: &Path) {
    if let Some(parent) = path.parent() {
        if let Ok(d) = File::open(parent) {
            let _ = d.sync_all();
        }
    }
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, NodeError> {
    let file = open_regular_nonblocking(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(NodeError::Io)?;
    if buf.len() as u64 > max_bytes {
        return Err(NodeError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file {} exceeds size limit", path.display()),
        )));
    }
    Ok(buf)
}

fn read_state_file(dir: &Path) -> Result<PersistedState, NodeError> {
    let path = dir.join("state.json");
    if !path.exists() {
        return Ok(PersistedState {
            replay_version: 2,
            ..PersistedState::default()
        });
    }
    let bytes = read_bounded(&path, MAX_STATE_FILE_BYTES)?;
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

fn open_unique_tmp(path: &Path) -> std::io::Result<(File, PathBuf)> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".to_string());
    for _ in 0..64 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(file) => return Ok((file, tmp)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique temp filename after 64 attempts",
    ))
}

fn write_secret_0600(path: &Path, secret: &[u8; 32]) -> std::io::Result<()> {
    let (mut file, tmp) = open_unique_tmp(path)?;
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(secret)?;
        file.sync_all()?;
        drop(file);
        // Atomic install that fails if destination exists (never overwrites keys).
        fs::hard_link(&tmp, path)?;
        // Persist the directory entry for identity.secret BEFORE removing the temp link.
        fsync_parent(path);
        Ok(())
    })();
    // Always remove our unique temp file (only unlinked after successful hard_link); clean up on error too.
    let _ = fs::remove_file(&tmp);
    if write_res.is_ok() {
        fsync_parent(path);
    }
    write_res
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), NodeError> {
    let (mut file, tmp) = open_unique_tmp(path)?;
    let write_result = (|| -> Result<(), std::io::Error> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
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

/// Remove leftover `.state.json.*.tmp` files. Only called while holding `node.lock`,
/// and all state.json writers hold that same lock during temp-file creation/rename.
fn sweep_state_tmp_files(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".state.json.") && name.ends_with(".tmp") {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// Remove all `.identity.secret.*.tmp` entries. Only called while holding `node.lock`
/// (all secret temp writers hold that lock), so no active writer temp is touched.
fn sweep_secret_tmp_files(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".identity.secret.") && name.ends_with(".tmp") {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// True only when state.json parses and contains no user data (empty default state from a
/// create that was interrupted before finishing, never real inbox/outbox/replay state).
fn provably_empty_state(path: &Path) -> bool {
    let Ok(bytes) = read_bounded(path, MAX_STATE_FILE_BYTES) else {
        return false;
    };
    let Ok(st) = serde_json::from_slice::<PersistedState>(&bytes) else {
        return false;
    };
    st.seq == 0
        && st.peers.is_empty()
        && st.inbox.is_empty()
        && st.outbox.is_empty()
        && st.seen_ids.is_empty()
        && st.sent_ids.is_empty()
        && st.sent_dests.is_empty()
        && st.send_times.is_empty()
}

fn serialize_frames<S: serde::Serializer>(frames: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = s.serialize_seq(Some(frames.len()))?;
    for f in frames {
        seq.serialize_element(&hex::encode(f))?;
    }
    seq.end()
}

fn valid_loaded_inbox_entry(e: &InboxEntry) -> bool {
    if e.envelope_hex.is_empty() || e.envelope_hex.len() > MAX_ENVELOPE_LEN * 2 {
        return false;
    }
    match hex::decode(&e.envelope_hex) {
        Ok(bytes) => decode_envelope(&bytes).is_ok(),
        Err(_) => false,
    }
}

fn valid_loaded_outbox_entry(e: &OutboxEntry) -> bool {
    e.msg_id_hex.len() <= 128
        && e.transport_label.len() <= 1_024
        && e.last_error
            .as_deref()
            .map(|s| s.len() <= 2_048)
            .unwrap_or(true)
        && !e.frames.is_empty()
        && e.frames.len() <= MAX_FRAGMENTS
        && e.frames
            .iter()
            .all(|f| !f.is_empty() && f.len() <= MAX_ENVELOPE_LEN && decode_envelope(f).is_ok())
}

fn deserialize_ring_vec<'de, D, T>(
    d: D,
    cap: usize,
    keep: &dyn Fn(&T) -> bool,
) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct RingV<'a, T> {
        cap: usize,
        keep: &'a dyn Fn(&T) -> bool,
        _marker: std::marker::PhantomData<T>,
    }
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for RingV<'_, T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("bounded sequence")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut q: std::collections::VecDeque<T> = std::collections::VecDeque::new();
            while let Some(item) = seq.next_element::<T>()? {
                if !(self.keep)(&item) || self.cap == 0 {
                    continue;
                }
                if q.len() == self.cap {
                    q.pop_front();
                }
                q.push_back(item);
            }
            Ok(q.into_iter().collect())
        }
    }
    d.deserialize_seq(RingV {
        cap,
        keep,
        _marker: std::marker::PhantomData,
    })
}

fn deserialize_peers<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Peer>, D::Error> {
    deserialize_ring_vec(d, MAX_PEERS * 8, &|p: &Peer| {
        p.name.as_deref().map(|s| s.len() <= 256).unwrap_or(true)
    })
}

fn deserialize_inbox<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<InboxEntry>, D::Error> {
    deserialize_ring_vec(d, MAX_INBOX_ENTRIES, &|e: &InboxEntry| {
        valid_loaded_inbox_entry(e)
    })
}

fn deserialize_outbox<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<OutboxEntry>, D::Error> {
    deserialize_ring_vec(d, MAX_OUTBOX_ENTRIES, &|e: &OutboxEntry| {
        valid_loaded_outbox_entry(e)
    })
}

fn deserialize_sent_ids<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    deserialize_ring_vec(d, MAX_SENT_IDS * 4, &|s: &String| s.len() <= 64)
}

fn deserialize_sent_dests<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<(String, [u8; 32])>, D::Error> {
    deserialize_ring_vec(d, MAX_SENT_IDS * 4, &|(s, _): &(String, [u8; 32])| {
        s.len() <= 64
    })
}

fn deserialize_send_times<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u64>, D::Error> {
    deserialize_ring_vec(d, 4_096, &|_: &u64| true)
}

fn deserialize_frames<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
    struct FrameElem(Vec<u8>);
    impl<'de> Deserialize<'de> for FrameElem {
        fn deserialize<D2: serde::Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
            struct FV;
            impl<'de> serde::de::Visitor<'de> for FV {
                type Value = FrameElem;
                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("hex string or array of bytes for a frame")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    if v.is_empty() || v.len() > MAX_ENVELOPE_LEN * 2 {
                        return Ok(FrameElem(Vec::new()));
                    }
                    hex::decode(v).map(FrameElem).map_err(E::custom)
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut bytes = Vec::new();
                    let mut overflow = false;
                    while let Some(b) = seq.next_element::<u8>()? {
                        if bytes.len() < MAX_ENVELOPE_LEN {
                            bytes.push(b);
                        } else {
                            overflow = true;
                        }
                    }
                    if overflow {
                        return Ok(FrameElem(Vec::new()));
                    }
                    Ok(FrameElem(bytes))
                }
            }
            d.deserialize_any(FV)
        }
    }

    struct FramesV;
    impl<'de> serde::de::Visitor<'de> for FramesV {
        type Value = Vec<Vec<u8>>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("sequence of frames")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
            let mut overflow = false;
            while let Some(fe) = seq.next_element::<FrameElem>()? {
                if fe.0.is_empty() {
                    overflow = true;
                    continue;
                }
                if out.len() < MAX_FRAGMENTS {
                    out.push_back(fe.0);
                } else {
                    overflow = true;
                }
            }
            if overflow {
                return Ok(Vec::new());
            }
            Ok(out.into_iter().collect())
        }
    }

    d.deserialize_seq(FramesV)
}

fn deserialize_seen_ids<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    struct SeenElem(String);
    impl<'de> Deserialize<'de> for SeenElem {
        fn deserialize<D2: serde::Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
            struct SV;
            impl<'de> serde::de::Visitor<'de> for SV {
                type Value = SeenElem;
                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("hex string or [hex, timestamp] pair")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    if v.len() > 64 {
                        return Ok(SeenElem(String::new()));
                    }
                    Ok(SeenElem(v.to_string()))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let h: String = seq
                        .next_element::<String>()?
                        .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                    if let Some(ts) = seq.next_element::<u64>()? {
                        let _ = ts;
                    }
                    if h.len() > 64 {
                        return Ok(SeenElem(String::new()));
                    }
                    Ok(SeenElem(h))
                }
            }
            d.deserialize_any(SV)
        }
    }

    struct SeenListV;
    impl<'de> serde::de::Visitor<'de> for SeenListV {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("sequence of seen replay keys")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out: std::collections::VecDeque<String> = std::collections::VecDeque::new();
            while let Some(se) = seq.next_element::<SeenElem>()? {
                if se.0.is_empty() {
                    continue;
                }
                if out.len() == REPLAY_CAPACITY {
                    out.pop_front();
                }
                out.push_back(se.0);
            }
            Ok(out.into_iter().collect())
        }
    }

    d.deserialize_seq(SeenListV)
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Node>();
};
