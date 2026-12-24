//! Telegnosis Link canonical binary wire protocol.
//!
//! Out-of-air binary framing, versioned, CRC-protected, Ed25519-signed.
//! See docs/protocol.md for the full specification.

pub mod codec;
pub mod crypto;
pub mod error;
pub mod fragment;
pub mod message;
pub mod payload;

pub use codec::{crc32, decode_envelope, encode_envelope, try_encode_envelope, Envelope};
pub use crypto::{
    decrypt_payload, encrypt_payload, fingerprint8, fragment_group_prefix, scoped_msg_key,
    sign_identity, verify, Identity,
};
pub use error::{ProtocolError, ProtocolResult};
pub use fragment::{
    fragment_payload, parse_fragment, serialize_fragment, Fragment, FragmentMeta, Reassembler,
    MAX_FRAGMENTS, MAX_REASSEMBLY_BUFFER,
};
pub use message::{
    MessageHeader, MessageType, FLAG_ACK_REQUESTED, FLAG_ENCRYPTED, FLAG_FRAGMENT, FLAG_RETRANSMIT,
    HEADER_LEN, KNOWN_FLAGS_MASK, MAX_ENVELOPE_LEN, MAX_PAYLOAD_LEN, PROTOCOL_VERSION,
};
pub use payload::{
    build_ack_payload, build_ai_payload, build_beacon_payload, build_error_payload,
    build_readout_payload, build_seed_payload, build_text_payload, parse_ack, parse_ai_payload,
    parse_beacon, parse_error, parse_readout, parse_seed_announcement, parse_text,
    validate_payload_schema, ParsedBeacon, ParsedReadout, ParsedSeedAnnouncement,
};

use rand_core::{OsRng, RngCore};
use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_msg_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    id
}

fn random_session_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    OsRng.fill_bytes(&mut id);
    id
}

/// Generic 16-byte key replay set with deterministic insertion-order eviction.
/// `validate_received` inserts `scoped_msg_key(sender, msg_id)` keys; callers checking or
/// inserting keys manually that interoperate with `validate_received` must also use
/// `scoped_msg_key` (never mix raw msg_ids and scoped keys in one guard).
/// Deterministic insertion-order eviction (never wall-clock timestamps).
/// insertion-order eviction (never ordered by wall-clock timestamps).
#[derive(Clone)]
pub struct ReplayGuard {
    seen: HashMap<[u8; 16], u64>,
    order: VecDeque<[u8; 16]>,
    capacity: usize,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(1_024)
    }
}

impl ReplayGuard {
    /// Construct with capacity `max(1, capacity)` (passing 0 yields capacity 1).
    pub fn new(capacity: usize) -> Self {
        ReplayGuard {
            seen: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn contains(&self, msg_id: &[u8; 16]) -> bool {
        self.seen.contains_key(msg_id)
    }

    /// Insertion-ordered iterator over `(msg_id, first_seen_ms)`.
    pub fn iter(&self) -> impl Iterator<Item = ([u8; 16], u64)> + '_ {
        let seen = &self.seen;
        self.order
            .iter()
            .filter_map(move |id| seen.get(id).map(|ts| (*id, *ts)))
    }

    /// Returns Ok(()) if this is a new message id; Err(Duplicate) otherwise.
    pub fn check(&mut self, msg_id: [u8; 16], now_ms: u64) -> ProtocolResult<()> {
        if self.seen.contains_key(&msg_id) {
            return Err(ProtocolError::Duplicate);
        }
        while self.seen.len() >= self.capacity {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.seen.remove(&oldest);
                }
                None => break,
            }
        }
        self.seen.insert(msg_id, now_ms);
        self.order.push_back(msg_id);
        Ok(())
    }

    /// Drop entries older than `ttl_ms` by insertion timestamp. Callers must only
    /// pass a `ttl_ms` at least as large as the maximum lifetime of protected
    /// messages, or unexpired messages can be replayed after pruning.
    pub fn prune(&mut self, now_ms: u64, ttl_ms: u64) {
        self.seen
            .retain(|_, first_seen| now_ms.saturating_sub(*first_seen) <= ttl_ms);
        let seen = &self.seen;
        self.order.retain(|id| seen.contains_key(id));
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn len(&self) -> usize {
        self.seen.len()
    }
}

/// A signed, ready-to-transmit message.
#[derive(Clone, Debug)]
pub struct SignedMessage {
    pub header: MessageHeader,
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
}

impl SignedMessage {
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_envelope(&self.header, &self.payload, self.signature)
    }
}

/// Build and sign a raw message (signs header||payload without running payload-schema or
/// flag validation; only `payload.len() <= MAX_PAYLOAD_LEN` is enforced). Pair with
/// `validate_received` to check schema/expiry/flags on receive.
/// `flags` (e.g. FLAG_ACK_REQUESTED), `ttl_ms` expiry,
/// `seq` per-sender monotonic counter, `now` creation time in ms.
#[allow(clippy::too_many_arguments)]
/// Kept signature explicit for auditability; message metadata is coarse
/// enough that a struct would not buy clarity here.
pub fn build_message(
    msg_type: MessageType,
    payload: Vec<u8>,
    identity: &crypto::Identity,
    dest: Option<[u8; 32]>,
    flags: u8,
    ttl_ms: u64,
    seq: u32,
    now: u64,
) -> ProtocolResult<SignedMessage> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(ProtocolError::PayloadTooLarge(
            payload.len(),
            MAX_PAYLOAD_LEN,
        ));
    }
    let destination = dest.unwrap_or([0u8; 32]);
    let expires_ms = now.saturating_add(ttl_ms);
    if ttl_ms > 0 && expires_ms <= now {
        return Err(ProtocolError::Malformed("expiry timestamp overflow"));
    }
    let header = MessageHeader {
        version: PROTOCOL_VERSION,
        msg_type,
        flags,
        msg_id: random_msg_id(),
        session_id: random_session_id(),
        seq,
        sender: identity.public,
        dest: destination,
        created_ms: now,
        expires_ms,
        payload_len: payload.len() as u32,
    };
    let header_bytes = header.encode_header_bytes();
    let signature = crypto::sign_identity(&header_bytes, &payload, identity);
    Ok(SignedMessage {
        header,
        payload,
        signature,
    })
}

/// Validate a received message: CRC, signature, expiry, replay.
pub fn validate_received(
    bytes: &[u8],
    now_ms: u64,
    replay: Option<&mut ReplayGuard>,
) -> ProtocolResult<(MessageHeader, Vec<u8>)> {
    let env = decode_envelope(bytes)?;
    // Verify over the exact received header bytes so signature covers every byte.
    let header_bytes = &bytes[..HEADER_LEN];
    if !crypto::verify(
        header_bytes,
        &env.payload,
        &env.signature,
        &env.header.sender,
    ) {
        return Err(ProtocolError::BadSignature);
    }
    if env.header.expires_ms == 0 || env.header.expires_ms <= now_ms {
        return Err(ProtocolError::Expired);
    }
    if env.header.created_ms >= env.header.expires_ms {
        return Err(ProtocolError::Malformed("created_ms must be < expires_ms"));
    }
    if env.header.flags & (FLAG_ENCRYPTED | FLAG_FRAGMENT) == (FLAG_ENCRYPTED | FLAG_FRAGMENT) {
        return Err(ProtocolError::Malformed(
            "conflicting encrypted/fragment flags",
        ));
    }
    if env.header.flags & !KNOWN_FLAGS_MASK != 0 {
        return Err(ProtocolError::Malformed("undefined flag bits set"));
    }
    // Payload schema applies to complete plaintext messages (outer fragments carry fragment payloads
    // and encrypted envelopes carry ciphertext, validated separately after reassembly/decryption).
    if env.header.flags & (FLAG_ENCRYPTED | FLAG_FRAGMENT) == 0 {
        validate_payload_schema(env.header.msg_type, &env.payload)?;
    }
    if let Some(guard) = replay {
        let key = scoped_msg_key(&env.header.sender, &env.header.msg_id);
        guard.check(key, now_ms)?;
    }
    Ok((env.header, env.payload))
}

fn envelope_aead_aad(header: &MessageHeader) -> Vec<u8> {
    let mut aad = b"telegnosis-enc-envelope-v1".to_vec();
    aad.extend_from_slice(&header.encode_header_bytes());
    aad
}

/// Full optional end-to-end encryption: encrypt `msg.payload` to `peer_x25519_public`
/// with AAD bound to the complete canonical envelope header, set `FLAG_ENCRYPTED`
/// and `header.sender = identity.public`, and sign the encrypted envelope.
pub fn encrypt_with_identity(
    msg: &SignedMessage,
    peer_x25519_public: &[u8; 32],
    identity: &crypto::Identity,
) -> ProtocolResult<SignedMessage> {
    if msg.header.flags & (FLAG_ENCRYPTED | FLAG_FRAGMENT) != 0 {
        return Err(ProtocolError::Malformed(
            "message is already encrypted or flagged as a fragment",
        ));
    }
    let expected_len = crypto::ENCRYPTED_HEADER_LEN + msg.payload.len() + crypto::AEAD_TAG_LEN;
    if expected_len > MAX_PAYLOAD_LEN {
        return Err(ProtocolError::PayloadTooLarge(
            expected_len,
            MAX_PAYLOAD_LEN,
        ));
    }
    let mut header = msg.header.clone();
    header.sender = identity.public;
    header.flags |= FLAG_ENCRYPTED;
    header.payload_len = expected_len as u32;
    let aad = envelope_aead_aad(&header);
    let encrypted = crypto::encrypt_payload_aad(peer_x25519_public, &msg.payload, &aad)?;
    if encrypted.len() != expected_len {
        return Err(ProtocolError::Crypto("unexpected ciphertext length".into()));
    }
    let header_bytes = header.encode_header_bytes();
    let signature = crypto::sign_identity(&header_bytes, &encrypted, identity);
    Ok(SignedMessage {
        header,
        payload: encrypted,
        signature,
    })
}

/// Verify and decrypt an envelope produced by `encrypt_with_identity` using this
/// node's static X25519 secret. Checks envelope structure/CRC, Ed25519 signature
/// and expiry via `validate_received`, and AEAD context binding to the header.
pub fn decrypt_envelope_payload(
    msg: &SignedMessage,
    self_x25519_secret: &[u8; 32],
) -> ProtocolResult<Vec<u8>> {
    decrypt_envelope_payload_at(msg, self_x25519_secret, now_ms())
}

/// Like `decrypt_envelope_payload`, evaluating envelope expiry at caller-supplied
/// `now` (ms since epoch) so DTN nodes with logical clocks can decrypt consistently
/// with `validate_received(wire, now, guard)`.
pub fn decrypt_envelope_payload_at(
    msg: &SignedMessage,
    self_x25519_secret: &[u8; 32],
    now: u64,
) -> ProtocolResult<Vec<u8>> {
    if msg.header.flags & FLAG_ENCRYPTED == 0 {
        return Err(ProtocolError::Malformed("message is not flagged encrypted"));
    }
    if msg.header.flags & FLAG_FRAGMENT != 0 {
        return Err(ProtocolError::Malformed(
            "cannot decrypt a fragment envelope",
        ));
    }
    if msg.payload.len() > MAX_PAYLOAD_LEN {
        return Err(ProtocolError::PayloadTooLarge(
            msg.payload.len(),
            MAX_PAYLOAD_LEN,
        ));
    }
    if msg.header.payload_len as usize != msg.payload.len() {
        return Err(ProtocolError::Malformed("payload_len mismatch"));
    }
    let wire = try_encode_envelope(&msg.header, &msg.payload, msg.signature)?;
    validate_received(&wire, now, None)?;
    let aad = envelope_aead_aad(&msg.header);
    let pt = crypto::decrypt_payload_aad(self_x25519_secret, &msg.payload, &aad)?;
    validate_payload_schema(msg.header.msg_type, &pt)?;
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::decode_envelope;
    use crate::message::MessageType;

    #[test]
    fn end_to_end_signed_message() {
        let id = Identity::generate();
        let now = now_ms();
        let msg = build_message(
            MessageType::Text,
            b"hello".to_vec(),
            &id,
            None,
            0,
            60_000,
            1,
            now,
        )
        .unwrap();
        let bytes = msg.to_wire_bytes();
        let (h, p) = validate_received(&bytes, now, None).unwrap();
        assert_eq!(p, b"hello");
        assert_eq!(h.sender, id.public);
    }

    #[test]
    fn replay_guard_rejects_second_copy() {
        let id = Identity::generate();
        let now = now_ms();
        let msg = build_message(
            MessageType::Text,
            b"x".to_vec(),
            &id,
            None,
            0,
            60_000,
            1,
            now,
        )
        .unwrap();
        let bytes = msg.to_wire_bytes();
        let mut guard = ReplayGuard::new(100);
        assert!(validate_received(&bytes, now, Some(&mut guard)).is_ok());
        assert!(validate_received(&bytes, now, Some(&mut guard)).is_err());
    }

    #[test]
    fn expired_message_rejected() {
        let id = Identity::generate();
        let now = now_ms();
        let msg = build_message(MessageType::Text, b"x".to_vec(), &id, None, 0, 0, 1, now).unwrap();
        let bytes = msg.to_wire_bytes();
        let res = validate_received(&bytes, now + 1, None);
        assert!(res.is_err());
    }

    #[test]
    fn corrupt_signature_rejected() {
        let id = Identity::generate();
        let now = now_ms();
        let msg = build_message(
            MessageType::Text,
            b"x".to_vec(),
            &id,
            None,
            0,
            60_000,
            1,
            now,
        )
        .unwrap();
        let mut bytes = msg.to_wire_bytes();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        assert!(validate_received(&bytes, now, None).is_err());
    }

    #[test]
    fn decode_replay_decode_bytes_ok() {
        let id = Identity::generate();
        let now = now_ms();
        let msg = build_message(
            MessageType::Beacon,
            b"beacon".to_vec(),
            &id,
            Some([7u8; 32]),
            0,
            60_000,
            1,
            now,
        )
        .unwrap();
        let bytes = msg.to_wire_bytes();
        let env = decode_envelope(&bytes).unwrap();
        assert_eq!(env.header.payload_len as usize, 6);
        assert_eq!(env.header.flags & FLAG_FRAGMENT, 0);
    }
}
