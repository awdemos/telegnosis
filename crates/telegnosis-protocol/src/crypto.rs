//! Ed25519 signing and optional X25519+HKDF+ChaCha20-Poly1305 encryption.
//!
//! No hand-written primitives: all cryptographic operations use maintained
//! Crates (ed25519-dalek, x25519-dalek, chacha20poly1305, hkdf, sha2).

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use x25519_dalek::{
    PublicKey as XPublicKey, SharedSecret as XSharedSecret, StaticSecret as XStaticSecret,
};

use crate::error::ProtocolError;

/// An Ed25519 identity: 32-byte secret key, 32-byte public key.
#[derive(Clone)]
pub struct Identity {
    pub secret: [u8; 32],
    pub public: [u8; 32],
}

impl Identity {
    pub fn generate() -> Self {
        let sk = SigningKey::generate(&mut OsRng);
        Self {
            secret: sk.to_bytes(),
            public: sk.verifying_key().to_bytes(),
        }
    }
    pub fn from_secret(secret: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&secret);
        Self {
            secret,
            public: sk.verifying_key().to_bytes(),
        }
    }
    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.secret)
    }
}

/// Signature over the canonical signed range (header || payload).
pub fn sign(header_bytes: &[u8], payload: &[u8], sk: &SigningKey) -> [u8; 64] {
    let mut msg = header_bytes.to_vec();
    msg.extend_from_slice(payload);
    let sig = sk.sign(&msg);
    sig.to_bytes()
}

pub fn sign_identity(header_bytes: &[u8], payload: &[u8], id: &Identity) -> [u8; 64] {
    sign(header_bytes, payload, &id.signing_key())
}

pub fn verify(
    header_bytes: &[u8],
    payload: &[u8],
    signature: &[u8; 64],
    public: &[u8; 32],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    let mut msg = header_bytes.to_vec();
    msg.extend_from_slice(payload);
    vk.verify(&msg, &sig).is_ok()
}

/// Deterministic 14-byte fragment group prefix derived from FULL inner msg_id and session_id.
/// Avoids collisions for structured msg_ids that differ only in their last two bytes.
pub fn fragment_group_prefix(inner_msg_id: &[u8; 16], session_id: &[u8; 8]) -> [u8; 14] {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(b"telegnosis-frag-group-v1");
    hasher.update(inner_msg_id);
    hasher.update(session_id);
    let out = hasher.finalize();
    let mut p = [0u8; 14];
    p.copy_from_slice(&out[..14]);
    p
}

/// Domain-separated 16-byte replay/dedup key scoped to a sender identity.
/// Prevents a cross-sender copy of a public `msg_id` from shadowing another sender's message.
pub fn scoped_msg_key(sender: &[u8; 32], msg_id: &[u8; 16]) -> [u8; 16] {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(b"telegnosis-replay-scope-v1");
    hasher.update(sender);
    hasher.update(msg_id);
    let out = hasher.finalize();
    let mut k = [0u8; 16];
    k.copy_from_slice(&out[..16]);
    k
}

/// SHA-256 fingerprint of a public key (first 8 bytes; truncated hash, not full collision resistance).
pub fn fingerprint8(public: &[u8; 32]) -> [u8; 8] {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(public);
    let out = hasher.finalize();
    let mut fp = [0u8; 8];
    fp.copy_from_slice(&out[0..8]);
    fp
}

// ---------- optional authenticated encryption ----------

pub const ENCRYPT_MAGIC: u8 = 0xE1;
pub const ENCRYPTED_HEADER_LEN: usize = 1 + 32 + 12; // magic + ephemeral pubkey + nonce
pub const AEAD_TAG_LEN: usize = 16;

/// Reject X25519 outputs that collapse to zero: that is the shared secret
/// produced by low-order (small-subgroup) peer keys, and it makes the
/// derived key predictable to an attacker who chose the key. Cheap defense
/// against the small-subgroup attack; full mitigation would require
/// validating the peer point itself, which x25519-dalek does not expose.
fn ensure_shared_secret_is_not_low_order(shared: &XSharedSecret) -> Result<(), ProtocolError> {
    if shared.as_bytes() == &[0u8; 32] {
        return Err(ProtocolError::Crypto(
            "X25519 shared secret is all zero — low-order peer key rejected".into(),
        ));
    }
    Ok(())
}

/// Encrypt a payload to a peer's static X25519 public key using legacy fixed AAD.
/// Prefer `crate::encrypt_with_identity` so AAD binds the ciphertext to envelope context.
pub fn encrypt_payload(peer_public: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    encrypt_payload_aad(peer_public, payload, b"telegnosis-enc")
}

pub(crate) fn encrypt_payload_aad(
    peer_public: &[u8; 32],
    payload: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let ephemeral = XStaticSecret::random_from_rng(OsRng);
    let ephemeral_pub = XPublicKey::from(&ephemeral);
    let peer = XPublicKey::from(*peer_public);
    let shared = ephemeral.diffie_hellman(&peer);
    ensure_shared_secret_is_not_low_order(&shared)?;

    let hk = Hkdf::<Sha256>::new(Some(&ephemeral_pub.to_bytes()), shared.as_bytes());
    let mut key_material = [0u8; 32];
    hk.expand(b"telegnosis-enc-v1", &mut key_material)
        .map_err(|_| ProtocolError::Crypto("hkdf expand failed".into()))?;

    let key = Key::from_slice(&key_material);
    let cipher = ChaCha20Poly1305::new(key);
    let mut rng = OsRng;
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: payload, aad })
        .map_err(|e| ProtocolError::Crypto(e.to_string()))?;

    let mut out = Vec::with_capacity(ENCRYPTED_HEADER_LEN + ct.len());
    out.push(ENCRYPT_MAGIC);
    out.extend_from_slice(ephemeral_pub.as_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a payload with this node's static X25519 secret key (legacy fixed AAD).
pub fn decrypt_payload(
    self_secret: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    decrypt_payload_aad(self_secret, ciphertext, b"telegnosis-enc")
}

pub(crate) fn decrypt_payload_aad(
    self_secret: &[u8; 32],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if ciphertext.len() < ENCRYPTED_HEADER_LEN {
        return Err(ProtocolError::Truncated {
            need: ENCRYPTED_HEADER_LEN,
            have: ciphertext.len(),
        });
    }
    if ciphertext[0] != ENCRYPT_MAGIC {
        return Err(ProtocolError::Malformed("bad encryption magic"));
    }
    let mut ephemeral_pub_bytes = [0u8; 32];
    ephemeral_pub_bytes.copy_from_slice(&ciphertext[1..33]);
    let ephemeral_pub = XPublicKey::from(ephemeral_pub_bytes);
    let nonce_bytes = &ciphertext[33..45];
    let ct = &ciphertext[45..];

    let self_secret = XStaticSecret::from(*self_secret);
    let shared = self_secret.diffie_hellman(&ephemeral_pub);
    // The ephemeral key here came from an untrusted ciphertext — a
    // low-order choice would make the AEAD key derivable by the sender.
    ensure_shared_secret_is_not_low_order(&shared)?;

    let hk = Hkdf::<Sha256>::new(Some(&ephemeral_pub.to_bytes()), shared.as_bytes());
    let mut key_material = [0u8; 32];
    hk.expand(b"telegnosis-enc-v1", &mut key_material)
        .map_err(|_| ProtocolError::Crypto("hkdf expand failed".into()))?;

    let key = Key::from_slice(&key_material);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = Nonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|e| ProtocolError::Crypto(e.to_string()))?;
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_identity() {
        let id = Identity::generate();
        let header = b"hello header";
        let payload = b"payload";
        let sig = sign_identity(header, payload, &id);
        assert!(verify(header, payload, &sig, &id.public));
        let other = Identity::generate();
        assert!(!verify(header, payload, &sig, &other.public));
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let peer_secret = XStaticSecret::random_from_rng(OsRng);
        let peer_pub = XPublicKey::from(&peer_secret);
        let plaintext = b"hello telegnosis world";
        let ct = encrypt_payload(peer_pub.as_bytes(), plaintext).unwrap();
        let dc = decrypt_payload(peer_secret.as_bytes(), &ct).unwrap();
        assert_eq!(dc, plaintext);
    }

    #[test]
    fn low_order_peer_key_is_rejected_on_encrypt() {
        // All-zero (identity) X25519 point collapses the shared secret.
        let err = encrypt_payload(&[0u8; 32], b"x").unwrap_err();
        assert!(
            matches!(&err, ProtocolError::Crypto(m) if m.contains("low-order")),
            "expected low-order rejection, got {err:?}"
        );
    }

    #[test]
    fn low_order_ephemeral_key_is_rejected_on_decrypt() {
        // Attacker-chosen low-order ephemeral key in an untrusted message.
        let mut bogus = vec![ENCRYPT_MAGIC];
        bogus.extend_from_slice(&[0u8; 32]); // low-order ephemeral pub
        bogus.extend_from_slice(&[0u8; 12]); // nonce
        bogus.extend_from_slice(b"whatever");
        let secret = XStaticSecret::random_from_rng(OsRng);
        let err = decrypt_payload(secret.as_bytes(), &bogus).unwrap_err();
        assert!(
            matches!(&err, ProtocolError::Crypto(m) if m.contains("low-order")),
            "expected low-order rejection, got {err:?}"
        );
    }
}
