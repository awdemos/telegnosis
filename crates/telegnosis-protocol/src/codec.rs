//! Canonical binary envelope encode/decode (strict, bounded, tested).

use crate::error::{ProtocolError, ProtocolResult};
use crate::message::{
    MessageHeader, CRC_LEN, HEADER_LEN, MAX_ENVELOPE_LEN, MAX_PAYLOAD_LEN, PROTOCOL_VERSION,
    SIGNATURE_LEN,
};

/// A decoded envelope (header + payload + signature), verified for CRC and shape
/// but NOT yet signature/expiry checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub header: MessageHeader,
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
}

/// Compute CRC-32/IEEE over the given bytes (header || payload || signature).
pub fn crc32(bytes: &[u8]) -> u32 {
    crc32fast::hash(bytes)
}

/// Canonical serialization:
/// MAGIC(2) VERSION(1) TYPE(1) FLAGS(1) RSV(1) MSG_ID(16) SESSION_ID(8) SEQ(4)
/// SENDER(32) DEST(32) CREATED_MS(8) EXPIRES_MS(8) PAYLOAD_LEN(4) PAYLOAD SIGNATURE(64) CRC32(4)
/// # Panics
/// In debug builds, panics if `payload.len() > MAX_PAYLOAD_LEN` or `header.payload_len != payload.len()`.
/// Callers should set `header.payload_len = payload.len() as u32` and respect `MAX_PAYLOAD_LEN`.
/// In release builds this low-level fn does not re-check those invariants (emitted bytes would
/// then be rejected by `decode_envelope`); untrusted headers should use `try_encode_envelope`.
/// Checked variant of `encode_envelope` for callers with manually constructed headers.
/// Returns `Err` instead of emitting undecodable wire bytes when `payload_len` mismatches
/// `payload.len()` or payload exceeds `MAX_PAYLOAD_LEN`.
pub fn try_encode_envelope(
    header: &MessageHeader,
    payload: &[u8],
    signature: [u8; 64],
) -> crate::error::ProtocolResult<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(crate::error::ProtocolError::PayloadTooLarge(
            payload.len(),
            MAX_PAYLOAD_LEN,
        ));
    }
    if header.payload_len as usize != payload.len() {
        return Err(crate::error::ProtocolError::Malformed(
            "payload_len mismatch",
        ));
    }
    Ok(encode_envelope(header, payload, signature))
}

pub fn encode_envelope(header: &MessageHeader, payload: &[u8], signature: [u8; 64]) -> Vec<u8> {
    debug_assert!(payload.len() <= MAX_PAYLOAD_LEN);
    debug_assert_eq!(header.payload_len as usize, payload.len());
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + SIGNATURE_LEN + CRC_LEN);
    out.extend_from_slice(&header.encode_header_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&signature);
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Strict decode: checks total length, magic/version/type, CRC.
/// Does NOT verify the signature (do that explicitly).
pub fn decode_envelope(bytes: &[u8]) -> ProtocolResult<Envelope> {
    if bytes.len() > MAX_ENVELOPE_LEN {
        return Err(ProtocolError::EnvelopeTooLarge(
            bytes.len(),
            MAX_ENVELOPE_LEN,
        ));
    }
    let header_end = HEADER_LEN;
    if bytes.len() < header_end + SIGNATURE_LEN + CRC_LEN {
        return Err(ProtocolError::Truncated {
            need: header_end + SIGNATURE_LEN + CRC_LEN,
            have: bytes.len(),
        });
    }
    let header = MessageHeader::decode_header_bytes(&bytes[..header_end])?;
    if header.version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(header.version));
    }
    let payload_len = header.payload_len as usize;
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(ProtocolError::PayloadTooLarge(payload_len, MAX_PAYLOAD_LEN));
    }
    let expected = header_end + payload_len + SIGNATURE_LEN + CRC_LEN;
    if bytes.len() < expected {
        return Err(ProtocolError::Truncated {
            need: expected,
            have: bytes.len(),
        });
    }
    if bytes.len() > expected {
        return Err(ProtocolError::Malformed("trailing bytes after envelope"));
    }
    // CRC covers header + payload + signature
    let crc_start = expected - CRC_LEN;
    let stored_crc = u32::from_le_bytes(bytes[crc_start..expected].try_into().unwrap());
    let computed = crc32(&bytes[..crc_start]);
    if stored_crc != computed {
        return Err(ProtocolError::BadCrc);
    }
    let payload = bytes[header_end..header_end + payload_len].to_vec();
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[header_end + payload_len..header_end + payload_len + 64]);
    Ok(Envelope {
        header,
        payload,
        signature,
    })
}

/// Canonical codec tests live in the crate root.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::MessageType;

    fn dummy_header() -> MessageHeader {
        MessageHeader {
            version: 1,
            msg_type: MessageType::Text,
            flags: 0,
            msg_id: [0xAB; 16],
            session_id: [0xCD; 8],
            seq: 7,
            sender: [0x11; 32],
            dest: [0; 32],
            created_ms: 1_000_000,
            expires_ms: 2_000_000,
            payload_len: 5,
        }
    }

    #[test]
    fn envelope_round_trip() {
        let h = dummy_header();
        let payload = b"hello";
        let sig = [42u8; 64];
        let bytes = encode_envelope(&h, payload, sig);
        let decoded = decode_envelope(&bytes).unwrap();
        assert_eq!(decoded.header, h);
        assert_eq!(decoded.payload, payload);
        assert_eq!(decoded.signature, sig);
    }

    #[test]
    fn crc_detects_corruption() {
        let h = dummy_header();
        let payload = b"hello";
        let sig = [42u8; 64];
        let mut bytes = encode_envelope(&h, payload, sig);
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF; // corrupt CRC
        assert!(decode_envelope(&bytes).is_err());
    }

    #[test]
    fn rejects_truncated() {
        let h = dummy_header();
        let payload = b"hello";
        let sig = [42u8; 64];
        let bytes = encode_envelope(&h, payload, sig);
        let truncated = &bytes[..bytes.len() - 3];
        assert!(decode_envelope(truncated).is_err());
    }

    #[test]
    fn rejects_bad_magic() {
        let h = dummy_header();
        let payload = b"hello";
        let sig = [42u8; 64];
        let mut bytes = encode_envelope(&h, payload, sig);
        bytes[0] = 0x00;
        assert!(decode_envelope(&bytes).is_err());
    }
}
