//! Typed payload builders/parsers (canonical binary, NOT JSON).

use crate::error::{ProtocolError, ProtocolResult};
use crate::message::MAX_PAYLOAD_LEN;
use telegnosis_core::{SamplerKind, Seed};

// Beacon payload layout:
//   protocol_version u8 | sampler_bitmask u32 LE | fingerprint 8 | capabilities u16 LE | test_digest u64 LE
// = 1 + 4 + 8 + 2 + 8 = 23 bytes

pub const BEACON_MAGIC_INDEX: usize = 0; // protocol_version position

pub fn build_beacon_payload(
    version: u8,
    sampler_bitmask: u32,
    fingerprint: [u8; 8],
    capabilities: u16,
    test_digest: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(23);
    out.push(version);
    out.extend_from_slice(&sampler_bitmask.to_le_bytes());
    out.extend_from_slice(&fingerprint);
    out.extend_from_slice(&capabilities.to_le_bytes());
    out.extend_from_slice(&test_digest.to_le_bytes());
    out
}

pub struct ParsedBeacon {
    pub version: u8,
    pub sampler_bitmask: u32,
    pub fingerprint: [u8; 8],
    pub capabilities: u16,
    pub test_digest: u64,
}

pub fn parse_beacon(payload: &[u8]) -> ProtocolResult<ParsedBeacon> {
    if payload.len() != 23 {
        return Err(ProtocolError::Malformed(
            "beacon payload must be exactly 23 bytes",
        ));
    }
    Ok(ParsedBeacon {
        version: payload[0],
        sampler_bitmask: u32::from_le_bytes(payload[1..5].try_into().unwrap()),
        fingerprint: payload[5..13].try_into().unwrap(),
        capabilities: u16::from_le_bytes(payload[13..15].try_into().unwrap()),
        test_digest: u64::from_le_bytes(payload[15..23].try_into().unwrap()),
    })
}

// Seed announcement payload layout:
//   seed 24 bytes | sampler u8 | count u32 LE | reserved u8 (=0)
// = 24 + 1 + 4 + 1 = 30 bytes
pub const SEED_PAYLOAD_LEN: usize = 24 + 1 + 4 + 1;

pub fn build_seed_payload(
    seed: &Seed,
    sampler: SamplerKind,
    count: u32,
) -> ProtocolResult<Vec<u8>> {
    if !seed.is_valid() {
        return Err(ProtocolError::Malformed("invalid seed parameters"));
    }
    let mut out = Vec::with_capacity(SEED_PAYLOAD_LEN);
    out.extend_from_slice(&seed.to_bytes());
    out.push(sampler_u8(sampler));
    out.extend_from_slice(&count.to_le_bytes());
    out.push(0); // reserved
    Ok(out)
}

pub struct ParsedSeedAnnouncement {
    pub seed: Seed,
    pub sampler: SamplerKind,
    pub count: u32,
}

/// Field-level parser accepting >=29 bytes (legacy 29-byte or 30-byte form plus any extension bytes).
/// Canonical node ingest uses `validate_payload_schema` (only 29, or 30 with reserved byte 29 == 0).
pub fn parse_seed_announcement(payload: &[u8]) -> ProtocolResult<ParsedSeedAnnouncement> {
    if payload.len() < 29 {
        return Err(ProtocolError::Malformed("seed announcement too short"));
    }
    let mut seed_bytes = [0u8; 24];
    seed_bytes.copy_from_slice(&payload[0..24]);
    let seed =
        Seed::from_bytes(seed_bytes).map_err(|_| ProtocolError::Malformed("bad seed bytes"))?;
    let sampler = sampler_from_u8(payload[24])?;
    let count = u32::from_le_bytes(payload[25..29].try_into().unwrap());
    Ok(ParsedSeedAnnouncement {
        seed,
        sampler,
        count,
    })
}

pub fn sampler_u8(s: SamplerKind) -> u8 {
    match s {
        SamplerKind::CartesianGrid => 1,
        SamplerKind::RuleOfThirds => 2,
        SamplerKind::VogelSpiral => 3,
        SamplerKind::HarmonicTripod => 4,
    }
}

pub fn sampler_from_u8(v: u8) -> ProtocolResult<SamplerKind> {
    match v {
        1 => Ok(SamplerKind::CartesianGrid),
        2 => Ok(SamplerKind::RuleOfThirds),
        3 => Ok(SamplerKind::VogelSpiral),
        4 => Ok(SamplerKind::HarmonicTripod),
        _ => Err(ProtocolError::Malformed("bad sampler id")),
    }
}

// Readout payload layout:
//   seed 24 bytes | sampler u8 | count u32 LE | quantized blob (count bytes)
pub fn build_readout_payload(
    seed: &Seed,
    sampler: SamplerKind,
    quantized: &[u8],
) -> ProtocolResult<Vec<u8>> {
    if !seed.is_valid() {
        return Err(ProtocolError::Malformed("invalid seed parameters"));
    }
    if quantized.len() > MAX_PAYLOAD_LEN - 29 {
        return Err(ProtocolError::PayloadTooLarge(
            29 + quantized.len(),
            MAX_PAYLOAD_LEN,
        ));
    }
    let mut out = Vec::with_capacity(24 + 1 + 4 + quantized.len());
    out.extend_from_slice(&seed.to_bytes());
    out.push(sampler_u8(sampler));
    out.extend_from_slice(&(quantized.len() as u32).to_le_bytes());
    out.extend_from_slice(quantized);
    Ok(out)
}

pub struct ParsedReadout {
    pub seed: Seed,
    pub sampler: SamplerKind,
    pub quantized: Vec<u8>,
}

pub fn parse_readout(payload: &[u8]) -> ProtocolResult<ParsedReadout> {
    if payload.len() < 29 {
        return Err(ProtocolError::Malformed("readout too short"));
    }
    let mut seed_bytes = [0u8; 24];
    seed_bytes.copy_from_slice(&payload[0..24]);
    let seed =
        Seed::from_bytes(seed_bytes).map_err(|_| ProtocolError::Malformed("bad seed bytes"))?;
    let sampler = sampler_from_u8(payload[24])?;
    let count = u32::from_le_bytes(payload[25..29].try_into().unwrap()) as usize;
    if count != payload.len() - 29 {
        return Err(ProtocolError::Malformed("readout length mismatch"));
    }
    Ok(ParsedReadout {
        seed,
        sampler,
        quantized: payload[29..].to_vec(),
    })
}

// Text payload layout: UTF-8 string (no framing, payload IS the string).
pub fn build_text_payload(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}
pub fn parse_text(payload: &[u8]) -> ProtocolResult<String> {
    String::from_utf8(payload.to_vec()).map_err(|_| ProtocolError::Malformed("text not utf8"))
}

// AiRequest/AiResponse payload layout: u16 LE body_len + utf8 body
pub fn build_ai_payload(body: &str) -> ProtocolResult<Vec<u8>> {
    if body.len() > MAX_PAYLOAD_LEN - 2 {
        return Err(ProtocolError::PayloadTooLarge(
            body.len().saturating_add(2),
            MAX_PAYLOAD_LEN,
        ));
    }
    let len = u16::try_from(body.len())
        .map_err(|_| ProtocolError::Malformed("ai body exceeds u16 length field"))?;
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}

pub fn parse_ai_payload(payload: &[u8]) -> ProtocolResult<String> {
    if payload.len() < 2 {
        return Err(ProtocolError::Malformed("ai payload too short"));
    }
    let len = u16::from_le_bytes(payload[0..2].try_into().unwrap()) as usize;
    if payload.len() != 2 + len {
        return Err(ProtocolError::Malformed("ai payload length mismatch"));
    }
    String::from_utf8(payload[2..].to_vec())
        .map_err(|_| ProtocolError::Malformed("ai body not utf8"))
}

// Ack payload: msg_id 16 + status u8 (0 ok, 1 error)
pub fn build_ack_payload(msg_id: [u8; 16], status: u8) -> ProtocolResult<Vec<u8>> {
    if status > 1 {
        return Err(ProtocolError::Malformed("ack status must be 0 or 1"));
    }
    let mut out = Vec::with_capacity(17);
    out.extend_from_slice(&msg_id);
    out.push(status);
    Ok(out)
}

/// Parse a 17-byte Ack payload; `status` must be 0 (ok) or 1 (error).
pub fn parse_ack(payload: &[u8]) -> ProtocolResult<([u8; 16], u8)> {
    if payload.len() != 17 {
        return Err(ProtocolError::Malformed("ack payload must be 17 bytes"));
    }
    if payload[16] > 1 {
        return Err(ProtocolError::Malformed("ack status must be 0 or 1"));
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&payload[0..16]);
    Ok((id, payload[16]))
}

/// Validate that a payload matches the schema of its declared message type.
/// Used at ingest so malformed typed payloads are rejected before persistence.
pub fn validate_payload_schema(
    msg_type: crate::message::MessageType,
    payload: &[u8],
) -> ProtocolResult<()> {
    use crate::message::MessageType;
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(ProtocolError::PayloadTooLarge(
            payload.len(),
            MAX_PAYLOAD_LEN,
        ));
    }
    match msg_type {
        MessageType::Beacon | MessageType::Capability => {
            parse_beacon(payload)?;
            if payload[BEACON_MAGIC_INDEX] != crate::message::PROTOCOL_VERSION {
                return Err(ProtocolError::Malformed(
                    "unsupported beacon payload version",
                ));
            }
            Ok(())
        }
        MessageType::Text => parse_text(payload).map(|_| ()),
        MessageType::SeedAnnouncement => {
            parse_seed_announcement(payload)?;
            // Canonical encoder writes 30 bytes with reserved byte 29 == 0; 29-byte
            // legacy form is also allowed. Reject >30 trailing bytes or nonzero reserved byte.
            if payload.len() > 30 || (payload.len() == 30 && payload[29] != 0) {
                return Err(ProtocolError::Malformed("non-canonical seed announcement"));
            }
            Ok(())
        }
        MessageType::Readout => parse_readout(payload).map(|_| ()),
        MessageType::Ack => parse_ack(payload).map(|_| ()),
        MessageType::Error => parse_error(payload).map(|_| ()),
        MessageType::AiRequest | MessageType::AiResponse => parse_ai_payload(payload).map(|_| ()),
    }
}

// Error payload: code u8 + utf8 body
pub fn build_error_payload(code: u8, body: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(code);
    out.extend_from_slice(body.as_bytes());
    out
}

pub fn parse_error(payload: &[u8]) -> ProtocolResult<(u8, String)> {
    if payload.is_empty() {
        return Err(ProtocolError::Malformed("error payload empty"));
    }
    let code = payload[0];
    let body = String::from_utf8(payload[1..].to_vec())
        .map_err(|_| ProtocolError::Malformed("error body not utf8"))?;
    Ok((code, body))
}
