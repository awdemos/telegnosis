//! Fragmentation and reassembly for envelopes larger than the transport MTU.

use std::collections::HashMap;

use crate::error::{ProtocolError, ProtocolResult};

pub const MAX_FRAGMENTS: usize = 64;
pub const MAX_REASSEMBLY_BUFFER: usize = 4096 * 2; // bounded 2x payload cap

/// A logical message is split across up to MAX_FRAGMENTS fragments.
/// Each fragment envelope carries the SAME msg_id/session_id/seq and its
/// own signature, and its payload carries a 4-byte fragment header:
///   fragment_index u16 (0-based) || fragment_total u16
/// followed by the fragment chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    pub index: u16,
    pub total: u16,
    pub chunk: Vec<u8>,
}

/// Split `payload` into fragments each fitting inside `frame_payload_limit`
/// bytes (after the 4-byte fragment header). Returns one fragment per chunk.
pub fn fragment_payload(
    payload: &[u8],
    frame_payload_limit: usize,
) -> ProtocolResult<Vec<Fragment>> {
    let chunk_limit = frame_payload_limit.saturating_sub(4);
    if chunk_limit == 0 {
        return Err(ProtocolError::Malformed("frame payload limit too small"));
    }
    if payload.is_empty() {
        return Ok(vec![Fragment {
            index: 0,
            total: 1,
            chunk: payload.to_vec(),
        }]);
    }
    let total = payload.len().div_ceil(chunk_limit);
    if total > MAX_FRAGMENTS {
        return Err(ProtocolError::Malformed("too many fragments"));
    }
    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        let start = i * chunk_limit;
        let end = (start + chunk_limit).min(payload.len());
        out.push(Fragment {
            index: i as u16,
            total: total as u16,
            chunk: payload[start..end].to_vec(),
        });
    }
    Ok(out)
}

/// Parse (index, total, chunk) out of a fragment payload. A fragment payload
/// is 4 bytes of fragment header + chunk.
pub fn parse_fragment(payload: &[u8]) -> ProtocolResult<Fragment> {
    if payload.len() < 4 {
        return Err(ProtocolError::Malformed("fragment too short"));
    }
    let index = u16::from_le_bytes(payload[0..2].try_into().unwrap());
    let total = u16::from_le_bytes(payload[2..4].try_into().unwrap());
    if total == 0 || total > MAX_FRAGMENTS as u16 {
        return Err(ProtocolError::Malformed("bad fragment total"));
    }
    if index >= total {
        return Err(ProtocolError::Malformed("fragment index out of range"));
    }
    Ok(Fragment {
        index,
        total,
        chunk: payload[4..].to_vec(),
    })
}

/// Serialize a fragment (index, total, chunk) into a fragment payload.
pub fn serialize_fragment(index: u16, total: u16, chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + chunk.len());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(chunk);
    out
}

/// Bounded reassembly state machine keyed by msg_id.
pub struct Reassembler {
    in_progress: HashMap<[u8; 16], ReassemblyState>,
    max_entries: usize,
    buffered_bytes: usize,
    max_total_bytes: usize,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(64)
    }
}

struct ReassemblyState {
    total: u16,
    chunks: Vec<Option<Vec<u8>>>,
    created_ms: u64,
    byte_len: usize,
}

impl Reassembler {
    pub fn new(max_entries: usize) -> Self {
        let entries = max_entries.max(1);
        Self {
            in_progress: HashMap::new(),
            max_entries: entries,
            buffered_bytes: 0,
            max_total_bytes: entries.saturating_mul(MAX_REASSEMBLY_BUFFER),
        }
    }

    fn remove_group(&mut self, key: &[u8; 16]) -> Option<ReassemblyState> {
        let state = self.in_progress.remove(key)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(state.byte_len);
        Some(state)
    }

    /// Add a verified fragment; returns the reassembled full payload when all
    /// fragments have arrived, else None.
    pub fn add_fragment(
        &mut self,
        msg_id: [u8; 16],
        index: u16,
        total: u16,
        chunk: Vec<u8>,
        now_ms: u64,
    ) -> ProtocolResult<Option<Vec<u8>>> {
        if total == 0 || total > MAX_FRAGMENTS as u16 {
            return Err(ProtocolError::Malformed("bad fragment total"));
        }
        if index >= total {
            return Err(ProtocolError::Malformed("fragment index out of range"));
        }
        if let Some(existing) = self.in_progress.get(&msg_id) {
            if existing.total != total {
                return Err(ProtocolError::Malformed("inconsistent fragment totals"));
            }
            if existing.chunks[index as usize].is_some() {
                return Ok(None);
            }
        }

        if !self.in_progress.contains_key(&msg_id) {
            if self.in_progress.len() >= self.max_entries {
                if let Some(oldest) = self
                    .in_progress
                    .iter()
                    .min_by_key(|(_, s)| s.created_ms)
                    .map(|(k, _)| *k)
                {
                    self.remove_group(&oldest);
                }
            }
            let mut chunks: Vec<Option<Vec<u8>>> = Vec::new();
            chunks.resize_with(total as usize, || None);
            self.in_progress.insert(
                msg_id,
                ReassemblyState {
                    total,
                    chunks,
                    created_ms: now_ms,
                    byte_len: 0,
                },
            );
        }

        let group_bytes = self
            .in_progress
            .get(&msg_id)
            .map(|s| s.byte_len.saturating_add(chunk.len()))
            .unwrap_or(usize::MAX);
        if group_bytes > MAX_REASSEMBLY_BUFFER {
            self.remove_group(&msg_id);
            return Err(ProtocolError::PayloadTooLarge(
                group_bytes,
                MAX_REASSEMBLY_BUFFER,
            ));
        }
        if self.buffered_bytes.saturating_add(chunk.len()) > self.max_total_bytes {
            self.remove_group(&msg_id);
            return Err(ProtocolError::PayloadTooLarge(
                self.buffered_bytes.saturating_add(chunk.len()),
                self.max_total_bytes,
            ));
        }

        let state = self
            .in_progress
            .get_mut(&msg_id)
            .ok_or(ProtocolError::Malformed("reassembly missing state"))?;
        state.byte_len = group_bytes;
        self.buffered_bytes = self.buffered_bytes.saturating_add(chunk.len());
        state.chunks[index as usize] = Some(chunk);

        let complete = state.chunks.iter().all(|c| c.is_some());
        if !complete {
            return Ok(None);
        }
        let total_len = state.byte_len;
        let mut full = Vec::with_capacity(total_len);
        for c in state.chunks.iter_mut() {
            if let Some(chunk) = c.take() {
                full.extend_from_slice(&chunk);
            }
        }
        self.remove_group(&msg_id);
        Ok(Some(full))
    }

    /// Drop stale partial assemblies (older than ttl_ms).
    pub fn evict_stale(&mut self, now_ms: u64, ttl_ms: u64) {
        let stale: Vec<[u8; 16]> = self
            .in_progress
            .iter()
            .filter(|(_, s)| now_ms.saturating_sub(s.created_ms) > ttl_ms)
            .map(|(k, _)| *k)
            .collect();
        for k in stale {
            self.remove_group(&k);
        }
    }

    pub fn pending_count(&self) -> usize {
        self.in_progress.len()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_round_trip() {
        let payload = vec![1u8; 100];
        let frags = fragment_payload(&payload, 30).unwrap();
        assert!(frags.len() >= 3);
        for f in &frags {
            let parsed = parse_fragment(&serialize_fragment(f.index, f.total, &f.chunk)).unwrap();
            assert_eq!(parsed.index, f.index);
            assert_eq!(parsed.total, f.total);
            assert_eq!(parsed.chunk, f.chunk);
        }
    }

    #[test]
    fn reassembly_and_dedup() {
        let payload: Vec<u8> = (0..90).collect();
        let frags = fragment_payload(&payload, 30).unwrap();
        let mut r = Reassembler::new(8);
        let msg_id = [0x42; 16];
        let total = frags.len() as u16;
        let mut result = None;
        for f in frags.iter() {
            let out = r
                .add_fragment(msg_id, f.index, total, f.chunk.clone(), 1000)
                .unwrap();
            if out.is_some() {
                result = out;
                break;
            }
        }
        assert_eq!(result, Some(payload));
        assert_eq!(r.pending_count(), 0);
    }

    #[test]
    fn fragment_limit_respected() {
        let payload = vec![0u8; 4096];
        let frags = fragment_payload(&payload, 100).unwrap();
        assert!(frags.len() <= MAX_FRAGMENTS);
    }
}
