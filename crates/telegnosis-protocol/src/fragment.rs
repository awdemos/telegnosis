//! Fragmentation and reassembly for envelopes larger than the transport MTU.

use std::collections::HashMap;

use crate::error::{ProtocolError, ProtocolResult};
use crate::message::MAX_PAYLOAD_LEN;

pub const MAX_FRAGMENTS: usize = 64;
pub const MAX_REASSEMBLY_BUFFER: usize = 4096 * 2; // bounded 2x payload cap
pub const DEFAULT_MAX_GROUPS_PER_OWNER: usize = 8;

/// A logical envelope is split across up to MAX_FRAGMENTS fragments.
/// Outer fragment envelopes share a 14-byte group prefix in msg_id[0..14] with
/// fragment index in msg_id[14..16], carry their own signature, and carry a
/// payload with a 4-byte fragment header:
///   fragment_index u16 (0-based) || fragment_total u16
/// followed by the fragment chunk. Reassembly groups are keyed by (owner, group_id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    pub index: u16,
    pub total: u16,
    pub chunk: Vec<u8>,
}

/// Split `payload` into fragments each fitting inside `frame_payload_limit`
/// bytes (after the 4-byte fragment header, chunk capped at `MAX_PAYLOAD_LEN - 4`).
/// Rejects payloads larger than `MAX_REASSEMBLY_BUFFER` or needing more than `MAX_FRAGMENTS`.
pub fn fragment_payload(
    payload: &[u8],
    frame_payload_limit: usize,
) -> ProtocolResult<Vec<Fragment>> {
    if payload.len() > MAX_REASSEMBLY_BUFFER {
        return Err(ProtocolError::PayloadTooLarge(
            payload.len(),
            MAX_REASSEMBLY_BUFFER,
        ));
    }
    // Chunk size also capped so 4-byte fragment header + chunk fits MAX_PAYLOAD_LEN.
    let chunk_limit = frame_payload_limit
        .saturating_sub(4)
        .min(MAX_PAYLOAD_LEN - 4);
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
        let end = start.saturating_add(chunk_limit).min(payload.len());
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

/// Bounded reassembly state machine keyed by (owner, group_id).
pub struct Reassembler {
    in_progress: HashMap<([u8; 8], [u8; 16]), ReassemblyState>,
    max_entries: usize,
    max_groups_per_owner: usize,
    buffered_bytes: usize,
    max_total_bytes: usize,
    next_order: u64,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(64)
    }
}

/// Caller-supplied per-group metadata (e.g. outer msg_type, session_id, dest) that must
/// stay identical across every fragment of the same group.
pub type FragmentMeta = (u8, [u8; 8], [u8; 32]);

struct ReassemblyState {
    total: u16,
    chunks: Vec<Option<Vec<u8>>>,
    created_ms: u64,
    order: u64,
    byte_len: usize,
    meta: Option<FragmentMeta>,
}

impl Reassembler {
    pub fn new(max_entries: usize) -> Self {
        let entries = max_entries.max(1);
        Self {
            in_progress: HashMap::new(),
            max_entries: entries,
            max_groups_per_owner: DEFAULT_MAX_GROUPS_PER_OWNER.min(entries).max(1),
            buffered_bytes: 0,
            max_total_bytes: entries.saturating_mul(MAX_REASSEMBLY_BUFFER),
            next_order: 0,
        }
    }

    /// Set per-owner concurrent group quota (at least 1). Owner is `owner` passed to
    /// `add_fragment_for_owner`, or `key[..8]` for `add_fragment`.
    pub fn with_max_groups_per_owner(mut self, n: usize) -> Self {
        self.max_groups_per_owner = n.max(1);
        self
    }

    fn remove_group(&mut self, key: &([u8; 8], [u8; 16])) -> Option<ReassemblyState> {
        let state = self.in_progress.remove(key)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(state.byte_len);
        Some(state)
    }

    /// Add a fragment under `(owner = group_id[..8], group_id = msg_id)`. Callers with an
    /// outer fragment header `msg_id` (index in bytes 14..16) should pass bytes 14..16 zeroed
    /// via `add_fragment_for_owner(group_id_with_zero_index, owner_fingerprint, ...)` or
    /// pre-zero `msg_id[14..16]` before calling `add_fragment`.
    pub fn add_fragment(
        &mut self,
        msg_id: [u8; 16],
        index: u16,
        total: u16,
        chunk: Vec<u8>,
        now_ms: u64,
    ) -> ProtocolResult<Option<Vec<u8>>> {
        let owner: [u8; 8] = msg_id[..8].try_into().unwrap_or([0u8; 8]);
        self.add_fragment_for_owner(msg_id, owner, index, total, chunk, now_ms)
    }

    /// Add a verified fragment for `(owner, group_id)`; groups are quota-bounded
    /// per `owner` so one sender's group churn evicts only its own partial groups.
    pub fn add_fragment_for_owner(
        &mut self,
        group_id: [u8; 16],
        owner: [u8; 8],
        index: u16,
        total: u16,
        chunk: Vec<u8>,
        now_ms: u64,
    ) -> ProtocolResult<Option<Vec<u8>>> {
        self.add_fragment_with_meta(
            group_id,
            owner,
            Fragment {
                index,
                total,
                chunk,
            },
            now_ms,
            None,
        )
    }

    /// Like `add_fragment_for_owner`, also enforcing that `meta` matches the first
    /// fragment's `meta` for every subsequent fragment of this group.
    pub fn add_fragment_with_meta(
        &mut self,
        group_id: [u8; 16],
        owner: [u8; 8],
        frag: Fragment,
        now_ms: u64,
        meta: Option<FragmentMeta>,
    ) -> ProtocolResult<Option<Vec<u8>>> {
        let Fragment {
            index,
            total,
            chunk,
        } = frag;
        if total == 0 || total > MAX_FRAGMENTS as u16 {
            return Err(ProtocolError::Malformed("bad fragment total"));
        }
        if index >= total {
            return Err(ProtocolError::Malformed("fragment index out of range"));
        }
        let key = (owner, group_id);
        if let Some(existing) = self.in_progress.get(&key) {
            if existing.total != total {
                return Err(ProtocolError::Malformed("inconsistent fragment totals"));
            }
            if let (Some(want), Some(got)) = (existing.meta, meta) {
                if want != got {
                    return Err(ProtocolError::Malformed(
                        "inconsistent fragment outer metadata",
                    ));
                }
            }
            if existing.chunks[index as usize].is_some() {
                return Ok(None);
            }
        }

        if !self.in_progress.contains_key(&key) {
            // Enforce per-owner group quota by evicting the oldest group of THIS owner only.
            loop {
                let owner_count = self.in_progress.keys().filter(|(o, _)| o == &owner).count();
                if owner_count < self.max_groups_per_owner {
                    break;
                }
                let oldest_for_owner = self
                    .in_progress
                    .iter()
                    .filter(|((o, _), _)| o == &owner)
                    .min_by_key(|(_, s)| (s.created_ms, s.order))
                    .map(|(k, _)| *k);
                match oldest_for_owner {
                    Some(k) => {
                        self.remove_group(&k);
                    }
                    None => break,
                }
            }
            if self.in_progress.len() >= self.max_entries {
                // Under global cap pressure, evict an oldest group of an owner holding
                // multiple partial groups first so a few flooding owners cannot evict
                // other senders' lone in-progress groups.
                let mut counts: HashMap<[u8; 8], usize> = HashMap::new();
                for (o, _) in self.in_progress.keys() {
                    *counts.entry(*o).or_insert(0) += 1;
                }
                let evict_key: Option<([u8; 8], [u8; 16])> = if counts.values().any(|c| *c > 1) {
                    self.in_progress
                        .iter()
                        .filter(|((o, _), _)| counts.get(o).copied().unwrap_or(0) > 1)
                        .min_by_key(|((o, _), s)| {
                            (
                                std::cmp::Reverse(counts.get(o).copied().unwrap_or(0)),
                                s.created_ms,
                                s.order,
                            )
                        })
                        .map(|(k, _)| *k)
                } else {
                    self.in_progress
                        .iter()
                        .min_by_key(|(_, s)| (s.created_ms, s.order))
                        .map(|(k, _)| *k)
                };
                if let Some(k) = evict_key {
                    self.remove_group(&k);
                }
            }
            let mut chunks: Vec<Option<Vec<u8>>> = Vec::new();
            chunks.resize_with(total as usize, || None);
            let order = self.next_order;
            self.next_order = self.next_order.wrapping_add(1);
            self.in_progress.insert(
                key,
                ReassemblyState {
                    total,
                    chunks,
                    created_ms: now_ms,
                    order,
                    byte_len: 0,
                    meta,
                },
            );
        }

        let group_bytes = self
            .in_progress
            .get(&key)
            .map(|s| s.byte_len.saturating_add(chunk.len()))
            .unwrap_or(usize::MAX);
        if group_bytes > MAX_REASSEMBLY_BUFFER {
            self.remove_group(&key);
            return Err(ProtocolError::PayloadTooLarge(
                group_bytes,
                MAX_REASSEMBLY_BUFFER,
            ));
        }
        if self.buffered_bytes.saturating_add(chunk.len()) > self.max_total_bytes {
            self.remove_group(&key);
            return Err(ProtocolError::PayloadTooLarge(
                self.buffered_bytes.saturating_add(chunk.len()),
                self.max_total_bytes,
            ));
        }

        let state = self
            .in_progress
            .get_mut(&key)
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
        self.remove_group(&key);
        Ok(Some(full))
    }

    /// Drop stale partial assemblies (older than ttl_ms).
    pub fn evict_stale(&mut self, now_ms: u64, ttl_ms: u64) {
        let stale: Vec<([u8; 8], [u8; 16])> = self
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
