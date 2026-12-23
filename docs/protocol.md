# Telegnosis Protocol — Specification v1

Version: 1 (`PROTOCOL_VERSION`, tag `0x01`)
Wire format: canonical binary — NOT JSON. JSON is only used for local config and AI stdio messages.
Correctness gates: every frame MUST be validated before any allocation or processing.

## 1. Seed (FNS core)

An FNS hidden-layer seed is exactly three `f64` values serialized in little-endian order:

| Offset | Field | Type   | Range (enforced)    |
|--------|-------|--------|---------------------|
| 0..8   | cx    | f64 LE | any finite value    |
| 8..16  | cy    | f64 LE | any finite value    |
| 16..24 | level | f64 LE | 0.001 ≤ level ≤ 16.0 |

Total: 24 bytes. See `telegnosis-core`. `to_compact_string()` renders `{cx:.6},{cy:.6},{level:.6}`; parse via `from_compact_string` (trim, split by `,`).
**Not** an encoding of a complete trained model — see threat model / limitations.

## 2. Samplers & synthesis

Deterministic over IEEE-754 binary64, per sampler, over the same input.

| Sampler | Points produced | Total calls |
|---------|-----------------|-------------|
| cartesian-grid | count² | count² |
| rule-of-thirds | 9 | 9 |
| vogel-spiral  | count | count |
| harmonic-tripod | 3 × count | 3 × count |

Synthesis: for each sample point (x,y), run

```
z_0 = (x, y)
z_{n+1} = z_n² + c      where c = (cx, cy)
```

up to a bounded iteration count (`MAX_ITERATIONS = 64`). Weight = `exit_count / 64` ∈ [0, 1].
Quantized INT8: `round(weight * 255)`. Digest: FNV-1a 64-bit over `quantized || seed_bytes || sampler_u8`.

Per-platform floating-point semantics: same code, IEEE-754 double precision. This project does **not** guarantee bit-identical digests across architectures or compilers. Seeds are exchanged as 24 bytes and digests are used for self-verification, not as a cross-platform contract.

Golden vector (canonical):
- seed: cx=0.285, cy=0.01, level=1.0
- sampler: rule-of-thirds (count=1)
- digest: `10874495821538535862` (fnv1a_64, decimal)

## 3. Message envelope

Header (118 bytes, all little-endian):

| Offset | Size | Field      | Type      |
|--------|------|------------|-----------|
| 0      | 2    | magic      | "FL" (0x46 0x4C) |
| 2      | 1    | version    | u8 = 0x01 |
| 3      | 1    | msg_type   | u8 (see §4) |
| 4      | 1    | flags      | u8 |
| 5      | 1    | reserved   | u8 (must be 0) |
| 6      | 16   | msg_id     | random 128-bit |
| 22     | 8    | session_id | 64-bit |
| 30     | 4    | seq        | u32 |
| 34     | 32   | sender     | Ed25519 public key |
| 66     | 32   | dest       | 32 bytes (public key, or all-zeros = broadcast) |
| 98     | 8    | created_ms | unix time ms |
| 106    | 8    | expires_ms | unix time ms |
| 114    | 4    | payload_len | u32 (≤ MAX_PAYLOAD_LEN = 4096) |
| 118    | var  | payload | bytes |
| 118+len | 64 | signature | Ed25519 over header || payload |
| 118+len+64 | 4 | CRC-32/IEEE | u32 |

Total envelope = 186 + payload_len bytes, ≤ MAX_ENVELOPE_LEN = 8192 bytes.

Flags:
- 0x01 ACK_REQUESTED — receiver SHOULD ack
- 0x02 FRAGMENT — this frame is a fragment of a larger message
- 0x04 RETRANSMIT — retransmission of a previously-sent message

## 4. Message types

| Type | u8   | Payload |
|------|------|---------|
| Beacon | 0x01 | version, sampler_bitmask, fingerprint8, capabilities u16, test_digest u64 |
| Capability | 0x02 | (same shape as Beacon) |
| Text | 0x03 | UTF-8 bytes (≤ 4096) |
| AI_Request | 0x04 | UTF-8 body (structured local request) |
| AI_Response | 0x05 | UTF-8 body |
| SeedAnnouncement | 0x06 | 24B seed \|\| sampler_u8 \|\| count u32 \|\| reserved u8 (encoder writes 30 bytes; parser accepts 29+) |
| Readout | 0x07 | 24B seed || sampler_u8 || count u32 || quantized INT8[] |
| Ack | 0x08 | msg_id [16] || status u8 |
| Error | 0x09 | code u8 || UTF-8 body |

## 5. Fragmentation

Implemented in `telegnosis-protocol::fragment` and orchestrated by `telegnosis-node`. A signed envelope whose wire size (186 + payload_len bytes) exceeds `budget = min(transport MTU, max_frame_size)` is fragmented:

- The full original signed envelope wire bytes are split into chunks of at most `budget - 190` bytes (where 190 = 186 envelope overhead + 4 fragment header bytes).
- Each fragment's payload is `fragment_index u16 LE || fragment_total u16 LE || chunk` (`fragment_payload` / `serialize_fragment`). Budgets of 190 bytes or less cannot carry a fragment and are rejected.
- Each fragment is wrapped in its own signed outer envelope of the same `msg_type` with the `FRAGMENT` (0x02) flag set, the original `session_id`, a unique fragment `msg_id` (original `msg_id` with byte 0 XORed by `0xFF` and bytes 14..16 replaced by fragment index LE), and its own Ed25519 signature and CRC-32.
- Fragments may arrive out of order; `Reassembler` (bounded reassembly, `MAX_FRAGMENTS = 64`, `MAX_REASSEMBLY_BUFFER = 8192` bytes) buffers chunks and returns the original envelope wire bytes once all fragments of the group are present.
- The receiver validates each outer fragment (signature, expiry, outer fragment msg_id in replay guard) and then validates the reassembled inner envelope end to end (signature, expiry, original msg_id in replay guard, destination check). Duplicate outer fragment frames are rejected as replays without breaking reassembly.
- Replay guard is seeded from persisted seen-IDs in `state.json` so replay protection survives restarts.

## 6. Validation rules (reject anything else)

- magic, version, type known
- header length = exactly HEADER_LEN (118)
- payload_len within [0, 4096] and total ≤ 8192
- CRC-32/IEEE over header||payload matches
- Ed25519 signature verifies over header||payload
- expires_ms > now (reject expired)
- seen not in replay guard
- sampler_u8 known, seed bytes finite, level in range
- Ack: msg_id must match a pending send; Error: code 0 is valid
- Text/AI: MUST be valid UTF-8

## 7. Encryption (optional)

X25519 static + ephemeral, HKDF-SHA256 ("telegnosis-enc-v1"), ChaCha20-Poly1305, 12-byte nonce, AAD `"telegnosis-enc"`, magic 0xE1. The wire protocol always carries the cleartext envelope; encryption is an optional layer applied on top (see `telegnosis-protocol::crypto`). The default on the wire is plaintext-signed; encryption is for additional transports.

## 8. Acknowledgment & retry

- `FLAG_ACK_REQUESTED` requests a receiver ack
- `telegnosis-node` tracks outbox entries with `attempts`, `next_retry_ms`, `last_error`
- backoff = base_backoff_ms × 2^min(attempts, 8), capped at 2^8 — 4 attempts by default (configurable)
- entries older than max_attempts are marked `expired` (not silently dropped)
- replay guard persists seen msg_ids; `loaded seen` survives restart

## 9. Error codes

| Code | Meaning |
|------|---------|
| 0x00 | none |
| 0x01 | malformed |
| 0x02 | oversized |
| 0x03 | auth failed |
| 0x04 | expired |
| 0x05 | unsupported |
| 0x06 | rate limited |

## 10. Serial framing (radio/SDR, underwater acoustic, satellite modems)

Length-prefixed frames over the serial wire:

```
u32 LE length || envelope bytes (length ≤ 65536)
```

`MAX_SERIAL_FRAME = 65536`. Real serial ports are behind the `serial` feature (optional in `telegnosis-transport`, also exposed by `telegnosis-cli`); the default build ships `SerialTransport` tested against `FakeModem` / `fake_modem_pair`. Serial framing is not covered by the envelope CRC until the complete envelope is decoded; CRC-32 and Ed25519 verification still run on every received envelope.
