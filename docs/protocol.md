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

Total: 24 bytes. Wire `sampler_u8` values are `1 = cartesian-grid`, `2 = rule-of-thirds`, `3 = vogel-spiral`, `4 = harmonic-tripod` (distinct from digest discriminants 0..3). See `telegnosis-core`. `to_compact_string()` renders lossy 6-decimal `{cx:.6},{cy:.6},{level:.6}`; parse via `from_compact_string` (trim, split by `,`). `to_exact_string()` renders shortest round-trip f64 decimals (used by CLI `seed generate`, `seed synthesize`, and `send-seed` for their `seed:` lines so copy-paste preserves exact bytes/digest). `-0.0` is canonicalized to `0.0` in `Seed::new`, `to_bytes()`, and both string formats. `build_seed_payload` and `build_readout_payload` return `ProtocolResult<Vec<u8>>` and reject non-finite or out-of-range seeds (and readout quantized blobs exceeding `MAX_PAYLOAD_LEN - 29`).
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

up to a bounded iteration count (`MAX_ITERATIONS = 64`). Sampler `count` inputs are clamped by `Grid`: minimum 1, Cartesian side max 1024, Vogel spiral max 1,048,576 points, harmonic tripod `per_arm` max 349,525 (`3 * per_arm` points). Weight = `exit_count / 64` ∈ [0, 1].
Quantized INT8: `round(weight * 255)`. Digest: FNV-1a 64-bit over `seed_bytes (24 bytes) || sampler_digest_id u8 || quantized`, where `sampler_digest_id` is the pinned `#[repr(u8)]` enum discriminant (`CartesianGrid=0`, `RuleOfThirds=1`, `VogelSpiral=2`, `HarmonicTripod=3`), NOT the 1..=4 wire sampler ID.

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
- 0x04 RETRANSMIT — retransmission of a previously-sent message (reserved flag; node retransmissions resend original signed frames)
- 0x08 ENCRYPTED — payload is an `encrypt_with_identity` ciphertext envelope

`validate_received` rejects envelopes with any flag bits outside `0x0F` (`KNOWN_FLAGS_MASK`) and any combination of `FLAG_ENCRYPTED | FLAG_FRAGMENT`.

## 4. Message types

| Type | u8   | Payload |
|------|------|---------|
| Beacon | 0x01 | exactly 23 bytes: version, sampler_bitmask u32, fingerprint8, capabilities u16, test_digest u64 |
| Capability | 0x02 | (same shape as Beacon) |
| Text | 0x03 | UTF-8 bytes (≤ 4096) |
| AI_Request | 0x04 | u16 LE len + UTF-8 body (body <= 4094 bytes, total payload <= 4096) |
| AI_Response | 0x05 | u16 LE len + UTF-8 body (body <= 4094 bytes, total payload <= 4096) |
| SeedAnnouncement | 0x06 | 24B seed \|\| sampler_u8 \|\| count u32 \|\| reserved u8 (encoder writes 30 bytes; field parser accepts 29+ (canonical schema enforces 29 or 30 with reserved byte 29 == 0)) |
| Readout | 0x07 | 24B seed || sampler_u8 || quantized_len u32 (= INT8 byte count) || quantized INT8[] |
| Ack | 0x08 | msg_id [16] || status u8 in {0, 1} (0=ok, 1=error) |
| Error | 0x09 | code u8 || UTF-8 body |

## 5. Fragmentation

Implemented in `telegnosis-protocol::fragment` and orchestrated by `telegnosis-node`. A signed envelope whose wire size (186 + payload_len bytes) exceeds `budget = min(transport MTU, max_frame_size)` is fragmented:

- The full original signed envelope wire bytes are split into chunks of at most `budget - 190` bytes (where 190 = 186 envelope overhead + 4 fragment header bytes). Direct library `fragment_payload` additionally caps chunk size at `MAX_PAYLOAD_LEN - 4` (4092 bytes so fragment payload <= 4096B) and rejects inputs exceeding `MAX_REASSEMBLY_BUFFER` (8192 bytes); Node envelope wires (<= 4282B) are always within both caps.
- Each fragment's payload is `fragment_index u16 LE || fragment_total u16 LE || chunk` (`fragment_payload` / `serialize_fragment`). Budgets of 190 bytes or less cannot carry a fragment and are rejected.
- Each fragment is wrapped in its own signed outer envelope of the same `msg_type` with `FRAGMENT` (0x02) set and `ACK_REQUESTED` (0x01) cleared on outer headers (ACKs apply only to completed inner messages; other inner flags preserved), and the original `session_id`, a unique fragment `msg_id` (`fragment_group_prefix(inner msg_id, session_id)` (first 14 bytes of SHA-256(`"telegnosis-frag-group-v1" || inner msg_id || inner session_id`)) and bytes 14..16 = fragment index LE), and its own Ed25519 signature and CRC-32. Receivers require `msg_id[14..16]` to equal the fragment `index`.
- Fragments may arrive out of order; reassembly groups are keyed by `(owner = fingerprint8(verified outer sender), group_id = outer msg_id with bytes 14..16 zeroed)` so fragments signed by other keys cannot mix and reusing `session_id` across distinct inner messages keeps groups separate. `Reassembler` deduplicates repeated fragment indices idempotently, enforces `MAX_REASSEMBLY_BUFFER = 8192` per group on insertion, a global partial-byte budget of `max_entries * MAX_REASSEMBLY_BUFFER` (`MAX_FRAGMENTS = 64`), and a per-owner quota of concurrent partial groups (default 8; owner eviction only evicts that owner's own oldest groups). When the global `max_entries` group cap is full, eviction prefers the oldest group belonging to an owner holding multiple partial groups before touching owners with a single group. Every fragment in a group must carry identical outer `msg_type`, `session_id`, and `dest` (enforced per group). At completion outer `msg_type`, `session_id`, and `dest` must equal the inner header's values (outer `sender` may differ from inner `sender` to support store-and-forward relay-signed outer envelopes around a signed inner payload). Partial reassembly state lives in per-`Node`-instance RAM (never on disk or shared across separate `Node` handles): deliver all fragments of a message to one `Node` instance.
- Outer fragments are validated for signature, expiry (`expires_ms > now` and `expires_ms - now <= max_accepted_ttl_ms`), destination, and plaintext-only flags (`FLAG_ENCRYPTED` rejected by node ingest) but are NOT inserted into the message-level replay guard, so retransmitted fragments after partial loss are accepted. After reassembly, inner `FLAG_FRAGMENT` or `FLAG_ENCRYPTED` flags are rejected. Duplicate buffered fragment indices are ignored by `Reassembler`. Once reassembled, the inner envelope is validated end to end (signature, expiry, original inner `msg_id` in replay guard, destination check, payload schema for `msg_type`). Duplicate inner `msg_id`s never duplicate inbox entries: `ingest_inbound` returns `IngestOutcome::Duplicate(wire)` (persist=false) so `telegnosis listen` re-sends a fresh ACK for ARQ retransmissions of `FLAG_ACK_REQUESTED` messages; `handle_inbound` wrapper maps Duplicate to `Err(ProtocolError::Duplicate)` for callers expecting strict replay errors.
- Replay guard uses deterministic insertion-order eviction (never wall-clock timestamps), is bounded at 8,192 IDs in `Node`, and is persisted atomically with inbox/peers in `state.json` (under an exclusive `node.lock` transaction with reload-before-write) so replay protection survives restarts and concurrent state updates do not clobber each other.

## 6. Validation rules (reject anything else)

- magic, version, type known, reserved byte (`bytes[5]`) == 0
- header length = exactly HEADER_LEN (118)
- payload_len within [0, 4096] and total ≤ 8192, with no trailing bytes
- CRC-32/IEEE over header||payload||signature matches
- Ed25519 signature verifies over the exact received header bytes || payload
- `created_ms < expires_ms` (internal header consistency; no mandatory wall-clock future-skew check on `created_ms` for DTN nodes without synced clocks)
- `validate_received` enforces plaintext `msg_type` payload schema for non-fragment, non-encrypted envelopes (outer fragments and `FLAG_ENCRYPTED` ciphertext envelopes are validated after reassembly/decryption), scopes `ReplayGuard` keys by `scoped_msg_key(sender, msg_id)`, and inserts into replay guard only after all checks pass
- expires_ms != 0 and expires_ms > now (reject expired, including exact boundary `expires_ms == now`)
- payload conforms to canonical `msg_type` schema (`validate_payload_schema`: Beacon and Capability exact 23B with payload `protocol_version` byte == `PROTOCOL_VERSION` (1); SeedAnnouncement 29B legacy or 30B with reserved byte 29 == 0 and no extra trailing bytes; Ack exact 17B; Readout exact 29+count with non-overflowing arithmetic; AI u16 LE length + valid UTF-8)
- on `telegnosis-node`, remaining validity `expires_ms - now` must not exceed `max_accepted_ttl_ms` (default 24h, `Node.max_accepted_ttl_ms`) so accepted messages cannot carry arbitrarily long replay horizons
- seen not in replay guard
- sampler_u8 known, seed bytes finite, level in range
- Ack: msg_id must match an active outbox entry (signer verified against `entry.dest`) OR a recent `sent_dests` recipient-binding record (up to 512, signer verified against recorded recipient; legacy `sent_ids` entries lacking a `sent_dests` record are rejected with `UnknownAck`); Ack `status` must be in `{0, 1}` for payload schema (`parse_ack`/`build_ack_payload`); Node ingest additionally requires non-broadcast `status == 0` and signer == original recipient (`entry.dest`/`sent_dests`) and rejects other Acks with an error before state mutation (so `status = 1` and broadcast Acks are never ingested into inbox). Generic `Node::send_payload` with `MessageType::Ack` clears `FLAG_ACK_REQUESTED` and never creates an ARQ outbox entry (use `send_ack` for protocol ACKs). Error codes `0x00..=0x06` are defined below; unknown `u8` error codes are tolerated for forward compatibility (`parse_error` accepts any `u8`).
- Text/AI: MUST be valid UTF-8

## 7. Encryption (optional)

`encrypt_with_identity(&msg, peer_x25519_public, sender_identity)` encrypts `msg.payload` with X25519 ephemeral+static DH, HKDF-SHA256 (`telegnosis-enc-v1`), and ChaCha20-Poly1305 (12-byte random nonce), with AEAD AAD = `"telegnosis-enc-envelope-v1" || canonical_header_bytes` (header with `payload_len` set to ciphertext length and `FLAG_ENCRYPTED` 0x08 set). It sets `header.sender = sender_identity.public`, sets `FLAG_ENCRYPTED`, rejects inputs carrying `FLAG_FRAGMENT` or `FLAG_ENCRYPTED`, and signs the encrypted header||payload.

Because the AAD covers `sender`, `dest`, `msg_type`, `msg_id`, `session_id`, `seq`, timestamps, `flags`, and `payload_len`, ciphertext transplanted into a new envelope (even re-signed by another key, or with changed `dest`/`expires_ms`/`msg_id`) fails AEAD verification. Decrypt with `decrypt_envelope_payload(&msg, self_x25519_secret)` after verifying the outer signature; it checks `FLAG_ENCRYPTED` present and `FLAG_FRAGMENT` absent, `payload.len() <= MAX_PAYLOAD_LEN` (before encoding, no debug panic), `payload_len == payload.len()`, envelope CRC/signature/expiry, and AEAD AAD, and validates the decrypted plaintext against `validate_payload_schema(msg_type)` before returning it. `decrypt_envelope_payload` checks expiry against wall-clock `now_ms()`; `decrypt_envelope_payload_at(&msg, secret, now_ms)` takes a caller-supplied clock matching `validate_received`. Because `ENCRYPTED_HEADER_LEN` (45) + `AEAD_TAG_LEN` (16) = 61 bytes of overhead must fit in `MAX_PAYLOAD_LEN` (4096), the maximum plaintext payload that `encrypt_with_identity` accepts is **4035 bytes** (larger payloads return `PayloadTooLarge` cleanly, e.g. max-size 4096B `Text` cannot be encrypted directly without fragmenting or trimming first). `telegnosis-node` and `telegnosis listen` ingest plaintext envelopes only and reject `FLAG_ENCRYPTED` at ingest. Low-level `encrypt_payload`/`decrypt_payload` (fixed AAD `b"telegnosis-enc"`) remain available as raw byte primitives and reject all-zero (low-order) X25519 shared secrets.

## 8. Acknowledgment & retry

- `FLAG_ACK_REQUESTED` is set by `telegnosis-node` on direct (non-broadcast) messages to request a receiver ack. Broadcasts never request ACKs and are NEVER placed in the ARQ outbox (only direct unicast messages create outbox entries; `OutboxFull` only gates direct sends).
- Receivers running `telegnosis listen` with `allow_send = true` reply with a signed `Ack` (`msg_id` of the inner message) for valid non-broadcast messages with `FLAG_ACK_REQUESTED`. Nodes with `allow_send = false` never transmit ACKs or retries.
- `telegnosis-node` reserves the outbox slot inside the Phase-1 state transaction BEFORE emitting any frames (hard cap of 256 active entries and 8 MiB total queued frame bytes, plus `OutboxFull` before sending anything when full, even under concurrent handles on one directory). Entries carry `dest` (original recipient), `transport_label`, and hex-encoded `frames` in `state.json`.
- Outbox entries stay queued across restarts until cleared by a valid `Ack` or marked `expired`. Each `OutboxEntry` stores its own `max_attempts` policy (set at creation) so other handles with different `max_attempts` cannot prematurely expire or extend its retries. A valid clearing `Ack` MUST be non-broadcast, addressed to this node, carry `status == 0`, and be signed by `entry.dest` (the original message recipient). ACKs from unrelated keys, broadcast ACKs, nonzero-status ACKs, and unknown message IDs are rejected (`InvalidAck` / `UnknownAck`) without mutating replay state or inbox.
- Duplicate retransmissions of accepted direct `FLAG_ACK_REQUESTED` messages (`IngestOutcome::Duplicate` from `ingest_inbound`) trigger a rate-bounded re-ACK in `telegnosis listen` (`send_reack`, 500ms per-`(to, msg_id)` cooldown) without a second inbox entry, and never end `listen --once`. Outbound ACKs are limited by an in-memory token bucket (`transmission.ack_rate_per_minute` default 90 ACKs/min, `Node.ack_burst` default 8; `transmission.ack_rate_per_minute: 0` disables automatic ACKs (note `ack_burst` alone is clamped to >=1 when rate > 0)); `send_ack`/`send_reack` return `Ok(true)` if sent and `Ok(false)` if suppressed. `seq` values are allocated in 64-wide transactionally reserved blocks so ACKs do not cause a full `state.json` rewrite/fsync per ACK, while staying unique and monotonic across handles and restarts (unused block tail seqs are skipped on restart). `send_ack`/`send_reack` allocate `seq` via block reservations (persisted only when reserving a new 64-block).
- `retry_outbox` claims at most 4 entries and 64 frames per call, stamping each with `claim_token` + `claim_until_ms` (30s lease, sized above the bounded Phase 2 send budget) while keeping `next_retry_ms` unchanged (due filter checks `claim_token` and `claim_until_ms` directly). Phase 2 sends outside lock and circuit-breaks after 3 consecutive first-frame transport failures, stops starting subsequent entries once >=500ms of batch time has elapsed, and stops starting frames of an entry once 5s total batch send budget has elapsed (checked between frames; `send_frames` never starts a frame past that deadline). Phase 3 updates `attempts`/`next_retry_ms` only for processed entries whose `claim_token` still matches our lease and releases unprocessed claimed entries with deferred `next_retry_ms` (no `attempts` increment).
- backoff = base_backoff_ms × 2^min(attempts, 8), capped at 2^8. 4 attempts by default (1 initial + 3 retries, configurable in CLI JSON via `transmission.max_attempts` in `1..=1000`); entries reaching `max_attempts` are marked `expired` and kept in `outbox` rather than silently dropped (expired entries are reclaimed before `OutboxFull` when adding new entries).
- `send_payload` validates rate limit, frame budget, and outbox capacity and reserves its own slot BEFORE sending its initial frames (so `RateLimited`/`OutboxFull` never emit retry frames and new initial frames are never delayed behind an old backlog); after its own initial frames succeed it runs one best-effort small post-send retry batch of older due entries. Retries also run on a ~500ms timer checked at the top of every `telegnosis listen` loop pass (when `allow_send = true`), so inbound packet floods cannot starve retries. Retransmissions resend the original signed frames; outer fragment dedup and inner replay guards make duplicate delivery idempotent at the application inbox.
- Replay guard persists domain-separated scoped keys (`scoped_msg_key(sender, msg_id)`) in `state.json` (`replay_version: 2`); loaded scoped keys survive restart. Pre-upgrade files without `replay_version: 2` (`replay_version` absent) hold legacy raw msg_ids: on load `Node` migrates them to scoped keys using the sender recovered from persisted inbox envelopes; legacy raw IDs no longer present in the bounded inbox are omitted because their sender cannot be recovered. Public `ReplayGuard` is a generic 16-byte key set (`validate_received` passes `scoped_msg_key` keys; manual `check`/`contains` calls interoperating with it must also pass `scoped_msg_key`).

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
