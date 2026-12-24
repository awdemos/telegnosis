# Threat Model & Security Limitations

Telegnosis Link is **experimental**. It is a communication software project, not an
ISR, not a strategic warning system, and not an agent-to-agent trust boundary.

## What it protects against

- Tampering with any message in transit (Ed25519 signature over header || payload).
- Accidental/duplicate delivery (replay guard, persisted across restarts).
- Oversized or malicious frames (bounded header/payload/envelope sizes, strict decode-before-process).
- Malformed payloads (all parsers return typed errors, never panic).
- Bit-level corruption (CRC-32/IEEE over `header || payload || signature`; note Ed25519 signature covers `header || payload`).
- Replays across restart (persisted seen-IDs).
- Sender-scoped message-ID replay within the persisted 8,192-entry bounded replay window. Old or previously rotated-out identity keys are NOT revoked and remain accepted if still presented, so operators must filter keys externally if rotation revocation is required.

## What it does NOT protect against

- Weak or compromised endpoints. A sender with a secret key can forge messages. There is no defense against a holder of a stolen identity.
- Traffic analysis. Message lengths, timing and endpoints are visible. No anonymity, no cover traffic.
- Semantic authenticity. A signed message only proves "this identity sent it", not "this identity believes this content". Telegnosis Link explicitly makes no claim that a received seed encodes a shared trained model or a shared understanding.
- Physical links. The protocol assumes a transport with bounded loss, and partial reassembly is per-`Node`-instance memory (deliver fragments of one message to a single `Node` instance). Satellite/lossy links may deliver arbitrarily late or out of order; the node treats late-arriving but still-unexpired frames as valid (delay-tolerant within expiry) and replay-protected; frames at or past `expires_ms` or with remaining validity above `max_accepted_ttl_ms` (default 24h) are rejected.
- Bodies in space. The system assumes both ends run this protocol. No interoperability with other protocols or systems is claimed.

## Out of scope

- Deniability of origin. Messages are signed with the sender's real key; there is no signer deniability.
- Built-in confidentiality by default. Signed envelope is readable by anyone who can observe it. Protocol-crate optional encryption (`encrypt_with_identity` / `decrypt_envelope_payload`, X25519 + HKDF + ChaCha20-Poly1305) is available to library callers only: current `Node` ingest and the CLI `send-text`/`listen` paths are plaintext-only and reject `FLAG_ENCRYPTED` envelopes. Default wire traffic is plaintext-plus-signature.
- Forward secrecy, session resumption, distributed consensus across peers.

## Cryptographic posture

- Ed25519 identities and signatures (ed25519-dalek, audited).
- X25519 ephemeral/static, HKDF-SHA256, ChaCha20-Poly1305 (x25519-dalek, chacha20poly1305, hkdf, sha2 — maintained crates).
- CRC-32/IEEE (crc32fast) for link-level integrity.
- FNV-1a 64-bit for reproducible digests — NOT a cryptographic hash; do not use for security.
- No hand-written cryptographic primitives. All non-trivial cryptography is in maintained libraries.
- Supply-chain audit posture (`.cargo/audit.toml`): `curve25519-dalek` 4.1.3 advisory RUSTSEC-2026-0620 (AVX-512 IFMA backend bug) is explicitly ignored because it requires nightly Rust compiled with AVX-512 IFMA/AVX-512VL on AVX-512 hardware; our stable-Rust default backend builds are unaffected and X25519 x-only operations are not impacted. Re-check when `ed25519-dalek`/`x25519-dalek` adopt curve25519-dalek 5.

## Secret handling

- `identity.secret`: written mode 0600 and installed atomically without clobbering an existing key; `state.json` is written mode 0600 and contains plaintext message copies (inbox and outbox). Private keys are never logged, never transmitted, never passed to the AI.
- `identity.public`: intended to be shared publicly.
- The AI adapter never holds any secret. Autonomous AI-originated transmission is disabled by default.
- Lost secret = unrecoverable identity. The system does not provide a recovery mechanism.
- Identity rotation is manual: on a used node with non-empty `state.json` or non-empty `identity.public`, deleting only `identity.secret` and running `keys-generate`/`init` fails with `StateAlreadyExists` by design (never wipes inbox/outbox/replay). To rotate, move or delete `identity.secret`, `identity.public`, and `state.json` aside (or use a fresh `--dir`), then run `init`. A fresh empty state self-heals automatically. Note this does not revoke the old key on remote peers.

## Rate limiting and duty cycling

- Default: send disabled.
- Configured rate limits and max_frame_size are passed by the CLI to the node and enforced before sending (rate-limit timestamps are persisted across restarts).
- The node's outbox is bounded (256 active entries and 8 MiB total frame bytes) and persisted (slots reserved atomically under lock before sending). `state.json` and `identity.secret` are written mode 0600 and created state dirs mode 0700; state/key reads are bounded and reject non-regular files; loaded vectors are normalized to caps. Under exclusive `node.lock`, transactions sweep orphaned `.state.json.*.tmp` files left by killed writers; temp creation retries unique names on collision and only unlinks files it created.
- duty_cycle_pct is recorded but not enforced by the protocol layer — see docs/operator-guide.md.

## Reporting issues

No public-reporting channel is configured. Open an issue in the project's git repository or contact the operator directly.
