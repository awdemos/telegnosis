# Threat Model & Security Limitations

Telegnosis Link is **experimental**. It is a communication software project, not an
ISR, not a strategic warning system, and not an agent-to-agent trust boundary.

## What it protects against

- Tampering with any message in transit (Ed25519 signature over header || payload).
- Accidental/duplicate delivery (replay guard, persisted across restarts).
- Oversized or malicious frames (bounded header/payload/envelope sizes, strict decode-before-process).
- Malformed payloads (all parsers return typed errors, never panic).
- Bit-level corruption (CRC-32/IEEE over the signed portion).
- Replays across restart (persisted seen-IDs).
- Replay of an old identity (identity.secret is operator-managed; no recovery mechanism — see below).

## What it does NOT protect against

- Weak or compromised endpoints. A sender with a secret key can forge messages. There is no defense against a holder of a stolen identity.
- Traffic analysis. Message lengths, timing and endpoints are visible. No anonymity, no cover traffic.
- Semantic authenticity. A signed message only proves "this identity sent it", not "this identity believes this content". Telegnosis Link explicitly makes no claim that a received seed encodes a shared trained model or a shared understanding.
- Physical links. The protocol assumes a transport with bounded loss, and partial reassembly is per-`Node`-instance memory (deliver fragments of one message to a single `Node` instance). Satellite/lossy links may deliver arbitrarily late or out of order; the node treats late-arriving frames as valid (delay-tolerant) but replay-protected.
- Bodies in space. The system assumes both ends run this protocol. No interoperability with other protocols or systems is claimed.

## Out of scope

- Deniability of origin. Messages are signed with the sender's real key; there is no signer deniability.
- Built-in confidentiality by default. Signed envelope is readable by anyone who can observe it. Use optional encryption (X25519 + HKDF + ChaCha20-Poly1305) for additional confidentiality; the default is plaintext-plus-signature.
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
- Identity rotation requires deleting the secret and regenerating. This is a manual, operator-run action.

## Rate limiting and duty cycling

- Default: send disabled.
- Configured rate limits and max_frame_size are passed by the CLI to the node and enforced before sending (rate-limit timestamps are persisted across restarts).
- The node's outbox is bounded (256 active entries and 8 MiB total frame bytes) and persisted (slots reserved atomically under lock before sending). `state.json` and `identity.secret` are written mode 0600 and created state dirs mode 0700; state/key reads are bounded and reject non-regular files; loaded vectors are normalized to caps. Under exclusive `node.lock`, transactions sweep orphaned `.state.json.*.tmp` files left by killed writers; temp creation retries unique names on collision and only unlinks files it created.
- duty_cycle_pct is recorded but not enforced by the protocol layer — see docs/operator-guide.md.

## Reporting issues

No public-reporting channel is configured. Open an issue in the project's git repository or contact the operator directly.
