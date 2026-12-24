# Telegnosis Link

Experimental, offline-first, delay-tolerant data link for exchanging compact
messages and Fractal Neural Synthesis (FNS) model seeds over satellite terminals,
radio, and serial links. It moves signed, optionally encrypted frames across
high-latency and lossy paths using UDP or serial modem interfaces, while the
connected equipment handles physical modulation and transmission.

One application is the search for extraterrestrial life: Telegnosis Link can
package compact messages and model seeds for interstellar transmission, or
exchange them with remote AI systems where light-time delays rule out
interactive protocols.

## Core concept

An FNS hidden-layer seed is exactly three `f64` values serialized canonically as
exactly 24 bytes:

```
cx: f64   (offset 0)
cy: f64   (offset 8)
level: f64   (offset 16)   — level ∈ [0.001, 16.0]
```

From this seed, hidden weights are regenerated on demand using complex quadratic
boundary dynamics: `z(n+1) = z(n)^2 + c`. Sampling geometries:

- Cartesian grid
- Rule-of-thirds aperture
- Golden-angle Vogel spiral
- Harmonic tripod with 120-degree rotational sampling

Weights are NOT persisted. An INT8 quantized readout may be transmitted
separately when required. **A 24-byte seed alone does not necessarily encode a
complete trained model, readout, vocabulary, or shared semantic understanding.**
See `docs/interstellar-limitations.md`.

## Workspace layout

Telegnosis Protocol is the wire protocol (`docs/protocol.md`). Telegnosis Link is the operator product (this workspace). All six crates below are workspace members.

```
telegnosis-core:      FNS seeds, samplers, deterministic synthesis, INT8 quantization
telegnosis-protocol:  versioned binary wire protocol, framing, fragmentation, Ed25519 signatures, optional X25519/ChaCha20-Poly1305 encryption, replay guard
telegnosis-transport: async transport trait + loopback, lossy-link simulation, UDP, serial adapters (real serial behind `serial` feature)
telegnosis-node:      persistent identity and state, peers, inbox, bounded outbox retries, persisted replay guard, receive authz, rate limiting, MTU fragmentation/reassembly
telegnosis-ai:        adapter interface for local AI processes (stdio, JSON lines; disabled by default)
telegnosis-cli:       `telegnosis` command-line application
```

## Quickstart

From the repository root (produces `./target/debug/telegnosis`):

```
cargo build --workspace
./target/debug/telegnosis self-test
./target/debug/telegnosis simulate-demo
```

Put `target/debug` on `PATH` to run `telegnosis ...` directly, or use `cargo run -p telegnosis-cli -- ...`.

## First-time setup

1. Copy an example config (e.g. `cp examples/loopback.json telegnosis-link.config.json` in an empty working directory). Config resolution order: `--config <path>`, then `TELEGNOSIS_LINK_CONFIG`, then `./telegnosis-link.config.json`, then `$XDG_CONFIG_HOME/telegnosis-link/config.json` (or `~/.config/telegnosis-link/config.json`).
2. `telegnosis init`: generates an Ed25519 identity under the configured `dir` (`identity.secret` mode 0600). Refuses to overwrite an existing identity.
3. `telegnosis config-validate`: checks the configuration.
4. `telegnosis seed-generate`: produces a random seed.
5. `telegnosis seed inspect <seed>` (or `seed-inspect`): prints coordinates, 24-byte hex, and compact string.
6. `telegnosis seed synthesize <seed>` (or `seed-synthesize`): synthesizes weights for a sampler and prints max weight, quantized byte count, and FNV-1a digest.

## Transmission safety

- **Default: receive-only.** Transmission requires `transmission.allow_send = true` in the config file and an explicit `send-text` or `send-seed` command.
- CLI sends enforce `transmission.rate_limit_per_minute` (sliding 60-second window, persisted across restarts). Frames larger than `transmission.max_frame_size` or the transport MTU are fragmented (up to 64 fragments per message).
- Unacknowledged direct messages (and failed sends) are tracked in a bounded persistent outbox (256 active entries and 8 MiB total frames, slots reserved before sending, exponential backoff, 4 attempts by default before being marked `expired`) and retransmitted until an ACK arrives. Outbox retries run on subsequent sends and on a timer during `listen` when `allow_send = true` (checked every loop pass so floods cannot starve retries). Listeners with `allow_send = true` send ACKs for direct, non-broadcast messages that set `FLAG_ACK_REQUESTED`; only non-broadcast ACKs with `status = 0` signed by the original recipient clear an outbox entry.
- Operators are responsible for radio licensing, frequency authorization, satellite-provider rules, power limits, and applicable underwater-acoustic restrictions. Telegnosis Link implements no jamming, no interference, and no restriction bypass.
- AI adapters never hold identity keys and only emit drafts. AI-originated autonomous transmission is not implemented by the protocol layer.

## Two-terminal demo (UDP data link)

`loopback` and `lossy` are in-process simulators and do not connect two separate OS processes. Use `udp` (loopback IP addresses here, or a satellite terminal's UDP interface in a deployment):

```
cp examples/udp-node-a.json .
cp examples/udp-node-b.json .
telegnosis --config udp-node-a.json init
telegnosis --config udp-node-b.json init
```

Read node A's 64-character public key from `udp-node-a/identity.public` (or the `init` output). Then:

Terminal A:
```
telegnosis --config udp-node-a.json listen --transport udp --once
```

Terminal B (using A's public key from `udp-node-a/identity.public`):
```
telegnosis --config udp-node-b.json send-text --to <NODE_A_PUBLIC_KEY> --transport udp "hello Telegnosis Link"
```

A prints the received message and persists it. Inspect stored traffic on either node with `telegnosis --config udp-node-a.json messages list`, `telegnosis --config udp-node-a.json messages show <msg_id>`, and `telegnosis --config udp-node-a.json peers list`. These examples enable `allow_send: true` for localhost testing only.

See `docs/operator-guide.md` for more detail.

## Wire protocol

See `docs/protocol.md`. TL;DR:

- Version 1, canonical binary (no JSON on the wire)
- 118-byte header + payload (≤ 4096 bytes) + Ed25519 signature (64 bytes) + CRC-32/IEEE (4 bytes): 186 bytes of overhead per envelope
- A `SeedAnnouncement` message (0x06) carries 24 bytes of seed + sampler u8 + count u32 (+ 1 reserved byte)
- A `Readout` message (0x07) carries 24 bytes of seed + sampler u8 + count u32 + INT8 weights
- Fragmentation splits the signed envelope across up to `MAX_FRAGMENTS = 64` outer envelopes so each fits `min(transport MTU, max_frame_size)`. Reassembly is namespaced by sender and session, deduplicates by fragment index, and enforces the 8192-byte buffer cap per group on insertion plus a global group-memory cap.
- Replay protection: bounded insertion-order guard (8,192 IDs) seeded from persisted seen-IDs, so replay protection survives restarts and never evicts by wall-clock timestamps. The reserved header byte must be 0, signatures cover raw received header bytes, `expires_ms` must be strictly greater than `now`, and node ingest enforces a maximum remaining expiry horizon (`max_accepted_ttl_ms`, default 24h).
- Optional encryption (`encrypt_with_identity` / `decrypt_envelope_payload`) binds AEAD AAD to the signed envelope header (`FLAG_ENCRYPTED` 0x08), preventing ciphertext transplantation or re-attribution.

## Hardware adapters

| Adapter  | Status |
|----------|--------|
| Loopback | Working, tested (in-process pair only) |
| Lossy simulator | Working, tested (configurable latency/jitter/loss/dup/corrupt/reorder; in-process pair only) |
| UDP | Working, tested on 127.0.0.1 and two OS processes |
| Serial (radio/SDR, underwater acoustic, satellite) | Framing, partial-read buffering, and noise resync tested against FakeModem; real port support compiles under `--features serial`; **physical hardware NOT tested** |

Real serial ports are enabled by `cargo build --release -p telegnosis-cli --features serial` (uses `serialport` without `libudev`, restores `O_NONBLOCK` with bounded write deadlines). Config validation requires `max_frame_size` in `256..=4096` and `mtu` in `256..=65507` so envelopes, ACKs (203B), and fragmentation always fit. See `docs/hardware.md`.

## Scope and limitations

- Interstellar or extraterrestrial exchange is an application scenario for a delay-tolerant data link, not a demonstrated result.
- A 24-byte seed encodes three coordinates of an FNS sampler, not a complete trained model, vocabulary, or shared understanding.
- A valid signature proves possession of the signing key, not the sender's intent or sincerity.
- Software paths (loopback, lossy simulation, UDP on localhost, fake serial) are covered by tests. Physical radios, modems, and satellite terminals have not been tested with this software.
- `docs/interstellar-limitations.md` documents link-budget overhead, timing, and model-encoding limits.

## Testing

```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
cargo build --workspace --release
```

Test coverage (164 passing tests on default features, 167 with `--all-features`, plus 1 `#[ignore]` crash-isolation helper; all passing):

- Core / FNS (`telegnosis-core`): 12 tests (seed layout, compact string, samplers, determinism, golden digest, extreme count overflow bounds)
- Protocol (`telegnosis-protocol`): 36 tests (prior tests plus decrypted payload schema enforcement, `KNOWN_FLAGS_MASK` unknown-flag rejection, global-cap multi-group owner eviction, `add_fragment_with_meta` sibling metadata, canonical `-0.0` seed normalization and fallible seed/readout builder validation, beacon payload version schema, expiry saturation rejection)
- Transport (`telegnosis-transport`): 19 default tests, 21 with `--all-features` (including plausible under-MTU bogus serial length prefix resync and loopback configured-MTU reporting)
- Node (`telegnosis-node`): 59 integration tests (prior tests plus existing 0-byte `state.json` fail-closed on open-handle transactions, bounded ring-buffer state visitors and validated inbox load filtering, sibling outer fragment metadata and outer/inner `dest` consistency, transport-label-stuck outbox entries expiring by wire TTL with `clear_outbox` recovery, inbound persistence token budget with duplicate exemption, bounded 10s `Node::create` lock wait, `O_NOFOLLOW` secret open and lone `identity.public` self-heal guard)
- AI adapters (`telegnosis-ai`): 11 tests (thread-free nonblocking Unix adapter, `setsid` escapee bounds, non-zero child exit mapped to `AiError::Unavailable` on empty/partial stdout)
- CLI (`telegnosis-cli`): 27 default tests (28 with `--all-features` incl. serial hangup exit status; prior tests plus strict `pubkey` config error handling, non-blocking single-flight background AI keeping ACKs and SIGINT responsive, `outbox clear` and no-config read-only `--dir` commands, exact-roundtrip `seed generate` string, strict `pubkey` config)

## License

See `LICENSE` (MIT + NO CLAUDE + NO OPENAI License, MITNCOAI-1.0).
