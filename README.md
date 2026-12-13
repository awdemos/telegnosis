# Telegnosis Link

Experimental, offline-first, delay-tolerant communication system for exchanging
compact messages and Fractal Neural Synthesis (FNS) model seeds between local
and remote AI systems, including hypothetical AI entities across interstellar
distances.

Telegnosis Link is communication software. It transports data. The connected
equipment handles physical modulation and transmission. It is NOT a claim that
extraterrestrial AI exists or that successful alien contact has been demonstrated.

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

Telegnosis Protocol — the wire protocol (`docs/protocol.md`). Telegnosis Link — the operator product (this workspace). The two share a name by design.

```
telegnosis-core       — FNS seeds, samplers, deterministic synthesis, INT8 quantization (no_std-compatible in principle)
telegnosis-protocol   — versioned wire protocol, canonical binary serialization, framing, fragmentation, signatures, optional encryption, replay protection
telegnosis-transport  — async transport trait + loopback, lossy-link simulation, UDP, serial adapters
telegnosis-node       — persistent queues, sessions, peer state, retries, expiration, receive/send orchestration
telegnosis-ai         — adapter interface for local AI processes (stdio, JSON lines)
telegnosis-cli        — operator-facing command-line application
```

> **Repository status (2026-12):** `telegnosis-node` and `telegnosis-cli` are
> described above but not committed to this repository yet — the workspace
> builds and tests the four crates that are present. The node-crate behaviors
> (replay persistence, 0600 identity files, receive authz, rate limiting) are
> design goals until that crate lands; do not treat them as shipped.

## Quickstart

```
cargo build --workspace
telegnosis init
telegnosis config-validate
telegnosis self-test
telegnosis simulate-demo
```

(`cargo run -p telegnosis-cli -- ...` if the binary is not on PATH.)

## First-time setup

1. Copy an example config (e.g. `examples/loopback.json`) to `telegnosis-link.config.json` (or edit the path in your working directory).
2. `telegnosis init` — generates an Ed25519 identity under the configured `dir` (mode 0600).
3. `telegnosis config-validate` — checks the configuration.
4. `telegnosis seed-generate` — produces a random seed.
5. `telegnosis seed inspect <seed>` — prints coordinates, hex, and sampler.
6. `telegnosis seed synthesize <seed>` — prints weights and digest for a sampler.

## Transmission safety

- **Default: receive-only.** Transmission requires `transmission.allow_send = true` in the config file.
- CLI sends are rate-limited via `transmission.rate_limit_per_minute` (and recorded via the config's `rate_limit_per_minute` / `max_frame_size`).
- Operators are responsible for radio licensing, frequency authorization, satellite-provider rules, power limits, and applicable underwater-acoustic restrictions. Telegnosis Link implements no jamming, no interference, and no restriction bypass.
- Autonomous AI-originated transmission is disabled by default. It requires `ai.allow_transmission = true` AND an explicit operator action.

## Two-terminal demo

Terminal A: `telegnosis listen --transport loopback`
Terminal B: `telegnosis send-text --to <peer> --transport loopback "hello Telegnosis Link"`

See `docs/operator-guide.md` for the full walkthrough.

## Wire protocol

See `docs/protocol.md`. TL;DR:

- Version 1, canonical binary (no JSON on the wire)
- 96-byte header + payload (≤ 4096 bytes) + Ed25519 signature (64 bytes) + CRC-32/IEEE
- A `seed` message (0x06) carries 24 bytes of seed + sampler u8 + count u32
- A `readout` message (0x07) additionally carries INT8 weights
- Fragmentation: `MAX_FRAGMENTS = 64`, bounded reassembly buffer (4096 bytes)
- Replay protection (in-memory + persisted seen-IDs), replay across restarts

## Hardware adapters

| Adapter  | Status |
|----------|--------|
| Loopback | Working, tested |
| Lossy simulator | Working, tested (configurable latency/jitter/loss/dup/corrupt/reorder) |
| UDP | Working, tested on 127.0.0.1 |
| Serial (radio/SDR, underwater acoustic, satellite) | Working against FakeModem; **real hardware NOT tested** |

Real serial adapters are behind the `serial` feature and are NOT yet shipped as a default. See `docs/hardware.md`.

## What is NOT claimed

- That Telegnosis Link demonstrates successful interstellar contact. It does not.
- That a 24-byte seed encodes a complete trained model. It does not.
- That a received message proves intent or sincerity. It proves authenticity of the signer.
- That hardware was tested. It was not. Loopback, lossy, UDP and fake-serial are the tested paths.
- That performance numbers in the original article are accurate. They are not verified in this project.

## Testing

```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo build --workspace --release
```

Test coverage (45 tests):

- FNS: 11 golden-vector tests (serialization, samplers, digests, golden seed)
- Protocol: 14 tests (round trips, CRC, signatures, fragmentation, signatures, replay protection, malformed inputs)
- Transport: 9 tests (loopback, lossy profile, UDP, serial framing)
- Node: 4 tests (queues, persistence, restart survival, rate limits)
- AI adapters: 3 tests (disabled, stdio protocol, ai-disabled behavior)
- CLI: self-test command + integration test (`cargo test -p telegnosis-cli`)

## License

MIT. No other license.
