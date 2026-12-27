# Telegnosis Link

<!-- product-intro-video -->
<a href="https://github.com/awdemos/telegnosis/releases/download/intro-video/awdemos-telegnosis-intro.mp4?v=3"><img src="https://github.com/awdemos/telegnosis/releases/download/intro-video/awdemos-telegnosis-preview.gif?v=3" alt="Telegnosis Link intro video preview (click for full video with sound)" width="100%"></a>

<p align="center"><a href="https://github.com/awdemos/telegnosis/releases/download/intro-video/awdemos-telegnosis-intro.mp4?v=3">Watch or download the intro video with sound (MP4)</a> | <a href="https://github.com/awdemos/telegnosis/releases/download/intro-video/awdemos-telegnosis-poster.jpg?v=3">Poster image</a></p>
<!-- /product-intro-video -->


Telegnosis Link is an offline-first, delay-tolerant data link for exchanging small signed messages and Fractal Neural Synthesis (FNS) model seeds over satellite terminals, radio, and serial modems. It moves signed, optionally encrypted frames across high-latency and lossy paths using UDP or serial interfaces; the connected equipment handles physical modulation and transmission. It does not do modulation, and it does not bypass licensing or interference rules.

Two names appear in this project. **Telegnosis Protocol** is the wire format, described in [docs/protocol.md](docs/protocol.md). **Telegnosis Link** is this workspace and the `telegnosis` command it builds.

One application is the search for extraterrestrial life: Telegnosis Link can package compact messages and model seeds for interstellar transmission, or exchange them with remote AI systems where light-time delays rule out interactive protocols.

## Prerequisites

- A Rust toolchain with `cargo` (the workspace uses resolver 2 and edition features from recent stable releases).
- No system libraries for the default build. The optional `serial` feature pulls in the `serialport` crate and is off by default.

There are no prebuilt binaries; build from source. A debug build lands at `./target/debug/telegnosis`, a release build at `./target/release/telegnosis`.

## Core concept

An FNS hidden-layer seed is exactly three `f64` values serialized canonically as exactly 24 bytes:

```
cx: f64     (offset 0)
cy: f64     (offset 8)
level: f64  (offset 16), level in [0.001, 16.0]
```

From this seed, hidden weights are regenerated on demand using complex quadratic boundary dynamics: `z(n+1) = z(n)^2 + c`. Sampling geometries:

- Cartesian grid
- Rule-of-thirds aperture
- Golden-angle Vogel spiral
- Harmonic tripod with 120-degree rotational sampling

Weights are NOT persisted. An INT8 (8-bit integer) quantized readout may be transmitted separately when required. **A 24-byte seed alone does not necessarily encode a complete trained model, readout, vocabulary, or shared semantic understanding.** See [docs/interstellar-limitations.md](docs/interstellar-limitations.md).

## Workspace layout

All six crates below are workspace members.

```
telegnosis-core:      FNS seeds, samplers, deterministic synthesis, INT8 quantization
telegnosis-protocol:  versioned binary wire protocol, framing, fragmentation, Ed25519 signatures, optional X25519/ChaCha20-Poly1305 encryption, replay guard
telegnosis-transport: async transport trait + loopback, lossy-link simulation, UDP, serial adapters (real serial behind `serial` feature)
telegnosis-node:      persistent identity and state, peers, inbox, bounded outbox retries, persisted replay guard, receive authz, rate limiting, MTU fragmentation/reassembly
telegnosis-ai:        adapter interface for local AI processes (stdio, JSON lines; disabled by default)
telegnosis-cli:       `telegnosis` command-line application
```

## Quickstart

From the repository root:

```
cargo build --workspace
./target/debug/telegnosis self-test
./target/debug/telegnosis simulate-demo
```

Put `target/debug` on `PATH` to run `telegnosis ...` directly, or use `cargo run -p telegnosis-cli -- ...`.

## First-time setup

1. Copy an example config from the repository root into the directory you want to work in, for example `cp examples/loopback.json ./telegnosis-link.config.json`. The config and the identity `dir` it names are resolved relative to your working directory. Config resolution order: `--config <path>`, then `TELEGNOSIS_LINK_CONFIG`, then `./telegnosis-link.config.json`, then `$XDG_CONFIG_HOME/telegnosis-link/config.json` (or `~/.config/telegnosis-link/config.json`).
2. `telegnosis init`: generates an Ed25519 identity under the configured `dir` (`identity.secret` mode 0600). Refuses to overwrite an existing identity.
3. `telegnosis config-validate`: checks the configuration.
4. `telegnosis seed-generate`: produces a random seed.
5. `telegnosis seed inspect <seed>`: prints coordinates, 24-byte hex, and compact string.
6. `telegnosis seed synthesize <seed>`: synthesizes weights for a sampler and prints max weight, quantized byte count, and FNV-1a (a non-cryptographic hash) digest.

The `seed inspect` and `seed synthesize` subcommands also exist as the hyphenated aliases `seed-inspect` and `seed-synthesize`.

## Transmission safety

- **Default: receive-only.** Transmission requires `transmission.allow_send = true` in the config file and an explicit `send-text` or `send-seed` command.
- CLI sends enforce `transmission.rate_limit_per_minute` (sliding 60-second window, persisted across restarts). Frames larger than `transmission.max_frame_size` or the transport MTU (maximum transmission unit, the largest packet a link carries in one piece) are fragmented, up to 64 fragments per message.
- Unacknowledged direct messages (and failed sends) are tracked in a bounded persistent outbox (256 active entries and 8 MiB total frames, slots reserved before sending, exponential backoff, 4 attempts by default before being marked `expired`) and retransmitted until an ACK (acknowledgement) arrives. Outbox retries run on subsequent sends and on a timer during `listen` when `allow_send = true` (checked every loop pass so floods cannot starve retries). Listeners with `allow_send = true` send ACKs for direct, non-broadcast messages that set `FLAG_ACK_REQUESTED`; only non-broadcast ACKs with `status = 0` signed by the original recipient clear an outbox entry.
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

See [docs/operator-guide.md](docs/operator-guide.md) for more detail.

## Wire protocol

See [docs/protocol.md](docs/protocol.md) for the full specification. In short: version 1, canonical binary with no JSON on the wire, a fixed header plus payload plus Ed25519 signature plus CRC-32/IEEE (a checksum) trailer per envelope. `SeedAnnouncement` (0x06) carries 24 bytes of seed plus sampler and count fields; `Readout` (0x07) adds INT8 weights.

- Fragmentation splits a signed envelope across up to 64 outer envelopes so each fits `min(transport MTU, max_frame_size)`. Reassembly is namespaced by sender and session, deduplicates by fragment index, and enforces per-group and global buffer caps.
- Replay protection uses a bounded insertion-order guard seeded from persisted seen-IDs, so it survives restarts and never evicts by wall-clock timestamps. The reserved header byte must be 0, signatures cover raw received header bytes, `expires_ms` must be strictly greater than `now`, and node ingest enforces a maximum remaining expiry horizon (`max_accepted_ttl_ms`, default 24h).
- Optional encryption (`encrypt_with_identity` / `decrypt_envelope_payload`) binds AEAD (authenticated encryption with associated data) AAD (associated data) to the signed envelope header (`FLAG_ENCRYPTED` 0x08), preventing ciphertext transplantation or re-attribution.

## Hardware adapters

| Adapter  | Status |
|----------|--------|
| Loopback | Working, tested (in-process pair only) |
| Lossy simulator | Working, tested (configurable latency/jitter/loss/dup/corrupt/reorder; in-process pair only) |
| UDP | Working, tested on 127.0.0.1 and two OS processes |
| Serial (radio/SDR, underwater acoustic, satellite) | Framing, partial-read buffering, and noise resync tested against FakeModem; real port support compiles under `--features serial`; **physical hardware NOT tested** |

SDR means software-defined radio. Real serial ports are enabled by `cargo build --release -p telegnosis-cli --features serial` (uses `serialport` without `libudev`, restores `O_NONBLOCK` with bounded write deadlines). Config validation requires `max_frame_size` in `256..=4096` and `mtu` in `256..=65507` so envelopes, ACKs (203 bytes), and fragmentation always fit. See [docs/hardware.md](docs/hardware.md).

## Scope and limitations

- Interstellar or extraterrestrial exchange is an application scenario for a delay-tolerant data link, not a demonstrated result.
- A 24-byte seed encodes three coordinates of an FNS sampler, not a complete trained model, vocabulary, or shared understanding.
- A valid signature proves possession of the signing key, not the sender's intent or sincerity.
- Software paths (loopback, lossy simulation, UDP on localhost, fake serial) are covered by tests. Physical radios, modems, and satellite terminals have not been tested with this software.
- [docs/interstellar-limitations.md](docs/interstellar-limitations.md) documents link-budget overhead, timing, and model-encoding limits. See also [docs/threat-model.md](docs/threat-model.md).

## Testing

```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
cargo build --workspace --release
```

Run `cargo test --workspace` for current results. Coverage by crate:

- `telegnosis-core`: seed layout, compact and exact strings, samplers, determinism, golden digest, extreme count bounds.
- `telegnosis-protocol`: codec, crypto, fragmentation bounds and reassembly round trips, adversarial inputs.
- `telegnosis-transport`: serial stall and resync behavior, trickle and multi-pause delivery, cancellation-safe partial buffering, UDP families and broadcast, lossy bounds and peer drop.
- `telegnosis-node`: ACK recipient binding, outbox TTL eviction and clear, inbound write budget, peer and state size guards, bounded locks and `O_NOFOLLOW`, multi-handle atomicity.
- `telegnosis-ai`: nonblocking pipes and process-group cleanup, timeout grace, cancel flag reaping, `Unavailable` mapping.
- `telegnosis-cli`: cancellable `--once` and non-`--once` AI on SIGINT with child reaping, strict multi-transport default errors, loopback labels.

## License

See `LICENSE` for the full terms.
