# Operator Guide

## Safety model

- Transmission is **disabled by default**. `telegnosis send-text` / `send-seed` refuse unless `transmission.allow_send = true` is set in the config file — and the operator runs the explicit send command.
- Default behavior is receive-only (`telegnosis listen`).
- Durability: inbox/outbox/peer state survive restart under the configured state directory.
- Rate limiting is enforced in the CLI (`rate_limit_per_minute`). Duty cycling is recorded but not enforced by the protocol layer.

## First-time setup

Run from the repository root (puts the built `telegnosis` binary on PATH and copies a config):

```
cargo build --workspace
export PATH="$PWD/target/debug:$PATH"
cp examples/loopback.json telegnosis-link.config.json
telegnosis init
telegnosis config-validate
telegnosis seed-generate
telegnosis seed inspect <seed>
telegnosis self-test
telegnosis simulate-demo
```

`telegnosis init` creates a fresh Ed25519 identity under the state directory (mode 0600). `telegnosis config-validate` parses and checks the config file (you may also pass a single positional path, e.g. `telegnosis config-validate examples/lossy-sim.json`, but NOT both positional path and `--config` together; passing both is a clap error). All config structs (`Config`, `transmission`, each `transports.<name>`, and `ai`) reject unknown JSON keys (`deny_unknown_fields`) so typos like `loss_pet` or `allowSend` fail `config-validate` instead of silently applying defaults. `transmission.max_attempts` (1..=1000, default 4) overrides ARQ max attempts.

## Two-terminal demo

`loopback` and `lossy` create an in-process pair; two separate CLI processes cannot talk over `loopback`. Use `udp` for a real two-process link.

Copy `examples/udp-node-a.json` and `examples/udp-node-b.json` into an empty directory (they use `127.0.0.1:31000` and `127.0.0.1:31001` with separate state dirs `udp-node-a` and `udp-node-b`, and `allow_send: true` for local testing).

Run `init` on both configs, then read node A's public key from `udp-node-a/identity.public`.

Terminal A (receive over UDP):
```
telegnosis --config udp-node-a.json listen --transport udp --once
```

Terminal B (send over UDP):
```
telegnosis --config udp-node-b.json send-text --to <peer> --transport udp "hello Telegnosis Link"
```

`<peer>` is the recipient's 64-char hex public key, or a known peer's 16-char fingerprint once that peer has been learned from an inbound message (listed by `telegnosis peers list` or `peers-list`). On first contact with an unknown peer, use its full 64-char public key.

`telegnosis listen` without `--once` stays up until Ctrl-C and writes every accepted message to the persistent inbox. `--once` exits after the first complete reassembled message.

## Example configs

- `examples/loopback.json` — in-process testing (receive-only by default)
- `examples/lossy-sim.json` — noisy-link simulation. Exact `TransportCfg` JSON keys for `lossy`: `latency_ms` (u64 ms, default 0), `jitter_ms` (u64 ms, default 0), `loss_pct` (fraction `0.0..=1.0`, e.g. `0.2` = 20% loss, despite `_pct` suffix), `duplicate_pct` (fraction, default 0), `corrupt_pct` (fraction, default 0), `reorder_pct` (fraction, default 0), `seed` (optional u64 RNG seed), `mtu` (256..=65507). Unspecified impairment fields default to `0`. UDP keys: `local`, `peer`, `mtu`. Serial keys: `port`, `baud` (1..=4000000, default 9600), `mtu`, `max_partial_age_ms` (optional 1000..=300000, default 15000).
- Transport selection when `--transport` is omitted on `listen`, `send-text`, or `send-seed`: uses `"loopback"` if present in `transports`; otherwise the single configured transport if exactly one exists; otherwise built-in `"loopback"` ONLY when `transports` is empty (no config or empty transports map). If two or more transports are configured without a `"loopback"` key and `--transport` is omitted, the command errors and lists the available transport names instead of silently falling back to loopback. Explicit `--transport loopback` always works (implicit in-process pair if not configured) and prints `loopback (in-process)`. When no config file exists at all (and no explicit `--config`/`TELEGNOSIS_LINK_CONFIG` is given), `listen`/`init`/`pubkey`/read-only commands fall back to the default receive-only config; with `--dir` an identity initialized via `telegnosis --dir n1 init` can immediately run `telegnosis --dir n1 listen` (in-process loopback default).
- `examples/udp-node-a.json` / `examples/udp-node-b.json` — two-node localhost UDP pair (`allow_send: true`, for local demos)
- `examples/serial-radio.example.json` — radio/SDR over serial (needs `--features serial`)
- `examples/serial-underwater.example.json` — underwater acoustic over serial (needs `--features serial`)
- `examples/satellite-udp.json` — satellite terminal over UDP (`allow_send: false` by default)

Serial-based configs intentionally default to `allow_send = false`.

## Two-node demo program

```
telegnosis simulate-demo
```

Runs two independent nodes (random identities, temp state directories) over loopback:

1. A signs and sends a text message to B
2. B validates, decrypts nothing (plaintext signed), records inbox
3. A sends an FNS seed announcement to B
4. B re-derives the seed and the digest and compares against A's digest
5. B sends an Acknowledgement back to A
6. Optional lossy-link report (expected to be unreliable on raw single frames)

Expected: demo PASS with identical digests. Exit code 0.

## Sending messages

All of these work with either `--config <path>` or a `telegnosis-link.config.json` in the working directory:

```
telegnosis send-text --to <peer> --transport <name> "message"
telegnosis send-seed --to <peer> --transport <name> <seed> [--sampler <name>] [--count <n>]
telegnosis messages list          (alias: messages-list)
telegnosis messages show <id>     (alias: messages-show)
telegnosis peers list             (alias: peers-list)
telegnosis seed generate          (alias: seed-generate)
telegnosis seed inspect <seed>    (alias: seed-inspect)
telegnosis seed synthesize <seed> (alias: seed-synthesize)

telegnosis outbox list            (alias: outbox-list)
telegnosis outbox clear
```

`<name>` in `--transport` is a key inside the config's `"transports"` object (for example `"udp"` in `udp-node-a.json` or `"satellite"` in `satellite-udp.json`).

## AI integration

Set `ai.program` to a single executable path (for a Python script use an executable `.py` file with a `#!/usr/bin/env python3` shebang and execute permission, a shell wrapper script, or set `ai.program` to the interpreter path such as `/usr/bin/python3` and `ai.args` to `["/path/to/script.py"]`; `ai.args` is NOT string-split so never put `"python3 script.py"` in `ai.program` alone). Set `ai.timeout_ms` (10..=120000 ms) to override the default 10000 ms per-call timeout.

The program must:

1. Accepts newline-delimited JSON inbound on stdin: one JSON object per message.
2. Responds with one JSON object on stdout describing the decision.

The AI **never** originates transmissions by itself. Only drafts/notices are printed for the operator; autonomous AI transmission is not implemented by the protocol or CLI. `ai.allow_transmission` is accepted in config (default false) for forward compatibility but does not enable AI sends.

During long-running `telegnosis listen` (without `--once`), AI calls run on a single background worker at a time so a slow adapter never delays receiving, ACKs, outbox retries, or Ctrl-C shutdown. Messages that arrive while an AI call is still running are still received, stored, and ACKed normally, but skip AI draft analysis. With `--once` and AI enabled, the listener runs the AI adapter once on the first delivered message before exiting (also interruptible by Ctrl-C: SIGINT cancels the AI call, kills and reaps its child, and exits 0 promptly).

See `docs/ai-stdio.md` for the wire contract.

## Restarting safely

1. Quit the first listener (`Ctrl-C`).
2. Start a new listener on the same state directory: peers, inbox, outbox, rate-limit timestamps, and replay seen-IDs are reloaded from `state.json`.
3. Outbox entries survive and are re-attempted after the next send's own frames (small bounded batch) and on a timer during `listen` when `allow_send = true`.

## Disconnecting gracefully

- `telegnosis listen` prints `(link closed)` and exits with a NON-ZERO status when the link closes or reports `TransportError::Closed` (so supervisors distinguish an unplugged/failed link from an operator stop). Ctrl-C (`SIGINT`) releases claim leases and exits with status 0.
- Errors during `recv` print `(recv error: ...)` and back off (50ms..5s) for non-`once` listeners; rejected inbound frames are coalesced into `(rejected N frame(s), last: ...)` summaries (at most ~2 log lines/sec during floods) and are not stored in the inbox.
- Direct messages carry `FLAG_ACK_REQUESTED`. If the receiver already accepted a message and sees its ARQ retransmission (e.g. first ACK was lost), it re-sends an ACK without inserting a second inbox entry. Only non-broadcast `status = 0` ACKs signed by the original recipient clear outbox entries.
- Outbox backoff is `base_backoff_ms * 2^min(attempts, 8)` (default base 1000 ms, 4 attempts maximum). Entries reaching `max_attempts`, whose wire envelope `expires_ms` has passed, or older than 24 hours are marked `expired` during retries even if `transport_label` has since changed (outbox entries only retry over a matching `transport_label`). Expired entries remain visible for inspection until the next new direct send evicts them before its capacity check. Run `telegnosis outbox clear` (with `--config` or `--dir` selecting the node) to manually remove all pending outbox entries. Retry claim leases last 30s so a crashed listener's claims recover within 30s; Phase 2 retry sends stop starting new frames between entries after 500ms and stop starting frames of an entry once the 5s batch send budget is exhausted, keeping normal Phase 2 well inside the lease.
## Automatic ACK budget (`transmission.ack_rate_per_minute` and `ack_burst`)

By default `ack_rate_per_minute` and `ack_burst` are omitted (`null`) and derived
from `transmission.rate_limit_per_minute` so ACKs keep up with configured sender
rates: `ack_rate = max(90, 2 * rate_limit_per_minute)` and `ack_burst = max(8, rate_limit_per_minute / 6)`.
Set `transmission.ack_rate_per_minute` or `transmission.ack_burst` explicitly to
override (set `ack_rate_per_minute: 0` to disable automatic ACKs on this node).

## Inbound persistence budget (`transmission.inbound_rate_per_minute` and `inbound_burst`)

Each newly persisted inbound message writes `state.json` atomically. To bound disk/fsync load from a remote flood of valid signed messages, `Node::ingest_inbound` applies an in-memory token bucket on completed non-duplicate messages (default 240 messages/minute, burst 512 per handle, 0 rate = unlimited). Duplicates do not consume budget. Over-budget messages return `RateLimited` before persistence; senders using ARQ retransmit later. Configure with `transmission.inbound_rate_per_minute` and `transmission.inbound_burst` in `listen`.


Run `telegnosis pubkey` with `--config`/`--dir` to print the node's public key and fingerprint directly from the identity (works even if `identity.public` was not written after a crash and never writes to the directory).
