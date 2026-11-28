# Operator Guide

## Safety model

- Transmission is **disabled by default**. `telegnosis send ...` refuses unless `transmission.allow_send = true` is set in the config file — and the operator runs the explicit send command.
- Default behavior is receive-only (`telegnosis listen`).
- Durability: inbox/outbox/peer state survive restart under the configured state directory.
- Rate limiting is enforced in the CLI (`rate_limit_per_minute`). Duty cycling is recorded but not enforced by the protocol layer.

## First-time setup

```
cargo build --workspace
telegnosis init
telegnosis config-validate
telegnosis seed-generate
telegnosis seed inspect <seed>
telegnosis self-test
telegnosis simulate-demo
```

`telegnosis init` creates a fresh Ed25519 identity under the state directory (mode 0600). `telegnosis config-validate` parses and checks the config file.

## Two-terminal demo

Terminal A (receive, loopback):
```
telegnosis listen --transport loopback
```

Terminal B (send):
```
telegnosis send-text --to <peer> --transport loopback "hello Telegnosis Link"
```

`<peer>` is either a 64-char hex public key or a known peer's 16-char fingerprint (as listed by `telegnosis peers-list`).

In a real deployment this is two machines, two state directories, and a real transport. Loopback is for local development only.

## Example configs

- `examples/loopback.json` — in-process testing
- `examples/lossy-sim.json` — noisy-link simulation (2% loss → 20% loss)
- `examples/serial-radio.example.json` — radio/SDR over serial
- `examples/serial-underwater.example.json` — underwater acoustic over serial
- `examples/satellite-udp.json` — satellite terminal over UDP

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

```
telegnosis send-text --to <peer> --transport <name> "message"
telegnosis send-seed --to <peer> --transport <name> <seed> [--sampler <name>] [--count <n>]
telegnosis messages list
telegnosis messages show <msg_id>
telegnosis peers list
```

## AI integration

Create a small stdio program (e.g. a Python script) that:

1. Accepts newline-delimited JSON inbound on stdin: one JSON object per message.
2. Responds with one JSON object on stdout describing the decision.

The AI **never** originates transmissions by itself. Drafts are printed for operator approval. Autonomous transmission requires `ai.allow_transmission = true` (default: false) — and even then, the protocol layer never lets the AI send without an explicit operator action.

See `docs/ai-stdio.md` for the wire contract.

## Restarting safely

1. Quit the first listener (`Ctrl-C`).
2. Start a new listener on the same state directory — peers and seen-IDs are re-loaded.
3. Outbox entries survive and will be re-attempted on the next send.

## Disconnecting gracefully

- `telegnosis listen` prints `(link closed)` and exits cleanly when the transport returns `None`.
- Errors during `recv` print and continue for non-`once` listeners.
- Outbox retries are exponential; failure does not crash the node.
