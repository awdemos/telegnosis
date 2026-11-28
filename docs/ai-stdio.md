# AI stdio integration — contract

Telegnosis Link never bundles or requires a large language model. Local AI processes
connect via a newline-delimited JSON stdio protocol.

## Inbound (stdin, one JSON object per line)

```json
{"type":"inbound","msg_id_hex":"...","msg_type":3,"sender_fingerprint_hex":"...",
 "text":"hello","seed":{"cx":0.1,"cy":0.0,"level":1.0},"seed_sampler":"vogel-spiral",
 "readout_available":false}
```

`msg_type`: 1=beacon 2=capability 3=text 4=ai-request 5=ai-response 6=seed 7=readout 8=ack 9=error.

`seed` and `seed_sampler` are present only for seed announcements. `text` is a decoded UTF-8 body for `text`/`ai-request`/`ai-response` messages, otherwise absent.

## Outbound (stdout, one JSON object per line)

```json
{"kind":"reply-draft","text":"draft text — not sent","seed":null}
```

`kind` ∈ `ignore | reply-draft | announce-seed | reconstruct-seed | escalate`.
`text` is required for `reply-draft`. `seed` is required for `announce-seed` (operator must explicitly enable). For `reconstruct-seed` and `escalate`, `text` is optional.

`announce-seed` is **never** auto-sent: the CLI prints it and refuses to send.

## Rules

- One request in → one response out (newline-delimited).
- No identity material is ever passed to the AI. No secret keys.
- The AI may not originate transmissions by itself. Autonomous transmission requires `ai.allow_transmission = true` (default: false) and an explicit operator action.
- The AI must never pretend to be a different identity. The protocol's Ed25519 signatures are emitted by the Telegnosis Link node, not by the AI.
