# AI stdio wire contract

`StdioAiAdapter` spawns the configured `ai.program` executable once per inbound
message with piped stdin and stdout. `ai.program` must be a single executable path
(e.g. a script with a `#!` shebang and execute permission, or a wrapper script; paths
containing spaces work). Library default passes no extra arguments and uses a 10s
timeout. CLI `listen` config supports `ai.args` (array of argument strings, up to 64
strings of <=4096 bytes, e.g. `["/usr/bin/python3"]` or script args when `ai.program`
is an interpreter) and `ai.timeout_ms` (integer in `10..=120000` ms; default 10000).
Unknown fields anywhere in config JSON are rejected (`deny_unknown_fields`).
Stderr is redirected to `/dev/null` so verbose stderr logging cannot deadlock the child.
On Unix the adapter runs the child in its own process group and communicates over
non-blocking pipes with an absolute deadline. On timeout, cancellation (e.g.
listener SIGINT), or protocol error the process group is killed (`SIGKILL`) and the direct child reaped before returning an error.
Only the direct child's process group is managed: AI programs must not call `setsid`
or daemonize grandchildren, because a `setsid` escapee creates a separate session
group and cannot be reached by process-group kill (such escapees cannot hang the
adapter or leak threads, but cleaning them up is the operator's responsibility).

## Request (one JSON line on child stdin, terminated by `\n`, then stdin closed)

```json
{
  "op": "on_message",
  "msg_id": "<32 hex chars of inner msg_id>",
  "type": 3,
  "sender": "<16 hex chars of sender public key fingerprint>",
  "text": "<decoded UTF-8 body or null>",
  "has_seed": false,
  "has_readout": false
}
```

Fields emitted by `StdioAiAdapter::on_message` (`telegnosis-ai/src/stdio.rs`):

- `op`: always `"on_message"`.
- `msg_id`: hex string of the message ID (16 bytes -> 32 hex chars).
- `type`: numeric `msg_type` tag (`0x01` Beacon, `0x02` Capability, `0x03` Text,
  `0x04` AiRequest, `0x05` AiResponse, `0x06` SeedAnnouncement, `0x07` Readout,
  `0x08` Ack, `0x09` Error). Note CLI `cmd_listen` builds `AiInbound` from the
  validated inner header.
- `sender`: 16-character hex SHA-256 fingerprint8 of the verified sender public key
  (never the secret key).
- `text`: for `Text` messages, the decoded UTF-8 string; for `AiRequest`/`AiResponse`
  in `telegnosis listen`, the decoded body from `parse_ai_payload`; otherwise `null`
  (or `null` when populated directly by `telegnosis-ai` callers for non-text types).
- `has_seed`: `true` when the inbound message carried a parsed FNS seed
  (`SeedAnnouncement` in `listen`). `seed` coordinates themselves are not passed
  over stdio; use the message content fields above and `has_seed`/`has_readout`.
- `has_readout`: `true` when `msg_type` is `Readout` (`0x07`).

## Response (one JSON line on child stdout, at most 1 MiB per line)

Child must exit (or at least flush a complete newline-terminated line) within the
timeout. If it prints a valid response line and then stays running, the adapter
uses the line and terminates the child's process group. If it writes a complete
line and exits 0 within 200ms, the line is used. If the direct child exits with a non-zero status, the adapter returns
`AiError::Unavailable` after reaping.

```json
{ "decision": "reply_draft", "text": "Draft text shown to the operator only" }
```

Recognized `decision` strings (underscore names, NOT hyphenated):

| `decision` | Behavior in `telegnosis listen` |
|------------|--------------------------------|
| `reply_draft` | Prints the draft text to operator stdout (control characters escaped for terminal safety). NEVER transmits. |
| `announce_seed` | Prints a notice that AI requested a seed announcement; transmission is not performed. |
| `reconstruct_seed` | Prints a notice that AI wants to reconstruct the observed seed. |
| `escalate` | Prints an escalation notice. |
| `ignore` | No output. |

Optional `text` field is a string for `reply_draft`. Unknown `decision` values or
invalid JSON return `AiError::BadResponse` and are printed as non-fatal `AI error: ...`
lines by `listen`. The AI process never receives identity secret material and never
originates transmissions by itself.
