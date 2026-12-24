# Hardware Integration Guide

Telegnosis Link transports data only. Physical modulation / transmission is handled by the connected equipment. Hardware adapters are **not** required for the loopback/lossy simulation path and **no hardware has been physically tested in this project**. Any statement about hardware that is not backed by the fake-serial tests in this repository is unverified.

## Transport kinds (as of this release)

| Kind     | Adapter                            | Real hardware?        | Status |
|----------|------------------------------------|-----------------------|--------|
| loopback | in-process pair                    | No                    | Working, tested |
| lossy    | simulated lossy link               | No                    | Working, tested |
| udp      | UDP sender/receiver                | Yes (network-attached terminals) | Working, tested on 127.0.0.1 |
| serial   | length-prefixed frames over UART   | Yes (user-supplied modem) | Working with fake serial; real serial via `serial` feature — **untested** |

## Serial-based modems (radio, underwater acoustic, satellite terminal)

Telegnosis Link speaks to a user-supplied modem via a serial port. The framing is length-prefixed (there is no separate msg_type byte on the serial line; the envelope carries its own type):

```
u32 LE length || envelope bytes (length ≤ 65536)
```

Build the CLI with real serial port support using:

```
cargo build --release -p telegnosis-cli --features serial
```

This compiles `serialport` with `default-features = false` (no `libudev` requirement). The CLI opens `port` from the transport config at `baud` (default 9600) and passes length-prefixed envelopes through `SerialTransport`. `SerialTransport` restores `O_NONBLOCK` on Unix real serial fds and uses non-blocking `write`/`poll` with a bounded 1.5s write deadline (never a kernel-blocking `write(2)` for large frames). `SerialTransport` bounds plausible serial length prefixes and outbound frames by the configured `mtu` receive budget (capped at `MAX_SERIAL_FRAME` 65,536) so a bogus 60,000-byte length prefix on a 256-MTU link cannot swallow later valid frames, and buffers partial prefixes and payloads across read timeouts (never discarding partial `read_exact` bytes), resyncs after implausible (>MTU) length prefixes by scanning for complete non-zero-length frame chains reaching buffered data (with bounded work and executor yields between batches so continuous noise never defeats timeouts). For plausible-but-incomplete prefixes (`<= MTU`, a candidate for a single bit-flipped length field), it never scans interior offsets and never matches interior chains: it tracks episode age from the first incomplete plausible header (age NOT reset by trickle bytes arriving behind it, nor by dropping consecutive suspect bogus headers during the same episode; episode resets once a frame is emitted, a chain resync succeeds, or buffer drops below 4 bytes) and only after 1.5s episode age jumps to a complete non-zero frame chain to buffer end (if present) or drops the 4-byte suspect header. This clears even many consecutive bogus plausible headers within ~1.5s total (rather than N times 1.5s) while partial frames with inter-chunk pauses shorter than 1.5s complete intact (pauses >=1.5s sacrifice the stalled partial frame by design and subsequent framing realigns), maps fatal hangup errors (`BrokenPipe` etc.) to `TransportError::Closed` so `listen` prints `(link closed)` and exits, and keeps reading on idle timeouts rather than returning a false end-of-link. Without `--features serial`, a serial transport config passes `config-validate` but `send`/`listen` refuse to open it and tell you to rebuild with `--features serial`.

### Radio transceiver / SDR modem

A software-defined radio or a standalone radio modem connected over USB-serial
acts as a transparent bridge: it receives the length-prefixed frame and
modulates/transmits it; the remote modem demodulates it and emits the frame
back. Telegnosis Link does not touch the radio modulator.

Characteristics this assumes: point-to-point configuration, full-duplex or
half-duplex with careful timing, `mtu` and `max_frame_size` >= 256 bytes (envelopes have 186 bytes of header/signature/CRC overhead and unfragmented ACKs are 203 bytes; smaller budgets are rejected by config validation).

### Underwater / acoustic modem

The acoustic modem handles the physical modulation (typically 2–20 kHz narrowband). Telegnosis Link assumes the serial port looks like a generic serial link: frames flow one-way or bidirectionally with bounded latency. It does not perform sonar-like ranging, carrier recovery, or anything related to water physics.

### Satellite terminal

A satellite data terminal usually speaks UDP over the IP network. Telegnosis Link's recommended pattern is the `udp` transport, pointed at the terminal's local UDP interface. A serial-connected satellite modem also works when built with `--features serial`: the serial adapter speaks the length-prefixed frame and the modem handles modulation.

## UDP transport

UDP is registered as a peer-to-peer link for network-attached terminals. MTU is configured (256 by default in CLI configs; examples set 512 explicitly) and frames larger than the local UDP send buffer are rejected before sending. Real network-attached terminals (e.g. satellite dishes) are expected to have their own framing and retransmission; Telegnosis Link's UDP adapter only moves frames.

## Loopback / lossy simulators (development)

- `loopback`: in-memory pair — full duplex, no loss, no latency. Fastest path for testing the CLI and node.
- `lossy`: config-driven simulator of failure: latency, jitter, loss, duplication, corruption, reordering, intermittent availability. Probabilities are fractions `0.0..=1.0` despite the historical `_pct` field names. In library code use `LossyConfig::mild/harsh/clean` or construct your own. In CLI configs, unspecified impairment fields default to `0` (zero loss/jitter/corruption/duplication/reorder, only explicitly configured fields are simulated). Library queues are bounded (16,384 deliveries or 64 MiB per direction; overflow drops new frames as congestion loss). Dropping the peer endpoint marks the link Down: `send` returns `TransportError::Closed` and `recv` returns `Ok(None)`. `clear_pending()` clears both directions' pending deliveries. Deadlines use `tokio::time::Instant` so virtual-time clocks and real time agree.

## What is NOT verified

- Real serial hardware has not been run against a production radio/acoustic/satellite modem.
- Real radio licensing, spectrum allocation, or band usage have not been tested or verified.
- Serial port behavior on non-Linux platforms has not been verified.
- Underwater-acoustic physical propagation (SNR, absorption, multipath) is not modeled; the `lossy` simulator is a generic noisy-link model, not a water-specific propagation model.
- Satellite/relay behavior over real satellite networks has not been verified.
