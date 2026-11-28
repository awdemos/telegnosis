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

Telegnosis Link speaks to a user-supplied modem via a serial port. The framing is length-prefixed:

```
u32 LE length || u8 msg_type || bytes (≤ 65536)
```

### Radio transceiver / SDR modem

A software-defined radio or a standalone radio modem connected over USB-serial
acts as a transparent bridge: it receives the length-prefixed frame and
modulates/transmits it; the remote modem demodulates it and emits the frame
back. Telegnosis Link does not touch the radio modulator.

Characteristics this assumes: point-to-point configuration, full-duplex or
half-duplex with careful timing, ≤ 128 bytes per frame at low baud rates.

### Underwater / acoustic modem

The acoustic modem handles the physical modulation (typically 2–20 kHz narrowband). Telegnosis Link assumes the serial port looks like a generic serial link: frames flow one-way or bidirectionally with bounded latency. It does not perform sonar-like ranging, carrier recovery, oder anything related to water physics.

### Satellite terminal

A satellite data terminal usually speaks UDP over the IP network. Telegnosis Link's recommended pattern is the `udp` transport, pointed at the terminal's local UDP interface. A serial-connected satellite modem also works: the serial adapter speaks the length-prefixed frame and the modem handles modulation.

## UDP transport

UDP is registered as a peer-to-peer link for network-attached terminals. MTU is configured (512 by default) and frames larger than the local UDP send buffer are rejected before sending. Real network-attached terminals (e.g. satellite dishes) are expected to have their own framing and retransmission; Telegnosis Link's UDP adapter only moves frames.

## Loopback / lossy simulators (development)

- `loopback`: in-memory pair — full duplex, no loss, no latency. Fastest path for testing the CLI and node.
- `lossy`: config-driven simulator of realistic failure: latency, jitter, loss, duplication, corruption, reordering, intermittent availability. Use `LossyConfig::mild/harsh/clean` or construct your own.

## What is NOT verified

- Real serial hardware has not been run against a production radio/acoustic/satellite modem.
- Real radio licensing, spectrum allocation, or band usage have not been tested or verified.
- Serial port behavior on non-Linux platforms has not been verified.
- Underwater-acoustic physical propagation (SNR, absorption, multipath) is not modeled; the `lossy` simulator is a generic noisy-link model, not a water-specific propagation model.
- Satellite/relay behavior over real satellite networks has not been verified.
