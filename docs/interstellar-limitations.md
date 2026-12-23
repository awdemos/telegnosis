# Interstellar and deep-space link limitations

Telegnosis Link is a delay-tolerant frame format and data-link state machine. It
is not a physical layer, not a satellite modem, and not a shared model-encoding
standard. The limits below apply to interstellar proposals as well as satellite
or deep-space relay use.

## What a 24-byte FNS seed is and is not

A seed is three IEEE-754 `f64` values (`cx`, `cy`, `level`) serialized as 24
little-endian bytes. Given the same seed, sampler kind, and count, a receiver
running the same synthesis code regenerates hidden weights by iterating
`z(n+1) = z(n)^2 + c`.

It does not encode:

- network topology, layer widths, activation functions, or readout weights;
- tokenizer, vocabulary, prompts, or task fine-tuning;
- any guarantee that two independent implementations place the same semantic
  meaning on the regenerated weights.

An INT8 quantized readout can be sent separately as a `Readout` (0x07) message.
Synthesis uses floating-point arithmetic and bit-identical digests are not
guaranteed across CPU architectures or compilers; compare FNV-1a digests as a
local sanity check rather than a cross-platform proof.

## Envelope overhead and fragmentation math

Per unfragmented envelope:

```
118 bytes header + payload (0..=4096 bytes) + 64 bytes Ed25519 signature + 4 bytes CRC-32
```

Fixed overhead is therefore 186 bytes per frame. A 30-byte seed announcement
payload produces a 216-byte wire frame before transport framing.

To send across a link with frame budget `B = min(transport MTU, max_frame_size)`:

- if the 186 + payload byte envelope fits in `B`, one frame is sent;
- otherwise the full envelope bytes are split into chunks of at most `B - 190`
  bytes, and each chunk is wrapped in its own signed fragment envelope with a
  4-byte fragment header (`index u16`, `total u16`);
- a budget `B <= 190` cannot carry fragments and is rejected;
- a message needing more than 64 fragments (`MAX_FRAGMENTS`) or exceeding the
  8192-byte reassembly cap (`MAX_REASSEMBLY_BUFFER`) is rejected.

Example: a 216-byte seed envelope already fits inside `B = 256` (`216 <= 256`), so it is
sent as ONE unfragmented frame (valid CLI configs have `B >= 256`). Fragmentation only
applies when the envelope exceeds `B`: for a 600-byte envelope at `B = 256`, each fragment
carries at most 66 bytes (`256 - 190`) of original envelope, giving `ceil(600 / 66) = 10`
fragment frames.

## Delay, expiry, retries, and rate limits

- Light-time delays between planets are minutes to hours one way; across
  interstellar distances they are years. No round-trip handshake is required to
  validate a message, because Ed25519 signatures are verified statelessly.
- Sent messages carry `expires_ms` (default TTL on `Node` is 24 hours). A message
  arriving after `expires_ms` (or at `expires_ms == now`, or with `expires_ms == 0`)
  is rejected. Nodes also bound inbound remaining validity to `max_accepted_ttl_ms`
  (default 24 hours) so the replay cache covers admitted lifetimes; operators planning
  multi-year propagation must raise BOTH `ttl_ms` and receiving nodes'
  `max_accepted_ttl_ms` deliberately (and size replay windows accordingly).
- ARQ retransmission uses exponential backoff (`base_backoff_ms * 2^min(attempts, 8)`,
  default base 1000 ms, 4 total attempts by default) for direct messages until a valid
  recipient ACK arrives or the entry is marked `expired`. Retries run on subsequent
  sends and on a timer during `listen` when `allow_send = true`.
- The sliding 60-second send rate limit (default 10 per minute from config)
  limits local transmission attempts, not remote delivery.
- `duty_cycle_pct` in config is recorded for operator reference and is not
  enforced by the node or protocol layer.

## Physical layer and legal limits

Telegnosis Link emits frames to a UDP socket or a length-prefixed serial port.
Modulation, forward error correction on the air interface, carrier recovery,
Doppler compensation, antenna pointing, transmit power, and spectrum licensing
all belong to external equipment and the operator. Real serial modems, radios,
and satellite terminals have not been tested with this software in the field.
