# Adversarial Review Campaign Log

Branch: `review/adversarial`
Baseline commit: `8d04fa7` (53 tests passing default and `--all-features`, clippy clean).

## Wave ledger

| Wave | Lanes | Candidates | Confirmed (H/M/L) | Fixed | False positives | Gate | Commit |
|------|-------|-------------|-------------------|-------|-----------------|------|--------|
| 1 | 3 (protocol/frag, crypto/node, transport/AI/core/CLI) | 25 | 23 (5 H / 12 M / 6 L approx by merged roots) | 23 | 0 (overlaps deduplicated) | PASS (79 tests default & all-features, clippy -D warnings default & all-features) | 32b346e |
| 2 | 4 (fix-bypass, crypto/codec, transport/AI, fuzz/property) | ~32 raw candidates | 23 merged confirmed | 23 | 0 false positives (overlaps merged; fuzz held on 5M+ cases with 0 panics/hangs) | PASS (98 tests default & all-features, clippy -D warnings both) | 5b23596 |
| 3 | 4 (node/ARQ/concurrency, wire/crypto flags, OS serial/AI, cross-platform fuzz & audit) | ~22 raw candidates | 18 confirmed (incl. doc/lock hygiene) | 18 | 4 rejected via executed tests | PASS (106 default / 108 all-features tests, clippy both, release, audit clean, Windows check -D warnings) | c8c40d3 |
| 4 | 4 (ARQ/ACK abuse, filesystem/locks, CLI/network, fuzz & models) | ~20 raw candidates | 18 merged confirmed (incl. low config/docs) | 18 | 6+ rejected via tests/model (ACK-of-ACK loop, inbox poison on dup, Reassembler drift, lost state on tx, etc.; 10,000 ack races and 800 AI fuzz scenarios held) | PASS (122 default / 124 all-features tests, clippy both, release, audit, Windows check) | 74e0b60 |
| 5 | 4 (W4 fix-bypass, timestamps/canonical, UDP/serial network, crash/seq fuzz) | ~20 raw candidates | 18 merged confirmed (incl. docs/UX/exit codes) | 18 | 6+ rejected by executed tests (ICMP unconnected refusal, serial EIO loop, offset-0 chain skip, seq block collisions across 29k msgs, etc.) | PASS (134 default / 137 all-features tests, clippy both, release, doc -D warnings, audit, Windows check) | 02aa668 |
| 6 | 4 (W5 fix-bypass, builder/roundtrip invariants, async cancellation, verbatim docs/examples) | ~26 raw candidates | 24 merged confirmed (incl. doc/packaging fixes) | 24 | 6+ rejected via executed probes (UDP oversize flood preemption holds at ~185k pkt/s with SIGINT in 5ms, SerialTransport cancellation-safe on all 32 partial cuts, File::lock on O_NONBLOCK blocks fairly, cross-process seq collisions 0 pre-regression) | PASS (138 default / 141 all-features tests, clippy both, release, doc, audit, Windows check, metadata) | 25ed243 |
