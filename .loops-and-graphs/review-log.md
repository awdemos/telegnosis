# Adversarial Review Campaign Log

Branch: `review/adversarial`
Baseline commit: `8d04fa7` (53 tests passing default and `--all-features`, clippy clean).

## Wave ledger

| Wave | Lanes | Candidates | Confirmed (H/M/L) | Fixed | False positives | Gate | Commit |
|------|-------|-------------|-------------------|-------|-----------------|------|--------|
| 1 | 3 (protocol/frag, crypto/node, transport/AI/core/CLI) | 25 | 23 (5 H / 12 M / 6 L approx by merged roots) | 23 | 0 (overlaps deduplicated) | PASS (79 tests default & all-features, clippy -D warnings default & all-features) | 32b346e |
| 2 | 4 (fix-bypass, crypto/codec, transport/AI, fuzz/property) | ~32 raw candidates | 23 merged confirmed | 23 | 0 false positives (overlaps merged; fuzz held on 5M+ cases with 0 panics/hangs) | PASS (98 tests default & all-features, clippy -D warnings both) | 5b23596 |
