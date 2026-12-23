# Adversarial Review Campaign Log

Branch: `review/adversarial`
Baseline commit: `8d04fa7` (53 tests passing default and `--all-features`, clippy clean).

## Wave ledger

| Wave | Lanes | Candidates | Confirmed (H/M/L) | Fixed | False positives | Gate | Commit |
|------|-------|-------------|-------------------|-------|-----------------|------|--------|
| 1 | 3 (protocol/frag, crypto/node, transport/AI/core/CLI) | 25 | 23 (5 H / 12 M / 6 L approx by merged roots) | 23 | 0 (overlaps deduplicated) | PASS (79 tests default & all-features, clippy -D warnings default & all-features) | 32b346e |
