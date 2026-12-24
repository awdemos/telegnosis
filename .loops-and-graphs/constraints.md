# Review Constraints (append-only)

This file records accepted constraints from adversarial review waves so later splits do not regress fixed invariants. Entries are append-only.

- CONSTRAINT: `.gitignore` must never ignore `crates/` sources; state dirs are anchored with leading `/`.
  EVIDENCE: commit 8d04fa7 and verification via `git status --untracked-files=all`.
  SCOPE: repository-wide git tracking.

- CONSTRAINT: Cargo target dir must default to local writable `target/`.
  EVIDENCE: `.cargo/config.toml` `target-dir = "target"`; plain `cargo test` passes without env overrides.
  SCOPE: build configuration.

- CONSTRAINT: Inbox entries and replay seen-IDs must persist atomically together; identity.secret is mode 0600 and `Node::create` never overwrites an existing secret.
  EVIDENCE: `crates/telegnosis-node/tests/node.rs` (`create_refuses_overwrite_and_sets_0600`, `text_delivery_persists_inbox_and_replay_across_restart`).
  SCOPE: `telegnosis-node`.

- CONSTRAINT: Default transmission is receive-only (`allow_send=false`); autonomous AI-originated transmission is never allowed by AI adapter decisions alone.
  EVIDENCE: `crates/telegnosis-cli/tests/cli.rs` (`udp_two_process_send_listen_and_outbox_safety` receive-only check) and `main.rs` gating.
  SCOPE: `telegnosis-cli`, `telegnosis-ai`.

- CONSTRAINT: Fragment reassembly groups are namespaced by verified sender fingerprint + session_id, reject outer msg_id index mismatch, deduplicate by chunk index in `Reassembler` without consuming message-level replay IDs for outer fragments, and enforce per-group and global byte caps on insertion.
  EVIDENCE: `crates/telegnosis-node/tests/adversarial.rs` (`cross_sender_fragment_injection_cannot_poison_victim_group`) and `crates/telegnosis-protocol/tests/adversarial.rs` (`reassembler_partial_byte_caps_enforced_on_insertion`).
  SCOPE: `telegnosis-protocol/src/fragment.rs`, `telegnosis-node/src/lib.rs`.

- CONSTRAINT: ReplayGuard evicts strictly in insertion order (VecDeque + HashMap, never min timestamp), persisted `seen_ids` derives directly from `ReplayGuard`, and all inbound state mutations commit only after signature/expiry/schema/authz/replay checks pass inside `with_transaction` (exclusive `node.lock`, reload-from-disk, rollback on failure). Network I/O never runs inside `with_transaction`.
  EVIDENCE: `crates/telegnosis-node/tests/adversarial.rs` (`concurrent_node_handles_do_not_clobber_state_or_tmp_files`, `persist_failure_rolls_back_memory_so_redelivery_succeeds`, `malformed_fragment_flood_cannot_evict_replay_or_poison_disk`).
  SCOPE: `telegnosis-node`, `telegnosis-protocol::ReplayGuard`.

- CONSTRAINT: Signature verification covers raw `&bytes[..HEADER_LEN]` and reserved byte 5 must be 0; expiry requires `expires_ms != 0 && expires_ms > now`.
  EVIDENCE: `crates/telegnosis-protocol/tests/adversarial.rs` (`reserved_byte_tamper_with_recomputed_crc_rejected`, `expires_zero_and_exact_boundary_rejected`, `fuzz_random_and_crc_repaired_mutations_never_panic_or_pass`).
  SCOPE: `telegnosis-protocol` codec/lib/message.

- CONSTRAINT: Typed payload schema is validated at ingest (`validate_payload_schema`) before inbox persistence; `cmd_listen` never exits via `?` on display, AI, or transient recv errors (recv errors back off 50ms..5s; `--once` only exits after a complete accepted message or link close).
  EVIDENCE: `crates/telegnosis-cli/tests/cli.rs` (`listener_survives_hostile_signed_packets_and_only_delivers_valid_message`).
  SCOPE: `telegnosis-cli`, `telegnosis-node`.

- CONSTRAINT: ARQ reliability: direct sends set `FLAG_ACK_REQUESTED`, remain in bounded outbox (256 active) until ACKed or `max_attempts` reached, and outbox capacity is checked before emitting any frames. Receivers send ACKs only when `allow_send = true` and for non-broadcast `FLAG_ACK_REQUESTED` messages. Retries respect `transport_label` and never run inside the state lock.
  EVIDENCE: `partial_silent_fragment_loss_recovered_by_arq_retry_and_ack`, `outbox_full_checked_before_any_frames_sent`, `outbox_retries_persist_and_expire`.
  SCOPE: `telegnosis-node`, `telegnosis-cli`.

- CONSTRAINT: `StdioAiAdapter` must use `Stdio::null()` for stderr, bounded full-line stdout reads (never abandon an 8KB `take()` before `wait()`), an overall deadline with `child.kill()` + `child.wait()` reaping, and never hold pipes while blocking indefinitely on `child.wait()`.
  EVIDENCE: `crates/telegnosis-ai/src/stdio.rs` unit tests (`heavy_stderr_output_does_not_deadlock`, `large_200k_response_line_does_not_deadlock`, `partial_output_without_newline_times_out_cleanly`, `silent_forever_child_is_killed_at_deadline`).
  SCOPE: `telegnosis-ai/src/stdio.rs`.

- CONSTRAINT: `SerialTransport` must buffer partial bytes across idle/timeouts in an internal `VecDeque` and never emit idle `Ok(None)` or consume partial `read_exact` prefixes. Length-prefix resync prefers complete frame chains to buffer end and bounds buffer size.
  EVIDENCE: `crates/telegnosis-transport/src/serial.rs` tests (`partial_frame_across_delayed_reads_does_not_desync`, `oversize_noise_prefix_resyncs_to_valid_frame`).
  SCOPE: `telegnosis-transport/src/serial.rs`.

- CONSTRAINT: Config validation runs on `listen` and `send-*` (not just `config-validate`), bounds `mtu` to `64..=65507`, `lossy` probabilities to finite `0.0..=1.0`, latency/jitter to `<= 60000` ms, and rejects `baud == 0`. Sampler counts are capped in `Grid` with checked CLI count conversion.
  EVIDENCE: `crates/telegnosis-cli/tests/cli.rs` (`config_validate_rejects_bad_mtu_probabilities_latency_and_baud`), `sampler::tests::extreme_counts_never_overflow`.
  SCOPE: `telegnosis-cli`, `telegnosis-core/src/sampler.rs`, `telegnosis-transport`.

- CONSTRAINT: `simulate-demo` uses `tempfile` RAII `TempDir` guards so temp state dirs are unique and always cleaned up on success and `?` failure paths.
  EVIDENCE: `crates/telegnosis-cli/src/main.rs` `cmd_simulate_demo` and passing `simulate_demo_passes_without_network` test.
  SCOPE: `telegnosis-cli`.

- CONSTRAINT: Outbox slots are reserved in the Phase-1 transaction before any network frames are emitted; Phase 3 never re-pushes entries. Entries carry `dest` and hex-encoded `frames`. Concurrent `retry_outbox` uses token leases (`claim_token`, `claim_until_ms`) and Phase 3 only updates entries matching its token.
  EVIDENCE: `crates/telegnosis-node/tests/wave2.rs` (`concurrent_phase3_cannot_exceed_256_outbox_cap`, `early_ack_during_phase2_is_not_resurrected_by_send_phase3`, `retry_claim_lease_prevents_double_pick_under_slow_phase2`).
  SCOPE: `telegnosis-node` send/outbox paths.

- CONSTRAINT: Outbox entries are cleared only by non-broadcast ACKs with `status == 0` signed by `entry.dest` (original recipient); broadcast ACKs, wrong-signer ACKs, and status!=0 ACKs are rejected without state mutation. `send_ack` persists `seq` via `with_transaction`.
  EVIDENCE: `forged_ack_from_unrelated_key_broadcast_or_status1_never_clears_outbox`, `send_ack_seq_monotonic_across_transactions`.
  SCOPE: `telegnosis-node` Ack handling and `send_ack`.

- CONSTRAINT: Reassembly group discriminator in Node is inner `msg_id` prefix (outer `msg_id` with bytes 14..16 zeroed) plus verified sender owner (`add_fragment_for_owner`); `Reassembler` enforces per-owner concurrent group quota so one owner cannot evict another owner's partial group.
  EVIDENCE: `same_sender_session_reuse_interleaved_groups_isolated_by_msgid_prefix`, `single_attacker_owner_cannot_evict_victim_partial_group`, `reassembler_per_owner_quota_protects_other_owners`.
  SCOPE: `telegnosis-protocol/src/fragment.rs`, `telegnosis-node/src/lib.rs`.

- CONSTRAINT: Optional envelope encryption (`encrypt_with_identity` / `decrypt_envelope_payload`) sets `FLAG_ENCRYPTED` and `header.sender = identity.public` and binds AEAD AAD to canonical header bytes. Legacy fixed-AAD primitives must not be presented as context-bound.
  EVIDENCE: `crates/telegnosis-protocol/tests/wave2.rs` (`encrypted_envelope_roundtrip_and_transplant_rejected`, `encrypt_with_identity_rebinds_sender_to_signer_identity`).
  SCOPE: `telegnosis-protocol` encryption API.

- CONSTRAINT: `state.json` and key temp files are created 0600 and new state dirs 0700; state/key reads are bounded and require regular files; loaded state vectors are normalized to caps. `Node` rejects inbound remaining expiry horizons exceeding `max_accepted_ttl_ms`. Stored message display fallback only handles past expiry and still verifies signature and schema. `parse_readout` uses `count != payload.len() - 29` (no 32-bit overflow). `build_ai_payload` is fallible `ProtocolResult<Vec<u8>>`.
  EVIDENCE: `state_permissions_normalized_and_non_regular_files_rejected`, `expiry_horizon_and_loaded_state_normalization`, `crates/telegnosis-cli/tests/cli.rs` (`messages_show_skips_corrupt_and_never_displays_bad_signature`), `parse_readout_u32_max_count_never_overflows`, `canonical_payload_schema_rules`.
  SCOPE: `telegnosis-node`, `telegnosis-cli`, `telegnosis-protocol/src/payload.rs`.

- CONSTRAINT: `StdioAiAdapter` on Unix spawns child in its own process group (`process_group(0)`) and kills the whole group with SIGKILL before `wait()` on non-clean and lingering-child paths, joining the worker thread so no worker leaks from grandchild-held pipes. `SerialTransport::recv` yields regularly during noise resync (bounded 256 pops per pass) and maps BrokenPipe/ConnectionReset/NotFound/UnexpectedEof to `TransportError::Closed`. `cmd_listen` checks `last_retry` timer on every loop pass.
  EVIDENCE: `timeout_with_background_grandchild_leaks_no_threads_or_processes`, `continuous_noise_stream_is_preemptible_by_tokio_timeout`, `broken_pipe_maps_to_closed_transport_error`, `crates/telegnosis-cli/tests/cli.rs` (`outbox_retries_not_starved_by_incoming_udp_flood`).
  SCOPE: `telegnosis-ai`, `telegnosis-transport/src/serial.rs`, `telegnosis-cli`.

- CONSTRAINT: FNV-1a synthesis digest order is `seed_bytes || sampler_digest_id (0..=3 #[repr(u8)]) || quantized` and spec/docs state this exact order. Dev profile pins opt-level 2 for crypto dependency crates (`ed25519-dalek`, `curve25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `sha2`).
  EVIDENCE: `docs/protocol.md` §2, `sampler.rs` `#[repr(u8)]`, golden digest test passing, node tests faster in dev profile.
  SCOPE: `telegnosis-core`, `Cargo.toml`, docs.

- CONSTRAINT: Receivers must re-ACK duplicate ARQ retransmissions of direct `FLAG_ACK_REQUESTED` messages without inserting duplicate inbox entries. `ingest_inbound` returns `IngestOutcome::{Delivered, BufferedFragment, Duplicate}`; `handle_inbound` wrapper maps Duplicate to `Err(Duplicate)`. `cmd_listen` calls `maybe_send_ack` for both Delivered and Duplicate when `allow_send=true`.
  EVIDENCE: `ingest_outcome_distinguishes_duplicate_for_reak_and_handle_inbound_compat_kept`, `listener_reacks_duplicate_retransmission_without_duplicate_inbox`.
  SCOPE: `telegnosis-node` ingest API, `telegnosis-cli` listen loop.

- CONSTRAINT: Outbox retries claim at most 4 entries and 64 frames per `retry_outbox` call with `next_retry_ms` set to lease expiry while claimed; Phase 2 circuit-breaks after 3 consecutive first-frame failures and Phase 3 releases unprocessed leases without attempts increments. Per-entry `max_attempts` stored on `OutboxEntry` governs expiry across handles. `send_payload` never runs retries before its own frames or before `RateLimited`/`OutboxFull` checks.
  EVIDENCE: `per_entry_max_attempts_not_clobbered_by_other_handle_policy`, `retry_claim_lease_prevents_double_pick_under_slow_phase2`, `outbox_full_checked_before_any_frames_sent`.
  SCOPE: `telegnosis-node` outbox/ARQ.

- CONSTRAINT: Unix `StdioAiAdapter` uses thread-free nonblocking `O_NONBLOCK` pipes + `libc::poll` with absolute deadline on calling thread and closes parent pipe handles before process-group cleanup; unbounded `worker.join()` forbidden. Real serial `real::SerialPort` restores `O_NONBLOCK` with bounded `libc::write`+`poll` deadlines (1.5s) and poll hangup detection mapping BrokenPipe to `TransportError::Closed`.
  EVIDENCE: `setsid_escapee_cannot_hang_adapter_or_leak_threads`, `large_write_to_stalled_pty_is_bounded_per_call`, `pty_master_close_maps_to_closed_transport_error`.
  SCOPE: `telegnosis-ai/src/stdio.rs`, `telegnosis-transport/src/serial.rs`.

- CONSTRAINT: Protocol `encrypt_with_identity` rejects `FLAG_FRAGMENT`/`FLAG_ENCRYPTED` inputs; `decrypt_envelope_payload` checks payload <= `MAX_PAYLOAD_LEN` before `encode_envelope` and rejects `FLAG_FRAGMENT`. Node ingest rejects `FLAG_ENCRYPTED` and inner `FLAG_FRAGMENT` and enforces outer fragment horizon `<= max_accepted_ttl_ms`. Config `mtu` must be `256..=65507` and `max_frame_size` `256..=4096`.
  EVIDENCE: `wave3_encrypt_decrypt_flag_and_size_guards_no_panic`, `outer_horizon_and_encrypted_flags_rejected_at_node_ingest`, `serial_example_configs_validate_and_tiny_mtu_rejected`.
  SCOPE: `telegnosis-protocol`, `telegnosis-node`, `telegnosis-cli`.

- CONSTRAINT: State temp files use `open_unique_tmp` retry loop on `create_new` collisions (only unlinking files we created), stale `.state.json.*.tmp` files swept under `node.lock`, aged secret temps swept at create, and hex `identity.secret` trailing whitespace trimmed after exact 32-byte raw check. `Cargo.lock` serde 1.0.230 / serde_json 1.0.157 / pin-project-lite 0.2.19 (no yanked crates); `cargo audit` clean with documented RUSTSEC-2026-0620 ignore. Partial reassembly is per-`Node`-instance RAM (documented).
  EVIDENCE: `state_tmp_orphans_swept_under_lock_and_open_trims_hex_secret`, `cargo audit --no-fetch` exit 0, Windows cross-target `cargo check` with `-D warnings` passing.
  SCOPE: `telegnosis-node` persistence, `Cargo.lock`, `.cargo/audit.toml`, docs.

- CONSTRAINT: Replay/dedup in `Node` keys `ReplayGuard` by `scoped_msg_key(sender, msg_id)` (domain-separated SHA-256/16) so cross-sender `msg_id` copies cannot shadow another sender's message or trigger false re-ACK cancellation of victim ARQ. Same-sender duplicates return `IngestOutcome::Duplicate` without inbox insert.
  EVIDENCE: `crates/telegnosis-node/tests/wave4.rs` (`cross_sender_msgid_collision_cannot_shadow_or_suppress_victim_payload`), `wave4_scoped_key_ack_status_and_reassembler_tie_order`.
  SCOPE: `telegnosis-node` ingest, `telegnosis-protocol::crypto`.

- CONSTRAINT: All ACKs (whether active outbox entries or already-cleared entries via persisted `sent_dests`) must be non-broadcast, `status == 0` (`parse_ack` rejects status > 1), and signed by original recipient; otherwise rejected without state mutation. Broadcast sends never create ARQ `OutboxEntry`s.
  EVIDENCE: `post_clear_acks_enforce_status_and_original_signer`, `broadcast_never_enters_arq_outbox`.
  SCOPE: `telegnosis-node` Ack handling and `send_payload`, `payload.rs`.

- CONSTRAINT: Automatic ACKs are bounded by in-memory global token bucket (`ack_rate_per_minute` default 90, `ack_burst` 4; 0 disables ACKs) AND `send_reack` 500ms per-`(to,msg_id)` cooldown; `send_ack`/`send_reack` return `Result<bool>` (false when suppressed, never touch transport). `seq` uses 64-wide transactional block reservations (`seq_next`/`seq_end` local cursors not reset by `apply_persisted`) so ACKs do not fsync `state.json` per frame.
  EVIDENCE: `ack_token_bucket_duplicate_cooldown_and_seq_block_reservation`.
  SCOPE: `telegnosis-node` `send_ack_impl`, `alloc_seq_local`, `telegnosis-cli` `maybe_send_ack`.

- CONSTRAINT: `Node` tracks `owned_claims` and `Drop`/`release_owned_claims` releases them; `cmd_listen` handles SIGINT via `tokio::signal::ctrl_c` (`tokio::select!`) and calls `release_owned_claims` on exit. Phase 1 of `retry_outbox` does not overwrite `next_retry_ms`. CLI rejects broadcast `once` exit on duplicates (`--once` breaks only on new Delivered or link close).
  EVIDENCE: `aborted_retry_task_drop_releases_claims_for_immediate_restart`, `listen_once_survives_duplicate_until_new_message`.
  SCOPE: `telegnosis-node` claim tracking, `telegnosis-cli` listen shutdown.

- CONSTRAINT: `Node::create` holds exclusive `node.lock` (`open_and_lock_exclusive` bounded try_lock 10s timeout) for entire body, refuses to overwrite secret or wipe pre-existing `state.json`/`identity.public` without secret (`StateAlreadyExists`), writes public/state inside lock and installs secret last with parent dir fsync. `Node::open` only chmods secret when group/other bits nonzero (on open File handle, ctime unchanged otherwise). All state/key opens use `O_NONBLOCK` on Unix and verify `is_file()` before reading so FIFOs never block under lock. `identity.secret` aged tmp cleanup only runs when primary secret exists. `identity.public` file matches secret across concurrent creates.
  EVIDENCE: `concurrent_create_locks_and_never_mismatches_public_and_refuses_state_wipe`, `fifo_special_files_rejected_without_blocking_or_sticking_lock`, `open_does_not_chmod_already_0600_secret_and_preserves_ctime`.
  SCOPE: `telegnosis-node` filesystem and create/open/lock helpers.

- CONSTRAINT: CLI uses non-panicking `tprintln!` (ignores BrokenPipe write errors) and coalesces `(rejected ...)` logs to at most ~2 summaries/sec. One-shot `send-text`/`send-seed` over UDP binds `local_ip:0` ephemeral local port so they work while `listen` holds config `local` port (running listener receives ACKs into shared state). `init`/`keys-generate` only use `default_config()` when no config source exists and run `validated()` on loaded configs. Config validation rejects empty `dir`/`port`/`program` and UDP local/peer port 0. `outbox list`/`outbox-list` CLI commands list pending outbox entries. `SerialTransport::recv` rejects `SerialIo::read` overreported counts with `TransportError::Io` instead of panicking.
  EVIDENCE: CLI tests `init_strict_config_errors_and_clean_default_fallback`, `send_text_while_own_listener_holds_port_and_acks_clear_shared_outbox`, `closed_stdout_pipe_and_unread_pipe_flood_do_not_crash_or_wedge_listener`, `outbox_list_and_strict_empty_config_values`, transport test `serial_io_overreported_count_returns_error_not_panic`.
  SCOPE: `telegnosis-cli`, `telegnosis-transport/src/serial.rs`.

- CONSTRAINT: `owned_claims` mutations happen AFTER `with_transaction` returns Ok (never inside closures), so failed persist rollbacks never lose track of leased tokens on disk; unprocessed tokens only removed after Phase 3 Ok. `with_transaction` uses fair blocking `File::lock()` (kernel-queued flock) while `Drop` claim release uses short 200ms jittered `try_lock` timeout (`with_transaction_timeout`).
  EVIDENCE: `owned_claims_intact_on_phase3_persist_failure_then_released`, `aborted_retry_task_drop_releases_claims_for_immediate_restart`.
  SCOPE: `telegnosis-node` transaction/claim/lock helpers.

- CONSTRAINT: `Node::create` installs `identity.secret` FIRST via atomic hard-link after verifying empty/default partial leftovers under lock; writes public/state after secret and rolls back ONLY files this call created on error. Partial pre-existing files without secret are self-healed ONLY when `provably_empty_state` (all state vectors empty and seq==0); non-empty user state returns `StateAlreadyExists`. `write_secret_0600` always removes its unique temp file on exit; `sweep_secret_tmp_files` runs under `node.lock` in `with_transaction` and `Node::create` removing all secret tmp orphans immediately.
  EVIDENCE: `create_partial_default_self_heal_and_nonempty_protection_and_secret_tmp_sweep`, `concurrent_create_locks_and_never_mismatches_public_and_refuses_state_wipe`.
  SCOPE: `telegnosis-node` create/persistence helpers.

- CONSTRAINT: `seq` block allocator uses `seq_remaining` counter (no `seq_next < seq_end` wrap comparison) and never double-increments `self.seq` per message (`persisted seq` equals block high-water).
  EVIDENCE: `seq_block_high_water_not_double_incremented_and_remaining_wrap_safe`, prior 6,000 concurrent and 29,554 cross-SIGKILL seq fuzz invariants held.
  SCOPE: `telegnosis-node` `alloc_seq_local`.

- CONSTRAINT: CLI `TransmissionCfg` `ack_rate_per_minute: Option<u32>` and `ack_burst: Option<u32>` (None -> derived from `rate_limit_per_minute`: rate `max(90, 2*R)`, burst `max(8, R/6)` so allowed sender rates do not starve initial ACKs; `Some(0)` on rate disables ACKs). Manual `TransmissionCfg::default()` matches serde defaults.
  EVIDENCE: Wave 5 review coupling tests; config validation on `Some` ranges.
  SCOPE: `telegnosis-cli` config and `cmd_listen`.

- CONSTRAINT: `print_message` and AI draft output sanitize terminal control/bidi characters via `sanitize_terminal` (`char::escape_default()` for Cc and bidi marks), preserving raw inbox envelope bytes. AI inbound `text` populated for `Text`, `AiRequest`, `AiResponse`; `docs/ai-stdio.md` documents exact `op`/`msg_id`/`type`/`sender`/`text`/`has_seed`/`has_readout` and `decision` (`reply_draft`, etc.) contract.
  EVIDENCE: `terminal_escape_and_control_chars_escaped_on_stdout`, `ai_stdio_contract_and_airequest_text_forwarded_to_script`.
  SCOPE: `telegnosis-cli` display/AI forwarding, `docs/ai-stdio.md`.

- CONSTRAINT: `validate_received` checks `created_ms < expires_ms`, rejects combined `FLAG_ENCRYPTED|FLAG_FRAGMENT`, runs `validate_payload_schema` for plain non-fragment non-encrypted envelopes BEFORE `guard.check(scoped_msg_key(sender, msg_id))` (scoped guard keys; no mutation on rejected schema). `ingest_inbound` checks outer `msg_type` and `session_id` match inner after reassembly while allowing relay-signed outer senders.
  EVIDENCE: `wave5_validate_received_created_schema_and_scoped_replay`, `outer_inner_fragment_type_and_session_mismatch_rejected`.
  SCOPE: `telegnosis-protocol` `validate_received`, `telegnosis-node` `ingest_inbound`.

- CONSTRAINT: `UdpTransport` receive buffer is `mtu + 1` and drops oversize datagrams inside `recv` loop (never truncating trailing bytes into a valid prefix and never returning Err that would kill `--once`). `SerialTransport` bounds plausible length prefixes and outbound frames by `min(mtu, MAX_SERIAL_FRAME)` (bogus 60,000 prefix on 256 MTU cannot swallow later valid frames). `send-seed` `seed` arg has `allow_hyphen_values = true`. `cmd_listen` exits non-zero on link closure (`Ok(None)` or `TransportError::Closed`) and exits 0 on Ctrl-C SIGINT. Tests using `posix_openpt` pass `O_CLOEXEC` so spawned child listeners do not hold master open.
  EVIDENCE: `appending_tail_to_mtu_sized_signed_envelope_never_accepted`, `oversize_datagram_dropped_not_truncated_into_valid_prefix`, `plausible_oversize_mtu_length_prefix_cannot_swallow_valid_frames`, `send_seed_negative_compact_without_double_dash`, `ctrl_c_listener_exits_zero`, `serial_hangup_link_closed_exits_nonzero`.
  SCOPE: `telegnosis-transport` UDP/serial, `telegnosis-cli`.

- CONSTRAINT: `with_transaction_timeout` rolls back BOTH persisted state AND local `seq` cursor `(seq_next, seq_remaining)` on error/persist failure so failed `send_payload` (e.g. `OutboxFull`) never desyncs local cursor from disk block high-water (no duplicate/non-monotonic seqs across handles). `seq` uses `seq_remaining` counter.
  EVIDENCE: `seq_cursor_rollback_after_outboxfull_never_duplicates_across_handles` (70 ACKs + concurrent handle send_text have unique monotonic seqs).
  SCOPE: `telegnosis-node` `with_transaction_timeout` and `alloc_seq_local`.

- CONSTRAINT: Node transactions and public/Drop claim release use bounded 2s jittered `try_lock` (1..4ms sleeps, `DEFAULT_LOCK_TIMEOUT_MS = 2_000`) rather than unbounded blocking `File::lock()` on async tasks (prevents indefinite SIGINT/timeout block if another process holds lock abnormally) or 200ms starvation (Drop no longer abandons claims under modest churn). Retry batch Phase 2 stops starting new entries once >=500ms batch time elapsed (bounds jammed serial stalls to ~one write deadline per pass) and releases unprocessed claims without attempts increments.
  EVIDENCE: `retry_batch_wall_budget_stops_starting_new_entries_and_releases_unprocessed`; Wave 6 lock tests pending independent stress in Wave 7.
  SCOPE: `telegnosis-node` lock acquisition, retry batch loop.

- CONSTRAINT: `state.json` replay persistence versioned `replay_version: 2` (scoped keys); legacy files lacking `replay_version >= 2` migrate raw msg_ids to `scoped_msg_key(sender, msg_id)` recovered from persisted inbox envelopes and omit unrecoverable legacy raw IDs without inserting dead raw keys. Loaded outbox frames validated with `!f.is_empty() && decode_envelope(f).is_ok()` before retry eligibility. Outbox `frames` and `seen_ids` deserialize via hand-written `serde::de::Visitor` (no `#[serde(untagged)]` `Content` recursion buffering; rejects nested structures in O(1) depth even on 128KB thread stacks) while still supporting legacy numeric `Vec<u8>` frames and `[hex, ts]` seen pairs.
  EVIDENCE: `legacy_raw_seen_ids_migrate_to_scoped_keys_using_inbox_sender`, `loaded_outbox_drops_empty_or_non_envelope_frames`, `legacy_and_canonical_frames_still_parse_via_direct_visitors`, `nested_bomb_in_untagged_fields_does_not_overflow_small_stack`.
  SCOPE: `telegnosis-node` persistence.

- CONSTRAINT: Fragment outer `msg_id` prefix = `fragment_group_prefix(inner msg_id, session_id)` (first 14 bytes of SHA-256 domain-separated over FULL inner msg_id and session_id), outer `FLAG_ACK_REQUESTED` cleared on outer fragment headers, `msg_id[14..16] == index`; receivers zero bytes 14..16 for group_id so wire-compatible and collision-free for structured inner IDs sharing first 14 bytes.
  EVIDENCE: `hashed_fragment_group_prefix_separates_msgids_differing_in_last_2_bytes` (interleaved A0,B0,A1,B1 both reassemble exact inner wires).
  SCOPE: `telegnosis-node` `build_frames_for_budget`, `telegnosis-protocol::crypto`.

- CONSTRAINT: `build_ack_payload` returns `ProtocolResult<Vec<u8>>` and rejects status > 1 matching `parse_ack`; `build_ai_payload` enforces body <= `MAX_PAYLOAD_LEN - 2` (4094); `validate_payload_schema` enforces `payload.len() <= MAX_PAYLOAD_LEN`. `BadCrc` display string is `"CRC-32 mismatch"` (crc32fast IEEE, not CRC32C). All crate manifests use `license = "LicenseRef-MITNCOAI-1.0"` matching root LICENSE; transport description lists loopback, UDP, lossy sim, serial (no TCP). `render_transport_label` renders transport kind from config key (`udp (network)` etc., not `unknown` for custom keys). `telegnosis pubkey` prints own public key and fingerprint read-only even if `identity.public` missing.
  EVIDENCE: `pubkey_command_recovers_key_when_public_file_missing`, `custom_transport_key_label_renders_kind_not_unknown`, `crate_manifest_licenses_match_root_license`; Lane D verbatim docs verification (operator-guide config step, hardware MTU 256 default, protocol sampler wire IDs 1..4 and count clamps and ack_burst 8, interstellar fragment math example, ai-stdio error string).
  SCOPE: `telegnosis-protocol`, `telegnosis-cli`, all crate manifests, docs.
- CONSTRAINT: `with_transaction_timeout` distinguishes missing `state.json` from an existing 0-byte file and fails closed with `state.json is empty` rather than resetting peers/inbox/outbox/replay and `seq`. `state.json` max size is 24 MiB; `PersistedState` vectors deserialize through bounded ring visitors (keeping newest within caps and filtering invalid inbox/outbox envelopes BEFORE ring eviction), `frames` capped at `MAX_FRAGMENTS` and `MAX_ENVELOPE_LEN` per frame, `seen_ids` capped at `REPLAY_CAPACITY`.
  EVIDENCE: `existing_empty_state_json_fails_closed_in_open_handle_transactions`, `bogus_persisted_inbox_and_oversized_vectors_bounded_and_filtered`.
  SCOPE: `telegnosis-node` persistence.

- CONSTRAINT: `Reassembler` global `max_entries` pressure evicts oldest group of an owner holding >1 partial group before evicting lone-group owners. `add_fragment_with_meta` enforces identical `meta` (`(msg_type, session_id, dest)`) across siblings; Node fragment ingest passes outer meta and at completion requires outer `msg_type`/`session_id`/`dest` == inner values. Arbitrary consistent outer group_id prefixes remain accepted on wire.
  EVIDENCE: `global_reassembly_cap_evicts_multi_group_owners_before_single_group_victim`, `fragment_with_meta_rejects_mismatched_sibling_metadata`, `fragment_sibling_outer_metadata_checked_without_corrupting_group`, `broadcast_outer_dest_cannot_wrap_unicast_inner`.
  SCOPE: `telegnosis-protocol::Reassembler`, `telegnosis-node` fragment ingest.

- CONSTRAINT: `validate_received` rejects flag bits outside `KNOWN_FLAGS_MASK` (`0x0F`); `decrypt_envelope_payload` runs `validate_payload_schema` on decrypted plaintext before returning.
  EVIDENCE: `validate_received_rejects_undefined_flag_bits`, `decrypt_envelope_payload_enforces_plaintext_payload_schema`.
  SCOPE: `telegnosis-protocol`.

- CONSTRAINT: `SerialTransport::recv` runs `resync_to_chain` on plausible under-MTU partial prefixes (`len <= effective_max_len`, `rx.len() < 4+len`) when a complete frame chain to buffer end exists behind the bogus prefix, preventing bit-flipped plausible prefixes from stalling frames. `loopback_pair_with_mtu` honors configured MTU and CLI loopback passes `t.mtu`.
  EVIDENCE: `plausible_under_mtu_bitflip_prefix_cannot_stall_valid_frames`, `loopback_with_mtu_reports_configured_mtu`.
  SCOPE: `telegnosis-transport` serial/loopback, `telegnosis-cli` transport open.

- CONSTRAINT: `telegnosis pubkey` uses `load_config_or_default` so explicit `--config`/env/broken configs error instead of silently falling back to `./telegnosis-node`. During non-`--once` `listen`, AI `on_message` runs on a single in-flight worker thread returning via `tokio::sync::oneshot` selected in main `select!` (never blocks recv, ACKs, retries, SIGINT; at most one AI call in flight; messages while busy skip AI). `--once` runs AI inline once before exit. `StdioAiAdapter` non-zero exit with empty or partial stdout returns `AiError::Unavailable`.
  EVIDENCE: `pubkey_rejects_broken_explicit_config_instead_of_silent_fallback`, `listen_with_slow_ai_never_blocks_sigint_or_inbound_acks`, `nonzero_exit_with_empty_or_partial_stdout_maps_to_unavailable`, `ai_stdio_contract_and_airequest_text_forwarded_to_script`.
  SCOPE: `telegnosis-cli` `listen`/`pubkey`, `telegnosis-ai` `stdio.rs`.
- CONSTRAINT: Outbox entries reaching `max_attempts`, past inner wire `expires_ms`, or older than 24h are marked `expired` during `retry_outbox` Phase 1 (retained for inspection, not retried; `is_entry_due` also checks wire expiry). `evict_expired_outbox` removes marked-expired entries before `send_payload` capacity check regardless of `transport_label` so label changes cannot permanently brick outbox. Public `Node::clear_outbox()` and CLI `telegnosis outbox clear` remove all pending entries. `CLAIM_LEASE_MS = 15_000` (15s).
  EVIDENCE: `label_mismatched_outbox_expires_by_message_ttl_and_clear_outbox_persists`, `outbox_retries_persist_and_expire` (expired entries marked, not dropped by retry), CLI `read_only_commands_work_with_dir_and_no_config_and_outbox_clear`.
  SCOPE: `telegnosis-node` outbox/ARQ, `telegnosis-cli` outbox commands.

- CONSTRAINT: Inbound persistence token budget on `Node`: `inbound_rate_per_minute` (default 240, 0 = unlimited) and `inbound_burst` (default 512) checked inside `with_transaction` AFTER duplicate early-return so duplicates never consume budget or write disk. `TransmissionCfg` `inbound_rate_per_minute`/`inbound_burst` optional overrides wired in `cmd_listen`.
  EVIDENCE: `inbound_rate_budget_throttles_fresh_writes_not_duplicates_and_zero_disables`.
  SCOPE: `telegnosis-node` ingest, `telegnosis-cli` config/listen.

- CONSTRAINT: `Node::create` uses bounded 10s `open_and_lock_exclusive` (`CREATE_LOCK_TIMEOUT_MS`); `timeout_ms == 0` means a single `try_lock` (never blocking `file.lock()`). `node.lock` opened with `O_NOFOLLOW`, mode 0600 on create, `is_file()` check. `open_regular_nonblocking` uses `O_NONBLOCK | O_NOFOLLOW` (symlinked `identity.secret` refused, target never chmodded). Lone non-empty `identity.public` without `state.json` is never deleted by self-heal (requires 0-byte public file or default-empty `state.json`); `load_node` checks `symlink_metadata`.
  EVIDENCE: `create_bounded_lock_symlink_secret_and_lone_public_protection`.
  SCOPE: `telegnosis-node` create/open/lock helpers, `telegnosis-cli` `load_node`.

- CONSTRAINT: `Seed` canonicalizes `-0.0` to `0.0` in `new`, `to_bytes`, `to_compact_string`, `to_exact_string` and provides `is_valid()` and `to_exact_string()` (exact roundtrip f64 string). CLI `seed generate` prints `to_exact_string()` on `seed:` line. `build_seed_payload` and `build_readout_payload` return `ProtocolResult<Vec<u8>>` and validate seed; readout builder caps `quantized.len() <= MAX_PAYLOAD_LEN - 29`. `validate_payload_schema` Beacon/Capability requires payload byte 0 == `PROTOCOL_VERSION` (1). `build_message` rejects `ttl_ms > 0` expiry saturation overflow.
  EVIDENCE: `seed_signed_zero_canonicalized_and_invalid_literals_rejected_by_builders`, `beacon_payload_version_schema_checked_and_message_expiry_overflow_rejected`, `seed_generate_printed_seed_line_roundtrips_exact_bytes`.
  SCOPE: `telegnosis-core` `Seed`, `telegnosis-protocol` payload/lib builders.

- CONSTRAINT: Read-only CLI commands (`peers list`, `messages list`/`show`, `outbox list`/`clear`, `pubkey`, `init`, `keys-generate`) use `load_config_or_default` so no-config `--dir` workflows work while broken explicit config still errors. `identity.public` remains informational; `pubkey` (from secret) is authoritative. README test counts must be computed excluding the child-process `deep_nest_probe_ignored_helper` summary line (count `: test` from `--list` minus the 1 ignored helper for passing count).
  EVIDENCE: `read_only_commands_work_with_dir_and_no_config_and_outbox_clear`; Wave 8 `--list` verification (164 default / 167 all-features passing, 1 ignored).
  SCOPE: `telegnosis-cli` read-only commands, README test coverage section.
- CONSTRAINT: `SerialTransport` plausible-incomplete resync (`len <= effective_max_len`, `rx.len() < 4+len`) NEVER scans interior offsets: it only checks a non-zero frame chain starting at offset 4 (`resync_after_incomplete_prefix` draining exactly 4 bytes) after 100ms of no new bytes (`incomplete_since` reset on any `Ok(n>0)` read, emitted frame, or `len > max` branch). `len == 0` prefixes popped as noise and excluded from `is_valid_chain_to_end`. `len > effective_max_len` keeps immediate `resync_to_chain`. This preserves both partial-frame integrity (interior-chain and zero-tail) and bogus-bitflip prefix recovery.
  EVIDENCE: `partial_legit_frame_with_interior_chain_or_zero_tail_not_torn`, `bogus_prefix_recovery_still_works_after_quiet_window`, `plausible_under_mtu_bitflip_prefix_cannot_stall_valid_frames`.
  SCOPE: `telegnosis-transport/src/serial.rs`.

- CONSTRAINT: `CLAIM_LEASE_MS = 30_000` and Phase 2 `send_frames` takes `Option<Instant>` deadline (`RETRY_PHASE2_BUDGET_MS = 5_000` from batch start), stopping between frames past budget so Phase 2 finishes well inside the 30s lease; Phase 3 `e.expired` ORs wire-expiry flag. `send_payload` never sets `FLAG_ACK_REQUESTED` or creates an `OutboxEntry` for `MessageType::Ack`. `allow_inbound` runs after Ack validation (so failed/unknown ACKs never spend inbound persistence tokens) before `replay.check`.
  EVIDENCE: `send_payload_ack_type_never_requests_ack_or_enters_outbox`, `invalid_acks_do_not_spend_inbound_persistence_budget`, `active_retry_lease_prevents_second_handle_duplicate_send_during_batch`.
  SCOPE: `telegnosis-node` ARQ/ingest.

- CONSTRAINT: `LossySimulator` uses `tokio::time::Instant` deadlines with `tokio::time::sleep`, bounded queues per direction (`MAX_PENDING_DELIVERIES = 16_384`, `MAX_PENDING_BYTES = 64 MiB`, overflow drops new frames), `self_alive`/`peer_alive` Arc flags with `Drop` marking side dead and clearing inbound queue: after peer drop `send` returns `TransportError::Closed`, `recv` returns `Ok(None)` when no immediate due frame, `status()` Down. `clear_pending()` clears BOTH inbound and outbound queues. CLI `"lossy"` transport config defaults unspecified impairment fields to 0 (not `mild()` values). `UdpTransport::bind` rejects mixed local/peer address families (`InvalidInput`) and enables `SO_BROADCAST` unconditionally; CLI `validated()` rejects mixed UDP address families.
  EVIDENCE: `peer_drop_closes_link_send_and_recv`, `clear_pending_drops_both_outbound_and_inbound`, `bounded_pending_queue_drops_overflow_without_unbounded_memory`, `udp_rejects_mixed_family_and_enables_broadcast_option`, `udp_validation_rejects_mixed_address_families_and_accepts_same_family`.
  SCOPE: `telegnosis-transport` lossy/udp, `telegnosis-cli` config validation/transport open.

- CONSTRAINT: `decrypt_envelope_payload_at(msg, secret, now)` evaluates expiry at caller-supplied clock; `decrypt_envelope_payload` delegates with `now_ms()`. `encrypt_with_identity` max plaintext is 4035 bytes (documented). `status = 1` Ack allowed by payload schema but intentionally rejected by Node ingest (constraint 109); docs state this explicitly.
  EVIDENCE: `decrypt_at_uses_caller_clock_and_encrypt_boundary_is_4035_bytes`.
  SCOPE: `telegnosis-protocol` encryption API, `docs/protocol.md`.
- CONSTRAINT: `SerialTransport` plausible-incomplete prefixes (`len <= effective_max_len`, `len != 0`, `rx.len() < 4+len`) NEVER scan interior offsets or interior chains while age < `MAX_INCOMPLETE_AGE` (1.5s). Age is keyed by exact front 4 bytes (`incomplete_prefix: Option<([u8;4], Instant)>`) and is NOT reset by new bytes arriving behind the same front header. At age >= 1.5s: try `resync_to_chain()` (jumps to non-zero chain to buffer end), else `drain(..4)` dropping only the suspect 4-byte header. `len == 0` popped 1 byte and excluded from chains.
  EVIDENCE: `offset4_crafted_inner_length_survives_partial_pause`, `bogus_under_mtu_prefix_with_trailing_noise_and_trickle_recovers_liveness`, `plausible_under_mtu_bitflip_prefix_cannot_stall_valid_frames`.
  SCOPE: `telegnosis-transport/src/serial.rs`.

- CONSTRAINT: Inbound Ack handling in `ingest_inbound` transaction: after status/signer/dest/sent_ids validation, `allow_write = node.allow_inbound(now)`. If `!allow_write && !has_target`, return `Ok((false, false))` BEFORE any mutation (no outbox/replay/memory change, no disk write). If `has_target` or `allow_write`, clear outbox, `replay.check`, upsert peer; only push inbox when `allow_write`; return `Ok((true, true))` so real outbox clears always persist. Non-Ack fresh messages check `allow_inbound` before `replay.check`/mutations.
  EVIDENCE: `valid_ack_clears_outbox_even_when_inbound_budget_exhausted`.
  SCOPE: `telegnosis-node` `ingest_inbound`.

- CONSTRAINT: `upsert_peer` rejects `name` >256 bytes (`InvalidPeerRef`); `upsert_peer_at` truncates UTF-8 safely at 256 bytes. Outbox `transport_label` truncated to 128 chars, `last_error` to 512 chars, and `valid_loaded_outbox_entry` bounds `msg_id_hex`/`transport_label`/`last_error` string lengths. `persist_state` refuses to serialize/write a file exceeding `MAX_STATE_FILE_BYTES` (24 MiB) so valid `state.json` can never self-lock via oversized write.
  EVIDENCE: `long_peer_name_rejected_and_transport_label_bounded`.
  SCOPE: `telegnosis-node` persistence/peers/outbox.

- CONSTRAINT: CLI config structs `Config`, `TransmissionCfg`, `TransportCfg`, `AiCfg` all use `#[serde(deny_unknown_fields)]`. Supported extra fields: `transmission.max_attempts: Option<u32>` (`1..=1000`, wired to `node.max_attempts` in send/listen), `ai.args: Vec<String>` (<=64 strings of <=4096 bytes, passed to `StdioAiAdapter::new`), `ai.timeout_ms: Option<u64>` (`10..=120_000`, applied via `.with_timeout`). `config-validate` positional `path` has `#[arg(conflicts_with = "config")]`. `messages list` `msg_id` column width `{:<32}`.
  EVIDENCE: `config_rejects_unknown_fields_and_validates_new_options_and_conflict`, `ai_args_and_timeout_run_interpreter_without_multiword_program`.
  SCOPE: `telegnosis-cli` config/commands, `docs/ai-stdio.md`, `docs/operator-guide.md`.
- CONSTRAINT: `SerialTransport` plausible-incomplete timer is an EPISODE timer `incomplete_since: Option<Instant>` started at first incomplete plausible header, NOT reset by new bytes behind same header OR by dropping suspect 4-byte headers within the episode; cleared only when a frame is emitted, `resync_to_chain()` succeeds, or buffer runs below 4 bytes (`len == 0` pop and `>max` pop do not reset episode). At episode age >= `MAX_INCOMPLETE_AGE` (1.5s) either `resync_to_chain()` (then clear timer) or `drain(..4)` immediately, bounded by `popped < 256` per pass with `yield_now()`.
  EVIDENCE: `ten_stalled_bogus_headers_do_not_multiply_episode_stall`, `partial_frame_pause_1_2s_completes_byte_exact_live_recv`.
  SCOPE: `telegnosis-transport/src/serial.rs`.

- CONSTRAINT: `StdioAiAdapter::finish_after_line` `Err(e)` branch uses `wait_briefly` grace of 10ms for `BadResponse` and `Duration::ZERO` (single `try_wait`) for timeout `Unavailable`, so deadline path stays within ~timeout + a few ms. `SamplerKind::from_str_opt` normalizes lowercase + `_` to `-` consistently. CLI `validate_count_for_kind` caps `HarmonicTripod` at `MAX_LINEAR_COUNT / 3` (349,525). `seed synthesize` and `send-seed` print `seed:` via `to_exact_string()` (`seed inspect` `compact:` label keeps lossy 6-decimal compact). `try_encode_envelope` exported as checked public encoder; `ReplayGuard::new(0)` documented to clamp to capacity 1. `docs/threat-model.md` accurately states old identity keys are not revoked, rotation on non-empty state requires moving state/public files, optional encryption is library-only (Node/CLI plaintext only), late frames accepted only within expiry, CRC covers header||payload||signature.
  EVIDENCE: `timeout_path_respects_deadline_without_50ms_extra_grace`, `seed_synthesize_seed_line_roundtrips_exact_digest_and_tripod_count_capped`, `try_encode_envelope_rejects_mismatched_payload_len_cleanly`.
  SCOPE: `telegnosis-ai`, `telegnosis-core`, `telegnosis-protocol`, `telegnosis-cli`, `docs/threat-model.md`.
- CONSTRAINT: `SerialTransport` partial tracking separates stall budget `INCOMPLETE_STALL_BUDGET = 1.5s` since last non-empty `io.read` (`last_progress` updated on every `Ok(n>0)` read) from hard max age `max_partial_age` default 15s (`with_max_partial_age` min 1s; CLI serial `max_partial_age_ms` 1000..=300000). Plausible incomplete branch drops/resyncs only when `stalled || too_old`, never scanning interior offsets before that; `PartialTracker` cleared on frame emit or `resync_to_chain` success or `rx.len() < 4`. Bare length-only framing saturation ambiguity (`bogus L` immediately followed by >=L bytes of valid frames) is documented as inherent physical framing limitation; Node CRC/Ed25519 + ARQ cover end-to-end recovery. `cmd_listen` retry timer block uses `tokio::select! { biased; _ = &mut ctrl_c => break, r = node.retry_outbox(&mut t) => ... }` so SIGINT is never queued behind a second lock wait.
  EVIDENCE: `slow_continuous_1200baud_trickle_frame_completes_exact`, `multi_pause_frame_with_total_span_over_1_5s_completes_exact`, `serial_max_partial_age_config_validation`.
  SCOPE: `telegnosis-transport/src/serial.rs`, `telegnosis-cli` `listen`/serial config.

- CONSTRAINT: CLI `listen`, `send-text`, `send-seed` use `load_config_or_default` and `resolve_transport_name` (`--transport` Option: explicit value else `"loopback"` key if present else single configured transport key else `"loopback"`). `open_transport_inner` synthesizes implicit loopback (`TransportCfg::default()`) when `"loopback"` requested and absent from `transports`. `TransportCfg` implements `Default` and has `max_partial_age_ms`. Prose/config NOTE refer to real subcommands `send-text`/`send-seed` (never `telegnosis send`).
  EVIDENCE: `listen_without_config_or_explicit_transport_uses_sensible_defaults`.
  SCOPE: `telegnosis-cli` transport resolution, `docs/operator-guide.md`.
- CONSTRAINT: `resolve_transport_name(cfg, requested: Option<&str>) -> Result<String>`: explicit `--transport` always honored; when omitted: `"loopback"` key if configured else `"loopback"` if `transports` is EMPTY else single transport key when `len == 1` else `bail!` listing sorted keys and telling operator to pass `--transport`. Never silently routes sends or bare `listen` on multi-non-loopback configs to unconnected implicit loopback. `render_transport_label` renders implicit `"loopback"` as `"loopback (in-process)"`. `cmd_listen` on loop exit when `ai_rx` is Some sets shared `ai_cancel_flag` and awaits worker `oneshot` up to 500ms; `StdioAiAdapter::with_cancel_flag` checks flag inside `unix_pipe_roundtrip` loop so `on_message` cleans up child process group + reaps direct child before worker exits. `setsid` session-group escapees remain a documented unmanaged boundary (operator cleanup).
  EVIDENCE: `send_without_transport_on_multi_non_loopback_config_errors_and_loopback_label_clean`, `listen_sigint_kills_and_reaps_inflight_ai_direct_child`.
  SCOPE: `telegnosis-cli` transport resolution/`listen` shutdown, `telegnosis-ai` `StdioAiAdapter`.

- CONSTRAINT: `Peer.beacon_count` uses `saturating_add(1)`. `self-test` check 3 is non-tautological `"digest varies by sampler"` (`a.digest != c.digest`, still 7 checks total so output `"7 passed"` unchanged) and loopback check uses non-panicking match. `simulate-demo` transport recv uses `demo_transport_recv` with 5s timeout returning `Err` (never `.unwrap()` panic or indefinite hang). Lossy harsh-profile section remains a cosmetic non-failing report as documented.
  EVIDENCE: `beacon_count_u64_max_saturates_without_overflow_panic`, `self_test_passes`, `simulate_demo_passes_without_network`.
  SCOPE: `telegnosis-node` beacon accounting, `telegnosis-cli` self-test/demo.
- CONSTRAINT: Non-outbox ACKs require a matching `sent_dests` recipient record (signer == recorded recipient); `sent_ids`-only legacy entries without `sent_dests` record are rejected with `UnknownAck` (never accepted into inbox without recipient binding). `listen --once` AI also runs on a worker thread returning via `oneshot` selected with `biased` `ctrl_c` first; on Ctrl-C sets `ai_cancel_flag` and awaits worker <=500ms so `--once` exits 0 promptly and reaps AI child. Multi-transport default-resolution error message says `multiple transports configured (...) without a default "loopback" key`.
  EVIDENCE: `ack_for_sent_ids_without_sent_dests_binding_is_rejected_not_accepted`, `listen_once_sigint_cancels_inline_ai_promptly_without_leaking_child`.
  SCOPE: `telegnosis-node` Ack validation, `telegnosis-cli` `--once` AI handling, `docs/protocol.md`, `docs/operator-guide.md`.
- CONSTRAINT: `fragment_payload` rejects `payload.len() > MAX_REASSEMBLY_BUFFER` (8192) with `PayloadTooLarge` and caps `chunk_limit` at `min(frame_payload_limit - 4, MAX_PAYLOAD_LEN - 4)` so direct callers never receive fragment sets that `Reassembler` or envelope codec reject. `MAX_FRAGMENTS` (64) fragment-count cap still applies.
  EVIDENCE: `fragment_payload_never_emits_unreceivable_or_unencodable_sets`.
  SCOPE: `telegnosis-protocol/src/fragment.rs`.
