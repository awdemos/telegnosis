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
