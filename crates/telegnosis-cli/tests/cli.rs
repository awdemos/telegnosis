use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_telegnosis"))
}

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "telegnosis-link-test-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cfg(dir: &Path) -> String {
    dir.join("telegnosis-link.config.json")
        .to_string_lossy()
        .to_string()
}

#[test]
fn seed_inspect_round_trip() {
    let out = bin().args(["seed-generate"]).output().unwrap();
    assert!(
        out.status.success(),
        "seed-generate: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.trim().starts_with("seed:"))
        .expect("seed line");
    let seed = line.trim().trim_start_matches("seed:").trim().to_string();
    let out = bin().args(["seed-inspect", &seed]).output().unwrap();
    assert!(
        out.status.success(),
        "seed-inspect: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn config_validate_loopback_example() {
    let dir = tmp_dir("validate");
    let cfg = cfg(&dir);
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/loopback.json");
    let mut s = std::fs::read_to_string(&src).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&s).unwrap();
    v["dir"] = serde_json::json!(dir.to_string_lossy().to_string());
    s = serde_json::to_string_pretty(&v).unwrap();
    std::fs::write(&cfg, s).unwrap();
    let out = bin().args(["config-validate", &cfg]).output().unwrap();
    assert!(
        out.status.success(),
        "config-validate: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn self_test_passes() {
    let out = bin().args(["self-test"]).output().unwrap();
    assert!(
        out.status.success(),
        "self-test stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("7 passed"), "self-test: {}", stdout);
}

#[test]
fn simulate_demo_passes_without_network() {
    let out = bin().args(["simulate-demo"]).output().unwrap();
    assert!(
        out.status.success(),
        "simulate-demo stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("demo PASS"), "simulate-demo: {}", stdout);
    assert!(
        stdout.contains("digest A=") && stdout.contains("digest B="),
        "digest agreement missing: {}",
        stdout
    );
}

fn write_udp_config(dir: &Path, local: &str, peer: &str, allow_send: bool) -> String {
    let cfg_path = cfg(dir);
    let json = serde_json::json!({
        "version": 1,
        "dir": dir.join("node").to_string_lossy().to_string(),
        "transmission": {
            "allow_send": allow_send,
            "rate_limit_per_minute": 60,
            "max_frame_size": 256,
            "duty_cycle_pct": 0
        },
        "transports": {
            "satellite": {
                "kind": "udp",
                "local": local,
                "peer": peer,
                "mtu": 256
            }
        },
        "ai": { "enabled": false, "program": null, "allow_transmission": false }
    });
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&json).unwrap()).unwrap();
    cfg_path
}

fn init_node_in(cfg_path: &str) -> String {
    let out = bin()
        .args(["--config", cfg_path, "init"])
        .output()
        .expect("run init");
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.contains("public key:"))
        .expect("public key line");
    line.split(':')
        .nth(1)
        .expect("pubkey value")
        .trim()
        .to_string()
}

#[test]
fn udp_two_process_send_listen_and_outbox_safety() {
    let base = tmp_dir("udp-e2e");
    let a_dir = base.join("a");
    let b_dir = base.join("b");
    std::fs::create_dir_all(&a_dir).unwrap();
    std::fs::create_dir_all(&b_dir).unwrap();

    // Pick two free UDP ports for the pair.
    let s1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_a = s1.local_addr().unwrap().to_string();
    let addr_b = s2.local_addr().unwrap().to_string();
    drop(s1);
    drop(s2);

    let cfg_a = write_udp_config(&a_dir, &addr_a, &addr_b, false);
    let cfg_b = write_udp_config(&b_dir, &addr_b, &addr_a, true);

    let pk_a = init_node_in(&cfg_a);
    let _pk_b = init_node_in(&cfg_b);

    // Receiver-only default: B is allowed to send, A is not. Verify A refuses to send.
    let refuse = bin()
        .args([
            "--config",
            &cfg_a,
            "send-text",
            "--to",
            &_pk_b,
            "--transport",
            "satellite",
            "should be refused",
        ])
        .output()
        .expect("send on receive-only node");
    assert!(!refuse.status.success(), "receive-only send must fail");

    let mut listener = bin()
        .args([
            "--config",
            &cfg_a,
            "listen",
            "--transport",
            "satellite",
            "--once",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn listener");

    // Retry sends every 150ms until listener binds and exits (avoids 200ms startup race).
    let long_message = "hello over satellite udp link ".repeat(12);
    let mut send_out = None;
    for _ in 0..40 {
        let out = bin()
            .args([
                "--config",
                &cfg_b,
                "send-text",
                "--to",
                &pk_a,
                "--transport",
                "satellite",
                &long_message,
            ])
            .output()
            .expect("send text");
        assert!(
            out.status.success(),
            "send failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        send_out = Some(out);
        std::thread::sleep(std::time::Duration::from_millis(150));
        if listener.try_wait().unwrap().is_some() {
            break;
        }
    }
    let _ = send_out;

    let output = {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some(_status) = listener.try_wait().unwrap() {
                break listener.wait_with_output().unwrap();
            }
            assert!(std::time::Instant::now() < deadline, "listener timed out");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };
    assert!(
        output.status.success(),
        "listener failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listen_stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        listen_stdout.contains(&long_message),
        "listener did not print reassembled text: {listen_stdout}"
    );

    // `messages list`, `messages show`, and nested `peers list` read persisted state.
    let list_out = bin()
        .args(["--config", &cfg_a, "messages", "list"])
        .output()
        .expect("messages list");
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("text"), "messages list: {list_stdout}");
    let msg_id = list_stdout
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .expect("msg id in list")
        .to_string();
    let show_out = bin()
        .args(["--config", &cfg_a, "messages", "show", &msg_id])
        .output()
        .expect("messages show");
    assert!(
        String::from_utf8_lossy(&show_out.stdout).contains(&long_message),
        "messages show failed: {}",
        String::from_utf8_lossy(&show_out.stdout)
    );
    let peers_out = bin()
        .args(["--config", &cfg_a, "peers", "list"])
        .output()
        .expect("peers list");
    assert!(
        String::from_utf8_lossy(&peers_out.stdout).contains("fingerprint"),
        "peers list failed"
    );

    // Transmitter side must enforce rate limits from config.
    let flood_cfg = write_udp_config(&b_dir, &addr_b, &addr_a, true);
    let mut f_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&flood_cfg).unwrap()).unwrap();
    f_v["transmission"]["rate_limit_per_minute"] = serde_json::json!(2);
    std::fs::write(&flood_cfg, serde_json::to_string_pretty(&f_v).unwrap()).unwrap();
    let mut rate_limited = false;
    for i in 0..4 {
        let r = bin()
            .args([
                "--config",
                &flood_cfg,
                "send-text",
                "--to",
                &pk_a,
                "--transport",
                "satellite",
                &format!("rate check {i}"),
            ])
            .output()
            .unwrap();
        if !r.status.success() {
            rate_limited = true;
            break;
        }
    }
    assert!(rate_limited, "expected rate limit to reject rapid sends");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn config_validate_rejects_bad_mtu_probabilities_latency_and_baud() {
    let base = tmp_dir("bad-configs");
    let mk = |transmission_extra: serde_json::Value, transport: serde_json::Value| {
        let mut cfg = serde_json::json!({
            "version": 1,
            "dir": base.join("node").to_string_lossy().to_string(),
            "transmission": transmission_extra,
            "transports": { "t": transport },
            "ai": { "enabled": false }
        });
        cfg["transmission"]["allow_send"] = serde_json::json!(false);
        cfg
    };
    let cases = [
        mk(
            serde_json::json!({"max_frame_size": 256}),
            serde_json::json!({"kind": "udp", "local": "127.0.0.1:0", "peer": "127.0.0.1:1", "mtu": 0}),
        ),
        mk(
            serde_json::json!({"max_frame_size": 256}),
            serde_json::json!({"kind": "udp", "local": "127.0.0.1:0", "peer": "127.0.0.1:1", "mtu": 10_000_000_000u64}),
        ),
        mk(
            serde_json::json!({"max_frame_size": 256}),
            serde_json::json!({"kind": "serial", "port": "/dev/null", "baud": 0, "mtu": 128}),
        ),
        mk(
            serde_json::json!({"max_frame_size": 256}),
            serde_json::json!({"kind": "lossy", "loss_pct": 5.0, "mtu": 256}),
        ),
        mk(
            serde_json::json!({"max_frame_size": 256}),
            serde_json::json!({"kind": "lossy", "corrupt_pct": -2.0, "mtu": 256}),
        ),
        mk(
            serde_json::json!({"max_frame_size": 256}),
            serde_json::json!({"kind": "lossy", "latency_ms": u64::MAX, "mtu": 256}),
        ),
    ];
    for (i, cfg) in cases.iter().enumerate() {
        let p = base.join(format!("bad-{i}.json"));
        std::fs::write(&p, serde_json::to_string(cfg).unwrap()).unwrap();
        let out = bin()
            .args(["config-validate", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!out.status.success(), "case {i} must be invalid: {cfg}");
    }
    // listen and send must also reject invalid configs (not just config-validate).
    let bad_mtu_cfg = base.join("bad-1.json");
    let out = bin()
        .args(["--config", bad_mtu_cfg.to_str().unwrap(), "listen"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "listen must reject invalid mtu config"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn listener_survives_hostile_signed_packets_and_only_delivers_valid_message() {
    use telegnosis_protocol::{build_message, MessageType};

    let base = tmp_dir("hostile-listen");
    let dir_a = base.join("a");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    let s1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_a = s1.local_addr().unwrap().to_string();
    let addr_b = s2.local_addr().unwrap().to_string();
    drop(s1);
    drop(s2);

    let cfg_a = write_udp_config(&dir_a, &addr_a, &addr_b, false);
    init_node_in(&cfg_a);

    let mut listener = bin()
        .args([
            "--config",
            &cfg_a,
            "listen",
            "--transport",
            "satellite",
            "--once",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn listener");
    std::thread::sleep(std::time::Duration::from_millis(200));

    // Fire hostile signed packets from arbitrary throwaway keys via raw UDP.
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target: std::net::SocketAddr = addr_a.parse().unwrap();
    let hostile_payloads: Vec<(MessageType, Vec<u8>)> = vec![
        (MessageType::Text, vec![0xFF, 0xFE, 0xFD]),
        (MessageType::SeedAnnouncement, vec![1, 2, 3]),
        (MessageType::Error, vec![1, 0xFF]),
    ];
    for (mt, pl) in hostile_payloads {
        let wire = build_message(
            mt,
            pl,
            &telegnosis_protocol::Identity::generate(),
            None,
            0,
            60_000,
            1,
            telegnosis_protocol::now_ms(),
        )
        .unwrap()
        .to_wire_bytes();
        sock.send_to(&wire, target).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(
        listener.try_wait().unwrap().is_none(),
        "listener must NOT exit on hostile packets"
    );

    // Now a real valid message should complete and exit --once cleanly with code 0.
    // Retry periodically in case the listener socket was still binding under load.
    let good = build_message(
        MessageType::Text,
        b"still alive after hostile traffic".to_vec(),
        &telegnosis_protocol::Identity::generate(),
        None,
        0,
        60_000,
        99,
        telegnosis_protocol::now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    sock.send_to(&good, target).unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut last_resend = std::time::Instant::now();
    let output = loop {
        if let Some(_s) = listener.try_wait().unwrap() {
            break listener.wait_with_output().unwrap();
        }
        if std::time::Instant::now() > deadline {
            let _ = listener.kill();
            panic!("listener did not deliver valid message after hostile traffic");
        }
        if last_resend.elapsed() >= std::time::Duration::from_millis(150) {
            let _ = sock.send_to(&good, target);
            last_resend = std::time::Instant::now();
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    };
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("still alive after hostile traffic"),
        "expected valid text in listener output: {stdout}"
    );

    let list_out = bin()
        .args(["--config", &cfg_a, "messages", "list"])
        .output()
        .unwrap();
    let list_text = String::from_utf8_lossy(&list_out.stdout);
    let count = list_text.lines().filter(|l| l.contains("text")).count();
    assert_eq!(
        count, 1,
        "only the valid text should be in inbox: {list_text}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn messages_show_skips_corrupt_and_never_displays_bad_signature() {
    use telegnosis_node::Node;
    use telegnosis_protocol::{encode_envelope, MessageHeader};

    let base = tmp_dir("show-tamper");
    let dir_a = base.join("a");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    let cfg_a = write_udp_config(&dir_a, "127.0.0.1:39901", "127.0.0.1:39902", false);
    init_node_in(&cfg_a);

    // Ingest one valid signed message via Node API so inbox has a real entry.
    let state_dir = dir_a.join("node");
    let mut node = Node::open(&state_dir).unwrap();
    let signer = telegnosis_protocol::Identity::generate();
    let valid_wire = build_text_envelope(&signer, node.identity().public, b"genuine stored text");
    node.handle_inbound(&valid_wire).expect("ingest valid");
    drop(node);

    // Prepend corrupt hex entries and a forged bad-signature entry with valid CRC.
    let forged_header = MessageHeader {
        version: 1,
        msg_type: telegnosis_protocol::MessageType::Text,
        flags: 0,
        msg_id: [0x77u8; 16],
        session_id: [0u8; 8],
        seq: 9,
        sender: signer.public,
        dest: telegnosis_node::Node::open(&state_dir)
            .unwrap()
            .identity()
            .public,
        created_ms: telegnosis_protocol::now_ms(),
        expires_ms: telegnosis_protocol::now_ms() + 60_000,
        payload_len: b"FORGED BODY".len() as u32,
    };
    let forged = encode_envelope(&forged_header, b"FORGED BODY", [0u8; 64]);

    let state_path = state_dir.join("state.json");
    let mut state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    let mut inbox = vec![
        serde_json::json!({"envelope_hex": "zz-not-hex", "received_ms": 1}),
        serde_json::json!({"envelope_hex": "abcd", "received_ms": 2}),
        serde_json::json!({"envelope_hex": hex::encode(&forged), "received_ms": 3}),
    ];
    inbox.extend(state["inbox"].as_array().unwrap().iter().cloned());
    state["inbox"] = serde_json::Value::Array(inbox);
    std::fs::write(&state_path, serde_json::to_string(&state).unwrap()).unwrap();

    // Lookup of genuine message succeeds despite corrupt earlier entries.
    let out = bin()
        .args([
            "--config",
            &cfg_a,
            "messages",
            "show",
            &hex::encode(valid_msg_id(&valid_wire)),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "messages show genuine failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("genuine stored text"));

    // Lookup of forged bad-signature message fails and never prints FORGED BODY.
    let forged_out = bin()
        .args([
            "--config",
            &cfg_a,
            "messages",
            "show",
            &hex::encode([0x77u8; 16]),
        ])
        .output()
        .unwrap();
    assert!(
        !forged_out.status.success(),
        "forged bad-signature message must not display"
    );
    assert!(!String::from_utf8_lossy(&forged_out.stdout).contains("FORGED BODY"));

    // messages list exits 0 and skips forged entry (only 1 valid text row).
    let list_out = bin()
        .args(["--config", &cfg_a, "messages", "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_s = String::from_utf8_lossy(&list_out.stdout);
    assert_eq!(
        list_s.lines().filter(|l| l.contains("text")).count(),
        1,
        "list: {list_s}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

fn build_text_envelope(id: &telegnosis_protocol::Identity, dest: [u8; 32], text: &[u8]) -> Vec<u8> {
    telegnosis_protocol::build_message(
        telegnosis_protocol::MessageType::Text,
        text.to_vec(),
        id,
        Some(dest),
        0,
        60_000,
        1,
        telegnosis_protocol::now_ms(),
    )
    .unwrap()
    .to_wire_bytes()
}

fn valid_msg_id(wire: &[u8]) -> [u8; 16] {
    telegnosis_protocol::decode_envelope(wire)
        .unwrap()
        .header
        .msg_id
}

#[test]
fn outbox_retries_not_starved_by_incoming_udp_flood() {
    let base = tmp_dir("retry-flood");
    let a_dir = base.join("a");
    std::fs::create_dir_all(&a_dir).unwrap();

    let peer_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_sock
        .set_read_timeout(Some(std::time::Duration::from_millis(50)))
        .unwrap();
    let peer_addr = peer_sock.local_addr().unwrap().to_string();

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let local_a = probe.local_addr().unwrap().to_string();
    drop(probe);

    let cfg_a = write_udp_config(&a_dir, &local_a, &peer_addr, true);
    init_node_in(&cfg_a);

    // Send initial direct message from A to peer_sock address (never ACKed).
    let to_pk_hex = hex::encode([0x42u8; 32]);
    let send_out = bin()
        .args([
            "--config",
            &cfg_a,
            "send-text",
            "--to",
            &to_pk_hex,
            "--transport",
            "satellite",
            "retry me",
        ])
        .output()
        .unwrap();
    assert!(
        send_out.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );

    // Drain initial frames received on peer_sock (with brief grace).
    std::thread::sleep(std::time::Duration::from_millis(100));
    let mut buf = [0u8; 2048];
    while peer_sock.recv_from(&mut buf).is_ok() {}

    // Start A listener (allow_send=true so timer-driven retries run).
    let mut listener = bin()
        .args(["--config", &cfg_a, "listen", "--transport", "satellite"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn listener");
    std::thread::sleep(std::time::Duration::from_millis(150));

    // Flood A with invalid datagrams at ~100 pkt/s from a separate thread while counting peer_sock.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let target: std::net::SocketAddr = local_a.parse().unwrap();
    let stop_c = stop.clone();
    let flood = std::thread::spawn(move || {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let junk = [0xAAu8; 64];
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = s.send_to(&junk, target);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });

    let start = std::time::Instant::now();
    let mut retry_datagrams = 0usize;
    while start.elapsed() < std::time::Duration::from_secs(8) {
        if peer_sock.recv_from(&mut buf).is_ok() {
            retry_datagrams += 1;
        }
        if retry_datagrams >= 1 {
            break;
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = flood.join();
    let _ = listener.kill();
    let _ = listener.wait();

    assert!(
        retry_datagrams >= 1,
        "expected at least one ARQ retransmission within 8s despite 100 pkt/s flood (got {retry_datagrams})"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn listener_reacks_duplicate_retransmission_without_duplicate_inbox() {
    use telegnosis_protocol::FLAG_ACK_REQUESTED;

    let base = tmp_dir("reak");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();

    // Bind sender-side socket first so B's config can send ACKs directly back to it.
    let sender_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender_sock
        .set_read_timeout(Some(std::time::Duration::from_secs(4)))
        .unwrap();
    let sender_addr = sender_sock.local_addr().unwrap().to_string();

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_local = probe.local_addr().unwrap().to_string();
    drop(probe);

    let cfg_b = write_udp_config(&dir_b, &b_local, &sender_addr, true);
    init_node_in(&cfg_b);
    let pk_b_hex = std::fs::read_to_string(dir_b.join("node/identity.public"))
        .unwrap()
        .trim()
        .to_string();
    let pk_b: [u8; 32] = hex::decode(pk_b_hex).unwrap().try_into().unwrap();

    let mut listener = bin()
        .args(["--config", &cfg_b, "listen", "--transport", "satellite"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn listener");

    let signer = telegnosis_protocol::Identity::generate();
    let wire = telegnosis_protocol::build_message(
        telegnosis_protocol::MessageType::Text,
        b"please ack reliably".to_vec(),
        &signer,
        Some(pk_b),
        FLAG_ACK_REQUESTED,
        60_000,
        7,
        telegnosis_protocol::now_ms(),
    )
    .unwrap()
    .to_wire_bytes();

    let target: std::net::SocketAddr = b_local.parse().unwrap();
    // Send repeatedly until first ACK arrives (handles listener socket bind timing).
    let mut ack1 = None;
    for _ in 0..30 {
        sender_sock.send_to(&wire, target).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(60));
        let mut buf = [0u8; 2048];
        if let Ok((n, _)) = sender_sock.recv_from(&mut buf) {
            ack1 = Some(buf[..n].to_vec());
            break;
        }
    }
    let ack1 = ack1.expect("first ACK received");
    let acked1 = parse_ack_id(&ack1).expect("ack1 msg_id matches");
    assert_eq!(acked1, valid_msg_id(&wire));

    // Simulate first ACK having been lost: send duplicate ARQ retransmission and expect a fresh ACK.
    sender_sock.send_to(&wire, target).unwrap();
    let mut second_ack_ok = false;
    for _ in 0..4 {
        let mut buf = [0u8; 2048];
        if let Ok((n, _)) = sender_sock.recv_from(&mut buf) {
            if let Some(id) = parse_ack_id(&buf[..n]) {
                if id == valid_msg_id(&wire) {
                    second_ack_ok = true;
                    break;
                }
            }
        }
    }

    let _ = listener.kill();
    let _ = listener.wait();
    assert!(
        second_ack_ok,
        "duplicate retransmission must trigger a fresh ACK"
    );

    // Inbox still contains the message only once.
    let state_raw = std::fs::read_to_string(dir_b.join("node/state.json")).unwrap();
    let state_v: serde_json::Value = serde_json::from_str(&state_raw).unwrap();
    assert_eq!(state_v["inbox"].as_array().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&base);
}

fn parse_ack_id(wire: &[u8]) -> Option<[u8; 16]> {
    let env = telegnosis_protocol::decode_envelope(wire).ok()?;
    if env.header.msg_type != telegnosis_protocol::MessageType::Ack {
        return None;
    }
    telegnosis_protocol::parse_ack(&env.payload)
        .ok()
        .map(|(id, _)| id)
}

#[test]
fn serial_example_configs_validate_and_tiny_mtu_rejected() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for ex in [
        "serial-radio.example.json",
        "serial-underwater.example.json",
    ] {
        let p = root.join("examples").join(ex);
        let out = bin()
            .args(["config-validate", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{ex} must validate: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    // Also mtu=128 now rejected by config-validate since <256.
    let base = tmp_dir("mtu128");
    let bad = base.join("bad128.json");
    let json = serde_json::json!({
        "version": 1,
        "transmission": {"allow_send": true, "max_frame_size": 128},
        "transports": {"radio": {"kind": "serial", "port": "/dev/null", "mtu": 128}},
        "ai": {"enabled": false}
    });
    std::fs::write(&bad, serde_json::to_string(&json).unwrap()).unwrap();
    let out = bin()
        .args(["config-validate", bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "mtu/max_frame_size 128 must be rejected"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn init_strict_config_errors_and_clean_default_fallback() {
    let base = tmp_dir("init-cfg");
    let sub1 = base.join("explicit-missing");
    std::fs::create_dir_all(&sub1).unwrap();
    let missing_cfg = sub1.join("nope.json");
    let out1 = bin()
        .current_dir(&sub1)
        .env_remove("TELEGNOSIS_LINK_CONFIG")
        .args(["--config", missing_cfg.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert!(
        !out1.status.success(),
        "explicit missing config must fail init"
    );
    assert!(
        !sub1.join("telegnosis-node").exists(),
        "must not create fallback dir on error"
    );

    let bad_cfg = sub1.join("bad.json");
    std::fs::write(&bad_cfg, "{not valid json").unwrap();
    let out2 = bin()
        .current_dir(&sub1)
        .env_remove("TELEGNOSIS_LINK_CONFIG")
        .args(["--config", bad_cfg.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert!(
        !out2.status.success(),
        "malformed explicit config must fail init"
    );
    assert!(!sub1.join("telegnosis-node").exists());

    // Invalid version config with valid JSON rejected too.
    let v2_cfg = sub1.join("v2.json");
    std::fs::write(
        &v2_cfg,
        serde_json::json!({"version": 2, "dir": "custom-dir"}).to_string(),
    )
    .unwrap();
    let out3 = bin()
        .current_dir(&sub1)
        .env_remove("TELEGNOSIS_LINK_CONFIG")
        .args(["--config", v2_cfg.to_str().unwrap(), "keys-generate"])
        .output()
        .unwrap();
    assert!(
        !out3.status.success(),
        "version 2 config must fail keys-generate"
    );
    assert!(!sub1.join("custom-dir").exists());

    // No config anywhere in clean CWD -> fallback default init works.
    let sub2 = base.join("no-config");
    std::fs::create_dir_all(&sub2).unwrap();
    let out4 = bin()
        .current_dir(&sub2)
        .env_remove("TELEGNOSIS_LINK_CONFIG")
        .arg("init")
        .output()
        .unwrap();
    assert!(
        out4.status.success(),
        "default init without config should succeed: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    assert!(sub2.join("telegnosis-node/identity.secret").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn listen_once_survives_duplicate_until_new_message() {
    let base = tmp_dir("once-dup");
    let dir_b = base.join("b");
    let dir_a = base.join("a");
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&dir_a).unwrap();

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b = write_udp_config(&dir_b, &b_addr, "127.0.0.1:9", true);
    init_node_in(&cfg_b);
    let pk_b: [u8; 32] = hex::decode(
        std::fs::read_to_string(dir_b.join("node/identity.public"))
            .unwrap()
            .trim(),
    )
    .unwrap()
    .try_into()
    .unwrap();

    let signer = telegnosis_protocol::Identity::generate();
    let mk_wire = |text: &str, seq: u32| {
        telegnosis_protocol::build_message(
            telegnosis_protocol::MessageType::Text,
            text.as_bytes().to_vec(),
            &signer,
            Some(pk_b),
            0,
            60_000,
            seq,
            telegnosis_protocol::now_ms(),
        )
        .unwrap()
        .to_wire_bytes()
    };
    let w1 = mk_wire("first original message", 1);
    let target: std::net::SocketAddr = b_addr.parse().unwrap();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

    // Deliver M once with a --once listener -> inbox now has 1 and replay guard knows M.
    let mut l1 = bin()
        .args([
            "--config",
            &cfg_b,
            "listen",
            "--transport",
            "satellite",
            "--once",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..30 {
        sock.send_to(&w1, target).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(60));
        if l1.try_wait().unwrap().is_some() {
            break;
        }
    }
    assert_eq!(
        l1.wait().unwrap().code(),
        Some(0),
        "first listener delivered once"
    );

    // Start second --once listener; replay M -> must re-ACK? flags 0 so no ack, must STAY ALIVE.
    let mut l2 = bin()
        .args([
            "--config",
            &cfg_b,
            "listen",
            "--transport",
            "satellite",
            "--once",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(250));
    for _ in 0..4 {
        sock.send_to(&w1, target).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(
        l2.try_wait().unwrap().is_none(),
        "listen --once must NOT exit on duplicate replay"
    );

    // Now send genuinely NEW message -> listener exits 0 with new text.
    let w2 = mk_wire("brand new message after dup", 2);
    for _ in 0..30 {
        sock.send_to(&w2, target).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(80));
        if l2.try_wait().unwrap().is_some() {
            break;
        }
    }
    let out = l2.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("brand new message after dup"));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn send_text_while_own_listener_holds_port_and_acks_clear_shared_outbox() {
    let base = tmp_dir("live-send");
    let a_dir = base.join("a");
    let b_dir = base.join("b");
    std::fs::create_dir_all(&a_dir).unwrap();
    std::fs::create_dir_all(&b_dir).unwrap();

    let s1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_a = s1.local_addr().unwrap().to_string();
    let addr_b = s2.local_addr().unwrap().to_string();
    drop(s1);
    drop(s2);

    let cfg_a = write_udp_config(&a_dir, &addr_a, &addr_b, true);
    let cfg_b = write_udp_config(&b_dir, &addr_b, &addr_a, true);
    init_node_in(&cfg_a);
    init_node_in(&cfg_b);
    let pk_b = std::fs::read_to_string(b_dir.join("node/identity.public"))
        .unwrap()
        .trim()
        .to_string();

    let mut la = bin()
        .args(["--config", &cfg_a, "listen", "--transport", "satellite"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut lb = bin()
        .args(["--config", &cfg_b, "listen", "--transport", "satellite"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    std::thread::sleep(std::time::Duration::from_millis(300));
    // While A's listener holds A's fixed UDP local port, send from A's config -> must succeed.
    let send_out = bin()
        .args([
            "--config",
            &cfg_a,
            "send-text",
            "--to",
            &pk_b,
            "--transport",
            "satellite",
            "live bidirectional send",
        ])
        .output()
        .unwrap();
    let rc = send_out.status.success();
    if !rc {
        let _ = la.kill();
        let _ = lb.kill();
        let _ = la.wait();
        let _ = lb.wait();
        panic!(
            "send-text while own listener runs failed: {}",
            String::from_utf8_lossy(&send_out.stderr)
        );
    }

    // B receives and ACKs; ACK reaches A's listener on A's fixed local port -> clears A's shared outbox.
    let state_a_path = a_dir.join("node/state.json");
    let mut cleared = false;
    for _ in 0..80 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(raw) = std::fs::read_to_string(&state_a_path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if v["outbox"]
                    .as_array()
                    .map(|a| a.is_empty())
                    .unwrap_or(false)
                {
                    cleared = true;
                    break;
                }
            }
        }
    }
    let _ = la.kill();
    let _ = lb.kill();
    let _ = la.wait();
    let _ = lb.wait();
    assert!(
        cleared,
        "A outbox must be cleared by ACK received by A's running listener"
    );

    let list_b = bin()
        .args(["--config", &cfg_b, "messages", "list"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&list_b.stdout).contains("text"));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn closed_stdout_pipe_and_unread_pipe_flood_do_not_crash_or_wedge_listener() {
    let base = tmp_dir("stdout-safe");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b = write_udp_config(&dir_b, &b_addr, "127.0.0.1:9", false);
    init_node_in(&cfg_b);
    let target: std::net::SocketAddr = b_addr.parse().unwrap();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let junk = [0x11u8; 64];

    // Case 1: reader end of stdout pipe dropped -> writes get EPIPE, listener must not panic.
    let mut l1 = bin()
        .args(["--config", &cfg_b, "listen", "--transport", "satellite"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(l1.stdout.take());
    for _ in 0..300 {
        sock.send_to(&junk, target).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(
        l1.try_wait().unwrap().is_none(),
        "listener must survive closed stdout pipe (no BrokenPipe panic)"
    );
    let _ = l1.kill();
    let _ = l1.wait();

    // Case 2: unread full 64KB stdout pipe -> coalesced reject logging must not fill pipe and starve recv.
    let mut l2 = bin()
        .args(["--config", &cfg_b, "listen", "--transport", "satellite"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // Keep l2.stdout held but NEVER read for a while; flood thousands of invalid datagrams.
    let stdout_keep = l2.stdout.take().unwrap();
    let out_vec = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    std::thread::scope(|s| {
        let out_shared = out_vec.clone();
        s.spawn(move || {
            use std::io::Read;
            let mut stdout_keep = stdout_keep;
            let mut buf = [0u8; 65536];
            while let Ok(n) = stdout_keep.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let mut g = out_shared.lock().unwrap();
                g.extend_from_slice(&buf[..n]);
            }
        });
        for _ in 0..8_000 {
            sock.send_to(&junk, target).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pk_b: [u8; 32] = hex::decode(
            std::fs::read_to_string(dir_b.join("node/identity.public"))
                .unwrap()
                .trim(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let valid = build_text_envelope(
            &telegnosis_protocol::Identity::generate(),
            pk_b,
            b"valid after flood",
        );
        for _ in 0..40 {
            sock.send_to(&valid, target).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
            if String::from_utf8_lossy(&out_vec.lock().unwrap()).contains("valid after flood") {
                break;
            }
        }
        let _ = l2.kill();
        let _ = l2.wait();
    });
    let collected_bytes = out_vec.lock().unwrap().clone();
    let text = String::from_utf8_lossy(&collected_bytes);
    assert!(
        text.contains("valid after flood"),
        "listener processed valid frame after flood with unread pipe: got {} bytes",
        collected_bytes.len()
    );
    let rejected_lines = text.matches("(rejected ").count();
    assert!(
        rejected_lines < 100,
        "rejection logs must be coalesced (got {rejected_lines} lines)"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn outbox_list_and_strict_empty_config_values() {
    let base = tmp_dir("outbox-list");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let cfg_b = write_udp_config(&dir_b, "127.0.0.1:39111", "127.0.0.1:39112", true);
    init_node_in(&cfg_b);
    let pk = hex::encode([0x42u8; 32]);
    let out = bin()
        .args([
            "--config",
            &cfg_b,
            "send-text",
            "--to",
            &pk,
            "--transport",
            "satellite",
            "queued entry",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let list = bin()
        .args(["--config", &cfg_b, "outbox", "list"])
        .output()
        .unwrap();
    assert!(list.status.success());
    assert!(String::from_utf8_lossy(&list.stdout).contains("msg_id"));
    let out_list = bin()
        .args(["--config", &cfg_b, "outbox-list"])
        .output()
        .unwrap();
    assert!(out_list.status.success());
    // Check the actual outbox msg_id is present in listing.
    let st: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir_b.join("node/state.json")).unwrap())
            .unwrap();
    let msg_id = st["outbox"][0]["msg_id_hex"].as_str().unwrap().to_string();
    assert!(
        String::from_utf8_lossy(&list.stdout).contains(&msg_id[..16]),
        "outbox list shows pending msg_id: {}",
        String::from_utf8_lossy(&list.stdout)
    );

    // Invalid empty values rejected by config-validate.
    let cases = [
        serde_json::json!({"version": 1, "dir": "", "transports": {}, "transmission": {"allow_send": false}, "ai": {"enabled": false}}),
        serde_json::json!({"version": 1, "transports": {"s": {"kind": "serial", "port": "  ", "mtu": 256}}, "transmission": {"allow_send": false}, "ai": {"enabled": false}}),
        serde_json::json!({"version": 1, "transports": {}, "transmission": {"allow_send": false}, "ai": {"enabled": true, "program": ""}}),
        serde_json::json!({"version": 1, "transports": {"u": {"kind": "udp", "local": "127.0.0.1:0", "peer": "127.0.0.1:4000", "mtu": 256}}, "transmission": {"allow_send": false}, "ai": {"enabled": false}}),
    ];
    for (i, c) in cases.iter().enumerate() {
        let p = base.join(format!("empty-{i}.json"));
        std::fs::write(&p, serde_json::to_string(c).unwrap()).unwrap();
        let r = bin()
            .args(["config-validate", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!r.status.success(), "case {i} must be invalid");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn terminal_escape_and_control_chars_escaped_on_stdout() {
    use telegnosis_node::Node;
    let base = tmp_dir("ansi");
    let dir_a = base.join("a");
    std::fs::create_dir_all(&dir_a).unwrap();
    let cfg_a = write_udp_config(&dir_a, "127.0.0.1:39211", "127.0.0.1:39212", false);
    init_node_in(&cfg_a);

    let state_dir = dir_a.join("node");
    let mut node = Node::open(&state_dir).unwrap();
    let pk = node.identity().public;
    let signer = telegnosis_protocol::Identity::generate();
    let evil_text = "\u{1b}]52;c;Q0xJUEJPQVJE\u{7}\u{1b}[2Jspoof line\nforged msg_id: deadbeef";
    let wire = telegnosis_protocol::build_message(
        telegnosis_protocol::MessageType::Text,
        evil_text.as_bytes().to_vec(),
        &signer,
        Some(pk),
        0,
        60_000,
        1,
        telegnosis_protocol::now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    node.handle_inbound(&wire).unwrap();
    drop(node);

    let msg_id = valid_msg_id(&wire);
    let show = bin()
        .args(["--config", &cfg_a, "messages", "show", &hex::encode(msg_id)])
        .output()
        .unwrap();
    assert!(show.status.success());
    assert!(
        !show.stdout.contains(&0x1bu8),
        "raw ESC byte must NOT reach terminal"
    );
    assert!(
        !show.stdout.contains(&0x07u8),
        "raw BEL byte must NOT reach terminal"
    );
    let s = String::from_utf8_lossy(&show.stdout);
    assert!(
        s.contains("forged msg_id: deadbeef")
            && s.lines().all(|l| !l.starts_with("forged msg_id:")),
        "embedded newline must be escaped so log headers cannot be forged: {s}"
    );
    assert!(
        s.contains("\\u{1b}") || s.contains("\\x1b"),
        "ESC shown as visible escape: {s}"
    );

    // Raw bytes preserved in inbox for programmatic consumers.
    let st: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(state_dir.join("state.json")).unwrap())
            .unwrap();
    let env_hex = st["inbox"][0]["envelope_hex"].as_str().unwrap();
    let raw_env = telegnosis_protocol::decode_envelope(&hex::decode(env_hex).unwrap()).unwrap();
    assert!(
        raw_env.payload.windows(1).any(|w| w == [0x1b]),
        "raw inbox envelope retains original bytes"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn send_seed_negative_compact_without_double_dash() {
    let base = tmp_dir("negseed");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let recv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    recv_sock
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let peer_addr = recv_sock.local_addr().unwrap().to_string();

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let local_b = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b = write_udp_config(&dir_b, &local_b, &peer_addr, true);
    init_node_in(&cfg_b);

    let neg = "-0.25,-0.1,1.5";
    let out = bin()
        .args([
            "--config",
            &cfg_b,
            "send-seed",
            "--to",
            &hex::encode([0x33u8; 32]),
            "--transport",
            "satellite",
            neg,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "negative compact seed without -- must parse: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Find the SeedAnnouncement among frames received (unfragmented small seed frame).
    let mut buf = [0u8; 2048];
    let mut found_seed = None;
    for _ in 0..10 {
        if let Ok((n, _)) = recv_sock.recv_from(&mut buf) {
            if let Ok(env) = telegnosis_protocol::decode_envelope(&buf[..n]) {
                if let Ok(ann) = telegnosis_protocol::parse_seed_announcement(&env.payload) {
                    found_seed = Some(ann.seed);
                    break;
                }
            }
        }
    }
    let got_seed = found_seed.expect("receiver got SeedAnnouncement");
    assert!((got_seed.cx - (-0.25)).abs() < 1e-9);
    assert!((got_seed.cy - (-0.1)).abs() < 1e-9);
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn ai_stdio_contract_and_airequest_text_forwarded_to_script() {
    use std::os::unix::fs::PermissionsExt;
    use telegnosis_protocol::{build_ai_payload, MessageType};

    let base = tmp_dir("ai-contract");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_local = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b_path = write_udp_config(&dir_b, &b_local, "127.0.0.1:9", false);
    let captured_path = base.join("captured.jsonl");
    let script_path = base.join("fake-ai.sh");
    let script_body = format!(
        "#!/bin/sh\ncat > \"{}\"\nprintf '{{\"decision\":\"ignore\"}}\\n'\n",
        captured_path.to_str().unwrap()
    );
    std::fs::write(&script_path, script_body).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_b_path).unwrap()).unwrap();
    cfg_v["ai"] = serde_json::json!({
        "enabled": true,
        "program": script_path.to_string_lossy().to_string(),
        "allow_transmission": false
    });
    std::fs::write(&cfg_b_path, serde_json::to_string(&cfg_v).unwrap()).unwrap();
    init_node_in(&cfg_b_path);
    let pk_b: [u8; 32] = hex::decode(
        std::fs::read_to_string(dir_b.join("node/identity.public"))
            .unwrap()
            .trim(),
    )
    .unwrap()
    .try_into()
    .unwrap();

    let mut listener = bin()
        .args([
            "--config",
            &cfg_b_path,
            "listen",
            "--transport",
            "satellite",
            "--once",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let payload = build_ai_payload("summarize this request body").unwrap();
    let wire = telegnosis_protocol::build_message(
        MessageType::AiRequest,
        payload,
        &telegnosis_protocol::Identity::generate(),
        Some(pk_b),
        0,
        60_000,
        1,
        telegnosis_protocol::now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target: std::net::SocketAddr = b_local.parse().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    while std::time::Instant::now() < deadline {
        sock.send_to(&wire, target).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(120));
        if listener.try_wait().unwrap().is_some() {
            break;
        }
    }
    let st = listener.wait().unwrap();
    assert!(
        st.success(),
        "AI listener --once should complete on valid AiRequest"
    );
    let captured = std::fs::read_to_string(&captured_path).expect("script captured stdin request");
    let v: serde_json::Value = serde_json::from_str(captured.lines().next().unwrap()).unwrap();
    assert_eq!(v["op"], "on_message");
    assert_eq!(v["type"], 4);
    assert_eq!(
        v["text"], "summarize this request body",
        "AiRequest body decoded into text field per docs/ai-stdio.md"
    );
    assert!(
        v.get("msg_id").is_some()
            && v.get("sender").is_some()
            && v.get("has_seed").is_some()
            && v.get("has_readout").is_some()
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn ctrl_c_listener_exits_zero() {
    let base = tmp_dir("sigint");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    // local port 0 rejected by validation now -> use free nonzero port
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_local = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b = write_udp_config(&dir_b, &b_local, "127.0.0.1:9", false);
    init_node_in(&cfg_b);

    let mut child = bin()
        .args(["--config", &cfg_b, "listen", "--transport", "satellite"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let pid_str = child.id().to_string();
    let kill_rc = std::process::Command::new("kill")
        .args(["-INT", &pid_str])
        .status()
        .unwrap();
    assert!(kill_rc.success());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Some(st) = child.try_wait().unwrap() {
            assert!(
                st.success(),
                "SIGINT graceful shutdown must exit 0, got {st}"
            );
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("listener did not exit within 5s after SIGINT");
}

#[cfg(all(target_os = "linux", feature = "serial"))]
#[test]
fn serial_hangup_link_closed_exits_nonzero() {
    use std::fs::File;
    use std::os::fd::FromRawFd;

    let base = tmp_dir("serial-hup");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();

    // SAFETY: allocate PTY master/slave path via libc with owned File.
    let (master, slave_path) = unsafe {
        let mfd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        assert!(mfd >= 0);
        let mf = File::from_raw_fd(mfd);
        assert_eq!(libc::grantpt(mfd), 0);
        assert_eq!(libc::unlockpt(mfd), 0);
        let mut n: libc::c_int = 0;
        assert_eq!(libc::ioctl(mfd, libc::TIOCGPTN, &mut n), 0);
        (mf, format!("/dev/pts/{n}"))
    };

    let mut cfg_val: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(examples_dir().join("serial-radio.example.json")).unwrap(),
    )
    .unwrap();
    cfg_val["dir"] = serde_json::json!(dir_b.join("node").to_string_lossy().to_string());
    cfg_val["transports"]["radio"]["port"] = serde_json::json!(slave_path);
    let cfg_p = cfg(&dir_b);
    std::fs::write(&cfg_p, serde_json::to_string(&cfg_val).unwrap()).unwrap();
    init_node_in(&cfg_p);

    let mut child = bin()
        .args([
            "--config",
            &cfg_p,
            "listen",
            "--transport",
            "radio",
            "--once",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(400));
    drop(master); // close PTY master -> link hangup

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
    while std::time::Instant::now() < deadline {
        if let Some(st) = child.try_wait().unwrap() {
            assert!(
                !st.success(),
                "link hangup must exit non-zero to distinguish from Ctrl-C"
            );
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("serial hangup listener did not exit within 6s");
}

#[cfg(all(target_os = "linux", feature = "serial"))]
fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

#[test]
fn pubkey_command_recovers_key_when_public_file_missing() {
    let base = tmp_dir("pubkey-cmd");
    let dir_a = base.join("a");
    std::fs::create_dir_all(&dir_a).unwrap();
    let cfg_a = write_udp_config(&dir_a, "127.0.0.1:39301", "127.0.0.1:39302", false);
    init_node_in(&cfg_a);

    // Simulate crash after secret install but before identity.public write.
    std::fs::remove_file(dir_a.join("node/identity.public")).unwrap();
    let out = bin().args(["--config", &cfg_a, "pubkey"]).output().unwrap();
    assert!(
        out.status.success(),
        "pubkey works when identity.public missing: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected_pk = hex::encode(
        telegnosis_protocol::Identity::from_secret(
            std::fs::read(dir_a.join("node/identity.secret"))
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .public,
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains(&expected_pk));
    // Read-only command: does not write identity.public (works on read-only mounts too).
    assert!(!dir_a.join("node/identity.public").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn custom_transport_key_label_renders_kind_not_unknown() {
    let base = tmp_dir("label");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let cfg_b = write_udp_config(&dir_b, "127.0.0.1:39311", "127.0.0.1:39312", true);
    init_node_in(&cfg_b);
    let out = bin()
        .args([
            "--config",
            &cfg_b,
            "send-text",
            "--to",
            &hex::encode([0x55u8; 32]),
            "--transport",
            "satellite",
            "label check",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("transport: udp (network)"),
        "expected kind label, got: {s}"
    );
    assert!(
        !s.contains("transport: unknown"),
        "must not print unknown for custom key"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn crate_manifest_licenses_match_root_license() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lic = std::fs::read_to_string(root.join("LICENSE")).unwrap();
    assert!(lic.contains("SPDX-License-Identifier: LicenseRef-MITNCOAI-1.0"));
    for crate_name in [
        "telegnosis-core",
        "telegnosis-protocol",
        "telegnosis-transport",
        "telegnosis-node",
        "telegnosis-ai",
        "telegnosis-cli",
    ] {
        let toml =
            std::fs::read_to_string(root.join(format!("crates/{crate_name}/Cargo.toml"))).unwrap();
        assert!(
            toml.contains("license = \"LicenseRef-MITNCOAI-1.0\""),
            "{crate_name} manifest license must match root LICENSE"
        );
    }
}

#[test]
fn pubkey_rejects_broken_explicit_config_instead_of_silent_fallback() {
    let base = tmp_dir("pubkey-cfg-strict");
    let default_init = bin().current_dir(&base).arg("init").output().unwrap();
    assert!(default_init.status.success());

    let broken = base.join("broken.json");
    std::fs::write(&broken, "{\"version\":1, BROKEN").unwrap();
    let broken_s = broken.to_string_lossy().to_string();
    let out = bin()
        .current_dir(&base)
        .args(["--config", &broken_s, "pubkey"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "pubkey with broken explicit --config must fail, stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("public key:"));

    let missing_s = base.join("missing.json").to_string_lossy().to_string();
    let out2 = bin()
        .current_dir(&base)
        .args(["--config", &missing_s, "pubkey"])
        .output()
        .unwrap();
    assert!(!out2.status.success());
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn listen_with_slow_ai_never_blocks_sigint_or_inbound_acks() {
    use std::os::unix::fs::PermissionsExt;
    use telegnosis_protocol::{build_text_payload, MessageType, FLAG_ACK_REQUESTED};

    let base = tmp_dir("slow-ai-listen");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_local = probe.local_addr().unwrap().to_string();
    drop(probe);
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_local = sock.local_addr().unwrap().to_string();
    let cfg_b_path = write_udp_config(&dir_b, &b_local, &sock_local, true);
    let script_path = base.join("slow-ai.sh");
    std::fs::write(
        &script_path,
        "#!/bin/sh\nread line; sleep 15; printf '{\"decision\":\"ignore\"}\\n'\n",
    )
    .unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_b_path).unwrap()).unwrap();
    cfg_v["ai"] = serde_json::json!({
        "enabled": true,
        "program": script_path.to_string_lossy().to_string(),
        "allow_transmission": false
    });
    std::fs::write(&cfg_b_path, serde_json::to_string(&cfg_v).unwrap()).unwrap();
    let pk_b_hex = init_node_in(&cfg_b_path);
    let pk_b: [u8; 32] = hex::decode(pk_b_hex.trim()).unwrap().try_into().unwrap();

    let mut child = bin()
        .args([
            "--config",
            &cfg_b_path,
            "listen",
            "--transport",
            "satellite",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));

    let sender_id = telegnosis_protocol::Identity::generate();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(2_500)))
        .unwrap();
    let target: std::net::SocketAddr = b_local.parse().unwrap();

    let send_text = |text: &str| {
        let wire = telegnosis_protocol::build_message(
            MessageType::Text,
            build_text_payload(text),
            &sender_id,
            Some(pk_b),
            FLAG_ACK_REQUESTED,
            60_000,
            1,
            telegnosis_protocol::now_ms(),
        )
        .unwrap()
        .to_wire_bytes();
        sock.send_to(&wire, target).unwrap();
    };

    sock.set_read_timeout(Some(std::time::Duration::from_millis(400)))
        .unwrap();
    let mut got_ack1 = false;
    for _ in 0..8 {
        send_text("first message");
        let mut buf = [0u8; 4096];
        if sock.recv_from(&mut buf).is_ok() {
            got_ack1 = true;
            break;
        }
    }
    sock.set_read_timeout(Some(std::time::Duration::from_millis(2_500)))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));

    let t2 = std::time::Instant::now();
    send_text("second message while ai busy");
    let mut buf = [0u8; 4096];
    let ack2_res = sock.recv_from(&mut buf);
    let ack2_ms = t2.elapsed().as_millis();

    let pid_str = child.id().to_string();
    let _ = std::process::Command::new("kill")
        .args(["-INT", &pid_str])
        .status();
    let sig_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut exit_ok = false;
    while std::time::Instant::now() < sig_deadline {
        if let Some(st) = child.try_wait().unwrap() {
            exit_ok = st.success();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&base);

    assert!(got_ack1, "initial ACK must arrive");
    assert!(
        ack2_res.is_ok(),
        "second ACK must not be blocked by slow AI"
    );
    assert!(ack2_ms < 2_500, "second ACK took {ack2_ms}ms");
    assert!(
        exit_ok,
        "SIGINT must stop listener within 3s despite slow AI"
    );
}

#[test]
fn read_only_commands_work_with_dir_and_no_config_and_outbox_clear() {
    let base = tmp_dir("ro-noconfig-outbox-clear");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env_bin = |args: &[&str]| {
        bin()
            .current_dir(&base)
            .env("HOME", &home)
            .env_remove("TELEGNOSIS_LINK_CONFIG")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(env_bin(&["--dir", "nA", "init"]).status.success());
    for sub in [
        &["--dir", "nA", "peers", "list"][..],
        &["--dir", "nA", "messages", "list"][..],
        &["--dir", "nA", "outbox", "list"][..],
        &["--dir", "nA", "peers-list"][..],
        &["--dir", "nA", "messages-list"][..],
        &["--dir", "nA", "outbox-list"][..],
        &["--dir", "nA", "pubkey"][..],
    ] {
        let out = env_bin(sub);
        assert!(
            out.status.success(),
            "command {sub:?} failed without config: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Populate a real outbox over UDP (send_to succeeds even with no peer listening).
    let dir_b = base.join("send-node");
    std::fs::create_dir_all(&dir_b).unwrap();
    // validation rejects local port 0, so pick a free fixed local port.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let local_addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b = write_udp_config(&dir_b, &local_addr, "127.0.0.1:9", true);
    init_node_in(&cfg_b);
    let to_pk = hex::encode(telegnosis_protocol::Identity::generate().public);
    let to_s = to_pk.as_str();
    let cfg_s = cfg_b.as_str();
    let send = bin()
        .args([
            "--config",
            cfg_s,
            "send-text",
            "--to",
            to_s,
            "queued",
            "--transport",
            "satellite",
        ])
        .output()
        .unwrap();
    assert!(
        send.status.success(),
        "send-text failed: {}",
        String::from_utf8_lossy(&send.stderr)
    );
    let listed = bin()
        .args(["--config", cfg_s, "outbox", "list"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&listed.stdout).contains("next_retry"));

    let cleared = bin()
        .args(["--config", cfg_s, "outbox", "clear"])
        .output()
        .unwrap();
    assert!(cleared.status.success());
    let listed2 = bin()
        .args(["--config", cfg_s, "outbox", "list"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&listed2.stdout).contains("(outbox empty)"));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn seed_generate_printed_seed_line_roundtrips_exact_bytes() {
    let out = bin().arg("seed-generate").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let seed_str = stdout
        .lines()
        .find(|l| l.starts_with("seed:"))
        .unwrap()
        .trim_start_matches("seed:")
        .trim();
    let bytes_hex = stdout
        .lines()
        .find(|l| l.starts_with("bytes:"))
        .unwrap()
        .trim_start_matches("bytes:")
        .trim();
    let parsed = telegnosis_core::seed::Seed::from_compact_string(seed_str).unwrap();
    assert_eq!(hex::encode(parsed.to_bytes()), bytes_hex);
}

#[test]
fn udp_validation_rejects_mixed_address_families_and_accepts_same_family() {
    let base = tmp_dir("udp-family-cfg");
    for (local, peer, ok) in [
        ("0.0.0.0:12345", "[::1]:12346", false),
        ("[::]:12345", "127.0.0.1:12346", false),
        ("127.0.0.1:12345", "127.0.0.1:12346", true),
        ("0.0.0.0:12345", "255.255.255.255:12346", true),
    ] {
        let p = base.join(format!(
            "cfg-{}.json",
            local.replace([':', '.', '[', ']'], "_")
        ));
        let json = serde_json::json!({
            "version": 1,
            "dir": base.join("node").to_string_lossy(),
            "transports": {"u": {"kind": "udp", "local": local, "peer": peer, "mtu": 256}},
            "transmission": {"allow_send": false},
            "ai": {"enabled": false}
        });
        std::fs::write(&p, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
        let out = bin()
            .args(["--config", p.to_str().unwrap(), "config-validate"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            ok,
            "local={local} peer={peer} expected ok={ok}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn config_rejects_unknown_fields_and_validates_new_options_and_conflict() {
    let base = tmp_dir("cfg-deny-unknown");
    std::fs::create_dir_all(&base).unwrap();
    let write_cfg = |name: &str, mut v: serde_json::Value| {
        v["dir"] = serde_json::Value::String(base.join("node").to_string_lossy().into_owned());
        let p = base.join(name);
        std::fs::write(&p, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
        p
    };
    let valid = serde_json::json!({
        "version": 1,
        "transmission": {"allow_send": false, "max_attempts": 7},
        "transports": {"l": {"kind": "lossy", "mtu": 256, "loss_pct": 0.2}},
        "ai": {"enabled": false, "args": ["-u", "script.py"], "timeout_ms": 5000}
    });
    let p_ok = write_cfg("ok.json", valid.clone());
    assert!(bin()
        .args(["--config", p_ok.to_str().unwrap(), "config-validate"])
        .output()
        .unwrap()
        .status
        .success());

    for (name, bad) in [
        (
            "typo1.json",
            serde_json::json!({"version":1, "transmission":{"allowSend": true}}),
        ),
        (
            "typo2.json",
            serde_json::json!({"version":1, "transports":{"l":{"kind":"lossy","loss_pet":0.9}}}),
        ),
        (
            "typo3.json",
            serde_json::json!({"version":1, "ai":{"enabled":false, "unk":1}}),
        ),
        (
            "max0.json",
            serde_json::json!({"version":1, "transmission":{"max_attempts": 0}}),
        ),
        (
            "to5.json",
            serde_json::json!({"version":1, "ai":{"timeout_ms": 5}}),
        ),
        (
            "tohi.json",
            serde_json::json!({"version":1, "ai":{"timeout_ms": 200000}}),
        ),
    ] {
        let pb = write_cfg(name, bad);
        let out = bin()
            .args(["--config", pb.to_str().unwrap(), "config-validate"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{name} should fail validation");
    }

    let out_conflict = bin()
        .args([
            "--config",
            p_ok.to_str().unwrap(),
            "config-validate",
            "--config",
            p_ok.to_str().unwrap(),
            p_ok.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out_conflict.status.success(),
        "duplicate --config or positional conflict must fail"
    );

    let out_pos_flag = bin()
        .args([
            "config-validate",
            "--config",
            p_ok.to_str().unwrap(),
            p_ok.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out_pos_flag.status.success(),
        "positional path with --config must conflict"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn ai_args_and_timeout_run_interpreter_without_multiword_program() {
    let base = tmp_dir("ai-args-timeout");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_local = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b_path = write_udp_config(&dir_b, &b_local, "127.0.0.1:9", false);
    let mut cfg_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_b_path).unwrap()).unwrap();
    cfg_v["ai"] = serde_json::json!({
        "enabled": true,
        "program": "/bin/sh",
        "args": ["-c", "cat >/dev/null; printf '{\"decision\":\"reply_draft\",\"text\":\"shell draft ok\"}\\n'"],
        "timeout_ms": 5000,
        "allow_transmission": false
    });
    std::fs::write(&cfg_b_path, serde_json::to_vec(&cfg_v).unwrap()).unwrap();
    init_node_in(&cfg_b_path);
    let pk_b: [u8; 32] = hex::decode(
        std::fs::read_to_string(dir_b.join("node/identity.public"))
            .unwrap()
            .trim(),
    )
    .unwrap()
    .try_into()
    .unwrap();

    let mut child = bin()
        .args([
            "--config",
            &cfg_b_path,
            "listen",
            "--transport",
            "satellite",
            "--once",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let wire = telegnosis_protocol::build_message(
        telegnosis_protocol::MessageType::Text,
        telegnosis_protocol::build_text_payload("trigger shell"),
        &telegnosis_protocol::Identity::generate(),
        Some(pk_b),
        0,
        60_000,
        1,
        telegnosis_protocol::now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target: std::net::SocketAddr = b_local.parse().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        sock.send_to(&wire, target).unwrap();
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("shell draft ok"),
        "expected AI draft via args script, stdout: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn seed_synthesize_seed_line_roundtrips_exact_digest_and_tripod_count_capped() {
    let out = bin()
        .args([
            "seed",
            "synthesize",
            "0.285123456789,0.0123456789,1.23456789",
            "--sampler",
            "vogel-spiral",
            "--count",
            "16",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let seed_line = text
        .lines()
        .find(|l| l.starts_with("seed:"))
        .unwrap()
        .trim_start_matches("seed:")
        .trim()
        .to_string();
    let digest1 = text
        .lines()
        .find(|l| l.starts_with("digest:"))
        .unwrap()
        .to_string();

    let out2 = bin()
        .args([
            "seed",
            "synthesize",
            &seed_line,
            "--sampler",
            "vogel-spiral",
            "--count",
            "16",
        ])
        .output()
        .unwrap();
    let text2 = String::from_utf8_lossy(&out2.stdout);
    let digest2 = text2
        .lines()
        .find(|l| l.starts_with("digest:"))
        .unwrap()
        .to_string();
    assert_eq!(
        digest1, digest2,
        "synthesize seed line must roundtrip exact digest"
    );

    let tripod_bad = bin()
        .args([
            "seed",
            "synthesize",
            "0.285,0.01,1.0",
            "--sampler",
            "harmonic-tripod",
            "--count",
            "500000",
        ])
        .output()
        .unwrap();
    assert!(
        !tripod_bad.status.success(),
        "tripod count above 349525 must be rejected, not clamped"
    );

    let underscore = bin()
        .args([
            "seed",
            "synthesize",
            "0.285,0.01,1.0",
            "--sampler",
            "cartesian_grid",
            "--count",
            "4",
        ])
        .output()
        .unwrap();
    assert!(underscore.status.success());
}

#[cfg(unix)]
#[test]
fn listen_without_config_or_explicit_transport_uses_sensible_defaults() {
    use std::time::{Duration, Instant};

    let base = tmp_dir("listen-defaults");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let init = bin()
        .current_dir(&base)
        .env("HOME", &home)
        .env_remove("TELEGNOSIS_LINK_CONFIG")
        .args(["--dir", "node1", "init"])
        .output()
        .unwrap();
    assert!(init.status.success());
    assert!(String::from_utf8_lossy(&init.stdout).contains("telegnosis --dir node1 peers list"));

    for extra_args in [
        &["--dir", "node1", "listen", "--transport", "loopback"][..],
        &["--dir", "node1", "listen"][..],
    ] {
        let mut child = bin()
            .current_dir(&base)
            .env("HOME", &home)
            .env_remove("TELEGNOSIS_LINK_CONFIG")
            .args(extra_args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(350));
        let running = child.try_wait().unwrap().is_none();
        if !running {
            let _ = child.kill();
        }
        let _ = std::process::Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status();
        let dl = Instant::now() + Duration::from_secs(3);
        let mut exited_ok = false;
        while Instant::now() < dl {
            if let Some(st) = child.try_wait().unwrap() {
                exited_ok = st.success();
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if child.try_wait().unwrap().is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(
            running && exited_ok,
            "listen {extra_args:?} failed to run or exit cleanly"
        );
    }

    // Single non-loopback transport in config: bare `listen` picks it.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = probe.local_addr().unwrap().to_string();
    drop(probe);
    std::fs::create_dir_all(base.join("u")).unwrap();
    let cfg_p = write_udp_config(&base.join("u"), &local, "127.0.0.1:9", false);
    init_node_in(&cfg_p);
    let mut child = bin()
        .args(["--config", &cfg_p, "listen"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(350));
    let running_udp = child.try_wait().unwrap().is_none();
    let _ = std::process::Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status();
    let dl = Instant::now() + Duration::from_secs(3);
    let mut ok_exit = false;
    while Instant::now() < dl {
        if let Some(st) = child.try_wait().unwrap() {
            ok_exit = st.success();
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(
        running_udp && ok_exit,
        "bare listen on single-udp config failed"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn serial_max_partial_age_config_validation() {
    let base = tmp_dir("serial-partial-age-cfg");
    std::fs::create_dir_all(&base).unwrap();
    for (ms, ok) in [
        (500u64, false),
        (1000, true),
        (20_000, true),
        (300_001, false),
    ] {
        let p = base.join(format!("s{ms}.json"));
        let v = serde_json::json!({
            "version": 1,
            "dir": base.join("node").to_string_lossy(),
            "transports": {"r": {"kind": "serial", "port": "/dev/null", "baud": 9600, "mtu": 256, "max_partial_age_ms": ms}},
            "transmission": {"allow_send": false}
        });
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        let out = bin()
            .args(["--config", p.to_str().unwrap(), "config-validate"])
            .output()
            .unwrap();
        assert_eq!(out.status.success(), ok, "max_partial_age_ms={ms}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn send_without_transport_on_multi_non_loopback_config_errors_and_loopback_label_clean() {
    use std::time::{Duration, Instant};

    let base = tmp_dir("multi-transport-guard");
    std::fs::create_dir_all(&base).unwrap();
    let rx_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    rx_a.set_nonblocking(true).unwrap();
    rx_b.set_nonblocking(true).unwrap();

    let mut ports = Vec::new();
    for _ in 0..4 {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        ports.push(s.local_addr().unwrap().port());
        drop(s);
    }
    let cfg_path = base.join("two-udp.json");
    let dir_node = base.join("node");
    let v = serde_json::json!({
        "version": 1,
        "dir": dir_node.to_string_lossy(),
        "transmission": {"allow_send": true, "rate_limit_per_minute": 100},
        "transports": {
            "u1": {"kind": "udp", "local": format!("127.0.0.1:{}", ports[0]), "peer": rx_a.local_addr().unwrap().to_string(), "mtu": 256},
            "u2": {"kind": "udp", "local": format!("127.0.0.1:{}", ports[1]), "peer": rx_b.local_addr().unwrap().to_string(), "mtu": 256}
        },
        "ai": {"enabled": false}
    });
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
    let cfg_s = cfg_path.to_string_lossy().to_string();
    assert!(bin()
        .args(["--config", &cfg_s, "init"])
        .output()
        .unwrap()
        .status
        .success());
    let to_pk = hex::encode(telegnosis_protocol::Identity::generate().public);

    let send = bin()
        .args([
            "--config",
            &cfg_s,
            "send-text",
            "--to",
            &to_pk,
            "must not blackhole",
        ])
        .output()
        .unwrap();
    assert!(
        !send.status.success(),
        "multi-transport send without --transport must fail"
    );
    assert!(String::from_utf8_lossy(&send.stderr).contains("--transport"));

    std::thread::sleep(Duration::from_millis(100));
    let mut buf = [0u8; 2048];
    assert!(
        rx_a.recv_from(&mut buf).is_err(),
        "u1 peer must receive nothing"
    );
    assert!(
        rx_b.recv_from(&mut buf).is_err(),
        "u2 peer must receive nothing"
    );

    let outbox = bin()
        .args(["--config", &cfg_s, "outbox", "list"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&outbox.stdout).contains("(outbox empty)"));

    let mut bare_listen = bin()
        .args(["--config", &cfg_s, "listen"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let dl = Instant::now() + Duration::from_secs(3);
    let mut exited_early = false;
    while Instant::now() < dl {
        if let Some(st) = bare_listen.try_wait().unwrap() {
            assert!(!st.success());
            exited_early = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if !exited_early {
        let _ = bare_listen.kill();
    }
    assert!(
        exited_early,
        "bare listen on multi-UDP config must error rather than unconnected loopback"
    );
    let _ = bare_listen.wait();

    // Explicit loopback still works and prints clean loopback label (not unknown kind).
    let lb_send = bin()
        .args([
            "--config",
            &cfg_s,
            "send-text",
            "--to",
            &to_pk,
            "local",
            "--transport",
            "loopback",
        ])
        .output()
        .unwrap();
    assert!(lb_send.status.success());
    assert!(String::from_utf8_lossy(&lb_send.stdout).contains("transport: loopback (in-process)"));

    // No-config loopback listen label check.
    let out_file = std::fs::File::create(base.join("lb.log")).unwrap();
    let mut lb_listen = bin()
        .current_dir(&base)
        .env("HOME", base.join("home"))
        .args(["--dir", "lbnode", "init"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    assert!(lb_listen.wait().unwrap().success());
    let mut l = bin()
        .current_dir(&base)
        .env("HOME", base.join("home"))
        .args(["--dir", "lbnode", "listen", "--transport", "loopback"])
        .stdout(std::process::Stdio::from(out_file))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let _ = std::process::Command::new("kill")
        .args(["-INT", &l.id().to_string()])
        .status();
    let _ = l.wait();
    let log = std::fs::read_to_string(base.join("lb.log")).unwrap();
    assert!(log.contains("loopback (in-process)"), "label log: {log}");
    assert!(!log.contains("unknown transport kind"));
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn listen_sigint_kills_and_reaps_inflight_ai_direct_child() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    fn pids_matching(token: &str) -> Vec<u32> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                let Some(name) = e.file_name().to_str().map(|s| s.to_string()) else {
                    continue;
                };
                if name == std::process::id().to_string() {
                    continue;
                }
                let Ok(pid) = name.parse::<u32>() else {
                    continue;
                };
                if let Ok(cmd) = std::fs::read_to_string(e.path().join("cmdline")) {
                    if cmd.contains(token) {
                        out.push(pid);
                    }
                }
            }
        }
        out
    }

    let base = tmp_dir("sigint-ai-reap");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_local = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b_path = write_udp_config(&dir_b, &b_local, "127.0.0.1:9", false);
    let script_path = base.join("sigint_long_ai.sh");
    std::fs::write(
        &script_path,
        "#!/bin/sh
read line; sleep 30
",
    )
    .unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let script_s = script_path.to_string_lossy().to_string();

    let mut cfg_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_b_path).unwrap()).unwrap();
    cfg_v["ai"] = serde_json::json!({
        "enabled": true, "program": script_s, "timeout_ms": 25000, "allow_transmission": false
    });
    std::fs::write(&cfg_b_path, serde_json::to_vec(&cfg_v).unwrap()).unwrap();
    init_node_in(&cfg_b_path);
    let pk_b: [u8; 32] = hex::decode(
        std::fs::read_to_string(dir_b.join("node/identity.public"))
            .unwrap()
            .trim(),
    )
    .unwrap()
    .try_into()
    .unwrap();

    let out_file = std::fs::File::create(base.join("out.log")).unwrap();
    let mut listener = bin()
        .args([
            "--config",
            &cfg_b_path,
            "listen",
            "--transport",
            "satellite",
        ])
        .stdout(std::process::Stdio::from(out_file))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let wire = telegnosis_protocol::build_message(
        telegnosis_protocol::MessageType::Text,
        telegnosis_protocol::build_text_payload("start slow ai"),
        &telegnosis_protocol::Identity::generate(),
        Some(pk_b),
        0,
        60_000,
        1,
        telegnosis_protocol::now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target: std::net::SocketAddr = b_local.parse().unwrap();
    let start_dl = Instant::now() + Duration::from_secs(4);
    let mut before = Vec::new();
    while Instant::now() < start_dl {
        sock.send_to(&wire, target).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        before = pids_matching(&script_s);
        if !before.is_empty() {
            break;
        }
    }

    let _ = std::process::Command::new("kill")
        .args(["-INT", &listener.id().to_string()])
        .status();
    let dl = Instant::now() + Duration::from_secs(3);
    let mut exited_ok = false;
    while Instant::now() < dl {
        if let Some(st) = listener.try_wait().unwrap() {
            exited_ok = st.success();
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if !exited_ok {
        let _ = listener.kill();
    }
    let _ = listener.wait();
    std::thread::sleep(Duration::from_millis(150));
    let after = pids_matching(&script_s);
    for pid in &after {
        // Best-effort cleanup of any leaked test process before failing.
        let _ = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status();
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        !before.is_empty(),
        "AI script process should be running before SIGINT"
    );
    assert!(
        exited_ok,
        "listener must exit 0 within 3s on SIGINT during AI call"
    );
    assert!(
        after.is_empty(),
        "in-flight AI child must be killed/reaped on SIGINT, remaining: {after:?}"
    );
}

#[cfg(unix)]
#[test]
fn listen_once_sigint_cancels_inline_ai_promptly_without_leaking_child() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let base = tmp_dir("once-ai-sigint");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_b).unwrap();
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let b_local = probe.local_addr().unwrap().to_string();
    drop(probe);
    let cfg_b_path = write_udp_config(&dir_b, &b_local, "127.0.0.1:9", false);
    let script_path = base.join("once_slow_ai.sh");
    std::fs::write(
        &script_path,
        "#!/bin/sh
read line; sleep 30; printf '{\"decision\":\"ignore\"}\\n'
",
    )
    .unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let script_s = script_path.to_string_lossy().to_string();

    let mut cfg_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_b_path).unwrap()).unwrap();
    cfg_v["ai"] = serde_json::json!({
        "enabled": true, "program": script_s, "timeout_ms": 60000, "allow_transmission": false
    });
    std::fs::write(&cfg_b_path, serde_json::to_vec(&cfg_v).unwrap()).unwrap();
    init_node_in(&cfg_b_path);
    let pk_b: [u8; 32] = hex::decode(
        std::fs::read_to_string(dir_b.join("node/identity.public"))
            .unwrap()
            .trim(),
    )
    .unwrap()
    .try_into()
    .unwrap();

    let out_file = std::fs::File::create(base.join("out.log")).unwrap();
    let mut listener = bin()
        .args([
            "--config",
            &cfg_b_path,
            "listen",
            "--transport",
            "satellite",
            "--once",
        ])
        .stdout(std::process::Stdio::from(out_file))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let wire = telegnosis_protocol::build_message(
        telegnosis_protocol::MessageType::Text,
        telegnosis_protocol::build_text_payload("trigger once ai"),
        &telegnosis_protocol::Identity::generate(),
        Some(pk_b),
        0,
        60_000,
        1,
        telegnosis_protocol::now_ms(),
    )
    .unwrap()
    .to_wire_bytes();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target: std::net::SocketAddr = b_local.parse().unwrap();
    let start_dl = Instant::now() + Duration::from_secs(4);
    let mut started = false;
    while Instant::now() < start_dl {
        sock.send_to(&wire, target).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let mut found = false;
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                if let Ok(cmd) = std::fs::read_to_string(e.path().join("cmdline")) {
                    if cmd.contains(&script_s) {
                        found = true;
                        break;
                    }
                }
            }
        }
        if found {
            started = true;
            break;
        }
    }
    assert!(started, "once AI script never started");

    let t_sig = Instant::now();
    let _ = std::process::Command::new("kill")
        .args(["-INT", &listener.id().to_string()])
        .status();
    let dl = Instant::now() + Duration::from_secs(3);
    let mut exited_ok = false;
    while Instant::now() < dl {
        if let Some(st) = listener.try_wait().unwrap() {
            exited_ok = st.success();
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if !exited_ok {
        let _ = listener.kill();
    }
    let _ = listener.wait();
    let sig_ms = t_sig.elapsed().as_millis();

    std::thread::sleep(Duration::from_millis(100));
    let mut remaining = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if let Ok(cmd) = std::fs::read_to_string(e.path().join("cmdline")) {
                if cmd.contains(&script_s) {
                    if let Some(pid) = e.file_name().to_str().map(|s| s.to_string()) {
                        if pid != std::process::id().to_string() {
                            remaining.push(pid);
                        }
                    }
                }
            }
        }
    }
    for pid in &remaining {
        let _ = std::process::Command::new("kill")
            .args(["-9", pid])
            .status();
    }
    let log = std::fs::read_to_string(base.join("out.log")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        exited_ok,
        "listen --once SIGINT during AI must exit 0, log: {log}"
    );
    assert!(
        sig_ms < 2_000,
        "listen --once SIGINT took {sig_ms}ms (AI timeout swallowed signal)"
    );
    assert!(
        remaining.is_empty(),
        "AI script still running after --once SIGINT: {remaining:?}"
    );
}
