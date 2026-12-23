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

    std::thread::sleep(std::time::Duration::from_millis(200));
    let long_message = "hello over satellite udp link ".repeat(12);
    let send_out = bin()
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
        send_out.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );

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

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let output = loop {
        if let Some(_s) = listener.try_wait().unwrap() {
            break listener.wait_with_output().unwrap();
        }
        if std::time::Instant::now() > deadline {
            let _ = listener.kill();
            panic!("listener did not deliver valid message after hostile traffic");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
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
