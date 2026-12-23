use telegnosis_protocol::crypto::{sign_identity, Identity};
use telegnosis_protocol::{
    build_message, crc32, decode_envelope, encode_envelope, now_ms, validate_received,
    MessageHeader, MessageType, ProtocolError, Reassembler, ReplayGuard, FLAG_FRAGMENT, HEADER_LEN,
};

fn signed_header_with_expiry(id: &Identity, created_ms: u64, expires_ms: u64) -> Vec<u8> {
    let h = MessageHeader {
        version: 1,
        msg_type: MessageType::Text,
        flags: 0,
        msg_id: [7u8; 16],
        session_id: [1u8; 8],
        seq: 1,
        sender: id.public,
        dest: [0u8; 32],
        created_ms,
        expires_ms,
        payload_len: 2,
    };
    let payload = b"hi";
    let sig = sign_identity(&h.encode_header_bytes(), payload, id);
    encode_envelope(&h, payload, sig)
}

#[test]
fn reserved_byte_tamper_with_recomputed_crc_rejected() {
    let id = Identity::generate();
    let now = now_ms();
    let wire = build_message(
        MessageType::Text,
        b"payload".to_vec(),
        &id,
        None,
        0,
        60_000,
        1,
        now,
    )
    .unwrap()
    .to_wire_bytes();
    let mut tampered = wire.clone();
    tampered[5] = 0x99;
    let crc = crc32(&tampered[..tampered.len() - 4]);
    let end = tampered.len();
    tampered[end - 4..end].copy_from_slice(&crc.to_le_bytes());
    assert!(decode_envelope(&tampered).is_err());
    assert!(validate_received(&tampered, now, None).is_err());
}

#[test]
fn expires_zero_and_exact_boundary_rejected() {
    let id = Identity::generate();
    let zero_exp = signed_header_with_expiry(&id, 1_000, 0);
    assert!(matches!(
        validate_received(&zero_exp, 10_000, None),
        Err(ProtocolError::Expired)
    ));
    let boundary = signed_header_with_expiry(&id, 1_000, 5_000);
    assert!(validate_received(&boundary, 4_999, None).is_ok());
    assert!(matches!(
        validate_received(&boundary, 5_000, None),
        Err(ProtocolError::Expired)
    ));
}

#[test]
fn replay_guard_evicts_by_insertion_order_not_timestamp() {
    let mut g = ReplayGuard::new(3);
    g.check([1u8; 16], 10_000).unwrap();
    g.check([2u8; 16], 9_000).unwrap();
    g.check([3u8; 16], 1_000).unwrap();
    g.check([4u8; 16], 5_000).unwrap();
    assert!(
        !g.contains(&[1u8; 16]),
        "oldest inserted id 1 must be evicted"
    );
    assert!(g.contains(&[3u8; 16]), "id 3 with small ts must survive");
    assert!(matches!(
        g.check([3u8; 16], 1_001),
        Err(ProtocolError::Duplicate)
    ));
    assert_eq!(g.len(), 3);
    assert_eq!(g.iter().count(), 3);
}

#[test]
fn reassembler_partial_byte_caps_enforced_on_insertion() {
    let mut r = Reassembler::new(64);
    for i in 0..4u16 {
        r.add_fragment([1u8; 16], i, 64, vec![0u8; 2_000], 1_000)
            .unwrap();
    }
    assert_eq!(r.buffered_bytes(), 8_000);
    let err = r
        .add_fragment([1u8; 16], 4, 64, vec![0u8; 200], 1_000)
        .expect_err("per-group 8192 cap enforced before completion");
    assert!(matches!(err, ProtocolError::PayloadTooLarge(..)));
    assert_eq!(r.pending_count(), 0, "over-cap group removed");
    assert_eq!(r.buffered_bytes(), 0);

    // Global cap: max_entries * MAX_REASSEMBLY_BUFFER (4 * 8192 = 32768).
    let mut small = Reassembler::new(4);
    for g in 0..4u8 {
        for idx in 0..4u16 {
            small
                .add_fragment([g + 10; 16], idx, 64, vec![0u8; 2_000], 1_000)
                .unwrap();
        }
    }
    // 4 groups * 4 * 2000 = 32000 <= 32768. One more group must exceed global cap or evict cleanly.
    for idx in 0..4u16 {
        let res = small.add_fragment([99u8; 16], idx, 64, vec![0u8; 2_000], 2_000);
        if res.is_err() {
            break;
        }
    }
    assert!(small.buffered_bytes() <= 32_768);
}

struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn fuzz_random_and_crc_repaired_mutations_never_panic_or_pass() {
    let id = Identity::generate();
    let now = now_ms();
    let wire = build_message(
        MessageType::Text,
        b"some test payload for mutation".to_vec(),
        &id,
        None,
        0,
        60_000,
        42,
        now,
    )
    .unwrap()
    .to_wire_bytes();

    // 1. Random byte strings of arbitrary lengths: never panic.
    let mut rng = XorShift(0x1234_5678_9abc_def1);
    for _ in 0..20_000 {
        let len = (rng.next() % 600) as usize;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (rng.next() & 0xff) as u8;
        }
        let _ = decode_envelope(&buf);
        let _ = validate_received(&buf, now, None);
    }

    // 2. Bit flips in header/payload/signature with attacker-repaired CRC must never validate.
    let mut validated = 0;
    for i in 0..300u32 {
        let mut m = wire.clone();
        let pos = (rng.next() % ((wire.len() - 4) as u64)) as usize;
        m[pos] ^= 1u8 << (i % 8);
        let crc = crc32(&m[..m.len() - 4]);
        let end = m.len();
        m[end - 4..end].copy_from_slice(&crc.to_le_bytes());
        if validate_received(&m, now, None).is_ok() {
            validated += 1;
        }
    }
    assert_eq!(
        validated, 0,
        "CRC-repaired mutations must never pass signature/validation"
    );
}

#[test]
fn fragment_flag_envelope_roundtrip_torture() {
    let id = Identity::generate();
    let now = now_ms();
    let wire = build_message(
        MessageType::Text,
        vec![0x41u8; 300],
        &id,
        None,
        FLAG_FRAGMENT,
        60_000,
        3,
        now,
    )
    .unwrap()
    .to_wire_bytes();
    assert_eq!(wire.len(), HEADER_LEN + 300 + 68);
    for cut in [0, 1, 117, 118, wire.len() - 5, wire.len() - 1] {
        assert!(decode_envelope(&wire[..cut]).is_err());
    }
}
