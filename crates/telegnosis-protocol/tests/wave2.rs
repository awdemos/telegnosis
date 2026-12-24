use telegnosis_core::sampler::SamplerKind;
use telegnosis_core::seed::Seed;
use telegnosis_protocol::crypto::{sign_identity, Identity};
use telegnosis_protocol::{
    build_ai_payload, build_message, build_seed_payload, encode_envelope, now_ms, parse_ai_payload,
    parse_beacon, parse_readout, parse_seed_announcement, validate_payload_schema,
    validate_received, MessageHeader, MessageType, Reassembler, SignedMessage, FLAG_ENCRYPTED,
};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

#[test]
fn encrypted_envelope_roundtrip_and_transplant_rejected() {
    let alice = Identity::generate();
    let mallory = Identity::generate();
    let bob_x_secret = XStaticSecret::from([0x42u8; 32]);
    let bob_x_pub = XPublicKey::from(&bob_x_secret).to_bytes();

    let msg = build_message(
        MessageType::Text,
        b"Alice secret command".to_vec(),
        &alice,
        Some(bob_x_pub), // dest arbitrary 32B here, header dest set to public key below
        0,
        1_000,
        1,
        now_ms(),
    )
    .unwrap();

    let enc = telegnosis_protocol::encrypt_with_identity(&msg, &bob_x_pub, &alice).unwrap();
    assert!(enc.header.flags & FLAG_ENCRYPTED != 0);
    assert_eq!(enc.header.sender, alice.public);
    assert!(validate_received(&enc.to_wire_bytes(), now_ms(), None).is_ok());
    let dec = telegnosis_protocol::decrypt_envelope_payload(&enc, bob_x_secret.as_bytes()).unwrap();
    assert_eq!(dec, b"Alice secret command");

    // Mallory takes the exact ciphertext and puts it into a new envelope signed by
    // Mallory with a new msg_id, new expiry, and new dest -> AEAD context must fail.
    let mallory_msg = SignedMessage {
        header: MessageHeader {
            msg_id: [0x99u8; 16],
            sender: mallory.public,
            dest: [0x77u8; 32],
            expires_ms: enc.header.expires_ms + 3_600_000,
            payload_len: enc.payload.len() as u32,
            ..enc.header.clone()
        },
        payload: enc.payload.clone(),
        signature: [0u8; 64],
    };
    let mut header = mallory_msg.header.clone();
    header.payload_len = mallory_msg.payload.len() as u32;
    let sig = sign_identity(
        &header.encode_header_bytes(),
        &mallory_msg.payload,
        &mallory,
    );
    let mallory_signed = SignedMessage {
        header,
        payload: mallory_msg.payload.clone(),
        signature: sig,
    };
    // Even with a fresh valid outer Ed25519 signature by Mallory (verify outer sig manually):
    let wire = encode_envelope(
        &mallory_signed.header,
        &mallory_signed.payload,
        mallory_signed.signature,
    );
    assert!(
        validate_received(&wire, now_ms(), None).is_ok(),
        "outer signature itself is valid"
    );
    assert!(telegnosis_protocol::decrypt_envelope_payload(
        &mallory_signed,
        bob_x_secret.as_bytes()
    )
    .is_err());

    // Changing only dest also breaks AEAD context.
    let mut dest_tampered_header = enc.header.clone();
    dest_tampered_header.dest = [0x11u8; 32];
    let dest_sig = sign_identity(
        &dest_tampered_header.encode_header_bytes(),
        &enc.payload,
        &alice,
    );
    let dest_tampered = SignedMessage {
        header: dest_tampered_header,
        payload: enc.payload.clone(),
        signature: dest_sig,
    };
    assert!(
        telegnosis_protocol::decrypt_envelope_payload(&dest_tampered, bob_x_secret.as_bytes())
            .is_err()
    );

    // Double-encryption is rejected.
    assert!(telegnosis_protocol::encrypt_with_identity(&enc, &bob_x_pub, &alice).is_err());
}

#[test]
fn encrypt_with_identity_rebinds_sender_to_signer_identity() {
    let alice = Identity::generate();
    let bob_ed = Identity::generate();
    let bob_x_secret = XStaticSecret::from([0x24u8; 32]);
    let bob_x_pub = XPublicKey::from(&bob_x_secret).to_bytes();
    let msg = build_message(
        MessageType::Text,
        b"hi".to_vec(),
        &alice,
        None,
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap();
    let enc = telegnosis_protocol::encrypt_with_identity(&msg, &bob_x_pub, &bob_ed).unwrap();
    assert_eq!(
        enc.header.sender, bob_ed.public,
        "sender header matches signing identity"
    );
    let dec = telegnosis_protocol::decrypt_envelope_payload(&enc, bob_x_secret.as_bytes()).unwrap();
    assert_eq!(dec, b"hi");
}

#[test]
fn parse_readout_u32_max_count_never_overflows() {
    let mut p = Vec::with_capacity(29);
    p.extend_from_slice(&1.0f64.to_le_bytes()); // cx
    p.extend_from_slice(&0.5f64.to_le_bytes()); // cy
    p.extend_from_slice(&1.0f64.to_le_bytes()); // level
    p.push(1); // sampler
    p.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(p.len(), 29);
    assert!(parse_readout(&p).is_err());
    assert!(validate_payload_schema(MessageType::Readout, &p).is_err());
}

#[test]
fn canonical_payload_schema_rules() {
    let seed = Seed::new(0.285, 0.01, 1.0).unwrap();
    let beacon_ok = telegnosis_protocol::build_beacon_payload(1, 0, [1u8; 8], 0, 0);
    assert_eq!(beacon_ok.len(), 23);
    assert!(parse_beacon(&beacon_ok).is_ok());
    assert!(validate_payload_schema(MessageType::Beacon, &beacon_ok).is_ok());
    let mut beacon_long = beacon_ok.clone();
    beacon_long.extend_from_slice(&[0xAA; 10]);
    assert!(validate_payload_schema(MessageType::Beacon, &beacon_long).is_err());
    assert!(parse_beacon(&beacon_long).is_err());

    let s30 = build_seed_payload(&seed, SamplerKind::RuleOfThirds, 1).unwrap();
    assert_eq!(s30.len(), 30);
    assert!(validate_payload_schema(MessageType::SeedAnnouncement, &s30).is_ok());
    assert!(validate_payload_schema(MessageType::SeedAnnouncement, &s30[..29]).is_ok());
    let mut s_bad = s30.clone();
    s_bad[29] = 0xFF;
    assert!(validate_payload_schema(MessageType::SeedAnnouncement, &s_bad).is_err());
    let mut s_trail = s30.clone();
    s_trail.push(0);
    assert!(validate_payload_schema(MessageType::SeedAnnouncement, &s_trail).is_err());
    assert!(parse_seed_announcement(&s30).is_ok());

    let big = "x".repeat(70_000);
    assert!(build_ai_payload(&big).is_err());
    let small = build_ai_payload("hello ai").unwrap();
    assert_eq!(parse_ai_payload(&small).unwrap(), "hello ai");
    assert!(validate_payload_schema(MessageType::AiRequest, &small).is_ok());
}

#[test]
fn reassembler_per_owner_quota_protects_other_owners() {
    let mut r = Reassembler::new(64);
    let victim_owner = [0x11u8; 8];
    let attacker_owner = [0x22u8; 8];
    // Victim has group A (2 fragments) partially buffered at index 0.
    assert!(r
        .add_fragment_for_owner([0xAA; 16], victim_owner, 0, 2, b"hello ".to_vec(), 1_000)
        .unwrap()
        .is_none());
    // Attacker floods 64 groups from its single owner key.
    for g in 0..64u8 {
        let mut gid = [0u8; 16];
        gid[0] = g;
        let _ = r
            .add_fragment_for_owner(gid, attacker_owner, 0, 2, vec![0xFF; 6], 2_000)
            .unwrap();
    }
    // Victim's remaining fragment must STILL complete its group (not evicted by attacker).
    let done = r
        .add_fragment_for_owner([0xAA; 16], victim_owner, 1, 2, b"world!".to_vec(), 3_000)
        .unwrap()
        .expect("victim group survived attacker owner churn");
    assert_eq!(done, b"hello world!".to_vec());
}

#[test]
fn wave3_encrypt_decrypt_flag_and_size_guards_no_panic() {
    let alice = Identity::generate();
    let bob_x_secret = XStaticSecret::from([0x42u8; 32]);
    let bob_x_pub = XPublicKey::from(&bob_x_secret).to_bytes();
    let msg = build_message(
        MessageType::Text,
        b"hello".to_vec(),
        &alice,
        None,
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap();

    // encrypt_with_identity must reject FLAG_FRAGMENT inputs.
    let mut frag_hdr_msg = msg.clone();
    frag_hdr_msg.header.flags |= telegnosis_protocol::FLAG_FRAGMENT;
    assert!(telegnosis_protocol::encrypt_with_identity(&frag_hdr_msg, &bob_x_pub, &alice).is_err());

    // decrypt_envelope_payload on oversized struct payload must return Err (never debug_assert panic).
    let big = SignedMessage {
        header: MessageHeader {
            flags: FLAG_ENCRYPTED,
            payload_len: 5000,
            sender: alice.public,
            ..msg.header.clone()
        },
        payload: vec![0u8; 5000],
        signature: [0u8; 64],
    };
    assert!(telegnosis_protocol::decrypt_envelope_payload(&big, bob_x_secret.as_bytes()).is_err());

    // decrypt_envelope_payload must reject FLAG_FRAGMENT combined with FLAG_ENCRYPTED.
    let both = SignedMessage {
        header: MessageHeader {
            flags: FLAG_ENCRYPTED | telegnosis_protocol::FLAG_FRAGMENT,
            ..big.header.clone()
        },
        ..big
    };
    assert!(telegnosis_protocol::decrypt_envelope_payload(&both, bob_x_secret.as_bytes()).is_err());
}

#[test]
fn wave4_scoped_key_ack_status_and_reassembler_tie_order() {
    use telegnosis_protocol::scoped_msg_key;
    let sender_a = Identity::generate();
    let sender_b = Identity::generate();
    let msg_id = [0x77u8; 16];
    let ka = scoped_msg_key(&sender_a.public, &msg_id);
    let kb = scoped_msg_key(&sender_b.public, &msg_id);
    assert_ne!(
        ka, kb,
        "different senders with same msg_id get distinct scoped keys"
    );
    assert_eq!(ka, scoped_msg_key(&sender_a.public, &msg_id));

    assert!(telegnosis_protocol::parse_ack(&[0u8; 17]).is_ok());
    let mut ok1 = vec![0u8; 17];
    ok1[16] = 1;
    assert!(telegnosis_protocol::parse_ack(&ok1).is_ok());
    let mut bad = vec![0u8; 17];
    bad[16] = 77;
    assert!(telegnosis_protocol::parse_ack(&bad).is_err());
    assert!(validate_payload_schema(MessageType::Ack, &bad).is_err());

    // Reassembler eviction tie-break on identical created_ms is insertion order (deterministic).
    let mut r = Reassembler::new(8).with_max_groups_per_owner(1);
    let owner = [5u8; 8];
    let gid1 = [1u8; 16];
    let gid2 = [2u8; 16];
    r.add_fragment_for_owner(gid1, owner, 0, 2, b"aaa".to_vec(), 1_000)
        .unwrap();
    r.add_fragment_for_owner(gid2, owner, 0, 2, b"bbb".to_vec(), 1_000)
        .unwrap();
    // Adding gid2 already evicted gid1 (owner quota 1) deterministically despite equal created_ms.
    // Feed gid1 index 1: gid1 group was evicted, so its fragment starts a new group -> Ok(None)
    assert!(r
        .add_fragment_for_owner(gid1, owner, 1, 2, b"ccc".to_vec(), 2_000)
        .unwrap()
        .is_none());
}

#[test]
fn wave5_validate_received_created_schema_and_scoped_replay() {
    let alice = Identity::generate();
    let eve = Identity::generate();
    let now = now_ms();

    // 1. created_ms >= expires_ms rejected.
    let bad_hdr = MessageHeader {
        version: 1,
        msg_type: MessageType::Text,
        flags: 0,
        msg_id: [1u8; 16],
        session_id: [0u8; 8],
        seq: 1,
        sender: alice.public,
        dest: [0u8; 32],
        created_ms: now + 3_600_000,
        expires_ms: now + 60_000,
        payload_len: 2,
    };
    let p = b"hi";
    let sig = sign_identity(&bad_hdr.encode_header_bytes(), p, &alice);
    let wire = encode_envelope(&bad_hdr, p, sig);
    assert!(validate_received(&wire, now, None).is_err());

    // 2. Malformed Beacon rejected BEFORE inserting into ReplayGuard.
    let bad_beacon = build_message(
        MessageType::Beacon,
        b"short".to_vec(),
        &alice,
        None,
        0,
        60_000,
        2,
        now,
    )
    .unwrap()
    .to_wire_bytes();
    let mut guard = telegnosis_protocol::ReplayGuard::new(16);
    assert!(validate_received(&bad_beacon, now, Some(&mut guard)).is_err());
    assert!(
        guard.is_empty(),
        "replay guard not mutated by rejected schema"
    );

    // 3. Cross-sender same msg_id with ReplayGuard in validate_received must NOT shadow victim.
    let shared_mid = [0x77u8; 16];
    let mk_with_id = |id: &Identity, text: &str| {
        let mut h = MessageHeader {
            version: 1,
            msg_type: MessageType::Text,
            flags: 0,
            msg_id: shared_mid,
            session_id: [0u8; 8],
            seq: 1,
            sender: id.public,
            dest: [0u8; 32],
            created_ms: now,
            expires_ms: now + 60_000,
            payload_len: text.len() as u32,
        };
        let pl = text.as_bytes();
        h.payload_len = pl.len() as u32;
        let s = sign_identity(&h.encode_header_bytes(), pl, id);
        encode_envelope(&h, pl, s)
    };
    assert!(validate_received(&mk_with_id(&eve, "eve msg"), now, Some(&mut guard)).is_ok());
    assert!(
        validate_received(&mk_with_id(&alice, "alice genuine"), now, Some(&mut guard)).is_ok(),
        "victim message not shadowed by cross-sender msg_id"
    );
}
