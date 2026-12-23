use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{
    build_message, decrypt_envelope_payload, encrypt_with_identity, now_ms, validate_received,
    Fragment, MessageType, Reassembler, FLAG_ACK_REQUESTED,
};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

#[test]
fn decrypt_envelope_payload_enforces_plaintext_payload_schema() {
    let alice = Identity::generate();
    let bob_x_secret = XStaticSecret::from([0x33u8; 32]);
    let bob_x_pub = XPublicKey::from(&bob_x_secret).to_bytes();

    let bad = build_message(
        MessageType::Text,
        vec![0xFF, 0xFE],
        &alice,
        None,
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap();
    let enc = encrypt_with_identity(&bad, &bob_x_pub, &alice).unwrap();
    assert!(decrypt_envelope_payload(&enc, bob_x_secret.as_bytes()).is_err());

    let good = build_message(
        MessageType::Text,
        b"canonical text".to_vec(),
        &alice,
        None,
        0,
        60_000,
        2,
        now_ms(),
    )
    .unwrap();
    let enc_ok = encrypt_with_identity(&good, &bob_x_pub, &alice).unwrap();
    assert_eq!(
        decrypt_envelope_payload(&enc_ok, bob_x_secret.as_bytes()).unwrap(),
        b"canonical text"
    );
}

#[test]
fn validate_received_rejects_undefined_flag_bits() {
    let id = Identity::generate();
    let now = now_ms();
    for bit in [0x10u8, 0x20, 0x40, 0x80] {
        let msg = build_message(
            MessageType::Text,
            b"flags".to_vec(),
            &id,
            None,
            bit,
            60_000,
            1,
            now,
        )
        .unwrap();
        assert!(validate_received(&msg.to_wire_bytes(), now, None).is_err());
    }
    let ok = build_message(
        MessageType::Text,
        b"flags".to_vec(),
        &id,
        None,
        FLAG_ACK_REQUESTED,
        60_000,
        2,
        now,
    )
    .unwrap();
    assert!(validate_received(&ok.to_wire_bytes(), now, None).is_ok());
}

#[test]
fn global_reassembly_cap_evicts_multi_group_owners_before_single_group_victim() {
    let mut r = Reassembler::new(64);
    let victim_owner = [0x01u8; 8];
    let victim_gid = [0xAAu8; 16];
    r.add_fragment_for_owner(victim_gid, victim_owner, 0, 2, b"left-".to_vec(), 1_000)
        .unwrap();

    for a in 0..8u8 {
        let owner = [10 + a; 8];
        for g in 0..8u8 {
            let gid = [0xB0 + g; 16];
            r.add_fragment_for_owner(gid, owner, 0, 2, b"attack".to_vec(), 2_000)
                .unwrap();
        }
    }
    assert_eq!(r.pending_count(), 64);
    let full = r
        .add_fragment_for_owner(victim_gid, victim_owner, 1, 2, b"right".to_vec(), 3_000)
        .unwrap();
    assert_eq!(full.as_deref(), Some(&b"left-right"[..]));
}

fn frag(index: u16, total: u16, data: &[u8]) -> Fragment {
    Fragment {
        index,
        total,
        chunk: data.to_vec(),
    }
}

#[test]
fn fragment_with_meta_rejects_mismatched_sibling_metadata() {
    let mut r = Reassembler::new(64);
    let meta_a = (1u8, [1u8; 8], [9u8; 32]);
    let meta_b = (1u8, [2u8; 8], [9u8; 32]);
    assert!(r
        .add_fragment_with_meta([1u8; 16], [7u8; 8], frag(0, 2, b"aa"), 1_000, Some(meta_a))
        .unwrap()
        .is_none());
    assert!(r
        .add_fragment_with_meta([1u8; 16], [7u8; 8], frag(1, 2, b"bb"), 1_100, Some(meta_b))
        .is_err());
    let full = r
        .add_fragment_with_meta([1u8; 16], [7u8; 8], frag(1, 2, b"bb"), 1_200, Some(meta_a))
        .unwrap();
    assert_eq!(full.as_deref(), Some(&b"aabb"[..]));
}
