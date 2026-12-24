use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{
    build_message, decrypt_envelope_payload, decrypt_envelope_payload_at, encrypt_with_identity,
    MessageType,
};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

#[test]
fn decrypt_at_uses_caller_clock_and_encrypt_boundary_is_4035_bytes() {
    let alice = Identity::generate();
    let bob_secret = XStaticSecret::from([0x77u8; 32]);
    let bob_pub = XPublicKey::from(&bob_secret).to_bytes();
    let logical_now = 1_700_000_000_000u64;

    let msg = build_message(
        MessageType::Text,
        b"logical clock".to_vec(),
        &alice,
        None,
        0,
        60_000,
        1,
        logical_now,
    )
    .unwrap();
    let enc = encrypt_with_identity(&msg, &bob_pub, &alice).unwrap();
    assert_eq!(
        decrypt_envelope_payload_at(&enc, bob_secret.as_bytes(), logical_now + 500).unwrap(),
        b"logical clock"
    );
    assert!(decrypt_envelope_payload(&enc, bob_secret.as_bytes()).is_err());
    assert!(
        decrypt_envelope_payload_at(&enc, bob_secret.as_bytes(), logical_now + 60_000).is_err()
    );

    for n in [4035usize, 4036usize] {
        let m = build_message(
            MessageType::Text,
            vec![b'a'; n],
            &alice,
            None,
            0,
            60_000,
            2,
            logical_now,
        )
        .unwrap();
        let r = encrypt_with_identity(&m, &bob_pub, &alice);
        if n == 4035 {
            let e = r.unwrap();
            assert_eq!(
                decrypt_envelope_payload_at(&e, bob_secret.as_bytes(), logical_now).unwrap(),
                vec![b'a'; 4035]
            );
        } else {
            assert!(r.is_err(), "4036B plaintext exceeds 4096 ciphertext cap");
        }
    }
}
