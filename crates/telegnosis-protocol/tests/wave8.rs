use telegnosis_core::sampler::SamplerKind;
use telegnosis_core::seed::Seed;
use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{
    build_beacon_payload, build_message, build_readout_payload, build_seed_payload, parse_beacon,
    validate_payload_schema, MessageType, PROTOCOL_VERSION,
};

#[test]
fn seed_signed_zero_canonicalized_and_invalid_literals_rejected_by_builders() {
    let a = Seed::new(-0.0, -0.0, 1.5).unwrap();
    let b = Seed::new(0.0, 0.0, 1.5).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.to_bytes(), b.to_bytes());
    assert!(!a.to_compact_string().contains('-'));
    assert!(!a.to_exact_string().contains('-'));

    let lit = Seed {
        cx: -0.0,
        cy: -0.0,
        level: 1.5,
    };
    assert_eq!(lit.to_bytes(), b.to_bytes());
    assert_eq!(lit.to_compact_string(), b.to_compact_string());
    let rt = Seed::from_compact_string(&a.to_exact_string()).unwrap();
    assert_eq!(rt.to_bytes(), a.to_bytes());

    let bad = Seed {
        cx: f64::NAN,
        cy: 0.0,
        level: 100.0,
    };
    assert!(!bad.is_valid());
    assert!(build_seed_payload(&bad, SamplerKind::VogelSpiral, 16).is_err());
    assert!(build_readout_payload(&bad, SamplerKind::VogelSpiral, &[1, 2]).is_err());
    assert!(build_readout_payload(&a, SamplerKind::VogelSpiral, &vec![0u8; 5_000]).is_err());
    let ok = build_seed_payload(&a, SamplerKind::VogelSpiral, 16).unwrap();
    assert_eq!(ok.len(), 30);
}

#[test]
fn beacon_payload_version_schema_checked_and_message_expiry_overflow_rejected() {
    for v in [0u8, 2, 255] {
        let p = build_beacon_payload(v, 0, [1u8; 8], 0, 0);
        assert!(parse_beacon(&p).is_ok());
        assert!(validate_payload_schema(MessageType::Beacon, &p).is_err());
        assert!(validate_payload_schema(MessageType::Capability, &p).is_err());
    }
    let ok = build_beacon_payload(PROTOCOL_VERSION, 0, [1u8; 8], 0, 0);
    assert!(validate_payload_schema(MessageType::Beacon, &ok).is_ok());

    let id = Identity::generate();
    assert!(build_message(
        MessageType::Text,
        b"hi".to_vec(),
        &id,
        None,
        0,
        60_000,
        1,
        u64::MAX
    )
    .is_err());
    assert!(build_message(
        MessageType::Text,
        b"hi".to_vec(),
        &id,
        None,
        0,
        0,
        1,
        u64::MAX
    )
    .is_ok());
}
