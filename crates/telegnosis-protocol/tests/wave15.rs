use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{
    build_message, fragment_payload, serialize_fragment, try_encode_envelope, MessageType,
    Reassembler, MAX_PAYLOAD_LEN, MAX_REASSEMBLY_BUFFER,
};

#[test]
fn fragment_payload_never_emits_unreceivable_or_unencodable_sets() {
    assert!(fragment_payload(&vec![0u8; MAX_REASSEMBLY_BUFFER + 1], 4096).is_err());

    let payload = vec![0x5Au8; 5000];
    let frags = fragment_payload(&payload, 5000).unwrap();
    let id = Identity::generate();
    let now = telegnosis_protocol::now_ms();
    let mut r = Reassembler::new(8);
    let mut full_out = None;
    for f in &frags {
        let fp = serialize_fragment(f.index, f.total, &f.chunk);
        assert!(fp.len() <= MAX_PAYLOAD_LEN);
        let msg = build_message(
            MessageType::Text,
            fp,
            &id,
            None,
            telegnosis_protocol::FLAG_FRAGMENT,
            60_000,
            1,
            now,
        )
        .unwrap();
        assert!(try_encode_envelope(&msg.header, &msg.payload, msg.signature).is_ok());
        if let Some(out) = r
            .add_fragment([0xAB; 16], f.index, f.total, f.chunk.clone(), now)
            .unwrap()
        {
            full_out = Some(out);
        }
    }
    assert_eq!(full_out.as_deref(), Some(&payload[..]));

    let exact_cap = vec![0x11u8; MAX_REASSEMBLY_BUFFER];
    assert!(fragment_payload(&exact_cap, 4096).is_ok());
}
