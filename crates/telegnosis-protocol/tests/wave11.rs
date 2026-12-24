use telegnosis_protocol::crypto::Identity;
use telegnosis_protocol::{build_message, now_ms, try_encode_envelope, MessageType};

#[test]
fn try_encode_envelope_rejects_mismatched_payload_len_cleanly() {
    let id = Identity::generate();
    let msg = build_message(
        MessageType::Text,
        b"payload".to_vec(),
        &id,
        None,
        0,
        60_000,
        1,
        now_ms(),
    )
    .unwrap();
    let mut bad_h = msg.header.clone();
    bad_h.payload_len = 99;
    assert!(try_encode_envelope(&bad_h, &msg.payload, msg.signature).is_err());
    assert!(try_encode_envelope(&msg.header, &vec![0u8; 4097], msg.signature).is_err());
}
