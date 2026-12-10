use meshtastic_forwarding::control::{
    decode_data, decode_routing, encode_ack, Error, Routing, ROUTING_APP,
};
#[test]
fn ack_golden_and_roundtrip() {
    let mut buf = [0u8; 32];
    let len = encode_ack(0x12345678, 0, &mut buf).unwrap();
    assert_eq!(
        &buf[..len],
        &[8, 5, 18, 2, 24, 0, 53, 0x78, 0x56, 0x34, 0x12]
    );
    let data = decode_data(&buf[..len]).unwrap();
    assert_eq!(data.port, ROUTING_APP);
    assert_eq!(data.request_id, 0x12345678);
    assert_eq!(decode_routing(data.payload), Ok(Routing::Error(0)));
    let len = encode_ack(4, u32::MAX, &mut buf).unwrap();
    let data = decode_data(&buf[..len]).unwrap();
    assert_eq!(decode_routing(data.payload), Ok(Routing::Error(u32::MAX)));
}
#[test]
fn rejects_truncated_and_wrong_wire_types() {
    assert_eq!(decode_data(&[0]), Err(Error::InvalidField));
    assert_eq!(decode_data(&[8, 0x80]), Err(Error::Truncated));
    assert_eq!(decode_data(&[18, 9, 1]), Err(Error::Truncated));
    assert_eq!(decode_data(&[48, 1]), Err(Error::InvalidWireType));
    assert_eq!(decode_data(&[0x0b]), Err(Error::InvalidWireType));
    assert_eq!(
        decode_routing(&[0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]),
        Err(Error::InvalidVarint)
    );
}
#[test]
fn unknown_fields_skip_and_oneof_last_wins() {
    let data = decode_data(&[0x98, 0x06, 42, 8, 5, 0x35, 1, 0, 0, 0, 0x35, 2, 0, 0, 0]).unwrap();
    assert_eq!(data.request_id, 2);
    assert_eq!(decode_routing(&[24, 5, 10, 0]), Ok(Routing::RouteRequest));
    let mut too_small = [7u8; 1];
    assert_eq!(encode_ack(1, 1, &mut too_small), Err(Error::BufferTooSmall));
    assert_eq!(too_small, [7]);
}
