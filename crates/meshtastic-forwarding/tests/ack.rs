use meshtastic_forwarding::{
    ack::{build_frame, AckRequest, BuildError, ChannelSealer, RequestError},
    control::{decode_data, decode_routing, Routing, ROUTING_APP},
    Header,
};
struct Identity;
impl ChannelSealer for Identity {
    type Error = ();
    fn seal(&mut self, _: u32, _: u32, _: u8, plaintext: &[u8], out: &mut [u8]) -> Result<u32, ()> {
        if out.len() < plaintext.len() {
            return Err(());
        }
        out[..plaintext.len()].copy_from_slice(plaintext);
        Ok(plaintext.len() as u32)
    }
}
#[test]
fn routing_ack_is_constructed_with_host_sealer_and_header() {
    let request = AckRequest::new(9, 0x1234, 7, 3).unwrap();
    let mut out = [0; 237];
    let n = build_frame(&mut Identity, 2, 55, request, &mut out).unwrap() as usize;
    let h = Header::decode(&out[..n]).unwrap();
    assert_eq!(
        (
            h.origin,
            h.destination,
            h.id,
            h.channel,
            h.hop_limit(),
            h.hop_start(),
            h.relay
        ),
        (2, 9, 55, 7, 3, 3, 2)
    );
    let data = decode_data(&out[16..n]).unwrap();
    assert_eq!(data.port, ROUTING_APP);
    assert_eq!(data.request_id, 0x1234);
    assert_eq!(decode_routing(data.payload), Ok(Routing::Error(0)));
}
#[test]
fn rejects_invalid_inputs_and_oversized_sealer_output() {
    assert_eq!(AckRequest::new(0, 1, 0, 0), Err(RequestError::InvalidNode));
    assert_eq!(
        AckRequest::new(1, 0, 0, 0),
        Err(RequestError::InvalidPacketId)
    );
    assert_eq!(
        AckRequest::new(1, 1, 256, 0),
        Err(RequestError::InvalidChannel)
    );
    assert_eq!(AckRequest::new(1, 1, 0, 8), Err(RequestError::InvalidHop));
    struct Bad;
    impl ChannelSealer for Bad {
        type Error = ();
        fn seal(&mut self, _: u32, _: u32, _: u8, _: &[u8], out: &mut [u8]) -> Result<u32, ()> {
            Ok(out.len() as u32 + 1)
        }
    }
    let request = AckRequest::new(1, 1, 0, 0).unwrap();
    let mut out = [0xa5; 237];
    assert_eq!(
        build_frame(&mut Bad, 2, 3, request, &mut out),
        Err(BuildError::InvalidSealedLength)
    );
    assert_eq!(&out[..16], &[0xa5; 16]);
}
