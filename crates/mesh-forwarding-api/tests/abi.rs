use mesh_forwarding_api::{
    abi::{Error, Invocation, HEADER_BYTES, MAX_PACKET_BYTES},
    Context, Event, Ingress,
};

#[test]
fn golden_receive_envelope() {
    let input = Invocation {
        context: Context {
            now_ms: 0x1122334455667788,
            random: 0xabcdef12,
            ingress: Ingress::Radio,
        },
        event: Event::Receive(&[0xaa, 0xbb]),
    };
    let mut bytes = [0u8; 50];
    assert_eq!(input.encode(&mut bytes), Ok(50));
    assert_eq!(
        bytes,
        [
            0x4d, 0x46, 0x57, 0x31, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0x88, 0x77, 0x66, 0x55,
            0x44, 0x33, 0x22, 0x11, 0x12, 0xef, 0xcd, 0xab, 48, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0xaa, 0xbb
        ]
    );
    assert_eq!(Invocation::decode(&bytes), Ok(input));
}
#[test]
fn events_roundtrip_and_capacity() {
    let context = Context {
        now_ms: u64::MAX,
        random: u32::MAX,
        ingress: Ingress::Mqtt,
    };
    let payload = [0x5a; MAX_PACKET_BYTES];
    let events = [
        Event::Receive(&payload),
        Event::Submit(&[]),
        Event::Poll,
        Event::Reset,
    ];
    for event in events {
        let inv = Invocation { context, event };
        let mut bytes = [0u8; HEADER_BYTES + MAX_PACKET_BYTES];
        let len = inv.encode(&mut bytes).unwrap() as usize;
        assert_eq!(Invocation::decode(&bytes[..len]), Ok(inv));
    }
}
#[test]
fn rejects_noncanonical_and_out_of_range_inputs() {
    let inv = Invocation {
        context: Context {
            now_ms: 0,
            random: 0,
            ingress: Ingress::Local,
        },
        event: Event::Submit(&[1, 2]),
    };
    let mut bytes = [0u8; 50];
    inv.encode(&mut bytes).unwrap();
    assert_eq!(Invocation::decode(&bytes[..47]), Err(Error::Truncated));
    let mut corrupt = bytes;
    corrupt[4] = 2;
    assert_eq!(Invocation::decode(&corrupt), Err(Error::UnsupportedVersion));
    let mut corrupt = bytes;
    corrupt[8] = 5;
    assert_eq!(Invocation::decode(&corrupt), Err(Error::UnknownEvent));
    let mut corrupt = bytes;
    corrupt[12] = 0;
    assert_eq!(Invocation::decode(&corrupt), Err(Error::UnknownIngress));
    let mut corrupt = bytes;
    corrupt[36] = 1;
    assert_eq!(Invocation::decode(&corrupt), Err(Error::NonzeroReserved));
    let mut corrupt = bytes;
    corrupt[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Invocation::decode(&corrupt), Err(Error::InvalidPayload));
    let mut corrupt = bytes;
    corrupt[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Invocation::decode(&corrupt), Err(Error::InvalidPayload));
    assert_eq!(Invocation::decode(&bytes[..49]), Err(Error::InvalidPayload));
}
#[test]
fn failed_encode_leaves_output_untouched() {
    let packet = [0; MAX_PACKET_BYTES + 1];
    let inv = Invocation {
        context: Context {
            now_ms: 0,
            random: 0,
            ingress: Ingress::Local,
        },
        event: Event::Submit(&packet),
    };
    let mut out = [0xa5; 64];
    assert_eq!(inv.encode(&mut out), Err(Error::InvalidPayload));
    assert_eq!(out, [0xa5; 64]);
    let inv = Invocation {
        event: Event::Poll,
        ..inv
    };
    let mut short = [0xa5; 47];
    assert_eq!(inv.encode(&mut short), Err(Error::BufferTooSmall));
    assert_eq!(short, [0xa5; 47]);
}
