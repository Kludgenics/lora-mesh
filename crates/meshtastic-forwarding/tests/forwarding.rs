use meshtastic_forwarding::{
    Config, Context, Effect, Error, FloodingRouter, Frame, Header, Ingress, PacketPool, Rejected,
    Role, Sink, BROADCAST, MAX_FRAME_LEN,
};

#[derive(Default)]
struct Collector {
    reject: bool,
    tx: Vec<Vec<u8>>,
    delivered: Vec<Vec<u8>>,
}
impl Sink for Collector {
    fn try_emit(&mut self, effect: Effect<'_>) -> Result<(), Rejected> {
        if self.reject {
            return Err(Rejected);
        }
        match effect {
            Effect::Transmit { frame, .. } => self.tx.push(frame.to_vec()),
            Effect::Deliver { frame, .. } => self.delivered.push(frame.to_vec()),
        }
        Ok(())
    }
}
fn packet(origin: u32, id: u32, destination: u32, hops: u8) -> Vec<u8> {
    let mut bytes = vec![0; 19];
    Header {
        destination,
        origin,
        id,
        flags: (3 << 5) | hops,
        channel: 9,
        next_hop: 0,
        relay: origin as u8,
    }
    .encode(&mut bytes)
    .unwrap();
    bytes[16..].copy_from_slice(&[4, 5, 6]);
    bytes
}
fn ctx(now_ms: u64) -> Context {
    Context {
        now_ms,
        random: 0,
        ingress: Ingress::Radio,
    }
}
fn router<const H: usize, const Q: usize>(role: Role) -> FloodingRouter<H, Q> {
    FloodingRouter::new(Config {
        node: 0x1234,
        role,
        history_ms: 1000,
        relay_jitter_ms: 10,
    })
}
#[test]
fn wire_roundtrip_and_limits() {
    let bytes = packet(1, 2, BROADCAST, 3);
    let header = Header::decode(&bytes).unwrap();
    let mut out = bytes.clone();
    header.encode(&mut out).unwrap();
    assert_eq!(bytes, out);
    assert_eq!(Header::decode(&[0; 15]), Err(Error::Truncated));
    assert_eq!(Header::decode(&[0; MAX_FRAME_LEN + 1]), Err(Error::TooLong));
}
#[test]
fn pool_rejects_stale_handle_after_reuse_and_clear() {
    let mut pool = PacketPool::<1>::new();
    let frame = Frame::new(&packet(1, 1, 2, 3)).unwrap();
    let a = pool.insert(frame).unwrap();
    assert!(pool.remove(a).is_ok());
    let b = pool.insert(frame).unwrap();
    assert!(matches!(pool.get(a), Err(Error::InvalidHandle)));
    pool.clear();
    assert!(matches!(pool.get(b), Err(Error::InvalidHandle)));
}
#[test]
fn rejection_keeps_packet_for_normal_retry() {
    let mut r = router::<4, 4>(Role::Client);
    let mut sink = Collector::default();
    r.receive(&ctx(0), &packet(1, 2, BROADCAST, 3), &mut sink)
        .unwrap();
    sink.reject = true;
    assert_eq!(r.poll(&ctx(0), &mut sink), Err(Error::Rejected));
    sink.reject = false;
    assert_eq!(r.poll(&ctx(0), &mut sink), Ok(true));
    let h = Header::decode(&sink.tx[0]).unwrap();
    assert_eq!(h.hop_limit(), 2);
    assert_eq!(h.relay, 0x34);
    assert_eq!(&sink.tx[0][16..], &[4, 5, 6]);
    assert_eq!(r.diagnostics().rejected, 1);
}
#[test]
fn rejected_delivery_can_be_received_again() {
    let mut r = router::<2, 2>(Role::Client);
    let mut sink = Collector {
        reject: true,
        ..Collector::default()
    };
    let bytes = packet(1, 2, BROADCAST, 3);
    assert_eq!(r.receive(&ctx(0), &bytes, &mut sink), Err(Error::Rejected));
    sink.reject = false;
    r.receive(&ctx(0), &bytes, &mut sink).unwrap();
    assert_eq!(sink.delivered.len(), 1);
    assert_eq!(r.poll(&ctx(0), &mut sink), Ok(true));
}
#[test]
fn duplicates_are_keyed_by_origin_and_cancel_client_only() {
    let mut client = router::<4, 4>(Role::Client);
    let mut sink = Collector::default();
    let a = packet(1, 5, BROADCAST, 2);
    let b = packet(2, 5, BROADCAST, 2);
    client.receive(&ctx(0), &a, &mut sink).unwrap();
    client.receive(&ctx(0), &b, &mut sink).unwrap();
    client.receive(&ctx(0), &a, &mut sink).unwrap();
    assert_eq!(sink.delivered.len(), 2);
    assert_eq!(client.poll(&ctx(0), &mut sink), Ok(true));
    assert_eq!(client.poll(&ctx(0), &mut sink), Ok(false));
    let mut fixed = router::<4, 4>(Role::Router);
    fixed.receive(&ctx(0), &a, &mut sink).unwrap();
    fixed.receive(&ctx(0), &a, &mut sink).unwrap();
    assert_eq!(fixed.poll(&ctx(0), &mut sink), Ok(true));
}
#[test]
fn bounds_directed_hops_and_reset() {
    let mut r = router::<2, 1>(Role::Client);
    let mut sink = Collector::default();
    let mut frame = packet(1, 1, BROADCAST, 2);
    frame[14] = 99;
    r.receive(&ctx(2), &frame, &mut sink).unwrap();
    assert_eq!(r.poll(&ctx(2), &mut sink), Ok(false));
    let frame = packet(2, 2, BROADCAST, 2);
    r.receive(&ctx(2), &frame, &mut sink).unwrap();
    assert_eq!(
        r.receive(&ctx(2), &packet(3, 3, BROADCAST, 2), &mut sink),
        Err(Error::Full)
    );
    assert_eq!(r.poll(&ctx(1), &mut sink), Err(Error::TimeRegressed));
    r.reset(&ctx(0));
    assert_eq!(r.poll(&ctx(0), &mut sink), Ok(false));
}

#[test]
fn pending_frame_retains_history_past_expiry() {
    let mut r = FloodingRouter::<1, 1>::new(Config {
        node: 0x1234,
        role: Role::Client,
        history_ms: 1,
        relay_jitter_ms: 10,
    });
    let mut sink = Collector::default();
    let frame = packet(1, 1, BROADCAST, 3);
    let first = Context {
        now_ms: 0,
        random: 10,
        ingress: Ingress::Radio,
    };
    r.receive(&first, &frame, &mut sink).unwrap();
    r.receive(&ctx(2), &frame, &mut sink).unwrap();
    assert_eq!(sink.delivered.len(), 1);
    assert_eq!(r.poll(&ctx(10), &mut sink), Ok(true));
}
