use meshtastic_forwarding::reliable::{ReliableEffect, ReliableQueue, ReliableSink, RetryProfile};
use meshtastic_forwarding::route::RouteTable;
use meshtastic_forwarding::{Context, Error, Frame, Header, Ingress, Rejected};

#[derive(Default)]
struct Sink {
    reject: bool,
    sent: Vec<Vec<u8>>,
    failed: usize,
}
impl ReliableSink for Sink {
    fn try_emit(&mut self, effect: ReliableEffect<'_>) -> Result<(), Rejected> {
        if self.reject {
            return Err(Rejected);
        }
        match effect {
            ReliableEffect::Transmit { frame, .. } => self.sent.push(frame.to_vec()),
            ReliableEffect::Failed { .. } => self.failed += 1,
        }
        Ok(())
    }
}
fn ctx(now_ms: u64, ingress: Ingress) -> Context {
    Context {
        now_ms,
        random: 0,
        ingress,
    }
}
fn frame() -> Frame {
    let mut bytes = [0; 17];
    Header {
        destination: 11,
        origin: 5,
        id: 7,
        flags: 0x6b,
        channel: 9,
        next_hop: 42,
        relay: 5,
    }
    .encode(&mut bytes)
    .unwrap();
    Frame::new(&bytes).unwrap()
}
#[test]
fn retry_fallback_and_failed_notification_are_transactional() {
    let c = |t| ctx(t, Ingress::Local);
    let mut q = ReliableQueue::<1>::new(RetryProfile {
        retry_ms: 10,
        retransmissions: 2,
    });
    let mut sink = Sink::default();
    q.start(&c(0), frame()).unwrap();
    assert_eq!(q.poll(&c(0), &mut sink), Ok(true));
    sink.reject = true;
    assert_eq!(q.poll(&c(10), &mut sink), Err(Error::Rejected));
    sink.reject = false;
    assert_eq!(q.poll(&c(10), &mut sink), Ok(true));
    assert_eq!(Header::decode(&sink.sent[1]).unwrap().next_hop, 42);
    assert_eq!(q.poll(&c(20), &mut sink), Ok(true));
    assert_eq!(Header::decode(&sink.sent[2]).unwrap().next_hop, 0);
    sink.reject = true;
    assert_eq!(q.poll(&c(30), &mut sink), Err(Error::Rejected));
    sink.reject = false;
    assert_eq!(q.poll(&c(30), &mut sink), Ok(true));
    assert_eq!(sink.failed, 1);
    assert_eq!(q.poll(&c(30), &mut sink), Ok(false));
}
#[test]
fn response_matches_peer_channel_and_request_and_mqtt_echo_does_not_cancel() {
    let mut q = ReliableQueue::<1>::new(RetryProfile {
        retry_ms: 10,
        retransmissions: 1,
    });
    let f = frame();
    let h = f.header().unwrap();
    q.start(&ctx(0, Ingress::Local), f).unwrap();
    assert!(!q
        .observe_rebroadcast(&ctx(0, Ingress::Radio), 5, h)
        .unwrap());
    assert!(!q
        .observe_response(&ctx(0, Ingress::Radio), 5, 11, 5, 9, 7)
        .unwrap());
    q.poll(&ctx(0, Ingress::Local), &mut Sink::default())
        .unwrap();
    assert!(!q.observe_rebroadcast(&ctx(0, Ingress::Mqtt), 5, h).unwrap());
    assert!(!q
        .observe_response(&ctx(0, Ingress::Radio), 5, 12, 5, 9, 7)
        .unwrap());
    assert!(!q
        .observe_response(&ctx(0, Ingress::Radio), 5, 11, 5, 8, 7)
        .unwrap());
    assert!(q
        .observe_response(&ctx(0, Ingress::Radio), 5, 11, 5, 9, 7)
        .unwrap());
    assert!(!q.contains(h.key()));
}
#[test]
fn route_capacity_expiration_and_split_relay() {
    let mut routes = RouteTable::<1>::new();
    routes.set(10, 77, 9, 10).unwrap();
    assert_eq!(routes.lookup(11, 77, 9), None);
    assert_eq!(routes.lookup(11, 77, 8), Some(9));
    assert_eq!(routes.set(11, 88, 10, 5), Err(Error::Full));
    routes.set(20, 88, 10, 5).unwrap();
    assert_eq!(routes.lookup(20, 77, 0), None);
    assert_eq!(routes.lookup(25, 88, 0), None);
}
#[test]
fn airtime_extends_deadline_and_reset_discards_pending() {
    let c = |t| ctx(t, Ingress::Local);
    let mut q = ReliableQueue::<1>::new(RetryProfile {
        retry_ms: 10,
        retransmissions: 1,
    });
    let mut sink = Sink::default();
    q.start(&c(0), frame()).unwrap();
    q.poll(&c(0), &mut sink).unwrap();
    q.delay_for_airtime(&c(1), 5).unwrap();
    assert_eq!(q.poll(&c(14), &mut sink), Ok(false));
    assert_eq!(q.poll(&c(15), &mut sink), Ok(true));
    q.reset(&c(0));
    assert_eq!(q.poll(&c(0), &mut sink), Ok(false));
}
