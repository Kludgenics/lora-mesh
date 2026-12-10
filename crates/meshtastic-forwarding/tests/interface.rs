use mesh_forwarding_api::{Context, Effect, Event, Forwarding, Ingress, Rejected, Sink};
use meshtastic_forwarding::{Config, FloodingRouter, Header, Role, BROADCAST};
#[derive(Default)]
struct Host {
    tx: Vec<Vec<u8>>,
    rx: Vec<Vec<u8>>,
}
impl Sink for Host {
    fn try_emit(&mut self, effect: Effect<'_>) -> Result<(), Rejected> {
        match effect {
            Effect::Deliver(b) => self.rx.push(b.to_vec()),
            Effect::Transmit(b) => self.tx.push(b.to_vec()),
        }
        Ok(())
    }
}
fn run<P: Forwarding>(protocol: &mut P, ctx: &Context, frame: &[u8], host: &mut Host)
where
    P::Error: core::fmt::Debug,
{
    protocol.step(ctx, Event::Receive(frame), host).unwrap();
    protocol.step(ctx, Event::Poll, host).unwrap();
}
#[test]
fn protocol_neutral_interface_carries_bytes_and_context() {
    let mut router = FloodingRouter::<4, 4>::new(Config {
        node: 10,
        role: Role::Client,
        history_ms: 100,
        relay_jitter_ms: 0,
    });
    let mut frame = [0; 17];
    Header {
        destination: BROADCAST,
        origin: 1,
        id: 7,
        flags: 0x62,
        channel: 1,
        next_hop: 0,
        relay: 1,
    }
    .encode(&mut frame)
    .unwrap();
    frame[16] = 99;
    let mut host = Host::default();
    let context = Context {
        now_ms: 4,
        random: 23,
        ingress: Ingress::Radio,
    };
    run(&mut router, &context, &frame, &mut host);
    assert_eq!(host.rx, vec![frame.to_vec()]);
    assert_eq!(host.tx[0][16], 99);
    assert_eq!(Header::decode(&host.tx[0]).unwrap().hop_limit(), 1);
}

#[test]
fn encoded_invocations_match_direct_native_calls() {
    use mesh_forwarding_api::abi::{Invocation, HEADER_BYTES, MAX_PACKET_BYTES};
    let config = Config {
        node: 10,
        role: Role::Client,
        history_ms: 100,
        relay_jitter_ms: 0,
    };
    let mut direct = FloodingRouter::<4, 4>::new(config);
    let mut wrapped = FloodingRouter::<4, 4>::new(config);
    let mut frame = [0; 17];
    Header {
        destination: BROADCAST,
        origin: 1,
        id: 7,
        flags: 0x62,
        channel: 1,
        next_hop: 0,
        relay: 1,
    }
    .encode(&mut frame)
    .unwrap();
    let context = Context {
        now_ms: 4,
        random: 23,
        ingress: Ingress::Radio,
    };
    let mut a = Host::default();
    let mut b = Host::default();
    for event in [
        Event::Receive(&frame),
        Event::Poll,
        Event::Reset,
        Event::Poll,
    ] {
        let expected = direct.step(&context, event, &mut a);
        let invocation = Invocation { context, event };
        let mut bytes = [0; HEADER_BYTES + MAX_PACKET_BYTES];
        let len = invocation.encode(&mut bytes).unwrap() as usize;
        let decoded = Invocation::decode(&bytes[..len]).unwrap();
        assert_eq!(
            wrapped.step(&decoded.context, decoded.event, &mut b),
            expected
        );
        assert_eq!(wrapped.next_deadline(), direct.next_deadline());
        assert_eq!(a.tx, b.tx);
        assert_eq!(a.rx, b.rx);
    }
}
