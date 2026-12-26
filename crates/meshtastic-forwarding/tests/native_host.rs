use mesh_forwarding_api::{
    host::{HostTransaction, TransactionalForwarding},
    native::{EffectKind, Error, NativeHost, NativeWorkspace},
    Context, Event, Ingress,
};
use meshtastic_forwarding::{transactional::TransactionalRouter, Config, Header, Role, BROADCAST};
fn frame() -> [u8; 17] {
    let mut b = [0; 17];
    Header {
        destination: BROADCAST,
        origin: 1,
        id: 5,
        flags: 0x63,
        channel: 7,
        next_hop: 0,
        relay: 1,
    }
    .encode(&mut b)
    .unwrap();
    b[16] = 99;
    b
}
#[test]
fn native_compiled_path_commits_and_retries_when_outbox_is_full() {
    let router = TransactionalRouter::new(
        Config {
            node: 2,
            role: Role::Client,
            history_ms: 100,
            relay_jitter_ms: 0,
        },
        4,
        4,
    )
    .unwrap();
    let mut host = NativeHost::<16, 257, 2>::new();
    let mut workspace = NativeWorkspace::<16, 257, 2>::new();
    let ctx = Context {
        now_ms: 0,
        random: 0,
        ingress: Ingress::Radio,
    };
    let bytes = frame();
    {
        let mut txn = host.begin(&mut workspace);
        router.step(&ctx, Event::Receive(&bytes), &mut txn).unwrap();
        txn.commit().unwrap();
    }
    assert_eq!(host.effect_count(), 2);
    assert_eq!(host.peek_effect().unwrap().kind(), EffectKind::Deliver);
    {
        let mut txn = host.begin(&mut workspace);
        router.step(&ctx, Event::Poll, &mut txn).unwrap();
        assert_eq!(txn.commit(), Err(Error::EffectFull));
    }
    assert_eq!(host.effect_count(), 2);
    assert!(matches!(
        host.pop_effect().unwrap().kind(),
        EffectKind::Deliver
    ));
    assert!(matches!(
        host.pop_effect().unwrap().kind(),
        EffectKind::SetTimer { .. }
    ));
    {
        let mut txn = host.begin(&mut workspace);
        router.step(&ctx, Event::Poll, &mut txn).unwrap();
        txn.commit().unwrap();
    }
    let tx = host.pop_effect().unwrap();
    assert!(matches!(tx.kind(), EffectKind::Transmit { .. }));
    assert_eq!(Header::decode(tx.bytes()).unwrap().hop_limit(), 2);
    assert_eq!(tx.bytes()[16], 99);
    assert!(matches!(
        host.pop_effect().unwrap().kind(),
        EffectKind::CancelTimer { .. }
    ));
}
#[test]
fn shim_reset_discards_unconsumed_transmissions() {
    use meshtastic_forwarding::shim::NativeShim;
    let router = TransactionalRouter::new(
        Config {
            node: 1,
            role: Role::Client,
            history_ms: 100,
            relay_jitter_ms: 0,
        },
        4,
        4,
    )
    .unwrap();
    let mut host = NativeHost::<16, 257, 4>::new();
    let mut workspace = NativeWorkspace::<16, 257, 4>::new();
    let ctx = Context {
        now_ms: 0,
        random: 0,
        ingress: Ingress::Local,
    };
    let b = frame();
    NativeShim::new(&router, &mut host, &mut workspace)
        .step(&ctx, Event::Submit(&b))
        .unwrap();
    assert!(matches!(
        host.pop_effect().unwrap().kind(),
        EffectKind::Deliver
    ));
    assert!(matches!(
        host.pop_effect().unwrap().kind(),
        EffectKind::SetTimer { .. }
    ));
    NativeShim::new(&router, &mut host, &mut workspace)
        .step(&ctx, Event::Poll)
        .unwrap();
    assert!(matches!(
        host.peek_effect().unwrap().kind(),
        EffectKind::Transmit { .. }
    ));
    NativeShim::new(&router, &mut host, &mut workspace)
        .step(&ctx, Event::Reset)
        .unwrap();
    assert_eq!(host.effect_count(), 1);
    assert!(matches!(
        host.pop_effect().unwrap().kind(),
        EffectKind::CancelTimer { .. }
    ));
    NativeShim::new(&router, &mut host, &mut workspace)
        .step(&ctx, Event::Poll)
        .unwrap();
    assert!(matches!(
        host.pop_effect().unwrap().kind(),
        EffectKind::CancelTimer { .. }
    ));
    assert!(host.pop_effect().is_none());
}
#[test]
fn compiled_shims_exchange_routing_ack_through_host_sealer() {
    use meshtastic_forwarding::{
        ack::{build_frame, AckRequest, ChannelSealer},
        shim::NativeShim,
        transactional::AckPolicy,
    };
    struct Identity;
    impl ChannelSealer for Identity {
        type Error = ();
        fn seal(&mut self, _: u32, _: u32, _: u8, plain: &[u8], out: &mut [u8]) -> Result<u32, ()> {
            out.get_mut(..plain.len()).ok_or(())?.copy_from_slice(plain);
            Ok(plain.len() as u32)
        }
    }
    let config = |node| Config {
        node,
        role: Role::Client,
        history_ms: 1000,
        relay_jitter_ms: 0,
    };
    let a = TransactionalRouter::new(config(1), 4, 4)
        .unwrap()
        .with_reliability(1, 10, 1)
        .unwrap();
    let b = TransactionalRouter::new(config(2), 4, 4)
        .unwrap()
        .with_reliability(1, 10, 1)
        .unwrap();
    let mut ah = NativeHost::<16, 257, 16>::new();
    let mut aw = NativeWorkspace::<16, 257, 16>::new();
    let mut bh = NativeHost::<16, 257, 16>::new();
    let mut bw = NativeWorkspace::<16, 257, 16>::new();
    let ctx = Context {
        now_ms: 0,
        random: 0,
        ingress: Ingress::Local,
    };
    let mut request = [0u8; 18];
    Header {
        destination: 2,
        origin: 1,
        id: 9,
        flags: 0x6b,
        channel: 7,
        next_hop: 0,
        relay: 1,
    }
    .encode(&mut request)
    .unwrap();
    request[16..].copy_from_slice(&[8, 1]);
    NativeShim::new(&a, &mut ah, &mut aw)
        .step(&ctx, Event::Submit(&request))
        .unwrap();
    while ah.pop_effect().is_some() {}
    NativeShim::new(&a, &mut ah, &mut aw)
        .step(&ctx, Event::Poll)
        .unwrap();
    let outbound = ah.pop_effect().unwrap();
    assert!(matches!(outbound.kind(), EffectKind::Transmit { .. }));
    while ah.pop_effect().is_some() {}
    let received = Context {
        now_ms: 1,
        random: 0,
        ingress: Ingress::Radio,
    };
    NativeShim::new(&b, &mut bh, &mut bw)
        .receive_decoded_radio(
            &received,
            outbound.bytes(),
            &outbound.bytes()[16..],
            AckPolicy::Allow,
            0,
        )
        .unwrap();
    let mut reply_request = None;
    while let Some(effect) = bh.pop_effect() {
        if let EffectKind::AckNeeded {
            destination,
            request_id,
            channel,
            hop_limit,
        } = effect.kind()
        {
            reply_request =
                Some(AckRequest::new(destination, request_id, channel, hop_limit).unwrap());
        }
    }
    let mut ack = [0u8; 237];
    let n = build_frame(&mut Identity, 2, 100, reply_request.unwrap(), &mut ack).unwrap() as usize;
    let local = Context {
        now_ms: 1,
        random: 0,
        ingress: Ingress::Local,
    };
    NativeShim::new(&b, &mut bh, &mut bw)
        .step(&local, Event::Submit(&ack[..n]))
        .unwrap();
    while bh.pop_effect().is_some() {}
    NativeShim::new(&b, &mut bh, &mut bw)
        .step(&local, Event::Poll)
        .unwrap();
    let ack_out = bh.pop_effect().unwrap();
    assert!(matches!(ack_out.kind(), EffectKind::Transmit { .. }));
    let received = Context {
        now_ms: 2,
        random: 0,
        ingress: Ingress::Radio,
    };
    NativeShim::new(&a, &mut ah, &mut aw)
        .receive_decoded_radio(
            &received,
            ack_out.bytes(),
            &ack_out.bytes()[16..],
            AckPolicy::Allow,
            0,
        )
        .unwrap();
    while ah.pop_effect().is_some() {}
    let late = Context {
        now_ms: 20,
        random: 0,
        ingress: Ingress::Local,
    };
    NativeShim::new(&a, &mut ah, &mut aw)
        .step(&late, Event::Poll)
        .unwrap();
    while let Some(effect) = ah.pop_effect() {
        assert!(!matches!(
            effect.kind(),
            EffectKind::Transmit { .. } | EffectKind::Notify { .. }
        ));
    }
}
#[test]
fn example_host_profile_has_a_bounded_sram_footprint() {
    let bytes = core::mem::size_of::<NativeHost<32, 257, 8>>()
        + core::mem::size_of::<NativeWorkspace<32, 257, 8>>();
    assert!(
        bytes <= 24_576,
        "native host + workspace uses {bytes} bytes"
    );
}
