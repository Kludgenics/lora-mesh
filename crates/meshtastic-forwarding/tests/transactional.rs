use mesh_forwarding_api::{
    host::{HostTransaction, ReadResult, StagedEffect, StateKey, TransactionalForwarding},
    Context, Event, Ingress,
};
use meshtastic_forwarding::{transactional::TransactionalRouter, Config, Header, Role, BROADCAST};
use std::collections::BTreeMap;
#[derive(Clone, Debug, Eq, PartialEq)]
enum Effect {
    Tx(Vec<u8>),
    Deliver(Vec<u8>),
    Set(u64),
    Cancel,
    Notify(u32, u32),
    AckNeeded(u32, u32, u32, u32),
}
#[derive(Default)]
struct Host {
    state: BTreeMap<(u32, u32), Vec<u8>>,
    effects: Vec<Effect>,
    reject: bool,
}
struct Tx<'a> {
    host: &'a mut Host,
    state: BTreeMap<(u32, u32), Vec<u8>>,
    effects: Vec<Effect>,
}
impl Host {
    fn begin(&mut self) -> Tx<'_> {
        let state = self.state.clone();
        Tx {
            host: self,
            state,
            effects: vec![],
        }
    }
}
impl HostTransaction for Tx<'_> {
    type Error = ();
    fn read(&mut self, key: StateKey, output: &mut [u8]) -> Result<ReadResult, ()> {
        let Some(value) = self.state.get(&(key.table, key.index)) else {
            return Ok(ReadResult::Missing);
        };
        if value.len() > output.len() {
            return Ok(ReadResult::BufferTooSmall {
                required: value.len() as u32,
            });
        }
        output[..value.len()].copy_from_slice(value);
        Ok(ReadResult::Value {
            len: value.len() as u32,
        })
    }
    fn write(&mut self, key: StateKey, value: &[u8]) -> Result<(), ()> {
        self.state.insert((key.table, key.index), value.to_vec());
        Ok(())
    }
    fn delete(&mut self, key: StateKey) -> Result<(), ()> {
        self.state.remove(&(key.table, key.index));
        Ok(())
    }
    fn stage(&mut self, effect: StagedEffect<'_>) -> Result<(), ()> {
        if self.host.reject {
            return Err(());
        }
        self.effects.push(match effect {
            StagedEffect::Transmit { bytes, .. } => Effect::Tx(bytes.to_vec()),
            StagedEffect::Deliver { bytes } => Effect::Deliver(bytes.to_vec()),
            StagedEffect::SetTimer { at_ms, .. } => Effect::Set(at_ms),
            StagedEffect::CancelTimer { .. } => Effect::Cancel,
            StagedEffect::Notify { code, reference } => Effect::Notify(code, reference),
            StagedEffect::AckNeeded {
                destination,
                request_id,
                channel,
                hop_limit,
            } => Effect::AckNeeded(destination, request_id, channel, hop_limit),
        });
        Ok(())
    }
    fn commit(self) -> Result<(), ()> {
        self.host.state = self.state;
        self.host.effects.extend(self.effects);
        Ok(())
    }
    fn abort(self) {}
}
fn apply(router: &TransactionalRouter, host: &mut Host, ctx: &Context, event: Event<'_>) -> bool {
    let mut tx = host.begin();
    if router.step(ctx, event, &mut tx).is_err() {
        tx.abort();
        return false;
    }
    tx.commit().unwrap();
    true
}
fn frame(origin: u32, id: u32) -> Vec<u8> {
    let mut b = vec![0; 18];
    Header {
        destination: BROADCAST,
        origin,
        id,
        flags: 0x63,
        channel: 1,
        next_hop: 0,
        relay: origin as u8,
    }
    .encode(&mut b)
    .unwrap();
    b[16..].copy_from_slice(&[12, 13]);
    b
}
fn context(now_ms: u64) -> Context {
    Context {
        now_ms,
        random: 0,
        ingress: Ingress::Radio,
    }
}
fn router() -> TransactionalRouter {
    TransactionalRouter::new(
        Config {
            node: 2,
            role: Role::Client,
            history_ms: 100,
            relay_jitter_ms: 0,
        },
        4,
        4,
    )
    .unwrap()
}
#[test]
fn host_rejection_rolls_back_then_normal_retry_succeeds() {
    let mut host = Host::default();
    let r = router();
    let bytes = frame(1, 1);
    host.reject = true;
    assert!(!apply(&r, &mut host, &context(0), Event::Receive(&bytes)));
    assert!(host.state.is_empty());
    assert!(host.effects.is_empty());
    host.reject = false;
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&bytes)));
    assert!(host.effects.contains(&Effect::Deliver(bytes.clone())));
    let state = host.state.clone();
    let effects = host.effects.clone();
    host.reject = true;
    assert!(!apply(&r, &mut host, &context(0), Event::Poll));
    assert_eq!(host.state, state);
    assert_eq!(host.effects, effects);
    host.reject = false;
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    let sent = host
        .effects
        .iter()
        .find_map(|e| if let Effect::Tx(b) = e { Some(b) } else { None })
        .unwrap();
    assert_eq!(Header::decode(sent).unwrap().hop_limit(), 2);
    assert_eq!(&sent[16..], &[12, 13]);
}
#[test]
fn expiry_pending_duplicate_reset_and_regressed_clock() {
    let mut host = Host::default();
    let r = router();
    let b = frame(1, 1);
    assert!(apply(&r, &mut host, &context(5), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(5), Event::Receive(&b)));
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Deliver(_)))
            .count(),
        1
    );
    let state = host.state.clone();
    assert!(!apply(&r, &mut host, &context(4), Event::Poll));
    assert_eq!(state, host.state);
    assert!(apply(&r, &mut host, &context(0), Event::Reset));
    assert!(host.state.is_empty());
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
}
#[test]
fn reliable_retransmission_falls_back_and_rejection_retries() {
    let mut host = Host::default();
    let r = router().with_reliability(2, 10, 2).unwrap();
    let mut bytes = frame(2, 17);
    let mut header = Header::decode(&bytes).unwrap();
    header.destination = 10;
    header.next_hop = 9;
    header.flags |= 8;
    header.encode(&mut bytes).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Submit(&bytes)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert!(host.effects.contains(&Effect::Set(10)));
    host.reject = true;
    let state = host.state.clone();
    assert!(!apply(&r, &mut host, &context(10), Event::Poll));
    assert_eq!(host.state, state);
    host.reject = false;
    assert!(apply(&r, &mut host, &context(10), Event::Poll));
    assert!(apply(&r, &mut host, &context(20), Event::Poll));
    let packets: Vec<_> = host
        .effects
        .iter()
        .filter_map(|e| match e {
            Effect::Tx(b) => Some(Header::decode(b).unwrap()),
            _ => None,
        })
        .collect();
    assert_eq!(packets.len(), 3);
    assert_eq!(packets[1].next_hop, 9);
    assert_eq!(packets[2].next_hop, 0);
    assert!(apply(&r, &mut host, &context(30), Event::Poll));
    assert!(host.effects.contains(&Effect::Notify(1, 17)));
}
#[test]
fn only_radio_rebroadcast_cancels_retries() {
    let mut host = Host::default();
    let r = router().with_reliability(1, 10, 1).unwrap();
    let mut bytes = frame(2, 8);
    bytes[12] |= 8;
    assert!(apply(&r, &mut host, &context(0), Event::Submit(&bytes)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    let mqtt = Context {
        ingress: Ingress::Mqtt,
        ..context(1)
    };
    assert!(apply(&r, &mut host, &mqtt, Event::Receive(&bytes)));
    assert!(apply(&r, &mut host, &context(1), Event::Receive(&bytes)));
    let count = host
        .effects
        .iter()
        .filter(|e| matches!(e, Effect::Tx(_)))
        .count();
    assert!(apply(&r, &mut host, &context(10), Event::Poll));
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Tx(_)))
            .count(),
        count
    );
}
#[test]
fn route_hint_is_used_then_cleared_on_fallback() {
    let mut host = Host::default();
    let r = router()
        .with_routes(1)
        .unwrap()
        .with_reliability(1, 10, 1)
        .unwrap();
    let mut tx = host.begin();
    r.set_route(&mut tx, 0, 10, 9, 100).unwrap();
    tx.commit().unwrap();
    let mut b = frame(2, 18);
    let mut h = Header::decode(&b).unwrap();
    h.destination = 10;
    h.flags |= 8;
    h.encode(&mut b).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Submit(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert!(apply(&r, &mut host, &context(10), Event::Poll));
    let txs: Vec<_> = host
        .effects
        .iter()
        .filter_map(|e| {
            if let Effect::Tx(b) = e {
                Some(Header::decode(b).unwrap())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(txs[0].next_hop, 9);
    assert_eq!(txs[1].next_hop, 0);
    assert!(!host.state.contains_key(&(5, 0)));
}
#[test]
fn decoded_routing_response_matches_peer_channel_and_stops_retry() {
    let mut host = Host::default();
    let r = router().with_reliability(1, 10, 1).unwrap();
    let mut request = frame(2, 88);
    let mut h = Header::decode(&request).unwrap();
    h.destination = 10;
    h.channel = 5;
    h.flags |= 8;
    h.encode(&mut request).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Submit(&request)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    let mut response = frame(10, 99);
    let mut rh = Header::decode(&response).unwrap();
    rh.destination = 2;
    rh.channel = 5;
    rh.encode(&mut response).unwrap();
    let mut data = [0; 32];
    let len = meshtastic_forwarding::control::encode_ack(88, 0, &mut data).unwrap();
    let mut tx = host.begin();
    assert!(r
        .observe_decoded_response(&context(1), &response, &data[..len], &mut tx)
        .unwrap());
    tx.commit().unwrap();
    assert!(apply(&r, &mut host, &context(10), Event::Poll));
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Tx(_)))
            .count(),
        1
    );
}
#[test]
fn decoded_request_stages_ack_again_for_a_duplicate_without_redelivery() {
    use meshtastic_forwarding::transactional::AckPolicy;
    let mut host = Host::default();
    let r = router();
    let mut b = frame(1, 77);
    let mut h = Header::decode(&b).unwrap();
    h.destination = 2;
    h.channel = 3;
    h.flags |= 8;
    h.encode(&mut b).unwrap();
    for _ in 0..2 {
        let mut tx = host.begin();
        r.receive_decoded(&context(0), &b, &[8, 1], AckPolicy::Allow, &mut tx)
            .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Deliver(_)))
            .count(),
        1
    );
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| **e == Effect::AckNeeded(1, 77, 3, 2))
            .count(),
        2
    );
}
#[test]
fn original_retransmission_is_relayed_again_without_redelivery() {
    let mut host = Host::default();
    let r = router();
    let b = frame(1, 65);
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert!(apply(&r, &mut host, &context(1), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(1), Event::Poll));
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Tx(_)))
            .count(),
        2
    );
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Deliver(_)))
            .count(),
        1
    );
}
#[test]
fn designated_next_hop_keeps_pending_transmission_after_duplicate() {
    let mut host = Host::default();
    let r = router();
    let mut b = frame(1, 90);
    let mut h = Header::decode(&b).unwrap();
    h.destination = 10;
    h.next_hop = 2;
    h.flags = 0x62;
    h.encode(&mut b).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Tx(_)))
            .count(),
        1
    );
}
#[test]
fn broadcast_ack_request_is_retained_locally_but_not_on_wire() {
    let mut host = Host::default();
    let r = router().with_reliability(1, 10, 1).unwrap();
    let mut b = frame(2, 24);
    b[12] = 0x09; // want ACK, hop limit one, stale hop_start zero
    assert!(apply(&r, &mut host, &context(0), Event::Submit(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert!(apply(&r, &mut host, &context(10), Event::Poll));
    let sent: Vec<_> = host
        .effects
        .iter()
        .filter_map(|e| {
            if let Effect::Tx(b) = e {
                Some(Header::decode(b).unwrap())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|h| !h.wants_ack() && h.hop_start() == 1));
}
#[test]
fn favorite_router_preserves_subsequent_hops_but_not_first_hop() {
    use meshtastic_forwarding::transactional::FavoriteKind;
    let mut host = Host::default();
    let r = TransactionalRouter::new(
        Config {
            node: 2,
            role: Role::Router,
            history_ms: 100,
            relay_jitter_ms: 0,
        },
        4,
        4,
    )
    .unwrap()
    .with_favorites(1)
    .unwrap();
    let mut tx = host.begin();
    r.set_favorite(&mut tx, 9, FavoriteKind::Router).unwrap();
    tx.commit().unwrap();
    let mut first = frame(1, 31);
    first[15] = 9;
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&first)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    let mut later = frame(1, 32);
    later[12] = 0x62;
    later[15] = 9;
    assert!(apply(&r, &mut host, &context(1), Event::Receive(&later)));
    assert!(apply(&r, &mut host, &context(1), Event::Poll));
    let tx: Vec<_> = host
        .effects
        .iter()
        .filter_map(|e| {
            if let Effect::Tx(b) = e {
                Some(Header::decode(b).unwrap())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(tx.len(), 2);
    assert_eq!(tx[0].hop_limit(), 2);
    assert_eq!(tx[1].hop_limit(), 2);
}
#[test]
fn client_base_does_not_cancel_favorite_packet() {
    use meshtastic_forwarding::transactional::FavoriteKind;
    let mut host = Host::default();
    let r = TransactionalRouter::new(
        Config {
            node: 2,
            role: Role::ClientBase,
            history_ms: 100,
            relay_jitter_ms: 0,
        },
        4,
        4,
    )
    .unwrap()
    .with_favorites(1)
    .unwrap();
    let mut tx = host.begin();
    r.set_favorite(&mut tx, 1, FavoriteKind::Other).unwrap();
    tx.commit().unwrap();
    let mut b = frame(1, 44);
    b[12] = 0x62;
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Tx(_)))
            .count(),
        1
    );
}
#[test]
fn known_directed_fallback_is_relayed_without_redelivery() {
    let mut host = Host::default();
    let r = router();
    let mut history = [0u8; 25];
    history[..4].copy_from_slice(&1u32.to_le_bytes());
    history[4..8].copy_from_slice(&73u32.to_le_bytes());
    history[8..16].copy_from_slice(&100u64.to_le_bytes());
    history[16] = 2;
    history[17] = 9;
    history[19] = 8;
    host.state.insert((2, 0), history.to_vec());
    let mut b = frame(1, 73);
    let mut h = Header::decode(&b).unwrap();
    h.destination = 10;
    h.flags = 0x62;
    h.next_hop = 0;
    h.relay = 8;
    h.encode(&mut b).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Tx(_)))
            .count(),
        1
    );
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Deliver(_)))
            .count(),
        0
    );
}
#[test]
fn matching_direct_reply_learns_route_from_recorded_origin_history() {
    use meshtastic_forwarding::transactional::AckPolicy;
    let mut host = Host::default();
    let r = router()
        .with_routes(1)
        .unwrap()
        .with_reliability(1, 10, 1)
        .unwrap();
    let mut req = frame(2, 55);
    let mut h = Header::decode(&req).unwrap();
    h.destination = 10;
    h.channel = 5;
    h.flags |= 8;
    h.encode(&mut req).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Submit(&req)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    let mut ack = frame(10, 56);
    let mut a = Header::decode(&ack).unwrap();
    a.destination = 2;
    a.channel = 5;
    a.relay = 10;
    a.encode(&mut ack).unwrap();
    let mut data = [0; 32];
    let n = meshtastic_forwarding::control::encode_ack(55, 0, &mut data).unwrap();
    let mut txn = host.begin();
    r.receive_decoded(&context(1), &ack, &data[..n], AckPolicy::Allow, &mut txn)
        .unwrap();
    txn.commit().unwrap();
    let mut next = frame(2, 57);
    let mut h = Header::decode(&next).unwrap();
    h.destination = 10;
    h.encode(&mut next).unwrap();
    assert!(apply(&r, &mut host, &context(2), Event::Submit(&next)));
    assert!(apply(&r, &mut host, &context(2), Event::Poll));
    let tx: Vec<_> = host
        .effects
        .iter()
        .filter_map(|e| {
            if let Effect::Tx(b) = e {
                Some(Header::decode(b).unwrap())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(tx.last().unwrap().next_hop, 10);
}

#[test]
fn quint_itf_replay_matches_real_transactional_router() {
    use std::collections::BTreeSet;
    let root: serde_json::Value = serde_json::from_str(include_str!(
        "../../../formal/quint/traces/meshtastic_forwarding.itf.json"
    ))
    .unwrap();
    let names = [
        "lastAction",
        "localDeliveries",
        "phase",
        "phaseBefore",
        "remaining",
        "sent",
        "sentBefore",
    ];
    let vars = root.get("vars").and_then(|v| v.as_array()).unwrap();
    assert_eq!(vars.len(), names.len());
    assert_eq!(
        vars.iter().map(|v| v.as_str().unwrap()).collect::<Vec<_>>(),
        names
    );
    let states = root.get("states").and_then(|v| v.as_array()).unwrap();
    assert!(states.len() > 1);
    let mut host = Host::default();
    let router = TransactionalRouter::new(
        Config {
            node: 2,
            role: Role::Client,
            history_ms: 1_000_000,
            relay_jitter_ms: 0,
        },
        4,
        4,
    )
    .unwrap()
    .with_reliability(1, 10, 2)
    .unwrap();
    let mut sent = 0u64;
    let mut deliveries = 0u64;
    let mut previous_phase = 0u64;
    let mut previous_sent = 0u64;
    let mut actions = BTreeSet::new();
    for (index, state) in states.iter().enumerate() {
        let object = state.as_object().unwrap();
        assert_eq!(object.len(), names.len() + 1);
        assert_eq!(
            object
                .get("#meta")
                .and_then(|v| v.get("index"))
                .and_then(|v| v.as_u64()),
            Some(index as u64)
        );
        let number = |name: &str| -> u64 {
            let value = object.get(name).unwrap().as_object().unwrap();
            assert_eq!(value.len(), 1, "unexpected ITF encoding for {name}");
            value
                .get("#bigint")
                .unwrap()
                .as_str()
                .unwrap()
                .parse()
                .unwrap()
        };
        let action = number("lastAction");
        let phase = number("phase");
        let now = index as u64 * 10;
        let ctx = context(now);
        if index == 0 {
            assert_eq!(
                (
                    action,
                    phase,
                    number("remaining"),
                    number("sent"),
                    number("localDeliveries")
                ),
                (7, 0, 0, 0, 0)
            );
            continue;
        }
        actions.insert(action);
        assert_eq!(
            number("phaseBefore"),
            if action == 7 { 0 } else { previous_phase }
        );
        assert_eq!(
            number("sentBefore"),
            if action == 7 { 0 } else { previous_sent }
        );
        match action {
            0 => {
                let mut b = frame(2, 1);
                let mut h = Header::decode(&b).unwrap();
                h.destination = 10;
                h.channel = 5;
                h.flags |= 8;
                h.encode(&mut b).unwrap();
                assert!(apply(&router, &mut host, &ctx, Event::Submit(&b)));
            }
            1 => {
                let before = host.state.clone();
                host.reject = true;
                assert!(!apply(&router, &mut host, &ctx, Event::Poll));
                host.reject = false;
                assert_eq!(host.state, before, "rejected step {index} changed state");
            }
            2 | 3 => assert!(apply(&router, &mut host, &ctx, Event::Poll)),
            4 => {
                let mut tx = host.begin();
                assert!(router.observe_response(&ctx, 10, 2, 5, 1, &mut tx).unwrap());
                tx.commit().unwrap();
            }
            5 | 6 => {
                let mut b = frame(3, 99);
                let mut h = Header::decode(&b).unwrap();
                h.destination = 2;
                h.flags = 0x60;
                h.encode(&mut b).unwrap();
                assert!(apply(&router, &mut host, &ctx, Event::Receive(&b)));
            }
            7 => {
                assert!(apply(&router, &mut host, &ctx, Event::Reset));
                sent = 0;
                deliveries = 0;
            }
            _ => panic!("unknown ITF action {action}"),
        }
        sent += host
            .effects
            .iter()
            .filter(|e| matches!(e, Effect::Tx(_)))
            .count() as u64;
        deliveries += host
            .effects
            .iter()
            .filter(|e| matches!(e, Effect::Deliver(_)))
            .count() as u64;
        host.effects.clear();
        assert_eq!(sent, number("sent"), "sent mismatch at {index}");
        assert_eq!(
            deliveries,
            number("localDeliveries"),
            "delivery mismatch at {index}"
        );
        let retry = host.state.get(&(4, 0));
        let queued = host.state.keys().any(|(table, _)| *table == 3);
        match phase {
            0 | 3 => {
                assert!(retry.is_none(), "unexpected retry at {index}");
                assert!(!queued, "unexpected queue at {index}");
            }
            1 | 2 => {
                let retry = retry.expect("missing retry state");
                let remaining = u32::from_le_bytes(retry[8..12].try_into().unwrap()) as u64;
                let armed = u32::from_le_bytes(retry[12..16].try_into().unwrap());
                assert_eq!(remaining, number("remaining"), "retry mismatch at {index}");
                assert_eq!(armed, if phase == 1 { 0 } else { 1 });
                assert_eq!(queued, phase == 1);
            }
            _ => panic!("unknown ITF phase {phase}"),
        }
        previous_phase = phase;
        previous_sent = sent;
    }
    assert_eq!(actions, (0..=7).collect());
}
#[test]
fn decoded_radio_receive_uses_supplied_weighted_delay() {
    use meshtastic_forwarding::transactional::AckPolicy;
    let mut host = Host::default();
    let r = router();
    let b = frame(1, 41);
    let mut tx = host.begin();
    r.receive_decoded_radio(&context(10), &b, &[8, 1], AckPolicy::Allow, 184, &mut tx)
        .unwrap();
    tx.commit().unwrap();
    assert!(host.effects.contains(&Effect::Set(194)));
    assert!(apply(&r, &mut host, &context(193), Event::Poll));
    assert!(!host.effects.iter().any(|e| matches!(e, Effect::Tx(_))));
    assert!(apply(&r, &mut host, &context(194), Event::Poll));
    assert!(host.effects.iter().any(|e| matches!(e, Effect::Tx(_))));
}
#[test]
fn directed_forward_is_retried_and_exhausts_without_local_failure() {
    let mut host = Host::default();
    let r = router()
        .with_routes(1)
        .unwrap()
        .with_reliability(1, 10, 1)
        .unwrap();
    let mut txn = host.begin();
    r.set_route(&mut txn, 0, 10, 9, 100).unwrap();
    txn.commit().unwrap();
    let mut b = frame(1, 81);
    let mut h = Header::decode(&b).unwrap();
    h.destination = 10;
    h.channel = 5;
    h.next_hop = 2;
    h.encode(&mut b).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert!(apply(&r, &mut host, &context(10), Event::Poll));
    assert!(apply(&r, &mut host, &context(20), Event::Poll));
    let txs: Vec<_> = host
        .effects
        .iter()
        .filter_map(|e| {
            if let Effect::Tx(b) = e {
                Some(Header::decode(b).unwrap())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(txs.len(), 2);
    assert_eq!(txs[0].next_hop, 9);
    assert_eq!(txs[1].next_hop, 0);
    assert!(!host
        .effects
        .iter()
        .any(|e| matches!(e, Effect::Notify(1, 81))));
}
#[test]
fn decoded_onward_ack_stops_the_forwarded_retry() {
    use meshtastic_forwarding::transactional::AckPolicy;
    let mut host = Host::default();
    let r = router()
        .with_routes(1)
        .unwrap()
        .with_reliability(1, 10, 1)
        .unwrap();
    let mut txn = host.begin();
    r.set_route(&mut txn, 0, 10, 9, 100).unwrap();
    txn.commit().unwrap();
    let mut b = frame(1, 82);
    let mut h = Header::decode(&b).unwrap();
    h.destination = 10;
    h.channel = 5;
    h.next_hop = 2;
    h.encode(&mut b).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    let mut ack = frame(10, 83);
    let mut ah = Header::decode(&ack).unwrap();
    ah.destination = 1;
    ah.channel = 5;
    ah.encode(&mut ack).unwrap();
    let mut data = [0; 32];
    let len = meshtastic_forwarding::control::encode_ack(82, 0, &mut data).unwrap();
    let mut txn = host.begin();
    r.receive_decoded(&context(1), &ack, &data[..len], AckPolicy::Allow, &mut txn)
        .unwrap();
    txn.commit().unwrap();
    assert!(!host.state.contains_key(&(4, 0)));
}
#[test]
fn local_and_broadcast_submissions_deliver_locally_without_false_remote_delivery() {
    let mut host = Host::default();
    let r = router();
    let mut local = frame(2, 70);
    let mut h = Header::decode(&local).unwrap();
    h.destination = 2;
    h.encode(&mut local).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Submit(&local)));
    assert!(host.effects.contains(&Effect::Deliver(local)));
    assert!(!host.state.keys().any(|(table, _)| *table == 3));
    host.effects.clear();
    let broadcast = frame(2, 71);
    assert!(apply(&r, &mut host, &context(1), Event::Submit(&broadcast)));
    assert!(host.effects.contains(&Effect::Deliver(broadcast)));
    assert!(host.state.keys().any(|(table, _)| *table == 3));
}
#[test]
fn decoded_unknown_port_is_rejected_before_state_changes() {
    use mesh_forwarding_api::host::StepError;
    use meshtastic_forwarding::transactional::{AckPolicy, ProtocolError};
    let mut host = Host::default();
    let r = router();
    let b = frame(1, 91);
    let mut txn = host.begin();
    assert_eq!(
        r.receive_decoded(&context(0), &b, &[], AckPolicy::Allow, &mut txn),
        Err(StepError::Protocol(ProtocolError::InvalidPort))
    );
    txn.abort();
    assert!(host.state.is_empty());
    assert!(host.effects.is_empty());
}
#[test]
fn incoming_zero_id_is_delivered_each_time_and_never_relayed() {
    let mut host = Host::default();
    let r = router();
    let b = frame(1, 0);
    assert!(apply(&r, &mut host, &context(0), Event::Receive(&b)));
    assert!(apply(&r, &mut host, &context(1), Event::Receive(&b)));
    assert_eq!(
        host.effects
            .iter()
            .filter(|e| matches!(e, Effect::Deliver(_)))
            .count(),
        2
    );
    assert!(apply(&r, &mut host, &context(1), Event::Poll));
    assert!(!host.effects.iter().any(|e| matches!(e, Effect::Tx(_))));
    assert!(!apply(
        &r,
        &mut host,
        &context(2),
        Event::Submit(&frame(2, 0))
    ));
}
#[test]
fn stale_decoded_response_cannot_cancel_retry() {
    use mesh_forwarding_api::host::StepError;
    use meshtastic_forwarding::transactional::ProtocolError;
    let mut host = Host::default();
    let r = router().with_reliability(1, 10, 1).unwrap();
    let mut b = frame(2, 64);
    let mut h = Header::decode(&b).unwrap();
    h.destination = 10;
    h.channel = 5;
    h.flags |= 8;
    h.encode(&mut b).unwrap();
    assert!(apply(&r, &mut host, &context(0), Event::Submit(&b)));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert!(apply(&r, &mut host, &context(5), Event::Poll));
    let before = host.state.clone();
    let mut txn = host.begin();
    assert_eq!(
        r.observe_response(&context(4), 10, 2, 5, 64, &mut txn),
        Err(StepError::Protocol(ProtocolError::TimeRegressed))
    );
    txn.abort();
    assert_eq!(host.state, before);
    assert!(host.state.contains_key(&(4, 0)));
}
#[test]
fn airtime_delays_other_armed_retries_without_delaying_own_transmission() {
    use meshtastic_forwarding::{transactional::AirtimeObservation, PacketKey};
    let mut host = Host::default();
    let r = router().with_reliability(2, 10, 1).unwrap();
    for id in [1, 2] {
        let mut b = frame(2, id);
        let mut h = Header::decode(&b).unwrap();
        h.destination = 10 + id;
        h.flags |= 8;
        h.encode(&mut b).unwrap();
        assert!(apply(&r, &mut host, &context(0), Event::Submit(&b)));
    }
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    assert!(apply(&r, &mut host, &context(0), Event::Poll));
    let mut txn = host.begin();
    r.observe_airtime(
        &context(1),
        AirtimeObservation::Transmit {
            airtime_ms: 5,
            packet: PacketKey { origin: 2, id: 1 },
        },
        &mut txn,
    )
    .unwrap();
    txn.commit().unwrap();
    let mut txn = host.begin();
    r.observe_airtime(
        &context(2),
        AirtimeObservation::Receive { airtime_ms: 2 },
        &mut txn,
    )
    .unwrap();
    txn.commit().unwrap();
    let deadline =
        |slot| u64::from_le_bytes(host.state.get(&(4, slot)).unwrap()[..8].try_into().unwrap());
    assert_eq!(deadline(0), 12);
    assert_eq!(deadline(1), 17);
}
