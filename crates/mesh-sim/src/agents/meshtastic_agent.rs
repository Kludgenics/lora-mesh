//! Experimental synthetic-workload adapter for the shared Meshtastic transition.
//! It is not selected as the benchmark baseline or a compatibility claim.
use crate::{
    agents::{meshtastic_channel::Channel, RadioAdmission, SimProtocolAgent},
    radio::RegionConfig,
};
use mesh_forwarding_api::{
    host::StepError,
    native::{EffectKind, NativeHost, NativeWorkspace},
    Context, Event, Ingress,
};
use meshanthrope_apps::KIND_CHAT_MSG;
use meshanthrope_core::{
    agent::{
        AgentStats, NodeAgent, NodeInput, NodeOutput, OutputSink, RadioMode, TimerId, TxId,
        TxTelemetry, TxTrafficClass,
    },
    codec::MAX_INNER_MTU,
    records::{RecordEnvelope, RecordIndex, RECORD_FLAG_INLINE_BODY},
    regulatory::{legal_fhss_channels_for_phy, select_tx_channel},
    toa::PhyModulation,
};
use meshtastic_forwarding::{
    ack::{self, AckRequest, ChannelSealer},
    control,
    shim::NativeShim,
    transactional::{AckPolicy, TransactionalRouter},
    Config, Header, Role, BROADCAST, HEADER_LEN,
};
use std::collections::{HashMap, HashSet};

const TIMER_TAG: u16 = 0x4d54;
const HISTORY: u32 = 64;
const QUEUE: u32 = 16;
type Host = NativeHost<96, 257, 16>;
type Workspace = NativeWorkspace<96, 257, 16>;
const INPUT_CAPACITY: usize = 16;
// Synthetic workload IDs must stay outside the simulator's ACK-ID range.
const ACK_ID_FLOOR: u32 = 0xff00_0000;
#[derive(Clone, Copy)]
enum InputKind {
    Receive,
    Submit,
    Poll,
}
#[derive(Clone, Copy)]
struct PendingInput {
    context: Context,
    kind: InputKind,
    bytes: [u8; MAX_INNER_MTU],
    len: usize,
    relay_delay_ms: Option<u32>,
}

fn synth_meshtastic_index(origin_uid: u32, event_id: u32, body_len: usize) -> RecordIndex {
    let mut record_id = [0u8; 16];
    record_id[0..4].copy_from_slice(&origin_uid.to_le_bytes());
    record_id[4..8].copy_from_slice(&event_id.to_le_bytes());
    record_id[8..12].copy_from_slice(b"MSHT");
    RecordIndex {
        record_id,
        origin_uid,
        ts_delta_ms: 0,
        kind: KIND_CHAT_MSG,
        scope_id: 1,
        key: 0,
        version: 0,
        recipient_tag: 0,
        flags: RECORD_FLAG_INLINE_BODY,
        body_len: body_len.min(u16::MAX as usize) as u16,
    }
}

pub struct ExperimentalMeshtasticAgent {
    node: u32,
    join_ms: u64,
    duration_ms: u64,
    region: RegionConfig,
    phy: PhyModulation,
    role: Role,
    tx_power_dbm: i32,
    antenna_gain_dbi: f64,
    host: Host,
    workspace: Workspace,
    router: TransactionalRouter,
    next_tx: TxId,
    active_tx: Option<TxId>,
    timer_generation: u64,
    fhss_cursor: usize,
    telemetry: Option<TxTelemetry>,
    stats: AgentStats,
    inputs: [Option<PendingInput>; INPUT_CAPACITY],
    input_len: usize,
    retryable_backpressure: u64,
    channel: Option<Channel>,
    next_ack_id: u32,
    channel_utilization: u8,
    used_application_ids: HashSet<u32>,
    received_payloads: HashMap<u32, Vec<u8>>,
    provisional_poll: Option<Box<Host>>,
    radio_denials: u64,
    last_radio_denial: Option<RadioAdmission>,
    pending_rejection_timer: Option<(u64, u64)>,
    retry_not_before: Option<u64>,
}
impl ExperimentalMeshtasticAgent {
    pub fn new(
        node: u32,
        join_ms: u64,
        duration_ms: u64,
        region: RegionConfig,
        phy: PhyModulation,
        role: Role,
    ) -> Self {
        // These constants are below the checked router limits.
        let router = match TransactionalRouter::new(
            Config {
                node,
                role,
                history_ms: 120_000,
                relay_jitter_ms: 400,
            },
            HISTORY,
            QUEUE,
        )
        .and_then(|r| r.with_reliability(8, 2_000, 2))
        .and_then(|r| r.with_routes(4))
        {
            Ok(router) => router,
            Err(_) => unreachable!("fixed capacity exceeds router limit"),
        };
        Self {
            node,
            join_ms,
            duration_ms,
            region,
            phy,
            role,
            tx_power_dbm: 14,
            antenna_gain_dbi: 0.0,
            host: Host::new(),
            workspace: Workspace::new(),
            router,
            next_tx: TxId::from_sequence(1),
            active_tx: None,
            timer_generation: 0,
            fhss_cursor: 0,
            telemetry: None,
            stats: AgentStats::new(),
            inputs: [None; INPUT_CAPACITY],
            input_len: 0,
            retryable_backpressure: 0,
            channel: None,
            next_ack_id: u32::MAX,
            channel_utilization: 0,
            used_application_ids: HashSet::new(),
            received_payloads: HashMap::new(),
            provisional_poll: None,
            radio_denials: 0,
            last_radio_denial: None,
            pending_rejection_timer: None,
            retry_not_before: None,
        }
    }

    /// Configure this node's hardware TX power (`dBm`) and antenna gain (`dBi`) so per-frame
    /// `NodeOutput::RadioTx.tx_power_cb` matches `radio::nominal_frame_tx_power_cb`.
    pub fn with_rf_power(mut self, tx_power_dbm: i32, antenna_gain_dbi: f64) -> Self {
        self.tx_power_dbm = tx_power_dbm;
        self.antenna_gain_dbi = antenna_gain_dbi;
        self
    }
    /// Enable legacy PSK channel frames and routing acknowledgements.
    pub fn with_channel(mut self, channel: Channel) -> Self {
        self.channel = Some(channel);
        self
    }
    pub const fn retryable_backpressure(&self) -> u64 {
        self.retryable_backpressure
    }
    pub const fn radio_denials(&self) -> u64 {
        self.radio_denials
    }
    pub const fn last_radio_denial(&self) -> Option<RadioAdmission> {
        self.last_radio_denial
    }
    /// Inspect the decrypted/decoded application payload delivered for `event_id`.
    pub fn received_payload(&self, event_id: u32) -> Option<&[u8]> {
        self.received_payloads.get(&event_id).map(Vec::as_slice)
    }
    fn context(&self, now_ms: u64, ingress: Ingress) -> Context {
        let mixed = now_ms
            .wrapping_mul(0x9e37_79b9)
            .wrapping_add(u64::from(self.node));
        Context {
            now_ms,
            random: (mixed ^ (mixed >> 32)) as u32,
            ingress,
        }
    }
    fn enqueue(
        &mut self,
        context: Context,
        kind: InputKind,
        bytes: &[u8],
        relay_delay_ms: Option<u32>,
    ) {
        if self.input_len >= INPUT_CAPACITY || bytes.len() > MAX_INNER_MTU {
            self.stats.ctrl_queue_full_drops = self.stats.ctrl_queue_full_drops.saturating_add(1);
            return;
        }
        let mut frame = [0; MAX_INNER_MTU];
        frame[..bytes.len()].copy_from_slice(bytes);
        let pending = PendingInput {
            context,
            kind,
            bytes: frame,
            len: bytes.len(),
            relay_delay_ms,
        };
        if matches!(kind, InputKind::Poll) {
            self.inputs.copy_within(..self.input_len, 1);
            self.inputs[0] = Some(pending);
        } else {
            self.inputs[self.input_len] = Some(pending);
        }
        self.input_len += 1;
    }
    fn pump(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        loop {
            self.drain(now_ms, out);
            if self.provisional_poll.is_some()
                || self.pending_rejection_timer.is_some()
                || self.retry_not_before.is_some()
            {
                return;
            }
            let Some(input) = self.inputs.first().copied().flatten() else {
                break;
            };
            if matches!(input.kind, InputKind::Poll)
                && (self.active_tx.is_some() || self.host.effect_count() != 0)
            {
                return;
            }
            let event = match input.kind {
                InputKind::Receive => Event::Receive(&input.bytes[..input.len]),
                InputKind::Submit => Event::Submit(&input.bytes[..input.len]),
                InputKind::Poll => Event::Poll,
            };
            let mut context = input.context;
            context.now_ms = context.now_ms.max(now_ms);
            let snapshot = if matches!(input.kind, InputKind::Poll) {
                Some(Box::new(self.host.clone()))
            } else {
                None
            };
            if !self.invoke(&context, event, input.relay_delay_ms) {
                self.retryable_backpressure = self.retryable_backpressure.saturating_add(1);
                return;
            }
            if matches!(
                self.host.peek_effect().map(|effect| effect.kind()),
                Some(EffectKind::Transmit { .. })
            ) {
                self.provisional_poll = snapshot;
            }
            self.inputs.copy_within(1..self.input_len, 0);
            self.input_len -= 1;
            self.inputs[self.input_len] = None;
        }
    }
    /// Returns false only when host backpressure leaves the input retryable.
    fn invoke(&mut self, context: &Context, event: Event<'_>, relay_delay_ms: Option<u32>) -> bool {
        let mut shim = NativeShim::new(&self.router, &mut self.host, &mut self.workspace);
        let result = match (event, relay_delay_ms) {
            (Event::Receive(bytes), delay) => {
                let decoded = Header::decode(bytes).ok().and_then(|header| {
                    self.channel
                        .as_ref()
                        .filter(|channel| channel.hash() == header.channel)
                        .map(|channel| {
                            let mut plain = [0; MAX_INNER_MTU];
                            let payload = &bytes[HEADER_LEN..];
                            plain[..payload.len()].copy_from_slice(payload);
                            channel.apply(header.origin, header.id, &mut plain[..payload.len()]);
                            (plain, payload.len())
                        })
                });
                match decoded {
                    Some((plain, len))
                        if control::decode_data(&plain[..len]).is_ok_and(|data| data.port != 0) =>
                    {
                        if let Some(delay) = delay {
                            shim.receive_decoded_radio(
                                context,
                                bytes,
                                &plain[..len],
                                AckPolicy::Allow,
                                delay,
                            )
                        } else {
                            shim.receive_decoded(context, bytes, &plain[..len], AckPolicy::Allow)
                        }
                    }
                    _ => {
                        if let Some(delay) = delay {
                            shim.receive_radio(context, bytes, delay)
                        } else {
                            shim.step(context, event)
                        }
                    }
                }
            }
            (Event::Submit(bytes), Some(delay)) => shim.submit_with_delay(context, bytes, delay),
            _ => shim.step(context, event),
        };
        match result {
            Ok(()) => true,
            Err(StepError::Host(mesh_forwarding_api::native::Error::EffectFull)) => false,
            Err(StepError::Protocol(meshtastic_forwarding::transactional::ProtocolError::Full)) => {
                false
            }
            Err(StepError::Host(_)) | Err(StepError::Protocol(_)) => {
                self.stats.ctrl_queue_full_drops =
                    self.stats.ctrl_queue_full_drops.saturating_add(1);
                true
            }
        }
    }
    fn drain(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if let Some((at_ms, generation)) = self.pending_rejection_timer {
            if !out.push(NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::Custom {
                    tag: TIMER_TAG,
                    arg: generation,
                },
            }) {
                self.stats.radio_output_rejected =
                    self.stats.radio_output_rejected.saturating_add(1);
                return;
            }
            self.timer_generation = generation;
            self.pending_rejection_timer = None;
        }
        if self.provisional_poll.is_some() && self.active_tx.is_some() {
            return;
        }
        while let Some(effect) = self.host.peek_effect().copied() {
            let is_tx = matches!(effect.kind(), EffectKind::Transmit { .. });
            let accepted = match effect.kind() {
                EffectKind::Deliver => match Header::decode(effect.bytes()) {
                    Ok(header) => {
                        let delivered_payload: Option<Vec<u8>> =
                            if let Some(channel) = self.channel.as_ref() {
                                if channel.hash() != header.channel {
                                    None
                                } else {
                                    let mut plain = [0; MAX_INNER_MTU];
                                    let payload = &effect.bytes()[HEADER_LEN..];
                                    plain[..payload.len()].copy_from_slice(payload);
                                    channel.apply(
                                        header.origin,
                                        header.id,
                                        &mut plain[..payload.len()],
                                    );
                                    control::decode_data(&plain[..payload.len()])
                                        .ok()
                                        .filter(|data| {
                                            data.port != 0 && data.port != control::ROUTING_APP
                                        })
                                        .map(|data| data.payload.to_vec())
                                }
                            } else {
                                Some(effect.bytes()[HEADER_LEN..].to_vec())
                            };
                        if let Some(bytes) = delivered_payload {
                            let idx = synth_meshtastic_index(header.origin, header.id, bytes.len());
                            let Ok(envelope) = RecordEnvelope::new(idx, &bytes) else {
                                self.stats.ctrl_queue_full_drops =
                                    self.stats.ctrl_queue_full_drops.saturating_add(1);
                                self.host.pop_effect();
                                continue;
                            };
                            if out.push(NodeOutput::RecordDeliver {
                                event_id: header.id,
                                envelope,
                            }) {
                                self.received_payloads.insert(header.id, bytes);
                                true
                            } else {
                                false
                            }
                        } else {
                            true
                        }
                    }
                    Err(_) => {
                        self.stats.ctrl_queue_full_drops =
                            self.stats.ctrl_queue_full_drops.saturating_add(1);
                        true
                    }
                },
                EffectKind::Transmit { .. } => {
                    if self.active_tx.is_some() {
                        return;
                    }
                    let bytes = effect.bytes();
                    let mut frame = [0; MAX_INNER_MTU];
                    if bytes.len() > frame.len() {
                        self.stats.ctrl_queue_full_drops =
                            self.stats.ctrl_queue_full_drops.saturating_add(1);
                        true
                    } else {
                        frame[..bytes.len()].copy_from_slice(bytes);
                        let regime = self.region.to_sim_regime();
                        let channels = legal_fhss_channels_for_phy(regime, self.phy);
                        let (_, freq_hz) = select_tx_channel(
                            regime,
                            false,
                            u32::from(self.phy.bw_khz()),
                            channels,
                            self.fhss_cursor,
                        );
                        let tx_power_cb = crate::radio::nominal_frame_tx_power_cb(
                            self.region,
                            freq_hz,
                            self.tx_power_dbm,
                            self.antenna_gain_dbi,
                        );
                        let tx_id = self.next_tx;
                        if out.push(NodeOutput::RadioTx {
                            tx_id,
                            freq_hz,
                            phy: self.phy,
                            tx_power_cb,
                            bytes: frame,
                            len: bytes.len(),
                        }) {
                            self.active_tx = Some(tx_id);
                            self.next_tx = tx_id.next();
                            self.telemetry = Some(TxTelemetry {
                                class: TxTrafficClass::Flood,
                                dst_uid: None,
                                is_discovery: false,
                            });
                            true
                        } else {
                            false
                        }
                    }
                }
                EffectKind::SetTimer { at_ms, .. } => {
                    let Some(generation) = self.timer_generation.checked_add(1) else {
                        self.stats.ctrl_queue_full_drops =
                            self.stats.ctrl_queue_full_drops.saturating_add(1);
                        return;
                    };
                    if out.push(NodeOutput::SetTimer {
                        at_ms,
                        timer_id: TimerId::Custom {
                            tag: TIMER_TAG,
                            arg: generation,
                        },
                    }) {
                        self.timer_generation = generation;
                        true
                    } else {
                        false
                    }
                }
                EffectKind::CancelTimer { .. } => {
                    let Some(generation) = self.timer_generation.checked_add(1) else {
                        self.stats.ctrl_queue_full_drops =
                            self.stats.ctrl_queue_full_drops.saturating_add(1);
                        return;
                    };
                    self.timer_generation = generation;
                    true
                }
                EffectKind::AckNeeded {
                    destination,
                    request_id,
                    channel,
                    hop_limit,
                } if self.channel.is_some() => {
                    if self.next_ack_id < ACK_ID_FLOOR {
                        self.stats.ctrl_queue_full_drops =
                            self.stats.ctrl_queue_full_drops.saturating_add(1);
                        true
                    } else {
                        if self.input_len >= INPUT_CAPACITY {
                            return;
                        }
                        let mut frame = [0; MAX_INNER_MTU];
                        let request = AckRequest::new(destination, request_id, channel, hop_limit);
                        let result = request.ok().and_then(|request| {
                            ack::build_frame(
                                self.channel.as_mut()?,
                                self.node,
                                self.next_ack_id,
                                request,
                                &mut frame,
                            )
                            .ok()
                        });
                        if let Some(len) = result {
                            let ctx = self.context(now_ms, Ingress::Local);
                            let delay = match self.phy {
                                PhyModulation::Lora { sf, bw, .. } => {
                                    meshtastic_forwarding::timing::slot_ms(
                                        u32::from(sf.as_u8()),
                                        u32::from(bw.as_khz()),
                                    )
                                    .ok()
                                    .map(|slot| {
                                        let cw = 3 + u32::from(self.channel_utilization) * 5 / 100;
                                        (ctx.random % (1 << cw)) * slot
                                    })
                                }
                                PhyModulation::Fsk { .. } => None,
                            };
                            self.enqueue(ctx, InputKind::Submit, &frame[..len as usize], delay);
                            self.next_ack_id -= 1;
                            true
                        } else {
                            self.stats.ctrl_queue_full_drops =
                                self.stats.ctrl_queue_full_drops.saturating_add(1);
                            true
                        }
                    }
                }
                EffectKind::Notify { .. } | EffectKind::AckNeeded { .. } => {
                    self.stats.ctrl_queue_full_drops =
                        self.stats.ctrl_queue_full_drops.saturating_add(1);
                    true
                }
            };
            if !accepted {
                self.stats.radio_output_rejected =
                    self.stats.radio_output_rejected.saturating_add(1);
                return;
            }
            self.host.pop_effect();
            if is_tx {
                return;
            }
        }
    }
}
impl NodeAgent for ExperimentalMeshtasticAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        let now_ms = match input {
            NodeInput::Timer { now_ms, .. }
            | NodeInput::RecordTx { now_ms, .. }
            | NodeInput::RadioRx { now_ms, .. }
            | NodeInput::TxDone { now_ms, .. }
            | NodeInput::CadActivity { now_ms, .. }
            | NodeInput::ClockSourceUpdated { now_ms, .. } => now_ms,
        };
        self.drain(now_ms, out);
        match input {
            NodeInput::RecordTx {
                now_ms,
                event_id,
                dst,
                body: payload,
                ..
            } if now_ms >= self.join_ms => {
                if self.channel.is_some()
                    && (event_id == 0
                        || event_id >= ACK_ID_FLOOR
                        || self.used_application_ids.contains(&event_id))
                {
                    self.stats.ctrl_queue_full_drops =
                        self.stats.ctrl_queue_full_drops.saturating_add(1);
                    return;
                }
                let overhead = if self.channel.is_some() {
                    if payload.len() < 128 {
                        4
                    } else {
                        5
                    }
                } else {
                    0
                };
                if payload.len() + overhead > MAX_INNER_MTU - HEADER_LEN {
                    self.stats.ctrl_queue_full_drops =
                        self.stats.ctrl_queue_full_drops.saturating_add(1);
                    return;
                }
                let mut frame = [0; MAX_INNER_MTU];
                let len = HEADER_LEN + overhead + payload.len();
                let header = Header {
                    destination: dst.unwrap_or(BROADCAST),
                    origin: self.node,
                    id: event_id,
                    flags: if self.channel.is_some() && dst.is_some() {
                        0x6b
                    } else {
                        0x63
                    },
                    channel: self.channel.as_ref().map_or(0, Channel::hash),
                    next_hop: 0,
                    relay: self.node as u8,
                };
                if header.encode(&mut frame[..len]).is_err() {
                    self.stats.ctrl_queue_full_drops =
                        self.stats.ctrl_queue_full_drops.saturating_add(1);
                    return;
                }
                if let Some(channel) = &mut self.channel {
                    let mut plain = [0; MAX_INNER_MTU];
                    plain[0..3].copy_from_slice(&[8, 1, 18]);
                    if payload.len() < 128 {
                        plain[3] = payload.len() as u8;
                    } else {
                        plain[3] = (payload.len() as u8) | 0x80;
                        plain[4] = 1;
                    }
                    plain[overhead..overhead + payload.len()].copy_from_slice(payload);
                    if channel
                        .seal(
                            self.node,
                            event_id,
                            channel.hash(),
                            &plain[..overhead + payload.len()],
                            &mut frame[HEADER_LEN..len],
                        )
                        .is_err()
                    {
                        self.stats.ctrl_queue_full_drops =
                            self.stats.ctrl_queue_full_drops.saturating_add(1);
                        return;
                    }
                } else {
                    frame[HEADER_LEN..len].copy_from_slice(payload);
                }
                let ctx = self.context(now_ms, Ingress::Local);
                let previous_len = self.input_len;
                self.enqueue(ctx, InputKind::Submit, &frame[..len], None);
                if self.channel.is_some() && self.input_len > previous_len {
                    self.used_application_ids.insert(event_id);
                }
            }
            NodeInput::RadioRx {
                now_ms,
                bytes,
                snr_db_x4,
                ..
            } if now_ms >= self.join_ms => {
                let ctx = self.context(now_ms, Ingress::Radio);
                let delay = match self.phy {
                    PhyModulation::Lora { sf, bw, .. } => meshtastic_forwarding::timing::slot_ms(
                        u32::from(sf.as_u8()),
                        u32::from(bw.as_khz()),
                    )
                    .ok()
                    .and_then(|slot| {
                        meshtastic_forwarding::timing::weighted_delay_ms(
                            self.role,
                            i32::from(snr_db_x4).clamp(-80, 40),
                            ctx.random,
                            slot,
                        )
                        .ok()
                    }),
                    PhyModulation::Fsk { .. } => None,
                };
                self.enqueue(ctx, InputKind::Receive, bytes, delay);
            }
            NodeInput::Timer {
                now_ms,
                timer_id:
                    TimerId::Custom {
                        tag: TIMER_TAG,
                        arg,
                    },
            } if arg == self.timer_generation => {
                if let Some(at_ms) = self.retry_not_before {
                    if now_ms < at_ms {
                        return;
                    }
                    self.retry_not_before = None;
                }
                let ctx = self.context(now_ms, Ingress::Local);
                self.enqueue(ctx, InputKind::Poll, &[], None);
            }
            NodeInput::TxDone { tx_id, .. }
                if self.active_tx == Some(tx_id) && self.provisional_poll.is_none() =>
            {
                self.active_tx = None
            }
            _ => (),
        }
        self.pump(now_ms, out);
        self.drain(now_ms, out);
    }
    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.telemetry
    }
    fn telemetry_stats(&self) -> AgentStats {
        self.stats
    }
}
impl SimProtocolAgent for ExperimentalMeshtasticAgent {
    fn channel_utilization(&mut self, percent: u8) {
        self.channel_utilization = percent.min(100);
    }

    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        if !out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
            freq_hz: self.region.default_freq_hz(),
            phy: self.phy,
            until_ms: self.duration_ms.max(60_000),
        })) {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
        }
    }
    fn radio_admission(
        &mut self,
        now_ms: u64,
        tx_id: TxId,
        result: RadioAdmission,
        out: &mut dyn OutputSink,
    ) {
        if self.active_tx != Some(tx_id) {
            return;
        }
        let Some(snapshot) = self.provisional_poll.take() else {
            return;
        };
        if result == RadioAdmission::Accepted {
            let channels = legal_fhss_channels_for_phy(self.region.to_sim_regime(), self.phy);
            if matches!(self.region, RegionConfig::Us915) && channels > 1 && self.phy.bw_khz() < 500
            {
                self.fhss_cursor = self.fhss_cursor.wrapping_add(1);
            }
            self.pump(now_ms, out);
            self.drain(now_ms, out);
            return;
        }
        self.host = *snapshot;
        self.active_tx = None;
        self.telemetry = None;
        self.radio_denials = self.radio_denials.saturating_add(1);
        self.last_radio_denial = Some(result);
        let Some(generation) = self.timer_generation.checked_add(1) else {
            return;
        };
        // Duty-cycle exhaustion can clear with time; static configuration failures cannot.
        if matches!(
            result,
            RadioAdmission::Rejected(
                meshanthrope_core::regulatory::TxLegalError::EuDutyCycleExceeded
            )
        ) {
            let retry_at = now_ms.saturating_add(1_000);
            self.retry_not_before = Some(retry_at);
            self.pending_rejection_timer = Some((retry_at, generation));
            self.drain(now_ms, out);
        } else {
            self.timer_generation = generation;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshanthrope_core::{
        agent::{AgentOutputBuf, NodeAgent},
        dtn::Priority,
    };
    fn agent(id: u32) -> ExperimentalMeshtasticAgent {
        ExperimentalMeshtasticAgent::new(
            id,
            0,
            60_000,
            RegionConfig::Eu868,
            PhyModulation::SHORT_FAST,
            Role::Client,
        )
    }
    fn rec_tx(
        now_ms: u64,
        event_id: u32,
        dst: Option<u32>,
        payload: &'static [u8],
    ) -> NodeInput<'static> {
        NodeInput::RecordTx {
            now_ms,
            event_id,
            priority: Priority::P1Standard,
            dst,
            index: synth_meshtastic_index(1, event_id, payload.len()),
            body: payload,
        }
    }
    #[test]
    fn encrypted_unicast_emits_wire_ack_and_cancels_retry() {
        use crate::agents::meshtastic_channel::Psk;
        let channel = Channel::new(b"test", Psk::Aes128([7; 16]));
        let mut source = agent(1).with_channel(channel.clone());
        let mut receiver = agent(2).with_channel(channel.clone());
        let mut out = AgentOutputBuf::<32>::new();
        source.step(rec_tx(0, 42, Some(2), b"abc"), &mut out);
        let timer = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::SetTimer { timer_id, .. } = e {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .unwrap();
        let mut out = AgentOutputBuf::<32>::new();
        source.step(
            NodeInput::Timer {
                now_ms: 0,
                timer_id: timer,
            },
            &mut out,
        );
        let (tx_id, packet) = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::RadioTx {
                    tx_id, bytes, len, ..
                } = e
                {
                    Some((*tx_id, bytes[..*len].to_vec()))
                } else {
                    None
                }
            })
            .unwrap();
        let mut accepted = AgentOutputBuf::<32>::new();
        source.radio_admission(0, tx_id, RadioAdmission::Accepted, &mut accepted);
        let retry_timer = accepted
            .iter()
            .filter_map(|e| {
                if let NodeOutput::SetTimer { timer_id, .. } = e {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .last()
            .unwrap();
        assert_ne!(&packet[HEADER_LEN..], b"abc");
        let mut out = AgentOutputBuf::<32>::new();
        receiver.step(
            NodeInput::RadioRx {
                now_ms: 100,
                freq_hz: RegionConfig::Eu868.default_freq_hz(),
                phy: receiver.phy,
                rssi_dbm: -80,
                snr_db_x4: 0,
                bytes: &packet,
            },
            &mut out,
        );
        assert!(out
            .iter()
            .any(|e| matches!(e, NodeOutput::RecordDeliver { event_id: 42, .. })));
        let (due, timer) = out
            .iter()
            .filter_map(|e| {
                if let NodeOutput::SetTimer { at_ms, timer_id } = e {
                    Some((*at_ms, *timer_id))
                } else {
                    None
                }
            })
            .last()
            .unwrap();
        assert!(due > 100);
        let mut out = AgentOutputBuf::<32>::new();
        receiver.step(
            NodeInput::Timer {
                now_ms: due,
                timer_id: timer,
            },
            &mut out,
        );
        let ack = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::RadioTx { bytes, len, .. } = e {
                    Some(bytes[..*len].to_vec())
                } else {
                    None
                }
            })
            .unwrap();
        let header = Header::decode(&ack).unwrap();
        assert_eq!(header.destination, 1);
        let mut decoded = ack[HEADER_LEN..].to_vec();
        channel.apply(header.origin, header.id, &mut decoded);
        let data = control::decode_data(&decoded).unwrap();
        assert_eq!((data.port, data.request_id), (control::ROUTING_APP, 42));
        let mut out = AgentOutputBuf::<32>::new();
        source.step(NodeInput::TxDone { now_ms: 100, tx_id }, &mut out);
        source.step(
            NodeInput::RadioRx {
                now_ms: 101,
                freq_hz: RegionConfig::Eu868.default_freq_hz(),
                phy: source.phy,
                rssi_dbm: -80,
                snr_db_x4: 0,
                bytes: &ack,
            },
            &mut out,
        );
        assert!(!out
            .iter()
            .any(|e| matches!(e, NodeOutput::RecordDeliver { .. })));
        let mut out = AgentOutputBuf::<32>::new();
        source.step(
            NodeInput::Timer {
                now_ms: 10_000,
                timer_id: retry_timer,
            },
            &mut out,
        );
        assert!(!out.iter().any(|e| matches!(e, NodeOutput::RadioTx { .. })));
    }

    #[test]
    fn denied_radio_restores_poll_and_retries_only_after_admission() {
        use crate::agents::meshtastic_channel::Psk;
        use meshanthrope_core::regulatory::TxLegalError;
        let mut node = agent(1).with_channel(Channel::new(b"test", Psk::Aes128([7; 16])));
        let mut out = AgentOutputBuf::<32>::new();
        node.step(rec_tx(0, 42, Some(2), b"data"), &mut out);
        let timer = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::SetTimer { timer_id, .. } = e {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .unwrap();
        let mut out = AgentOutputBuf::<32>::new();
        node.step(
            NodeInput::Timer {
                now_ms: 0,
                timer_id: timer,
            },
            &mut out,
        );
        let (first_id, first_frame) = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::RadioTx {
                    tx_id, bytes, len, ..
                } = e
                {
                    Some((*tx_id, bytes[..*len].to_vec()))
                } else {
                    None
                }
            })
            .unwrap();
        assert!(!out.iter().any(|e| matches!(e, NodeOutput::SetTimer { .. })));
        let mut denied = AgentOutputBuf::<32>::new();
        node.radio_admission(
            0,
            first_id,
            RadioAdmission::Rejected(TxLegalError::EuDutyCycleExceeded),
            &mut denied,
        );
        assert_eq!(node.radio_denials(), 1);
        assert_eq!(
            node.last_radio_denial(),
            Some(RadioAdmission::Rejected(TxLegalError::EuDutyCycleExceeded))
        );
        assert!(node.active_tx.is_none());
        let retry_timer = denied
            .iter()
            .find_map(|e| {
                if let NodeOutput::SetTimer {
                    at_ms: 1000,
                    timer_id,
                } = e
                {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .unwrap();
        let mut out = AgentOutputBuf::<32>::new();
        node.step(
            NodeInput::Timer {
                now_ms: 1000,
                timer_id: retry_timer,
            },
            &mut out,
        );
        let (second_id, second_frame) = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::RadioTx {
                    tx_id, bytes, len, ..
                } = e
                {
                    Some((*tx_id, bytes[..*len].to_vec()))
                } else {
                    None
                }
            })
            .unwrap();
        assert_ne!(first_id, second_id);
        assert_eq!(first_frame, second_frame);
        let mut accepted = AgentOutputBuf::<32>::new();
        node.radio_admission(1000, second_id, RadioAdmission::Accepted, &mut accepted);
        node.radio_admission(
            1000,
            first_id,
            RadioAdmission::Rejected(TxLegalError::EuDutyCycleExceeded),
            &mut accepted,
        );
        assert_eq!(
            node.radio_denials(),
            1,
            "stale admission feedback must be ignored"
        );
        let protocol_timer = accepted
            .iter()
            .find_map(|e| {
                if let NodeOutput::SetTimer {
                    at_ms: 3000,
                    timer_id,
                } = e
                {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .unwrap();
        node.step(
            NodeInput::TxDone {
                now_ms: 1001,
                tx_id: second_id,
            },
            &mut accepted,
        );
        let mut out = AgentOutputBuf::<32>::new();
        node.step(
            NodeInput::Timer {
                now_ms: 3000,
                timer_id: protocol_timer,
            },
            &mut out,
        );
        let (retry_id, retry_frame) = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::RadioTx {
                    tx_id, bytes, len, ..
                } = e
                {
                    Some((*tx_id, bytes[..*len].to_vec()))
                } else {
                    None
                }
            })
            .unwrap();
        let mut denied = AgentOutputBuf::<32>::new();
        node.radio_admission(
            3000,
            retry_id,
            RadioAdmission::Rejected(TxLegalError::EuDutyCycleExceeded),
            &mut denied,
        );
        let retry_timer = denied
            .iter()
            .find_map(|e| {
                if let NodeOutput::SetTimer {
                    at_ms: 4000,
                    timer_id,
                } = e
                {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .unwrap();
        let mut out = AgentOutputBuf::<32>::new();
        node.step(
            NodeInput::Timer {
                now_ms: 4000,
                timer_id: retry_timer,
            },
            &mut out,
        );
        let (accepted_id, accepted_frame) = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::RadioTx {
                    tx_id, bytes, len, ..
                } = e
                {
                    Some((*tx_id, bytes[..*len].to_vec()))
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(retry_frame, accepted_frame);
        let mut accepted = AgentOutputBuf::<32>::new();
        node.radio_admission(4000, accepted_id, RadioAdmission::Accepted, &mut accepted);
        let next_timer = accepted
            .iter()
            .find_map(|e| {
                if let NodeOutput::SetTimer {
                    at_ms: 6000,
                    timer_id,
                } = e
                {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .unwrap();
        node.step(
            NodeInput::TxDone {
                now_ms: 4001,
                tx_id: accepted_id,
            },
            &mut accepted,
        );
        let mut out = AgentOutputBuf::<32>::new();
        node.step(
            NodeInput::Timer {
                now_ms: 6000,
                timer_id: next_timer,
            },
            &mut out,
        );
        assert!(
            out.iter().any(|e| matches!(e, NodeOutput::RadioTx { .. })),
            "denied retry must not consume a retry attempt"
        );
    }

    #[test]
    fn rejected_recovery_timer_remains_pending_until_sink_accepts() {
        struct Reject;
        impl OutputSink for Reject {
            fn push(&mut self, _: NodeOutput) -> bool {
                false
            }
        }
        use meshanthrope_core::regulatory::TxLegalError;
        let mut node = agent(1);
        let mut out = AgentOutputBuf::<32>::new();
        node.step(rec_tx(0, 42, Some(2), b"data"), &mut out);
        let timer = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::SetTimer { timer_id, .. } = e {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .unwrap();
        let mut out = AgentOutputBuf::<32>::new();
        node.step(
            NodeInput::Timer {
                now_ms: 0,
                timer_id: timer,
            },
            &mut out,
        );
        let tx_id = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::RadioTx { tx_id, .. } = e {
                    Some(*tx_id)
                } else {
                    None
                }
            })
            .unwrap();
        node.radio_admission(
            0,
            tx_id,
            RadioAdmission::Rejected(TxLegalError::EuDutyCycleExceeded),
            &mut Reject,
        );
        assert!(node.pending_rejection_timer.is_some());
        let mut out = AgentOutputBuf::<32>::new();
        node.step(
            NodeInput::CadActivity {
                now_ms: 1,
                freq_hz: 0,
                phy: node.phy,
            },
            &mut out,
        );
        assert!(node.pending_rejection_timer.is_none());
        assert!(out
            .iter()
            .any(|e| matches!(e, NodeOutput::SetTimer { at_ms: 1000, .. })));
        let mut during_cooldown = AgentOutputBuf::<32>::new();
        node.step(rec_tx(500, 43, None, b"later"), &mut during_cooldown);
        assert!(!during_cooldown
            .iter()
            .any(|e| matches!(e, NodeOutput::RadioTx { .. } | NodeOutput::SetTimer { .. })));
        assert_eq!(node.input_len, 1);
    }

    #[test]
    fn unknown_channel_is_relayed_without_local_delivery() {
        use crate::agents::meshtastic_channel::Psk;
        let channel = Channel::new(b"local", Psk::Aes128([7; 16]));
        let mut repeater = agent(2).with_channel(channel.clone());
        let mut frame = [0; 20];
        Header {
            destination: 3,
            origin: 1,
            id: 42,
            flags: 0x63,
            channel: channel.hash() ^ 1,
            next_hop: 0,
            relay: 1,
        }
        .encode(&mut frame)
        .unwrap();
        frame[HEADER_LEN..].copy_from_slice(&[1, 2, 3, 4]);
        let mut out = AgentOutputBuf::<32>::new();
        repeater.step(
            NodeInput::RadioRx {
                now_ms: 1,
                freq_hz: RegionConfig::Eu868.default_freq_hz(),
                phy: repeater.phy,
                rssi_dbm: -80,
                snr_db_x4: 0,
                bytes: &frame,
            },
            &mut out,
        );
        assert!(!out
            .iter()
            .any(|e| matches!(e, NodeOutput::RecordDeliver { .. })));
        assert!(out.iter().any(|e| matches!(e, NodeOutput::SetTimer { .. })));
    }

    #[test]
    fn encrypted_workload_rejects_duplicate_and_reserved_packet_ids() {
        use crate::agents::meshtastic_channel::Psk;
        let mut node = agent(1).with_channel(Channel::new(b"test", Psk::Aes128([7; 16])));
        let mut out = AgentOutputBuf::<32>::new();
        for event_id in [42, 42, ACK_ID_FLOOR, 0] {
            node.step(rec_tx(0, event_id, None, b"data"), &mut out);
        }
        assert_eq!(node.telemetry_stats().ctrl_queue_full_drops, 3);
        assert_eq!(node.used_application_ids.len(), 1);
    }

    #[test]
    fn fsk_receive_still_decodes_and_generates_ack() {
        use crate::{agents::meshtastic_channel::Psk, radio::PhyPreset};
        let channel = Channel::new(b"test", Psk::Aes128([7; 16]));
        let mut receiver = agent(2).with_channel(channel.clone());
        receiver.phy = PhyPreset::Fsk50k.to_modulation();
        let mut frame = [0; HEADER_LEN + 5];
        Header {
            destination: 2,
            origin: 1,
            id: 42,
            flags: 0x6b,
            channel: channel.hash(),
            next_hop: 0,
            relay: 1,
        }
        .encode(&mut frame)
        .unwrap();
        frame[HEADER_LEN..].copy_from_slice(&[8, 1, 18, 1, b'x']);
        channel.apply(1, 42, &mut frame[HEADER_LEN..]);
        let mut out = AgentOutputBuf::<32>::new();
        receiver.step(
            NodeInput::RadioRx {
                now_ms: 1,
                freq_hz: RegionConfig::Eu868.default_freq_hz(),
                phy: receiver.phy,
                rssi_dbm: -80,
                snr_db_x4: 0,
                bytes: &frame,
            },
            &mut out,
        );
        assert!(out
            .iter()
            .any(|e| matches!(e, NodeOutput::RecordDeliver { event_id: 42, .. })));
        assert_eq!(receiver.next_ack_id, u32::MAX - 1);
        assert!(out.iter().any(|e| matches!(e, NodeOutput::SetTimer { .. })));
    }
    #[test]
    fn synthetic_frames_traverse_the_shared_router() {
        let mut source = agent(1);
        let mut receiver = agent(2);
        let mut out = AgentOutputBuf::<16>::new();
        source.step(rec_tx(0, 42, None, b"abc"), &mut out);
        let timer = out
            .iter()
            .find_map(|v| {
                if let NodeOutput::SetTimer { timer_id, .. } = v {
                    Some(*timer_id)
                } else {
                    None
                }
            })
            .unwrap();
        let mut out = AgentOutputBuf::<16>::new();
        source.step(
            NodeInput::Timer {
                now_ms: 0,
                timer_id: timer,
            },
            &mut out,
        );
        let frame = out
            .iter()
            .find_map(|v| {
                if let NodeOutput::RadioTx { bytes, len, .. } = v {
                    Some(bytes[..*len].to_vec())
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(&frame[HEADER_LEN..], b"abc");
        let mut received = AgentOutputBuf::<16>::new();
        receiver.step(
            NodeInput::RadioRx {
                now_ms: 1,
                freq_hz: RegionConfig::Eu868.default_freq_hz(),
                phy: receiver.phy,
                rssi_dbm: -100,
                snr_db_x4: 0,
                bytes: &frame,
            },
            &mut received,
        );
        assert!(received
            .iter()
            .any(|v| matches!(v, NodeOutput::RecordDeliver { event_id: 42, .. })));
    }
    #[test]
    fn rejected_timer_stays_in_outbox_for_retry() {
        struct Reject;
        impl OutputSink for Reject {
            fn push(&mut self, _: NodeOutput) -> bool {
                false
            }
        }
        let mut source = agent(1);
        source.step(rec_tx(0, 1, None, b"x"), &mut Reject);
        let mut out = AgentOutputBuf::<16>::new();
        source.step(
            NodeInput::CadActivity {
                now_ms: 0,
                freq_hz: 0,
                phy: source.phy,
            },
            &mut out,
        );
        assert!(out.iter().any(|v| matches!(v, NodeOutput::SetTimer { .. })));
        assert!(source.telemetry_stats().radio_output_rejected > 0);
    }

    #[test]
    fn rejected_transaction_keeps_input_until_output_accepts_it() {
        struct Reject;
        impl OutputSink for Reject {
            fn push(&mut self, _: NodeOutput) -> bool {
                false
            }
        }
        let mut a = agent(2);
        for event_id in 1..=16 {
            a.step(rec_tx(0, event_id, None, b"x"), &mut Reject);
        }
        let mut frame = [0; 17];
        Header {
            destination: 2,
            origin: 99,
            id: 99,
            flags: 0x60,
            channel: 0,
            next_hop: 0,
            relay: 99,
        }
        .encode(&mut frame)
        .unwrap();
        a.step(
            NodeInput::RadioRx {
                now_ms: 0,
                freq_hz: RegionConfig::Eu868.default_freq_hz(),
                phy: a.phy,
                rssi_dbm: -90,
                snr_db_x4: 0,
                bytes: &frame,
            },
            &mut Reject,
        );
        assert_eq!(a.input_len, 9);
        let mut out = AgentOutputBuf::<64>::new();
        a.step(
            NodeInput::CadActivity {
                now_ms: 0,
                freq_hz: 0,
                phy: a.phy,
            },
            &mut out,
        );
        assert_eq!(a.input_len, 0);
        assert!(out
            .iter()
            .any(|e| matches!(e, NodeOutput::RecordDeliver { event_id: 99, .. })));
    }

    #[test]
    fn full_packet_queue_retries_when_timer_frees_a_slot() {
        let mut a = agent(2);
        let mut last_timer = None;
        for event_id in 1..=17 {
            let mut out = AgentOutputBuf::<16>::new();
            a.step(rec_tx(0, event_id, None, b"x"), &mut out);
            if let Some(timer) = out
                .iter()
                .filter_map(|e| {
                    if let NodeOutput::SetTimer { timer_id, .. } = e {
                        Some(*timer_id)
                    } else {
                        None
                    }
                })
                .last()
            {
                last_timer = Some(timer);
            }
        }
        assert_eq!(a.input_len, 1);
        assert!(a.retryable_backpressure() > 0);
        let mut out = AgentOutputBuf::<64>::new();
        a.step(
            NodeInput::Timer {
                now_ms: 0,
                timer_id: last_timer.unwrap(),
            },
            &mut out,
        );
        let tx_id = out
            .iter()
            .find_map(|e| {
                if let NodeOutput::RadioTx { tx_id, .. } = e {
                    Some(*tx_id)
                } else {
                    None
                }
            })
            .unwrap();
        a.radio_admission(0, tx_id, RadioAdmission::Accepted, &mut out);
        assert_eq!(a.input_len, 0);
        assert!(out
            .iter()
            .any(|e| matches!(e, NodeOutput::RecordDeliver { event_id: 17, .. })));
        assert!(out.iter().any(|e| matches!(e, NodeOutput::RadioTx { .. })));
        assert_eq!(a.telemetry_stats().ctrl_queue_full_drops, 0);
    }
}
