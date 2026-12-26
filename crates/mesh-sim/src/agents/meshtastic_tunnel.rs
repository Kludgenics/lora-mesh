//! Simulation-only, single-relay Meshtastic carrier for Meshanthrope frames.
use super::{meshtastic_channel::Channel, RadioAdmission, SimProtocolAgent};
use meshanthrope_core::agent::{
    AgentStats, NodeAgent, NodeInput, NodeOutput, OutputSink, TimerId, TxId,
};
use meshanthrope_core::codec::MAX_INNER_MTU;
use meshanthrope_core::toa::PhyModulation;
use meshtastic_forwarding::{control, Header, BROADCAST, HEADER_LEN};
use std::collections::HashMap;

const PORT: u32 = 256;
const CARRIER_TIMER: u16 = 0x4d54;

pub struct MeshtasticTunnel {
    inner: Box<dyn SimProtocolAgent>,
    carrier: Box<dyn SimProtocolAgent>,
    channel: Channel,
    node: u32,
    frequency: u32,
    phy: PhyModulation,
    sequence: TxId,
    packet_id: u32,
    pending: HashMap<TxId, (bool, TxId)>,
    rejected: u64,
}

impl MeshtasticTunnel {
    pub fn new(
        inner: Box<dyn SimProtocolAgent>,
        carrier: Box<dyn SimProtocolAgent>,
        channel: Channel,
        node: u32,
        frequency: u32,
        phy: PhyModulation,
    ) -> Self {
        Self {
            inner,
            carrier,
            channel,
            node,
            frequency,
            phy,
            sequence: TxId::from_sequence(1),
            packet_id: 0x8000_0000,
            pending: HashMap::new(),
            rejected: 0,
        }
    }

    fn publish(
        &mut self,
        inner: bool,
        out: &mut dyn OutputSink,
        invoke: impl FnOnce(&mut dyn SimProtocolAgent, &mut dyn OutputSink),
    ) {
        let mut sink = TunnelSink {
            inner,
            out,
            channel: &self.channel,
            node: self.node,
            frequency: self.frequency,
            phy: self.phy,
            sequence: &mut self.sequence,
            packet_id: &mut self.packet_id,
            pending: &mut self.pending,
            rejected: &mut self.rejected,
        };
        invoke(
            if inner {
                &mut *self.inner
            } else {
                &mut *self.carrier
            },
            &mut sink,
        );
    }
}

struct TunnelSink<'a> {
    inner: bool,
    out: &'a mut dyn OutputSink,
    channel: &'a Channel,
    node: u32,
    frequency: u32,
    phy: PhyModulation,
    sequence: &'a mut TxId,
    packet_id: &'a mut u32,
    pending: &'a mut HashMap<TxId, (bool, TxId)>,
    rejected: &'a mut u64,
}

impl OutputSink for TunnelSink<'_> {
    fn push(&mut self, output: NodeOutput) -> bool {
        if self.inner && matches!(output, NodeOutput::SetRadioMode(_)) {
            return true;
        }
        let NodeOutput::RadioTx {
            tx_id,
            freq_hz,
            phy,
            tx_power_cb,
            bytes,
            len,
        } = output
        else {
            return self.out.push(output);
        };
        let mapped = *self.sequence;
        let effect = if self.inner {
            let overhead = if len < 128 { 5 } else { 6 };
            if len == 0
                || len > MAX_INNER_MTU - HEADER_LEN - overhead
                || phy != self.phy
                || freq_hz != self.frequency
                || *self.packet_id >= 0xff00_0000
            {
                *self.rejected += 1;
                return false;
            }
            let mut frame = [0; MAX_INNER_MTU];
            let total = HEADER_LEN + overhead + len;
            let header = Header {
                destination: BROADCAST,
                origin: self.node,
                id: *self.packet_id,
                flags: 0x21,
                channel: self.channel.hash(),
                next_hop: 0,
                relay: self.node as u8,
            };
            if header.encode(&mut frame[..total]).is_err() {
                *self.rejected += 1;
                return false;
            }
            let data = &mut frame[HEADER_LEN..total];
            data[..4].copy_from_slice(&[8, 0x80, 2, 18]);
            data[4] = len as u8;
            if overhead == 6 {
                data[5] = 1;
            }
            data[overhead..].copy_from_slice(&bytes[..len]);
            self.channel.apply(self.node, *self.packet_id, data);
            NodeOutput::RadioTx {
                tx_id: mapped,
                freq_hz,
                phy,
                tx_power_cb,
                bytes: frame,
                len: total,
            }
        } else {
            NodeOutput::RadioTx {
                tx_id: mapped,
                freq_hz,
                phy,
                tx_power_cb,
                bytes,
                len,
            }
        };
        if !self.out.push(effect) {
            return false;
        }
        *self.sequence = mapped.next();
        if self.inner {
            *self.packet_id += 1;
        }
        self.pending.insert(mapped, (self.inner, tx_id));
        true
    }
}

impl NodeAgent for MeshtasticTunnel {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        match input {
            NodeInput::RadioRx {
                now_ms,
                freq_hz,
                phy,
                rssi_dbm,
                snr_db_x4,
                bytes,
            } => {
                self.publish(false, out, |agent, sink| agent.step(input, sink));
                let Ok(header) = Header::decode(bytes) else {
                    return;
                };
                if header.channel != self.channel.hash() || header.origin == self.node {
                    return;
                }
                let mut decoded = bytes[HEADER_LEN..].to_vec();
                self.channel.apply(header.origin, header.id, &mut decoded);
                let Ok(data) = control::decode_data(&decoded) else {
                    return;
                };
                if data.port == PORT {
                    self.publish(true, out, |agent, sink| {
                        agent.step(
                            NodeInput::RadioRx {
                                now_ms,
                                freq_hz,
                                phy,
                                rssi_dbm,
                                snr_db_x4,
                                bytes: data.payload,
                            },
                            sink,
                        )
                    });
                }
            }
            NodeInput::TxDone { now_ms, tx_id } => {
                if let Some((inner, original)) = self.pending.remove(&tx_id) {
                    self.publish(inner, out, |agent, sink| {
                        agent.step(
                            NodeInput::TxDone {
                                now_ms,
                                tx_id: original,
                            },
                            sink,
                        )
                    });
                }
            }
            NodeInput::RecordTx { .. } => {
                self.publish(true, out, |agent, sink| agent.step(input, sink))
            }
            NodeInput::Timer { timer_id, .. } => {
                let inner = !matches!(
                    timer_id,
                    TimerId::Custom {
                        tag: CARRIER_TIMER,
                        ..
                    }
                );
                self.publish(inner, out, |agent, sink| agent.step(input, sink));
            }
            NodeInput::CadActivity { .. } | NodeInput::ClockSourceUpdated { .. } => {
                self.publish(true, out, |agent, sink| agent.step(input, sink))
            }
        }
    }

    fn telemetry_stats(&self) -> AgentStats {
        let mut stats = self.carrier.telemetry_stats();
        let inner = self.inner.telemetry_stats();
        stats.legal_tx_blocked += inner.legal_tx_blocked;
        stats.radio_output_rejected += inner.radio_output_rejected + self.rejected;
        stats.spam_rejected += inner.spam_rejected;
        stats
    }
}

impl SimProtocolAgent for MeshtasticTunnel {
    fn channel_utilization(&mut self, percent: u8) {
        self.carrier.channel_utilization(percent);
    }

    fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.publish(false, out, |agent, sink| agent.bootstrap(now_ms, sink));
        self.publish(true, out, |agent, sink| agent.bootstrap(now_ms, sink));
    }

    fn radio_admission(
        &mut self,
        now_ms: u64,
        tx_id: TxId,
        result: RadioAdmission,
        out: &mut dyn OutputSink,
    ) {
        if let Some(&(inner, original)) = self.pending.get(&tx_id) {
            if result != RadioAdmission::Accepted {
                self.pending.remove(&tx_id);
            }
            self.publish(inner, out, |agent, sink| {
                agent.radio_admission(now_ms, original, result, sink)
            });
        }
    }
}
