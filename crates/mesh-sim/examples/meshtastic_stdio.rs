//! Real-time interoperability probe transport; no RF or regulatory simulation.
use mesh_sim::{
    agents::{
        meshtastic_channel::{Channel, Psk},
        ExperimentalMeshtasticAgent, RadioAdmission, SimProtocolAgent,
    },
    radio::{PhyPreset, RegionConfig},
};
use meshanthrope_core::{
    agent::{AgentOutputBuf, NodeAgent, NodeInput, NodeOutput, TimerId},
    dtn::Priority,
    records::{RecordIndex, RECORD_FLAG_INLINE_BODY},
};
use meshtastic_forwarding::{Header, Role, HEADER_LEN};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{self, BufRead, Write};

fn number(v: &Value, name: &str) -> Result<u32, String> {
    v.get(name)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("invalid {name}"))
}
fn data(v: &Value, name: &str) -> Result<Vec<u8>, String> {
    v.get(name)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("invalid {name}"))?
        .iter()
        .map(|n| {
            n.as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| format!("invalid {name} byte"))
        })
        .collect()
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let node_id = std::env::args()
        .nth(1)
        .map(|s| s.parse::<u32>())
        .transpose()?
        .unwrap_or(17);
    let channel = Channel::new(b"simulation", Psk::Aes128([7; 16]));
    let phy = PhyPreset::ShortFast.to_modulation();
    let mut agent = ExperimentalMeshtasticAgent::new(
        node_id,
        0,
        u64::MAX,
        RegionConfig::Eu868,
        phy,
        Role::Client,
    )
    .with_channel(channel.clone());
    let mut timer: Option<(u64, TimerId)> = None;
    for line in io::stdin().lock().lines() {
        let result: Result<Value, String> = (|| {
            let command: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            let now = command
                .get("now_ms")
                .and_then(Value::as_u64)
                .ok_or("invalid now_ms")?;
            let mut out = AgentOutputBuf::<64>::new();
            match command.get("op").and_then(Value::as_str) {
                Some("submit") => {
                    let payload = data(&command, "payload")?;
                    let event_id = number(&command, "id")?;
                    let mut record_id = [0u8; 16];
                    record_id[0..4].copy_from_slice(&node_id.to_le_bytes());
                    record_id[4..8].copy_from_slice(&event_id.to_le_bytes());
                    let index = RecordIndex {
                        record_id,
                        origin_uid: node_id,
                        ts_delta_ms: 0,
                        kind: 2,
                        scope_id: 1,
                        key: 0,
                        version: 0,
                        recipient_tag: 0,
                        flags: RECORD_FLAG_INLINE_BODY,
                        body_len: payload.len().min(u16::MAX as usize) as u16,
                    };
                    agent.step(
                        NodeInput::RecordTx {
                            now_ms: now,
                            event_id,
                            priority: Priority::P1Standard,
                            dst: Some(number(&command, "to")?),
                            index,
                            body: &payload,
                        },
                        &mut out,
                    );
                }
                Some("receive") => {
                    let payload = data(&command, "data")?;
                    if payload.len() > 237 - HEADER_LEN {
                        return Err("payload exceeds local radio MTU".into());
                    }
                    let from = number(&command, "from")?;
                    let id = number(&command, "id")?;
                    let hop = number(&command, "hop")?;
                    let start = number(&command, "hop_start")?;
                    if hop > 7 || start > 7 {
                        return Err("invalid hops".into());
                    }
                    let mut frame = [0u8; 237];
                    let len = HEADER_LEN + payload.len();
                    Header {
                        destination: number(&command, "to")?,
                        origin: from,
                        id,
                        flags: hop as u8
                            | ((start as u8) << 5)
                            | if command
                                .get("want_ack")
                                .and_then(Value::as_bool)
                                .unwrap_or(false)
                            {
                                8
                            } else {
                                0
                            },
                        channel: channel.hash(),
                        next_hop: u8::try_from(number(&command, "next_hop")?)
                            .map_err(|_| "invalid next_hop")?,
                        relay: u8::try_from(number(&command, "relay")?)
                            .map_err(|_| "invalid relay")?,
                    }
                    .encode(&mut frame[..len])
                    .map_err(|e| format!("{e:?}"))?;
                    frame[HEADER_LEN..len].copy_from_slice(&payload);
                    channel.apply(from, id, &mut frame[HEADER_LEN..len]);
                    agent.step(
                        NodeInput::RadioRx {
                            now_ms: now,
                            freq_hz: RegionConfig::Eu868.default_freq_hz(),
                            phy,
                            rssi_dbm: command
                                .get("rssi_dbm")
                                .and_then(Value::as_i64)
                                .map(i16::try_from)
                                .transpose()
                                .map_err(|_| "invalid rssi_dbm")?
                                .unwrap_or(-80),
                            snr_db_x4: command
                                .get("snr_db_x4")
                                .and_then(Value::as_i64)
                                .map(i16::try_from)
                                .transpose()
                                .map_err(|_| "invalid snr_db_x4")?
                                .unwrap_or(0),
                            bytes: &frame[..len],
                        },
                        &mut out,
                    );
                }
                Some("tick") => {
                    if let Some((at, id)) = timer {
                        if at <= now {
                            timer = None;
                            agent.step(
                                NodeInput::Timer {
                                    now_ms: now,
                                    timer_id: id,
                                },
                                &mut out,
                            );
                        }
                    }
                }
                _ => return Err("unknown operation".into()),
            }
            let mut effects = Vec::new();
            let mut queue: VecDeque<NodeOutput> = out.iter().copied().collect();
            while let Some(effect) = queue.pop_front() {
                match effect {
                    NodeOutput::SetTimer { at_ms, timer_id } => timer = Some((at_ms, timer_id)),
                    NodeOutput::RecordDeliver { event_id, .. } => {
                        effects.push(json!({"kind":"deliver","id":event_id}))
                    }
                    NodeOutput::RadioTx {
                        tx_id, bytes, len, ..
                    } => {
                        let header = Header::decode(&bytes[..len]).map_err(|e| format!("{e:?}"))?;
                        let mut decoded = bytes[HEADER_LEN..len].to_vec();
                        channel.apply(header.origin, header.id, &mut decoded);
                        effects.push(json!({"kind":"transmit","from":header.origin,"to":header.destination,"id":header.id,"hop":header.hop_limit(),"hop_start":header.hop_start(),"want_ack":header.wants_ack(),"next_hop":header.next_hop,"relay":header.relay,"data":decoded}));
                        let mut response = AgentOutputBuf::<64>::new();
                        agent.radio_admission(now, tx_id, RadioAdmission::Accepted, &mut response);
                        agent.step(NodeInput::TxDone { now_ms: now, tx_id }, &mut response);
                        queue.extend(response.iter().copied());
                    }
                    _ => {}
                }
            }
            Ok(json!({"ok":true,"effects":effects,"timer_ms":timer.map(|t| t.0)}))
        })();
        let response = result.unwrap_or_else(|error| json!({"ok":false,"error":error}));
        println!("{response}");
        io::stdout().flush()?;
    }
    Ok(())
}
