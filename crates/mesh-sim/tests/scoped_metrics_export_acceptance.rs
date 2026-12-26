//! Acceptance tests for MA-43: independent recomputation of scoped delivery,
//! freshness, chat deadlines (`5/15/30 s`), squad `TTC50`, 5-bucket RX byte
//! attribution (incl. mixed `DataBundle`, control, and unknown multi-chunk frames),
//! RX attempt time (incl. failed receptions), legacy `ProtocolSummary` bit-for-bit
//! invariance, zero-observation `None` semantics, and `--trace-replay` CLI wiring.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::path::Path;
use std::process::Command;

use arrow_array::{Array, BooleanArray, StringArray, UInt16Array, UInt32Array, UInt64Array};
use mesh_sim::agents::SimProtocolAgent;
use mesh_sim::cohorts::{build_cohort_scenario, CohortScenarioOptions};
use mesh_sim::parquet_report::SimTraceCollector;
use mesh_sim::protocols::{
    run_head_to_head, run_head_to_head_with_audience, run_head_to_head_with_traces_and_audience,
    ProtocolKind, SimConfig,
};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::scoped_scoring::{
    AudienceMetadata, NodeEnergyInput, ScopedAudienceIndex, UserCohort, SCOPE_PUBLIC,
    SCOPE_SQUAD_BASE,
};
use mesh_sim::sim_ether::SimEther;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{AppEvent, AppPriority, NodeRole, Scenario, SimBoardTarget, SimNode};
use mesh_sim_scoring::{ceil_half, median_u64_pair, squad_ttc50_rank};
use meshanthrope_apps::KIND_CHAT_MSG;
use meshanthrope_core::agent::{NodeAgent, NodeInput, NodeOutput, OutputSink, RadioMode, TxId};
use meshanthrope_core::codec::{
    encode_frame, ChunkHeader, DataBundleHeader, FrameHeader, HeaderProfile, MsgType,
    CHUNK_HDR_LEN, DATA_BUNDLE_HDR_LEN, FLAG_CHUNKED, MAX_INNER_MTU,
};
use meshanthrope_core::records::{RecordIndex, RECORD_FLAG_INLINE_BODY};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

fn read_batches(path: &Path) -> Vec<arrow_array::RecordBatch> {
    let file = File::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)
        .unwrap_or_else(|e| panic!("parquet reader {}: {e}", path.display()));
    builder
        .build()
        .expect("build reader")
        .map(|b| b.expect("read batch"))
        .collect()
}

fn col_u32(batch: &arrow_array::RecordBatch, name: &str) -> Vec<Option<u32>> {
    let arr = batch
        .column_by_name(name)
        .unwrap_or_else(|| panic!("missing col {name}"))
        .as_any()
        .downcast_ref::<UInt32Array>()
        .unwrap_or_else(|| panic!("col {name} not UInt32"));
    (0..arr.len())
        .map(|i| (!arr.is_null(i)).then(|| arr.value(i)))
        .collect()
}

fn col_u64(batch: &arrow_array::RecordBatch, name: &str) -> Vec<Option<u64>> {
    let arr = batch
        .column_by_name(name)
        .unwrap_or_else(|| panic!("missing col {name}"))
        .as_any()
        .downcast_ref::<UInt64Array>()
        .unwrap_or_else(|| panic!("col {name} not UInt64"));
    (0..arr.len())
        .map(|i| (!arr.is_null(i)).then(|| arr.value(i)))
        .collect()
}

fn col_u16(batch: &arrow_array::RecordBatch, name: &str) -> Vec<Option<u16>> {
    let arr = batch
        .column_by_name(name)
        .unwrap_or_else(|| panic!("missing col {name}"))
        .as_any()
        .downcast_ref::<UInt16Array>()
        .unwrap_or_else(|| panic!("col {name} not UInt16"));
    (0..arr.len())
        .map(|i| (!arr.is_null(i)).then(|| arr.value(i)))
        .collect()
}

fn col_bool(batch: &arrow_array::RecordBatch, name: &str) -> Vec<Option<bool>> {
    let arr = batch
        .column_by_name(name)
        .unwrap_or_else(|| panic!("missing col {name}"))
        .as_any()
        .downcast_ref::<BooleanArray>()
        .unwrap_or_else(|| panic!("col {name} not Boolean"));
    (0..arr.len())
        .map(|i| (!arr.is_null(i)).then(|| arr.value(i)))
        .collect()
}

fn col_str(batch: &arrow_array::RecordBatch, name: &str) -> Vec<Option<String>> {
    let arr = batch
        .column_by_name(name)
        .unwrap_or_else(|| panic!("missing col {name}"))
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap_or_else(|| panic!("col {name} not Utf8"));
    (0..arr.len())
        .map(|i| (!arr.is_null(i)).then(|| arr.value(i).to_string()))
        .collect()
}

fn union_interval_ms(mut intervals: Vec<(u64, u64)>) -> u64 {
    intervals.retain(|&(s, e)| e > s);
    if intervals.is_empty() {
        return 0;
    }
    intervals.sort_unstable();
    let mut total = 0u64;
    let (mut cur_s, mut cur_e) = intervals[0];
    for &(s, e) in &intervals[1..] {
        if s <= cur_e {
            cur_e = cur_e.max(e);
        } else {
            total += cur_e - cur_s;
            cur_s = s;
            cur_e = e;
        }
    }
    total + (cur_e - cur_s)
}

fn make_node(id: usize, role: NodeRole, join_time_ms: u64, x_m: f64, y_m: f64) -> SimNode {
    SimNode {
        id,
        node_uid: (id as u32) + 100,
        label: format!("N{id}"),
        role,
        is_micro_anchor: false,
        board: SimBoardTarget::XiaoNrf52840Sx1262,
        x_m,
        y_m,
        elev_m: 150.0,
        mast_m: 2.0,
        tx_power_dbm: 20,
        antenna_gain_dbi: 2.0,
        noise_floor_offset_db: 0.0,
        join_time_ms,
        waypoints: Vec::new(),
        subscribed_scopes: Vec::new(),
    }
}

fn make_chat_event(
    event_id: u32,
    tx_time_ms: u64,
    origin_idx: usize,
    scope_id: u32,
    kind: u8,
    portnum: &str,
    len: usize,
) -> AppEvent {
    let mut r_idx = RecordIndex::EMPTY;
    r_idx.origin_uid = (origin_idx as u32) + 100;
    r_idx.ts_delta_ms = tx_time_ms as u32;
    r_idx.scope_id = scope_id;
    r_idx.kind = kind;
    r_idx.body_len = len as u16;
    AppEvent {
        event_id,
        tx_time_ms,
        origin_idx,
        dest_idx: None,
        priority: AppPriority::P1,
        portnum: portnum.to_string(),
        payload_bytes: len,
        is_pli: false,
        payload: vec![0x5A; len],
        record_index: r_idx,
    }
}

/// Scripted single-purpose agent that transmits raw frames twice when `duplicate_tx` is set
/// and records deliveries for any `event_id` present in the payload header.
struct ScriptedFrameAgent {
    idx: usize,
    freq_hz: u32,
    phy: meshanthrope_core::toa::PhyModulation,
    duration_ms: u64,
    duplicate_tx: bool,
    tx_seq: u64,
}

impl NodeAgent for ScriptedFrameAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        match input {
            NodeInput::RecordTx {
                now_ms: _,
                event_id,
                dst,
                body,
                ..
            } => {
                let _ = out.push(NodeOutput::RecordDeliver {
                    event_id,
                    envelope: meshanthrope_core::records::RecordEnvelope::new(
                        meshanthrope_core::records::RecordIndex::EMPTY,
                        &[],
                    )
                    .unwrap(),
                });
                let mut raw_body = [0u8; 216];
                let blen = body.len().min(210);
                raw_body[0..4].copy_from_slice(&event_id.to_le_bytes());
                raw_body[4] = 1;
                raw_body[5] = 1;
                raw_body[6..6 + blen].copy_from_slice(&body[..blen]);
                let hdr = FrameHeader {
                    msg_type: MsgType::DataBundle as u8,
                    proto_ver: 1,
                    src_node: (self.idx as u32) + 100,
                    dst_node: dst.unwrap_or(u32::MAX),
                    epoch: 1,
                    flags_suite: 1,
                    scope_id: None,
                };
                let mut frame = [0u8; MAX_INNER_MTU];
                let flen = encode_frame(
                    HeaderProfile::Baseline,
                    &hdr,
                    &raw_body[..6 + blen],
                    &mut frame,
                )
                .expect("encode scripted frame");
                let copies = if self.duplicate_tx { 2 } else { 1 };
                for _ in 0..copies {
                    self.tx_seq += 1;
                    let _ = out.push(NodeOutput::RadioTx {
                        tx_id: TxId::from_sequence(self.tx_seq),
                        freq_hz: self.freq_hz,
                        phy: self.phy,
                        tx_power_cb: 2_000,
                        bytes: frame,
                        len: flen,
                    });
                }
            }
            NodeInput::RadioRx { bytes, .. } => {
                if let Ok((_hdr, body)) =
                    meshanthrope_core::codec::decode_frame(HeaderProfile::Baseline, bytes)
                {
                    if body.len() >= 6 {
                        let eid = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                        let _ = out.push(NodeOutput::RecordDeliver {
                            event_id: eid,
                            envelope: meshanthrope_core::records::RecordEnvelope::new(
                                meshanthrope_core::records::RecordIndex::EMPTY,
                                &[],
                            )
                            .unwrap(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

impl SimProtocolAgent for ScriptedFrameAgent {
    fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
        let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
            freq_hz: self.freq_hz,
            phy: self.phy,
            until_ms: self.duration_ms + 1_000,
        }));
    }
}

#[test]
fn parquet_independent_recompute_all_ma43_metrics() {
    let terrain = TerrainGrid::procedural_hill_country(4_000.0, 4_000.0, 24, 24);
    let bundle = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            num_nodes: 32,
            num_anchors: 2,
            duration_s: 60,
            seed: 99,
            inject_new_client: true,
            inject_spammer: false,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("build tiny cohort scenario");
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);

    let (h2h, traces) = run_head_to_head_with_traces_and_audience(
        &terrain,
        &bundle.scenario,
        &cfg,
        &bundle.audience,
        &[15_000, 30_000, 45_000],
    );

    let out_dir = std::env::temp_dir().join(format!("ma43_recompute_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);

    for (proto, trace) in &traces {
        let run = h2h
            .runs
            .iter()
            .find(|r| r.summary.protocol == *proto)
            .expect("matching run");
        let scoped = run.scoped_score.as_ref().expect("scoped_score present");
        let ext = scoped
            .extended_metrics
            .as_ref()
            .expect("extended_metrics present");

        let sub = out_dir.join(format!("{proto:?}"));
        let summary = trace
            .write_parquet_dir(&sub)
            .expect("write 7 parquet tables");
        assert!(summary.memberships_rows > 0);

        // Read back exported Parquet tables and recompute EVERY metric independently.
        let mut node_cohort: HashMap<u32, String> = HashMap::new();
        let mut node_join_ms: HashMap<u32, u64> = HashMap::new();
        let mut node_rx_attr_pqt = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        let mut node_rx_attempt: HashMap<u32, (u64, u64)> = HashMap::new();
        for batch in read_batches(&sub.join("nodes.parquet")) {
            let idxs = col_u32(&batch, "node_idx");
            let joins = col_u64(&batch, "join_time_ms");
            let cohorts = col_str(&batch, "cohort");
            let rx_att = col_u64(&batch, "rx_attempt_ms");
            let frx_att = col_u64(&batch, "failed_rx_attempt_ms");
            let rb = col_u64(&batch, "relevant_rx_bytes");
            let ib = col_u64(&batch, "irrelevant_rx_bytes");
            let mb = col_u64(&batch, "mixed_overhead_rx_bytes");
            let cb = col_u64(&batch, "control_rx_bytes");
            let ub = col_u64(&batch, "unknown_rx_bytes");
            let fr = col_u64(&batch, "forwarding_relays");
            for i in 0..idxs.len() {
                let u = idxs[i].unwrap();
                node_join_ms.insert(u, joins[i].unwrap());
                node_cohort.insert(u, cohorts[i].clone().expect("cohort populated"));
                node_rx_attempt.insert(u, (rx_att[i].unwrap(), frx_att[i].unwrap()));
                node_rx_attr_pqt.0 += rb[i].unwrap();
                node_rx_attr_pqt.1 += ib[i].unwrap();
                node_rx_attr_pqt.2 += mb[i].unwrap();
                node_rx_attr_pqt.3 += cb[i].unwrap();
                node_rx_attr_pqt.4 += ub[i].unwrap();
                node_rx_attr_pqt.5 += fr[i].unwrap();
            }
        }

        let mut memb_scopes: HashMap<u32, HashSet<u32>> = HashMap::new();
        let mut active_leaf: HashMap<u32, bool> = HashMap::new();
        for batch in read_batches(&sub.join("memberships.parquet")) {
            let idxs = col_u32(&batch, "node_idx");
            let scopes = col_u32(&batch, "scope_id");
            let actives = col_bool(&batch, "active_leaf");
            for i in 0..idxs.len() {
                let u = idxs[i].unwrap();
                memb_scopes.entry(u).or_default().insert(scopes[i].unwrap());
                active_leaf.insert(u, actives[i].unwrap());
            }
        }

        // Verify rx_outcomes frame-ID deduplication, 5-bucket conservation, and interval-unioned rx_attempt_ms.
        let mut seen_tx_rx: HashSet<(u64, u32)> = HashSet::new();
        let mut rx_attr_from_outcomes = (0u64, 0u64, 0u64, 0u64, 0u64);
        let mut attempt_iv: HashMap<u32, Vec<(u64, u64)>> = HashMap::new();
        let mut failed_iv: HashMap<u32, Vec<(u64, u64)>> = HashMap::new();
        for batch in read_batches(&sub.join("rx_outcomes.parquet")) {
            let tx_seqs = col_u64(&batch, "tx_seq");
            let rx_idxs = col_u32(&batch, "rx_idx");
            let t_starts = col_u64(&batch, "tx_start_ms");
            let t_ends = col_u64(&batch, "tx_end_ms");
            let fbytes = col_u16(&batch, "frame_bytes");
            let outcomes = col_str(&batch, "outcome");
            let rb = col_u64(&batch, "relevant_bytes");
            let ib = col_u64(&batch, "irrelevant_bytes");
            let mb = col_u64(&batch, "mixed_overhead_bytes");
            let cb = col_u64(&batch, "control_bytes");
            let ub = col_u64(&batch, "unknown_bytes");
            for i in 0..tx_seqs.len() {
                let key = (tx_seqs[i].unwrap(), rx_idxs[i].unwrap());
                assert!(
                    seen_tx_rx.insert(key),
                    "duplicate (tx_seq, rx_idx) row {key:?}"
                );
                let outcome = outcomes[i].as_deref().unwrap();
                let u = rx_idxs[i].unwrap();
                if matches!(
                    outcome,
                    "Received" | "Collision" | "PerLoss" | "HalfDuplexTx"
                ) {
                    attempt_iv
                        .entry(u)
                        .or_default()
                        .push((t_starts[i].unwrap(), t_ends[i].unwrap()));
                }
                if matches!(outcome, "Collision" | "PerLoss" | "HalfDuplexTx") {
                    failed_iv
                        .entry(u)
                        .or_default()
                        .push((t_starts[i].unwrap(), t_ends[i].unwrap()));
                }
                let sum5 = rb[i].unwrap()
                    + ib[i].unwrap()
                    + mb[i].unwrap()
                    + cb[i].unwrap()
                    + ub[i].unwrap();
                if outcome == "Received" {
                    assert_eq!(
                        sum5,
                        fbytes[i].unwrap() as u64,
                        "5-bucket conservation violated"
                    );
                    rx_attr_from_outcomes.0 += rb[i].unwrap();
                    rx_attr_from_outcomes.1 += ib[i].unwrap();
                    rx_attr_from_outcomes.2 += mb[i].unwrap();
                    rx_attr_from_outcomes.3 += cb[i].unwrap();
                    rx_attr_from_outcomes.4 += ub[i].unwrap();
                } else {
                    assert_eq!(sum5, 0);
                }
            }
        }
        assert_eq!(rx_attr_from_outcomes.0, node_rx_attr_pqt.0);
        assert_eq!(rx_attr_from_outcomes.1, node_rx_attr_pqt.1);
        assert_eq!(rx_attr_from_outcomes.2, node_rx_attr_pqt.2);
        assert_eq!(rx_attr_from_outcomes.3, node_rx_attr_pqt.3);
        assert_eq!(rx_attr_from_outcomes.4, node_rx_attr_pqt.4);
        assert_eq!(
            ext.rx_attribution.relevant_app_bytes,
            rx_attr_from_outcomes.0
        );
        assert_eq!(
            ext.rx_attribution.irrelevant_app_bytes,
            rx_attr_from_outcomes.1
        );
        assert_eq!(
            ext.rx_attribution.mixed_frame_overhead_bytes,
            rx_attr_from_outcomes.2
        );
        assert_eq!(ext.rx_attribution.control_bytes, rx_attr_from_outcomes.3);
        assert_eq!(ext.rx_attribution.unknown_bytes, rx_attr_from_outcomes.4);
        assert_eq!(ext.rx_attribution.forwarding_relays, node_rx_attr_pqt.5);
        for (&u, &(att_ms, fatt_ms)) in &node_rx_attempt {
            let exp_att = union_interval_ms(attempt_iv.remove(&u).unwrap_or_default());
            let exp_fatt = union_interval_ms(failed_iv.remove(&u).unwrap_or_default());
            assert_eq!(att_ms, exp_att, "{proto:?} node {u} rx_attempt_ms mismatch");
            assert_eq!(
                fatt_ms, exp_fatt,
                "{proto:?} node {u} failed_rx_attempt_ms mismatch"
            );
        }

        // Read deliveries.parquet (first delivery per (node_idx, event_id)).
        let mut deliveries: HashMap<(u32, u32), u64> = HashMap::new();
        for batch in read_batches(&sub.join("deliveries.parquet")) {
            let idxs = col_u32(&batch, "node_idx");
            let eids = col_u32(&batch, "event_id");
            let dms = col_u64(&batch, "delivered_ms");
            for i in 0..idxs.len() {
                deliveries
                    .entry((idxs[i].unwrap(), eids[i].unwrap()))
                    .and_modify(|cur| *cur = (*cur).min(dms[i].unwrap()))
                    .or_insert(dms[i].unwrap());
            }
        }

        // Independently recompute ScopedPDR, ScopedMsgPDR, ChatDeadlinePDR, and SquadTTC50.
        let horizon_ms = bundle.scenario.duration_ms;
        let mut sc_deliv = 0u64;
        let mut sc_elig = 0u64;
        let mut msg_deliv = 0u64;
        let mut msg_elig = 0u64;
        let mut dl_stats = [(0u64, 0u64, 0u64); 3]; // (deliv, elig, censored_pairs)
        let deadlines = [5_000u64, 15_000u64, 30_000u64];
        let mut sq_lats: BTreeMap<u8, (u64, Vec<u64>, u64, u64)> = BTreeMap::new();
        let all_squads: BTreeSet<u8> = node_cohort
            .values()
            .filter_map(|c| {
                c.strip_prefix("TacticalSquad(")
                    .and_then(|s| s.strip_suffix(')'))
                    .and_then(|n| n.parse::<u8>().ok())
            })
            .collect();

        for batch in read_batches(&sub.join("events.parquet")) {
            let eids = col_u32(&batch, "event_id");
            let tx_ms_col = col_u64(&batch, "tx_time_ms");
            let origs = col_u32(&batch, "origin_idx");
            let dests = col_u32(&batch, "dest_idx");
            let portnums = col_str(&batch, "portnum");
            let rk_arr = batch
                .column_by_name("record_kind")
                .unwrap()
                .as_any()
                .downcast_ref::<arrow_array::UInt8Array>()
                .unwrap();
            let scopes = col_u32(&batch, "event_scope_id_resolved");
            let elig_col = col_u32(&batch, "eligible_scoped_nodes");
            let deliv_col = col_u32(&batch, "delivered_scoped_nodes");
            let chat_col = col_bool(&batch, "is_chat_deadline_eligible");

            for i in 0..eids.len() {
                let eid = eids[i].unwrap();
                let tx_ms = tx_ms_col[i].unwrap();
                let orig = origs[i].unwrap();
                let dest = dests[i];
                let portnum = portnums[i].as_deref().unwrap();
                let rk = (!rk_arr.is_null(i)).then(|| rk_arr.value(i));
                let scope_id = scopes[i].unwrap();
                let is_chat = chat_col[i].unwrap();
                let is_orig_spam = node_cohort[&orig] == "Spammer";
                if tx_ms >= horizon_ms || is_orig_spam {
                    assert_eq!(elig_col[i].unwrap(), 0);
                    continue;
                }
                let is_imm = match rk {
                    Some(k) => k != 4 && k != 1 && k != 5 && k != 6,
                    None => !matches!(portnum, "POSITION_APP" | "NODEINFO_APP"),
                };
                // Recompute eligible leaf set directly from memberships.parquet + nodes.parquet.
                let mut elig_nodes = Vec::new();
                for (&u, cohort) in &node_cohort {
                    if u == orig || cohort == "Anchor" || cohort == "Spammer" {
                        continue;
                    }
                    if !active_leaf.get(&u).copied().unwrap_or(false) {
                        continue;
                    }
                    let hit = match dest {
                        Some(d) => u == d,
                        None => memb_scopes.get(&u).is_some_and(|s| s.contains(&scope_id)),
                    };
                    if hit && node_join_ms[&u] <= tx_ms {
                        elig_nodes.push(u);
                    }
                }
                let mut ev_deliv = 0u64;
                for &u in &elig_nodes {
                    if let Some(&dms) = deliveries.get(&(u, eid)) {
                        if dms >= tx_ms && dms < horizon_ms {
                            ev_deliv += 1;
                        }
                    }
                }
                assert_eq!(elig_col[i].unwrap() as usize, elig_nodes.len());
                assert_eq!(deliv_col[i].unwrap() as u64, ev_deliv);

                sc_elig += elig_nodes.len() as u64;
                sc_deliv += ev_deliv;
                if is_imm {
                    msg_elig += elig_nodes.len() as u64;
                    msg_deliv += ev_deliv;
                }
                if is_chat {
                    for &u in &elig_nodes {
                        let rx_opt = deliveries.get(&(u, eid)).copied();
                        for (di, &dl) in deadlines.iter().enumerate() {
                            if tx_ms + dl <= horizon_ms {
                                dl_stats[di].1 += 1;
                                if let Some(rx) = rx_opt {
                                    if rx >= tx_ms && rx < horizon_ms && rx - tx_ms <= dl {
                                        dl_stats[di].0 += 1;
                                    }
                                }
                            } else {
                                dl_stats[di].2 += 1;
                            }
                        }
                    }
                }
                if is_imm && dest.is_none() {
                    for &sq in &all_squads {
                        let Some(sq_off) = sq.checked_sub(1) else {
                            continue;
                        };
                        if scope_id != SCOPE_SQUAD_BASE + u32::from(sq_off) {
                            continue;
                        }
                        let mut sq_elig = 0u64;
                        let mut lats = Vec::new();
                        for &u in &elig_nodes {
                            sq_elig += 1;
                            if let Some(&rx) = deliveries.get(&(u, eid)) {
                                if rx >= tx_ms && rx < horizon_ms {
                                    lats.push(rx - tx_ms);
                                }
                            }
                        }
                        if sq_elig > 0 {
                            let entry = sq_lats.entry(sq).or_insert((0, Vec::new(), 0, 0));
                            entry.0 += 1;
                            entry.2 += lats.len() as u64;
                            entry.3 += sq_elig;
                            if lats.len() as u64 >= ceil_half(sq_elig) {
                                lats.sort_unstable();
                                entry.1.push(lats[(ceil_half(sq_elig) - 1) as usize]);
                            }
                        }
                    }
                }
            }
        }

        assert_eq!(scoped.scoped_deliveries, sc_deliv);
        assert_eq!(scoped.scoped_eligible, sc_elig);
        assert_eq!(scoped.scoped_msg_deliveries, msg_deliv);
        assert_eq!(scoped.scoped_msg_eligible, msg_elig);

        for (di, &dl) in deadlines.iter().enumerate() {
            let win = ext
                .chat_deadlines
                .iter()
                .find(|w| w.deadline_ms == dl)
                .expect("deadline window");
            assert_eq!(win.delivered_within, dl_stats[di].0, "{proto:?} dl={dl}");
            assert_eq!(win.eligible_in_window, dl_stats[di].1, "{proto:?} dl={dl}");
            assert_eq!(win.censored_pairs, dl_stats[di].2, "{proto:?} dl={dl}");
        }

        for sq in &ext.squad_ttc50.squads {
            let (tot, mut resolved, dp, ep) =
                sq_lats
                    .remove(&sq.squad_id)
                    .unwrap_or((0, Vec::new(), 0, 0));
            assert_eq!(sq.total_messages, tot);
            assert_eq!(sq.resolved_messages, resolved.len() as u64);
            assert_eq!(sq.delivery_pairs, dp);
            assert_eq!(sq.eligible_pairs, ep);
            let exp_med = squad_ttc50_rank(tot, resolved.len()).map(|hi| {
                resolved.sort_unstable();
                if tot & 1 == 1 {
                    resolved[hi]
                } else {
                    median_u64_pair(resolved[hi - 1], resolved[hi])
                }
            });
            assert_eq!(sq.median_ttc50_ms, exp_med);
        }
    }

    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn duplicate_frames_censored_windows_and_failed_rx_attempt_time() {
    let terrain = TerrainGrid::procedural_hill_country(2_000.0, 2_000.0, 16, 16);
    let nodes = vec![
        make_node(0, NodeRole::HandheldOutdoor, 0, 1_000.0, 1_000.0),
        make_node(1, NodeRole::HandheldOutdoor, 0, 1_020.0, 1_000.0),
        make_node(2, NodeRole::HandheldOutdoor, 0, 1_040.0, 1_000.0),
        make_node(3, NodeRole::HandheldOutdoor, 0, 1_060.0, 1_000.0),
    ];
    let events = vec![
        // Collides directly with event 2 on nodes 2 & 3 (simultaneous TX on same freq/PHY).
        make_chat_event(
            1,
            1_000,
            0,
            SCOPE_SQUAD_BASE,
            KIND_CHAT_MSG,
            "TEXT_MESSAGE_APP",
            24,
        ),
        make_chat_event(
            2,
            1_000,
            1,
            SCOPE_SQUAD_BASE,
            KIND_CHAT_MSG,
            "TEXT_MESSAGE_APP",
            24,
        ),
        // Censored in 5 s / 15 s / 30 s windows (tx = 8_000, horizon = 10_000).
        make_chat_event(
            3,
            8_000,
            0,
            SCOPE_SQUAD_BASE,
            KIND_CHAT_MSG,
            "TEXT_MESSAGE_APP",
            24,
        ),
    ];
    let scenario = Scenario {
        duration_ms: 10_000,
        nodes,
        events,
        roadways: Vec::new(),
    };
    let aud = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(1),
        ],
        vec![
            vec![SCOPE_SQUAD_BASE],
            vec![SCOPE_SQUAD_BASE],
            vec![SCOPE_SQUAD_BASE],
            vec![SCOPE_SQUAD_BASE],
        ],
        vec![],
    );
    let cfg = SimConfig::for_region(RegionConfig::Eu868, PhyPreset::ShortFast);
    let agents: Vec<Box<dyn SimProtocolAgent>> = (0..4)
        .map(|idx| {
            Box::new(ScriptedFrameAgent {
                idx,
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                duration_ms: scenario.duration_ms,
                duplicate_tx: idx == 0,
                tx_seq: 0,
            }) as Box<dyn SimProtocolAgent>
        })
        .collect();
    let mut trace = SimTraceCollector::new();
    let res = SimEther::run_agents_with_trace_and_audience(
        ProtocolKind::ManagedFlooding,
        &terrain,
        &scenario,
        &cfg,
        agents,
        &mut trace,
        &aud,
        &[],
    );
    let ext = res
        .scoped_score
        .as_ref()
        .unwrap()
        .extended_metrics
        .as_ref()
        .unwrap();

    // Window 5 s: events 1 & 2 complete (2 * 3 = 6 eligible pairs), event 3 censored (3 censored pairs).
    assert_eq!(ext.chat_deadlines[0].eligible_events, 2);
    assert_eq!(ext.chat_deadlines[0].censored_events, 1);
    assert_eq!(ext.chat_deadlines[0].eligible_in_window, 6);
    assert_eq!(ext.chat_deadlines[0].censored_pairs, 3);
    // Window 15 s & 30 s: all 3 events censored -> pct is None!
    assert_eq!(ext.chat_deadlines[1].eligible_in_window, 0);
    assert!(ext.chat_deadlines[1].pct.is_none());
    assert_eq!(ext.chat_deadlines[2].eligible_in_window, 0);
    assert!(ext.chat_deadlines[2].pct.is_none());

    // Failed reception (Collision) must incur rx_attempt_ms and failed_rx_attempt_ms > 0!
    assert!(
        trace
            .nodes
            .iter()
            .any(|n| n.failed_rx_attempt_ms > 0 && n.rx_attempt_ms >= n.failed_rx_attempt_ms),
        "expected collision to incur failed_rx_attempt_ms > 0, got {:?}",
        trace
            .nodes
            .iter()
            .map(|n| (n.node_idx, n.rx_ms, n.rx_attempt_ms, n.failed_rx_attempt_ms))
            .collect::<Vec<_>>()
    );
    // Frame-ID deduplication: no duplicate (tx_seq, rx_idx) in rx_outcomes.
    let mut keys = HashSet::new();
    for row in &trace.rx_outcomes {
        assert!(keys.insert((row.tx_seq, row.rx_idx)));
    }
    assert!(
        trace.nodes.iter().any(|n| n.tx_count >= 2),
        "node 0 should have transmitted duplicate frames"
    );
    // Squad TTC50 has 3 messages, and unresolved collisions/censoring censor median -> None when unresolved*2 >= total.
    let sq1 = &ext.squad_ttc50.squads[0];
    assert_eq!(sq1.total_messages, 3);
    assert!(sq1.censored_messages >= 1);
    if sq1.censored_messages * 2 >= sq1.total_messages {
        assert!(sq1.median_ttc50_ms.is_none());
    }
}

#[test]
fn mixed_databundle_control_and_unknown_rx_attribution() {
    let nodes = vec![
        make_node(0, NodeRole::RepeaterHilltop, 0, 0.0, 0.0),
        make_node(1, NodeRole::HandheldOutdoor, 0, 100.0, 0.0),
        make_node(2, NodeRole::HandheldOutdoor, 0, 200.0, 0.0),
    ];
    let ev_rel = make_chat_event(
        10,
        1_000,
        2,
        SCOPE_SQUAD_BASE,
        KIND_CHAT_MSG,
        "TEXT_MESSAGE_APP",
        8,
    );
    let ev_irrel = make_chat_event(
        11,
        1_000,
        2,
        SCOPE_SQUAD_BASE + 1,
        KIND_CHAT_MSG,
        "TEXT_MESSAGE_APP",
        8,
    );
    let scenario = Scenario {
        duration_ms: 10_000,
        nodes,
        events: vec![ev_rel.clone(), ev_irrel.clone()],
        roadways: Vec::new(),
    };
    let aud = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::Anchor,
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(2),
        ],
        vec![vec![], vec![SCOPE_SQUAD_BASE], vec![SCOPE_SQUAD_BASE + 1]],
        vec![],
    );
    let idx = ScopedAudienceIndex::build(&scenario, &aud);
    let mut ev_map = HashMap::new();
    ev_map.insert(10u32, 0usize);
    ev_map.insert(11u32, 1usize);
    let rid_map = HashMap::new();

    // 1. Control frame (`BeaconFrame`, 24 B, high nibble 0x10).
    let mut bcn = [0u8; 24];
    bcn[0] = 0x10;
    let d_ctl = SimTraceCollector::attribute_received_frame(
        ProtocolKind::AnchorBeaconed,
        0,
        1,
        &bcn,
        &scenario,
        &ev_map,
        &rid_map,
        Some(&idx),
    );
    assert_eq!(d_ctl.attribution.control_bytes, 24);
    assert_eq!(d_ctl.attribution.total_rx_data_bytes(), 0);
    assert!(d_ctl.attribution.wasted_rx_pct().is_none());
    assert_eq!(d_ctl.attribution.category_label(), "control");

    // 2. Single-frame mixed AnchorBeaconed DataBundle (`BUNDLE_PAD_RECORD_V1 = 0xFE`).
    let mut body = Vec::new();
    let mut bh_bytes = [0u8; DATA_BUNDLE_HDR_LEN];
    DataBundleHeader {
        cell_id: 1,
        base_seq: 0,
        count: 2,
        flags: 0,
    }
    .encode(&mut bh_bytes);
    body.extend_from_slice(&bh_bytes);
    body.extend_from_slice(&2u32.to_le_bytes()); // batch_end_seq
    body.extend_from_slice(&2u16.to_le_bytes()); // cnt = 2
    body.push(0xFE); // BUNDLE_PAD_RECORD_V1
    for (eid, ev) in [(10u32, &ev_rel), (11u32, &ev_irrel)] {
        body.extend_from_slice(&eid.to_le_bytes());
        body.push(1); // full RecordIndex + inline body
        let mut r = ev.record_index;
        r.flags |= RECORD_FLAG_INLINE_BODY;
        let mut rbuf = [0u8; 48];
        let rlen = r.encode(&mut rbuf).unwrap();
        body.extend_from_slice(&rbuf[..rlen]);
        body.extend_from_slice(&ev.payload);
    }
    let hdr = FrameHeader {
        msg_type: MsgType::DataBundle as u8,
        proto_ver: 1,
        src_node: 100,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 1,
        scope_id: None,
    };
    let mut frame = [0u8; MAX_INNER_MTU];
    let flen = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame).unwrap();
    let d_mix = SimTraceCollector::attribute_received_frame(
        ProtocolKind::AnchorBeaconed,
        0,
        1,
        &frame[..flen],
        &scenario,
        &ev_map,
        &rid_map,
        Some(&idx),
    );
    assert_eq!(d_mix.bundle_item_count, 2);
    assert!(d_mix.carries_relayed_item);
    assert!(d_mix.attribution.relevant_app_bytes > 0);
    assert!(d_mix.attribution.irrelevant_app_bytes > 0);
    assert!(d_mix.attribution.mixed_frame_overhead_bytes > 0);
    assert!(d_mix.attribution.is_conserved(flen as u64));
    assert_eq!(d_mix.attribution.category_label(), "mixed");

    // 3. Multi-chunk DataBundle fails closed to unknown_bytes.
    let mut mc_body = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 12];
    let mut bh2 = [0u8; DATA_BUNDLE_HDR_LEN];
    DataBundleHeader {
        cell_id: 1,
        base_seq: 0,
        count: 1,
        flags: FLAG_CHUNKED,
    }
    .encode(&mut bh2);
    mc_body[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh2);
    let mut ch = [0u8; CHUNK_HDR_LEN];
    ChunkHeader {
        bundle_id: 7,
        chunk_idx: 0,
        total_chunks: 2,
    }
    .encode(&mut ch);
    mc_body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch);
    let mut mc_frame = [0u8; MAX_INNER_MTU];
    let mc_len = encode_frame(HeaderProfile::Baseline, &hdr, &mc_body, &mut mc_frame).unwrap();
    let d_unk = SimTraceCollector::attribute_received_frame(
        ProtocolKind::AnchorBeaconed,
        0,
        1,
        &mc_frame[..mc_len],
        &scenario,
        &ev_map,
        &rid_map,
        Some(&idx),
    );
    assert_eq!(d_unk.attribution.unknown_bytes, mc_len as u64);
    assert_eq!(d_unk.attribution.category_label(), "unknown");
    assert!(d_unk.attribution.is_conserved(mc_len as u64));

    // 4. Absent AudienceMetadata attributes data frame bytes to unknown_bytes.
    let d_no_aud = SimTraceCollector::attribute_received_frame(
        ProtocolKind::AnchorBeaconed,
        0,
        1,
        &frame[..flen],
        &scenario,
        &ev_map,
        &rid_map,
        None,
    );
    assert_eq!(d_no_aud.attribution.unknown_bytes, flen as u64);
    assert!(d_no_aud.attribution.is_conserved(flen as u64));

    // 5. Truncated 2nd item in AnchorBeaconed DataBundle (cnt=2, item 2 cut short) fails closed to unknown_bytes.
    let trunc_end = body.len() - 4;
    let mut trunc_frame = [0u8; MAX_INNER_MTU];
    let trunc_len = encode_frame(
        HeaderProfile::Baseline,
        &hdr,
        &body[..trunc_end],
        &mut trunc_frame,
    )
    .unwrap();
    let d_trunc_ab = SimTraceCollector::attribute_received_frame(
        ProtocolKind::AnchorBeaconed,
        0,
        1,
        &trunc_frame[..trunc_len],
        &scenario,
        &ev_map,
        &rid_map,
        Some(&idx),
    );
    assert_eq!(d_trunc_ab.attribution.unknown_bytes, trunc_len as u64);
    assert_eq!(d_trunc_ab.attribution.mixed_frame_overhead_bytes, 0);
    assert_eq!(d_trunc_ab.bundle_item_count, 0);
    assert_eq!(d_trunc_ab.attribution.category_label(), "unknown");
    assert!(d_trunc_ab.attribution.is_conserved(trunc_len as u64));

    // 6. Truncated 2nd item in MeshCore MC_SUBTYPE_ROOM_POLL_RESP (cnt=2, item 2 cut short) fails closed.
    let mut mc_poll = vec![0x03u8, 2u8]; // MC_SUBTYPE_ROOM_POLL_RESP, cnt = 2
    mc_poll.extend_from_slice(&10u32.to_le_bytes());
    mc_poll.push(4);
    mc_poll.extend_from_slice(&[1, 2, 3, 4]);
    mc_poll.extend_from_slice(&11u32.to_le_bytes());
    mc_poll.push(8);
    mc_poll.extend_from_slice(&[5, 6]); // truncated (2 of 8 bytes)
    let mut mc_poll_frame = [0u8; MAX_INNER_MTU];
    let mc_poll_len =
        encode_frame(HeaderProfile::Baseline, &hdr, &mc_poll, &mut mc_poll_frame).unwrap();
    let d_trunc_mc = SimTraceCollector::attribute_received_frame(
        ProtocolKind::MeshCore,
        0,
        1,
        &mc_poll_frame[..mc_poll_len],
        &scenario,
        &ev_map,
        &rid_map,
        Some(&idx),
    );
    assert_eq!(d_trunc_mc.attribution.unknown_bytes, mc_poll_len as u64);
    assert_eq!(d_trunc_mc.attribution.mixed_frame_overhead_bytes, 0);
    assert_eq!(d_trunc_mc.bundle_item_count, 0);
    assert_eq!(d_trunc_mc.attribution.category_label(), "unknown");
    assert!(d_trunc_mc.attribution.is_conserved(mc_poll_len as u64));
}

#[test]
fn overlapping_squad_ttc50_and_useful_bytes_respect_scope_and_horizon() {
    let nodes = vec![
        make_node(0, NodeRole::HandheldOutdoor, 0, 0.0, 0.0),
        make_node(1, NodeRole::HandheldOutdoor, 0, 100.0, 0.0),
        make_node(2, NodeRole::HandheldOutdoor, 0, 200.0, 0.0),
    ];
    let ev = make_chat_event(
        77,
        1_000,
        0,
        SCOPE_SQUAD_BASE + 1, // scope 102 -> TacticalSquad(2)
        KIND_CHAT_MSG,
        "TEXT_MESSAGE_APP",
        30,
    );
    let scenario = Scenario {
        duration_ms: 10_000,
        nodes,
        events: vec![ev],
        roadways: Vec::new(),
    };
    let aud = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::TacticalSquad(2),
            UserCohort::TacticalSquad(2),
            UserCohort::TacticalSquad(1), // overlapping subscriber to both 101 and 102
        ],
        vec![
            vec![SCOPE_SQUAD_BASE + 1],
            vec![SCOPE_SQUAD_BASE + 1],
            vec![SCOPE_SQUAD_BASE, SCOPE_SQUAD_BASE + 1],
        ],
        vec![],
    );
    let idx = ScopedAudienceIndex::build(&scenario, &aud);
    // Both node 1 (t=2_000) and overlapping node 2 (t=6_000) receive ev 0.
    let bits = [0u64, 1u64, 1u64];
    let mut rx_times = HashMap::new();
    rx_times.insert((1usize, 0usize), 2_000u64);
    rx_times.insert((2usize, 0usize), 6_000u64);
    let energy = vec![NodeEnergyInput::default(); 3];

    // Full horizon (10_000 ms): squad 2 owns the message with 2 eligible (incl. overlapping node 2);
    // squad 1 must NOT count scope-102 message.
    let ext_full = idx.score_extended(&bits, 1, &rx_times, &[], &energy, 10_000);
    let sq1 = ext_full
        .squad_ttc50
        .squads
        .iter()
        .find(|s| s.squad_id == 1)
        .unwrap();
    let sq2 = ext_full
        .squad_ttc50
        .squads
        .iter()
        .find(|s| s.squad_id == 2)
        .unwrap();
    assert_eq!(sq1.total_messages, 0);
    assert_eq!(sq1.eligible_pairs, 0);
    assert!(sq1.median_ttc50_ms.is_none());
    assert_eq!(sq2.total_messages, 1);
    assert_eq!(sq2.eligible_pairs, 2);
    assert_eq!(sq2.delivery_pairs, 2);
    assert_eq!(sq2.median_ttc50_ms, Some(1_000)); // ceil_half(2) = 1 -> fastest latency 2_000 - 1_000 = 1_000 ms
    let c1_full = ext_full
        .cohort_energy
        .iter()
        .find(|c| c.cohort == UserCohort::TacticalSquad(1))
        .unwrap();
    let c2_full = ext_full
        .cohort_energy
        .iter()
        .find(|c| c.cohort == UserCohort::TacticalSquad(2))
        .unwrap();
    assert_eq!(c1_full.useful_unique_app_bytes, 30);
    assert_eq!(c2_full.useful_unique_app_bytes, 30);

    // Truncated horizon (5_000 ms): node 2's receipt at 6_000 ms MUST be excluded from useful_unique_app_bytes!
    let ext_cut = idx.score_extended(&bits, 1, &rx_times, &[], &energy, 5_000);
    let c1_cut = ext_cut
        .cohort_energy
        .iter()
        .find(|c| c.cohort == UserCohort::TacticalSquad(1))
        .unwrap();
    let c2_cut = ext_cut
        .cohort_energy
        .iter()
        .find(|c| c.cohort == UserCohort::TacticalSquad(2))
        .unwrap();
    assert_eq!(c1_cut.useful_unique_app_bytes, 0);
    assert_eq!(c2_cut.useful_unique_app_bytes, 30);
}

#[test]
fn zero_observations_return_none_across_all_extended_metrics() {
    let terrain = TerrainGrid::procedural_hill_country(2_000.0, 2_000.0, 16, 16);
    let scenario = Scenario {
        duration_ms: 10_000,
        nodes: vec![
            make_node(0, NodeRole::RepeaterHilltop, 0, 1_000.0, 1_000.0),
            make_node(1, NodeRole::HandheldOutdoor, 0, 1_050.0, 1_000.0),
        ],
        events: Vec::new(),
        roadways: Vec::new(),
    };
    let aud = AudienceMetadata::new(
        &scenario,
        vec![UserCohort::Anchor, UserCohort::CivicPublic],
        vec![vec![], vec![SCOPE_PUBLIC]],
        vec![],
    );
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    let res = run_head_to_head_with_audience(&terrain, &scenario, &cfg, &aud, &[]);
    for run in &res.runs {
        let sc = run.scoped_score.as_ref().unwrap();
        assert!(sc.scoped_pdr_pct.is_none());
        assert!(sc.scoped_msg_pdr_pct.is_none());
        assert!(sc.scoped_fresh_pct.is_none());
        assert!(sc.aoi_p95_ms.is_none());
        let ext = sc.extended_metrics.as_ref().unwrap();
        assert!(ext.chat_deadlines.iter().all(|w| w.pct.is_none()));
        assert!(ext.squad_ttc50.worst_squad_delivery_pct.is_none());
        assert!(ext.rx_attribution.wasted_rx_pct.is_none());
        assert!(ext
            .cohort_energy
            .iter()
            .all(|c| c.rx_energy_mah_per_useful_byte.is_none()));
    }
}

#[test]
fn legacy_summary_bit_for_bit_invariant_with_audience_and_traces() {
    let terrain = TerrainGrid::procedural_hill_country(4_000.0, 4_000.0, 24, 24);
    let bundle = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            num_nodes: 28,
            num_anchors: 2,
            duration_s: 45,
            seed: 7,
            inject_new_client: true,
            inject_spammer: false,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("build cohort scenario");
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);

    let baseline = run_head_to_head(&terrain, &bundle.scenario, &cfg);
    let with_aud = run_head_to_head_with_audience(
        &terrain,
        &bundle.scenario,
        &cfg,
        &bundle.audience,
        &[15_000, 30_000],
    );
    let (with_tr, _traces) = run_head_to_head_with_traces_and_audience(
        &terrain,
        &bundle.scenario,
        &cfg,
        &bundle.audience,
        &[15_000, 30_000],
    );

    for (b, (a, t)) in baseline
        .runs
        .iter()
        .zip(with_aud.runs.iter().zip(with_tr.runs.iter()))
    {
        let jb = serde_json::to_value(&b.summary).unwrap();
        let ja = serde_json::to_value(&a.summary).unwrap();
        let jt = serde_json::to_value(&t.summary).unwrap();
        assert_eq!(
            jb, ja,
            "{:?} summary mutated with audience",
            b.summary.protocol
        );
        assert_eq!(
            jb, jt,
            "{:?} summary mutated with trace + audience",
            b.summary.protocol
        );
        assert!(b.scoped_score.is_none());
        assert!(a.scoped_score.as_ref().unwrap().extended_metrics.is_some());
        assert!(t.scoped_score.as_ref().unwrap().extended_metrics.is_some());
    }
}

#[test]
fn cli_trace_replay_conflicts_and_smoke_parquet_export() {
    let bin = env!("CARGO_BIN_EXE_mesh-sim");
    for bad_args in [
        &[
            "benchmark",
            "--trace-replay",
            "a.jsonl",
            "--trace",
            "b.jsonl",
        ][..],
        &["benchmark", "--trace-replay", "a.jsonl", "--cohorts"][..],
        &[
            "benchmark",
            "--trace-replay",
            "a.jsonl",
            "--cohorts-uniform",
        ][..],
        &["benchmark", "--trace-replay", "a.jsonl", "--cohorts-burst"][..],
    ] {
        let out = Command::new(bin)
            .args(bad_args)
            .output()
            .expect("spawn cli");
        assert!(
            !out.status.success(),
            "expected CLI conflict rejection for {bad_args:?}"
        );
    }

    let tmp_dir = std::env::temp_dir().join(format!("ma43_cli_replay_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let replay_path = tmp_dir.join("tiny_replay.jsonl");
    let jsonl = concat!(
        r#"{"schema_ver":2,"tx_time_ms":1000,"origin_node":1001,"dest_node":4294967295,"priority":"P1","portnum":"TEXT_MESSAGE_APP","app_payload_bytes":24,"channel_id":"ch_a","is_opaque":false,"audience_attribution":"inferred_channel_label"}"#,
        "\n",
        r#"{"schema_ver":2,"tx_time_ms":5000,"origin_node":1002,"dest_node":1001,"priority":"P1","portnum":"TEXT_MESSAGE_APP","app_payload_bytes":20,"channel_id":"ch_a","is_opaque":false,"audience_attribution":"inferred_channel_label"}"#,
        "\n"
    );
    std::fs::write(&replay_path, jsonl).unwrap();

    let out_json = tmp_dir.join("out.json");
    let pq_dir = tmp_dir.join("pq");
    let out = Command::new(bin)
        .args([
            "benchmark",
            "--terrain",
            "hill",
            "--region",
            "eu868",
            "--trace-replay",
            replay_path.to_str().unwrap(),
            "--out-json",
            out_json.to_str().unwrap(),
            "--parquet-dir",
            pq_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn mesh-sim --trace-replay");
    assert!(
        out.status.success(),
        "cli failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out_json).unwrap()).unwrap();
    for run in val["runs"].as_array().unwrap() {
        assert!(run["scoped_score"]["extended_metrics"].is_object());
    }
    for sub in ["managed_flooding", "meshcore", "anchor_beaconed"] {
        for tbl in [
            "nodes.parquet",
            "events.parquet",
            "tx_frames.parquet",
            "rx_outcomes.parquet",
            "deliveries.parquet",
            "missing_state.parquet",
            "memberships.parquet",
        ] {
            assert!(pq_dir.join(sub).join(tbl).exists(), "missing {sub}/{tbl}");
        }
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn multichunk_databundle_sim_ether_attributes_exact_bytes_and_excludes_infra_energy() {
    struct TwoChunkBundleAgent {
        idx: usize,
        freq_hz: u32,
        phy: meshanthrope_core::toa::PhyModulation,
        duration_ms: u64,
        raw: Vec<u8>,
    }

    impl NodeAgent for TwoChunkBundleAgent {
        fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
            if let NodeInput::Timer { .. } = input {
                if self.idx == 0 {
                    let stride = 80usize.min(self.raw.len());
                    let parts = [&self.raw[..stride], &self.raw[stride..]];
                    for (ci, part) in parts.iter().enumerate() {
                        let mut bh_b = [0u8; DATA_BUNDLE_HDR_LEN];
                        DataBundleHeader {
                            cell_id: 1,
                            base_seq: 0,
                            count: 2,
                            flags: FLAG_CHUNKED,
                        }
                        .encode(&mut bh_b);
                        let mut ch_b = [0u8; CHUNK_HDR_LEN];
                        ChunkHeader {
                            bundle_id: 42,
                            chunk_idx: ci as u8,
                            total_chunks: 2,
                        }
                        .encode(&mut ch_b);
                        let mut body =
                            Vec::with_capacity(DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + part.len());
                        body.extend_from_slice(&bh_b);
                        body.extend_from_slice(&ch_b);
                        body.extend_from_slice(part);
                        let hdr = FrameHeader {
                            msg_type: MsgType::DataBundle as u8,
                            proto_ver: 1,
                            src_node: 100,
                            dst_node: u32::MAX,
                            epoch: 1,
                            flags_suite: 1,
                            scope_id: None,
                        };
                        let mut frame = [0u8; MAX_INNER_MTU];
                        let flen = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame)
                            .expect("encode chunk");
                        let _ = out.push(NodeOutput::RadioTx {
                            tx_id: TxId::from_sequence((ci + 1) as u64),
                            freq_hz: self.freq_hz,
                            phy: self.phy,
                            tx_power_cb: 2_000,
                            bytes: frame,
                            len: flen,
                        });
                    }
                }
            }
        }
    }

    impl SimProtocolAgent for TwoChunkBundleAgent {
        fn bootstrap(&mut self, _now_ms: u64, out: &mut dyn OutputSink) {
            let _ = out.push(NodeOutput::SetRadioMode(RadioMode::RxListen {
                freq_hz: self.freq_hz,
                phy: self.phy,
                until_ms: self.duration_ms + 1_000,
            }));
            if self.idx == 0 {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: 2_000,
                    timer_id: meshanthrope_core::agent::TimerId::BeaconTick,
                });
            }
        }
    }

    let terrain = TerrainGrid::procedural_hill_country(2_000.0, 2_000.0, 16, 16);
    let nodes = vec![
        make_node(0, NodeRole::RepeaterHilltop, 0, 1_000.0, 1_000.0),
        make_node(1, NodeRole::HandheldOutdoor, 0, 1_040.0, 1_000.0),
        make_node(2, NodeRole::HandheldOutdoor, 0, 1_080.0, 1_000.0),
        make_node(3, NodeRole::HandheldOutdoor, 0, 1_120.0, 1_000.0),
    ];
    // Both events originate at node 3 (so node 1 is eligible for squad 1, node 2 is eligible for squad 2,
    // and hilltop node 0 relays both inside a 2-chunk DataBundle).
    let ev_rel = make_chat_event(
        10,
        1_000,
        3,
        SCOPE_SQUAD_BASE,
        KIND_CHAT_MSG,
        "TEXT_MESSAGE_APP",
        32,
    );
    let ev_irrel = make_chat_event(
        11,
        1_000,
        3,
        SCOPE_SQUAD_BASE + 1,
        KIND_CHAT_MSG,
        "TEXT_MESSAGE_APP",
        32,
    );
    let mut raw = Vec::new();
    raw.extend_from_slice(&2u32.to_le_bytes());
    raw.extend_from_slice(&2u16.to_le_bytes());
    raw.push(0xFE); // BUNDLE_PAD_RECORD_V1
    for (eid, ev) in [(10u32, &ev_rel), (11u32, &ev_irrel)] {
        raw.extend_from_slice(&eid.to_le_bytes());
        raw.push(1);
        let mut r = ev.record_index;
        r.flags |= RECORD_FLAG_INLINE_BODY;
        let mut rbuf = [0u8; 48];
        let rlen = r.encode(&mut rbuf).unwrap();
        raw.extend_from_slice(&rbuf[..rlen]);
        raw.extend_from_slice(&ev.payload);
    }
    assert!(raw.len() > 80 && raw.len() <= 200);

    let scenario = Scenario {
        duration_ms: 10_000,
        nodes,
        events: vec![ev_rel, ev_irrel],
        roadways: Vec::new(),
    };
    let aud = AudienceMetadata::new(
        &scenario,
        vec![
            UserCohort::Anchor,
            UserCohort::TacticalSquad(1),
            UserCohort::TacticalSquad(2),
            UserCohort::CivicPublic,
        ],
        vec![
            vec![],
            vec![SCOPE_SQUAD_BASE],
            vec![SCOPE_SQUAD_BASE + 1],
            vec![SCOPE_PUBLIC],
        ],
        vec![],
    );
    let cfg = SimConfig::for_region(RegionConfig::Eu868, PhyPreset::EuDefFast);
    let agents: Vec<Box<dyn SimProtocolAgent>> = (0..4)
        .map(|idx| {
            Box::new(TwoChunkBundleAgent {
                idx,
                freq_hz: cfg.region.default_freq_hz(),
                phy: cfg.phy.to_modulation(),
                duration_ms: scenario.duration_ms,
                raw: raw.clone(),
            }) as Box<dyn SimProtocolAgent>
        })
        .collect();
    let mut trace = SimTraceCollector::new();
    let res = SimEther::run_agents_with_trace_and_audience(
        ProtocolKind::AnchorBeaconed,
        &terrain,
        &scenario,
        &cfg,
        agents,
        &mut trace,
        &aud,
        &[],
    );
    let ext = res
        .scoped_score
        .as_ref()
        .unwrap()
        .extended_metrics
        .as_ref()
        .unwrap();
    // Both chunks resolved via TxMultiChunkTracker -> zero unknown_bytes, exact conservation,
    // and relay counted on node 0!
    assert_eq!(ext.rx_attribution.unknown_bytes, 0);
    assert!(ext.rx_attribution.relevant_app_bytes > 0);
    assert!(ext.rx_attribution.irrelevant_app_bytes > 0);
    assert!(ext.rx_attribution.mixed_frame_overhead_bytes > 0);
    assert_eq!(ext.rx_attribution.forwarding_relays, 2);
    for row in &trace.rx_outcomes {
        if row.outcome == "Received" {
            let sum5 = row.relevant_bytes
                + row.irrelevant_bytes
                + row.mixed_overhead_bytes
                + row.control_bytes
                + row.unknown_bytes;
            assert_eq!(sum5, row.frame_bytes as u64);
            assert_eq!(row.unknown_bytes, 0);
            assert_ne!(row.attribution_kind, "pending_chunk");
        }
    }

    // Verify is_infra_node excludes MicroAnchor relays from cohort battery-leaf percentiles.
    let nodes2 = vec![
        make_node(0, NodeRole::HandheldOutdoor, 0, 0.0, 0.0),
        make_node(1, NodeRole::HandheldOutdoor, 0, 10.0, 0.0),
        make_node(2, NodeRole::RooftopNode, 0, 20.0, 0.0),
    ];
    let scenario2 = Scenario {
        duration_ms: 10_000,
        nodes: nodes2,
        events: Vec::new(),
        roadways: Vec::new(),
    };
    let aud2 = AudienceMetadata::new(
        &scenario2,
        vec![
            UserCohort::CivicPublic,
            UserCohort::CivicPublic,
            UserCohort::CivicPublic,
        ],
        vec![vec![SCOPE_PUBLIC]; 3],
        vec![],
    );
    let idx2 = ScopedAudienceIndex::build(&scenario2, &aud2);
    let energy = vec![
        NodeEnergyInput {
            mah_per_day: 2.0,
            is_infra_node: false,
            ..NodeEnergyInput::default()
        },
        NodeEnergyInput {
            mah_per_day: 4.0,
            is_infra_node: false,
            ..NodeEnergyInput::default()
        },
        NodeEnergyInput {
            mah_per_day: 1_015.0,
            is_infra_node: true,
            ..NodeEnergyInput::default()
        },
    ];
    let ext2 = idx2.score_extended(&[0, 0, 0], 1, &HashMap::new(), &[], &energy, 10_000);
    let civic = ext2
        .cohort_energy
        .iter()
        .find(|c| c.cohort == UserCohort::CivicPublic)
        .unwrap();
    assert_eq!(civic.median_leaf_mah_per_day, Some(3.0));
    assert_eq!(civic.p95_leaf_mah_per_day, Some(4.0));
}

#[test]
fn ma57_us915_cohorts_burst_smoke_unknown_share_below_5pct_and_zero_conservation_violations() {
    let terrain = TerrainGrid::procedural_hill_country(12_000.0, 12_000.0, 48, 48);
    let bundle = build_cohort_scenario(
        &terrain,
        &CohortScenarioOptions {
            seed: 42,
            duration_s: 300,
            ..CohortScenarioOptions::default()
        },
    )
    .expect("build US915 CohortsBurst smoke scenario");
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    let res =
        run_head_to_head_with_audience(&terrain, &bundle.scenario, &cfg, &bundle.audience, &[]);
    assert_eq!(res.runs.len(), 3);
    for run in &res.runs {
        let sc = run
            .scoped_score
            .as_ref()
            .expect("scoped_score must be populated");
        let ext = sc
            .extended_metrics
            .as_ref()
            .expect("extended_metrics must be populated");
        let rx = &ext.rx_attribution;
        let bucket_sum = rx.relevant_app_bytes
            + rx.irrelevant_app_bytes
            + rx.mixed_frame_overhead_bytes
            + rx.control_bytes
            + rx.unknown_bytes;
        assert_eq!(
            bucket_sum, rx.total_all_rx_bytes,
            "{:?}: RX 5-bucket byte conservation violation ({bucket_sum} != {})",
            run.summary.protocol, rx.total_all_rx_bytes
        );
        if run.summary.protocol == ProtocolKind::AnchorBeaconed {
            assert!(
                rx.total_all_rx_bytes > 0,
                "AnchorBeaconed smoke must observe RX bytes"
            );
            let unknown_share_pct =
                (rx.unknown_bytes as f64) * 100.0 / (rx.total_all_rx_bytes as f64);
            assert!(
                unknown_share_pct < 5.0,
                "MA-57: AnchorBeaconed unknown_share_pct {unknown_share_pct:.3}% >= 5.0% (unknown={}, total={})",
                rx.unknown_bytes,
                rx.total_all_rx_bytes
            );
        }
    }
}
