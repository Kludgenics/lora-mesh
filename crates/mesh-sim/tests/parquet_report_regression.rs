//! End-to-end Parquet report round-trip & schema/invariant verification for `mesh-sim`.

use std::fs::File;
use std::path::Path;

use mesh_sim::protocols::{run_protocol_with_trace, ProtocolKind, SimConfig};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{build_realistic_scenario, ScenarioOptions};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

fn count_parquet_rows(path: &Path) -> (usize, usize) {
    let file = File::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)
        .unwrap_or_else(|e| panic!("parquet reader {}: {e}", path.display()));
    let num_cols = builder.schema().fields().len();
    let reader = builder.build().expect("build parquet reader");
    let mut rows = 0usize;
    for batch in reader {
        rows += batch.expect("read batch").num_rows();
    }
    (rows, num_cols)
}

#[test]
fn parquet_report_writes_and_reads_all_six_tables_with_consistent_invariants() {
    let terrain = TerrainGrid::procedural_hill_country(4_000.0, 4_000.0, 24, 24);
    let opts = ScenarioOptions {
        num_nodes: 40,
        num_repeaters: 3,
        duration_s: 60,
        seed: 17,
        inject_new_client: true,
        inject_spammer: true,
        custom_repeaters: None,
    };
    let scenario = build_realistic_scenario(&terrain, &opts);
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);

    let (result, trace) =
        run_protocol_with_trace(ProtocolKind::AnchorBeaconed, &terrain, &scenario, &cfg);
    assert_eq!(result.summary.legal_tx_violations, 0);

    let out_dir = std::env::temp_dir().join(format!(
        "meshanthrope_parquet_test_{}_{}",
        std::process::id(),
        17
    ));
    let summary = trace
        .write_parquet_dir(&out_dir)
        .expect("write all 6 parquet tables");

    let (nodes_rows, nodes_cols) = count_parquet_rows(&out_dir.join("nodes.parquet"));
    let (events_rows, events_cols) = count_parquet_rows(&out_dir.join("events.parquet"));
    let (tx_rows, tx_cols) = count_parquet_rows(&out_dir.join("tx_frames.parquet"));
    let (rx_rows, rx_cols) = count_parquet_rows(&out_dir.join("rx_outcomes.parquet"));
    let (deliv_rows, deliv_cols) = count_parquet_rows(&out_dir.join("deliveries.parquet"));
    let (miss_rows, miss_cols) = count_parquet_rows(&out_dir.join("missing_state.parquet"));
    let (memb_rows, memb_cols) = count_parquet_rows(&out_dir.join("memberships.parquet"));

    assert_eq!(nodes_rows, scenario.nodes.len());
    assert_eq!(nodes_rows, summary.nodes_rows);
    assert_eq!(nodes_cols, 58);
    assert!(
        trace.nodes.iter().any(|n| n.uses_ext_xtal32k)
            && trace
                .nodes
                .iter()
                .any(|n| !n.uses_ext_xtal32k && n.rc_cal_runs > 0)
            && trace.nodes.iter().any(|n| n.packed_wake_jobs > 0)
            && trace.nodes.iter().any(|n| n.mcu_high_mhz_us > 0),
        "nodes.parquet must export SimDevice XTAL/RC, wake-packing, and HighMhz telemetry"
    );

    assert_eq!(events_rows, scenario.events.len());
    assert_eq!(events_rows, summary.events_rows);
    assert_eq!(events_cols, 29);

    assert!(tx_rows > 0 && tx_rows == summary.tx_frames_rows);
    assert_eq!(tx_cols, 31);
    assert_eq!(
        trace.tx_frames.iter().filter(|r| r.admitted).count() as u64,
        result.summary.total_tx_count,
        "admitted tx_frames rows must match SimEther total_tx_count"
    );

    assert!(rx_rows > 0 && rx_rows == summary.rx_outcomes_rows);
    assert_eq!(rx_cols, 23);
    let rx_received_cnt = trace
        .rx_outcomes
        .iter()
        .filter(|r| r.outcome == "Received")
        .count();
    let rx_non_received_cnt = trace
        .rx_outcomes
        .iter()
        .filter(|r| r.outcome != "Received")
        .count();
    let rx_decoded_cnt = trace
        .rx_outcomes
        .iter()
        .filter(|r| r.rx_decode_outcome == "accepted" && r.rx_wire_intent.is_some())
        .count();
    assert!(
        rx_received_cnt > 0 && rx_decoded_cnt == rx_received_cnt && rx_non_received_cnt > 0,
        "rx_outcomes.parquet must have non-vacuous Received+decoded ({rx_decoded_cnt}/{rx_received_cnt}) and non-Received ({rx_non_received_cnt}) rows"
    );
    assert!(
        trace.rx_outcomes.iter().all(|r| {
            if r.outcome == "Received" {
                r.rx_decode_outcome == "accepted"
                    && r.rx_wire_intent
                        .as_deref()
                        .is_some_and(|s| s != "Malformed" && s != "Unsupported" && s != "Opaque")
            } else {
                r.rx_decode_outcome == "unavailable" && r.rx_wire_intent.is_none()
            }
        }),
        "rx_outcomes.parquet must only expose rx_wire_intent when physically Received"
    );

    assert!(deliv_rows > 0 && deliv_rows == summary.deliveries_rows);
    assert_eq!(deliv_cols, 10);

    assert_eq!(miss_rows, summary.missing_state_rows);
    assert_eq!(miss_cols, 14);

    assert_eq!(memb_rows, summary.memberships_rows);
    assert_eq!(memb_rows, 0);
    assert_eq!(memb_cols, 6);

    // At least one anchor/leaf must have populated its ScopedRecordStore LRU cache.
    assert!(
        trace.nodes.iter().any(|n| n.record_store_live > 0),
        "nodes.parquet must reflect live ScopedRecordStore cache entries"
    );

    // Every AnchorBeaconed wire frame must decode to a known MsgType and semantic WireIntentTag.
    assert!(
        !trace.tx_frames.is_empty()
            && trace.tx_frames.iter().all(|f| f.msg_type != "Unknown"
                && f.msg_type != "Opaque"
                && f.wire_intent != "Malformed"
                && f.wire_intent != "Unsupported"
                && f.wire_intent != "Opaque"),
        "AnchorBeaconed tx_frames.parquet must decode known MsgType and WireIntentTag variants"
    );

    // Exact RX interval union must never exceed wall-clock simulation duration.
    let dur_ms = opts.duration_s * 1_000;
    assert!(
        trace.nodes.iter().all(|n| n.rx_ms <= dur_ms),
        "nodes.parquet rx_ms must never exceed wall-clock duration ({dur_ms} ms)"
    );

    // DataBundle / SyncCursorReq rows must populate forensic cursor/bundle metadata.
    assert!(
        trace.tx_frames.iter().any(|f| f.msg_type == "DataBundle"
            && f.cursor_base_seq.is_some()
            && f.bundle_flags.is_some()),
        "tx_frames.parquet DataBundle rows must populate cursor_base_seq and bundle_flags"
    );

    let _ = std::fs::remove_dir_all(&out_dir);
}
