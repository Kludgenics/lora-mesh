//! Acceptance tests for scoped trace replay without identity collisions (`MA-47`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::PathBuf;
use std::sync::Arc;

use arrow_array::{ArrayRef, BooleanArray, Int64Array, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::trace_replay::{
    load_scoped_replay_scenario, ReplayConfig, ReplayError, ReplayFormat,
    ALL_SIM_ADAPTERS_MAX_PAYLOAD_BYTES,
};
use mesh_sim::workload::ScenarioOptions;
use mesh_sim_scoring::replay::{PayloadLenBucket, ReplayAudienceAttribution, BROADCAST_NODE_ID};
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;

fn temp_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mesh_sim_ma47_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn tiny_terrain() -> TerrainGrid {
    TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 32, 32)
}

fn small_opts(num_nodes: usize, num_repeaters: usize) -> ScenarioOptions {
    ScenarioOptions {
        num_nodes,
        num_repeaters,
        duration_s: 120,
        seed: 42,
        inject_new_client: false,
        inject_spammer: false,
        custom_repeaters: None,
    }
}

fn write_parquet(path: &PathBuf, rows: &[serde_json::Value], compression: Compression) {
    let schema = Arc::new(Schema::new(vec![
        Field::new("tx_time_ms", DataType::Int64, false),
        Field::new("origin_node", DataType::Int64, false),
        Field::new("dest_node", DataType::Int64, false),
        Field::new("channel_id", DataType::Utf8, true),
        Field::new("scope_id", DataType::Int64, true),
        Field::new("audience_attribution", DataType::Utf8, true),
        Field::new("priority", DataType::Utf8, false),
        Field::new("portnum", DataType::Utf8, false),
        Field::new("app_payload_bytes", DataType::Int64, false),
        Field::new("is_opaque", DataType::Boolean, true),
    ]));

    let tx_time_ms = Int64Array::from(
        rows.iter()
            .map(|r| r["tx_time_ms"].as_i64().unwrap())
            .collect::<Vec<_>>(),
    );
    let origin_node = Int64Array::from(
        rows.iter()
            .map(|r| r["origin_node"].as_i64().unwrap())
            .collect::<Vec<_>>(),
    );
    let dest_node = Int64Array::from(
        rows.iter()
            .map(|r| r["dest_node"].as_i64().unwrap())
            .collect::<Vec<_>>(),
    );
    let channel_id = StringArray::from(
        rows.iter()
            .map(|r| r.get("channel_id").and_then(|v| v.as_str()))
            .collect::<Vec<_>>(),
    );
    let scope_id = Int64Array::from(
        rows.iter()
            .map(|r| r.get("scope_id").and_then(|v| v.as_i64()))
            .collect::<Vec<_>>(),
    );
    let attribution = StringArray::from(
        rows.iter()
            .map(|r| r.get("audience_attribution").and_then(|v| v.as_str()))
            .collect::<Vec<_>>(),
    );
    let priority = StringArray::from(
        rows.iter()
            .map(|r| r["priority"].as_str().unwrap())
            .collect::<Vec<_>>(),
    );
    let portnum = StringArray::from(
        rows.iter()
            .map(|r| r["portnum"].as_str().unwrap())
            .collect::<Vec<_>>(),
    );
    let app_payload_bytes = Int64Array::from(
        rows.iter()
            .map(|r| r["app_payload_bytes"].as_i64().unwrap())
            .collect::<Vec<_>>(),
    );
    let is_opaque = BooleanArray::from(
        rows.iter()
            .map(|r| r.get("is_opaque").and_then(|v| v.as_bool()))
            .collect::<Vec<_>>(),
    );

    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(tx_time_ms) as ArrayRef,
            Arc::new(origin_node),
            Arc::new(dest_node),
            Arc::new(channel_id),
            Arc::new(scope_id),
            Arc::new(attribution),
            Arc::new(priority),
            Arc::new(portnum),
            Arc::new(app_payload_bytes),
            Arc::new(is_opaque),
        ],
    )
    .unwrap();

    let props = WriterProperties::builder()
        .set_compression(compression)
        .build();
    let file = File::create(path).unwrap();
    let mut writer = ArrowWriter::try_new(file, schema, Some(props)).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();
}

#[test]
fn injective_mapping_prevents_old_modulo_collisions_and_counts_overflow() {
    let dir = temp_path("modulo_collision");
    let path = dir.join("collision.jsonl");
    // 2 repeaters + 2 available leaves (N = 2).
    // Old `id % N` mapped 100 and 102 to the EXACT same leaf!
    let records = [
        serde_json::json!({"tx_time_ms": 10_000, "origin_node": 100, "dest_node": 102, "channel_id": "LongFast", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 24}),
        serde_json::json!({"tx_time_ms": 12_500, "origin_node": 102, "dest_node": 100, "channel_id": "LongFast", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 28}),
        // Third distinct node 104 MUST fail closed into capacity_overflow (never alias 100/102).
        serde_json::json!({"tx_time_ms": 15_000, "origin_node": 104, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P1", "portnum": "POSITION_APP", "app_payload_bytes": 30}),
    ];
    let body = records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&path, body).unwrap();

    let (sc, _aud, report) = load_scoped_replay_scenario(
        &path,
        &tiny_terrain(),
        &small_opts(4, 2),
        &ReplayConfig::default(),
    )
    .unwrap();
    assert_eq!(report.available_leaves, 2);
    assert_eq!(report.mapped_leaves, 2);
    assert_eq!(report.mapped_events, 2);
    assert_eq!(report.exclusions.capacity_overflow, 1);
    assert!(report.exclusions.is_conserved(3, 2));

    let slot_100 = report.raw_to_leaf[&100];
    let slot_102 = report.raw_to_leaf[&102];
    assert_ne!(slot_100, slot_102);
    assert!(!report.raw_to_leaf.contains_key(&104));

    assert_eq!(sc.events[0].tx_time_ms, 0);
    assert_eq!(sc.events[1].tx_time_ms, 2_500);
    assert_ne!(sc.events[0].origin_idx, sc.events[1].origin_idx);
    assert_eq!(sc.events[0].dest_idx, Some(sc.events[1].origin_idx));
    assert_eq!(sc.events[1].dest_idx, Some(sc.events[0].origin_idx));
    assert_eq!(sc.events[0].payload.len(), 24);
    assert_eq!(sc.events[1].payload.len(), 28);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exclusions_cover_missing_channels_unknown_recipients_oversized_control_and_broadcast_origin() {
    let dir = temp_path("exclusions");
    let path = dir.join("mixed.jsonl");
    let records = [
        // Valid explicit scope broadcast
        serde_json::json!({"tx_time_ms": 5_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "scope_id": 101, "audience_attribution": "explicit_scope", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 220}),
        // Valid channel-label-only broadcast (must NOT claim explicit squad membership)
        serde_json::json!({"tx_time_ms": 6_000, "origin_node": 11, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P1", "portnum": "POSITION_APP", "app_payload_bytes": 27}),
        // Valid unknown-attribution record with channel label (stays visible with zero node subscription)
        serde_json::json!({"tx_time_ms": 7_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "channel_id": "ch_unknown", "audience_attribution": "unknown", "priority": "P1", "portnum": "ENCRYPTED_OPAQUE", "app_payload_bytes": 48}),
        // Missing both channel_id and scope_id
        serde_json::json!({"tx_time_ms": 8_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 20}),
        // Unknown directed recipient (999 never originated)
        serde_json::json!({"tx_time_ms": 9_000, "origin_node": 10, "dest_node": 999, "channel_id": "LongFast", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 20}),
        // Oversized (> 237 B) must be excluded, never clamped
        serde_json::json!({"tx_time_ms": 10_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P1", "portnum": "ENCRYPTED_OPAQUE", "app_payload_bytes": 238}),
        // Zero-byte payload -> malformed exclusion
        serde_json::json!({"tx_time_ms": 11_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P2", "portnum": "TELEMETRY_APP", "app_payload_bytes": 0}),
        // Control-plane ROUTING_APP -> excluded
        serde_json::json!({"tx_time_ms": 12_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P2", "portnum": "ROUTING_APP", "app_payload_bytes": 16}),
        // Broadcast sentinel as origin -> unmapped_origin
        serde_json::json!({"tx_time_ms": 13_000, "origin_node": BROADCAST_NODE_ID, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 20}),
    ];
    fs::write(
        &path,
        records
            .iter()
            .map(|r| serde_json::to_string(r).unwrap())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();

    let (sc, aud, report) = load_scoped_replay_scenario(
        &path,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::default(),
    )
    .unwrap();
    assert_eq!(report.source_histogram.total_records, 9);
    assert_eq!(report.mapped_events, 3);
    assert_eq!(report.exclusions.missing_channel, 1);
    assert_eq!(report.exclusions.unknown_recipient, 1);
    assert_eq!(report.exclusions.oversized, 1);
    assert_eq!(report.exclusions.malformed, 1);
    assert_eq!(report.exclusions.control_plane, 1);
    assert_eq!(report.exclusions.unmapped_origin, 1);
    assert!(report.exclusions.is_conserved(9, 3));

    // Verify 220 B payload preserved without clamping (adapter limit 209 B tested below).
    assert_eq!(sc.events[0].payload_bytes, 220);
    assert_eq!(sc.events[0].payload.len(), 220);

    // Attribution provenance checks: ExplicitScope, InferredChannelLabel, Unknown.
    assert_eq!(
        report.event_attributions,
        vec![
            ReplayAudienceAttribution::ExplicitScope,
            ReplayAudienceAttribution::InferredChannelLabel,
            ReplayAudienceAttribution::Unknown,
        ]
    );
    let unknown_scope = aud.scope_for_event(2, &sc.events[2]);
    assert!(
        !aud.is_subscribed(sc.events[2].origin_idx, unknown_scope),
        "Unknown attribution must not fabricate node subscriptions"
    );

    // Source vs. replay histogram reflects exact exclusion deltas.
    assert_eq!(
        report.source_histogram.payload_len_buckets[&PayloadLenBucket::Over237],
        1
    );
    assert!(!report
        .replay_histogram
        .payload_len_buckets
        .contains_key(&PayloadLenBucket::Over237));
    assert_eq!(report.replay_histogram.total_records, 3);
    assert_eq!(report.replay_histogram.broadcast_count, 3);

    // Strict adapter limit (175 B = 208 B uplink - 33 B inline RecordIndex) rejects the 220 B record.
    let (_sc2, _aud2, report_208) = load_scoped_replay_scenario(
        &path,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::for_all_sim_adapters(),
    )
    .unwrap();
    assert_eq!(ALL_SIM_ADAPTERS_MAX_PAYLOAD_BYTES, 175);
    assert_eq!(report_208.mapped_events, 2);
    assert_eq!(report_208.exclusions.oversized, 2);
    assert!(report_208.exclusions.is_conserved(9, 2));

    // Boundary check at 175 B (accepted) vs 176 B (rejected as oversized) under adapter limit.
    let bnd_path = dir.join("boundary_208.jsonl");
    let bnd_records = [
        serde_json::json!({"tx_time_ms": 1_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 175}),
        serde_json::json!({"tx_time_ms": 2_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 176}),
    ];
    fs::write(
        &bnd_path,
        bnd_records
            .iter()
            .map(|r| serde_json::to_string(r).unwrap())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let (sc_bnd, _aud_bnd, rep_bnd) = load_scoped_replay_scenario(
        &bnd_path,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::for_all_sim_adapters(),
    )
    .unwrap();
    assert_eq!(rep_bnd.mapped_events, 1);
    assert_eq!(rep_bnd.exclusions.oversized, 1);
    assert_eq!(sc_bnd.events[0].payload_bytes, 175);
    assert_eq!(sc_bnd.events[0].payload.len(), 175);
    assert!(rep_bnd.exclusions.is_conserved(2, 1));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn jsonl_and_snappy_parquet_roundtrip_match_identically() {
    let dir = temp_path("roundtrip");
    let jsonl_path = dir.join("trace.jsonl");
    let parquet_path = dir.join("trace.parquet");
    let rows = [
        serde_json::json!({"tx_time_ms": 1_000_000, "origin_node": 2001, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "scope_id": null, "audience_attribution": "inferred_channel_label", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 42, "is_opaque": false}),
        serde_json::json!({"tx_time_ms": 1_004_250, "origin_node": 2017, "dest_node": 2001, "channel_id": "ch_aabbccddeeff", "scope_id": null, "audience_attribution": "inferred_channel_label", "priority": "P1", "portnum": "ENCRYPTED_OPAQUE", "app_payload_bytes": 64, "is_opaque": true}),
        serde_json::json!({"tx_time_ms": 1_010_000, "origin_node": 2001, "dest_node": 2017, "channel_id": "LongFast", "scope_id": 101, "audience_attribution": "explicit_scope", "priority": "P0", "portnum": "SOS_ALERT", "app_payload_bytes": 55, "is_opaque": false}),
    ];
    fs::write(
        &jsonl_path,
        rows.iter()
            .map(|r| serde_json::to_string(r).unwrap())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    write_parquet(&parquet_path, &rows, Compression::SNAPPY);

    let (sc_j, aud_j, rep_j) = load_scoped_replay_scenario(
        &jsonl_path,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::default(),
    )
    .unwrap();
    let (sc_p, aud_p, rep_p) = load_scoped_replay_scenario(
        &parquet_path,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::default(),
    )
    .unwrap();

    assert_eq!(rep_j.format, ReplayFormat::Jsonl);
    assert_eq!(rep_p.format, ReplayFormat::Parquet);
    assert_eq!(rep_j.source_histogram, rep_p.source_histogram);
    assert_eq!(rep_j.replay_histogram, rep_p.replay_histogram);
    assert_eq!(rep_j.exclusions, rep_p.exclusions);
    assert_eq!(rep_j.raw_to_leaf, rep_p.raw_to_leaf);
    assert_eq!(rep_j.event_attributions, rep_p.event_attributions);
    assert_eq!(aud_j, aud_p);
    assert_eq!(sc_j.events.len(), sc_p.events.len());
    for (ej, ep) in sc_j.events.iter().zip(&sc_p.events) {
        assert_eq!(ej.tx_time_ms, ep.tx_time_ms);
        assert_eq!(ej.origin_idx, ep.origin_idx);
        assert_eq!(ej.dest_idx, ep.dest_idx);
        assert_eq!(ej.payload_bytes, ep.payload_bytes);
        assert_eq!(ej.payload, ep.payload);
    }
    assert!(
        rep_j.scopes[0].attribution == ReplayAudienceAttribution::InferredChannelLabel
            || rep_j.scopes[0].attribution == ReplayAudienceAttribution::ExplicitScope
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn conflicting_scope_attribution_widens_conservatively() {
    let dir = temp_path("conflicting_scope");
    let path = dir.join("conflict.jsonl");
    let rows = [
        serde_json::json!({"tx_time_ms": 1_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "scope_id": 77, "audience_attribution": "explicit_scope", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 20}),
        serde_json::json!({"tx_time_ms": 2_000, "origin_node": 10, "dest_node": BROADCAST_NODE_ID, "scope_id": 77, "audience_attribution": "unknown", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 20}),
    ];
    fs::write(
        &path,
        rows.iter()
            .map(|r| serde_json::to_string(r).unwrap())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let (_sc, _aud, rep) = load_scoped_replay_scenario(
        &path,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::default(),
    )
    .unwrap();
    assert_eq!(rep.scopes.len(), 1);
    assert_eq!(
        rep.scopes[0].attribution,
        ReplayAudienceAttribution::Unknown
    );
    assert_eq!(rep.scopes[0].event_count, 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn malformed_inputs_and_unsupported_compression_fail_closed() {
    let dir = temp_path("malformed");

    // 1. Bad JSON syntax
    let bad_json = dir.join("bad.jsonl");
    fs::write(&bad_json, "{not valid json\n").unwrap();
    let err = load_scoped_replay_scenario(
        &bad_json,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ReplayError::MalformedRecord { .. }));

    // 2. Missing required field
    let missing_field = dir.join("missing.jsonl");
    fs::write(
        &missing_field,
        r#"{"tx_time_ms": 1, "origin_node": 1, "dest_node": 4294967295, "priority": "P1", "portnum": "TEXT_MESSAGE_APP"}"#,
    )
    .unwrap();
    let err = load_scoped_replay_scenario(
        &missing_field,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ReplayError::MissingRequiredColumn { .. }));

    // 3. Negative app_payload_bytes in JSONL
    let neg_json = dir.join("neg.jsonl");
    fs::write(
        &neg_json,
        r#"{"tx_time_ms": 1, "origin_node": 1, "dest_node": 4294967295, "channel_id": "LongFast", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": -5}"#,
    )
    .unwrap();
    let err = load_scoped_replay_scenario(
        &neg_json,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ReplayError::MalformedRecord { .. }));

    // 4. Negative tx_time_ms in Snappy Parquet
    let neg_pq = dir.join("neg.parquet");
    write_parquet(
        &neg_pq,
        &[
            serde_json::json!({"tx_time_ms": -10, "origin_node": 1, "dest_node": BROADCAST_NODE_ID, "channel_id": "LongFast", "priority": "P1", "portnum": "TEXT_MESSAGE_APP", "app_payload_bytes": 20}),
        ],
        Compression::SNAPPY,
    );
    let err = load_scoped_replay_scenario(
        &neg_pq,
        &tiny_terrain(),
        &small_opts(20, 4),
        &ReplayConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ReplayError::MalformedRecord { .. }));

    // 5. Unsupported Parquet compression (ZSTD — no zstd feature enabled in Cargo.toml)
    let raw_us_zstd =
        PathBuf::from("/home/matthias/Play/lora-mesh/data/traces/live_us_24h_raw.parquet");
    if raw_us_zstd.exists() {
        let err = load_scoped_replay_scenario(
            &raw_us_zstd,
            &tiny_terrain(),
            &small_opts(20, 4),
            &ReplayConfig::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ReplayError::UnsupportedParquetCompression { .. }),
            "expected UnsupportedParquetCompression for raw ZSTD Parquet, got {err:?}"
        );
    }

    // 6. Real calibrated held-out local slice (if generated under data/traces/ma47_replay)
    let local_pq = PathBuf::from(
        "/home/matthias/Play/lora-mesh/data/traces/ma47_replay/us_heldout_local_180n.parquet",
    );
    if local_pq.exists() {
        let (sc, _aud, report) = load_scoped_replay_scenario(
            &local_pq,
            &tiny_terrain(),
            &small_opts(188, 8),
            &ReplayConfig::default(),
        )
        .unwrap();
        assert!(report.mapped_leaves <= 180);
        assert!(report.mapped_events > 0);
        assert_eq!(report.mapped_events as usize, sc.events.len());
        let unique_uids: BTreeSet<u32> = report.raw_to_leaf.keys().copied().collect();
        assert_eq!(unique_uids.len(), report.mapped_leaves);
        assert!(report
            .exclusions
            .is_conserved(report.source_histogram.total_records, report.mapped_events));
        assert!(report
            .event_attributions
            .iter()
            .all(|&a| a == ReplayAudienceAttribution::InferredChannelLabel));
    }

    let _ = fs::remove_dir_all(&dir);
}
