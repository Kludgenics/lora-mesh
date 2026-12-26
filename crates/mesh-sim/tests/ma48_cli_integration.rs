//! CLI integration tests for MA-48 benchmark wiring (`--repair-observer`, `--baseline-mode`,
//! `--public-only`, `--causal-absence-2h`, `--revision`, and self-describing manifests).

use std::path::PathBuf;
use std::process::Command;

use mesh_sim::loss_diagnostics::PairedControlsReport;
use mesh_sim::protocols::HeadToHeadResult;
use mesh_sim::terrain::TerrainSource;

fn unique_tmp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mesh_sim_ma48_cli_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

#[test]
fn repair_observer_on_vs_off_preserves_legacy_summaries_and_manifest_fields() {
    let bin = env!("CARGO_BIN_EXE_mesh-sim");
    let tmp = unique_tmp_dir("repair_parity");
    let off_json = tmp.join("off.json");
    let on_json = tmp.join("on.json");
    let on_ctrl = tmp.join("on_ctrl.json");

    let off = Command::new(bin)
        .args([
            "benchmark",
            "--terrain",
            "hill",
            "--region",
            "eu868",
            "--duration-s",
            "30",
            "--seed",
            "42",
            "--cohorts",
            "--revision",
            "testrev1",
            "--out-json",
            off_json.to_str().unwrap(),
        ])
        .output()
        .expect("run repair OFF");
    assert!(
        off.status.success(),
        "OFF stderr: {}",
        String::from_utf8_lossy(&off.stderr)
    );

    let on = Command::new(bin)
        .args([
            "benchmark",
            "--terrain",
            "hill",
            "--region",
            "eu868",
            "--duration-s",
            "30",
            "--seed",
            "42",
            "--cohorts",
            "--pair-loss",
            "--repair-observer",
            "--baseline-mode",
            "filtered_uncoded",
            "--revision",
            "testrev1",
            "--out-json",
            on_json.to_str().unwrap(),
            "--controls-out-json",
            on_ctrl.to_str().unwrap(),
        ])
        .output()
        .expect("run repair ON");
    assert!(
        on.status.success(),
        "ON stderr: {}",
        String::from_utf8_lossy(&on.stderr)
    );

    let off_res: HeadToHeadResult =
        serde_json::from_str(&std::fs::read_to_string(&off_json).unwrap()).unwrap();
    let on_res: HeadToHeadResult =
        serde_json::from_str(&std::fs::read_to_string(&on_json).unwrap()).unwrap();
    let ctrl_res: PairedControlsReport =
        serde_json::from_str(&std::fs::read_to_string(&on_ctrl).unwrap()).unwrap();

    assert_eq!(off_res.seed, Some(42));
    assert_eq!(
        off_res.terrain_source,
        Some(TerrainSource::ProceduralHillCountry)
    );
    assert_eq!(off_res.git_commit.as_deref(), Some("testrev1"));
    assert_eq!(off_res.baseline_mode, None);
    let off_digests = off_res.scenario_digests.as_ref().expect("digests present");

    assert_eq!(on_res.seed, Some(42));
    assert_eq!(
        on_res.terrain_source,
        Some(TerrainSource::ProceduralHillCountry)
    );
    assert_eq!(on_res.git_commit.as_deref(), Some("testrev1"));
    assert_eq!(on_res.baseline_mode.as_deref(), Some("filtered_uncoded"));
    assert_eq!(on_res.scenario_digests.as_ref(), Some(off_digests));

    assert_eq!(ctrl_res.git_commit.as_deref(), Some("testrev1"));
    assert_eq!(ctrl_res.baseline_mode.as_deref(), Some("filtered_uncoded"));
    assert_eq!(ctrl_res.scenario_digests.as_ref(), Some(off_digests));
    assert_eq!(
        ctrl_res.scenario_digests.as_ref().unwrap().exogenous,
        ctrl_res.cohort_meta.exogenous_digest
    );
    assert_eq!(
        ctrl_res.scenario_digests.as_ref().unwrap().inventory,
        ctrl_res.cohort_meta.inventory_digest
    );
    assert_eq!(
        ctrl_res.scenario_digests.as_ref().unwrap().workload,
        ctrl_res.cohort_meta.workload_digest
    );

    assert_eq!(off_res.runs.len(), 3);
    assert_eq!(on_res.runs.len(), 3);
    for ((r_off, r_on), r_ctrl) in off_res
        .runs
        .iter()
        .zip(&on_res.runs)
        .zip(&ctrl_res.protocol_results)
    {
        assert!(r_off.repair_opportunities.is_none());
        let rep = r_on
            .repair_opportunities
            .as_ref()
            .expect("repair_opportunities present when ON");
        assert_eq!(rep.baseline_mode, "filtered_uncoded");
        assert!(rep.disjoint_invariant_ok);
        assert_eq!(r_ctrl.repair_opportunities.as_ref(), Some(rep));

        let a = &r_off.summary;
        let b = &r_on.summary;
        assert_eq!(a.protocol, b.protocol);
        assert_eq!(a.total_tx_count, b.total_tx_count);
        assert_eq!(a.collisions, b.collisions);
        assert_eq!(a.legal_tx_violations, 0);
        assert_eq!(b.legal_tx_violations, 0);
        assert_eq!(a.phy_mismatch_drops, b.phy_mismatch_drops);
        assert_eq!(
            a.delivery_ratio_pct.to_bits(),
            b.delivery_ratio_pct.to_bits()
        );
        assert_eq!(a.msg_pdr_pct.to_bits(), b.msg_pdr_pct.to_bits());
        assert_eq!(a.leaf_mah_per_day.to_bits(), b.leaf_mah_per_day.to_bits());
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn public_only_and_validation_guards_work() {
    let bin = env!("CARGO_BIN_EXE_mesh-sim");
    let tmp = unique_tmp_dir("public_only");
    let pub_json = tmp.join("public_uniform.json");

    let ok = Command::new(bin)
        .args([
            "benchmark",
            "--terrain",
            "hill",
            "--region",
            "eu868",
            "--duration-s",
            "30",
            "--seed",
            "42",
            "--cohorts-uniform",
            "--public-only",
            "--repair-observer",
            "--out-json",
            pub_json.to_str().unwrap(),
        ])
        .output()
        .expect("run public-only uniform");
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let res: HeadToHeadResult =
        serde_json::from_str(&std::fs::read_to_string(&pub_json).unwrap()).unwrap();
    assert_eq!(res.public_only, Some(true));
    assert_eq!(res.baseline_mode.as_deref(), Some("uncoded"));
    for run in &res.runs {
        assert_eq!(run.summary.legal_tx_violations, 0);
        let sc = run.scoped_score.as_ref().expect("scoped_score present");
        assert!(sc.scoped_eligible > 0);
        assert!(run.repair_opportunities.is_some());
    }

    // Invalid flag combinations must fail closed.
    for bad_args in [
        &["benchmark", "--trace", "missing.jsonl", "--public-only"][..],
        &["benchmark", "--cohorts", "--cohorts-burst"][..],
        &[
            "benchmark",
            "--cohorts",
            "--repair-observer",
            "--baseline-mode",
            "bogus",
        ][..],
        &[
            "benchmark",
            "--cohorts",
            "--causal-absence-2h",
            "--duration-s",
            "300",
        ][..],
    ] {
        let out = Command::new(bin)
            .args(bad_args)
            .output()
            .expect("run bad cli");
        assert!(
            !out.status.success(),
            "expected failure for {bad_args:?}, got success"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
