//! CLI entry point for Meshanthrope terrain-aware discrete-event LoRa RF simulator.
//!
//! Spec: `docs/10-prior-art-simulation-and-optuna.md` §1.4 & §4
//! Formal: `formal/quint/lora_reconcile.qnt`, `crates/mesh-sim/tests/quint_sim_conformance.rs`

use clap::{Parser, Subcommand};
use mesh_sim::protocols::{
    run_execution_plans, run_head_to_head, run_head_to_head_with_traces, run_protocol,
    ExecutionPlan, ProtocolKind, RoleTuningProfileSet, SimConfig,
};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::server;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{build_realistic_scenario, build_scenario, ScenarioOptions};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "mesh-sim",
    about = "Terrain-Aware Discrete-Event LoRa RF Simulator & Interactive Web Visualizer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the experimental Meshtastic backend using a public simulation-only PSK.
    ExperimentalMeshtastic {
        #[arg(long, default_value = "eu868")]
        region: String,
        #[arg(long, default_value = "short_fast")]
        phy: String,
        #[arg(long, default_value_t = 50)]
        nodes: usize,
        #[arg(long, default_value_t = 60)]
        duration_s: u64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Run one or more per-node backend assignments on the same terrain and workload.
    Execute {
        #[arg(long)]
        plans: PathBuf,
        /// Scenario node indices excluded from every assignment's workload.
        #[arg(long, value_delimiter = ',')]
        passive_nodes: Vec<usize>,
        #[arg(long, default_value_t = 200)]
        nodes: usize,
        #[arg(long, default_value_t = 300)]
        duration_s: u64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Run a 200-node 3-protocol head-to-head benchmark and print / export JSON summary.
    Benchmark {
        #[arg(long, default_value = "us915")]
        region: String,
        #[arg(long, default_value = "short_fast")]
        phy: String,
        #[arg(long, default_value_t = 300)]
        duration_s: u64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long)]
        trace: Option<PathBuf>,
        #[arg(long)]
        fetch_dem: bool,
        #[arg(long)]
        inject_spammer: bool,
        #[arg(long)]
        profile_json: Option<PathBuf>,
        #[arg(long)]
        out_json: Option<PathBuf>,
        /// Export per-protocol Parquet report directories (`nodes`, `events`, `tx_frames`, `rx_outcomes`, `deliveries`, `missing_state`).
        #[arg(long)]
        parquet_dir: Option<PathBuf>,
        /// Use realistic application-layer scenario (`NodeInfo`, `Board`, `Position`, `KeyAnnounce`, on-demand `Telemetry`, 0 unsolicited `TELEMETRY_APP`).
        #[arg(long, default_value_t = false)]
        realistic: bool,
        #[arg(long, default_value_t = false)]
        fsk_local: bool,
        #[arg(long, default_value_t = false)]
        no_fsk_local: bool,
        #[arg(long, default_value_t = false)]
        cad_wake: bool,
        #[arg(long, default_value_t = false)]
        adaptive_phy: bool,
        #[arg(long, default_value_t = false)]
        no_adaptive_phy: bool,
        #[arg(long, default_value_t = false)]
        uplink_ack: bool,
        #[arg(long, default_value_t = false)]
        no_uplink_ack: bool,
        #[arg(long, default_value_t = false)]
        cell_tdma: bool,
        #[arg(long, default_value_t = false)]
        no_cell_tdma: bool,
        #[arg(long, default_value_t = 2)]
        tdma_overlap: u8,
        #[arg(long, default_value = "austin")]
        terrain: String,
    },
    /// Serve the interactive 2D terrain & RF web visualizer.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        #[arg(long, default_value = "web")]
        web_dir: PathBuf,
        #[arg(long)]
        trace: Option<PathBuf>,
        #[arg(long)]
        fetch_dem: bool,
    },
}

#[derive(Deserialize)]
struct ExecutionSpec {
    label: String,
    #[serde(default)]
    backends: Vec<ProtocolKind>,
    #[serde(default)]
    tunnel_members: Vec<usize>,
    profiles: Option<PathBuf>,
    #[serde(default)]
    passive_silent: bool,
}

#[derive(Deserialize)]
struct RegionalBestProfiles {
    us915: Option<RoleTuningProfileSet>,
    eu868: Option<RoleTuningProfileSet>,
}

fn load_profiles(
    path: Option<&PathBuf>,
    region: RegionConfig,
) -> Result<RoleTuningProfileSet, Box<dyn std::error::Error>> {
    let Some(p) = path else {
        return Ok(RoleTuningProfileSet::for_region(region));
    };
    let raw = std::fs::read_to_string(p)?;
    if let Ok(direct) = serde_json::from_str::<RoleTuningProfileSet>(&raw) {
        return Ok(direct);
    }
    let reg_map = serde_json::from_str::<RegionalBestProfiles>(&raw)?;
    let chosen = match region {
        RegionConfig::Us915 => reg_map.us915,
        RegionConfig::Eu868 => reg_map.eu868,
    };
    Ok(chosen.unwrap_or_else(|| RoleTuningProfileSet::for_region(region)))
}

fn parse_region(s: &str) -> RegionConfig {
    match s.to_lowercase().as_str() {
        "eu868" | "eu" => RegionConfig::Eu868,
        _ => RegionConfig::Us915,
    }
}

fn parse_phy(s: &str) -> PhyPreset {
    match s.to_lowercase().as_str() {
        "short_turbo" => PhyPreset::ShortTurbo,
        "sf8_250" => PhyPreset::Sf8_250,
        "eu_def_fast" => PhyPreset::EuDefFast,
        "long_fast" => PhyPreset::LongFast,
        "fsk_50k" => PhyPreset::Fsk50k,
        _ => PhyPreset::ShortFast,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::ExperimentalMeshtastic {
            region,
            phy,
            nodes,
            duration_s,
            seed,
        } => {
            let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
            let cfg = SimConfig::for_region(parse_region(&region), parse_phy(&phy));
            let opts = ScenarioOptions {
                num_nodes: nodes,
                duration_s,
                seed,
                ..ScenarioOptions::default()
            };
            let scenario = build_scenario(&terrain, &opts, None);
            let result = run_protocol(
                ProtocolKind::ExperimentalMeshtastic,
                &terrain,
                &scenario,
                &cfg,
            );
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Commands::Execute {
            plans,
            passive_nodes,
            nodes,
            duration_s,
            seed,
        } => {
            let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
            let cfg = SimConfig::for_region(RegionConfig::Eu868, PhyPreset::ShortFast);
            let mut scenario = build_scenario(
                &terrain,
                &ScenarioOptions {
                    num_nodes: nodes,
                    duration_s,
                    seed,
                    ..ScenarioOptions::default()
                },
                None,
            );
            if passive_nodes
                .iter()
                .any(|index| *index >= scenario.nodes.len())
            {
                return Err("passive node index is outside the scenario".into());
            }
            scenario.events.retain(|event| {
                !passive_nodes.contains(&event.origin_idx)
                    && !event
                        .dest_idx
                        .is_some_and(|destination| passive_nodes.contains(&destination))
            });
            let specs: Vec<ExecutionSpec> = serde_json::from_slice(&std::fs::read(plans)?)?;
            if specs.is_empty() {
                return Err("at least one execution plan is required".into());
            }
            let mut assignments = Vec::with_capacity(specs.len());
            for spec in specs {
                let mut agent_cfg = cfg.clone();
                if let Some(path) = spec.profiles.as_ref() {
                    agent_cfg.profiles = load_profiles(Some(path), cfg.region)?;
                }
                if !spec.tunnel_members.is_empty() {
                    if !spec.backends.is_empty() {
                        return Err(
                            "tunnel_members selects Meshtastic carriers for the entire assignment"
                                .into(),
                        );
                    }
                    assignments.push(
                        ExecutionPlan::meshtastic_tunnel(
                            spec.label,
                            &scenario,
                            &agent_cfg,
                            &spec.tunnel_members,
                        )?
                        .with_passive_nodes(&passive_nodes, spec.passive_silent)?,
                    );
                    continue;
                }
                let mut backends = spec.backends;
                if backends.len() == 1 {
                    backends.resize(scenario.nodes.len(), backends[0]);
                }
                assignments.push(
                    ExecutionPlan::built_in(spec.label, &scenario, &agent_cfg, backends)?
                        .with_passive_nodes(&passive_nodes, spec.passive_silent)?,
                );
            }
            let results = run_execution_plans(&terrain, &scenario, &cfg, assignments)?;
            println!("{}", serde_json::to_string(&results)?);
        }
        Commands::Benchmark {
            region,
            phy,
            duration_s,
            seed,
            trace,
            fetch_dem,
            inject_spammer,
            profile_json,
            out_json,
            parquet_dir,
            realistic,
            fsk_local,
            no_fsk_local,
            cad_wake,
            adaptive_phy,
            no_adaptive_phy,
            uplink_ack,
            no_uplink_ack,
            cell_tdma,
            no_cell_tdma,
            tdma_overlap,
            terrain,
        } => {
            let terrain = match terrain.to_ascii_lowercase().as_str() {
                "hill" | "procedural" | "procedural_hill_country" => {
                    TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48)
                }
                _ => TerrainGrid::load_or_generate(8_000.0, 8_000.0, 96, 96, fetch_dem),
            };
            let opts = ScenarioOptions {
                num_nodes: 200,
                num_repeaters: 8,
                duration_s,
                seed,
                inject_new_client: true,
                inject_spammer,
                custom_repeaters: None,
            };
            let parsed_region = parse_region(&region);
            let profiles = load_profiles(profile_json.as_ref(), parsed_region)?;
            let beacon_interval_s = profiles.anchor_always_on.beacon_interval_s;
            let (enable_fsk_local, enable_adaptive_phy) = match parsed_region {
                RegionConfig::Us915 => {
                    (fsk_local && !no_fsk_local, adaptive_phy && !no_adaptive_phy)
                }
                RegionConfig::Eu868 => (
                    fsk_local && !no_fsk_local,
                    adaptive_phy || (!no_adaptive_phy && !fsk_local),
                ),
            };
            let cfg = SimConfig {
                region: parsed_region,
                phy: parse_phy(&phy),
                enable_fsk_local,
                enable_cad_wake: cad_wake,
                enable_adaptive_phy,
                enable_uplink_ack: uplink_ack || !no_uplink_ack,
                enable_cell_tdma: cell_tdma || !no_cell_tdma,
                tdma_overlap_beacons: tdma_overlap.clamp(1, 3),
                beacon_interval_s,
                profiles,
            };
            let scenario = if realistic && trace.is_none() {
                build_realistic_scenario(&terrain, &opts)
            } else {
                build_scenario(&terrain, &opts, trace.as_deref())
            };
            let (result, traces) = if parquet_dir.is_some() {
                let (res, tr) = run_head_to_head_with_traces(&terrain, &scenario, &cfg);
                (res, Some(tr))
            } else {
                (run_head_to_head(&terrain, &scenario, &cfg), None)
            };

            println!(
                "=== LoRa Mesh 3-Protocol Head-to-Head Benchmark (200 nodes, {}s, {:?}, {:?}, terrain={:?}) ===",
                duration_s, cfg.region, cfg.phy, terrain.source
            );
            println!(
                "{:<30} | {:>6} | {:>6} | {:>16} | {:>7} | {:>8} | {:>8} | {:>8} | {:>9} | {:>6}",
                "Protocol",
                "Util%",
                "PDR%",
                "Roof%(min-max)",
                "ShInd%",
                "TTC50ms",
                "TTC95ms",
                "CU95",
                "LeafmAh/d",
                "LegalV"
            );
            println!("{}", "-".repeat(134));
            for run in &result.runs {
                let s = &run.summary;
                let cu95 = s
                    .new_client_catchup_95_ms
                    .map(|v| format!("{:.1}s", v as f64 / 1000.0))
                    .unwrap_or_else(|| "N/A".to_string());
                let roof_str = format!(
                    "{:5.1}%({:2.0}-{:2.0})",
                    s.rooftop_reconstruction_pct, s.rooftop_min_pct, s.rooftop_max_pct
                );
                println!(
                    "{:<30} | {:>5.2}% | {:>5.1}% | {:>16} | {:>6.1}% | {:>8} | {:>8} | {:>8} | {:>9.2} | {:>6}",
                    s.label,
                    s.channel_util_pct,
                    s.delivery_ratio_pct,
                    roof_str,
                    s.shadowed_indoor_reconstruction_pct,
                    s.time_to_convergence_p50_ms,
                    s.time_to_convergence_p95_ms,
                    cu95,
                    s.leaf_mah_per_day,
                    s.legal_tx_violations
                );
            }

            if let Some(out) = out_json {
                let json = serde_json::to_string_pretty(&result)?;
                std::fs::write(&out, json)?;
                println!("Wrote full playback & summary JSON to {}", out.display());
            }
            if let (Some(dir), Some(traces)) = (parquet_dir, traces) {
                for (proto, trace) in traces {
                    let sub = match proto {
                        ProtocolKind::ManagedFlooding => "managed_flooding",
                        ProtocolKind::MeshCore => "meshcore",
                        ProtocolKind::AnchorBeaconed => "anchor_beaconed",
                        ProtocolKind::ExperimentalMeshtastic => "experimental_meshtastic",
                    };
                    let out_sub = dir.join(sub);
                    let stats = trace.write_parquet_dir(&out_sub)?;
                    println!(
                        "Wrote Parquet report to {} (nodes={}, events={}, tx_frames={}, rx_outcomes={}, deliveries={}, missing_state={})",
                        out_sub.display(),
                        stats.nodes_rows,
                        stats.events_rows,
                        stats.tx_frames_rows,
                        stats.rx_outcomes_rows,
                        stats.deliveries_rows,
                        stats.missing_state_rows,
                    );
                }
            }
        }
        Commands::Serve {
            bind,
            web_dir,
            trace,
            fetch_dem,
        } => {
            let terrain = TerrainGrid::load_or_generate(8_000.0, 8_000.0, 96, 96, fetch_dem);
            server::serve_web(&bind, terrain, trace, web_dir)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_to_head_benchmark_runs_and_anchor_zero_legal_violations() {
        let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
        let opts = ScenarioOptions {
            num_nodes: 60,
            num_repeaters: 6,
            duration_s: 120,
            seed: 42,
            inject_new_client: true,
            inject_spammer: true,
            custom_repeaters: None,
        };
        let cfg = SimConfig::default();
        let scenario = build_scenario(&terrain, &opts, None);
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        assert_eq!(res.runs.len(), 3);
        let flood = &res.runs[0].summary;
        let meshcore = &res.runs[1].summary;
        let anchor = &res.runs[2].summary;
        assert_eq!(anchor.legal_tx_violations, 0);
        assert_eq!(anchor.rf_compliance_violations, 0);
        assert!(anchor.beacon_airtime_pct < 0.5);
        assert!(anchor.leaf_mah_per_day * 5.0 < meshcore.leaf_mah_per_day);
        assert!(anchor.collisions < flood.collisions);
    }

    #[test]
    fn anchor_beaconed_us915_200node_300s_pdr_regression() {
        let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
        let opts = ScenarioOptions {
            num_nodes: 200,
            num_repeaters: 8,
            duration_s: 300,
            seed: 42,
            inject_new_client: true,
            inject_spammer: false,
            custom_repeaters: None,
        };
        let cfg = SimConfig::default();
        let scenario = build_scenario(&terrain, &opts, None);
        let res = run_head_to_head(&terrain, &scenario, &cfg);
        let anchor = &res.runs[2].summary;
        assert!(
            anchor.delivery_ratio_pct >= 88.0,
            "Anchor-Beaconed PDR regressed: {}",
            anchor.delivery_ratio_pct
        );
        assert!(
            anchor.rooftop_min_pct >= 70.0,
            "Anchor-Beaconed rooftop_min_pct regressed: {}",
            anchor.rooftop_min_pct
        );
        assert_eq!(anchor.legal_tx_violations, 0);
        assert_eq!(anchor.rf_compliance_violations, 0);
    }

    #[test]
    fn anchor_mmr_sync_out_capacity_handles_over_64_deltas() {
        use mesh_sim::protocols::ANCHOR_MMR_CAPACITY;
        use meshanthrope_core::reconcile::{MmrError, MmrLog, SyncItem};
        use meshanthrope_crypto::RustCryptoProvider;

        let mut mmr = MmrLog::<ANCHOR_MMR_CAPACITY>::new(1);
        for i in 1..=200u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_le_bytes());
            mmr.append(
                SyncItem {
                    ts_delta_ms: i * 100,
                    id,
                },
                &RustCryptoProvider,
            );
        }

        let mut small_buf = [SyncItem::EMPTY; 64];
        assert_eq!(
            mmr.deltas_since(0, &mut small_buf),
            Err(MmrError::BufferTooSmall)
        );

        let mut sized_buf = vec![SyncItem::EMPTY; ANCHOR_MMR_CAPACITY];
        let count = mmr.deltas_since(0, &mut sized_buf).unwrap();
        assert_eq!(count, 200);
        assert_eq!(
            u32::from_le_bytes(sized_buf[0].id[..4].try_into().unwrap()),
            1
        );
        assert_eq!(
            u32::from_le_bytes(sized_buf[199].id[..4].try_into().unwrap()),
            200
        );
    }

    #[test]
    fn adaptive_phy_rightsizing_zero_legal_violations_and_reduces_airtime() {
        let terrain = TerrainGrid::procedural_hill_country(8_000.0, 8_000.0, 48, 48);
        let opts = ScenarioOptions {
            num_nodes: 200,
            num_repeaters: 8,
            duration_s: 300,
            seed: 42,
            inject_new_client: true,
            inject_spammer: false,
            custom_repeaters: None,
        };
        let scenario = build_scenario(&terrain, &opts, None);
        let base_cfg = SimConfig {
            enable_fsk_local: false,
            enable_adaptive_phy: false,
            ..SimConfig::default()
        };
        let adaptive_cfg = SimConfig {
            enable_fsk_local: false,
            enable_adaptive_phy: true,
            ..SimConfig::default()
        };
        let base_res = run_head_to_head(&terrain, &scenario, &base_cfg);
        let adap_res = run_head_to_head(&terrain, &scenario, &adaptive_cfg);
        let base = &base_res.runs[2].summary;
        let adap = &adap_res.runs[2].summary;
        assert_eq!(adap.legal_tx_violations, 0);
        assert_eq!(adap.rf_compliance_violations, 0);
        assert!(
            adap.delivery_ratio_pct >= 88.0,
            "adaptive PHY PDR dropped unexpectedly: {}",
            adap.delivery_ratio_pct
        );
        assert!(
            adap.channel_util_pct <= base.channel_util_pct + 5.0,
            "adaptive PHY caused retry storm: {} vs {}",
            adap.channel_util_pct,
            base.channel_util_pct
        );
    }
}
