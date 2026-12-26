//! Embedded HTTP server for the Interactive Web Visualizer (`web/`) + JSON simulation APIs.
//!
//! Spec: `docs/10-prior-art-simulation-and-optuna.md` §1.4 & §4
//! Formal: `formal/quint/lora_reconcile.qnt`, `crates/mesh-sim/tests/quint_sim_conformance.rs`

use crate::protocols::{
    run_head_to_head, HeadToHeadResult, RoleTuningProfileSet, SimChannelPlan, SimChunkParityMode,
    SimConfig, SimReconcileMode,
};
use crate::radio::{PhyPreset, RegionConfig};
use crate::terrain::{LinkProfile, TerrainGrid};
use crate::workload::{
    build_default_burst_scenario, build_scenario, NodeRole, Roadway, ScenarioOptions, SimNode,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use tiny_http::{Header, Method, Response, Server, StatusCode};

#[derive(Serialize)]
struct ScenarioPayload {
    terrain: TerrainGrid,
    nodes: Vec<SimNode>,
    roadways: Vec<Roadway>,
    default_config: SimConfig,
}

#[derive(Deserialize)]
struct SimulateRequest {
    region: RegionConfig,
    phy: PhyPreset,
    enable_fsk_local: bool,
    #[serde(default)]
    enable_cad_wake: bool,
    #[serde(default)]
    enable_adaptive_phy: bool,
    inject_new_client: bool,
    inject_spammer: bool,
    custom_repeaters: Option<Vec<(f64, f64)>>,
    seed: Option<u64>,
    duration_s: Option<u64>,
}

#[derive(Serialize)]
struct SimulateResponse {
    nodes: Vec<SimNode>,
    result: HeadToHeadResult,
}

#[derive(Deserialize)]
struct LinkProfileRequest {
    ax: f64,
    ay: f64,
    a_mast_m: f64,
    bx: f64,
    by: f64,
    b_mast_m: f64,
    region: RegionConfig,
    phy: PhyPreset,
}

pub fn serve_web(
    bind_addr: &str,
    terrain: TerrainGrid,
    trace_path: Option<PathBuf>,
    web_dir: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let server = Server::http(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    println!("Interactive Web Visualizer listening at http://{bind_addr}");

    for mut req in server.incoming_requests() {
        let url = req.url().to_string();
        let method = req.method().clone();

        if method == Method::Get && url == "/api/scenario" {
            let opts = ScenarioOptions::default();
            let scenario = build_scenario(&terrain, &opts, trace_path.as_deref());
            let payload = ScenarioPayload {
                terrain: terrain.clone(),
                nodes: scenario.nodes,
                roadways: scenario.roadways,
                default_config: SimConfig::default(),
            };
            let body = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
            let _ = req.respond(json_response(body));
            continue;
        }

        if method == Method::Post && url == "/api/simulate" {
            let mut body_str = String::new();
            let _ = req.as_reader().read_to_string(&mut body_str);
            let parsed: Result<SimulateRequest, _> = serde_json::from_str(&body_str);
            match parsed {
                Ok(sim_req) => {
                    let opts = ScenarioOptions {
                        num_nodes: 200,
                        num_repeaters: sim_req
                            .custom_repeaters
                            .as_ref()
                            .map(|v| v.len())
                            .unwrap_or(8),
                        duration_s: sim_req.duration_s.unwrap_or(600).clamp(60, 1800),
                        seed: sim_req.seed.unwrap_or(42),
                        inject_new_client: sim_req.inject_new_client,
                        inject_spammer: sim_req.inject_spammer,
                        custom_repeaters: sim_req.custom_repeaters,
                    };
                    let profiles = RoleTuningProfileSet::for_region(sim_req.region);
                    let cfg = SimConfig {
                        region: sim_req.region,
                        phy: sim_req.phy,
                        enable_fsk_local: sim_req.enable_fsk_local,
                        enable_cad_wake: sim_req.enable_cad_wake,
                        enable_adaptive_phy: sim_req.enable_adaptive_phy,
                        enable_uplink_ack: true,
                        enable_cell_tdma: true,
                        tdma_overlap_beacons: 2,
                        enable_concentrator_anchors: false,
                        concentrator_anchor_pct: 0,
                        reconcile_mode: SimReconcileMode::UnfilteredIblt20,
                        chunk_parity_mode: SimChunkParityMode::None,
                        enable_sack_rlnc: true,
                        coalesce_schedule: meshanthrope_core::agent::CoalesceSchedule::Immediate,
                        enable_ma_coalesce: false,
                        enable_eu_sf7_upshift: false,
                        channel_plan: SimChannelPlan::default_for_region(sim_req.region),
                        enable_lbt_cad: false,
                        lbt_max_retries: 4,
                        lbt_backoff_max_ms: 400,
                        enable_scoped_sync: false,
                        enable_graph_color_beacons: false,
                        enable_tpc: false,
                        beacon_interval_s: profiles.anchor_always_on.beacon_interval_s,
                        profiles,
                    };
                    if let Err(err) = cfg.validate() {
                        let resp =
                            Response::from_string(serde_json::json!({ "error": err }).to_string())
                                .with_status_code(StatusCode(400))
                                .with_header(
                                    Header::from_bytes("Content-Type", "application/json").unwrap(),
                                );
                        let _ = req.respond(resp);
                        continue;
                    }
                    let scenario = if trace_path.is_none() && opts.custom_repeaters.is_some() {
                        let mut sc = build_default_burst_scenario(&terrain, &opts).scenario;
                        if let Some(custom) = opts.custom_repeaters.as_deref() {
                            let mut idx = 0usize;
                            for node in sc.nodes.iter_mut() {
                                if node.role == NodeRole::RepeaterHilltop {
                                    if let Some(&(x, y)) = custom.get(idx) {
                                        node.x_m = x;
                                        node.y_m = y;
                                        node.elev_m = terrain.elevation_at(x, y);
                                        idx += 1;
                                    }
                                }
                            }
                        }
                        sc
                    } else {
                        build_scenario(&terrain, &opts, trace_path.as_deref())
                    };
                    let result = run_head_to_head(&terrain, &scenario, &cfg);
                    let resp = SimulateResponse {
                        nodes: scenario.nodes,
                        result,
                    };
                    let body = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                    let _ = req.respond(json_response(body));
                }
                Err(e) => {
                    let _ = req.respond(
                        Response::from_string(format!(r#"{{"error":"{e}"}}"#))
                            .with_status_code(StatusCode(400)),
                    );
                }
            }
            continue;
        }

        if method == Method::Post && url == "/api/link_profile" {
            let mut body_str = String::new();
            let _ = req.as_reader().read_to_string(&mut body_str);
            let parsed: Result<LinkProfileRequest, _> = serde_json::from_str(&body_str);
            match parsed {
                Ok(lp_req) => {
                    let freq_mhz = (lp_req.region.default_freq_hz() as f64) / 1_000_000.0;
                    let nf = lp_req.phy.noise_floor_dbm(6.0);
                    let a_gain = if lp_req.a_mast_m > 5.0 { 5.0 } else { -1.5 };
                    let b_gain = if lp_req.b_mast_m > 5.0 { 5.0 } else { -1.5 };
                    let lp: LinkProfile = terrain.compute_link_profile(
                        lp_req.ax,
                        lp_req.ay,
                        lp_req.a_mast_m,
                        22.0,
                        a_gain,
                        nf,
                        lp_req.bx,
                        lp_req.by,
                        lp_req.b_mast_m,
                        20.0,
                        b_gain,
                        nf + 2.5,
                        freq_mhz,
                        1337,
                    );
                    let body = serde_json::to_string(&lp).unwrap_or_else(|_| "{}".to_string());
                    let _ = req.respond(json_response(body));
                }
                Err(e) => {
                    let _ = req.respond(
                        Response::from_string(format!(r#"{{"error":"{e}"}}"#))
                            .with_status_code(StatusCode(400)),
                    );
                }
            }
            continue;
        }

        // Static file serving from `web/`
        let rel = if url == "/" || url.is_empty() {
            "index.html"
        } else {
            url.trim_start_matches('/')
        };
        if rel.contains("..") {
            let _ =
                req.respond(Response::from_string("Forbidden").with_status_code(StatusCode(403)));
            continue;
        }
        let file_path = web_dir.join(rel);
        match fs::read(&file_path) {
            Ok(bytes) => {
                let ctype = if rel.ends_with(".html") {
                    "text/html; charset=utf-8"
                } else if rel.ends_with(".js") {
                    "application/javascript; charset=utf-8"
                } else if rel.ends_with(".css") {
                    "text/css; charset=utf-8"
                } else {
                    "application/octet-stream"
                };
                let mut resp = Response::from_data(bytes);
                if let Ok(h) = Header::from_bytes("Content-Type", ctype) {
                    resp.add_header(h);
                }
                let _ = req.respond(resp);
            }
            Err(_) => {
                let _ = req
                    .respond(Response::from_string("Not Found").with_status_code(StatusCode(404)));
            }
        }
    }
    Ok(())
}

fn json_response(body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut resp = Response::from_string(body);
    if let Ok(h) = Header::from_bytes("Content-Type", "application/json") {
        resp.add_header(h);
    }
    resp
}
