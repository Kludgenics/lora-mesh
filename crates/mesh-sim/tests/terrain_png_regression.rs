//! The checked-in Terrarium tile must remain decodable after PNG upgrades.

use mesh_sim::terrain::{TerrainGrid, TerrainSource};
use std::path::Path;

#[test]
fn loads_cached_terrarium_without_network() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::env::set_current_dir(workspace).expect("workspace directory must exist");

    let terrain = TerrainGrid::load_or_generate(8_000.0, 8_000.0, 48, 48, false);
    assert_eq!(terrain.source, TerrainSource::AwsTerrariumAustin);
    assert_eq!(terrain.elevations_m.len(), 48 * 48);
    assert!(terrain
        .elevations_m
        .iter()
        .all(|elevation| elevation.is_finite()));
}
