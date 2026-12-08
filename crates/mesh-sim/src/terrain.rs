//! Terrain-Aware RF Propagation Engine.
//! Supports real AWS Terrarium DEM elevation tiles cached locally (default: Austin / Texas Hill Country)
//! with a deterministic procedural Balcones Escarpment / Hill Country fallback for offline runs.
//! Computes point-to-point elevation profiles, Earth curvature, First Fresnel Zone clearance,
//! Bullington/Deygout knife-edge diffraction loss, FSPL, Weissberger foliage, and asymmetric RSSI/SNR.
//!
//! Spec: `docs/08-rf-physics-and-regulations.md`, `docs/10-prior-art-simulation-and-optuna.md`
//! Formal: `formal/quint/lora_reconcile.qnt`, `crates/mesh-sim/tests/quint_sim_conformance.rs`

use serde::{Deserialize, Serialize};
use std::f64::consts::PI;
use std::fs;
use std::path::PathBuf;

/// Effective Earth radius for k = 4/3 standard atmospheric refraction (meters).
const EFFECTIVE_EARTH_RADIUS_M: f64 = 6_371_000.0 * (4.0 / 3.0);

/// Default Austin / Texas Hill Country center (Mount Bonnell / Barton Creek / Pennybacker Bridge).
pub const AUSTIN_CENTER_LAT: f64 = 30.3150;
pub const AUSTIN_CENTER_LON: f64 = -97.7850;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TerrainSource {
    ProceduralHillCountry,
    AwsTerrariumAustin,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TerrainGrid {
    pub source: TerrainSource,
    pub width_m: f64,
    pub height_m: f64,
    pub center_lat: f64,
    pub center_lon: f64,
    pub cols: usize,
    pub rows: usize,
    /// Row-major elevation values in meters ASL (`rows * cols`).
    pub elevations_m: Vec<f32>,
    pub min_elev_m: f32,
    pub max_elev_m: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileSample {
    pub dist_m: f64,
    pub terrain_m: f64,
    pub los_m: f64,
    pub fresnel_60_lo_m: f64,
    pub fresnel_60_hi_m: f64,
    pub fresnel_r1_m: f64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct LinkMetrics {
    pub rssi_a_to_b_dbm: f64,
    pub snr_a_to_b_db: f64,
    pub rssi_b_to_a_dbm: f64,
    pub snr_b_to_a_db: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkProfile {
    pub distance_m: f64,
    pub freq_mhz: f64,
    pub fspl_db: f64,
    pub diffraction_db: f64,
    pub foliage_clutter_db: f64,
    pub shadowing_db: f64,
    pub total_path_loss_db: f64,
    pub min_fresnel_clearance_ratio: f64,
    pub max_nu: f64,
    pub rssi_a_to_b_dbm: f64,
    pub snr_a_to_b_db: f64,
    pub rssi_b_to_a_dbm: f64,
    pub snr_b_to_a_db: f64,
    pub samples: Vec<ProfileSample>,
}

impl TerrainGrid {
    /// Load Austin / Texas Hill Country terrain: attempts local cached AWS Terrarium DEM tiles
    /// (or downloads if `allow_network` is true), falling back deterministically to procedural terrain.
    pub fn load_or_generate(
        width_m: f64,
        height_m: f64,
        cols: usize,
        rows: usize,
        allow_network: bool,
    ) -> Self {
        if let Some(grid) = Self::try_load_terrarium(
            AUSTIN_CENTER_LAT,
            AUSTIN_CENTER_LON,
            width_m,
            height_m,
            cols,
            rows,
            allow_network,
        ) {
            return grid;
        }
        Self::procedural_hill_country(width_m, height_m, cols, rows)
    }

    /// Deterministic Texas Hill Country / Balcones Escarpment procedural heightmap:
    /// Features elevated west ridges (Mount Bonnell / Westlake ~310 m), Colorado River gorge (~145 m),
    /// urban basin east (~165 m), and deep canyon dead zones.
    pub fn procedural_hill_country(width_m: f64, height_m: f64, cols: usize, rows: usize) -> Self {
        let mut elevations = Vec::with_capacity(cols * rows);
        let mut min_e = f32::MAX;
        let mut max_e = f32::MIN;

        for r in 0..rows {
            let y = (r as f64 / (rows - 1).max(1) as f64) * height_m;
            let yn = y / height_m;
            for c in 0..cols {
                let x = (c as f64 / (cols - 1).max(1) as f64) * width_m;
                let xn = x / width_m;

                // Balcones Escarpment: higher rugged hills in the west/northwest, lower basin east
                let escarpment = 175.0 + 75.0 * (1.0 - xn).powf(1.3);

                // Winding Colorado River / Barton Creek canyon dead zone
                let river_x = 0.48 + 0.14 * (yn * 2.0 * PI).sin() + 0.05 * (yn * 4.0 * PI).cos();
                let dist_river = (xn - river_x).abs();
                let canyon = -62.0 * (-((dist_river / 0.085).powi(2))).exp();

                // Secondary east-west creek ravine (dead zone for mobile trajectories)
                let creek_y = 0.56 + 0.09 * (xn * 3.0 * PI).sin();
                let dist_creek = (yn - creek_y).abs();
                let ravine = -38.0 * (-((dist_creek / 0.06).powi(2))).exp();

                // Distinct hilltop peaks (ideal anchor repeater sites)
                let peaks = [
                    (0.18, 0.22, 95.0, 0.09),
                    (0.24, 0.78, 88.0, 0.08),
                    (0.42, 0.46, 78.0, 0.07),
                    (0.62, 0.20, 72.0, 0.08),
                    (0.78, 0.34, 68.0, 0.08),
                    (0.82, 0.76, 74.0, 0.09),
                    (0.55, 0.84, 70.0, 0.08),
                    (0.14, 0.52, 84.0, 0.08),
                ];
                let mut hill_sum = 0.0;
                for (px, py, amp, sigma) in peaks {
                    let d2 = (xn - px).powi(2) + (yn - py).powi(2);
                    hill_sum += amp * (-d2 / (2.0 * sigma * sigma)).exp();
                }

                // Fine rolling limestone ridges
                let ripples = 12.0 * (xn * 11.0).sin() * (yn * 9.0).cos()
                    + 6.5 * (xn * 23.0 + yn * 17.0).sin();

                let elev =
                    (escarpment + canyon + ravine + hill_sum + ripples).clamp(115.0, 385.0) as f32;
                min_e = min_e.min(elev);
                max_e = max_e.max(elev);
                elevations.push(elev);
            }
        }

        Self {
            source: TerrainSource::ProceduralHillCountry,
            width_m,
            height_m,
            center_lat: AUSTIN_CENTER_LAT,
            center_lon: AUSTIN_CENTER_LON,
            cols,
            rows,
            elevations_m: elevations,
            min_elev_m: min_e,
            max_elev_m: max_e,
        }
    }

    fn try_load_terrarium(
        center_lat: f64,
        center_lon: f64,
        width_m: f64,
        height_m: f64,
        cols: usize,
        rows: usize,
        allow_network: bool,
    ) -> Option<Self> {
        // Zoom 12 gives ~38 m/px around Austin, a single 256x256 tile spans ~8.4 km.
        let z: u32 = 12;
        let (tx, ty) = lat_lon_to_tile(center_lat, center_lon, z);
        let cache_dir = PathBuf::from("data/dem");
        let tile_path = cache_dir.join(format!("terrarium_{z}_{tx}_{ty}.png"));

        if !tile_path.exists() {
            if !allow_network {
                return None;
            }
            let _ = fs::create_dir_all(&cache_dir);
            let url = format!(
                "https://s3.amazonaws.com/elevation-tiles-prod/terrarium/{z}/{tx}/{ty}.png"
            );
            let resp = ureq::get(&url)
                .timeout(std::time::Duration::from_secs(5))
                .call()
                .ok()?;
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut resp.into_reader(), &mut bytes).ok()?;
            fs::write(&tile_path, &bytes).ok()?;
        }

        let file = fs::File::open(&tile_path).ok()?;
        let decoder = png::Decoder::new(std::io::BufReader::new(file));
        let mut reader = decoder.read_info().ok()?;
        let mut buf = vec![0; reader.output_buffer_size()?];
        let info = reader.next_frame(&mut buf).ok()?;
        let tw = info.width as usize;
        let th = info.height as usize;
        let bpp = match info.color_type {
            png::ColorType::Rgb => 3,
            png::ColorType::Rgba => 4,
            _ => return None,
        };

        let mut elevations = Vec::with_capacity(cols * rows);
        let mut min_e = f32::MAX;
        let mut max_e = f32::MIN;

        for r in 0..rows {
            let py = (r * (th - 1)) / (rows - 1).max(1);
            for c in 0..cols {
                let px = (c * (tw - 1)) / (cols - 1).max(1);
                let idx = (py * tw + px) * bpp;
                let r_val = buf[idx] as f64;
                let g_val = buf[idx + 1] as f64;
                let b_val = buf[idx + 2] as f64;
                let elev = ((r_val * 256.0 + g_val + b_val / 256.0) - 32768.0) as f32;
                min_e = min_e.min(elev);
                max_e = max_e.max(elev);
                elevations.push(elev);
            }
        }

        Some(Self {
            source: TerrainSource::AwsTerrariumAustin,
            width_m,
            height_m,
            center_lat,
            center_lon,
            cols,
            rows,
            elevations_m: elevations,
            min_elev_m: min_e,
            max_elev_m: max_e,
        })
    }

    /// Bilinear interpolation of ground elevation (m ASL) at local coordinates `(x_m, y_m)`.
    pub fn elevation_at(&self, x_m: f64, y_m: f64) -> f64 {
        let fx = (x_m / self.width_m).clamp(0.0, 1.0) * (self.cols - 1) as f64;
        let fy = (y_m / self.height_m).clamp(0.0, 1.0) * (self.rows - 1) as f64;
        let x0 = fx.floor() as usize;
        let y0 = fy.floor() as usize;
        let x1 = (x0 + 1).min(self.cols - 1);
        let y1 = (y0 + 1).min(self.rows - 1);
        let tx = fx - x0 as f64;
        let ty = fy - y0 as f64;

        let e00 = self.elevations_m[y0 * self.cols + x0] as f64;
        let e10 = self.elevations_m[y0 * self.cols + x1] as f64;
        let e01 = self.elevations_m[y1 * self.cols + x0] as f64;
        let e11 = self.elevations_m[y1 * self.cols + x1] as f64;

        let top = e00 * (1.0 - tx) + e10 * tx;
        let bot = e01 * (1.0 - tx) + e11 * tx;
        top * (1.0 - ty) + bot * ty
    }

    /// Find top `k` well-separated hilltop coordinates for anchor repeater placement.
    pub fn find_hilltops(&self, k: usize, min_sep_m: f64) -> Vec<(f64, f64, f64)> {
        let mut candidates: Vec<(f64, f64, f64)> = Vec::new();
        for r in 4..(self.rows - 4) {
            for c in 4..(self.cols - 4) {
                let e = self.elevations_m[r * self.cols + c] as f64;
                let x = (c as f64 / (self.cols - 1) as f64) * self.width_m;
                let y = (r as f64 / (self.rows - 1) as f64) * self.height_m;
                candidates.push((x, y, e));
            }
        }
        candidates.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));

        let mut chosen: Vec<(f64, f64, f64)> = Vec::new();
        for (x, y, e) in candidates {
            if chosen.len() >= k {
                break;
            }
            let far_enough = chosen
                .iter()
                .all(|&(cx, cy, _)| ((x - cx).powi(2) + (y - cy).powi(2)).sqrt() >= min_sep_m);
            if far_enough {
                chosen.push((x, y, e));
            }
        }
        chosen
    }

    /// Compute only endpoint RSSI/SNR link metrics without allocating `ProfileSample` vectors.
    /// Executes the exact same floating-point operations in the exact same order as `compute_link_profile`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_link_metrics(
        &self,
        ax: f64,
        ay: f64,
        a_mast_m: f64,
        a_tx_dbm: f64,
        a_gain_dbi: f64,
        a_noise_floor_dbm: f64,
        bx: f64,
        by: f64,
        b_mast_m: f64,
        b_tx_dbm: f64,
        b_gain_dbi: f64,
        b_noise_floor_dbm: f64,
        freq_mhz: f64,
        seed_salt: u64,
    ) -> LinkMetrics {
        let lp = self.compute_link_inner::<false>(
            ax,
            ay,
            a_mast_m,
            a_tx_dbm,
            a_gain_dbi,
            a_noise_floor_dbm,
            bx,
            by,
            b_mast_m,
            b_tx_dbm,
            b_gain_dbi,
            b_noise_floor_dbm,
            freq_mhz,
            seed_salt,
        );
        LinkMetrics {
            rssi_a_to_b_dbm: lp.rssi_a_to_b_dbm,
            snr_a_to_b_db: lp.snr_a_to_b_db,
            rssi_b_to_a_dbm: lp.rssi_b_to_a_dbm,
            snr_b_to_a_db: lp.snr_b_to_a_db,
        }
    }

    /// Compute full point-to-point RF propagation profile including:
    /// - FSPL
    /// - Bullington/Deygout knife-edge diffraction (ITU-R P.526)
    /// - First Fresnel zone clearance
    /// - Weissberger foliage + urban clutter
    /// - Deterministic link shadowing + asymmetric forward/reverse RSSI & SNR.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_link_profile(
        &self,
        ax: f64,
        ay: f64,
        a_mast_m: f64,
        a_tx_dbm: f64,
        a_gain_dbi: f64,
        a_noise_floor_dbm: f64,
        bx: f64,
        by: f64,
        b_mast_m: f64,
        b_tx_dbm: f64,
        b_gain_dbi: f64,
        b_noise_floor_dbm: f64,
        freq_mhz: f64,
        seed_salt: u64,
    ) -> LinkProfile {
        self.compute_link_inner::<true>(
            ax,
            ay,
            a_mast_m,
            a_tx_dbm,
            a_gain_dbi,
            a_noise_floor_dbm,
            bx,
            by,
            b_mast_m,
            b_tx_dbm,
            b_gain_dbi,
            b_noise_floor_dbm,
            freq_mhz,
            seed_salt,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_link_inner<const COLLECT_SAMPLES: bool>(
        &self,
        ax: f64,
        ay: f64,
        a_mast_m: f64,
        a_tx_dbm: f64,
        a_gain_dbi: f64,
        a_noise_floor_dbm: f64,
        bx: f64,
        by: f64,
        b_mast_m: f64,
        b_tx_dbm: f64,
        b_gain_dbi: f64,
        b_noise_floor_dbm: f64,
        freq_mhz: f64,
        seed_salt: u64,
    ) -> LinkProfile {
        let dx = bx - ax;
        let dy = by - ay;
        let dist_m = (dx * dx + dy * dy).sqrt().max(1.0);
        let dist_km = dist_m / 1000.0;
        let lambda_m = 299.792_458 / freq_mhz;

        let elev_a = self.elevation_at(ax, ay) + a_mast_m;
        let elev_b = self.elevation_at(bx, by) + b_mast_m;

        let n_samples = 48usize;
        let mut samples = if COLLECT_SAMPLES {
            Vec::with_capacity(n_samples + 1)
        } else {
            Vec::new()
        };
        let mut max_nu = -10.0f64;
        let mut min_clearance_ratio = 10.0f64;
        let mut obstructed_samples = 0usize;

        for i in 0..=n_samples {
            let frac = i as f64 / n_samples as f64;
            let sx = ax + dx * frac;
            let sy = ay + dy * frac;
            let d1 = dist_m * frac;
            let d2 = dist_m - d1;

            // Earth curvature bulge along path
            let bulge = (d1 * d2) / (2.0 * EFFECTIVE_EARTH_RADIUS_M);
            let terrain_m = self.elevation_at(sx, sy) + bulge;
            let los_m = elev_a + (elev_b - elev_a) * frac;

            let r1 = if i == 0 || i == n_samples {
                0.0
            } else {
                (lambda_m * d1 * d2 / dist_m).sqrt()
            };

            if i > 0 && i < n_samples && r1 > 0.01 {
                // Obstruction height h > 0 means terrain rises ABOVE LOS
                let h_obs = terrain_m - los_m;
                let nu = h_obs * (2.0_f64).sqrt() / r1;
                if nu > max_nu {
                    max_nu = nu;
                }
                let clearance_ratio = (los_m - terrain_m) / r1;
                if clearance_ratio < min_clearance_ratio {
                    min_clearance_ratio = clearance_ratio;
                }
                if clearance_ratio < 0.6 {
                    obstructed_samples += 1;
                }
            }

            if COLLECT_SAMPLES {
                samples.push(ProfileSample {
                    dist_m: d1,
                    terrain_m,
                    los_m,
                    fresnel_60_lo_m: los_m - 0.6 * r1,
                    fresnel_60_hi_m: los_m + 0.6 * r1,
                    fresnel_r1_m: r1,
                });
            }
        }

        // FSPL (Note 08 §6.1)
        let fspl_db = 32.44 + 20.0 * dist_km.log10() + 20.0 * freq_mhz.log10();

        // Knife-edge diffraction loss (ITU-R P.526 Lee approximation)
        let diffraction_db = if max_nu > -0.78 {
            let t = max_nu - 0.1;
            (6.9 + 20.0 * ((t * t + 1.0).sqrt() + t).log10()).max(0.0)
        } else {
            0.0
        };

        // Weissberger foliage + suburban/urban clutter proportional to low-clearance fraction
        let f_ghz = freq_mhz / 1000.0;
        let foliage_depth_m = ((obstructed_samples as f64 / n_samples as f64) * 180.0).min(250.0);
        let weissberger_db = if foliage_depth_m <= 0.5 {
            0.0
        } else if foliage_depth_m <= 14.0 {
            0.45 * f_ghz.powf(0.284) * foliage_depth_m
        } else {
            1.33 * f_ghz.powf(0.284) * foliage_depth_m.powf(0.588)
        };
        // Low-elevation ground clutter penalty when both endpoints are near ground
        let ground_clutter_db = if a_mast_m < 5.0 && b_mast_m < 5.0 {
            8.0 + 4.0 * (dist_km.min(3.0))
        } else {
            2.5
        };
        let foliage_clutter_db = weissberger_db + ground_clutter_db;

        // Deterministic log-normal shadowing (sigma = 4.0 dB) from link endpoints
        let h = hash_pair(ax, ay, bx, by, seed_salt);
        let u1 = ((h & 0xFFFF) as f64 + 1.0) / 65537.0;
        let u2 = (((h >> 16) & 0xFFFF) as f64 + 1.0) / 65537.0;
        let z = (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos();
        let shadowing_db = (z * 4.0).clamp(-10.0, 10.0);

        let total_path_loss_db =
            (fspl_db + diffraction_db + foliage_clutter_db + shadowing_db).max(fspl_db);

        let rssi_a_to_b_dbm = a_tx_dbm + a_gain_dbi + b_gain_dbi - total_path_loss_db;
        let snr_a_to_b_db = rssi_a_to_b_dbm - b_noise_floor_dbm;

        let rssi_b_to_a_dbm = b_tx_dbm + b_gain_dbi + a_gain_dbi - total_path_loss_db;
        let snr_b_to_a_db = rssi_b_to_a_dbm - a_noise_floor_dbm;

        LinkProfile {
            distance_m: dist_m,
            freq_mhz,
            fspl_db,
            diffraction_db,
            foliage_clutter_db,
            shadowing_db,
            total_path_loss_db,
            min_fresnel_clearance_ratio: if min_clearance_ratio > 9.0 {
                1.0
            } else {
                min_clearance_ratio
            },
            max_nu: max_nu.max(-2.0),
            rssi_a_to_b_dbm,
            snr_a_to_b_db,
            rssi_b_to_a_dbm,
            snr_b_to_a_db,
            samples,
        }
    }
}

fn lat_lon_to_tile(lat_deg: f64, lon_deg: f64, zoom: u32) -> (u32, u32) {
    let n = (1u32 << zoom) as f64;
    let x = ((lon_deg + 180.0) / 360.0 * n).floor() as u32;
    let lat_rad = lat_deg.to_radians();
    let y = ((1.0 - (lat_rad.tan() + 1.0 / lat_rad.cos()).ln() / PI) / 2.0 * n).floor() as u32;
    (x, y)
}

fn hash_pair(ax: f64, ay: f64, bx: f64, by: f64, salt: u64) -> u64 {
    let mut k = salt ^ 0x9E37_79B9_7F4A_7C15;
    for v in [
        (ax.round() as i64) as u64,
        (ay.round() as i64) as u64,
        (bx.round() as i64) as u64,
        (by.round() as i64) as u64,
    ] {
        k ^= v.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        k = k.rotate_left(27).wrapping_mul(0x94D0_49BB_1331_11EB);
    }
    k
}
