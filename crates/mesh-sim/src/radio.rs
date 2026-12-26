//! Physical LoRa Radio Layer (SX1262 CSS/FSK ToA, half-duplex deafness,
//! preamble-aware variable SNR-margin capture, Croce et al. inter-SF rejection,
//! length-dependent BER/PER, crystal/temperature drift, real multi-channel FHSS/EU868
//! frequencies, board-profile mAh/day integrator, and strict `meshanthrope_core::check_tx_legal`).
//!
//! Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.1–§1.5,
//!       `docs/08-rf-physics-and-regulations.md` §1.1–§1.3
//! Formal: `formal/alloy/lora_regulatory_policy.als` (`Eu868H17RejectsShortTurbo`,
//!         `Us915RejectsSingleChLongFast`, `Eu868TightSubBandsRejectSf11_125`, `Fsk300kRejectedInEuH17`),
//!         `formal/quint/lora_reconcile.qnt` (`inv_regulatory_airtime_safe`, `advanceCrystalDrift`,
//!         `inv_sleep_lock_min_needed_now`, `inv_deep_sleep_amnesia_safe`),
//!         `kani_proofs.rs` (`proof_check_tx_legal_eu868_all_subbands_and_us915_dwell`,
//!                           `proof_sleep_lock_minimum_needed_now_and_bounded_release`)

use meshanthrope_core::boards::{BoardTarget, McuSleepCapabilities};
use meshanthrope_core::crypto::CipherSuite;
use meshanthrope_core::discovery::{drift_guard_ms, RendezvousPhase, RendezvousState};
use meshanthrope_core::identity::{DeviceCert, DeviceId, DeviceOwnerAcl, OwnerId, OwnerRole};
use meshanthrope_core::mission_sleep::{resolve_mission_power_state, MissionSleepInputs};
use meshanthrope_core::persistence::{
    restore_after_wake, ColdState, TtlLeaseMeta, WakeKind, WarmState, WorkingCellLease,
    MAX_WORKING_CELL_TTL_S,
};
use meshanthrope_core::power::{
    apply_deep_sleep_amnesia, PowerState, SleepLockKind, SleepLockTable,
};
use meshanthrope_core::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, AirtimeTokenBucket,
    SimRegime, TxLegalError,
};
use meshanthrope_core::toa::{phy_toa_us, BandwidthKhz, PhyModulation, SpreadingFactor};
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegionConfig {
    Us915,
    Eu868,
}

impl RegionConfig {
    pub fn to_sim_regime(self) -> SimRegime {
        match self {
            Self::Us915 => SimRegime::Us915,
            Self::Eu868 => SimRegime::Eu868,
        }
    }

    pub fn default_freq_hz(self) -> u32 {
        match self {
            Self::Us915 => 906_875_000,
            Self::Eu868 => 869_525_000, // EU868 h1.7 10% DC, 250 kHz wide
        }
    }

    pub fn discovery_freq_hz(self) -> u32 {
        match self {
            Self::Us915 => 906_875_000,
            Self::Eu868 => 868_100_000, // EU868 h1.5 1% discovery channel
        }
    }

    #[allow(dead_code)]
    pub fn default_subband_or_ch(self) -> usize {
        match self {
            Self::Us915 => 0,
            Self::Eu868 => 7, // h1.7
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PhyPreset {
    ShortFast,  // SF7 / 250 kHz
    ShortTurbo, // SF7 / 500 kHz
    Sf8_250,    // SF8 / 250 kHz
    Sf8_125,    // SF8 / 125 kHz (SX1302 8x multi-SF bank)
    Sf9_125,    // SF9 / 125 kHz (SX1302 8x multi-SF bank)
    EuDefFast,  // SF7 / 125 kHz
    MeshCoreUs, // SF7 / 62.5 kHz (MeshCore USA/Canada preset)
    LongFast,   // SF11 / 250 kHz
    Fsk50k,     // FSK 50 kbps (local high-SNR link)
}

impl PhyPreset {
    /// All CLI-selectable `PhyPreset` values (single source of truth shared with `knob_inventory.json`).
    pub const ALL_CLI: [Self; 8] = [
        Self::ShortFast,
        Self::ShortTurbo,
        Self::Sf8_250,
        Self::Sf8_125,
        Self::Sf9_125,
        Self::EuDefFast,
        Self::LongFast,
        Self::Fsk50k,
    ];

    /// Canonical CLI flag string for this PHY preset.
    pub const fn cli_name(self) -> &'static str {
        match self {
            Self::ShortFast => "short_fast",
            Self::ShortTurbo => "short_turbo",
            Self::Sf8_250 => "sf8_250",
            Self::Sf8_125 => "sf8_125",
            Self::Sf9_125 => "sf9_125",
            Self::EuDefFast => "eu_def_fast",
            Self::MeshCoreUs => "meshcore_us",
            Self::LongFast => "long_fast",
            Self::Fsk50k => "fsk_50k",
        }
    }

    /// Parse a CLI PHY string into a `PhyPreset` (SSOT for `mesh-sim` CLI & Python tools).
    pub fn parse_cli_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "short_fast" => Some(Self::ShortFast),
            "short_turbo" => Some(Self::ShortTurbo),
            "sf8_250" => Some(Self::Sf8_250),
            "sf8_125" => Some(Self::Sf8_125),
            "sf9_125" => Some(Self::Sf9_125),
            "eu_def_fast" => Some(Self::EuDefFast),
            "meshcore_us" => Some(Self::MeshCoreUs),
            "long_fast" => Some(Self::LongFast),
            "fsk_50k" => Some(Self::Fsk50k),
            _ => None,
        }
    }

    pub fn from_modulation(m: PhyModulation) -> Self {
        match m {
            PhyModulation::Lora {
                sf: SpreadingFactor::Sf7,
                bw: BandwidthKhz::Bw500,
                ..
            } => Self::ShortTurbo,
            PhyModulation::Lora {
                sf: SpreadingFactor::Sf7,
                bw: BandwidthKhz::Bw250,
                ..
            } => Self::ShortFast,
            PhyModulation::Lora {
                sf: SpreadingFactor::Sf8,
                bw: BandwidthKhz::Bw250,
                ..
            } => Self::Sf8_250,
            PhyModulation::Lora {
                sf: SpreadingFactor::Sf8,
                bw: BandwidthKhz::Bw125,
                ..
            } => Self::Sf8_125,
            PhyModulation::Lora {
                sf: SpreadingFactor::Sf9,
                bw: BandwidthKhz::Bw125,
                ..
            } => Self::Sf9_125,
            PhyModulation::Lora {
                sf: SpreadingFactor::Sf7,
                bw: BandwidthKhz::Bw125,
                ..
            } => Self::EuDefFast,
            PhyModulation::Lora {
                sf: SpreadingFactor::Sf7,
                bw: BandwidthKhz::Bw62_5,
                ..
            } => Self::MeshCoreUs,
            PhyModulation::Lora {
                sf: SpreadingFactor::Sf11,
                bw: BandwidthKhz::Bw250,
                ..
            } => Self::LongFast,
            PhyModulation::Fsk { .. } => Self::Fsk50k,
            _ => Self::ShortFast,
        }
    }

    pub fn to_modulation(self) -> PhyModulation {
        match self {
            Self::ShortFast => PhyModulation::SHORT_FAST,
            Self::ShortTurbo => PhyModulation::SHORT_TURBO,
            Self::Sf8_250 => PhyModulation::SF8_250,
            Self::Sf8_125 => PhyModulation::SF8_125,
            Self::Sf9_125 => PhyModulation::SF9_125,
            Self::EuDefFast => PhyModulation::EU_DEF_FAST,
            Self::MeshCoreUs => PhyModulation::MESHCORE_US,
            Self::LongFast => PhyModulation::LONG_FAST,
            Self::Fsk50k => PhyModulation::FSK_50K,
        }
    }

    pub fn bw_khz(self) -> u16 {
        self.to_modulation().bw_khz()
    }

    pub fn sf_u8(self) -> Option<u8> {
        match self.to_modulation() {
            PhyModulation::Lora { sf, .. } => Some(sf.as_u8()),
            PhyModulation::Fsk { .. } => None,
        }
    }

    /// Receiver noise floor in dBm for a given receiver noise figure (typically 6 dB).
    pub fn noise_floor_dbm(self, nf_db: f64) -> f64 {
        let bw_hz = match self.to_modulation() {
            PhyModulation::Lora { bw, .. } => bw.as_hz() as f64,
            PhyModulation::Fsk { .. } => (self.bw_khz() as f64) * 1000.0,
        };
        -174.0 + 10.0 * bw_hz.log10() + nf_db
    }

    /// Demodulation SNR threshold (dB).
    pub fn demod_snr_db(self) -> f64 {
        match self.to_modulation() {
            PhyModulation::Lora { sf, .. } => (sf.demod_snr_tenths_db() as f64) / 10.0,
            PhyModulation::Fsk { .. } => 8.0, // GFSK requires positive SNR (~+8 dB)
        }
    }

    pub fn toa_us(self, payload_bytes: usize) -> u64 {
        phy_toa_us(self.to_modulation(), payload_bytes)
    }

    /// Preamble duration in milliseconds (8-symbol LoRa CSS preamble + 4.25 sym sync, or ~1 ms FSK).
    pub fn preamble_ms(self) -> f64 {
        match self.to_modulation() {
            PhyModulation::Lora {
                sf,
                bw,
                preamble_syms,
                ..
            } => {
                let t_sym_us = (1_000_000u64 << (sf.as_u8() as u64)) / (bw.as_hz() as u64);
                let pre_quarter_syms = 4u64 * (preamble_syms as u64) + 17;
                ((pre_quarter_syms * t_sym_us) as f64) / 4_000.0
            }
            PhyModulation::Fsk { .. } => 1.0,
        }
    }

    /// Number of payload modulation symbols for length-dependent PER calculation.
    pub fn payload_symbols(self, payload_bytes: usize) -> usize {
        match self.to_modulation() {
            PhyModulation::Lora { sf, bw, cr_reg, .. } => {
                let sf_u64 = sf.as_u8() as u64;
                let t_sym_us = (1_000_000u64 << sf_u64) / (bw.as_hz() as u64);
                let de: i64 = if t_sym_us >= 16_380 { 1 } else { 0 };
                let cr = if (1..=4).contains(&cr_reg) {
                    cr_reg as u64
                } else {
                    1
                };
                let num = (payload_bytes as i64).saturating_mul(8) - 4 * (sf_u64 as i64) + 44;
                let den = 4 * ((sf_u64 as i64) - 2 * de);
                let blocks: u64 = if num <= 0 || den <= 0 {
                    0
                } else {
                    ((num + den - 1) / den) as u64
                };
                (8 + blocks * (cr + 4)) as usize
            }
            PhyModulation::Fsk { .. } => (payload_bytes + 8) * 8,
        }
    }

    /// Recommended legal US915 FHSS channel count for this preset.
    pub fn legal_fhss_channels(self, region: RegionConfig) -> u16 {
        match region {
            RegionConfig::Eu868 => 1,
            RegionConfig::Us915 => match self {
                Self::ShortTurbo => 1, // 500 kHz DTS
                Self::EuDefFast
                | Self::Sf8_125
                | Self::Sf9_125
                | Self::MeshCoreUs
                | Self::Fsk50k => 50,
                Self::ShortFast | Self::Sf8_250 => 25,
                Self::LongFast => 1, // Legacy fixed-channel LongFast (fails FCC check!)
            },
        }
    }
}

/// Complementary error function `erfc(x)` via Abramowitz & Stegun 7.1.26 (max error ~1.5e-7).
pub fn erfc_approx(x: f64) -> f64 {
    if x < 0.0 {
        return 2.0 - erfc_approx(-x);
    }
    let t = 1.0 / (1.0 + 0.327_591_1 * x);
    let poly = t
        * (0.254_829_592
            + t * (-0.284_496_736
                + t * (1.421_413_741 + t * (-1.453_152_027 + t * 1.061_405_429))));
    (poly * (-x * x).exp()).clamp(0.0, 2.0)
}

/// Length-dependent BER/PER probability `P_loss(snr_margin_db, payload_bytes)` (Spec: `docs/08` §1.1).
/// Calibrated so at `snr_margin = 0.0 dB`, 24 B CSS beacons have ~10% PER while 237 B `DATA_BUNDLE`s
/// suffer significantly higher marginal packet error probability.
pub fn packet_error_probability(phy: PhyPreset, snr_margin_db: f64, payload_bytes: usize) -> f64 {
    if snr_margin_db < 0.0 {
        return 1.0;
    }
    if snr_margin_db >= 12.0 {
        return 0.0;
    }
    let delta_coding = match phy.to_modulation() {
        PhyModulation::Lora { .. } => 6.0,
        PhyModulation::Fsk { .. } => 2.0,
    };
    let snr_lin = 10.0_f64.powf((snr_margin_db + delta_coding) / 10.0);
    let p_sym = (0.5 * erfc_approx(snr_lin.sqrt())).clamp(0.0, 0.5);
    let n_sym = phy.payload_symbols(payload_bytes) as f64;
    (1.0 - (1.0 - p_sym).powf(n_sym)).clamp(0.0, 1.0)
}

/// Deterministic `[0.0, 1.0)` uniform draw seeded by `(tx_id, rx_idx)` for reproducible PER checks.
#[inline]
pub fn deterministic_per_draw(tx_id: u64, rx_idx: usize) -> f64 {
    let mut z = tx_id
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add((rx_idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    ((z >> 11) as f64) / ((1u64 << 53) as f64)
}

/// Croce et al. (2018) inter-SF isolation matrix (Note 08 §3.2):
/// Required SIR (dB) for `desired_sf` to survive an interferer on `interferer_sf`.
pub fn required_sir_db(desired_sf: u8, interferer_sf: u8) -> f64 {
    if desired_sf == interferer_sf {
        return 6.0;
    }
    const MATRIX: [[f64; 6]; 6] = [
        [6.0, -8.0, -9.0, -9.0, -9.0, -11.0],
        [-11.0, 6.0, -11.0, -12.0, -13.0, -13.0],
        [-15.0, -13.0, 6.0, -13.0, -14.0, -15.0],
        [-19.0, -18.0, -17.0, 6.0, -17.0, -18.0],
        [-22.0, -22.0, -21.0, -20.0, 6.0, -20.0],
        [-25.0, -25.0, -25.0, -24.0, -23.0, 6.0],
    ];
    let d = desired_sf.saturating_sub(7).min(5) as usize;
    let i = interferer_sf.saturating_sub(7).min(5) as usize;
    MATRIX[d][i]
}

/// Single source of truth for nominal per-frame legal TX power (centibels) on non-TPC
/// simulator agents (`ManagedFlooding`, `MeshCore`, `ExperimentalMeshtastic`), matching the
/// pre-MA-65 host formula: EU868 non-`h1.6` `(16 - ceil(gain_dbi)).clamp(0, tx_power_dbm)`
/// and full `tx_power_dbm` on US915 / EU868 `h1.6`.
pub fn nominal_frame_tx_power_cb(
    region: RegionConfig,
    freq_hz: u32,
    tx_power_dbm: i32,
    antenna_gain_dbi: f64,
) -> i16 {
    let eff_power_dbm = if matches!(region, RegionConfig::Eu868)
        && !(869_400_000..=869_650_000).contains(&freq_hz)
    {
        (16 - antenna_gain_dbi.ceil() as i32).clamp(0, tx_power_dbm)
    } else {
        tx_power_dbm
    };
    (eff_power_dbm * 100).clamp(0, 3_000) as i16
}

/// Datasheet-calibrated Semtech SX1262 high-power PA supply current (mA) vs. TX output power (dBm).
/// Piecewise-linear interpolation over Semtech SX1262 datasheet points:
/// `+22 dBm: 118 mA`, `+20 dBm: 105 mA`, `+17 dBm: 80 mA`, `+14 dBm: 45 mA`,
/// `+10 dBm: 30 mA`, `+2 dBm: 18 mA` (clamped outside `[2, 22]` dBm).
pub fn sx1262_pa_tx_ma(tx_power_dbm: f64) -> f64 {
    const POINTS: [(f64, f64); 6] = [
        (2.0, 18.0),
        (10.0, 30.0),
        (14.0, 45.0),
        (17.0, 80.0),
        (20.0, 105.0),
        (22.0, 118.0),
    ];
    if tx_power_dbm <= POINTS[0].0 {
        return POINTS[0].1;
    }
    if tx_power_dbm >= POINTS[POINTS.len() - 1].0 {
        return POINTS[POINTS.len() - 1].1;
    }
    for w in POINTS.windows(2) {
        let (x0, y0) = w[0];
        let (x1, y1) = w[1];
        if tx_power_dbm <= x1 {
            let t = (tx_power_dbm - x0) / (x1 - x0);
            return y0 + t * (y1 - y0);
        }
    }
    POINTS[POINTS.len() - 1].1
}

/// Board-calibrated TX supply current (mA) at `tx_power_dbm`.
/// At `+22 dBm`, equals `board.profile().active_tx_22dbm_tenths_ma / 10.0` exactly;
/// at lower TX powers, reduces the SX1262 PA draw according to `sx1262_pa_tx_ma`
/// while preserving the board's MCU/regulator TX overhead.
pub fn board_tx_ma_at_power(board: BoardTarget, tx_power_dbm: f64) -> f64 {
    let base_22_ma = (board.profile().active_tx_22dbm_tenths_ma as f64) / 10.0;
    let mcu_overhead_ma = (base_22_ma - 118.0).max(0.0);
    mcu_overhead_ma + sx1262_pa_tx_ma(tx_power_dbm)
}

/// Active over-the-air RF transmission tracked by the discrete-event channel.
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct AirTransmission {
    pub tx_id: u64,
    pub src_idx: usize,
    pub dst_idx: Option<usize>,
    pub start_ms: u64,
    pub end_ms: u64,
    pub freq_hz: u32,
    pub phy: PhyPreset,
    pub payload_bytes: usize,
    /// Per-frame TX power delta relative to the sender's precomputed nominal `nd.tx_power_dbm`
    /// (`eff_frame_tx_power_dbm - nd.tx_power_dbm`, `<= 0.0` dB for legal TPC/regional backoff).
    pub tx_power_delta_db: f64,
}

/// Authorized TX outcome carrying exact microsecond ToA and active RF channel frequency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxGrant {
    pub toa_us: u64,
    pub freq_hz: u32,
    pub subband_or_ch: usize,
}

/// Per-node hardware radio state, regulatory buckets, crystal drift, power/sleep-lock state,
/// and board-profile energy integrator (`docs/06` + `docs/08`).
#[derive(Clone, Debug)]
pub struct NodeRadioState {
    pub tx_busy_until_ms: u64,
    pub last_bucket_update_ms: u64,
    pub eu_buckets: [AirtimeTokenBucket; 8],
    pub us_dwell_buckets: [AirtimeTokenBucket; 50],
    pub fhss_hop_cursor: usize,
    /// Board hardware target (`XiaoNrf52840Sx1262` for battery leaves, `XiaoEsp32S3WioSx1262` for anchors/micro-anchors).
    pub board: BoardTarget,
    /// Crystal oscillator base tolerance (ppm, `20..=50`) and diurnal temperature phase.
    pub xtal_ppm: u32,
    pub last_sync_ms: u64,
    pub rendezvous: RendezvousState,
    pub power_state: PowerState,
    pub sleep_locks: SleepLockTable<8>,
    pub cold: ColdState,
    pub warm: WarmState,
    pub rtc_valid: bool,
    pub rtc_armed: bool,
    /// Optional hardware sleep-wake capability gate (`MA-66`). Left `None` by default so
    /// legacy `lora_reconcile.itf.json` conformance replays remain untouched; enabled by
    /// `SimEther` via [`Self::enable_mcu_sleep_caps`].
    mcu_sleep_caps: Option<McuSleepCapabilities>,
    /// Count of transitions into `PowerState::DeepSleep` (for `nRF52840 == 0` assertions).
    pub deep_sleep_entries: u32,
    pub ulp_cache: RtcBeaconCacheWrapper,
    pub power_last_ms: u64,
    lock_expiries: [Option<(SleepLockKind, u64)>; 8],
    /// Cumulative active-window time (ms) integrated across DES timestamps.
    pub total_active_ms: u64,
    /// Cumulative active TX time (ms) for mAh/day energy integration.
    pub total_tx_ms: u64,
    /// Cumulative power-weighted TX current-time product (`sum(toa_ms * tx_ma(eff_power_dbm))`)
    /// for SX1262 PA power-level battery accounting.
    pub total_tx_ma_ms: f64,
    /// Cumulative active RX time (ms) for mAh/day energy integration (exact interval union).
    pub total_rx_ms: u64,
    /// Disjoint recent `[start_ms, end_ms]` RX intervals used to deduplicate overlapping receptions.
    rx_recent_intervals: Vec<(u64, u64)>,
    /// Cumulative physical awake RX attempt time (ms), including failed attempts
    /// (`Received`, `Collision`, `PerLoss`, `HalfDuplexTx`) via exact interval union.
    pub total_rx_attempt_ms: u64,
    rx_attempt_intervals: Vec<(u64, u64)>,
    /// Cumulative failed physical RX attempt time (ms) (`Collision`, `PerLoss`, `HalfDuplexTx`)
    /// via exact interval union. Kept separate from `total_rx_ms` so legacy `leaf_mah_per_day`
    /// remains bit-for-bit unchanged.
    pub failed_rx_attempt_ms: u64,
    failed_rx_attempt_intervals: Vec<(u64, u64)>,
    /// Cumulative warm-sleep time (ms).
    pub total_warm_sleep_ms: u64,
    /// Cumulative deep-sleep time (ms).
    pub total_deep_sleep_ms: u64,
    /// Cumulative power-down time (ms).
    pub total_power_down_ms: u64,
    /// Cumulative CAD wakeups (for WoR CAD leaves).
    pub total_cad_wakes: u64,
    pub ulp_silent_skips: u64,
    pub ulp_main_wakes: u64,
    pub drift_sync_losses: u64,
    pub legal_tx_allowed: u64,
    pub legal_tx_blocked: u64,
}

/// Wrapper around `meshanthrope_core::ulp::RtcBeaconCache` deriving `Clone, Debug`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcBeaconCacheWrapper {
    pub inner: meshanthrope_core::ulp::RtcBeaconCache,
}

impl NodeRadioState {
    pub fn new() -> Self {
        Self::with_profile(BoardTarget::XiaoNrf52840Sx1262, false, 30)
    }

    pub fn with_profile(board: BoardTarget, is_always_on: bool, xtal_ppm: u32) -> Self {
        let dev_id = DeviceId([0x42; 32]);
        let mut acl = DeviceOwnerAcl::new(1);
        let _ = acl.add_owner(&dev_id, OwnerId([0xA1; 32]), OwnerRole::Admin);
        acl.acl_epoch = 1;
        let cold = ColdState {
            device_id: dev_id,
            device_cert: DeviceCert {
                device_id: dev_id,
                issuer_id: [0x99; 32],
                hw_class: board,
                valid_from_s: 0,
                valid_until_s: 1_000_000,
                serial_hash: [1; 8],
                cert_sig: [0; 64],
            },
            owner_acl: acl,
            board_profile: board,
            trust_roots: [[0x99; 32], [0; 32], [0; 32], [0; 32]],
            min_allowed_suite: CipherSuite::X25519ChaCha20Poly1305,
            monotonic_reboot_epoch: 1,
            config_epoch_floor: 1,
        };
        let mut warm = WarmState::empty();
        if is_always_on {
            warm.cached_working_cell = Some(WorkingCellLease {
                cell_id: 1,
                working_freq_hz: 906_875_000,
                epoch: 1,
                meta: TtlLeaseMeta {
                    issued_at_s: 0,
                    ttl_s: MAX_WORKING_CELL_TTL_S,
                },
            });
        }
        Self {
            tx_busy_until_ms: 0,
            last_bucket_update_ms: 0,
            eu_buckets: default_eu868_buckets(),
            us_dwell_buckets: default_us915_dwell_buckets(),
            fhss_hop_cursor: 0,
            board,
            xtal_ppm: xtal_ppm.clamp(20, 50),
            last_sync_ms: 0,
            rendezvous: RendezvousState::new(is_always_on),
            power_state: if is_always_on {
                PowerState::Active
            } else {
                PowerState::DeepSleep
            },
            sleep_locks: SleepLockTable::new(),
            cold,
            warm,
            rtc_valid: true,
            rtc_armed: true,
            mcu_sleep_caps: None,
            deep_sleep_entries: 0,
            ulp_cache: RtcBeaconCacheWrapper {
                inner: meshanthrope_core::ulp::RtcBeaconCache::EMPTY,
            },
            power_last_ms: 0,
            lock_expiries: [None; 8],
            total_active_ms: 0,
            total_tx_ms: 0,
            total_tx_ma_ms: 0.0,
            total_rx_ms: 0,
            rx_recent_intervals: Vec::new(),
            total_rx_attempt_ms: 0,
            rx_attempt_intervals: Vec::new(),
            failed_rx_attempt_ms: 0,
            failed_rx_attempt_intervals: Vec::new(),
            total_warm_sleep_ms: 0,
            total_deep_sleep_ms: 0,
            total_power_down_ms: 0,
            total_cad_wakes: 0,
            ulp_silent_skips: 0,
            ulp_main_wakes: 0,
            drift_sync_losses: 0,
            legal_tx_allowed: 0,
            legal_tx_blocked: 0,
        }
    }

    /// Enable hardware `McuSleepCapabilities` enforcement (`MA-66`) so `nRF52840` nodes with an
    /// armed timer stay in `WarmSleep` (`0` `DeepSleep` entries, zero SRAM/TPC amnesia) and
    /// headless nodes without an external wake pin never brick in `DeepSleep`/`PowerDown`.
    pub fn enable_mcu_sleep_caps(&mut self, caps: McuSleepCapabilities) {
        self.mcu_sleep_caps = Some(caps);
        self.power_state = self.clamp_power_state_for_caps(self.power_state);
    }

    pub const fn mcu_sleep_caps(&self) -> Option<McuSleepCapabilities> {
        self.mcu_sleep_caps
    }

    fn clamp_power_state_for_caps(&self, raw: PowerState) -> PowerState {
        let Some(caps) = self.mcu_sleep_caps else {
            return raw;
        };
        let demand = match raw {
            PowerState::Active => Some(PowerState::Active),
            PowerState::WarmSleep => Some(PowerState::WarmSleep),
            PowerState::DeepSleep | PowerState::PowerDown => None,
        };
        resolve_mission_power_state(MissionSleepInputs {
            is_always_on: false,
            caps,
            radio_floor: demand,
            rail_or_aux_floor: None,
            radio_cad_or_autonomous_rx: false,
            timer_armed: self.rtc_armed,
            unpersisted_work_pending: false,
            eu868_duty_cycle_debt_active: false,
            rtc_regulatory_ledger_retained: caps.deep_sleep_timer_wake && self.rtc_valid,
            retain_warm_sram_session: false,
        })
    }

    fn set_power_state(&mut self, raw: PowerState) {
        let next = self.clamp_power_state_for_caps(raw);
        if next == PowerState::DeepSleep && self.power_state != PowerState::DeepSleep {
            self.deep_sleep_entries = self.deep_sleep_entries.saturating_add(1);
        }
        self.power_state = next;
    }

    fn add_interval_union(
        total_ms: &mut u64,
        recent: &mut Vec<(u64, u64)>,
        start_ms: u64,
        end_ms: u64,
    ) {
        if end_ms <= start_ms {
            return;
        }
        let mut overlap = 0u64;
        for &(s, e) in recent.iter() {
            let ov_s = start_ms.max(s);
            let ov_e = end_ms.min(e);
            if ov_e > ov_s {
                overlap += ov_e - ov_s;
            }
        }
        let added = (end_ms - start_ms).saturating_sub(overlap);
        *total_ms = total_ms.saturating_add(added);

        let mut merged_s = start_ms;
        let mut merged_e = end_ms;
        let prune_before = end_ms.saturating_sub(15_000);
        let mut next = Vec::with_capacity(recent.len() + 1);
        let mut inserted = false;
        for &(s, e) in recent.iter() {
            if e < merged_s {
                if e > prune_before {
                    next.push((s, e));
                }
            } else if s > merged_e {
                if !inserted {
                    next.push((merged_s, merged_e));
                    inserted = true;
                }
                next.push((s, e));
            } else {
                merged_s = merged_s.min(s);
                merged_e = merged_e.max(e);
            }
        }
        if !inserted {
            next.push((merged_s, merged_e));
        }
        *recent = next;
    }

    /// Record a received packet interval `[start_ms, end_ms]` into `total_rx_ms` using exact
    /// interval union so overlapping receptions (e.g., capture-effect or multi-channel arrivals)
    /// never double-count wall-clock RX time beyond `sim_duration_ms`.
    pub fn record_rx_interval(&mut self, start_ms: u64, end_ms: u64) {
        Self::add_interval_union(
            &mut self.total_rx_ms,
            &mut self.rx_recent_intervals,
            start_ms,
            end_ms,
        );
    }

    /// Record a physical awake RX attempt interval `[start_ms, end_ms]` (including failed
    /// attempts: `Collision`, `PerLoss`, `HalfDuplexTx`) without mutating legacy `total_rx_ms`.
    pub fn record_rx_attempt(&mut self, start_ms: u64, end_ms: u64, succeeded: bool) {
        Self::add_interval_union(
            &mut self.total_rx_attempt_ms,
            &mut self.rx_attempt_intervals,
            start_ms,
            end_ms,
        );
        if !succeeded {
            Self::add_interval_union(
                &mut self.failed_rx_attempt_ms,
                &mut self.failed_rx_attempt_intervals,
                start_ms,
                end_ms,
            );
        }
    }

    /// Record an admitted TX's airtime and SX1262 PA power-calibrated current-time product.
    pub fn record_tx_energy(&mut self, toa_ms: u64, tx_power_dbm: f64) {
        self.total_tx_ms += toa_ms;
        self.total_tx_ma_ms += (toa_ms as f64) * board_tx_ma_at_power(self.board, tx_power_dbm);
    }

    /// Modeled RX attempt energy (mAh) for `rx_attempt_ms` on this node's board profile.
    pub fn rx_attempt_energy_mah(&self, rx_attempt_ms: u64) -> f64 {
        let p = self.board.profile();
        let rx_ma = (p.active_rx_tenths_ma as f64) / 10.0;
        (rx_attempt_ms as f64 / 3_600_000.0) * (rx_ma + 1.5)
    }

    fn accrue_power_duration(&mut self, dt_ms: u64) {
        if dt_ms == 0 {
            return;
        }
        match self.power_state {
            PowerState::Active => self.total_active_ms += dt_ms,
            PowerState::WarmSleep => self.total_warm_sleep_ms += dt_ms,
            PowerState::DeepSleep => self.total_deep_sleep_ms += dt_ms,
            PowerState::PowerDown => self.total_power_down_ms += dt_ms,
        }
    }

    pub fn integrate_power_to(&mut self, now_ms: u64, is_repeater: bool) {
        self.integrate_power_at(now_ms, now_ms / 1_000, is_repeater);
    }

    /// Chronologically integrate time spent in `Active`, `WarmSleep`, `DeepSleep`, and `PowerDown`
    /// across DES timestamps with explicit wall-clock `now_s` for lease TTL checks.
    pub fn integrate_power_at(&mut self, now_ms: u64, now_s: u64, is_repeater: bool) {
        if now_ms <= self.power_last_ms {
            return;
        }
        let wall_aligned = now_s == now_ms / 1_000;
        while self.power_last_ms < now_ms {
            let mut next_t = now_ms;
            for entry in self.lock_expiries.iter().flatten() {
                let exp = entry.1;
                if exp > self.power_last_ms && exp < next_t {
                    next_t = exp;
                }
            }
            if wall_aligned && self.rtc_valid {
                if let Some(cell) = &self.warm.cached_working_cell {
                    let w_exp_ms = cell
                        .meta
                        .issued_at_s
                        .saturating_add(cell.meta.ttl_s as u64)
                        .saturating_mul(1_000);
                    if w_exp_ms > self.power_last_ms && w_exp_ms < next_t {
                        next_t = w_exp_ms;
                    }
                }
            }
            let dt = next_t - self.power_last_ms;
            self.accrue_power_duration(dt);
            self.power_last_ms = next_t;

            if next_t < now_ms
                || self
                    .lock_expiries
                    .iter()
                    .flatten()
                    .any(|&(_, e)| e <= next_t)
            {
                for slot in &mut self.lock_expiries {
                    if let Some((_, e)) = *slot {
                        if e <= next_t {
                            *slot = None;
                        }
                    }
                }
                let check_s = (next_t / 1_000).max(now_s);
                self.warm.reap_expired(self.rtc_valid, check_s);
                let warm_ok = self.rtc_valid && self.warm.has_valid_working_lease();
                let next_state = self.sleep_locks.evaluate_power_state(
                    next_t,
                    is_repeater,
                    warm_ok,
                    self.rtc_armed,
                );
                self.set_power_state(next_state);
                if matches!(
                    self.power_state,
                    PowerState::DeepSleep | PowerState::PowerDown
                ) {
                    apply_deep_sleep_amnesia(&mut self.warm);
                }
            }
        }
    }

    /// Diurnal temperature crystal offset in ppm (`0..=10` ppm sinusoid across 24 h cycle).
    pub fn effective_xtal_ppm(&self, now_ms: u64) -> u32 {
        let phase = 2.0 * PI * ((now_ms % 86_400_000) as f64) / 86_400_000.0;
        let temp_delta = (5.0 * (1.0 + phase.sin())).round() as u32;
        self.xtal_ppm.saturating_add(temp_delta)
    }

    /// Advance crystal drift since `last_sync_ms`, enforcing `guard_ms = 2*ppm*elapsed_s/1000 + 2`
    /// and triggering `SyncLostFallback -> UnkeyedDiscovery` on drift overflow or 3 missed beacons.
    pub fn advance_drift_and_sleep(
        &mut self,
        now_ms: u64,
        is_repeater: bool,
        elapsed_since_beacon_s: u32,
    ) -> bool {
        self.integrate_power_to(now_ms, is_repeater);
        let ppm = self.effective_xtal_ppm(now_ms);
        let guard_ms = drift_guard_ms(ppm, elapsed_since_beacon_s);
        self.rendezvous.max_guard_ms =
            guard_ms.max(meshanthrope_core::discovery::DEFAULT_MAX_GUARD_MS);
        self.rendezvous
            .advance_crystal_drift(elapsed_since_beacon_s, ppm);
        let now_s = now_ms / 1000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let warm_ok = self.rtc_valid && self.warm.has_valid_working_lease();
        let next_state =
            self.sleep_locks
                .evaluate_power_state(now_ms, is_repeater, warm_ok, self.rtc_armed);
        self.set_power_state(next_state);
        if matches!(
            self.power_state,
            PowerState::DeepSleep | PowerState::PowerDown
        ) {
            apply_deep_sleep_amnesia(&mut self.warm);
        }
        if self.rendezvous.phase == RendezvousPhase::SyncLostFallback {
            self.drift_sync_losses += 1;
            true
        } else {
            false
        }
    }

    /// Acquire a bounded sleep lock and evaluate `minimum-needed-now` `PowerState`.
    pub fn acquire_lock(
        &mut self,
        kind: SleepLockKind,
        now_ms: u64,
        ttl_ms: u32,
        is_repeater: bool,
    ) {
        self.integrate_power_to(now_ms, is_repeater);
        if self
            .sleep_locks
            .acquire(kind, now_ms, ttl_ms, false)
            .is_ok()
        {
            let exp = now_ms.saturating_add(ttl_ms as u64);
            let mut updated = false;
            for slot in &mut self.lock_expiries {
                if let Some((k, _)) = *slot {
                    if k == kind {
                        *slot = Some((kind, exp));
                        updated = true;
                        break;
                    }
                }
            }
            if !updated {
                for slot in &mut self.lock_expiries {
                    if slot.is_none() {
                        *slot = Some((kind, exp));
                        break;
                    }
                }
            }
        }
        let warm_ok = self.rtc_valid && self.warm.has_valid_working_lease();
        let next_state =
            self.sleep_locks
                .evaluate_power_state(now_ms, is_repeater, warm_ok, self.rtc_armed);
        self.set_power_state(next_state);
    }

    /// Release a sleep lock and transition down to the lowest safe power state (`DeepSleep` triggers amnesia).
    pub fn release_lock(&mut self, kind: SleepLockKind, now_ms: u64, is_repeater: bool) {
        self.integrate_power_to(now_ms, is_repeater);
        let _ = self.sleep_locks.release(kind);
        for slot in &mut self.lock_expiries {
            if let Some((k, _)) = *slot {
                if k == kind {
                    *slot = None;
                }
            }
        }
        let warm_ok = self.rtc_valid && self.warm.has_valid_working_lease();
        let next_state =
            self.sleep_locks
                .evaluate_power_state(now_ms, is_repeater, warm_ok, self.rtc_armed);
        self.set_power_state(next_state);
        if matches!(
            self.power_state,
            PowerState::DeepSleep | PowerState::PowerDown
        ) {
            apply_deep_sleep_amnesia(&mut self.warm);
        }
    }

    /// Reap expired sleep locks and evaluate `PowerState` at `(now_ms, now_s)`.
    pub fn advance_sleep_timers_at_s(&mut self, now_ms: u64, now_s: u64, is_repeater: bool) {
        self.integrate_power_at(now_ms, now_s, is_repeater);
        for slot in &mut self.lock_expiries {
            if let Some((_, e)) = *slot {
                if e <= now_ms {
                    *slot = None;
                }
            }
        }
        let warm_ok = self.rtc_valid && self.warm.has_valid_working_lease();
        let next_state =
            self.sleep_locks
                .evaluate_power_state(now_ms, is_repeater, warm_ok, self.rtc_armed);
        self.set_power_state(next_state);
        if matches!(
            self.power_state,
            PowerState::DeepSleep | PowerState::PowerDown
        ) {
            apply_deep_sleep_amnesia(&mut self.warm);
        }
    }

    /// Reap expired sleep locks and evaluate `PowerState` at `now_ms`.
    pub fn advance_sleep_timers(&mut self, now_ms: u64, is_repeater: bool) {
        self.advance_sleep_timers_at_s(now_ms, now_ms / 1_000, is_repeater);
    }

    /// Explicitly transition a quiescent node to `DeepSleep` and wipe volatile SRAM (`apply_deep_sleep_amnesia`).
    pub fn enter_deep_sleep(&mut self, now_ms: u64, is_repeater: bool) -> bool {
        self.integrate_power_to(now_ms, is_repeater);
        if is_repeater || self.sleep_locks.active_count() > 0 {
            return false;
        }
        if self.clamp_power_state_for_caps(PowerState::DeepSleep) != PowerState::DeepSleep {
            self.set_power_state(PowerState::WarmSleep);
            return false;
        }
        self.set_power_state(PowerState::DeepSleep);
        apply_deep_sleep_amnesia(&mut self.warm);
        true
    }

    /// Wake from `DeepSleep` using `meshanthrope_core::persistence::restore_after_wake`.
    pub fn wake_from_sleep(&mut self, cold: &mut ColdState, now_ms: u64, is_repeater: bool) {
        self.wake_from_sleep_at_s(cold, now_ms, now_ms / 1000, is_repeater);
    }

    /// Wake from sleep with explicit `(now_ms, now_s)` timestamps (used by DES & Quint conformance).
    pub fn wake_from_sleep_at_s(
        &mut self,
        cold: &mut ColdState,
        now_ms: u64,
        now_s: u64,
        is_repeater: bool,
    ) {
        self.integrate_power_at(now_ms, now_s, is_repeater);
        let wake_kind = match self.power_state {
            PowerState::PowerDown => WakeKind::PowerDownColdBoot,
            PowerState::DeepSleep => WakeKind::DeepSleepWake,
            PowerState::WarmSleep | PowerState::Active => WakeKind::WarmSleepWake,
        };
        let rec = restore_after_wake(cold, &mut self.warm, wake_kind, self.rtc_valid, now_s);
        self.rendezvous.phase = rec.next_phase;
        let warm_ok = rec.warm_working_valid;
        let next_state =
            self.sleep_locks
                .evaluate_power_state(now_ms, is_repeater, warm_ok, self.rtc_armed);
        self.set_power_state(next_state);
    }

    pub fn advance_buckets(&mut self, now_ms: u64) {
        if now_ms <= self.last_bucket_update_ms {
            return;
        }
        let elapsed = now_ms - self.last_bucket_update_ms;
        self.last_bucket_update_ms = now_ms;
        for b in &mut self.eu_buckets {
            b.advance_time_ms(elapsed);
        }
        for b in &mut self.us_dwell_buckets {
            b.advance_time_ms(elapsed);
        }
    }

    /// Select real multi-channel `(subband_or_ch, freq_hz)` for the current TX without advancing cursor.
    pub fn peek_channel(
        &self,
        region: RegionConfig,
        phy: PhyPreset,
        is_discovery: bool,
    ) -> (usize, u32) {
        match region {
            RegionConfig::Eu868 => {
                if is_discovery {
                    (5, 868_100_000) // h1.5 1% discovery channel
                } else {
                    (7, 869_525_000) // h1.7 10% working channel
                }
            }
            RegionConfig::Us915 => {
                let num_fhss = phy.legal_fhss_channels(region);
                if matches!(phy, PhyPreset::ShortTurbo | PhyPreset::LongFast) || num_fhss <= 1 {
                    (0, 906_875_000)
                } else if num_fhss >= 50 {
                    let ch = self.fhss_hop_cursor % 50;
                    (ch, 902_300_000 + (ch as u32) * 200_000)
                } else {
                    let ch = self.fhss_hop_cursor % 25;
                    (ch, 902_500_000 + (ch as u32) * 500_000)
                }
            }
        }
    }

    /// Strictly enforce `meshanthrope_core::regulatory::check_tx_legal` before any TX.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_tx(
        &mut self,
        now_ms: u64,
        region: RegionConfig,
        phy: PhyPreset,
        payload_bytes: usize,
        tx_power_dbm: i32,
        antenna_gain_dbi: f64,
        channel_util_pct: u8,
        is_p2_traffic: bool,
    ) -> Result<TxGrant, TxLegalError> {
        self.authorize_tx_mode(
            now_ms,
            region,
            phy,
            payload_bytes,
            tx_power_dbm,
            antenna_gain_dbi,
            channel_util_pct,
            is_p2_traffic,
            false,
        )
    }

    /// Strictly enforce `check_tx_legal` with explicit discovery vs working channel selection.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_tx_mode(
        &mut self,
        now_ms: u64,
        region: RegionConfig,
        phy: PhyPreset,
        payload_bytes: usize,
        tx_power_dbm: i32,
        antenna_gain_dbi: f64,
        channel_util_pct: u8,
        is_p2_traffic: bool,
        is_discovery: bool,
    ) -> Result<TxGrant, TxLegalError> {
        self.advance_buckets(now_ms);
        let toa_us = phy.toa_us(payload_bytes);
        let num_fhss = phy.legal_fhss_channels(region);
        let (subband_or_ch, freq_hz) = self.peek_channel(region, phy, is_discovery);
        if matches!(region, RegionConfig::Us915) && num_fhss > 1 {
            self.fhss_hop_cursor = self.fhss_hop_cursor.wrapping_add(1);
        }

        let tx_cb = tx_power_dbm * 100;
        let gain_cb = (antenna_gain_dbi * 100.0).round() as i32;

        let res = check_tx_legal(
            region.to_sim_regime(),
            freq_hz,
            subband_or_ch,
            num_fhss,
            phy.bw_khz(),
            toa_us,
            tx_cb,
            gain_cb,
            channel_util_pct,
            is_p2_traffic,
            &mut self.eu_buckets,
            &mut self.us_dwell_buckets,
        );
        match res {
            Ok(()) => {
                self.legal_tx_allowed += 1;
                Ok(TxGrant {
                    toa_us,
                    freq_hz,
                    subband_or_ch,
                })
            }
            Err(e) => {
                self.legal_tx_blocked += 1;
                Err(e)
            }
        }
    }

    /// Strictly enforce `check_tx_legal` at the exact physical `freq_hz` requested by a `NodeAgent`,
    /// failing closed if `freq_hz` is out-of-band (`subband_or_ch_for_freq == None`) or
    /// US915 FHSS channel count is insufficient (`Us915FhssInsufficientChannels`).
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_tx_at_freq(
        &mut self,
        now_ms: u64,
        region: RegionConfig,
        freq_hz: u32,
        phy: PhyPreset,
        payload_bytes: usize,
        tx_power_dbm: i32,
        antenna_gain_dbi: f64,
        channel_util_pct: u8,
        is_p2_traffic: bool,
    ) -> Result<TxGrant, TxLegalError> {
        self.authorize_tx_at_freq_cb(
            now_ms,
            region,
            freq_hz,
            phy,
            payload_bytes,
            tx_power_dbm * 100,
            antenna_gain_dbi,
            channel_util_pct,
            is_p2_traffic,
        )
    }

    /// Centibel-precision variant of `authorize_tx_at_freq` (`tx_power_cb` in `0.01 dBm`).
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_tx_at_freq_cb(
        &mut self,
        now_ms: u64,
        region: RegionConfig,
        freq_hz: u32,
        phy: PhyPreset,
        payload_bytes: usize,
        tx_power_cb: i32,
        antenna_gain_dbi: f64,
        channel_util_pct: u8,
        is_p2_traffic: bool,
    ) -> Result<TxGrant, TxLegalError> {
        self.advance_buckets(now_ms);
        let toa_us = phy.toa_us(payload_bytes);
        let num_fhss = phy.legal_fhss_channels(region);
        let sim_regime = region.to_sim_regime();
        let bw_khz = phy.bw_khz();
        let subband_or_ch = match meshanthrope_core::regulatory::subband_or_ch_for_freq(
            sim_regime,
            bw_khz as u32,
            num_fhss as u8,
            freq_hz,
        ) {
            Some(idx) => idx,
            None => {
                self.legal_tx_blocked += 1;
                if matches!(region, RegionConfig::Us915)
                    && bw_khz < 500
                    && num_fhss < meshanthrope_core::regulatory::US_FHSS_25CH_MIN
                    && meshanthrope_core::regulatory::is_freq_in_regional_band(
                        sim_regime,
                        bw_khz as u32,
                        freq_hz,
                    )
                {
                    return Err(TxLegalError::Us915FhssInsufficientChannels);
                }
                return Err(TxLegalError::OutOfBandFrequency);
            }
        };

        let tx_cb = tx_power_cb;
        let gain_cb = (antenna_gain_dbi * 100.0).round() as i32;

        let res = check_tx_legal(
            sim_regime,
            freq_hz,
            subband_or_ch,
            num_fhss,
            bw_khz,
            toa_us,
            tx_cb,
            gain_cb,
            channel_util_pct,
            is_p2_traffic,
            &mut self.eu_buckets,
            &mut self.us_dwell_buckets,
        );
        match res {
            Ok(()) => {
                self.legal_tx_allowed += 1;
                Ok(TxGrant {
                    toa_us,
                    freq_hz,
                    subband_or_ch,
                })
            }
            Err(e) => {
                self.legal_tx_blocked += 1;
                Err(e)
            }
        }
    }

    /// Estimate daily battery consumption in `mAh/day` using the concrete `BoardProfile`
    /// (`XiaoNrf52840Sx1262`, `XiaoEsp32S3WioSx1262`, `HeltecV3`, `Rak4631WisBlock`,
    /// `LilyGoTBeam`, `LilyGoTEcho`) and tracked `PowerState` / CAD / TX / RX durations.
    pub fn estimate_mah_per_day_for_board(
        &self,
        sim_duration_ms: u64,
        board: BoardTarget,
        continuous_rx: bool,
    ) -> f64 {
        let p = board.profile();
        let dur_s = (sim_duration_ms.max(1) as f64) / 1000.0;
        let scale_to_day = 86_400.0 / dur_s;

        let tx_ma = (p.active_tx_22dbm_tenths_ma as f64) / 10.0;
        let rx_ma = (p.active_rx_tenths_ma as f64) / 10.0;
        let warm_ma = (p.warm_sleep_tenths_ua as f64) / 10_000.0;
        let deep_ma = (p.deep_sleep_tenths_ua as f64) / 10_000.0;

        let tx_h = (self.total_tx_ms as f64 / 3_600_000.0) * scale_to_day;
        let tx_mah = if self.total_tx_ma_ms > 0.0 && board == self.board {
            (self.total_tx_ma_ms / 3_600_000.0) * scale_to_day
        } else {
            tx_h * tx_ma
        };

        if continuous_rx {
            let rx_h = (24.0 - tx_h).max(0.0);
            // Continuous RX includes MCU idle (~1.5 mA on nRF52840, already reflected in ESP32 profiles)
            let cont_rx_ma = if p.active_rx_tenths_ma < 100 {
                rx_ma + 1.5
            } else {
                rx_ma
            };
            tx_mah + rx_h * cont_rx_ma
        } else {
            let rx_h = (self.total_rx_ms as f64 / 3_600_000.0) * scale_to_day;
            let cad_h = ((self.total_cad_wakes as f64 * 1.5) / 3_600_000.0) * scale_to_day;
            let active_wait_ms = self
                .total_active_ms
                .saturating_sub(self.total_tx_ms + self.total_rx_ms);
            let wait_h = (active_wait_ms as f64 / 3_600_000.0) * scale_to_day;
            let warm_h = (self.total_warm_sleep_ms as f64 / 3_600_000.0) * scale_to_day;
            let deep_h = ((self.total_deep_sleep_ms + self.total_power_down_ms) as f64
                / 3_600_000.0)
                * scale_to_day;
            let fallback_sleep_h = if self.total_warm_sleep_ms + self.total_deep_sleep_ms == 0 {
                (24.0 - tx_h - rx_h - cad_h - wait_h).max(0.0)
            } else {
                0.0
            };
            let idle_cpu_ma = if p.active_rx_tenths_ma < 100 {
                1.5
            } else {
                rx_ma * 0.35
            };
            tx_mah
                + rx_h * (rx_ma + 1.5)
                + wait_h * (rx_ma.min(idle_cpu_ma + 4.0))
                + cad_h * 4.6
                + (warm_h + fallback_sleep_h) * warm_ma
                + deep_h * deep_ma
        }
    }

    /// Estimate daily battery consumption in `mAh/day` for this node's configured `BoardTarget`.
    pub fn estimate_mah_per_day(&self, sim_duration_ms: u64, continuous_rx: bool) -> f64 {
        self.estimate_mah_per_day_for_board(sim_duration_ms, self.board, continuous_rx)
    }
}

impl Default for NodeRadioState {
    fn default() -> Self {
        Self::new()
    }
}

/// Evaluate whether `rx_idx` successfully decodes `target` given all concurrent `active`
/// airframes, half-duplex deafness, demod SNR threshold, preamble-aware variable SNR-margin
/// capture, Croce et al. inter-SF rejection, and length-dependent BER/PER (`docs/08` §1.1).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_reception(
    target: &AirTransmission,
    rx_idx: usize,
    rx_tx_busy_until_ms: u64,
    rssi_matrix: &[Vec<f32>],
    snr_matrix: &[Vec<f32>],
    active: &[AirTransmission],
    rx_tuned_phy: PhyPreset,
    base_phy: PhyPreset,
) -> Result<f32, &'static str> {
    // Half-duplex TX/RX deafness: blind while transmitting
    if rx_tx_busy_until_ms > target.start_ms {
        return Err("half_duplex_deaf");
    }
    // Single-radio PHY tuning check: receiver only hears frames matching its active PHY
    if target.phy != rx_tuned_phy {
        return Err("phy_mismatch");
    }

    let rssi_sig = (rssi_matrix[target.src_idx][rx_idx] as f64) + target.tx_power_delta_db;
    // Adjust precomputed `base_phy` SNR for `target.phy`'s actual thermal noise floor bandwidth
    let bw_delta_db = target.phy.noise_floor_dbm(6.0) - base_phy.noise_floor_dbm(6.0);
    let snr_sig =
        (snr_matrix[target.src_idx][rx_idx] as f64) + target.tx_power_delta_db - bw_delta_db;
    let demod_floor = target.phy.demod_snr_db();

    if snr_sig < demod_floor {
        return Err("below_sensitivity");
    }

    let snr_margin = snr_sig - demod_floor;
    let pre_end_ms = target.start_ms as f64 + target.phy.preamble_ms();

    // Check overlapping transmissions on same frequency for collisions / preamble-aware capture
    let target_sf = target.phy.sf_u8().unwrap_or(7);
    let mut preamble_co_sf_mw = 0.0f64;
    let mut payload_co_sf_mw = 0.0f64;
    let mut inter_sf_fail = false;

    for other in active {
        if other.tx_id == target.tx_id || other.src_idx == rx_idx {
            continue;
        }
        if other.freq_hz != target.freq_hz {
            continue;
        }
        if other.start_ms < target.end_ms && other.end_ms > target.start_ms {
            let rssi_int = (rssi_matrix[other.src_idx][rx_idx] as f64) + other.tx_power_delta_db;
            let other_sf = other.phy.sf_u8().unwrap_or(7);
            if other_sf == target_sf {
                let int_mw = 10.0_f64.powf(rssi_int / 10.0);
                // Overlap during 8-symbol preamble requires stricter 6.0 dB capture
                if (other.start_ms as f64) < pre_end_ms
                    && (other.end_ms as f64) > (target.start_ms as f64)
                {
                    preamble_co_sf_mw += int_mw;
                } else {
                    payload_co_sf_mw += int_mw;
                }
            } else {
                let sir = rssi_sig - rssi_int;
                if sir < required_sir_db(target_sf, other_sf) {
                    inter_sf_fail = true;
                }
            }
        }
    }

    if inter_sf_fail {
        return Err("inter_sf_collision");
    }

    // Variable SNR-margin capture after preamble lock: scales from 6.0 dB down to 3.0 dB
    let payload_req_sir = (6.0 - 0.15 * snr_margin.clamp(0.0, 20.0)).max(3.0);
    if preamble_co_sf_mw > 0.0 {
        let total_pre_dbm = 10.0 * (preamble_co_sf_mw + payload_co_sf_mw).log10();
        if (rssi_sig - total_pre_dbm) < 6.0 {
            return Err("co_sf_collision");
        }
    } else if payload_co_sf_mw > 0.0 {
        let total_pay_dbm = 10.0 * payload_co_sf_mw.log10();
        if (rssi_sig - total_pay_dbm) < payload_req_sir {
            return Err("co_sf_collision");
        }
    }

    // Length-dependent BER/PER check deterministically seeded per (tx_id, rx_idx)
    let p_loss = packet_error_probability(target.phy, snr_margin, target.payload_bytes);
    if p_loss > 0.0 && deterministic_per_draw(target.tx_id, rx_idx) < p_loss {
        return Err("marginal_ber_loss");
    }

    Ok(snr_sig as f32)
}

/// Flattened-matrix variant of `evaluate_reception` using `rssi_flat[src * n_nodes + rx]`
/// and `snr_flat[src * n_nodes + rx]` with exact IEEE 754 evaluation-order parity.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_reception_flat(
    target: &AirTransmission,
    rx_idx: usize,
    rx_tx_busy_until_ms: u64,
    n_nodes: usize,
    rssi_flat: &[f32],
    snr_flat: &[f32],
    active: &[AirTransmission],
    rx_tuned_phy: PhyPreset,
    base_phy: PhyPreset,
) -> Result<f32, &'static str> {
    // Half-duplex TX/RX deafness: blind while transmitting
    if rx_tx_busy_until_ms > target.start_ms {
        return Err("half_duplex_deaf");
    }
    // Single-radio PHY tuning check: receiver only hears frames matching its active PHY
    if target.phy != rx_tuned_phy {
        return Err("phy_mismatch");
    }

    let rssi_sig = (rssi_flat[target.src_idx * n_nodes + rx_idx] as f64) + target.tx_power_delta_db;
    // Adjust precomputed `base_phy` SNR for `target.phy`'s actual thermal noise floor bandwidth
    let bw_delta_db = target.phy.noise_floor_dbm(6.0) - base_phy.noise_floor_dbm(6.0);
    let snr_sig = (snr_flat[target.src_idx * n_nodes + rx_idx] as f64) + target.tx_power_delta_db
        - bw_delta_db;
    let demod_floor = target.phy.demod_snr_db();

    if snr_sig < demod_floor {
        return Err("below_sensitivity");
    }

    let snr_margin = snr_sig - demod_floor;
    let pre_end_ms = target.start_ms as f64 + target.phy.preamble_ms();

    // Check overlapping transmissions on same frequency for collisions / preamble-aware capture
    let target_sf = target.phy.sf_u8().unwrap_or(7);
    let mut preamble_co_sf_mw = 0.0f64;
    let mut payload_co_sf_mw = 0.0f64;
    let mut inter_sf_fail = false;

    for other in active {
        if other.tx_id == target.tx_id || other.src_idx == rx_idx {
            continue;
        }
        if other.freq_hz != target.freq_hz {
            continue;
        }
        if other.start_ms < target.end_ms && other.end_ms > target.start_ms {
            let rssi_int =
                (rssi_flat[other.src_idx * n_nodes + rx_idx] as f64) + other.tx_power_delta_db;
            let other_sf = other.phy.sf_u8().unwrap_or(7);
            if other_sf == target_sf {
                let int_mw = 10.0_f64.powf(rssi_int / 10.0);
                // Overlap during 8-symbol preamble requires stricter 6.0 dB capture
                if (other.start_ms as f64) < pre_end_ms
                    && (other.end_ms as f64) > (target.start_ms as f64)
                {
                    preamble_co_sf_mw += int_mw;
                } else {
                    payload_co_sf_mw += int_mw;
                }
            } else {
                let sir = rssi_sig - rssi_int;
                if sir < required_sir_db(target_sf, other_sf) {
                    inter_sf_fail = true;
                }
            }
        }
    }

    if inter_sf_fail {
        return Err("inter_sf_collision");
    }

    // Variable SNR-margin capture after preamble lock: scales from 6.0 dB down to 3.0 dB
    let payload_req_sir = (6.0 - 0.15 * snr_margin.clamp(0.0, 20.0)).max(3.0);
    if preamble_co_sf_mw > 0.0 {
        let total_pre_dbm = 10.0 * (preamble_co_sf_mw + payload_co_sf_mw).log10();
        if (rssi_sig - total_pre_dbm) < 6.0 {
            return Err("co_sf_collision");
        }
    } else if payload_co_sf_mw > 0.0 {
        let total_pay_dbm = 10.0 * payload_co_sf_mw.log10();
        if (rssi_sig - total_pay_dbm) < payload_req_sir {
            return Err("co_sf_collision");
        }
    }

    // Length-dependent BER/PER check deterministically seeded per (tx_id, rx_idx)
    let p_loss = packet_error_probability(target.phy, snr_margin, target.payload_bytes);
    if p_loss > 0.0 && deterministic_per_draw(target.tx_id, rx_idx) < p_loss {
        return Err("marginal_ber_loss");
    }

    Ok(snr_sig as f32)
}

/// Variant of `evaluate_reception_flat` using precomputed linear interference power (`rssi_mw_flat`)
/// so the hot collision loop avoids per-interferer `10.0_f64.powf(...)` calls.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_reception_flat_mw(
    target: &AirTransmission,
    rx_idx: usize,
    rx_tx_busy_until_ms: u64,
    n_nodes: usize,
    rssi_flat: &[f32],
    rssi_mw_flat: &[f64],
    snr_flat: &[f32],
    active: &[AirTransmission],
    rx_tuned_phy: PhyPreset,
    base_phy: PhyPreset,
) -> Result<f32, &'static str> {
    if rx_tx_busy_until_ms > target.start_ms {
        return Err("half_duplex_deaf");
    }
    if target.phy != rx_tuned_phy {
        return Err("phy_mismatch");
    }

    let rssi_sig = (rssi_flat[target.src_idx * n_nodes + rx_idx] as f64) + target.tx_power_delta_db;
    let bw_delta_db = target.phy.noise_floor_dbm(6.0) - base_phy.noise_floor_dbm(6.0);
    let snr_sig = (snr_flat[target.src_idx * n_nodes + rx_idx] as f64) + target.tx_power_delta_db
        - bw_delta_db;
    let demod_floor = target.phy.demod_snr_db();

    if snr_sig < demod_floor {
        return Err("below_sensitivity");
    }

    let snr_margin = snr_sig - demod_floor;
    let pre_end_ms = target.start_ms as f64 + target.phy.preamble_ms();

    let target_sf = target.phy.sf_u8().unwrap_or(7);
    let mut preamble_co_sf_mw = 0.0f64;
    let mut payload_co_sf_mw = 0.0f64;
    let mut inter_sf_fail = false;

    for other in active {
        if other.tx_id == target.tx_id || other.src_idx == rx_idx {
            continue;
        }
        if other.freq_hz != target.freq_hz {
            continue;
        }
        if other.start_ms < target.end_ms && other.end_ms > target.start_ms {
            let other_sf = other.phy.sf_u8().unwrap_or(7);
            let idx = other.src_idx * n_nodes + rx_idx;
            if other_sf == target_sf {
                let int_mw = if other.tx_power_delta_db == 0.0 {
                    rssi_mw_flat[idx]
                } else {
                    rssi_mw_flat[idx] * 10.0_f64.powf(other.tx_power_delta_db / 10.0)
                };
                if (other.start_ms as f64) < pre_end_ms
                    && (other.end_ms as f64) > (target.start_ms as f64)
                {
                    preamble_co_sf_mw += int_mw;
                } else {
                    payload_co_sf_mw += int_mw;
                }
            } else {
                let rssi_int = (rssi_flat[idx] as f64) + other.tx_power_delta_db;
                let sir = rssi_sig - rssi_int;
                if sir < required_sir_db(target_sf, other_sf) {
                    inter_sf_fail = true;
                }
            }
        }
    }

    if inter_sf_fail {
        return Err("inter_sf_collision");
    }

    let payload_req_sir = (6.0 - 0.15 * snr_margin.clamp(0.0, 20.0)).max(3.0);
    if preamble_co_sf_mw > 0.0 {
        let total_pre_dbm = 10.0 * (preamble_co_sf_mw + payload_co_sf_mw).log10();
        if (rssi_sig - total_pre_dbm) < 6.0 {
            return Err("co_sf_collision");
        }
    } else if payload_co_sf_mw > 0.0 {
        let total_pay_dbm = 10.0 * payload_co_sf_mw.log10();
        if (rssi_sig - total_pay_dbm) < payload_req_sir {
            return Err("co_sf_collision");
        }
    }

    let p_loss = packet_error_probability(target.phy, snr_margin, target.payload_bytes);
    if p_loss > 0.0 && deterministic_per_draw(target.tx_id, rx_idx) < p_loss {
        return Err("marginal_ber_loss");
    }

    Ok(snr_sig as f32)
}

#[allow(dead_code)]
fn _keep_imports_used() -> (SpreadingFactor, BandwidthKhz) {
    (SpreadingFactor::Sf7, BandwidthKhz::Bw250)
}
