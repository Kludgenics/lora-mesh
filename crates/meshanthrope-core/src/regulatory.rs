//! Fail-closed `EU868` (`ETSI EN 300 220` / `ERC/REC 70-03` `h1.3`–`h1.7`),
//! `US915` (`FCC 47 CFR §15.247` `400 ms` dwell / `500 kHz` DTS), and Extension 1
//! (`FSK 50/300` & `2.4 GHz LR1121`) regulatory compliance gate.
//!
//! Spec: `docs/08-rf-physics-and-regulations.md` §1.3, `docs/11-extensions-phy-tdma.md` §1.1
//! Formal: `formal/alloy/lora_regulatory_policy.als` (`Eu868H17RejectsShortTurbo`,
//!         `Us915RejectsSingleChLongFast`, `Eu868TightSubBandsRejectSf11_125`, `Fsk300kRejectedInEuH17`),
//!         `formal/quint/lora_reconcile.qnt` (`inv_regulatory_airtime_safe`, `inv_beacon_airtime_under_half_pct`),
//!         `kani_proofs.rs` (`proof_regulatory_rf_policy_bounds`, `proof_check_tx_legal_fail_closed_and_bounds`,
//!                           `proof_check_tx_legal_eu868_all_subbands_and_us915_dwell`)

pub const MAX_US_FHSS_DWELL_MS: u32 = 400;
pub const MAX_US_FHSS_DWELL_US: u64 = 400_000;
pub const US_FHSS_NUM_CHANNELS: u16 = 50;
pub const US_FHSS_25CH_MIN: u16 = 25;
pub const MAX_BEACON_AIRTIME_PERMILLE: u32 = 5; // < 0.5%
pub const MAX_PHY_LEASE_TTL_MS: u16 = 4_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EuSubBand {
    H1_3,
    H1_4,
    H1_5,
    H1_6,
    H1_7,
}

impl EuSubBand {
    /// Map index `3..=7` to EU868 sub-band (fails closed on unknown indices).
    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            3 => Some(Self::H1_3),
            4 => Some(Self::H1_4),
            5 => Some(Self::H1_5),
            6 => Some(Self::H1_6),
            7 => Some(Self::H1_7),
            _ => None,
        }
    }

    pub const fn max_hourly_airtime_us(self) -> u64 {
        match self {
            Self::H1_3 | Self::H1_6 => 3_600_000,  // 0.1% of 1 hr
            Self::H1_4 | Self::H1_5 => 36_000_000, // 1.0% of 1 hr
            Self::H1_7 => 360_000_000,             // 10.0% of 1 hr
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsMode {
    Fhss50Ch,
    Fhss25Ch,
    Dts500k,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegProfile {
    Eu868(EuSubBand),
    Us915(UsMode),
    /// 2.4 GHz ISM (`LR1121` Extension 1 bypass, `EN 300 328` / `FCC §15.247` DTS, `+20 dBm` EIRP)
    Ism2G4,
    /// Explicitly fails closed.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RfTxRequest {
    pub profile: RegProfile,
    pub freq_hz: u32,
    pub bw_khz: u16,
    pub toa_ms: u32,
    /// Conducted TX power at transceiver pin (dBm).
    pub tx_power_dbm: i8,
    /// Antenna gain relative to half-wave dipole (dBd; dBi = dBd + 2.15).
    pub antenna_gain_dbd: i8,
    pub hop_channels: u8,
}

/// Static statutory validation for EU868, US915, and 2.4 GHz ISM RF parameters.
/// Fails closed on Unknown region, out-of-band freq, excessive ERP/EIRP, or `> 400 ms` FHSS dwell.
pub fn validate_rf_compliance(req: &RfTxRequest) -> bool {
    if req.tx_power_dbm < 0 || req.bw_khz == 0 || req.toa_ms == 0 {
        return false;
    }
    match req.profile {
        RegProfile::Unknown => false,
        RegProfile::Eu868(sb) => {
            let (fmin, fmax, max_bw, max_erp, max_single_ms): (u32, u32, u16, i16, u32) = match sb {
                EuSubBand::H1_3 => (863_000_000, 865_000_000, 500, 14, 3_600),
                EuSubBand::H1_4 => (865_000_000, 868_000_000, 500, 14, 36_000),
                EuSubBand::H1_5 => (868_000_000, 868_600_000, 500, 14, 36_000),
                EuSubBand::H1_6 => (868_700_000, 869_200_000, 500, 14, 3_600),
                EuSubBand::H1_7 => (869_400_000, 869_650_000, 250, 27, 360_000),
            };
            let half_bw_hz = (req.bw_khz as u32).saturating_mul(500);
            let erp_dbm = (req.tx_power_dbm as i16).saturating_add(req.antenna_gain_dbd as i16);
            req.bw_khz <= max_bw
                && req.freq_hz >= fmin.saturating_add(half_bw_hz)
                && req.freq_hz <= fmax.saturating_sub(half_bw_hz)
                && erp_dbm >= 0
                && erp_dbm <= max_erp
                && req.toa_ms <= max_single_ms
        }
        RegProfile::Us915(mode) => {
            let half_bw_hz = (req.bw_khz as u32).saturating_mul(500);
            if req.freq_hz < 902_000_000u32.saturating_add(half_bw_hz)
                || req.freq_hz > 928_000_000u32.saturating_sub(half_bw_hz)
            {
                return false;
            }
            // FCC §15.247(b)(4) EIRP limit (+36 dBm; EIRP_x100 = (conducted + dBd)*100 + 215)
            let eirp_x100 = ((req.tx_power_dbm as i32) + (req.antenna_gain_dbd as i32)) * 100 + 215;
            if eirp_x100 > 3_600 {
                return false;
            }
            match mode {
                UsMode::Fhss50Ch => {
                    req.bw_khz < 250
                        && req.hop_channels >= 50
                        && req.toa_ms <= MAX_US_FHSS_DWELL_MS
                        && req.tx_power_dbm <= 30
                }
                UsMode::Fhss25Ch => {
                    req.bw_khz >= 250
                        && req.bw_khz <= 500
                        && req.hop_channels >= 25
                        && req.toa_ms <= MAX_US_FHSS_DWELL_MS
                        && req.tx_power_dbm <= 24
                }
                UsMode::Dts500k => req.bw_khz >= 500 && req.tx_power_dbm <= 30,
            }
        }
        RegProfile::Ism2G4 => {
            let half_bw_hz = (req.bw_khz as u32).saturating_mul(500);
            let eirp_x100 = ((req.tx_power_dbm as i32) + (req.antenna_gain_dbd as i32)) * 100 + 215;
            req.bw_khz >= 200
                && req.freq_hz >= 2_400_000_000u32.saturating_add(half_bw_hz)
                && req.freq_hz <= 2_483_500_000u32.saturating_sub(half_bw_hz)
                && eirp_x100 <= 2_000
        }
    }
}

/// Simulator & firmware regulatory regime (mirrors Note 13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimRegime {
    Eu868,
    Us915,
    Unknown,
}

/// Sliding-window airtime token bucket in microseconds (integer exactness).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirtimeTokenBucket {
    pub window_ms: u64,
    pub max_airtime_us: u64,
    pub used_airtime_us: u64,
}

impl AirtimeTokenBucket {
    pub const fn new(window_ms: u64, max_airtime_us: u64) -> Self {
        Self {
            window_ms,
            max_airtime_us,
            used_airtime_us: 0,
        }
    }

    pub const fn remaining_pct(&self) -> u8 {
        if self.max_airtime_us == 0 {
            return 0;
        }
        let rem = self.max_airtime_us.saturating_sub(self.used_airtime_us);
        let pct = (rem.saturating_mul(100)) / self.max_airtime_us;
        if pct > 100 {
            100
        } else {
            pct as u8
        }
    }

    /// Leak elapsed airtime proportionally to time passed in the sliding window.
    pub fn advance_time_ms(&mut self, elapsed_ms: u64) {
        if self.window_ms == 0 || self.used_airtime_us == 0 {
            return;
        }
        if elapsed_ms >= self.window_ms {
            self.used_airtime_us = 0;
        } else {
            let decay = ((self.max_airtime_us as u128 * elapsed_ms as u128)
                / (self.window_ms as u128)) as u64;
            self.used_airtime_us = self.used_airtime_us.saturating_sub(decay);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxLegalError {
    UnknownRegion,
    InvalidBandwidthOrToa,
    OutOfBandFrequency,
    EuH17BwGt250Khz,
    EuH17ErpGt27Dbm,
    EuErpGt14Dbm,
    InvalidEuSubband,
    EuDutyCycleExceeded,
    Us915EirpGt36Dbm,
    Us915DtsConductedGt30Dbm,
    Us915Fhss50ConductedGt30Dbm,
    Us915Fhss25ConductedGt24Dbm,
    Us915FhssInsufficientChannels,
    InvalidUsChannel,
    Us915FhssDwellGt400Ms,
    P2ShedUtilOrBucketThreshold,
}

/// Fail-closed dynamic TX legal gate shared directly between firmware and `mesh-sim` (Note 13).
/// All power/gain figures use centibels (`0.01 dB`), e.g., `2200 = +22.0 dBm`, `215 = +2.15 dBi`.
#[allow(clippy::too_many_arguments)]
pub fn check_tx_legal(
    regime: SimRegime,
    freq_hz: u32,
    subband_or_ch: usize,
    num_fhss_channels: u16,
    bw_khz: u16,
    toa_us: u64,
    tx_power_cb: i32,
    antenna_gain_cb: i32,
    channel_util_pct: u8,
    is_p2_traffic: bool,
    eu_buckets: &mut [AirtimeTokenBucket],
    us_dwell_buckets: &mut [AirtimeTokenBucket],
) -> Result<(), TxLegalError> {
    if bw_khz == 0 || toa_us == 0 || tx_power_cb < 0 {
        return Err(TxLegalError::InvalidBandwidthOrToa);
    }
    let eirp_cb = tx_power_cb.saturating_add(antenna_gain_cb);
    let half_bw_hz = (bw_khz as u32).saturating_mul(500);

    let active_bucket: Option<&mut AirtimeTokenBucket> = match regime {
        SimRegime::Unknown => return Err(TxLegalError::UnknownRegion),
        SimRegime::Eu868 => {
            let sb = EuSubBand::from_index(subband_or_ch).ok_or(TxLegalError::InvalidEuSubband)?;
            let (fmin, fmax): (u32, u32) = match sb {
                EuSubBand::H1_3 => (863_000_000, 865_000_000),
                EuSubBand::H1_4 => (865_000_000, 868_000_000),
                EuSubBand::H1_5 => (868_000_000, 868_600_000),
                EuSubBand::H1_6 => (868_700_000, 869_200_000),
                EuSubBand::H1_7 => (869_400_000, 869_650_000),
            };
            if freq_hz < fmin.saturating_add(half_bw_hz)
                || freq_hz > fmax.saturating_sub(half_bw_hz)
            {
                return Err(TxLegalError::OutOfBandFrequency);
            }
            let erp_cb = eirp_cb.saturating_sub(215);
            if matches!(sb, EuSubBand::H1_7) && bw_khz > 250 {
                return Err(TxLegalError::EuH17BwGt250Khz);
            }
            if matches!(sb, EuSubBand::H1_7) && erp_cb > 2_700 {
                return Err(TxLegalError::EuH17ErpGt27Dbm);
            }
            if !matches!(sb, EuSubBand::H1_7) && erp_cb > 1_400 {
                return Err(TxLegalError::EuErpGt14Dbm);
            }
            let b = eu_buckets
                .get_mut(subband_or_ch)
                .ok_or(TxLegalError::InvalidEuSubband)?;
            if b.used_airtime_us.saturating_add(toa_us) > b.max_airtime_us {
                return Err(TxLegalError::EuDutyCycleExceeded);
            }
            Some(b)
        }
        SimRegime::Us915 => {
            if freq_hz < 902_000_000u32.saturating_add(half_bw_hz)
                || freq_hz > 928_000_000u32.saturating_sub(half_bw_hz)
            {
                return Err(TxLegalError::OutOfBandFrequency);
            }
            if eirp_cb > 3_600 {
                return Err(TxLegalError::Us915EirpGt36Dbm);
            }
            if bw_khz >= 500 {
                if tx_power_cb > 3_000 {
                    return Err(TxLegalError::Us915DtsConductedGt30Dbm);
                }
                None
            } else {
                if num_fhss_channels >= US_FHSS_NUM_CHANNELS && bw_khz < 250 {
                    if tx_power_cb > 3_000 {
                        return Err(TxLegalError::Us915Fhss50ConductedGt30Dbm);
                    }
                } else if num_fhss_channels >= US_FHSS_25CH_MIN && bw_khz <= 500 {
                    if tx_power_cb > 2_400 {
                        return Err(TxLegalError::Us915Fhss25ConductedGt24Dbm);
                    }
                } else {
                    return Err(TxLegalError::Us915FhssInsufficientChannels);
                }
                let b = us_dwell_buckets
                    .get_mut(subband_or_ch)
                    .ok_or(TxLegalError::InvalidUsChannel)?;
                if b.used_airtime_us.saturating_add(toa_us) > MAX_US_FHSS_DWELL_US {
                    return Err(TxLegalError::Us915FhssDwellGt400Ms);
                }
                Some(b)
            }
        }
    };

    let bucket_low = match &active_bucket {
        Some(b) => b.remaining_pct() < 30,
        None => false,
    };
    if is_p2_traffic && (channel_util_pct >= 40 || bucket_low) {
        return Err(TxLegalError::P2ShedUtilOrBucketThreshold);
    }

    if let Some(b) = active_bucket {
        b.used_airtime_us = b.used_airtime_us.saturating_add(toa_us);
    }
    Ok(())
}

/// Extension 1 (`ext1`) Pairwise PHY Lease descriptor (`41 B` frame payload = `21 B` hdr + `20 B` body).
#[cfg(feature = "ext1")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhyLeaseState {
    pub lease_id: u32,
    pub target_freq_hz: u32,
    pub phy_mod: u8,
    pub bw_khz: u16,
    pub tx_pwr_dbm: i8,
    pub lease_ttl_ms: u16,
    pub fallback_freq_hz: u32,
    pub active: bool,
}

#[cfg(feature = "ext1")]
impl PhyLeaseState {
    pub const INACTIVE: Self = Self {
        lease_id: 0,
        target_freq_hz: 0,
        phy_mod: 0,
        bw_khz: 0,
        tx_pwr_dbm: 0,
        lease_ttl_ms: 0,
        fallback_freq_hz: 0,
        active: false,
    };
}

/// Validate an Extension 1 `PhyLease` proposal against `MAX_PHY_LEASE_TTL_MS <= 4,000` and `validate_rf_compliance`.
#[cfg(feature = "ext1")]
pub fn validate_ext1_phy_lease(req: &RfTxRequest, lease_ttl_ms: u16) -> bool {
    lease_ttl_ms > 0 && lease_ttl_ms <= MAX_PHY_LEASE_TTL_MS && validate_rf_compliance(req)
}

/// Construct default EU868 buckets indexed by sub-band `0..8` (`3=h1.3` .. `7=h1.7`).
pub const fn default_eu868_buckets() -> [AirtimeTokenBucket; 8] {
    [
        AirtimeTokenBucket::new(3_600_000, 0),
        AirtimeTokenBucket::new(3_600_000, 0),
        AirtimeTokenBucket::new(3_600_000, 0),
        AirtimeTokenBucket::new(3_600_000, 3_600_000), // h1.3: 0.1%
        AirtimeTokenBucket::new(3_600_000, 36_000_000), // h1.4: 1.0%
        AirtimeTokenBucket::new(3_600_000, 36_000_000), // h1.5: 1.0%
        AirtimeTokenBucket::new(3_600_000, 3_600_000), // h1.6: 0.1%
        AirtimeTokenBucket::new(3_600_000, 360_000_000), // h1.7: 10.0%
    ]
}

/// Construct default US915 FHSS per-channel dwell buckets (50 channels, 400 ms / 20 s).
pub const fn default_us915_dwell_buckets() -> [AirtimeTokenBucket; 50] {
    [AirtimeTokenBucket::new(20_000, MAX_US_FHSS_DWELL_US); 50]
}
