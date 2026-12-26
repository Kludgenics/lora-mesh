//! Exact integer/fixed-point Semtech SX1262 CSS and FSK Time-on-Air calculations.
//! Zero floating-point operations; matches Note 08 ToA table to the microsecond.
//!
//! Spec: `docs/08-rf-physics-and-regulations.md` §1.2, `docs/11-extensions-phy-tdma.md`
//! Formal: `formal/alloy/lora_regulatory_policy.als`, `kani_proofs.rs` (`proof_check_tx_legal_eu868_all_subbands_and_us915_dwell`)

/// Supported LoRa Spreading Factors (SF7..=SF12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SpreadingFactor {
    Sf7 = 7,
    Sf8 = 8,
    Sf9 = 9,
    Sf10 = 10,
    Sf11 = 11,
    Sf12 = 12,
}

impl SpreadingFactor {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            7 => Some(Self::Sf7),
            8 => Some(Self::Sf8),
            9 => Some(Self::Sf9),
            10 => Some(Self::Sf10),
            11 => Some(Self::Sf11),
            12 => Some(Self::Sf12),
            _ => None,
        }
    }

    /// Semtech SX1262 demodulation SNR threshold in tenths of dB (e.g., -75 = -7.5 dB).
    pub const fn demod_snr_tenths_db(self) -> i16 {
        match self {
            Self::Sf7 => -75,
            Self::Sf8 => -100,
            Self::Sf9 => -125,
            Self::Sf10 => -150,
            Self::Sf11 => -175,
            Self::Sf12 => -200,
        }
    }
}

/// Supported LoRa channel bandwidths in kHz.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum BandwidthKhz {
    /// 62.5 kHz narrowband LoRa (used by US915/CA MeshCore preset; `as_hz()` = 62,500 Hz, `as_khz()` = 63 ceil).
    Bw62_5 = 63,
    Bw125 = 125,
    Bw250 = 250,
    Bw500 = 500,
}

impl BandwidthKhz {
    pub const fn as_khz(self) -> u16 {
        self as u16
    }

    pub const fn as_hz(self) -> u32 {
        match self {
            Self::Bw62_5 => 62_500,
            Self::Bw125 => 125_000,
            Self::Bw250 => 250_000,
            Self::Bw500 => 500_000,
        }
    }
}

/// Physical modulation profile (LoRa CSS or local high-speed GFSK).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhyModulation {
    Lora {
        sf: SpreadingFactor,
        bw: BandwidthKhz,
        /// Coding rate denominator offset: 1 => 4/5 (default), 2 => 4/6, 3 => 4/7, 4 => 4/8.
        cr_reg: u8,
        /// Preamble symbol count (default 8).
        preamble_syms: u16,
    },
    /// Local FSK link (Extension 1: 50 kbps or 300 kbps, 8 B framing overhead).
    Fsk { bitrate_bps: u32 },
}

impl PhyModulation {
    pub const SHORT_TURBO: Self = Self::Lora {
        sf: SpreadingFactor::Sf7,
        bw: BandwidthKhz::Bw500,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const SHORT_FAST: Self = Self::Lora {
        sf: SpreadingFactor::Sf7,
        bw: BandwidthKhz::Bw250,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const EU_DEF_FAST: Self = Self::Lora {
        sf: SpreadingFactor::Sf7,
        bw: BandwidthKhz::Bw125,
        cr_reg: 1,
        preamble_syms: 8,
    };

    /// MeshCore USA/Canada preset: SF7 / 62.5 kHz.
    pub const MESHCORE_US: Self = Self::Lora {
        sf: SpreadingFactor::Sf7,
        bw: BandwidthKhz::Bw62_5,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const SF8_250: Self = Self::Lora {
        sf: SpreadingFactor::Sf8,
        bw: BandwidthKhz::Bw250,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const SF8_125: Self = Self::Lora {
        sf: SpreadingFactor::Sf8,
        bw: BandwidthKhz::Bw125,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const SF9_125: Self = Self::Lora {
        sf: SpreadingFactor::Sf9,
        bw: BandwidthKhz::Bw125,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const MEDIUM_FAST: Self = Self::Lora {
        sf: SpreadingFactor::Sf9,
        bw: BandwidthKhz::Bw250,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const LONG_FAST: Self = Self::Lora {
        sf: SpreadingFactor::Sf11,
        bw: BandwidthKhz::Bw250,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const SF11_125: Self = Self::Lora {
        sf: SpreadingFactor::Sf11,
        bw: BandwidthKhz::Bw125,
        cr_reg: 1,
        preamble_syms: 8,
    };

    pub const FSK_50K: Self = Self::Fsk {
        bitrate_bps: 50_000,
    };

    pub const FSK_300K: Self = Self::Fsk {
        bitrate_bps: 300_000,
    };

    pub const fn bw_khz(self) -> u16 {
        match self {
            Self::Lora { bw, .. } => bw.as_khz(),
            Self::Fsk { bitrate_bps } => {
                if bitrate_bps <= 50_000 {
                    100
                } else {
                    500
                }
            }
        }
    }
}

/// Exact Semtech SX1262 LoRa CSS Time-on-Air in microseconds.
/// Uses explicit header (IH=0), CRC enabled (CRC=1), LDRO DE=1 iff T_sym >= 16.38 ms.
pub const fn lora_toa_us(
    sf: SpreadingFactor,
    bw: BandwidthKhz,
    payload_bytes: usize,
    cr_reg: u8,
    preamble_syms: u16,
) -> u64 {
    let sf_u64 = sf.as_u8() as u64;
    let bw_hz = bw.as_hz() as u64;
    // T_sym_us = (2^SF * 1_000_000) / BW_Hz. Always exact integer >= 256 us and divisible by 4.
    let t_sym_us = (1_000_000u64 << sf_u64) / bw_hz;
    let de: u64 = if t_sym_us >= 16_380 { 1 } else { 0 };
    let cr = if cr_reg >= 1 && cr_reg <= 4 {
        cr_reg as u64
    } else {
        1
    };

    // Numerator: 8*PL - 4*SF + 28 + 16*CRC(=1) - 20*IH(=0) = 8*PL - 4*SF + 44
    let pl_bits = (payload_bytes as i64).saturating_mul(8);
    let sf_i64 = sf_u64 as i64;
    let num = pl_bits - 4 * sf_i64 + 44;
    let den = 4 * (sf_i64 - 2 * (de as i64));

    let blocks: u64 = if num <= 0 || den <= 0 {
        0
    } else {
        ((num + den - 1) / den) as u64
    };
    let n_payload_syms = 8 + blocks.saturating_mul(cr + 4);

    // Preamble = (N_pre + 4.25) symbols = (4 * N_pre + 17) quarter-symbols
    let pre_quarter_syms = 4u64.saturating_mul(preamble_syms as u64) + 17;
    let t_preamble_us = (pre_quarter_syms.saturating_mul(t_sym_us)) / 4;
    let t_payload_us = n_payload_syms.saturating_mul(t_sym_us);
    t_preamble_us.saturating_add(t_payload_us)
}

/// Exact FSK Time-on-Air in microseconds (8 B framing overhead: 4B preamble + 2B sync + 2B CRC).
pub const fn fsk_toa_us(bitrate_bps: u32, payload_bytes: usize) -> u64 {
    if bitrate_bps == 0 {
        return 0;
    }
    let total_bits = ((payload_bytes.saturating_add(8)) as u64).saturating_mul(8);
    total_bits
        .saturating_mul(1_000_000)
        .div_ceil(bitrate_bps as u64)
}

/// Compute Time-on-Air in microseconds for any supported PHY modulation.
pub const fn phy_toa_us(phy: PhyModulation, payload_bytes: usize) -> u64 {
    match phy {
        PhyModulation::Lora {
            sf,
            bw,
            cr_reg,
            preamble_syms,
        } => lora_toa_us(sf, bw, payload_bytes, cr_reg, preamble_syms),
        PhyModulation::Fsk { bitrate_bps } => fsk_toa_us(bitrate_bps, payload_bytes),
    }
}

/// Compute Time-on-Air rounded up to whole milliseconds (conservative for compliance checks).
pub const fn phy_toa_ms_ceil(phy: PhyModulation, payload_bytes: usize) -> u32 {
    let us = phy_toa_us(phy, payload_bytes);
    let ms = us.div_ceil(1_000);
    if ms > u32::MAX as u64 {
        u32::MAX
    } else {
        ms as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toa_matches_note_08_table() {
        // ShortTurbo SF7/500: 16B=12.86ms, 24B=15.42ms, 32B=17.98ms, 237B=93.50ms
        assert_eq!(phy_toa_us(PhyModulation::SHORT_TURBO, 16), 12_864);
        assert_eq!(phy_toa_us(PhyModulation::SHORT_TURBO, 24), 15_424);
        assert_eq!(phy_toa_us(PhyModulation::SHORT_TURBO, 32), 17_984);
        assert_eq!(phy_toa_us(PhyModulation::SHORT_TURBO, 237), 93_504);

        // ShortFast SF7/250: 16B=25.73ms, 24B=30.85ms, 32B=35.97ms, 237B=187.01ms
        assert_eq!(phy_toa_us(PhyModulation::SHORT_FAST, 16), 25_728);
        assert_eq!(phy_toa_us(PhyModulation::SHORT_FAST, 24), 30_848);
        assert_eq!(phy_toa_us(PhyModulation::SHORT_FAST, 32), 35_968);
        assert_eq!(phy_toa_us(PhyModulation::SHORT_FAST, 237), 187_008);

        // EU Default SF7/125: 24B=61.70ms, 237B=374.02ms
        assert_eq!(phy_toa_us(PhyModulation::EU_DEF_FAST, 24), 61_696);
        assert_eq!(phy_toa_us(PhyModulation::EU_DEF_FAST, 237), 374_016);

        // SF8/250: 24B=56.58ms, 237B=327.94ms
        assert_eq!(phy_toa_us(PhyModulation::SF8_250, 24), 56_576);
        assert_eq!(phy_toa_us(PhyModulation::SF8_250, 237), 327_936);

        // LongFast SF11/250: 24B=370.69ms, 32B=411.65ms, 237B=1968.13ms
        assert_eq!(phy_toa_us(PhyModulation::LONG_FAST, 24), 370_688);
        assert_eq!(phy_toa_us(PhyModulation::LONG_FAST, 32), 411_648);
        assert_eq!(phy_toa_us(PhyModulation::LONG_FAST, 237), 1_968_128);

        // SF11/125 (DE=1): 24B=823.30ms, 237B=4673.54ms
        assert_eq!(phy_toa_us(PhyModulation::SF11_125, 24), 823_296);
        assert_eq!(phy_toa_us(PhyModulation::SF11_125, 237), 4_673_536);

        // FSK 50k / 300k: 237B = 39.20ms / 6.53ms
        assert_eq!(phy_toa_us(PhyModulation::FSK_50K, 237), 39_200);
        assert_eq!(phy_toa_us(PhyModulation::FSK_300K, 237), 6_534);
    }

    #[test]
    fn meshcore_us_62k5_toa_and_dwell() {
        // SF7/62.5 kHz (MeshCore US): T_sym = 2.048 ms.
        assert_eq!(phy_toa_us(PhyModulation::MESHCORE_US, 24), 123_392);
        assert_eq!(phy_toa_us(PhyModulation::MESHCORE_US, 32), 143_872);
        assert_eq!(phy_toa_us(PhyModulation::MESHCORE_US, 237), 748_032);
        // Full-size frame exceeds the 400 ms US915 FHSS dwell ceiling.
        assert!(phy_toa_us(PhyModulation::MESHCORE_US, 237) > 400_000);
        assert_eq!(BandwidthKhz::Bw62_5.as_hz(), 62_500);
    }
}
