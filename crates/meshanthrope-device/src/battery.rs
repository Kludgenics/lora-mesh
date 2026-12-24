//! Idle-OCV battery sampling policy and NOR flash voltage safety checks (`#![no_std]`, integer-only).
//!
//! Resists LoRa TX voltage droop via a post-TX holdoff, minimum sampling interval,
//! median-of-3 spike filter, and integer exponential moving average (`1 / 2^ema_alpha_shift`).

/// Supported primary and rechargeable cell chemistries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BatteryChemistry {
    LiIon = 0,
    LiFePO4 = 1,
    LiMnO2 = 2,
    Alkaline = 3,
}

impl BatteryChemistry {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::LiIon),
            1 => Some(Self::LiFePO4),
            2 => Some(Self::LiMnO2),
            3 => Some(Self::Alkaline),
            _ => None,
        }
    }

    /// Minimum open-circuit voltage (mV) required before NOR flash erase/program operations.
    pub const fn min_flash_write_mv(self) -> u16 {
        match self {
            Self::LiIon => 3_300,
            Self::LiFePO4 => 2_900,
            Self::LiMnO2 => 2_600,
            Self::Alkaline => 2_400,
        }
    }
}

/// Returns `true` when battery voltage is safe for NOR flash erase/program cycles.
pub const fn is_battery_safe_for_flash_write(chemistry: BatteryChemistry, mv: u16) -> bool {
    mv >= chemistry.min_flash_write_mv()
}

/// Idle-OCV battery sampling policy resisting LoRa TX voltage droop.
///
/// Enforces a post-TX holdoff before sampling, a minimum sampling interval, a median-of-3
/// spike filter, and integer exponential moving average (`1 / 2^ema_alpha_shift`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatterySamplerPolicy {
    post_tx_holdoff_ms: u64,
    min_interval_ms: u64,
    ema_alpha_shift: u8,
    last_tx_end_ms: u64,
    has_tx: bool,
    last_sample_ms: Option<u64>,
    recent_mv: [u16; 3],
    sample_count: u8,
    ema_mv: Option<u16>,
}

impl BatterySamplerPolicy {
    /// Creates a new policy; clamps `ema_alpha_shift` into `1..=4`.
    pub const fn new(post_tx_holdoff_ms: u64, min_interval_ms: u64, ema_alpha_shift: u8) -> Self {
        let shift = if ema_alpha_shift < 1 {
            1
        } else if ema_alpha_shift > 4 {
            4
        } else {
            ema_alpha_shift
        };
        Self {
            post_tx_holdoff_ms,
            min_interval_ms,
            ema_alpha_shift: shift,
            last_tx_end_ms: 0,
            has_tx: false,
            last_sample_ms: None,
            recent_mv: [0; 3],
            sample_count: 0,
            ema_mv: None,
        }
    }

    pub const fn post_tx_holdoff_ms(&self) -> u64 {
        self.post_tx_holdoff_ms
    }

    pub const fn min_interval_ms(&self) -> u64 {
        self.min_interval_ms
    }

    pub const fn ema_alpha_shift(&self) -> u8 {
        self.ema_alpha_shift
    }

    pub fn note_tx_end(&mut self, now_ms: u64) {
        self.last_tx_end_ms = now_ms;
        self.has_tx = true;
    }

    pub const fn can_sample(&self, now_ms: u64) -> bool {
        if self.has_tx && now_ms < self.last_tx_end_ms.saturating_add(self.post_tx_holdoff_ms) {
            return false;
        }
        match self.last_sample_ms {
            Some(prev) => now_ms >= prev.saturating_add(self.min_interval_ms),
            None => true,
        }
    }

    pub const fn ema_mv(&self) -> Option<u16> {
        self.ema_mv
    }

    /// Accepts a raw ADC reading (mV) only if holdoff & interval gates permit.
    /// Returns the updated filtered reading (mV), or `None` when suppressed.
    pub fn record_sample(&mut self, now_ms: u64, raw_mv: u16) -> Option<u16> {
        if !self.can_sample(now_ms) {
            return None;
        }
        self.last_sample_ms = Some(now_ms);
        let idx = (self.sample_count % 3) as usize;
        self.recent_mv[idx] = raw_mv;
        if self.sample_count < 3 {
            self.sample_count += 1;
        }

        let med = if self.sample_count < 3 {
            raw_mv
        } else {
            median3(self.recent_mv[0], self.recent_mv[1], self.recent_mv[2])
        };

        let next_ema = match self.ema_mv {
            None => med as u32,
            Some(prev) => {
                let shift = self.ema_alpha_shift as u32;
                let weight = (1u32 << shift) - 1;
                (((prev as u32) * weight) + (med as u32)) >> shift
            }
        } as u16;
        self.ema_mv = Some(next_ema);
        Some(next_ema)
    }

    pub fn reset(&mut self) {
        self.last_tx_end_ms = 0;
        self.has_tx = false;
        self.last_sample_ms = None;
        self.recent_mv = [0; 3];
        self.sample_count = 0;
        self.ema_mv = None;
    }
}

const fn median3(a: u16, b: u16, c: u16) -> u16 {
    if (a <= b && b <= c) || (c <= b && b <= a) {
        b
    } else if (b <= a && a <= c) || (c <= a && a <= b) {
        a
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn battery_sampler_holdoff_median_ema_and_flash_safety() {
        assert!(is_battery_safe_for_flash_write(
            BatteryChemistry::LiIon,
            3_300
        ));
        assert!(!is_battery_safe_for_flash_write(
            BatteryChemistry::LiIon,
            3_299
        ));
        assert!(is_battery_safe_for_flash_write(
            BatteryChemistry::LiFePO4,
            2_900
        ));

        let mut s = BatterySamplerPolicy::new(500, 1_000, 2); // alpha = 1/4
        s.note_tx_end(1_000);
        assert!(!s.can_sample(1_499));
        assert_eq!(s.record_sample(1_499, 3_700), None);
        assert_eq!(s.record_sample(1_500, 3_800), Some(3_800));
        assert_eq!(s.record_sample(2_000, 3_800), None); // min_interval not elapsed
        assert_eq!(s.record_sample(2_500, 2_900), Some(3_575)); // spike damped by EMA
        assert_eq!(s.record_sample(3_500, 3_800), Some(3_631)); // median(3800, 2900, 3800)=3800
    }
}
