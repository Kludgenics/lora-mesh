//! Idle-OCV battery sampling policy and flash-write safety checks re-exported from [`miser::battery`].

pub use miser::battery::{
    is_battery_safe_for_flash_write, median3_u16, BatteryChemistry, BatterySamplerPolicy,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn battery_sampler_rotates_past_three_samples_and_tracks_discharge() {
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

        let mut s = BatterySamplerPolicy::new(500, 1_000, 1);
        s.sync_load_state(true, 1, 800);
        assert!(!s.can_sample(900));
        s.sync_load_state(false, 1, 1_000);
        assert!(!s.can_sample(1_499));
        assert_eq!(s.record_sample(1_499, 3_700), None);

        assert_eq!(s.record_sample(1_500, 4_000), Some(4_000));
        assert_eq!(s.record_sample(2_500, 4_000), Some(4_000));
        assert_eq!(s.record_sample(3_500, 4_000), Some(4_000));
        for step in 4..=16u64 {
            let _ = s.record_sample(step * 1_000 + 500, 3_100);
        }
        // Converges within the 1 mV rounded-EMA deadband of 3_100 mV (previously stuck at 4_000 mV!).
        assert_eq!(s.ema_mv(), Some(3_101));
        assert!(!is_battery_safe_for_flash_write(
            BatteryChemistry::LiIon,
            s.ema_mv().unwrap()
        ));
    }
}
