//! Power States, Bounded-TTL Sleep-State Locking (`minimum-needed-now`), and Deep-Sleep Amnesia.
//!
//! Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.1–§1.3
//! Formal: `formal/alloy/lora_topology_and_bridge.als` (`SleepLockPreventsLowerPowerState`,
//!         `witness_sleep_lock_and_discovery_handoff`),
//!         `formal/quint/lora_reconcile.qnt` (`PowerState`, `SleepLockKind`, `acquireSleepLock`,
//!         `releaseSleepLock`, `advanceSleepTimers`, `enterDeepSleep`, `wakeFromDeepSleep`,
//!         `inv_sleep_lock_min_needed_now`, `inv_deep_sleep_amnesia_safe`),
//!         `kani_proofs.rs` (`proof_sleep_lock_minimum_needed_now_and_bounded_release`)

pub use crate::boards::{McuSleepCapabilities, WakePinMask, WakePinSource};
use crate::persistence::WarmState;

pub const MAX_DEFAULT_SLEEP_LOCKS: usize = 8;

/// Hardware power hierarchy ordered strictly from lowest-power (`0`) to highest-power (`3`).
/// Synced 1-to-1 with Quint `PowerState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum PowerState {
    /// Cold sleep; RTC off or minimal; all volatile SRAM lost; radio cold sleep (~0.4-1.5 uA).
    PowerDown = 0,
    /// RTC timer active; SRAM lost (ESP32-S3) or minimal retention; radio sleep; amnesia applies.
    DeepSleep = 1,
    /// System ON w/ SRAM retained + LFXO RTC + SX1262 RC64k/WoR CAD (nRF52840 ~5.66 uA).
    WarmSleep = 2,
    /// CPU + SPI/radio RX or TX active.
    Active = 3,
}

impl PowerState {
    pub const fn is_low_power(self) -> bool {
        matches!(self, Self::WarmSleep | Self::DeepSleep | Self::PowerDown)
    }
}

/// Sleep-state lock categories (synced 1-to-1 with Quint `SleepLockKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SleepLockKind {
    RadioTxActive = 0,
    RadioRxWindow = 1,
    DiscoveryDwell = 2,
    CryptoHandshake = 3,
    SramSessionRetention = 4,
    CadWorArmed = 5,
    PeripheralDisplayOrBle = 6,
}

impl SleepLockKind {
    pub const fn min_power_state(self) -> PowerState {
        match self {
            Self::RadioTxActive
            | Self::RadioRxWindow
            | Self::DiscoveryDwell
            | Self::CryptoHandshake => PowerState::Active,
            Self::SramSessionRetention | Self::CadWorArmed | Self::PeripheralDisplayOrBle => {
                PowerState::WarmSleep
            }
        }
    }

    pub const fn max_ttl_ms(self) -> u32 {
        match self {
            Self::RadioTxActive => 10_000,
            Self::RadioRxWindow => 5_000,
            Self::DiscoveryDwell => 2_000,
            Self::CryptoHandshake => 15_000,
            Self::SramSessionRetention => 3_600_000,
            Self::CadWorArmed => 120_000,
            Self::PeripheralDisplayOrBle => 60_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepLockEntry {
    pub active: bool,
    pub kind: SleepLockKind,
    pub requires_active_override: bool,
    pub expires_at_ms: u64,
}

impl SleepLockEntry {
    pub const EMPTY: Self = Self {
        active: false,
        kind: SleepLockKind::CadWorArmed,
        requires_active_override: false,
        expires_at_ms: 0,
    };

    pub const fn effective_min_state(&self) -> PowerState {
        if self.requires_active_override {
            PowerState::Active
        } else {
            self.kind.min_power_state()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepLockError {
    TableFull,
    TtlExceedsBound,
    ZeroTtl,
    LockNotHeld,
}

/// Bounded leak-free sleep-state lock table enforcing the `minimum-needed-now` power invariant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepLockTable<const MAX_LOCKS: usize> {
    locks: [SleepLockEntry; MAX_LOCKS],
}

impl<const MAX_LOCKS: usize> SleepLockTable<MAX_LOCKS> {
    pub const fn new() -> Self {
        Self {
            locks: [SleepLockEntry::EMPTY; MAX_LOCKS],
        }
    }

    pub fn active_count(&self) -> usize {
        let mut c = 0;
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active {
                c += 1;
            }
            i += 1;
        }
        c
    }

    pub fn has_lock(&self, kind: SleepLockKind) -> bool {
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active && self.locks[i].kind == kind {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Acquire or refresh a bounded-TTL sleep lock. Rejects `ttl_ms == 0` or `ttl_ms > kind.max_ttl_ms()`.
    pub fn acquire(
        &mut self,
        kind: SleepLockKind,
        now_ms: u64,
        ttl_ms: u32,
        active_override: bool,
    ) -> Result<(), SleepLockError> {
        if ttl_ms == 0 {
            return Err(SleepLockError::ZeroTtl);
        }
        if ttl_ms > kind.max_ttl_ms() {
            return Err(SleepLockError::TtlExceedsBound);
        }
        self.reap_expired(now_ms);
        let expires_at_ms = now_ms.saturating_add(ttl_ms as u64);

        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active && self.locks[i].kind == kind {
                self.locks[i].expires_at_ms = expires_at_ms;
                self.locks[i].requires_active_override = active_override;
                return Ok(());
            }
            i += 1;
        }

        let mut j = 0;
        while j < MAX_LOCKS {
            if !self.locks[j].active {
                self.locks[j] = SleepLockEntry {
                    active: true,
                    kind,
                    requires_active_override: active_override,
                    expires_at_ms,
                };
                return Ok(());
            }
            j += 1;
        }
        Err(SleepLockError::TableFull)
    }

    pub fn release(&mut self, kind: SleepLockKind) -> Result<(), SleepLockError> {
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active && self.locks[i].kind == kind {
                self.locks[i] = SleepLockEntry::EMPTY;
                return Ok(());
            }
            i += 1;
        }
        Err(SleepLockError::LockNotHeld)
    }

    /// Deterministic leak-free reaping of expired locks (`now_ms >= lock.expires_at_ms`).
    pub fn reap_expired(&mut self, now_ms: u64) -> usize {
        let mut reaped = 0;
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active && now_ms >= self.locks[i].expires_at_ms {
                self.locks[i] = SleepLockEntry::EMPTY;
                reaped += 1;
            }
            i += 1;
        }
        reaped
    }

    /// Minimum `PowerState` required by all currently active locks (`PowerDown` if none held).
    pub fn min_required_power_state(&self) -> PowerState {
        let mut min_req = PowerState::PowerDown;
        let mut i = 0;
        while i < MAX_LOCKS {
            if self.locks[i].active {
                let s = self.locks[i].effective_min_state();
                if s > min_req {
                    min_req = s;
                }
            }
            i += 1;
        }
        min_req
    }

    /// Evaluate the exact `minimum-needed-now` `PowerState` after reaping expired locks.
    /// Repeaters stay `Active`; leaves settle to `max(lock_min, floor)` where `floor` is
    /// `WarmSleep` when retaining valid warm state or `DeepSleep`/`PowerDown` otherwise.
    pub fn evaluate_power_state(
        &mut self,
        now_ms: u64,
        is_repeater: bool,
        warm_cache_retained: bool,
        rtc_armed: bool,
    ) -> PowerState {
        let _ = self.reap_expired(now_ms);
        if is_repeater {
            return PowerState::Active;
        }
        let lock_min = self.min_required_power_state();
        if self.active_count() > 0 {
            return lock_min;
        }
        if warm_cache_retained {
            PowerState::WarmSleep
        } else if rtc_armed {
            PowerState::DeepSleep
        } else {
            PowerState::PowerDown
        }
    }
}

impl<const MAX_LOCKS: usize> Default for SleepLockTable<MAX_LOCKS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Apply deep-sleep amnesia: drops volatile `neighbor_snr_cache` and active `PhyLease`.
pub fn apply_deep_sleep_amnesia(warm: &mut WarmState) {
    warm.clear_volatile_on_deep_sleep();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_lock_minimum_needed_now_and_bounded_ttl_reap() {
        let mut locks = SleepLockTable::<8>::new();
        assert_eq!(
            locks.evaluate_power_state(0, false, false, true),
            PowerState::DeepSleep
        );
        assert!(locks
            .evaluate_power_state(0, false, false, true)
            .is_low_power());

        // Acquiring CadWorArmed -> WarmSleep
        locks
            .acquire(SleepLockKind::CadWorArmed, 100, 5_000, false)
            .unwrap();
        assert_eq!(
            locks.evaluate_power_state(100, false, false, true),
            PowerState::WarmSleep
        );

        // Acquiring RadioTxActive -> escalates to Active
        locks
            .acquire(SleepLockKind::RadioTxActive, 100, 500, false)
            .unwrap();
        assert_eq!(
            locks.evaluate_power_state(100, false, false, true),
            PowerState::Active
        );
        assert!(!PowerState::Active.is_low_power());

        // Advance to 600 ms -> RadioTxActive reaped, drops smoothly back to WarmSleep
        assert_eq!(
            locks.evaluate_power_state(600, false, false, true),
            PowerState::WarmSleep
        );

        // Advance past 5100 ms -> all locks reaped, settles to DeepSleep
        assert_eq!(
            locks.evaluate_power_state(5_200, false, false, true),
            PowerState::DeepSleep
        );

        // Out-of-bounds TTL rejected
        assert_eq!(
            locks.acquire(SleepLockKind::DiscoveryDwell, 5_200, 99_999, false),
            Err(SleepLockError::TtlExceedsBound)
        );
    }
}
