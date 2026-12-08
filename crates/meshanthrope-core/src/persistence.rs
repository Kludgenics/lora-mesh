//! Cold vs. Warm Persistent State and Fail-Closed Bounded TTL Validation.
//!
//! Explicitly separates long-lived `ColdState` (flash/NVS: identity keys, hardware cert,
//! owner ACL, board profile, trust roots, monotonic `reboot_epoch`) from `WarmState`
//! (retained SRAM/RTC/NVS cache with per-record `(issued_at_s, ttl_s)` expiration and
//! `DeepSleep` volatile amnesia).
//!
//! Spec: `docs/05-joining-warm-cold-persistence-and-ttls.md` §1.2, `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.3
//! Formal: `formal/quint/lora_reconcile.qnt` (`warmCacheValid`, `warmLeaseTtlS`, `rtcValid`,
//!         `wakeFromDeepSleep`, `expireWarmState`, `inv_warm_ttl_bounded`, `inv_deep_sleep_amnesia_safe`),
//!         `kani_proofs.rs` (`proof_warm_cold_ttl_and_deep_sleep_amnesia_recovery`)

use crate::boards::BoardTarget;
use crate::crypto::{CipherSuite, RebootNonceGuard};
use crate::discovery::RendezvousPhase;
use crate::identity::{DeviceCert, DeviceId, DeviceOwnerAcl, MAX_DEFAULT_OWNERS, MAX_TRUST_ROOTS};

pub const MAX_WORKING_CELL_TTL_S: u32 = 3_600;
pub const MAX_SCOPE_KEY_TTL_S: u32 = 86_400;
pub const MAX_PHY_LEASE_TTL_MS: u16 = 4_000;
pub const MAX_MMR_CURSOR_TTL_S: u32 = 86_400;
pub const MAX_MAILBOX_TTL_S: u32 = 259_200; // 72 h
pub const MAX_NEIGHBOR_SNR_TTL_S: u32 = 180;

pub const MAX_WARM_SCOPE_KEYS: usize = 8;
pub const MAX_WARM_CURSORS: usize = 12;
pub const MAX_WARM_NEIGHBORS: usize = 8;
pub const MAX_WARM_MAILBOX_LEASES: usize = 8;

/// Long-lived Cold persistent storage (flash / NVS, survives `PowerDown`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdState {
    pub device_id: DeviceId,
    pub device_cert: DeviceCert,
    pub owner_acl: DeviceOwnerAcl<MAX_DEFAULT_OWNERS>,
    pub board_profile: BoardTarget,
    pub trust_roots: [[u8; 32]; MAX_TRUST_ROOTS],
    pub min_allowed_suite: CipherSuite,
    pub monotonic_reboot_epoch: u32,
    pub config_epoch_floor: u16,
}

impl ColdState {
    pub fn bump_reboot_epoch(&mut self) -> RebootNonceGuard {
        self.monotonic_reboot_epoch = self.monotonic_reboot_epoch.saturating_add(1);
        RebootNonceGuard::new(self.monotonic_reboot_epoch)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtlLeaseMeta {
    pub issued_at_s: u64,
    pub ttl_s: u32,
}

impl TtlLeaseMeta {
    pub const fn is_valid(&self, rtc_valid: bool, now_s: u64, max_cap_s: u32) -> bool {
        if !rtc_valid || self.ttl_s == 0 || self.ttl_s > max_cap_s {
            return false;
        }
        if now_s < self.issued_at_s {
            return false;
        }
        now_s.saturating_sub(self.issued_at_s) < (self.ttl_s as u64)
    }

    pub const fn remaining_ttl_s(&self, rtc_valid: bool, now_s: u64) -> u32 {
        if !rtc_valid || now_s < self.issued_at_s {
            return 0;
        }
        let elapsed = now_s.saturating_sub(self.issued_at_s);
        let ttl64 = self.ttl_s as u64;
        if elapsed >= ttl64 {
            0
        } else {
            (ttl64 - elapsed) as u32
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkingCellLease {
    pub cell_id: u32,
    pub working_freq_hz: u32,
    pub epoch: u16,
    pub meta: TtlLeaseMeta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeKeyLease {
    pub scope_id: u32,
    pub key_epoch: u16,
    pub suite: CipherSuite,
    pub meta: TtlLeaseMeta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhyLeaseEntry {
    pub peer_node_uid: u32,
    pub target_freq_hz: u32,
    pub issued_at_ms: u64,
    pub ttl_ms: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellCursorEntry {
    pub cell_id: u32,
    pub last_seq: u32,
    pub mmr_tip_trunc: u16,
    pub meta: TtlLeaseMeta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxLeaseEntry {
    pub cell_id: u32,
    pub recipient_tag: u64,
    pub meta: TtlLeaseMeta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeighborSnrEntry {
    pub neighbor_uid: u32,
    pub snr_tenths_db: i16,
    pub meta: TtlLeaseMeta,
}

/// Warm persistent cache (retained SRAM / RTC / NVS) with explicit TTL bounds & DeepSleep amnesia rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WarmState {
    pub cached_working_cell: Option<WorkingCellLease>,
    pub cached_scope_keys: [Option<ScopeKeyLease>; MAX_WARM_SCOPE_KEYS],
    pub cached_phy_lease: Option<PhyLeaseEntry>,
    pub mmr_cursors: [Option<CellCursorEntry>; MAX_WARM_CURSORS],
    pub mailbox_slots: [Option<MailboxLeaseEntry>; MAX_WARM_MAILBOX_LEASES],
    pub neighbor_snr_cache: [Option<NeighborSnrEntry>; MAX_WARM_NEIGHBORS],
}

impl WarmState {
    pub const fn empty() -> Self {
        Self {
            cached_working_cell: None,
            cached_scope_keys: [None; MAX_WARM_SCOPE_KEYS],
            cached_phy_lease: None,
            mmr_cursors: [None; MAX_WARM_CURSORS],
            mailbox_slots: [None; MAX_WARM_MAILBOX_LEASES],
            neighbor_snr_cache: [None; MAX_WARM_NEIGHBORS],
        }
    }

    pub fn has_valid_working_lease(&self) -> bool {
        self.cached_working_cell.is_some()
    }

    pub fn clear_volatile_on_deep_sleep(&mut self) {
        self.cached_phy_lease = None;
        self.neighbor_snr_cache = [None; MAX_WARM_NEIGHBORS];
    }

    /// Expire all records whose `(issued_at_s, ttl_s)` exceeds `now_s`, or all records if `!rtc_valid`.
    pub fn reap_expired(&mut self, rtc_valid: bool, now_s: u64) {
        if let Some(cell) = &self.cached_working_cell {
            if !cell.meta.is_valid(rtc_valid, now_s, MAX_WORKING_CELL_TTL_S) {
                self.cached_working_cell = None;
            }
        }
        let mut i = 0;
        while i < MAX_WARM_SCOPE_KEYS {
            if let Some(k) = &self.cached_scope_keys[i] {
                if !k.meta.is_valid(rtc_valid, now_s, MAX_SCOPE_KEY_TTL_S) {
                    self.cached_scope_keys[i] = None;
                }
            }
            i += 1;
        }
        let mut c = 0;
        while c < MAX_WARM_CURSORS {
            if let Some(cur) = &self.mmr_cursors[c] {
                if !cur.meta.is_valid(rtc_valid, now_s, MAX_MMR_CURSOR_TTL_S) {
                    self.mmr_cursors[c] = None;
                }
            }
            c += 1;
        }
        let mut m = 0;
        while m < MAX_WARM_MAILBOX_LEASES {
            if let Some(mb) = &self.mailbox_slots[m] {
                if !mb.meta.is_valid(rtc_valid, now_s, MAX_MAILBOX_TTL_S) {
                    self.mailbox_slots[m] = None;
                }
            }
            m += 1;
        }
        let mut n = 0;
        while n < MAX_WARM_NEIGHBORS {
            if let Some(nb) = &self.neighbor_snr_cache[n] {
                if !nb.meta.is_valid(rtc_valid, now_s, MAX_NEIGHBOR_SNR_TTL_S) {
                    self.neighbor_snr_cache[n] = None;
                }
            }
            n += 1;
        }
    }
}

impl Default for WarmState {
    fn default() -> Self {
        Self::empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WakeKind {
    WarmSleepWake = 0,
    DeepSleepWake = 1,
    PowerDownColdBoot = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeRecoveryResult {
    pub next_phase: RendezvousPhase,
    pub warm_working_valid: bool,
    pub volatile_cleared: bool,
    pub reboot_epoch: u32,
    pub nonce_guard: RebootNonceGuard,
}

/// Restore node state after wakeup: enforces fail-closed TTL expiry on all `WarmState`
/// entries, clears volatile `PhyLease` + `neighbor_snr_cache` on `DeepSleep`/`PowerDown`,
/// forces `UnkeyedDiscovery` if `!rtc_valid` or working lease expired, and bumps
/// `cold.monotonic_reboot_epoch` on `DeepSleep`/`PowerDown` to prevent AEAD nonce reuse.
pub fn restore_after_wake(
    cold: &mut ColdState,
    warm: &mut WarmState,
    wake_kind: WakeKind,
    rtc_valid: bool,
    now_s: u64,
) -> NodeRecoveryResult {
    let mut volatile_cleared = false;
    match wake_kind {
        WakeKind::WarmSleepWake => {}
        WakeKind::DeepSleepWake | WakeKind::PowerDownColdBoot => {
            warm.clear_volatile_on_deep_sleep();
            volatile_cleared = true;
            cold.monotonic_reboot_epoch = cold.monotonic_reboot_epoch.saturating_add(1);
        }
    }

    let effective_rtc = rtc_valid && !matches!(wake_kind, WakeKind::PowerDownColdBoot);
    warm.reap_expired(effective_rtc, now_s);

    let warm_working_valid = effective_rtc && warm.cached_working_cell.is_some();
    let next_phase = if warm_working_valid {
        RendezvousPhase::LocalWorkingSlot
    } else {
        RendezvousPhase::UnkeyedDiscovery
    };

    NodeRecoveryResult {
        next_phase,
        warm_working_valid,
        volatile_cleared,
        reboot_epoch: cold.monotonic_reboot_epoch,
        nonce_guard: RebootNonceGuard::new(cold.monotonic_reboot_epoch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::OwnerId;

    fn sample_cold() -> ColdState {
        let dev = DeviceId([0x11; 32]);
        ColdState {
            device_id: dev,
            device_cert: DeviceCert {
                device_id: dev,
                issuer_id: [0x99; 32],
                hw_class: BoardTarget::XiaoNrf52840Sx1262,
                valid_from_s: 0,
                valid_until_s: 100_000,
                serial_hash: [1; 8],
                cert_sig: [2; 64],
            },
            owner_acl: {
                let mut acl = DeviceOwnerAcl::new(1);
                acl.add_owner(&dev, OwnerId([0xAA; 32]), crate::identity::OwnerRole::Admin)
                    .unwrap();
                acl
            },
            board_profile: BoardTarget::XiaoNrf52840Sx1262,
            trust_roots: [[0x99; 32], [0; 32], [0; 32], [0; 32]],
            min_allowed_suite: CipherSuite::X25519ChaCha20Poly1305,
            monotonic_reboot_epoch: 1,
            config_epoch_floor: 1,
        }
    }

    #[test]
    fn deep_sleep_wake_amnesia_and_ttl_expiry() {
        let mut cold = sample_cold();
        let mut warm = WarmState::empty();
        warm.cached_working_cell = Some(WorkingCellLease {
            cell_id: 2,
            working_freq_hz: 906_875_000,
            epoch: 1,
            meta: TtlLeaseMeta {
                issued_at_s: 100,
                ttl_s: 600,
            },
        });
        warm.cached_phy_lease = Some(PhyLeaseEntry {
            peer_node_uid: 2,
            target_freq_hz: 906_875_000,
            issued_at_ms: 100_000,
            ttl_ms: 2_000,
        });
        warm.neighbor_snr_cache[0] = Some(NeighborSnrEntry {
            neighbor_uid: 99,
            snr_tenths_db: 50,
            meta: TtlLeaseMeta {
                issued_at_s: 100,
                ttl_s: 180,
            },
        });

        // Wake within TTL with valid RTC -> working cell survives, volatile PHY/neighbor lost, epoch bumps
        let r1 = restore_after_wake(&mut cold, &mut warm, WakeKind::DeepSleepWake, true, 500);
        assert_eq!(r1.next_phase, RendezvousPhase::LocalWorkingSlot);
        assert!(r1.volatile_cleared);
        assert!(warm.cached_phy_lease.is_none());
        assert!(warm.neighbor_snr_cache[0].is_none());
        assert_eq!(r1.reboot_epoch, 2);

        // Wake past TTL -> working cell expired, falls back to UnkeyedDiscovery
        let r2 = restore_after_wake(&mut cold, &mut warm, WakeKind::DeepSleepWake, true, 800);
        assert_eq!(r2.next_phase, RendezvousPhase::UnkeyedDiscovery);
        assert!(!r2.warm_working_valid);
        assert!(warm.cached_working_cell.is_none());
        assert_eq!(r2.reboot_epoch, 3);
    }

    #[test]
    fn rtc_loss_invalidates_all_warm_leases() {
        let mut cold = sample_cold();
        let mut warm = WarmState::empty();
        warm.cached_working_cell = Some(WorkingCellLease {
            cell_id: 2,
            working_freq_hz: 906_875_000,
            epoch: 1,
            meta: TtlLeaseMeta {
                issued_at_s: 100,
                ttl_s: 3600,
            },
        });
        let r = restore_after_wake(&mut cold, &mut warm, WakeKind::DeepSleepWake, false, 200);
        assert_eq!(r.next_phase, RendezvousPhase::UnkeyedDiscovery);
        assert!(!r.warm_working_valid);
        assert!(warm.cached_working_cell.is_none());
    }
}
