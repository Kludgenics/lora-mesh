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
use crate::crypto::{CipherSuite, RebootNonceGuard, ReplayWindow};
use crate::discovery::{RendezvousPhase, RendezvousState};
use crate::dtn::AirtimeBucket;
use crate::identity::{DeviceCert, DeviceId, DeviceOwnerAcl, MAX_DEFAULT_OWNERS, MAX_TRUST_ROOTS};
use crate::rtc_margin::LocalGroupSchedule;
use crate::ulp::RtcBeaconCache;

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

/// Atomic single-source-of-truth active uplink state (`UnkeyedDiscovery | Locked(WorkingCellLease)`).
///
/// Collapses `RendezvousPhase`, primary cell ID, working frequency, active epoch, and the
/// RTC-retained `WorkingCellLease` into one sum type so Chimera leases (`best_anchor != working_cell_id`)
/// are unrepresentable at compile time and `hypnos` (`meshanthrope-device`) has one atomic
/// `Option<WorkingCellLease>` retention boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveUplinkState {
    UnkeyedDiscovery,
    Locked(WorkingCellLease),
}

impl ActiveUplinkState {
    pub const fn working_lease(self) -> Option<WorkingCellLease> {
        match self {
            Self::UnkeyedDiscovery => None,
            Self::Locked(lease) => Some(lease),
        }
    }

    pub const fn phase(self) -> RendezvousPhase {
        match self {
            Self::UnkeyedDiscovery => RendezvousPhase::UnkeyedDiscovery,
            Self::Locked(_) => RendezvousPhase::LocalWorkingSlot,
        }
    }

    pub const fn is_locked(self) -> bool {
        matches!(self, Self::Locked(_))
    }

    /// Expire the active lease when `!rtc_valid` or TTL elapsed (`>= ttl_s`).
    pub fn reap_expired(&mut self, rtc_valid: bool, now_s: u64) -> bool {
        if let Self::Locked(lease) = *self {
            if !lease
                .meta
                .is_valid(rtc_valid, now_s, MAX_WORKING_CELL_TTL_S)
            {
                *self = Self::UnkeyedDiscovery;
                return true;
            }
        }
        false
    }
}

/// Restore atomic [`ActiveUplinkState`] and bump `monotonic_reboot_epoch` after MCU wakeup.
pub fn restore_uplink_after_wake(
    monotonic_reboot_epoch: &mut u32,
    uplink: &mut ActiveUplinkState,
    wake_kind: WakeKind,
    rtc_valid: bool,
    now_s: u64,
) -> (ActiveUplinkState, RebootNonceGuard) {
    match wake_kind {
        WakeKind::WarmSleepWake => {}
        WakeKind::DeepSleepWake | WakeKind::PowerDownColdBoot => {
            *monotonic_reboot_epoch = monotonic_reboot_epoch.saturating_add(1);
        }
    }
    let effective_rtc = rtc_valid && !matches!(wake_kind, WakeKind::PowerDownColdBoot);
    let _ = uplink.reap_expired(effective_rtc, now_s);
    (*uplink, RebootNonceGuard::new(*monotonic_reboot_epoch))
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

/// Magic tag `"MRTC"` for torn-write-safe ESP32 RTC RAM retained state.
pub const RTC_RETAINED_MAGIC: u32 = u32::from_le_bytes(*b"MRTC");
/// Schema version for [`RtcRetainedState`].
pub const RTC_RETAINED_VERSION: u16 = 1;
/// Number of tracked cell cursors retained across ESP32 `DeepSleep`.
pub const MAX_RTC_TRACKED_CURSORS: usize = 8;
/// Number of scoped AEAD keys retained across ESP32 `DeepSleep`.
pub const MAX_RTC_SCOPE_KEYS: usize = 4;

/// 16-byte torn-write fence header for [`RtcRetainedState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcRetainedHeader {
    pub magic: u32,
    pub version: u16,
    pub flags: u16,
    pub seq: u32,
    pub checksum: u32,
}

impl RtcRetainedHeader {
    pub const INVALID: Self = Self {
        magic: 0,
        version: 0,
        flags: 0,
        seq: 0,
        checksum: 0,
    };
}

/// Compact fixed-width regulatory duty-cycle & dwell ledger retained across ESP32 `DeepSleep`
/// (`264 B` on both 32-bit and 64-bit targets, zero `usize` fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcRegulatoryLedger {
    pub saved_at_ms: u64,
    pub eu_used_airtime_us: [u32; 8],
    pub us_dwell_used_us: [u32; 50],
    pub fhss_hop_cursor: u32,
    pub dtn_bucket: AirtimeBucket,
    pub last_dtn_refill_ms: u64,
}

impl RtcRegulatoryLedger {
    pub const EMPTY: Self = Self {
        saved_at_ms: 0,
        eu_used_airtime_us: [0u32; 8],
        us_dwell_used_us: [0u32; 50],
        fhss_hop_cursor: 0,
        dtn_bucket: AirtimeBucket::new(60_000),
        last_dtn_refill_ms: 0,
    };

    pub const fn has_eu868_debt(&self) -> bool {
        let mut i = 0;
        while i < 8 {
            if self.eu_used_airtime_us[i] > 0 {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Compact per-cell cursor & beacon schedule snapshot retained across ESP32 `DeepSleep` (`48 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcTrackedCellCursor {
    pub occupied: bool,
    pub is_micro_anchor: bool,
    pub cell_id: u32,
    pub working_freq_hz: u32,
    pub leaf_cursor: u32,
    pub sack_bits: u32,
    pub last_beacon_fp: u64,
    pub next_beacon_at_ms: u64,
    pub beacon_interval_ms: u32,
    pub last_seen_ms: u64,
}

impl RtcTrackedCellCursor {
    pub const EMPTY: Self = Self {
        occupied: false,
        is_micro_anchor: false,
        cell_id: 0,
        working_freq_hz: 0,
        leaf_cursor: 0,
        sack_bits: 0,
        last_beacon_fp: 0,
        next_beacon_at_ms: 0,
        beacon_interval_ms: 0,
        last_seen_ms: 0,
    };
}

/// Scoped AEAD key slot retained across ESP32 `DeepSleep` (includes `[u8; 32]` key material).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcScopeKeySlot {
    pub occupied: bool,
    pub suite: CipherSuite,
    pub key_epoch: u16,
    pub scope_id: u32,
    pub key: [u8; 32],
    pub expires_at_s: u64,
}

impl RtcScopeKeySlot {
    pub const EMPTY: Self = Self {
        occupied: false,
        suite: CipherSuite::X25519ChaCha20Poly1305,
        key_epoch: 0,
        scope_id: 0,
        key: [0u8; 32],
        expires_at_s: 0,
    };
}

/// Fixed-width `EventSeenBitmap` snapshot retained across ESP32 `DeepSleep` (`552 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcEventSeenSnapshot {
    pub low_bits: [u64; 64],
    pub high_ring: [u32; 8],
    pub high_cursor: u8,
    pub high_len: u8,
    pub total_delivered: u32,
}

impl RtcEventSeenSnapshot {
    pub const EMPTY: Self = Self {
        low_bits: [0u64; 64],
        high_ring: [u32::MAX; 8],
        high_cursor: 0,
        high_len: 0,
        total_delivered: 0,
    };
}

/// Compact `LeafSyncFsm` state retained across ESP32 `DeepSleep`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcLeafSyncRetained {
    pub best_anchor_cell_id: Option<u32>,
    pub best_micro_cell_id: Option<u32>,
    pub last_bcn_wake_ms: u64,
    pub mesh_sync_watermark_ms: u64,
    pub disc_attempts: u8,
}

impl RtcLeafSyncRetained {
    pub const EMPTY: Self = Self {
        best_anchor_cell_id: None,
        best_micro_cell_id: None,
        last_bcn_wake_ms: 0,
        mesh_sync_watermark_ms: 0,
        disc_attempts: 0,
    };
}

/// Compact idle-OCV battery snapshot retained across ESP32 `DeepSleep` (`16 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcBatteryOcvSnapshot {
    pub last_ocv_mv: u16,
    pub ema_mv: u16,
    pub sample_count: u16,
    pub _reserved: u16,
    pub last_sample_ms: u64,
}

impl RtcBatteryOcvSnapshot {
    pub const EMPTY: Self = Self {
        last_ocv_mv: 0,
        ema_mv: 0,
        sample_count: 0,
        _reserved: 0,
        last_sample_ms: 0,
    };
}

/// Fixed-width ESP32 RTC Fast/Slow RAM retained state (`<= 4,096 B` compile-time capped in `sram.rs`).
///
/// Zero `usize` fields so layout and size are identical across 32-bit MCUs (`ESP32-S3`) and
/// 64-bit host/Kani verification builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcRetainedState {
    pub header: RtcRetainedHeader,
    pub clock_retention_words: [u32; 4],
    pub margin_retention_words: [u32; 21],
    pub nonce_guard: RebootNonceGuard,
    pub rx_replay: ReplayWindow,
    pub reg_ledger: RtcRegulatoryLedger,
    pub working_cell: Option<WorkingCellLease>,
    pub beacon_cache: RtcBeaconCache,
    pub rendezvous: RendezvousState,
    pub leaf_sync: RtcLeafSyncRetained,
    pub local_groups: [LocalGroupSchedule; 2],
    pub tracked_cursors: [RtcTrackedCellCursor; MAX_RTC_TRACKED_CURSORS],
    pub scope_keys: [RtcScopeKeySlot; MAX_RTC_SCOPE_KEYS],
    pub event_seen: RtcEventSeenSnapshot,
    pub battery_ocv: RtcBatteryOcvSnapshot,
}

#[inline]
const fn mix_u32(acc: u32, v: u32) -> u32 {
    acc.rotate_left(5) ^ v.wrapping_mul(0x9E37_79B1)
}

#[inline]
const fn mix_u64(acc: u32, v: u64) -> u32 {
    let lo = v as u32;
    let hi = (v >> 32) as u32;
    mix_u32(mix_u32(acc, lo), hi)
}

impl RtcRetainedState {
    pub const EMPTY: Self = Self {
        header: RtcRetainedHeader::INVALID,
        clock_retention_words: [0u32; 4],
        margin_retention_words: [0u32; 21],
        nonce_guard: RebootNonceGuard::new(1),
        rx_replay: ReplayWindow::new(),
        reg_ledger: RtcRegulatoryLedger::EMPTY,
        working_cell: None,
        beacon_cache: RtcBeaconCache::EMPTY,
        rendezvous: RendezvousState::new(false),
        leaf_sync: RtcLeafSyncRetained::EMPTY,
        local_groups: [LocalGroupSchedule::EMPTY; 2],
        tracked_cursors: [RtcTrackedCellCursor::EMPTY; MAX_RTC_TRACKED_CURSORS],
        scope_keys: [RtcScopeKeySlot::EMPTY; MAX_RTC_SCOPE_KEYS],
        event_seen: RtcEventSeenSnapshot::EMPTY,
        battery_ocv: RtcBatteryOcvSnapshot::EMPTY,
    };

    /// Deterministic integer checksum over the retained payload (excluding `header.magic` and `header.checksum`).
    pub const fn compute_checksum(&self) -> u32 {
        let mut h = mix_u32(
            0xA5A5_5A5A,
            (self.header.version as u32) | ((self.header.flags as u32) << 16),
        );
        h = mix_u32(h, self.header.seq);
        let mut i = 0;
        while i < 4 {
            h = mix_u32(h, self.clock_retention_words[i]);
            i += 1;
        }
        let mut m = 0;
        while m < 21 {
            h = mix_u32(h, self.margin_retention_words[m]);
            m += 1;
        }
        h = mix_u32(h, self.nonce_guard.reboot_epoch);
        h = mix_u32(h, self.nonce_guard.msg_counter);
        h = mix_u32(h, self.rx_replay.last_epoch);
        h = mix_u32(h, self.rx_replay.highest_seq);
        h = mix_u64(h, self.rx_replay.bitmap);
        h = mix_u64(h, self.reg_ledger.saved_at_ms);
        let mut e = 0;
        while e < 8 {
            h = mix_u32(h, self.reg_ledger.eu_used_airtime_us[e]);
            e += 1;
        }
        let mut u = 0;
        while u < 50 {
            h = mix_u32(h, self.reg_ledger.us_dwell_used_us[u]);
            u += 1;
        }
        h = mix_u32(h, self.reg_ledger.fhss_hop_cursor);
        h = mix_u32(h, self.reg_ledger.dtn_bucket.tokens_ms);
        h = mix_u64(h, self.reg_ledger.last_dtn_refill_ms);
        if let Some(wc) = self.working_cell {
            h = mix_u32(h, 1);
            h = mix_u32(h, wc.cell_id);
            h = mix_u32(h, wc.working_freq_hz);
            h = mix_u32(h, wc.epoch as u32);
            h = mix_u64(h, wc.meta.issued_at_s);
            h = mix_u32(h, wc.meta.ttl_s);
        } else {
            h = mix_u32(h, 0);
        }
        h = mix_u32(h, self.beacon_cache.cell_id);
        h = mix_u64(h, self.beacon_cache.cached_state_fp);
        h = mix_u32(h, self.rendezvous.phase as u32);
        h = mix_u32(h, self.rendezvous.working_cell_id);
        h = mix_u64(h, self.leaf_sync.mesh_sync_watermark_ms);
        let mut c = 0;
        while c < MAX_RTC_TRACKED_CURSORS {
            let tc = self.tracked_cursors[c];
            h = mix_u32(h, (tc.occupied as u32) | ((tc.is_micro_anchor as u32) << 1));
            h = mix_u32(h, tc.cell_id);
            h = mix_u32(h, tc.leaf_cursor);
            h = mix_u64(h, tc.last_beacon_fp);
            c += 1;
        }
        let mut k = 0;
        while k < MAX_RTC_SCOPE_KEYS {
            let sk = self.scope_keys[k];
            h = mix_u32(h, (sk.occupied as u32) | ((sk.key_epoch as u32) << 16));
            h = mix_u32(h, sk.scope_id);
            let mut b = 0;
            while b < 32 {
                h = mix_u32(
                    h,
                    u32::from_le_bytes([sk.key[b], sk.key[b + 1], sk.key[b + 2], sk.key[b + 3]]),
                );
                b += 4;
            }
            k += 1;
        }
        let mut eb = 0;
        while eb < 64 {
            h = mix_u64(h, self.event_seen.low_bits[eb]);
            eb += 1;
        }
        h = mix_u32(h, self.event_seen.total_delivered);
        h = mix_u64(h, self.battery_ocv.last_sample_ms);
        h
    }

    /// 4-phase torn-write-safe commit (`invalidate -> metadata -> checksum -> commit magic`).
    pub fn commit_header(&mut self, seq: u32, flags: u16) {
        self.header.magic = 0;
        self.header.version = RTC_RETAINED_VERSION;
        self.header.flags = flags;
        self.header.seq = seq;
        self.header.checksum = self.compute_checksum();
        self.header.magic = RTC_RETAINED_MAGIC;
    }

    /// Invalidates the RTC slot header (e.g. on cold boot / reset).
    pub fn invalidate(&mut self) {
        self.header = RtcRetainedHeader::INVALID;
    }

    /// Fail-closed validation rejecting torn resets (`magic == 0`), version mismatch, or bit-flips.
    pub const fn is_valid(&self) -> bool {
        self.header.magic == RTC_RETAINED_MAGIC
            && self.header.version == RTC_RETAINED_VERSION
            && self.header.checksum == self.compute_checksum()
    }
}

/// Restore node state after ESP32 RTC-retained `DeepSleep`, avoiding NOR flash wear-out by
/// preserving `RebootNonceGuard` from a valid [`RtcRetainedState`] across `DeepSleepWake`.
///
/// Bumps `cold.monotonic_reboot_epoch` ONLY on `PowerDownColdBoot`, `!rtc_valid`, torn/invalid
/// `rtc_state`, or `nonce_guard.msg_counter == u32::MAX` rollover.
pub fn restore_after_rtc_deep_sleep(
    cold: &mut ColdState,
    warm: &mut WarmState,
    rtc_state: &RtcRetainedState,
    wake_kind: WakeKind,
    rtc_valid: bool,
    now_s: u64,
) -> NodeRecoveryResult {
    if matches!(wake_kind, WakeKind::WarmSleepWake) {
        return restore_after_wake(cold, warm, wake_kind, rtc_valid, now_s);
    }

    warm.clear_volatile_on_deep_sleep();
    let rtc_usable = rtc_valid
        && matches!(wake_kind, WakeKind::DeepSleepWake)
        && rtc_state.is_valid()
        && rtc_state.nonce_guard.reboot_epoch >= cold.monotonic_reboot_epoch
        && rtc_state.nonce_guard.msg_counter < u32::MAX;

    let nonce_guard = if rtc_usable {
        if let Some(wc) = rtc_state.working_cell {
            warm.cached_working_cell = Some(wc);
        }
        rtc_state.nonce_guard
    } else {
        cold.monotonic_reboot_epoch = cold.monotonic_reboot_epoch.saturating_add(1);
        RebootNonceGuard::new(cold.monotonic_reboot_epoch)
    };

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
        volatile_cleared: true,
        reboot_epoch: nonce_guard.reboot_epoch,
        nonce_guard,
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

    #[test]
    fn rtc_retained_state_checksum_and_nonce_preservation_across_deep_sleep() {
        let mut cold = sample_cold();
        let mut warm = WarmState::empty();
        let mut rtc = RtcRetainedState::EMPTY;
        rtc.nonce_guard = RebootNonceGuard {
            reboot_epoch: cold.monotonic_reboot_epoch,
            msg_counter: 42,
        };
        rtc.working_cell = Some(WorkingCellLease {
            cell_id: 7,
            working_freq_hz: 869_525_000,
            epoch: 3,
            meta: TtlLeaseMeta {
                issued_at_s: 100,
                ttl_s: 600,
            },
        });
        assert!(!rtc.is_valid());
        rtc.commit_header(1, 0);
        assert!(rtc.is_valid());

        // Valid RTC DeepSleep wake preserves nonce_guard without burning flash monotonic_reboot_epoch
        let r1 = restore_after_rtc_deep_sleep(
            &mut cold,
            &mut warm,
            &rtc,
            WakeKind::DeepSleepWake,
            true,
            200,
        );
        assert_eq!(r1.next_phase, RendezvousPhase::LocalWorkingSlot);
        assert_eq!(r1.nonce_guard.reboot_epoch, 1);
        assert_eq!(r1.nonce_guard.msg_counter, 42);
        assert_eq!(cold.monotonic_reboot_epoch, 1);

        // Bit-flip in RTC payload fails closed and bumps cold.monotonic_reboot_epoch
        let mut corrupt = rtc;
        corrupt.reg_ledger.eu_used_airtime_us[0] ^= 1;
        assert!(!corrupt.is_valid());
        let r2 = restore_after_rtc_deep_sleep(
            &mut cold,
            &mut warm,
            &corrupt,
            WakeKind::DeepSleepWake,
            true,
            200,
        );
        assert_eq!(cold.monotonic_reboot_epoch, 2);
        assert_eq!(r2.nonce_guard.reboot_epoch, 2);
        assert_eq!(r2.nonce_guard.msg_counter, 0);

        // Counter rollover (u32::MAX) also bumps cold.monotonic_reboot_epoch
        rtc.nonce_guard = RebootNonceGuard {
            reboot_epoch: cold.monotonic_reboot_epoch,
            msg_counter: u32::MAX,
        };
        rtc.commit_header(2, 0);
        let r3 = restore_after_rtc_deep_sleep(
            &mut cold,
            &mut warm,
            &rtc,
            WakeKind::DeepSleepWake,
            true,
            200,
        );
        assert_eq!(cold.monotonic_reboot_epoch, 3);
        assert_eq!(r3.nonce_guard.reboot_epoch, 3);
        assert_eq!(r3.nonce_guard.msg_counter, 0);
    }
}
