//! Unkeyed regional discovery (`90 B` `SignedDiscoveryAdvert`), `JOIN_REQ`/`JOIN_ACK`,
//! adaptive PoW, `JoinAdmissionTable`, crystal-drift `RendezvousState`, and two-phase `ConfigEpochFsm`.
//!
//! Spec: `docs/03-bridge-scoping-and-evolution.md` §1.3, `docs/05-joining-warm-cold-persistence-and-ttls.md` §1.1,
//!       `docs/11-extensions-phy-tdma.md` §1.2
//! Formal: `formal/alloy/lora_topology_and_bridge.als` (`DiscoveryAndWorkingChannelSeparated`),
//!         `formal/quint/lora_reconcile.qnt` (`RendezvousPhase`, `advanceCrystalDrift`, `recoverOnDiscovery`,
//!         `prepareConfigEpoch`, `commitConfigEpoch`, `rollbackConfigEpoch`,
//!         `inv_two_phase_config_no_stranding`, `prop_rendezvous_no_deadlock`),
//!         `kani_proofs.rs` (`proof_warm_cold_ttl_and_deep_sleep_amnesia_recovery`)

use crate::codec::CodecError;
use crate::identity::{CryptoHash, CryptoVerifier};
use crate::mailbox::RepTier;
use crate::regulatory::{validate_rf_compliance, RfTxRequest};

pub const SIGNED_DISCOVERY_ADVERT_LEN: usize = 90;
pub const SIGNED_DISCOVERY_BODY_LEN: usize = 26;
pub const JOIN_REQ_LEN: usize = 59;
pub const JOIN_REQ_WITH_ROLE_LEN: usize = 60;
pub const JOIN_ACK_LEN: usize = 20;
pub const JOIN_ACK_WITH_HEAD_SEQ_LEN: usize = 24;
pub const T_DISC_DWELL_MS: u32 = 1_000;
pub const MAX_PENDING_PEERS: usize = 64;
pub const ADMISSION_PUBKEY_COOLDOWN_S: u64 = 60;
pub const MAX_MISSED_BEACONS_BEFORE_FALLBACK: u8 = 3;
pub const DEFAULT_MAX_GUARD_MS: u32 = 62;

/// Discovery-to-working rendezvous phase (synced 1-to-1 with Quint `RendezvousPhase`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RendezvousPhase {
    UnkeyedDiscovery = 0,
    LocalWorkingSlot = 1,
    SyncLostFallback = 2,
}

/// `90 B` signed `DISCOVERY_ADVERT` (`26 B` body + `64 B` `Ed25519` signature, `MsgType = 0x05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedDiscoveryAdvert {
    pub repeater_id: u32,
    pub working_freq_hz: u32,
    pub working_phy: u16,
    pub tdma_phase_ms: u32,
    pub frame_len_ms: u16,
    pub epoch: u16,
    pub pow_bits: u8,
    pub epoch_challenge: [u8; 3],
    pub cap_bitmap: u32,
    pub ed25519_sig: [u8; 64],
}

impl SignedDiscoveryAdvert {
    pub fn encode_body(&self, out: &mut [u8; SIGNED_DISCOVERY_BODY_LEN]) {
        out[0..4].copy_from_slice(&self.repeater_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.working_freq_hz.to_le_bytes());
        out[8..10].copy_from_slice(&self.working_phy.to_le_bytes());
        out[10..14].copy_from_slice(&self.tdma_phase_ms.to_le_bytes());
        out[14..16].copy_from_slice(&self.frame_len_ms.to_le_bytes());
        out[16..18].copy_from_slice(&self.epoch.to_le_bytes());
        out[18] = self.pow_bits;
        out[19..22].copy_from_slice(&self.epoch_challenge);
        out[22..26].copy_from_slice(&self.cap_bitmap.to_le_bytes());
    }

    pub fn encode(&self, out: &mut [u8; SIGNED_DISCOVERY_ADVERT_LEN]) {
        let mut body = [0u8; SIGNED_DISCOVERY_BODY_LEN];
        self.encode_body(&mut body);
        out[0..SIGNED_DISCOVERY_BODY_LEN].copy_from_slice(&body);
        out[SIGNED_DISCOVERY_BODY_LEN..SIGNED_DISCOVERY_ADVERT_LEN]
            .copy_from_slice(&self.ed25519_sig);
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() != SIGNED_DISCOVERY_ADVERT_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&buf[SIGNED_DISCOVERY_BODY_LEN..SIGNED_DISCOVERY_ADVERT_LEN]);
        Ok(Self {
            repeater_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            working_freq_hz: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            working_phy: u16::from_le_bytes([buf[8], buf[9]]),
            tdma_phase_ms: u32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]),
            frame_len_ms: u16::from_le_bytes([buf[14], buf[15]]),
            epoch: u16::from_le_bytes([buf[16], buf[17]]),
            pow_bits: buf[18],
            epoch_challenge: [buf[19], buf[20], buf[21]],
            cap_bitmap: u32::from_le_bytes([buf[22], buf[23], buf[24], buf[25]]),
            ed25519_sig: sig,
        })
    }

    pub fn verify_signature(
        &self,
        repeater_pubkey: &[u8; 32],
        verifier: &dyn CryptoVerifier,
    ) -> bool {
        let mut body = [0u8; SIGNED_DISCOVERY_BODY_LEN];
        self.encode_body(&mut body);
        verifier.verify_ed25519(repeater_pubkey, &body, &self.ed25519_sig)
    }
}

/// `JOIN_REQ` (`MsgType = 0x08`) frame payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinReq {
    pub repeater_id: u32,
    pub src_pubkey: [u8; 32],
    pub cert_digest: [u8; 8],
    pub epoch_challenge: [u8; 3],
    pub pow_nonce: u64,
    pub cap_bitmap: u32,
}

impl JoinReq {
    pub fn encode(&self, out: &mut [u8; JOIN_REQ_LEN]) {
        out[0..4].copy_from_slice(&self.repeater_id.to_le_bytes());
        out[4..36].copy_from_slice(&self.src_pubkey);
        out[36..44].copy_from_slice(&self.cert_digest);
        out[44..47].copy_from_slice(&self.epoch_challenge);
        out[47..55].copy_from_slice(&self.pow_nonce.to_le_bytes());
        out[55..59].copy_from_slice(&self.cap_bitmap.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() != JOIN_REQ_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let mut src_pubkey = [0u8; 32];
        src_pubkey.copy_from_slice(&buf[4..36]);
        let mut cert_digest = [0u8; 8];
        cert_digest.copy_from_slice(&buf[36..44]);
        Ok(Self {
            repeater_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            src_pubkey,
            cert_digest,
            epoch_challenge: [buf[44], buf[45], buf[46]],
            pow_nonce: u64::from_le_bytes([
                buf[47], buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54],
            ]),
            cap_bitmap: u32::from_le_bytes([buf[55], buf[56], buf[57], buf[58]]),
        })
    }

    pub fn encode_with_role(&self, sender_role: u8, out: &mut [u8; JOIN_REQ_WITH_ROLE_LEN]) {
        let mut base = [0u8; JOIN_REQ_LEN];
        self.encode(&mut base);
        out[0..JOIN_REQ_LEN].copy_from_slice(&base);
        out[JOIN_REQ_LEN] = sender_role;
    }

    pub fn decode_with_role(buf: &[u8]) -> Result<(Self, u8), CodecError> {
        if buf.len() != JOIN_REQ_WITH_ROLE_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let req = Self::decode(&buf[..JOIN_REQ_LEN])?;
        Ok((req, buf[JOIN_REQ_LEN]))
    }
}

/// `JOIN_ACK` (`MsgType = 0x09`) frame payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinAck {
    pub repeater_id: u32,
    pub working_freq_hz: u32,
    pub working_phy: u16,
    pub tdma_phase_ms: u32,
    pub active_epoch: u16,
    pub lease_ttl_s: u32,
}

impl JoinAck {
    pub fn encode(&self, out: &mut [u8; JOIN_ACK_LEN]) {
        out[0..4].copy_from_slice(&self.repeater_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.working_freq_hz.to_le_bytes());
        out[8..10].copy_from_slice(&self.working_phy.to_le_bytes());
        out[10..14].copy_from_slice(&self.tdma_phase_ms.to_le_bytes());
        out[14..16].copy_from_slice(&self.active_epoch.to_le_bytes());
        out[16..20].copy_from_slice(&self.lease_ttl_s.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() != JOIN_ACK_LEN {
            return Err(CodecError::TruncatedInput);
        }
        Ok(Self {
            repeater_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            working_freq_hz: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            working_phy: u16::from_le_bytes([buf[8], buf[9]]),
            tdma_phase_ms: u32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]),
            active_epoch: u16::from_le_bytes([buf[14], buf[15]]),
            lease_ttl_s: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
        })
    }

    pub fn encode_with_head_seq(&self, head_seq: u32, out: &mut [u8; JOIN_ACK_WITH_HEAD_SEQ_LEN]) {
        let mut base = [0u8; JOIN_ACK_LEN];
        self.encode(&mut base);
        out[0..JOIN_ACK_LEN].copy_from_slice(&base);
        out[JOIN_ACK_LEN..JOIN_ACK_WITH_HEAD_SEQ_LEN].copy_from_slice(&head_seq.to_le_bytes());
    }

    pub fn decode_with_head_seq(buf: &[u8]) -> Result<(Self, u32), CodecError> {
        if buf.len() != JOIN_ACK_WITH_HEAD_SEQ_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let ack = Self::decode(&buf[..JOIN_ACK_LEN])?;
        let head_seq = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        Ok((ack, head_seq))
    }
}

/// Adaptive Hashcash PoW difficulty: `8` bits baseline, scaling to `16` bits when `disc_util_pct > 25%`.
pub const fn required_pow_bits(disc_util_pct: u8) -> u8 {
    if disc_util_pct > 25 {
        16
    } else {
        8
    }
}

/// Count leading zero bits in a 32-byte SHA-256 digest.
pub const fn leading_zero_bits(digest: &[u8; 32]) -> u8 {
    let mut zeros: u8 = 0;
    let mut i = 0;
    while i < 32 {
        let b = digest[i];
        if b == 0 {
            zeros = zeros.saturating_add(8);
            i += 1;
        } else {
            zeros = zeros.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    zeros
}

/// Verify Hashcash PoW: `SHA256(repeater_id || epoch_challenge || src_pubkey || pow_nonce)`
/// has at least `pow_bits` leading zero bits.
pub fn verify_join_pow(req: &JoinReq, pow_bits: u8, hasher: &impl CryptoHash) -> bool {
    let mut preimage = [0u8; 47];
    preimage[0..4].copy_from_slice(&req.repeater_id.to_le_bytes());
    preimage[4..7].copy_from_slice(&req.epoch_challenge);
    preimage[7..39].copy_from_slice(&req.src_pubkey);
    preimage[39..47].copy_from_slice(&req.pow_nonce.to_le_bytes());
    let digest = hasher.sha256(&preimage);
    leading_zero_bits(&digest) >= pow_bits
}

/// Bounded deterministic Hashcash PoW solver for `JoinReq`.
/// Increments `req.pow_nonce` up to `max_iters` times until `verify_join_pow` succeeds.
pub fn solve_join_pow(
    req: &mut JoinReq,
    pow_bits: u8,
    max_iters: u32,
    hasher: &impl CryptoHash,
) -> bool {
    let mut i = 0u32;
    while i < max_iters {
        if verify_join_pow(req, pow_bits, hasher) {
            return true;
        }
        req.pow_nonce = req.pow_nonce.wrapping_add(1);
        i += 1;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingAdmissionEntry {
    pub pubkey_hash: u32,
    pub tier: RepTier,
    pub admitted_at_s: u64,
    pub cap_bitmap: u32,
}

/// Bounded anchor-side pending peer admission table (`MAX_PENDING = 64` on anchor, excluded from Leaf SRAM).
pub struct JoinAdmissionTable<const MAX_PENDING: usize> {
    entries: [Option<PendingAdmissionEntry>; MAX_PENDING],
}

impl<const MAX_PENDING: usize> JoinAdmissionTable<MAX_PENDING> {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_PENDING],
        }
    }

    pub fn active_count(&self) -> usize {
        let mut c = 0;
        let mut i = 0;
        while i < MAX_PENDING {
            if self.entries[i].is_some() {
                c += 1;
            }
            i += 1;
        }
        c
    }

    /// Look up the admitted `RepTier` for `pubkey_hash`, defaulting to `RepTier::Unverified`.
    pub fn lookup_tier(&self, pubkey_hash: u32) -> RepTier {
        let mut i = 0;
        while i < MAX_PENDING {
            if let Some(e) = self.entries[i] {
                if e.pubkey_hash == pubkey_hash {
                    return e.tier;
                }
            }
            i += 1;
        }
        RepTier::Unverified
    }

    /// Admit a joining peer enforcing:
    /// 1. `1` session per pubkey per `60 s` cooldown (refreshing expired slots without `RepTier` downgrade),
    /// 2. free (`None`) slots first before touching any occupied slot (even expired),
    /// 3. strict `RepTier` eviction (`e.tier < tier`) ordered by `(e.tier, e.admitted_at_s)`,
    /// 4. expired equal-tier replacement (`e.tier <= tier` and elapsed `>= 60 s`) before rejecting.
    pub fn admit(&mut self, pubkey_hash: u32, tier: RepTier, now_s: u64, cap_bitmap: u32) -> bool {
        if MAX_PENDING == 0 {
            return false;
        }
        // 1. Reject duplicate active session within 60 s cooldown; refresh expired same-pubkey slot.
        let mut i = 0;
        while i < MAX_PENDING {
            if let Some(e) = &mut self.entries[i] {
                if e.pubkey_hash == pubkey_hash {
                    if now_s.saturating_sub(e.admitted_at_s) < ADMISSION_PUBKEY_COOLDOWN_S {
                        return false;
                    }
                    e.tier = if e.tier > tier { e.tier } else { tier };
                    e.admitted_at_s = now_s;
                    e.cap_bitmap = cap_bitmap;
                    return true;
                }
            }
            i += 1;
        }

        // 2. Scan for a free (`None`) slot FIRST across all `0..MAX_PENDING` before evicting any occupied slot.
        let mut j = 0;
        while j < MAX_PENDING {
            if self.entries[j].is_none() {
                self.entries[j] = Some(PendingAdmissionEntry {
                    pubkey_hash,
                    tier,
                    admitted_at_s: now_s,
                    cap_bitmap,
                });
                return true;
            }
            j += 1;
        }

        // 3. All slots occupied: prefer strictly lower `RepTier` victim (`e.tier < tier`),
        //    ordered by lowest `(e.tier, e.admitted_at_s)` with deterministic lowest-index tie-break.
        let mut lower_victim: Option<(usize, RepTier, u64)> = None;
        let mut k = 0;
        while k < MAX_PENDING {
            if let Some(e) = self.entries[k] {
                if e.tier < tier {
                    let better = match lower_victim {
                        None => true,
                        Some((_, v_tier, v_at)) => (e.tier, e.admitted_at_s) < (v_tier, v_at),
                    };
                    if better {
                        lower_victim = Some((k, e.tier, e.admitted_at_s));
                    }
                }
            }
            k += 1;
        }
        if let Some((idx, _, _)) = lower_victim {
            self.entries[idx] = Some(PendingAdmissionEntry {
                pubkey_hash,
                tier,
                admitted_at_s: now_s,
                cap_bitmap,
            });
            return true;
        }

        // 4. Otherwise only replace an EXPIRED (`>= 60 s`) slot with `e.tier <= tier`
        //    (never lets Unverified overwrite Allowlisted/PowBacked, and never evicts unexpired equal-tier slots).
        let mut expired_victim: Option<(usize, RepTier, u64)> = None;
        let mut m = 0;
        while m < MAX_PENDING {
            if let Some(e) = self.entries[m] {
                if e.tier <= tier
                    && now_s.saturating_sub(e.admitted_at_s) >= ADMISSION_PUBKEY_COOLDOWN_S
                {
                    let better = match expired_victim {
                        None => true,
                        Some((_, v_tier, v_at)) => (e.tier, e.admitted_at_s) < (v_tier, v_at),
                    };
                    if better {
                        expired_victim = Some((m, e.tier, e.admitted_at_s));
                    }
                }
            }
            m += 1;
        }
        if let Some((idx, _, _)) = expired_victim {
            self.entries[idx] = Some(PendingAdmissionEntry {
                pubkey_hash,
                tier,
                admitted_at_s: now_s,
                cap_bitmap,
            });
            true
        } else {
            false
        }
    }
}

impl<const MAX_PENDING: usize> Default for JoinAdmissionTable<MAX_PENDING> {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure integer crystal-drift guard equation:
/// `guard_ms = (2 * ppm * sync_elapsed_s) / 1000 + 2`.
pub const fn drift_guard_ms(ppm: u32, sync_elapsed_s: u32) -> u32 {
    let prod = (2u64)
        .saturating_mul(ppm as u64)
        .saturating_mul(sync_elapsed_s as u64);
    let ms = (prod / 1_000).saturating_add(2);
    if ms > u32::MAX as u64 {
        u32::MAX
    } else {
        ms as u32
    }
}

/// Deterministic leaf discovery-to-working-slot rendezvous state machine with drift guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RendezvousState {
    pub phase: RendezvousPhase,
    pub drift_accum_ms: u32,
    pub max_guard_ms: u32,
    pub missed_beacons: u8,
    pub working_cell_id: u32,
    pub active_epoch: u16,
}

impl RendezvousState {
    pub const fn new(is_repeater: bool) -> Self {
        Self {
            phase: if is_repeater {
                RendezvousPhase::LocalWorkingSlot
            } else {
                RendezvousPhase::UnkeyedDiscovery
            },
            drift_accum_ms: 0,
            max_guard_ms: DEFAULT_MAX_GUARD_MS,
            missed_beacons: 0,
            working_cell_id: 0,
            active_epoch: 1,
        }
    }

    pub fn advance_crystal_drift(&mut self, elapsed_s: u32, ppm: u32) {
        let added = drift_guard_ms(ppm, elapsed_s);
        self.drift_accum_ms = self.drift_accum_ms.saturating_add(added);
        if self.phase == RendezvousPhase::LocalWorkingSlot
            && self.drift_accum_ms > self.max_guard_ms
        {
            self.phase = RendezvousPhase::SyncLostFallback;
        }
    }

    pub fn record_missed_beacon(&mut self) {
        self.missed_beacons = self.missed_beacons.saturating_add(1);
        if self.phase == RendezvousPhase::LocalWorkingSlot
            && self.missed_beacons >= MAX_MISSED_BEACONS_BEFORE_FALLBACK
        {
            self.phase = RendezvousPhase::SyncLostFallback;
        }
    }

    pub fn record_beacon_lock(&mut self, cell_id: u32, epoch: u16) {
        self.phase = RendezvousPhase::LocalWorkingSlot;
        self.drift_accum_ms = 0;
        self.missed_beacons = 0;
        self.working_cell_id = cell_id;
        self.active_epoch = epoch;
    }

    pub fn force_discovery_reset(&mut self) {
        self.phase = RendezvousPhase::UnkeyedDiscovery;
        self.drift_accum_ms = 0;
        self.missed_beacons = 0;
        self.working_cell_id = 0;
    }

    /// Authoritative production transition for a sleepy `BatteryLeaf` waking on `TimerId::BeaconTick`.
    ///
    /// Computes incremental crystal drift (`delta_s` since `max(last_bcn_wake_ms, last_sync_ms)` so
    /// drift never grows quadratically), records a missed beacon when `now_ms - last_sync_ms >= interval_ms`,
    /// requests progressive RX widening + proactive `LeafCursorSync` on transient misses, and fails
    /// over to `UnkeyedDiscovery` on drift overflow or `MAX_MISSED_BEACONS_BEFORE_FALLBACK` misses.
    pub fn evaluate_leaf_beacon_wake(
        &mut self,
        now_ms: u64,
        last_sync_ms: u64,
        last_bcn_wake_ms: u64,
        beacon_interval_s: u64,
        xtal_ppm: u32,
    ) -> LeafBeaconWakeDecision {
        let interval_s = beacon_interval_s.clamp(30, 600);
        let interval_ms = interval_s.saturating_mul(1_000);
        let prev_wake_ms = if last_bcn_wake_ms > last_sync_ms {
            last_bcn_wake_ms
        } else {
            last_sync_ms
        };
        let delta_s = (now_ms.saturating_sub(prev_wake_ms) / 1_000) as u32;
        if self.phase == RendezvousPhase::LocalWorkingSlot && delta_s > 0 {
            let guard_ms = drift_guard_ms(xtal_ppm, interval_s as u32);
            self.max_guard_ms = guard_ms.max(DEFAULT_MAX_GUARD_MS);
            self.advance_crystal_drift(delta_s, xtal_ppm);
            if self.phase == RendezvousPhase::SyncLostFallback {
                return LeafBeaconWakeDecision::FailoverToDiscovery;
            }
        }
        let missed_since_sync = self.phase == RendezvousPhase::LocalWorkingSlot
            && last_sync_ms > 0
            && now_ms.saturating_sub(last_sync_ms) >= interval_ms;
        if missed_since_sync {
            self.record_missed_beacon();
            if self.phase == RendezvousPhase::SyncLostFallback {
                return LeafBeaconWakeDecision::FailoverToDiscovery;
            }
        }
        let capped_misses = (self.missed_beacons as u64).min(4);
        LeafBeaconWakeDecision::Listen {
            extra_window_ms: capped_misses.saturating_mul(150),
            proactive_cursor_sync: missed_since_sync,
        }
    }

    /// Authoritative production transition for a `BatteryLeaf` / `MobileFerry` receiving a
    /// `HilltopAnchor` beacon (`on_rx_beacon`): evaluates ULP beacon offload against the
    /// single-evaluated drift state (never re-charging crystal drift) and atomically relocks
    /// `LocalWorkingSlot` (`drift_accum_ms = 0`, `missed_beacons = 0`).
    pub fn evaluate_leaf_rx_beacon_and_relock(
        &mut self,
        ulp_cache: &mut crate::ulp::RtcBeaconCache,
        beacon: &crate::codec::BeaconFrame,
        active_epoch: u16,
        node_uid: Option<u64>,
    ) -> crate::ulp::UlpWakeDecision {
        let decision = crate::ulp::evaluate_ulp_beacon_check(
            ulp_cache,
            beacon,
            active_epoch,
            node_uid,
            self.drift_accum_ms,
            self.max_guard_ms,
        );
        self.record_beacon_lock(beacon.cell_id, beacon.epoch.max(1));
        decision
    }
}

/// Active periodic `MicroAnchorPull` schedule bound to a specific `cell_id` so a stale
/// timer for an evicted/replaced `MicroAnchor` can never clear the active peer's schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledMicroPull {
    pub cell_id: u32,
    pub at_ms: u64,
}

/// Returns `true` iff a candidate `MicroAnchor` advert/`JoinAck` should replace the current
/// `best_micro_cell_id`. Simultaneous `JoinAck`s from multiple 1-hop `MicroAnchor`s during
/// initial join never churn a fresh selection; replacement only occurs when none is set,
/// the same cell refreshes, or the current cell has been silent for `> 60_000 ms`.
#[inline]
pub const fn should_replace_micro_anchor(
    cur: Option<(u32, u64)>,
    cand_cell_id: u32,
    now_ms: u64,
) -> bool {
    match cur {
        None => true,
        Some((cur_cid, cur_last_heard_ms)) => {
            cur_cid == cand_cell_id || now_ms.saturating_sub(cur_last_heard_ms) > 60_000
        }
    }
}

/// Returns `true` iff a leaf has an active (or terminal horizon) hilltop beacon wake, heard
/// that hilltop within `2 * beacon_interval_ms`, and has healthy bidirectional uplink EWMA.
#[inline]
pub const fn is_hilltop_sync_healthy(
    has_active_or_terminal_wake: bool,
    last_heard_ms: u64,
    now_ms: u64,
    beacon_interval_ms: u64,
    uplink_ewma_permille: u16,
    alligator_cooldown_until_ms: u64,
) -> bool {
    has_active_or_terminal_wake
        && uplink_ewma_permille >= 350
        && alligator_cooldown_until_ms <= now_ms
        && now_ms.saturating_sub(last_heard_ms) <= beacon_interval_ms.saturating_mul(2)
}

/// Maximum `HilltopAnchor` broadcast `JoinAck` stagger delay (ms), strictly preceding `MicroAnchor`
/// replies so HilltopAnchors win LoS leaves without colliding and `MicroAnchor`s cancel on overhear.
/// Synchronized with `formal/quint/eu868_discovery.qnt` (`HILLTOP_ACK_MAX_DELAY_MS`).
pub const HILLTOP_JOIN_ACK_MAX_DELAY_MS: u64 = 460;
/// Minimum `MicroAnchor` broadcast `JoinAck` deferral delay (ms).
/// Synchronized with `formal/quint/eu868_discovery.qnt` (`MICRO_ACK_MIN_DELAY_MS`).
pub const MICRO_JOIN_ACK_MIN_DELAY_MS: u64 = 580;
/// Minimum EU868 leaf discovery dwell window (ms), guaranteeing headroom for
/// `JoinReq` ToA + worst-case `MicroAnchor` deferral (`580 + 3*80 = 820 ms`) + `JoinAck` ToA.
pub const EU868_MIN_DISC_DWELL_MS: u32 = 1_400;
/// `JoinReq.cap_bitmap` flag indicating the leaf has already tried initial hilltop-only
/// discovery scans without locking and now explicitly solicits nearby `MicroAnchor` proxies.
/// Synchronized with `formal/quint/eu868_discovery.qnt` (`leafSolicitsMicro`).
pub const CAP_JOIN_NEEDS_MICRO_ANCHOR: u32 = 1 << 4;

const _: () = assert!(HILLTOP_JOIN_ACK_MAX_DELAY_MS < MICRO_JOIN_ACK_MIN_DELAY_MS);
const _: () = assert!(EU868_MIN_DISC_DWELL_MS as u64 >= MICRO_JOIN_ACK_MIN_DELAY_MS + 3 * 80 + 400);

/// Pure single-owner escalation gate deciding whether a broadcast `JoinReq` sets
/// [`CAP_JOIN_NEEDS_MICRO_ANCHOR`] to solicit `MicroAnchor` proxies.
///
/// - On EU868 (`discovery_freq_hz != working_freq_hz`), attempts 1 (`868.1 MHz`) and 2
///   (`869.525 MHz`) solicit `HilltopAnchor`s only so `MicroAnchor`s never hijack LoS leaves
///   or jam `869.525 MHz`; attempt `>= 3` sets `CAP_JOIN_NEEDS_MICRO_ANCHOR` so shadowed
///   indoor leaves reliably lock onto a `MicroAnchor`.
/// - On US915 (`discovery_freq_hz == working_freq_hz`), attempt 1 solicits `HilltopAnchor`s
///   only and attempt `>= 2` escalates to `MicroAnchor`s (`~9 s` failover for shadowed leaves).
#[inline]
pub const fn should_solicit_micro_anchor(
    region: crate::regulatory::SimRegime,
    working_freq_hz: u32,
    discovery_freq_hz: u32,
    attempts_after: u8,
) -> bool {
    if matches!(region, crate::regulatory::SimRegime::Eu868) && discovery_freq_hz != working_freq_hz
    {
        attempts_after >= 3
    } else {
        attempts_after >= 2
    }
}

/// Pure single-owner EU868/US915 discovery scan channel selector.
///
/// Returns `(scan_freq_hz, is_discovery_channel)`. On EU868 where `discovery_freq_hz != working_freq_hz`,
/// odd scan attempts fall back to `working_freq_hz` (`is_discovery_channel = false`), and the caller
/// MUST actively emit `JoinReq` on `scan_freq_hz` so `HilltopAnchor`s (listening on `working_freq_hz`
/// ~98.7% of the time) receive `JoinReq`s and reply on the exact matching frequency.
#[inline]
pub const fn plan_discovery_scan_freq(
    region: crate::regulatory::SimRegime,
    working_freq_hz: u32,
    discovery_freq_hz: u32,
    is_odd_attempt: bool,
) -> (u32, bool) {
    if matches!(region, crate::regulatory::SimRegime::Eu868)
        && discovery_freq_hz != working_freq_hz
        && is_odd_attempt
    {
        (working_freq_hz, false)
    } else {
        (discovery_freq_hz, true)
    }
}

/// Pure single-owner `JoinAck` stagger/deferral delay (ms) for EU868 single-channel de-collision.
///
/// - Targeted `JoinReq` (`is_explicit_target == true`) or non-EU868 returns `0` (immediate reply).
/// - Broadcast `JoinReq` on EU868 staggers `HilltopAnchor`s in `[20, 380] ms <= 460 ms` (strongest
///   SNR replies first) and defers `MicroAnchor`s to `[580, 820] ms >= 580 ms` so `MicroAnchor`s
///   never collide with `HilltopAnchor`s and cancel via overhearing whenever a `HilltopAnchor` answers.
#[inline]
pub const fn plan_join_ack_delay_ms(
    region: crate::regulatory::SimRegime,
    role: crate::reconcile::NodeRoleKind,
    snr_db_x4: i16,
    node_idx: u16,
    is_explicit_target: bool,
) -> u64 {
    if is_explicit_target || !matches!(region, crate::regulatory::SimRegime::Eu868) {
        return 0;
    }
    match role {
        crate::reconcile::NodeRoleKind::HilltopAnchor => {
            let gap = 48i32 - (snr_db_x4 as i32);
            let clamped_gap = if gap < 0 { 0 } else { gap };
            let rank_raw = clamped_gap / 16;
            let snr_rank = if rank_raw > 3 { 3u64 } else { rank_raw as u64 };
            20 + snr_rank * 80 + ((node_idx % 4) as u64) * 40
        }
        crate::reconcile::NodeRoleKind::MicroAnchor => {
            MICRO_JOIN_ACK_MIN_DELAY_MS + ((node_idx % 4) as u64) * 80
        }
        _ => 0,
    }
}

/// Pure single-owner EU868 `DiscoveryBeaconTick` cadence (ms) for infrastructure roles.
///
/// Aligns `MicroAnchor` discovery visits with `beacon_interval_s` instead of `12 s` so
/// `MicroAnchor`s do not abandon `working_freq_hz` 10% of the hour (missing hilltop beacons)
/// or hijack `868.1 MHz` discovery before `HilltopAnchor`s can respond.
#[inline]
pub const fn discovery_beacon_interval_ms(beacon_interval_s: u64) -> u64 {
    let clamped = if beacon_interval_s < 30 {
        30
    } else if beacon_interval_s > 600 {
        600
    } else {
        beacon_interval_s
    };
    clamped * 1_000
}

/// Returns `true` iff a `BatteryLeaf` has at least one active discovery or sync wake path
/// (`DiscoveryScan` while not in `LocalWorkingSlot`, scheduled hilltop `BeaconTick`, or
/// scheduled `MicroAnchorPull`).
#[inline]
pub const fn leaf_has_active_sync_path(
    phase: RendezvousPhase,
    scheduled_beacon_wake_ms: u64,
    scheduled_micro_pull_ms: u64,
    now_ms: u64,
) -> bool {
    !matches!(phase, RendezvousPhase::LocalWorkingSlot)
        || scheduled_beacon_wake_ms > now_ms
        || scheduled_micro_pull_ms > now_ms
}

/// Authoritative decision returned by [`RendezvousState::evaluate_leaf_beacon_wake`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafBeaconWakeDecision {
    /// Stay in `LocalWorkingSlot`, widen the beacon RX listen window by `extra_window_ms`,
    /// and schedule a proactive fallback `LeafCursorSync` when `proactive_cursor_sync` is `true`.
    Listen {
        extra_window_ms: u64,
        proactive_cursor_sync: bool,
    },
    /// Drift overflow or `MAX_MISSED_BEACONS_BEFORE_FALLBACK` consecutive misses:
    /// increment `drift_sync_losses` and start an `UnkeyedDiscovery` scan.
    FailoverToDiscovery,
}

/// Channel configuration parameters carried in two-phase `ConfigEpoch` (`0x0A`) frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelPlanConfig {
    pub epoch: u16,
    pub rf: RfTxRequest,
    pub grace_sec: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigEpochPhase {
    ActiveEpoch,
    Staged,
    Trial,
    RollbackRecovery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigEpochError {
    IllegalRfConfig,
    InvalidEpochTransition,
    NotInTrial,
    NotStaged,
}

/// Two-phase signed configuration evolution FSM (`ActiveEpoch -> Staged -> Trial -> ActiveEpoch / RollbackRecovery`).
/// Validates `validate_rf_compliance` BEFORE staging so illegal OTA configs never touch the radio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigEpochFsm {
    pub state: ConfigEpochPhase,
    pub active_plan: ChannelPlanConfig,
    pub pending_plan: Option<ChannelPlanConfig>,
    pub prev_plan: Option<ChannelPlanConfig>,
    pub apply_at_ms: u64,
    pub grace_deadline_ms: u64,
}

impl ConfigEpochFsm {
    pub const fn new(initial_plan: ChannelPlanConfig) -> Self {
        Self {
            state: ConfigEpochPhase::ActiveEpoch,
            active_plan: initial_plan,
            pending_plan: None,
            prev_plan: None,
            apply_at_ms: 0,
            grace_deadline_ms: 0,
        }
    }

    pub fn stage_plan(
        &mut self,
        next_plan: ChannelPlanConfig,
        apply_at_ms: u64,
    ) -> Result<(), ConfigEpochError> {
        if !validate_rf_compliance(&next_plan.rf) {
            return Err(ConfigEpochError::IllegalRfConfig);
        }
        if next_plan.epoch != self.active_plan.epoch.saturating_add(1) {
            return Err(ConfigEpochError::InvalidEpochTransition);
        }
        if self.state != ConfigEpochPhase::ActiveEpoch {
            return Err(ConfigEpochError::InvalidEpochTransition);
        }
        self.pending_plan = Some(next_plan);
        self.apply_at_ms = apply_at_ms;
        self.state = ConfigEpochPhase::Staged;
        Ok(())
    }

    pub fn enter_trial(&mut self, now_ms: u64) -> Result<(), ConfigEpochError> {
        if self.state != ConfigEpochPhase::Staged {
            return Err(ConfigEpochError::NotStaged);
        }
        let next = self.pending_plan.ok_or(ConfigEpochError::NotStaged)?;
        if now_ms < self.apply_at_ms {
            return Err(ConfigEpochError::InvalidEpochTransition);
        }
        self.prev_plan = Some(self.active_plan);
        self.active_plan = next;
        self.grace_deadline_ms =
            now_ms.saturating_add((next.grace_sec as u64).saturating_mul(1_000));
        self.state = ConfigEpochPhase::Trial;
        Ok(())
    }

    pub fn confirm_commit(&mut self) -> Result<u16, ConfigEpochError> {
        if self.state != ConfigEpochPhase::Trial {
            return Err(ConfigEpochError::NotInTrial);
        }
        self.pending_plan = None;
        self.prev_plan = None;
        self.state = ConfigEpochPhase::ActiveEpoch;
        Ok(self.active_plan.epoch)
    }

    pub fn check_grace_rollback(&mut self, now_ms: u64) -> bool {
        if self.state == ConfigEpochPhase::Trial && now_ms >= self.grace_deadline_ms {
            if let Some(prev) = self.prev_plan.take() {
                self.active_plan = prev;
            }
            self.pending_plan = None;
            self.state = ConfigEpochPhase::RollbackRecovery;
            return true;
        }
        false
    }

    pub fn finish_rollback(&mut self) {
        if self.state == ConfigEpochPhase::RollbackRecovery {
            self.state = ConfigEpochPhase::ActiveEpoch;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeterministicTestVerifier;
    use crate::regulatory::{EuSubBand, RegProfile};

    #[test]
    fn signed_discovery_advert_is_90_bytes_and_verifies() {
        let rep_pub = [0x33u8; 32];
        let mut adv = SignedDiscoveryAdvert {
            repeater_id: 7,
            working_freq_hz: 869_525_000,
            working_phy: 1,
            tdma_phase_ms: 12_000,
            frame_len_ms: 60_000,
            epoch: 2,
            pow_bits: 8,
            epoch_challenge: [1, 2, 3],
            cap_bitmap: 0x0F,
            ed25519_sig: [0; 64],
        };
        let mut body = [0u8; SIGNED_DISCOVERY_BODY_LEN];
        adv.encode_body(&mut body);
        adv.ed25519_sig = DeterministicTestVerifier::sign(&rep_pub, &body);

        let mut wire = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
        adv.encode(&mut wire);
        let dec = SignedDiscoveryAdvert::decode(&wire).unwrap();
        assert_eq!(dec, adv);
        assert!(dec.verify_signature(&rep_pub, &DeterministicTestVerifier));
    }

    #[test]
    fn config_epoch_fsm_blocks_illegal_and_rolls_back() {
        let initial = ChannelPlanConfig {
            epoch: 1,
            rf: RfTxRequest {
                profile: RegProfile::Eu868(EuSubBand::H1_7),
                freq_hz: 869_525_000,
                bw_khz: 250,
                toa_ms: 31,
                tx_power_dbm: 20,
                antenna_gain_dbd: 0,
                hop_channels: 1,
            },
            grace_sec: 300,
        };
        let mut fsm = ConfigEpochFsm::new(initial);

        // Illegal 500 kHz in EU868 h1.7 rejected pre-stage
        let illegal = ChannelPlanConfig {
            epoch: 2,
            rf: RfTxRequest {
                bw_khz: 500,
                ..initial.rf
            },
            grace_sec: 300,
        };
        assert_eq!(
            fsm.stage_plan(illegal, 1000),
            Err(ConfigEpochError::IllegalRfConfig)
        );
        assert_eq!(fsm.state, ConfigEpochPhase::ActiveEpoch);

        // Valid stage -> trial -> rollback on grace timeout
        let valid_next = ChannelPlanConfig {
            epoch: 2,
            rf: RfTxRequest {
                bw_khz: 125,
                ..initial.rf
            },
            grace_sec: 10,
        };
        fsm.stage_plan(valid_next, 1_000).unwrap();
        fsm.enter_trial(1_000).unwrap();
        assert_eq!(fsm.active_plan.epoch, 2);
        assert!(fsm.check_grace_rollback(11_000));
        assert_eq!(fsm.active_plan.epoch, 1);
        fsm.finish_rollback();
        assert_eq!(fsm.state, ConfigEpochPhase::ActiveEpoch);
    }
}
