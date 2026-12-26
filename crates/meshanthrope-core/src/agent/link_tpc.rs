//! Authoritative single-owner closed-loop adaptive TX power (TPC) & single-radio ADR hysteresis FSM.
//!
//! 1-to-1 Rust production implementation of `formal/quint/link_tpc_adr.qnt` (`MA-65`, `docs/11`).
//! Pure `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]`, integer-only arithmetic.
//!
//! Invariants enforced by private fields and boundary constructors:
//! - `current_power_cb` is always in `[effective_min_power_cb(), full_legal_power_cb()]`,
//!   where `full_legal_power_cb() = min(configured_max_power_cb, reg_max_power_cb).max(0)`.
//! - `last_tx_power_cb` / `last_tx_bypassed` / `last_tx_ceiling_cb` are written ONLY on
//!   accepted TX commits (`commit_unicast_tx`, `commit_safety_bypass_tx`) and `init` /
//!   `enter_deep_sleep` / `cold_boot_reset` — never overwritten by non-TX actions or
//!   rejected TX attempts (`AGENTS.md` §5.5).
//! - Safety-bypass frames (`P0Sos`, broadcast beacons, discovery adverts) ALWAYS transmit at
//!   `full_legal_power_cb()` and NEVER arm or consume `awaiting_unicast_ack` or mutate unicast state.
//! - Closed-loop TX->ACK causality: only accepted unicast TX arms `awaiting_unicast_ack` and
//!   advances `active_tx_gen`; stale/wrong-peer/duplicate ACKs mutate ZERO state.
//! - Asymmetric-link & concentrator guards: stepping down requires explicit peer-reported uplink
//!   SNR (`adr_tpc_byte != 0`) and `!is_concentrator_peer`; ACKs without uplink SNR prove liveness
//!   without stepping down.
//! - Exact `#![no_std]` integer `alpha = 1/2` EWMA (`trunc_div`) for SNR and PER, per-tier demod
//!   SNR floors (`ADR-before-TPC`), and proactive brownout step-up (`next_snr < floor_base + step_up_margin`).
//! - Immediate full-power restore on `>= fail_restore_misses` consecutive missed ACKs, timeout,
//!   peer switch, `DeepSleep`, or `cold_boot()` / `reset()` (`AGENTS.md` §5.4).

/// Hardware minimum TX power floor in centibels (`+2.0 dBm` = `200 cb`).
pub const TPC_MIN_POWER_CB: i16 = 200;
/// Default power step-down/step-up increment in centibels (`2.0 dB` = `200 cb`).
pub const TPC_DEFAULT_STEP_CB: i16 = 200;
/// Default consecutive qualifying ACKs required before stepping down or promoting ADR (`docs/11`).
pub const TPC_DEFAULT_HYSTERESIS_FRAMES: u8 = 4;
/// Default consecutive missed ACKs/retries triggering immediate full-power restore (`docs/11`).
pub const TPC_DEFAULT_FAIL_RESTORE_MISSES: u8 = 2;
/// Maximum packet error rate (permille) allowed for TPC step-down / ADR promotion (`2.0%` = `20`).
pub const TPC_MAX_PER_PERMILLE: u16 = 20;
/// Default base-tier demodulator SNR floor in quarter-dB (`0.0 dB`).
pub const TPC_DEFAULT_SNR_FLOOR_BASE_QDB: i16 = 0;
/// Default fast-tier demodulator SNR floor in quarter-dB (`+4.0 dB` = `16 qdb`).
pub const TPC_DEFAULT_SNR_FLOOR_FAST_QDB: i16 = 16;
/// Default required SNR margin above tier demod floor in quarter-dB (`+6.0 dB` = `24 qdb`).
pub const TPC_DEFAULT_SNR_MARGIN_QDB: i16 = 24;
/// Default proactive brownout step-up margin above base demod floor in quarter-dB (`+2.0 dB` = `8 qdb`).
pub const TPC_DEFAULT_SNR_STEP_UP_MARGIN_QDB: i16 = 8;
/// Base ADR tier (conservative/default PHY).
pub const TPC_ADR_TIER_BASE: u8 = 0;
/// Fast ADR tier (eligible for faster PHY once link margin is proven).
pub const TPC_ADR_TIER_FAST: u8 = 1;

/// Minimum quarter-dB SNR encodable in the 1-byte single-radio `LinkAck` `adr_tpc_byte` (`-30.0 dB`).
pub const SINGLE_RADIO_TPC_SNR_MIN_QDB: i16 = -120;
/// Maximum quarter-dB SNR encodable in the 1-byte single-radio `LinkAck` `adr_tpc_byte` (`+33.5 dB`).
pub const SINGLE_RADIO_TPC_SNR_MAX_QDB: i16 = 134;

/// Encode receiver-observed uplink SNR (quarter-dB) into a non-zero 1-byte `LinkAck` `adr_tpc_byte`.
///
/// Maps `[-120, +134]` qdb (`-30.0 ..= +33.5 dB`) bijectively onto `1..=255`, reserving `0`
/// for "no TPC feedback" (`wire_intent.rs::DIRECT_P2P_SUBTYPE_LINK_ACK`).
#[inline]
pub const fn encode_single_radio_tpc_snr_byte(snr_db_x4: i16) -> u8 {
    let clamped = if snr_db_x4 < SINGLE_RADIO_TPC_SNR_MIN_QDB {
        SINGLE_RADIO_TPC_SNR_MIN_QDB
    } else if snr_db_x4 > SINGLE_RADIO_TPC_SNR_MAX_QDB {
        SINGLE_RADIO_TPC_SNR_MAX_QDB
    } else {
        snr_db_x4
    };
    (clamped - SINGLE_RADIO_TPC_SNR_MIN_QDB + 1) as u8
}

/// Decode a 1-byte single-radio `LinkAck` `adr_tpc_byte` back into receiver-observed SNR (quarter-dB).
///
/// Returns `None` for `0` (absent feedback) and `Some(snr_qdb)` in `[-120, +134]` for `1..=255`.
#[inline]
pub const fn decode_single_radio_tpc_snr_qdb(byte: u8) -> Option<i16> {
    if byte == 0 {
        None
    } else {
        Some((byte as i16) - 1 + SINGLE_RADIO_TPC_SNR_MIN_QDB)
    }
}

/// Exact `#![no_std]` integer `alpha = 1/2` SNR EWMA (truncating toward zero, matching Quint `ewmaSnrDb`).
#[inline]
pub const fn ewma_snr(initialized: bool, prev: i16, sample: i16) -> i16 {
    if !initialized {
        sample
    } else {
        ((prev as i32 + sample as i32) / 2) as i16
    }
}

/// Exact `#![no_std]` integer `alpha = 1/2` PER EWMA (capped at `500` on miss, `<= 15` settled to `0`,
/// matching Quint `ewmaPerPermille`: `500 -> 250 -> 125 -> 62 -> 31 (> 20) -> 0 (<= 20)`).
#[inline]
pub const fn ewma_per_permille(prev: u16, sample: u16) -> u16 {
    let raw = ((prev as u32 + sample as u32) / 2) as u16;
    if raw > 500 {
        500
    } else if raw <= 15 {
        0
    } else {
        raw
    }
}

/// Classification of an outbound frame for TPC power selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPowerClass {
    /// Normal unicast frame to the active tracked peer (eligible for TPC step-down).
    Unicast,
    /// Safety-critical or cell-coverage frame (`P0Sos`, broadcast beacon, discovery advert)
    /// that ALWAYS bypasses TPC step-down and emits at full legal power.
    SafetyBypass,
}

/// Immutable configuration parameters for [`LinkTpcOwner`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkTpcConfig {
    /// Configured maximum PA power in centibels (e.g. `2_000` = `+20 dBm`, `2_200` = `+22 dBm`).
    pub configured_max_power_cb: i16,
    /// Initial regional regulatory power ceiling in centibels (e.g. `1_400` = `+14 dBm` EU868, `3_000` = `+30 dBm` US915).
    pub reg_max_power_cb: i16,
    /// Minimum TX power floor in centibels (clamped `>= TPC_MIN_POWER_CB` and `<= full_legal_power_cb`).
    pub min_power_cb: i16,
    /// Step-down/step-up increment in centibels (clamped `100..=600`, default `200`).
    pub step_cb: i16,
    /// Consecutive qualifying ACKs required before stepping down / promoting ADR (clamped `1..=16`, default `4`).
    pub hysteresis_frames: u8,
    /// Consecutive missed ACKs/retries triggering immediate full-power restore (clamped `1..=8`, default `2`).
    pub fail_restore_misses: u8,
    /// Maximum PER in permille allowed for step-down / ADR promotion (`0..=1_000`, default `20`).
    pub max_per_permille: u16,
    /// Base-tier demodulator SNR floor (quarter-dB in production; 1 dB in Quint spec replay).
    pub snr_floor_base_qdb: i16,
    /// Fast-tier demodulator SNR floor (quarter-dB in production; 1 dB in Quint spec replay).
    pub snr_floor_fast_qdb: i16,
    /// Required SNR margin above tier demod floor (clamped `0..=64`, default `24` = `+6.0 dB`).
    pub snr_margin_qdb: i16,
    /// Proactive brownout step-up margin above base demod floor (clamped `0..=32`, default `8` = `+2.0 dB`).
    pub snr_step_up_margin_qdb: i16,
    /// Modulus for bounded `active_tx_gen` wraparound (`>= 1`; `2` in Quint spec, `255` in production).
    pub max_tx_gen: u8,
}

impl LinkTpcConfig {
    /// Exact parameter set matching `formal/quint/link_tpc_adr.qnt` (1-dB SNR units, compact 200 cb ladder).
    pub const fn quint_spec() -> Self {
        Self {
            configured_max_power_cb: 600,
            reg_max_power_cb: 400,
            min_power_cb: TPC_MIN_POWER_CB,
            step_cb: TPC_DEFAULT_STEP_CB,
            hysteresis_frames: TPC_DEFAULT_HYSTERESIS_FRAMES,
            fail_restore_misses: TPC_DEFAULT_FAIL_RESTORE_MISSES,
            max_per_permille: TPC_MAX_PER_PERMILLE,
            snr_floor_base_qdb: 0,
            snr_floor_fast_qdb: 4,
            snr_margin_qdb: 6,
            snr_step_up_margin_qdb: 2,
            max_tx_gen: 2,
        }
    }

    /// Production EU868 default configuration in quarter-dB SNR units.
    pub const fn default_eu868_prod() -> Self {
        Self {
            configured_max_power_cb: 1_400,
            reg_max_power_cb: 1_400,
            min_power_cb: TPC_MIN_POWER_CB,
            step_cb: TPC_DEFAULT_STEP_CB,
            hysteresis_frames: TPC_DEFAULT_HYSTERESIS_FRAMES,
            fail_restore_misses: TPC_DEFAULT_FAIL_RESTORE_MISSES,
            max_per_permille: TPC_MAX_PER_PERMILLE,
            snr_floor_base_qdb: TPC_DEFAULT_SNR_FLOOR_BASE_QDB,
            snr_floor_fast_qdb: TPC_DEFAULT_SNR_FLOOR_FAST_QDB,
            snr_margin_qdb: TPC_DEFAULT_SNR_MARGIN_QDB,
            snr_step_up_margin_qdb: TPC_DEFAULT_SNR_STEP_UP_MARGIN_QDB,
            max_tx_gen: 255,
        }
    }

    /// Fail-closed full legal power ceiling for a given dynamic `reg_max_cb`:
    /// `min(configured_max_power_cb, reg_max_cb).max(0)`.
    #[inline]
    pub const fn full_legal_power_cb_for(&self, reg_max_cb: i16) -> i16 {
        let cap = if self.configured_max_power_cb < reg_max_cb {
            self.configured_max_power_cb
        } else {
            reg_max_cb
        };
        if cap < 0 {
            0
        } else {
            cap
        }
    }

    /// Effective minimum TX power floor clamped to `[TPC_MIN_POWER_CB, full_legal_power_cb_for(reg_max_cb)]`.
    #[inline]
    pub const fn effective_min_power_cb_for(&self, reg_max_cb: i16) -> i16 {
        let floor = if self.min_power_cb < TPC_MIN_POWER_CB {
            TPC_MIN_POWER_CB
        } else {
            self.min_power_cb
        };
        let full = self.full_legal_power_cb_for(reg_max_cb);
        if floor > full {
            full
        } else {
            floor
        }
    }

    #[inline]
    pub const fn clamp_power_cb(&self, pwr_cb: i16, reg_max_cb: i16) -> i16 {
        let min_p = self.effective_min_power_cb_for(reg_max_cb);
        let max_p = self.full_legal_power_cb_for(reg_max_cb);
        if pwr_cb < min_p {
            min_p
        } else if pwr_cb > max_p {
            max_p
        } else {
            pwr_cb
        }
    }

    #[inline]
    pub const fn effective_step_cb(&self) -> i16 {
        if self.step_cb < 100 {
            100
        } else if self.step_cb > 600 {
            600
        } else {
            self.step_cb
        }
    }

    #[inline]
    pub const fn effective_hysteresis_frames(&self) -> u8 {
        if self.hysteresis_frames < 1 {
            1
        } else if self.hysteresis_frames > 16 {
            16
        } else {
            self.hysteresis_frames
        }
    }

    #[inline]
    pub const fn effective_fail_restore_misses(&self) -> u8 {
        if self.fail_restore_misses < 1 {
            1
        } else if self.fail_restore_misses > 8 {
            8
        } else {
            self.fail_restore_misses
        }
    }

    #[inline]
    pub const fn effective_snr_margin_qdb(&self) -> i16 {
        if self.snr_margin_qdb < 0 {
            0
        } else if self.snr_margin_qdb > 64 {
            64
        } else {
            self.snr_margin_qdb
        }
    }

    #[inline]
    pub const fn effective_snr_step_up_margin_qdb(&self) -> i16 {
        if self.snr_step_up_margin_qdb < 0 {
            0
        } else if self.snr_step_up_margin_qdb > 32 {
            32
        } else {
            self.snr_step_up_margin_qdb
        }
    }

    #[inline]
    pub const fn effective_max_tx_gen(&self) -> u8 {
        if self.max_tx_gen < 1 {
            1
        } else {
            self.max_tx_gen
        }
    }

    #[inline]
    pub const fn tier_floor_qdb(&self, tier: u8) -> i16 {
        if tier == TPC_ADR_TIER_FAST {
            self.snr_floor_fast_qdb
        } else {
            self.snr_floor_base_qdb
        }
    }

    #[inline]
    pub const fn snr_fast_demote_qdb(&self) -> i16 {
        self.snr_floor_fast_qdb
            .saturating_add(self.effective_snr_margin_qdb() / 2)
    }
}

/// Authoritative single-owner FSM for single-radio closed-loop TPC & ADR hysteresis.
///
/// All state fields are private so invariants can only be modified through validated
/// transitions matching `formal/quint/link_tpc_adr.qnt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkTpcOwner {
    cfg: LinkTpcConfig,
    active_peer: u32,
    is_concentrator_peer: bool,
    reg_max_power_cb: i16,
    current_power_cb: i16,
    lease_override_active: bool,
    adr_tier: u8,
    good_frames: u8,
    consecutive_misses: u8,
    ewma_initialized: bool,
    snr_ewma_qdb: i16,
    per_permille: u16,
    awaiting_unicast_ack: bool,
    active_tx_gen: u8,
    in_deep_sleep: bool,
    last_tx_power_cb: i16,
    last_tx_bypassed: bool,
    last_tx_ceiling_cb: i16,
}

impl LinkTpcOwner {
    /// Construct a fresh `LinkTpcOwner` at full legal power and base ADR tier.
    pub const fn new(cfg: LinkTpcConfig, initial_peer: u32) -> Self {
        let reg_max = cfg.reg_max_power_cb;
        let full = cfg.full_legal_power_cb_for(reg_max);
        Self {
            cfg,
            active_peer: initial_peer,
            is_concentrator_peer: false,
            reg_max_power_cb: reg_max,
            current_power_cb: full,
            lease_override_active: false,
            adr_tier: TPC_ADR_TIER_BASE,
            good_frames: 0,
            consecutive_misses: 0,
            ewma_initialized: false,
            snr_ewma_qdb: cfg.snr_floor_base_qdb,
            per_permille: 0,
            awaiting_unicast_ack: false,
            active_tx_gen: 0,
            in_deep_sleep: false,
            last_tx_power_cb: full,
            last_tx_bypassed: false,
            last_tx_ceiling_cb: full,
        }
    }

    #[inline]
    pub const fn config(&self) -> LinkTpcConfig {
        self.cfg
    }

    #[inline]
    pub const fn active_peer(&self) -> u32 {
        self.active_peer
    }

    #[inline]
    pub const fn is_concentrator_peer(&self) -> bool {
        self.is_concentrator_peer
    }

    #[inline]
    pub const fn reg_max_power_cb(&self) -> i16 {
        self.reg_max_power_cb
    }

    #[inline]
    pub const fn full_legal_power_cb(&self) -> i16 {
        self.cfg.full_legal_power_cb_for(self.reg_max_power_cb)
    }

    #[inline]
    pub const fn effective_min_power_cb(&self) -> i16 {
        self.cfg.effective_min_power_cb_for(self.reg_max_power_cb)
    }

    #[inline]
    pub const fn current_power_cb(&self) -> i16 {
        self.current_power_cb
    }

    /// Current unicast TX power in whole dBm (for `PhyLeaseState.tx_pwr_dbm` / `docs/11`).
    #[inline]
    pub const fn tx_pwr_dbm(&self) -> i8 {
        (self.current_power_cb / 100) as i8
    }

    #[inline]
    pub const fn lease_override_active(&self) -> bool {
        self.lease_override_active
    }

    #[inline]
    pub const fn adr_tier(&self) -> u8 {
        self.adr_tier
    }

    #[inline]
    pub const fn good_frames(&self) -> u8 {
        self.good_frames
    }

    #[inline]
    pub const fn consecutive_misses(&self) -> u8 {
        self.consecutive_misses
    }

    #[inline]
    pub const fn ewma_initialized(&self) -> bool {
        self.ewma_initialized
    }

    #[inline]
    pub const fn snr_ewma_qdb(&self) -> i16 {
        self.snr_ewma_qdb
    }

    #[inline]
    pub const fn per_permille(&self) -> u16 {
        self.per_permille
    }

    #[inline]
    pub const fn awaiting_unicast_ack(&self) -> bool {
        self.awaiting_unicast_ack
    }

    #[inline]
    pub const fn active_tx_gen(&self) -> u8 {
        self.active_tx_gen
    }

    #[inline]
    pub const fn in_deep_sleep(&self) -> bool {
        self.in_deep_sleep
    }

    #[inline]
    pub const fn last_tx_power_cb(&self) -> i16 {
        self.last_tx_power_cb
    }

    #[inline]
    pub const fn last_tx_bypassed(&self) -> bool {
        self.last_tx_bypassed
    }

    #[inline]
    pub const fn last_tx_ceiling_cb(&self) -> i16 {
        self.last_tx_ceiling_cb
    }

    /// Pure read-only preview of the TX power to request from `RegulatoryGate::admit_tx`.
    /// Never mutates TPC state so rejected TX attempts remain strictly side-effect-free.
    #[inline]
    pub const fn effective_tx_power_cb(&self, class: TxPowerClass) -> i16 {
        let full = self.full_legal_power_cb();
        if self.in_deep_sleep {
            return full;
        }
        match class {
            TxPowerClass::Unicast => self.current_power_cb,
            TxPowerClass::SafetyBypass => full,
        }
    }

    /// Commit an accepted unicast TX to `active_peer` (MUST be called ONLY after
    /// `RegulatoryGate::admit_tx` AND `OutputSink::push(NodeOutput::RadioTx)` succeed).
    ///
    /// Arms `awaiting_unicast_ack = true`, advances `active_tx_gen`, and records
    /// `(last_tx_power_cb, last_tx_bypassed = false, last_tx_ceiling_cb)`.
    /// Returns `false` without mutating if in `DeepSleep` or already awaiting an ACK.
    pub fn commit_unicast_tx(&mut self) -> bool {
        if self.in_deep_sleep || self.awaiting_unicast_ack {
            return false;
        }
        let full = self.full_legal_power_cb();
        let modulus = self.cfg.effective_max_tx_gen() as u16;
        self.active_tx_gen = ((self.active_tx_gen as u16 + 1) % modulus) as u8;
        self.awaiting_unicast_ack = true;
        self.last_tx_power_cb = self.current_power_cb;
        self.last_tx_bypassed = false;
        self.last_tx_ceiling_cb = full;
        true
    }

    /// Commit an accepted safety-bypass TX (`P0Sos`, broadcast beacon, discovery advert).
    ///
    /// ALWAYS records `last_tx_power_cb = full_legal_power_cb()`, `last_tx_bypassed = true`,
    /// and NEVER arms or consumes `awaiting_unicast_ack` or alters unicast TPC state.
    pub fn commit_safety_bypass_tx(&mut self) -> bool {
        if self.in_deep_sleep {
            return false;
        }
        let full = self.full_legal_power_cb();
        self.last_tx_power_cb = full;
        self.last_tx_bypassed = true;
        self.last_tx_ceiling_cb = full;
        true
    }

    /// Explicit zero-mutation marker for a rejected TX attempt (`RegulatoryGate` / `OutputSink`).
    #[inline]
    pub const fn reject_tx_attempt(&self) {}

    /// Explicit zero-mutation marker for a stale, duplicate, or wrong-peer ACK.
    #[inline]
    pub const fn ignore_stale_or_wrong_peer_ack(&self) {}

    /// Receive a matching ACK carrying explicit peer-reported uplink SNR (`adr_tpc_byte != 0`).
    ///
    /// Consumes `awaiting_unicast_ack`, updates exact integer EWMA SNR & PER (`alpha = 1/2`),
    /// applies proactive brownout step-up on weak SNR (`next_snr < floor_base + step_up_margin`),
    /// and enforces safe ADR-before-TPC per-tier hysteresis.
    /// Returns `false` without mutating if in `DeepSleep` or `!awaiting_unicast_ack`.
    pub fn observe_uplink_snr_ack(&mut self, obs_snr_qdb: i16) -> bool {
        if self.in_deep_sleep || !self.awaiting_unicast_ack {
            return false;
        }
        let full = self.full_legal_power_cb();
        let next_snr = ewma_snr(self.ewma_initialized, self.snr_ewma_qdb, obs_snr_qdb);
        let next_per = ewma_per_permille(self.per_permille, 0);
        let per_ok = next_per <= self.cfg.max_per_permille;
        let step_cb = self.cfg.effective_step_cb();
        let stepped_down = self.cfg.clamp_power_cb(
            self.current_power_cb.saturating_sub(step_cb),
            self.reg_max_power_cb,
        );
        let stepped_up = self.cfg.clamp_power_cb(
            self.current_power_cb.saturating_add(step_cb),
            self.reg_max_power_cb,
        );
        let margin = self.cfg.effective_snr_margin_qdb();
        let step_up_thresh = self
            .cfg
            .snr_floor_base_qdb
            .saturating_add(self.cfg.effective_snr_step_up_margin_qdb());
        let base_thresh = self.cfg.snr_floor_base_qdb.saturating_add(margin);
        let fast_thresh = self.cfg.snr_floor_fast_qdb.saturating_add(margin);
        let fast_demote = self.cfg.snr_fast_demote_qdb();
        let hyst = self.cfg.effective_hysteresis_frames();

        if self.is_concentrator_peer {
            self.current_power_cb = full;
            self.adr_tier = TPC_ADR_TIER_BASE;
            self.good_frames = 0;
            self.lease_override_active = false;
        } else if next_snr < step_up_thresh {
            // Proactive brownout protection: demote ADR and step PA power UP.
            self.current_power_cb = stepped_up;
            self.adr_tier = TPC_ADR_TIER_BASE;
            self.good_frames = 0;
            if stepped_up == full {
                self.lease_override_active = false;
            }
        } else if self.adr_tier == TPC_ADR_TIER_FAST {
            if next_snr < fast_demote {
                self.adr_tier = TPC_ADR_TIER_BASE;
                self.good_frames = 0;
            } else if per_ok && next_snr >= fast_thresh {
                let next_good = self.good_frames.saturating_add(1);
                if next_good >= hyst {
                    self.current_power_cb = stepped_down;
                    self.good_frames = 0;
                } else {
                    self.good_frames = next_good;
                }
            } else {
                self.good_frames = 0;
            }
        } else {
            // ADR_TIER_BASE: promote ADR_TIER_FAST before cutting PA power.
            if per_ok && next_snr >= base_thresh {
                let next_good = self.good_frames.saturating_add(1);
                if next_good >= hyst {
                    if next_snr >= fast_thresh {
                        self.adr_tier = TPC_ADR_TIER_FAST;
                    } else {
                        self.current_power_cb = stepped_down;
                    }
                    self.good_frames = 0;
                } else {
                    self.good_frames = next_good;
                }
            } else {
                self.good_frames = 0;
            }
        }

        self.consecutive_misses = 0;
        self.ewma_initialized = true;
        self.snr_ewma_qdb = next_snr;
        self.per_permille = next_per;
        self.awaiting_unicast_ack = false;
        true
    }

    /// Receive a matching ACK with `adr_tpc_byte == 0` (no peer-reported uplink SNR).
    ///
    /// Proves liveness (consumes `awaiting_unicast_ack`, clears `consecutive_misses`,
    /// decays PER), resets `good_frames = 0`, and NEVER steps down power or promotes ADR.
    pub fn observe_ack_no_uplink_snr(&mut self) -> bool {
        if self.in_deep_sleep || !self.awaiting_unicast_ack {
            return false;
        }
        self.good_frames = 0;
        self.consecutive_misses = 0;
        self.per_permille = ewma_per_permille(self.per_permille, 0);
        self.awaiting_unicast_ack = false;
        true
    }

    /// Record a missed ACK / retry for the active unicast TX.
    ///
    /// Consumes `awaiting_unicast_ack`, resets `good_frames = 0`, raises PER EWMA (`1000` sample),
    /// and upon reaching `fail_restore_misses` immediately restores full legal power,
    /// `TPC_ADR_TIER_BASE`, and clears EWMA/lease state.
    pub fn observe_missed_ack(&mut self) -> bool {
        if self.in_deep_sleep || !self.awaiting_unicast_ack {
            return false;
        }
        let full = self.full_legal_power_cb();
        let limit = self.cfg.effective_fail_restore_misses();
        let next_misses = self.consecutive_misses.saturating_add(1);
        let capped = if next_misses >= limit {
            limit
        } else {
            next_misses
        };
        let restore = capped >= limit;
        self.consecutive_misses = capped;
        self.good_frames = 0;
        self.awaiting_unicast_ack = false;
        if restore {
            self.current_power_cb = full;
            self.lease_override_active = false;
            self.adr_tier = TPC_ADR_TIER_BASE;
            self.ewma_initialized = false;
            self.snr_ewma_qdb = self.cfg.snr_floor_base_qdb;
            self.per_permille = 0;
        } else {
            self.per_permille = ewma_per_permille(self.per_permille, 1_000);
        }
        true
    }

    /// Update dynamic regulatory sub-band ceiling (e.g. EU868 `h1.4` `+14 dBm` <-> `h1.7` `+27 dBm`).
    ///
    /// Immediately clamps `current_power_cb <= full_legal_power_cb_for(new_reg_max_cb)` (and
    /// restores full legal power if in concentrator or fail-restore mode). Preserves `last_tx_*`.
    pub fn update_reg_ceiling(&mut self, new_reg_max_cb: i16) -> bool {
        if self.in_deep_sleep
            || self.awaiting_unicast_ack
            || new_reg_max_cb == self.reg_max_power_cb
        {
            return false;
        }
        self.reg_max_power_cb = new_reg_max_cb;
        let new_full = self.full_legal_power_cb();
        let limit = self.cfg.effective_fail_restore_misses();
        self.current_power_cb = if self.is_concentrator_peer || self.consecutive_misses >= limit {
            new_full
        } else {
            self.cfg
                .clamp_power_cb(self.current_power_cb, new_reg_max_cb)
        };
        true
    }

    /// Apply a peer-negotiated `PhyLeaseBody.tx_pwr_dbm` (`docs/11`), strictly clamped to
    /// `[effective_min_power_cb(), full_legal_power_cb()]`.
    ///
    /// On non-concentrator peers, sets `lease_override_active = true` and resets
    /// `good_frames = 0` & `consecutive_misses = 0`.
    pub fn apply_phy_lease_power_cb(&mut self, proposed_cb: i16) -> bool {
        if self.in_deep_sleep || self.awaiting_unicast_ack {
            return false;
        }
        let full = self.full_legal_power_cb();
        if self.is_concentrator_peer {
            self.current_power_cb = full;
            self.lease_override_active = false;
        } else {
            self.current_power_cb = self.cfg.clamp_power_cb(proposed_cb, self.reg_max_power_cb);
            self.lease_override_active = true;
        }
        self.good_frames = 0;
        self.consecutive_misses = 0;
        true
    }

    /// Convenience wrapper accepting whole dBm (`PhyLeaseState.tx_pwr_dbm`).
    #[inline]
    pub fn apply_phy_lease_tx_pwr_dbm(&mut self, tx_pwr_dbm: i8) -> bool {
        self.apply_phy_lease_power_cb((tx_pwr_dbm as i16).saturating_mul(100))
    }

    /// Link or lease timeout: immediately restore full legal power and clear volatile state.
    pub fn timeout_restore(&mut self) -> bool {
        if self.in_deep_sleep {
            return false;
        }
        self.current_power_cb = self.full_legal_power_cb();
        self.lease_override_active = false;
        self.adr_tier = TPC_ADR_TIER_BASE;
        self.good_frames = 0;
        self.consecutive_misses = 0;
        self.ewma_initialized = false;
        self.snr_ewma_qdb = self.cfg.snr_floor_base_qdb;
        self.per_permille = 0;
        self.awaiting_unicast_ack = false;
        true
    }

    /// Switch active tracked peer (including concentrator flag): atomically clears all volatile
    /// TPC/ADR/EWMA/lease state so prior peer margin never leaks.
    pub fn switch_peer(&mut self, new_peer: u32, is_concentrator_peer: bool) -> bool {
        if self.in_deep_sleep {
            return false;
        }
        self.active_peer = new_peer;
        self.is_concentrator_peer = is_concentrator_peer;
        self.current_power_cb = self.full_legal_power_cb();
        self.lease_override_active = false;
        self.adr_tier = TPC_ADR_TIER_BASE;
        self.good_frames = 0;
        self.consecutive_misses = 0;
        self.ewma_initialized = false;
        self.snr_ewma_qdb = self.cfg.snr_floor_base_qdb;
        self.per_permille = 0;
        self.awaiting_unicast_ack = false;
        true
    }

    /// Enter `DeepSleep`: atomically clears all volatile TPC/ADR/EWMA/lease state (`AGENTS.md` §5.4).
    pub fn enter_deep_sleep(&mut self) {
        let full = self.full_legal_power_cb();
        self.current_power_cb = full;
        self.lease_override_active = false;
        self.adr_tier = TPC_ADR_TIER_BASE;
        self.good_frames = 0;
        self.consecutive_misses = 0;
        self.ewma_initialized = false;
        self.snr_ewma_qdb = self.cfg.snr_floor_base_qdb;
        self.per_permille = 0;
        self.awaiting_unicast_ack = false;
        self.in_deep_sleep = true;
        self.last_tx_power_cb = full;
        self.last_tx_bypassed = false;
        self.last_tx_ceiling_cb = full;
    }

    /// Wake from `DeepSleep`: resumes at full legal power and base ADR tier.
    pub fn wake_from_deep_sleep(&mut self) -> bool {
        if !self.in_deep_sleep {
            return false;
        }
        self.current_power_cb = self.full_legal_power_cb();
        self.lease_override_active = false;
        self.adr_tier = TPC_ADR_TIER_BASE;
        self.good_frames = 0;
        self.consecutive_misses = 0;
        self.ewma_initialized = false;
        self.snr_ewma_qdb = self.cfg.snr_floor_base_qdb;
        self.per_permille = 0;
        self.awaiting_unicast_ack = false;
        self.in_deep_sleep = false;
        true
    }

    /// `cold_boot()` / `reset()`: atomically clears all volatile TPC/ADR state from any mode.
    pub fn cold_boot_reset(&mut self, initial_peer: u32) {
        *self = Self::new(self.cfg, initial_peer);
    }

    /// Replace configuration and atomically reset volatile TPC/ADR state (for `reset_with_config`).
    pub fn reset_with_config(&mut self, cfg: LinkTpcConfig, initial_peer: u32) {
        *self = Self::new(cfg, initial_peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_radio_snr_byte_bijection_and_clamping() {
        assert_eq!(decode_single_radio_tpc_snr_qdb(0), None);
        for qdb in SINGLE_RADIO_TPC_SNR_MIN_QDB..=SINGLE_RADIO_TPC_SNR_MAX_QDB {
            let b = encode_single_radio_tpc_snr_byte(qdb);
            assert_ne!(b, 0);
            assert_eq!(decode_single_radio_tpc_snr_qdb(b), Some(qdb));
        }
        assert_eq!(
            decode_single_radio_tpc_snr_qdb(encode_single_radio_tpc_snr_byte(-500)),
            Some(SINGLE_RADIO_TPC_SNR_MIN_QDB)
        );
        assert_eq!(
            decode_single_radio_tpc_snr_qdb(encode_single_radio_tpc_snr_byte(500)),
            Some(SINGLE_RADIO_TPC_SNR_MAX_QDB)
        );
    }

    #[test]
    fn hysteresis_adr_before_tpc_brownout_step_up_and_miss_restore() {
        let mut tpc = LinkTpcOwner::new(LinkTpcConfig::default_eu868_prod(), 1);
        assert_eq!(tpc.current_power_cb(), 1_400);
        assert_eq!(tpc.adr_tier(), TPC_ADR_TIER_BASE);

        // 4 closed-loop TX->ACK at +7 dB (28 qdb: >= 24 base threshold, < 40 fast threshold) -> step down.
        for expected_good in 1..=3 {
            assert!(tpc.commit_unicast_tx());
            assert!(tpc.observe_uplink_snr_ack(28));
            assert_eq!(tpc.good_frames(), expected_good);
            assert_eq!(tpc.current_power_cb(), 1_400);
        }
        assert!(tpc.commit_unicast_tx());
        assert!(tpc.observe_uplink_snr_ack(28));
        assert_eq!(tpc.good_frames(), 0);
        assert_eq!(tpc.current_power_cb(), 1_200);
        assert_eq!(tpc.adr_tier(), TPC_ADR_TIER_BASE);

        // Safety bypass always emits full legal power without altering unicast power or awaiting_unicast_ack.
        assert_eq!(tpc.effective_tx_power_cb(TxPowerClass::SafetyBypass), 1_400);
        assert!(tpc.commit_safety_bypass_tx());
        assert_eq!(tpc.last_tx_power_cb(), 1_400);
        assert!(tpc.last_tx_bypassed());
        assert!(!tpc.awaiting_unicast_ack());
        assert_eq!(tpc.current_power_cb(), 1_200);

        // Brownout weak-SNR ACK (-8 qdb -> EWMA drops below 8 qdb) proactively steps power UP!
        assert!(tpc.commit_unicast_tx());
        assert!(tpc.observe_uplink_snr_ack(-8));
        assert!(tpc.commit_unicast_tx());
        assert!(tpc.observe_uplink_snr_ack(-8));
        assert_eq!(tpc.current_power_cb(), 1_400);
        assert_eq!(tpc.adr_tier(), TPC_ADR_TIER_BASE);
    }
}
