//! Authoritative single-owner RF regulatory gate and DTN airtime reservation controller.
//!
//! Owns the EU868 duty-cycle buckets, US915 FHSS dwell buckets, FHSS hop cursor,
//! and DTN priority airtime bucket/queue. Regulatory admission returns a move-only
//! [`AdmittedTx`] reservation token so `OutputSink` rejection rollback is enforced
//! by the type system rather than ad-hoc manual bucket restoration.

use crate::dtn::{AirtimeBucket, DtnPriorityQueue, DtnQueueItem, Priority};
use crate::persistence::RtcRegulatoryLedger;
use crate::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, is_freq_in_regional_band,
    legal_fhss_channels_for_phy, select_tx_channel, subband_or_ch_for_freq, AirtimeTokenBucket,
    SimRegime,
};
use crate::toa::{phy_toa_us, PhyModulation};

/// Authoritative fail-closed sub-band / FHSS channel resolver.
#[inline]
pub fn resolve_tx_subband_or_ch(
    region: SimRegime,
    bw_khz: u32,
    num_fhss: u8,
    freq_hz: u32,
) -> Option<usize> {
    subband_or_ch_for_freq(region, bw_khz, num_fhss, freq_hz)
}

/// Parameters for a single regulatory admission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegTxRequest {
    pub now_ms: u64,
    pub region: SimRegime,
    pub phy: PhyModulation,
    pub frame_len: usize,
    pub is_discovery: bool,
    pub is_p2_traffic: bool,
    pub nominal_freq_hz: u32,
    pub concentrator_freq_hz: Option<u32>,
    pub effective_tx_power_cb: i32,
    pub antenna_gain_cb: i32,
    pub util_pct: u8,
}

/// Failure reason returned by [`RegulatoryGate::admit_tx`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegReject {
    UnknownOrOutOfBand,
    InvalidChannel,
    ComplianceDenied,
}

/// Move-only reservation token proving a frame passed [`RegulatoryGate::admit_tx`]
/// and charged the corresponding regional airtime bucket / FHSS hop cursor.
///
/// Must be either [`AdmittedTx::commit`]ted once the radio sink accepts the frame
/// or [`AdmittedTx::rollback`]ed if the sink rejects it. Because `AdmittedTx` is
/// neither `Clone` nor `Copy`, a reservation can never be rolled back twice.
///
/// ```compile_fail
/// use meshanthrope_core::agent::regulatory_gate::{AdmittedTx, RegulatoryGate};
///
/// fn double_rollback(gate: &mut RegulatoryGate, tok: AdmittedTx) {
///     let tok2 = tok.clone();
///     tok.rollback(gate);
///     tok2.rollback(gate);
/// }
/// ```
///
/// ```
/// use meshanthrope_core::agent::regulatory_gate::{RegTxRequest, RegulatoryGate};
/// use meshanthrope_core::regulatory::SimRegime;
/// use meshanthrope_core::toa::PhyModulation;
///
/// let mut gate = RegulatoryGate::new(0, 60_000);
/// let tok = gate
///     .admit_tx(RegTxRequest {
///         now_ms: 1_000,
///         region: SimRegime::Us915,
///         phy: PhyModulation::SHORT_FAST,
///         frame_len: 32,
///         is_discovery: false,
///         is_p2_traffic: false,
///         nominal_freq_hz: 906_875_000,
///         concentrator_freq_hz: None,
///         effective_tx_power_cb: 2_000,
///         antenna_gain_cb: 0,
///         util_pct: 10,
///     })
///     .expect("legal US915 TX must be admitted");
/// assert!(tok.toa_ms() >= 1);
/// tok.rollback(&mut gate);
/// ```
#[must_use = "AdmittedTx must be committed after OutputSink acceptance or rolled back on rejection"]
#[derive(Debug, PartialEq, Eq)]
pub struct AdmittedTx {
    phys_freq_hz: u32,
    tx_power_cb: i16,
    toa_us: u64,
    toa_ms: u64,
    region: SimRegime,
    bw_khz: u16,
    subband_or_ch: usize,
    hop_cursor_before: usize,
}

impl AdmittedTx {
    #[inline]
    pub const fn phys_freq_hz(&self) -> u32 {
        self.phys_freq_hz
    }

    /// Regulatory-admitted TX power in centibels (`0.01 dBm`, e.g. `2_000` = `+20.00 dBm`).
    #[inline]
    pub const fn tx_power_cb(&self) -> i16 {
        self.tx_power_cb
    }

    #[inline]
    pub const fn toa_us(&self) -> u64 {
        self.toa_us
    }

    #[inline]
    pub const fn toa_ms(&self) -> u64 {
        self.toa_ms
    }

    /// Consume the reservation after the radio sink accepts `NodeOutput::RadioTx`.
    #[inline]
    pub const fn commit(self) {}

    /// Atomically undo the bucket airtime charge and FHSS hop-cursor advance after
    /// `OutputSink::push` rejects `NodeOutput::RadioTx`.
    pub fn rollback(self, gate: &mut RegulatoryGate) {
        let charged_bucket = match self.region {
            SimRegime::Eu868 => gate.eu_buckets.get_mut(self.subband_or_ch),
            SimRegime::Us915 if self.bw_khz < 500 => {
                gate.us_dwell_buckets.get_mut(self.subband_or_ch)
            }
            _ => None,
        };
        if let Some(bucket) = charged_bucket {
            bucket.used_airtime_us = bucket.used_airtime_us.saturating_sub(self.toa_us);
        }
        gate.fhss_hop_cursor = self.hop_cursor_before;
    }
}

/// Move-only reservation token for DTN priority airtime admission.
#[must_use = "DtnReservation must be committed after TX or rolled back on failure"]
#[derive(Debug, PartialEq, Eq)]
pub struct DtnReservation {
    bucket_before: AirtimeBucket,
}

impl DtnReservation {
    #[inline]
    pub const fn commit(self) {}

    #[inline]
    pub fn rollback(self, gate: &mut RegulatoryGate) {
        gate.dtn_bucket = self.bucket_before;
    }
}

/// Single authoritative owner of regional RF duty-cycle/dwell buckets, FHSS hop cursor,
/// and DTN priority airtime accounting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegulatoryGate {
    eu_last_update_ms: [u64; 8],
    us_dwell_last_update_ms: [u64; 50],
    last_dtn_refill_ms: u64,
    eu_buckets: [AirtimeTokenBucket; 8],
    us_dwell_buckets: [AirtimeTokenBucket; 50],
    fhss_hop_cursor: usize,
    dtn_bucket: AirtimeBucket,
    dtn_queue: DtnPriorityQueue<16>,
}

impl RegulatoryGate {
    pub const fn new(init_hop_cursor: usize, dtn_cap_ms: u32) -> Self {
        Self {
            eu_last_update_ms: [0u64; 8],
            us_dwell_last_update_ms: [0u64; 50],
            last_dtn_refill_ms: 0,
            eu_buckets: default_eu868_buckets(),
            us_dwell_buckets: default_us915_dwell_buckets(),
            fhss_hop_cursor: init_hop_cursor,
            dtn_bucket: AirtimeBucket::new(dtn_cap_ms),
            dtn_queue: DtnPriorityQueue::new(),
        }
    }

    pub fn reset(&mut self, init_hop_cursor: usize, dtn_cap_ms: u32) {
        *self = Self::new(init_hop_cursor, dtn_cap_ms);
    }

    /// Clear volatile queued DTN deferrals on cold boot while preserving bucket state.
    pub fn clear_dtn_queue(&mut self) {
        self.dtn_queue = DtnPriorityQueue::new();
    }

    pub fn refill_dtn(&mut self, now_ms: u64) {
        if now_ms > self.last_dtn_refill_ms {
            let delta = (now_ms - self.last_dtn_refill_ms) as u32;
            self.last_dtn_refill_ms = now_ms;
            self.dtn_bucket.refill(delta / 2);
        }
    }

    pub fn admit_dtn(
        &mut self,
        priority: Priority,
        toa_ms: u32,
        effective_util_pct: u8,
    ) -> Option<DtnReservation> {
        let bucket_before = self.dtn_bucket;
        if self.dtn_bucket.admit(priority, toa_ms, effective_util_pct) {
            Some(DtnReservation { bucket_before })
        } else {
            None
        }
    }

    pub fn enqueue_dtn(
        &mut self,
        priority: Priority,
        toa_ms: u16,
        event_id: u32,
        now_ms: u64,
    ) -> bool {
        self.dtn_queue.enqueue(priority, toa_ms, event_id, now_ms)
    }

    pub fn pop_dtn_admitted(&mut self, util_pct: u8) -> Option<DtnQueueItem> {
        self.dtn_queue.pop_admitted(&mut self.dtn_bucket, util_pct)
    }

    pub fn dtn_queue_is_empty(&self) -> bool {
        self.dtn_queue.is_empty()
    }

    /// Fail-closed regulatory admission gate.
    ///
    /// On `Err(_)`, leaves `fhss_hop_cursor` and all bucket `used_airtime_us` charges
    /// intact (only advancing lazy time decay on the inspected channel).
    /// On `Ok(tok)`, returns a move-only [`AdmittedTx`] token that MUST be committed
    /// or rolled back.
    pub fn admit_tx(&mut self, req: RegTxRequest) -> Result<AdmittedTx, RegReject> {
        let bw_khz = req.phy.bw_khz();
        let num_fhss = legal_fhss_channels_for_phy(req.region, req.phy);
        let nominal_freq = req.concentrator_freq_hz.unwrap_or(req.nominal_freq_hz);

        let hop_cursor_before = self.fhss_hop_cursor;
        let (subband_or_ch, phys_freq_hz) = if req.region == SimRegime::Unknown
            || !is_freq_in_regional_band(req.region, bw_khz as u32, nominal_freq)
        {
            return Err(RegReject::UnknownOrOutOfBand);
        } else if let Some(cf) = req.concentrator_freq_hz {
            let Some(idx) = resolve_tx_subband_or_ch(
                req.region,
                bw_khz as u32,
                if req.region == SimRegime::Eu868 {
                    1
                } else {
                    num_fhss
                },
                cf,
            ) else {
                return Err(RegReject::InvalidChannel);
            };
            (idx, cf)
        } else {
            match req.region {
                SimRegime::Eu868 => {
                    let Some(sb) =
                        resolve_tx_subband_or_ch(SimRegime::Eu868, bw_khz as u32, 1, nominal_freq)
                    else {
                        return Err(RegReject::InvalidChannel);
                    };
                    (sb, nominal_freq)
                }
                SimRegime::Us915 => {
                    let (ch, hop_freq) = select_tx_channel(
                        SimRegime::Us915,
                        req.is_discovery,
                        bw_khz as u32,
                        num_fhss,
                        self.fhss_hop_cursor,
                    );
                    if num_fhss > 1 && bw_khz < 500 {
                        self.fhss_hop_cursor = self.fhss_hop_cursor.wrapping_add(1);
                    }
                    (ch, hop_freq)
                }
                SimRegime::Unknown => return Err(RegReject::UnknownOrOutOfBand),
            }
        };

        let toa_us = phy_toa_us(req.phy, req.frame_len);
        let toa_ms = toa_us.div_ceil(1_000).max(1);

        // Lazy O(1) per-channel bucket decay before check_tx_legal.
        match req.region {
            SimRegime::Eu868 if subband_or_ch < 8 => {
                let prev = self.eu_last_update_ms[subband_or_ch];
                if req.now_ms > prev {
                    self.eu_buckets[subband_or_ch].advance_time_ms(req.now_ms - prev);
                    self.eu_last_update_ms[subband_or_ch] = req.now_ms;
                }
            }
            SimRegime::Us915 if subband_or_ch < 50 => {
                let prev = self.us_dwell_last_update_ms[subband_or_ch];
                if req.now_ms > prev {
                    self.us_dwell_buckets[subband_or_ch].advance_time_ms(req.now_ms - prev);
                    self.us_dwell_last_update_ms[subband_or_ch] = req.now_ms;
                }
            }
            _ => {}
        }

        let Ok(tx_power_cb) = i16::try_from(req.effective_tx_power_cb) else {
            return Err(RegReject::ComplianceDenied);
        };

        if check_tx_legal(
            req.region,
            phys_freq_hz,
            subband_or_ch,
            num_fhss as u16,
            bw_khz,
            toa_us,
            req.effective_tx_power_cb,
            req.antenna_gain_cb,
            req.util_pct,
            req.is_p2_traffic,
            &mut self.eu_buckets,
            &mut self.us_dwell_buckets,
        )
        .is_err()
        {
            return Err(RegReject::ComplianceDenied);
        }

        Ok(AdmittedTx {
            phys_freq_hz,
            tx_power_cb,
            toa_us,
            toa_ms,
            region: req.region,
            bw_khz,
            subband_or_ch,
            hop_cursor_before,
        })
    }

    pub const fn fhss_hop_cursor(&self) -> usize {
        self.fhss_hop_cursor
    }

    pub const fn dtn_bucket(&self) -> AirtimeBucket {
        self.dtn_bucket
    }

    pub const fn eu_buckets(&self) -> &[AirtimeTokenBucket; 8] {
        &self.eu_buckets
    }

    pub const fn us_dwell_buckets(&self) -> &[AirtimeTokenBucket; 50] {
        &self.us_dwell_buckets
    }

    /// Advances all EU868 sub-band buckets to `now_ms` and returns `true` if any sub-band
    /// carries non-zero duty-cycle debt (`used_airtime_us > 0`).
    pub fn has_active_eu868_duty_debt(&mut self, now_ms: u64) -> bool {
        let mut any = false;
        let mut i = 0;
        while i < 8 {
            let prev = self.eu_last_update_ms[i];
            if now_ms > prev {
                self.eu_buckets[i].advance_time_ms(now_ms - prev);
                self.eu_last_update_ms[i] = now_ms;
            }
            if self.eu_buckets[i].used_airtime_us > 0 {
                any = true;
            }
            i += 1;
        }
        any
    }

    /// Non-mutating read-only check for active EU868 duty-cycle debt at `now_ms`.
    pub fn has_active_eu868_duty_debt_peek(&self, now_ms: u64) -> bool {
        let mut i = 0;
        while i < 8 {
            let mut b = self.eu_buckets[i];
            let prev = self.eu_last_update_ms[i];
            if now_ms > prev {
                b.advance_time_ms(now_ms - prev);
            }
            if b.used_airtime_us > 0 {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Snapshots EU868 duty-cycle, US915 dwell, FHSS hop cursor, and DTN bucket state into
    /// a fixed-width [`RtcRegulatoryLedger`] for ESP32 `DeepSleep` retention.
    pub fn save_rtc_ledger(&mut self, now_ms: u64) -> RtcRegulatoryLedger {
        let mut eu_used = [0u32; 8];
        let mut i = 0;
        while i < 8 {
            let prev = self.eu_last_update_ms[i];
            if now_ms > prev {
                self.eu_buckets[i].advance_time_ms(now_ms - prev);
                self.eu_last_update_ms[i] = now_ms;
            }
            eu_used[i] = self.eu_buckets[i].used_airtime_us.min(u32::MAX as u64) as u32;
            i += 1;
        }
        let mut us_used = [0u32; 50];
        let mut ch = 0;
        while ch < 50 {
            let prev = self.us_dwell_last_update_ms[ch];
            if now_ms > prev {
                self.us_dwell_buckets[ch].advance_time_ms(now_ms - prev);
                self.us_dwell_last_update_ms[ch] = now_ms;
            }
            us_used[ch] = self.us_dwell_buckets[ch]
                .used_airtime_us
                .min(u32::MAX as u64) as u32;
            ch += 1;
        }
        self.refill_dtn(now_ms);
        RtcRegulatoryLedger {
            saved_at_ms: now_ms,
            eu_used_airtime_us: eu_used,
            us_dwell_used_us: us_used,
            fhss_hop_cursor: self.fhss_hop_cursor as u32,
            dtn_bucket: self.dtn_bucket,
            last_dtn_refill_ms: self.last_dtn_refill_ms,
        }
    }

    /// Restores [`RtcRegulatoryLedger`] after ESP32 `DeepSleep` wake and decays all buckets
    /// across the elapsed sleep duration `wake_now_ms.saturating_sub(ledger.saved_at_ms)`.
    pub fn restore_rtc_ledger(&mut self, ledger: &RtcRegulatoryLedger, wake_now_ms: u64) {
        let elapsed_ms = wake_now_ms.saturating_sub(ledger.saved_at_ms);
        let mut i = 0;
        while i < 8 {
            self.eu_buckets[i].used_airtime_us = ledger.eu_used_airtime_us[i] as u64;
            if elapsed_ms > 0 {
                self.eu_buckets[i].advance_time_ms(elapsed_ms);
            }
            self.eu_last_update_ms[i] = wake_now_ms;
            i += 1;
        }
        let mut ch = 0;
        while ch < 50 {
            self.us_dwell_buckets[ch].used_airtime_us = ledger.us_dwell_used_us[ch] as u64;
            if elapsed_ms > 0 {
                self.us_dwell_buckets[ch].advance_time_ms(elapsed_ms);
            }
            self.us_dwell_last_update_ms[ch] = wake_now_ms;
            ch += 1;
        }
        self.fhss_hop_cursor = ledger.fhss_hop_cursor as usize;
        self.dtn_bucket = ledger.dtn_bucket;
        self.last_dtn_refill_ms = ledger.last_dtn_refill_ms;
        self.refill_dtn(wake_now_ms);
    }

    #[cfg(any(test, kani))]
    pub fn set_us_dwell_used_for_test(&mut self, ch: usize, last_update_ms: u64, used_us: u64) {
        self.us_dwell_last_update_ms[ch] = last_update_ms;
        self.us_dwell_buckets[ch].used_airtime_us = used_us;
    }

    #[cfg(any(test, kani))]
    pub fn set_eu_used_for_test(&mut self, sb: usize, last_update_ms: u64, used_us: u64) {
        self.eu_last_update_ms[sb] = last_update_ms;
        self.eu_buckets[sb].used_airtime_us = used_us;
    }
}
