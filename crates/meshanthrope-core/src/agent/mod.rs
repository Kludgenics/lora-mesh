//! Pure `#![no_std]` Byte-Only `NodeAgent` Protocol Seam & `AnchorBeaconedAgent`.
//!
//! Zero `std`, zero `alloc`, zero `unsafe`, zero floating-point (`f32`/`f64`).
//! Every RF transmission passes through `DtnPriorityQueue` / `AirtimeBucket` and
//! fail-closed `check_tx_legal` at the exact emitted physical frequency before
//! `NodeOutput::RadioTx` is pushed (`1 <= len <= MAX_INNER_MTU`).
//!
//! Spec: `docs/01`–`docs/15`
//! Formal: `formal/quint/node_agent.qnt`, `crates/meshanthrope-core/src/kani_proofs.rs`

pub mod discovery_join;
#[cfg(any(kani, test))]
pub(crate) mod kani_fixtures;
pub mod leaf_sync;
pub mod link_tpc;
pub mod radio_power;
pub mod regulatory_gate;
pub mod sync_schedule;
pub mod tx_scheduler;
pub mod uplink_attempt;
pub use discovery_join::{
    allow_tracked_anchor_authenticated_advert_update, allow_tracked_anchor_role_update,
    is_protected_anchor, select_tracked_anchor_eviction_victim, ActiveUplinkProtection,
    DiscoveryBeaconPlan, DiscoveryJoinFsm, JoinAckChannel, JoinAckScheduleDecision,
    JoinAckScheduleRequest, JoinAckTimerToken, LeafDiscoveryScanPlan, PendingJoinAck,
    TrackedAnchorSlotView, JOIN_ACK_TIMER_TAG, MAX_PENDING_JOIN_ACKS,
};
pub use leaf_sync::{LeafSyncFsm, LeafSyncMode};
pub use link_tpc::{
    decode_single_radio_tpc_snr_qdb, encode_single_radio_tpc_snr_byte, ewma_per_permille, ewma_snr,
    LinkTpcConfig, LinkTpcOwner, TxPowerClass, SINGLE_RADIO_TPC_SNR_MAX_QDB,
    SINGLE_RADIO_TPC_SNR_MIN_QDB, TPC_ADR_TIER_BASE, TPC_ADR_TIER_FAST,
    TPC_DEFAULT_FAIL_RESTORE_MISSES, TPC_DEFAULT_HYSTERESIS_FRAMES, TPC_DEFAULT_SNR_FLOOR_BASE_QDB,
    TPC_DEFAULT_SNR_FLOOR_FAST_QDB, TPC_DEFAULT_SNR_MARGIN_QDB, TPC_DEFAULT_SNR_STEP_UP_MARGIN_QDB,
    TPC_DEFAULT_STEP_CB, TPC_MAX_PER_PERMILLE, TPC_MIN_POWER_CB,
};
pub use radio_power::{
    AlwaysOnIdleRx, AuxSleepLockKind, CadWakeToken, CompletedTx, PostTxRxPlan, PowerEvalContext,
    RadioController, RadioPowerState, RadioTransitionError, RxKind, RxWindow,
};
pub use regulatory_gate::{AdmittedTx, DtnReservation, RegReject, RegTxRequest, RegulatoryGate};
pub use sync_schedule::{
    compute_lbt_backoff_ms, eu868_cell_home_freq_hz, is_ma_reply_in_cooldown,
    jump_stay_sync_freq_hz, micro_anchor_pull_interval_ms, micro_anchor_reply_freq_hz,
    plan_anchor_flush, plan_leaf_cursor_wait, plan_micro_anchor_flush, post_beacon_sync_slot_ms,
    should_apply_lbt_cad, should_arm_rx_reap_timer, should_suppress_micro_pull, AnchorFlushPlan,
    CoalesceSchedule, LeafCursorWaitPlan, LeafRxPlan, SyncScheduleTuning, EU868_MA_SPLIT_FREQ_A_HZ,
    EU868_MA_SPLIT_FREQ_B_HZ, IMMEDIATE_FLUSH_DELAY_MS, LEAF_SLOT_RX_WINDOW_MS,
    MICRO_ANCHOR_COALESCE_BURST_CAP, MICRO_ANCHOR_COALESCE_DELAY_MS,
};
pub use tx_scheduler::{
    BurstPreemptError, CtrlTxQueue, PendingBurst, TxRejectReason, TxSubmitOutcome,
};
pub use uplink_attempt::{
    AckCheckDecision, DeferredRecordItem, DeferredRecordTable, PendingUplinkTimer,
    UplinkAttemptTable, UplinkFallbackPlan, UplinkPhase, UplinkRetryPlan, UplinkSlot,
    UplinkTableFull,
};
/// Maximum Negentropy Mode-1 split depth before Mode-2 ID-list exchange.
pub const NEG_MODE1_MAX_DEPTH: u8 = 3;
/// Maximum Negentropy Mode-2 reply depth (strictly covers Mode-1 splits at `depth <= 3`
/// so one-way `miss_cnt > 0` requests are never starved, while strictly terminating).
pub const NEG_MODE2_MAX_DEPTH: u8 = 4;

#[cfg(kani)]
pub(crate) use regulatory_gate::resolve_tx_subband_or_ch;
pub use sync::{
    coalesce_cursor_seq, compute_packed_batch_end_seq, resolve_cursor_reply_base, CoalesceWindow,
    CodedRepairPlan, COALESCE_WINDOW_CAP, SINGLE_FRAME_BUNDLE_PAYLOAD_MAX,
};
#[cfg(kani)]
pub(crate) use sync::{decode_varint_u32, encode_varint_u32, zigzag_decode_u32, zigzag_encode_i32};
pub use timers::{evaluate_cursor_sync_timeout, CursorTimeoutDecision};

use crate::boards::BoardTarget;
use crate::codec::{
    decode_frame, encode_frame, BeaconFrame, DataBundleHeader, DataBundleReassembler, FrameHeader,
    HeaderProfile, MsgType, SyncCursorReq, TransportAdapter, BEACON_EXT_LEN, BEACON_MIN_LEN,
    BEACON_STD_LEN, MAX_INNER_MTU, NEGENTROPY_VERSION,
};
use crate::crypto::{
    open_frame_header, seal_frame_header, AeadCipher, CipherSuite, RebootNonceGuard, ReplayWindow,
};
use crate::discovery::{
    drift_guard_ms, required_pow_bits, solve_join_pow, verify_join_pow, JoinAck,
    JoinAdmissionTable, JoinReq, RendezvousPhase, RendezvousState, ScheduledMicroPull,
    SignedDiscoveryAdvert, JOIN_ACK_WITH_HEAD_SEQ_LEN, JOIN_REQ_WITH_ROLE_LEN,
    SIGNED_DISCOVERY_ADVERT_LEN,
};
use crate::dtn::{Priority, P2_UTIL_SUPPRESS_PCT};
use crate::identity::{
    CryptoHash, CryptoVerifier, DeviceCert, DeviceId, DeviceOwnerAcl, OwnerId, OwnerRole,
};
use crate::mailbox::{insert_mailbox_generic, MailboxSlot, RecipientBloom64, RepTier};
use crate::persistence::{
    restore_after_wake, ColdState, TtlLeaseMeta, WakeKind, WarmState, WorkingCellLease,
    MAX_WORKING_CELL_TTL_S,
};
use crate::power::{apply_deep_sleep_amnesia, PowerState, SleepLockTable};
use crate::reconcile::{
    decode_neg_mode1_with_skip, decode_neg_mode2, encode_neg_mode1_with_skip, encode_neg_mode2,
    max_mode2_ids, MicroAnchorProxyPolicy, MmrError, MmrLog, NegMode, NegRangeFp, NegentropyStore,
    NodeRoleKind, SyncItem, MAX_EPOCH_TS_DELTA_MS,
};
use crate::records::{
    encode_inline_record, BodyChunk, BodyReq, RecordEnvelope, RecordIndex, ScopedRecordStore,
    StorePolicy, BODY_REQ_LEN, INLINE_BODY_MAX_LEN, RECORD_FLAG_INLINE_BODY,
};
use crate::regulatory::{legal_fhss_channels_for_phy, select_tx_channel, SimRegime};
use crate::rtc_margin::{
    ClockSource, Confidence, Coverage, LocalGroupSchedule, RtcEstimate, RtcMarginEstimator,
    RtcPolicy, DEFAULT_OBSERVE_MAX_GAP_MS,
};
use crate::state_plane::{LatestStateSlot, LatestStateTable};
use crate::toa::{phy_toa_ms_ceil, BandwidthKhz, PhyModulation, SpreadingFactor};
use crate::ulp::{evaluate_ulp_beacon_check, RtcBeaconCache, UlpWakeDecision};

/// Named key-table entry replacing raw `(u32, [u8; 32], bool)` tuples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeySlot {
    id: u32,
    key: [u8; 32],
}

// Compile-time cross-module wire & timing contracts (AGENTS.md §5.8).
const _: () = assert!(
    SINGLE_FRAME_BUNDLE_PAYLOAD_MAX + crate::codec::DATA_BUNDLE_HDR_LEN
        <= crate::codec::HeaderProfile::Baseline.max_payload()
);
const _: () = assert!(MAX_SLOTTED_BEACON_GUARD_MS <= 2_500);
const _: () = assert!(crate::codec::DATA_BUNDLE_MAX_ITEM_COUNT == 0x3F);

pub const DEFAULT_AGENT_OUT_CAP: usize = 16;
pub const MAX_TRACKED_ANCHORS: usize = 16;
pub const MAX_NEIGHBORS: usize = 16;
pub const MAX_ACTIVE_REASSEMBLERS: usize = 4;
pub const FLAG_BEACON_POST_BCAST: u8 = 0x01;
/// Advertises in `BeaconFrame.ver_flags` that this `HilltopAnchor` is backed by an
/// SX1302/SX1303 multi-channel/multi-SF concentrator (8 simultaneous uplink channels + all SFs).
pub const FLAG_BEACON_CONCENTRATOR: u8 = 0x02;

use crate::wire_intent::{
    decode_decoded_frame, DecodedAppUplink, DecodedBundle, DecodedCursorPull, DecodedDirectData,
    DecodedJoinAck, DecodedJoinRequest, DecodedLinkAck, DecodedNegSync, DecodedWireFrame,
    WireDecodeOutcome, DIRECT_P2P_SUBTYPE_DATA, DIRECT_P2P_SUBTYPE_LINK_ACK, FLAG_BUNDLE_AT_HEAD,
    FLAG_BUNDLE_HANDOFF_SAFE, FLAG_BUNDLE_INTER_ANCHOR, FLAG_BUNDLE_MICRO_ANCHOR_PULL,
    FLAG_BUNDLE_SPARSE_FALLBACK, FLAG_BUNDLE_STATE_SYNC, FLAG_BUNDLE_UPLINK, FLAG_NEG_FERRY,
    FLAG_NEG_INTER_ANCHOR, FLAG_SYNC_MICRO_ANCHOR_PULL, FLAG_SYNC_SENDER_MICRO_ANCHOR,
    NEG_SUBTYPE_IBLT_20, PROTO_VER_BASELINE, PROTO_VER_SCOPED_AEAD,
};
const BUNDLE_PAD_RECORD_V1: u8 = 0xFE;

const DEFAULT_RECORD_ARENA_BYTES: usize = 1024;
const MAX_SCOPE_KEYS: usize = 4;
const MAX_PEER_PUBKEYS: usize = 4;
const MAX_PENDING_BODY_FETCHES: usize = 8;
const MAX_LOCAL_GROUPS: usize = 2;
/// Maximum one-sided guard band (ms) for slotted hilltop beacon wakes.
/// Bounds uncalibrated RC fallback (`70,000 ppm`) so leaves never hold multi-second continuous RX
/// while giving `CalibratedRc` (`5,000 ppm`, `702 ms` at `70 s`) full lock headroom.
pub const MAX_SLOTTED_BEACON_GUARD_MS: u64 = 2_500;

/// Move-only capability token proving the radio TX slot is currently idle (`!radio.tx_active()`).
///
/// Consumed by `try_transmit_immediate_frame` so multi-chunk `DataBundle` bursts can **never**
/// fall back into `ctrl_queue` when busy (preventing duplicate chunk-0 transmissions at compile time).
///
/// ```compile_fail
/// use meshanthrope_core::agent::TxIdlePermit;
/// // Private field prevents forging a TX-idle permit without checking `radio.tx_active()`.
/// let _forged = TxIdlePermit(());
/// ```
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct TxIdlePermit(());

/// Move-only capability token proving `enable_fsk_local == true` in `AnchorAgentConfig`.
///
/// Required to select `PhyModulation::FSK_50K`, making unauthorized FSK emission a compile error.
///
/// ```compile_fail
/// use meshanthrope_core::agent::FskLocalPermit;
/// // Private field prevents forging an FSK permit when `enable_fsk_local == false`.
/// let _forged = FskLocalPermit(());
/// ```
///
/// ```
/// use meshanthrope_core::agent::AnchorAgentConfig;
/// use meshanthrope_core::reconcile::NodeRoleKind;
/// let mut cfg = AnchorAgentConfig::default_eu868(1, 0, NodeRoleKind::HilltopAnchor);
/// cfg.enable_fsk_local = false;
/// assert!(cfg.fsk_local_permit().is_none());
/// cfg.enable_fsk_local = true;
/// assert!(cfg.fsk_local_permit().is_some());
/// ```
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct FskLocalPermit(());

/// Pure adaptive/local link PHY selection owner.
/// Gates `PhyModulation::FSK_50K` strictly on a minted [`FskLocalPermit`] across all regions and modes.
#[inline]
pub(crate) fn select_adaptive_link_phy(
    region: SimRegime,
    base_phy: PhyModulation,
    enable_adaptive_phy: bool,
    enable_eu_sf7_upshift: bool,
    fsk_permit: Option<FskLocalPermit>,
    snr_db_x4: i16,
    snr_margin_qdb: i16,
) -> PhyModulation {
    let margin = snr_margin_qdb.clamp(-16, 32);
    let fsk_thresh = 48i16.saturating_add(margin);
    if !enable_adaptive_phy {
        return if fsk_permit.is_some() && snr_db_x4 >= fsk_thresh {
            PhyModulation::FSK_50K
        } else {
            base_phy
        };
    }
    match region {
        SimRegime::Us915 => {
            if fsk_permit.is_some() && snr_db_x4 >= fsk_thresh {
                PhyModulation::FSK_50K
            } else if snr_db_x4 >= 4i16.saturating_add(margin) {
                PhyModulation::SHORT_TURBO
            } else if snr_db_x4 >= -22 {
                PhyModulation::SHORT_FAST
            } else {
                PhyModulation::SF8_250
            }
        }
        SimRegime::Eu868 => {
            if fsk_permit.is_some() && snr_db_x4 >= fsk_thresh {
                PhyModulation::FSK_50K
            } else if enable_eu_sf7_upshift && snr_db_x4 >= margin {
                PhyModulation::SHORT_FAST
            } else {
                base_phy
            }
        }
        SimRegime::Unknown => base_phy,
    }
}

/// Fold a new broadcast `CursorReply` request `(base_seq, end_seq, burst_cap)` into an active
/// mid-chunk broadcast `CursorReply` without clearing or disturbing `chunk` (`idx > 0`).
pub(crate) fn fold_broadcast_cursor_progress(
    cur_base_seq: &mut u32,
    target_end_seq: &mut u32,
    remaining_cap: &mut u16,
    base_seq: u32,
    end_seq: u32,
    burst_cap: usize,
) {
    if base_seq < *cur_base_seq {
        *cur_base_seq = base_seq;
    }
    if end_seq > *target_end_seq {
        *target_end_seq = end_seq;
    }
    let cap_u16 = burst_cap.min(u16::MAX as usize) as u16;
    if cap_u16 > *remaining_cap {
        *remaining_cap = cap_u16;
    }
}

/// Maximum active-chat continuous `RxListen` hold window (`180_000` ms = 3 min).
pub const MAX_ACTIVE_CHAT_HOLD_MS: u64 = 180_000;
/// Single source of truth for `> INLINE_BODY_MAX_LEN` `BODY_REQ` / `BODY_CHUNK` timing.
pub const BODY_FETCH_TIMEOUT_MS: u64 = 2_200;
pub const BODY_FETCH_RX_LISTEN_MS: u64 = 2_400;
pub const BODY_SERVE_RX_LISTEN_MS: u64 = 4_500;
pub const BODY_FETCH_MAX_RETRIES: u8 = 2;
/// Single source of truth for multi-chunk `DataBundle` payload assembly / unpack arena capacity.
pub(crate) const MAX_BUNDLE_PAYLOAD_BYTES: usize = 384;

/// Authoritative `!at_head` `DataBundle` continuation `RxListen` extension (ms).
///
/// Multi-chunk (`total_chunks > 1`, `384 B` = 2 LoRa frames + `BurstPump`) bursts require
/// `1_200 ms` on slotted leaves so the leaf does not fall asleep mid-burst; single-frame
/// bundles and CAD-wake radios (which wake on preamble) only need `450 ms`.
pub const fn compute_continuation_rx_ext_ms(is_multi_chunk: bool, enable_cad_wake: bool) -> u64 {
    if is_multi_chunk && !enable_cad_wake {
        1_200
    } else {
        450
    }
}

const ITEM_FLAG_IS_PLI: u8 = 0x04;
const ITEM_FLAG_SUPERSEDED: u8 = 0x08;

const TIMER_TAG_CTRL_PUMP: u16 = 2;
const TIMER_TAG_BODY_FETCH_TIMEOUT: u16 = 3;
const TIMER_TAG_BACKBONE_START: u16 = 4;
const TIMER_TAG_BACKBONE_END: u16 = 5;
const TIMER_TAG_SYNC_SLOT_WAKE: u16 = 6;
const TIMER_TAG_JOIN_ACK_REPLY: u16 = JOIN_ACK_TIMER_TAG;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioMode {
    Sleep,
    Cad,
    RxListen {
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
    },
}

/// A node-local identifier echoed by the driver when a transmission completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TxId(u64);

impl TxId {
    pub const fn from_sequence(sequence: u64) -> Self {
        Self(sequence)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

/// Identifies one pending reconciliation burst for its pump timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BurstId(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimerId {
    BeaconTick,
    PostBeaconBroadcast {
        beacon_tx: TxId,
    },
    FlushCoalescedSync,
    DiscoveryBeaconTick,
    DiscoveryScan,
    LeafCursorSync {
        peer_cell: CellId,
        attempt: u8,
    },
    CursorSyncTimeout {
        peer_cell: CellId,
        request_tx: TxId,
        attempt: u8,
    },
    BurstPump {
        burst: BurstId,
    },
    EndDiscoveryWindow {
        until_ms: u64,
    },
    MicroAnchorPull {
        peer_cell: CellId,
        attempt: u8,
        periodic: bool,
    },
    MicroAnchorUpstreamSync,
    InterAnchorSync,
    FerrySync,
    AppOriginRetry {
        event_id: u32,
        attempt: u8,
        gen: u32,
    },
    UplinkAckCheck {
        event_id: u32,
        attempt: u8,
        gen: u32,
    },
    P2pFallbackCheck {
        event_id: u32,
        gen: u32,
    },
    DtnDrain,
    SleepLockReap,
    CadPoll {
        wake_until_ms: u64,
    },
    ActiveChatEnd {
        until_ms: u64,
    },
    LocalGroupWake {
        scope_id: u32,
    },
    Custom {
        tag: u16,
        arg: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerSource {
    Mains,
    Battery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeInput<'a> {
    Timer {
        now_ms: u64,
        timer_id: TimerId,
    },
    RecordTx {
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        index: RecordIndex,
        body: &'a [u8],
    },
    RadioRx {
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        rssi_dbm: i16,
        snr_db_x4: i16,
        bytes: &'a [u8],
    },
    TxDone {
        now_ms: u64,
        tx_id: TxId,
    },
    /// Hardware carrier-detect / preamble wake while the radio is armed in `RadioMode::Cad`.
    CadActivity {
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
    },
    /// Live sleep-clock state update pushed by `hypnos` (firmware) or `SimDevice` (`mesh-sim`)
    /// after oscillator discovery or periodic RC calibration (`RC_CAL_HOOK_ID`).
    ClockSourceUpdated {
        now_ms: u64,
        clock_source: ClockSource,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkDeliveryStatus {
    /// Confirmed on a hilltop anchor (or P2P recipient) via `LinkAck`.
    Acked,
    /// Exhausted all `AppOriginRetry` attempts without receiving a `LinkAck`.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum NodeOutput {
    RadioTx {
        tx_id: TxId,
        freq_hz: u32,
        phy: PhyModulation,
        /// Regulatory-admitted TX power in centibels (`0.01 dBm`, e.g. `2_000` = `+20.00 dBm`),
        /// emitted directly from [`AdmittedTx::tx_power_cb`].
        tx_power_cb: i16,
        bytes: [u8; MAX_INNER_MTU],
        len: usize,
    },
    SetRadioMode(RadioMode),
    SetTimer {
        at_ms: u64,
        timer_id: TimerId,
    },
    RecordDeliver {
        event_id: u32,
        envelope: RecordEnvelope,
    },
    /// Emitted when an anchor pruned history older than the leaf's cursor while offline,
    /// snapping the leaf forward from `skipped_from_seq` to `skipped_to_seq`.
    HistoryGap {
        cell_id: u32,
        skipped_from_seq: u32,
        skipped_to_seq: u32,
    },
    /// Emitted when a `> 160 B` record's `BODY_REQ` fetch exhausts retries and is dropped,
    /// allowing the UI to render a missing-body placeholder or offer manual retry.
    RecordBodyMissing {
        index: RecordIndex,
    },
    /// Emitted when an originated `RecordTx` uplink is confirmed (`Acked`) or
    /// exhausts retries (`Failed`).
    UplinkStatus {
        event_id: u32,
        status: UplinkDeliveryStatus,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxReceipt {
    pub tx_id: TxId,
    pub toa_ms: u64,
}

pub trait OutputSink {
    /// Accept an output, or return `false` without enqueueing it if capacity is exhausted.
    fn push(&mut self, output: NodeOutput) -> bool;
}

pub struct AgentOutputBuf<const N: usize> {
    items: [Option<NodeOutput>; N],
    len: usize,
    dropped: usize,
}

impl<const N: usize> AgentOutputBuf<N> {
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    pub fn as_slice(&self) -> &[Option<NodeOutput>] {
        &self.items[..self.len]
    }

    pub fn iter(&self) -> impl Iterator<Item = &NodeOutput> {
        self.items[..self.len].iter().flatten()
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    pub fn clear(&mut self) {
        let mut i = 0;
        while i < self.len {
            self.items[i] = None;
            i += 1;
        }
        self.len = 0;
        self.dropped = 0;
    }
}

impl<const N: usize> Default for AgentOutputBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> OutputSink for AgentOutputBuf<N> {
    fn push(&mut self, output: NodeOutput) -> bool {
        if self.len >= N {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.items[self.len] = Some(output);
        self.len += 1;
        true
    }
}

/// Read-only, per-node local traffic classification for simulator telemetry & UI rendering.
/// MUST NEVER be forwarded to or inspected by any other node's `NodeAgent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxTrafficClass {
    Beacon,
    Discovery,
    P0,
    P1,
    P2,
    ControlSync,
    Flood,
    Ferry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxTelemetry {
    pub class: TxTrafficClass,
    pub dst_uid: Option<u32>,
    pub is_discovery: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentStats {
    pub ulp_silent_skips: u64,
    pub ulp_main_wakes: u64,
    pub drift_sync_losses: u64,
    pub spam_rejected: u64,
    pub legal_tx_blocked: u64,
    pub ctrl_queue_full_drops: u64,
    pub phy_lease_rejected: u64,
    pub radio_output_rejected: u64,
    pub anchor_switches: u64,
    pub cursor_timeouts: u64,
    pub sack_repairs_sent: u64,
    pub sack_repairs_decoded: u64,
}

impl AgentStats {
    pub const fn new() -> Self {
        Self {
            ulp_silent_skips: 0,
            ulp_main_wakes: 0,
            drift_sync_losses: 0,
            spam_rejected: 0,
            legal_tx_blocked: 0,
            ctrl_queue_full_drops: 0,
            phy_lease_rejected: 0,
            radio_output_rejected: 0,
            anchor_switches: 0,
            cursor_timeouts: 0,
            sack_repairs_sent: 0,
            sack_repairs_decoded: 0,
        }
    }
}

pub trait NodeAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink);

    /// Optional read-only local classification of the most recently emitted `RadioTx`.
    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        None
    }

    /// Optional read-only local counters (never shared across nodes or used for routing).
    fn telemetry_stats(&self) -> AgentStats {
        AgentStats::default()
    }
}

/// Mutually exclusive inter-anchor set-reconciliation protocol (`sync.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterAnchorReconcileMode {
    /// Classic range-splitting `Negentropy-LoRa (0x61)`.
    Negentropy,
    /// Unfiltered 1-RTT 20-cell IBLT (`0x63`, 185 B).
    UnfilteredIblt20,
    /// Scope-filtered & watermark-fenced 1-RTT 20-cell IBLT (`0x64`, 197 B).
    ScopedIblt20,
    /// Integer-only streaming Rateless IBLT (`0x65`, 8-symbol initial + continuation).
    RatelessIblt,
}

impl InterAnchorReconcileMode {
    pub const fn uses_iblt(self) -> bool {
        !matches!(self, Self::Negentropy)
    }
}

/// Mutually exclusive multi-chunk `DataBundle` parity coding mode (`sync.rs`).
/// Orthogonal to `enable_sack_rlnc` (SACK-driven 1-TX IDNC coded repair).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkParityMode {
    /// Systematic chunks only (no parity tail).
    None,
    /// Patent-free Single-Parity XOR FEC chunk appended to multi-chunk bundles (`total >= 2`).
    XorFec,
    /// GF(256) Random Linear Network Coding (RLNC) coded parity chunk (`total in 2..=4`).
    RlncBroadcast,
}

/// Regional channel / frequency-reuse plan (`sync.rs`, `rx.rs`, `tx.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionalChannelPlan {
    /// US915 50-channel FHSS / 500 kHz DTS.
    Us915Fhss,
    /// EU868 `h1.7` single wide channel (`869.525 MHz`).
    Eu868H17Single,
    /// EU868 `h1.7` split MicroAnchor reply channels (`869.4625` / `869.5875 MHz`; requires `bw_khz <= 125`).
    Eu868H17MaSplit125k,
    /// EU868 `h1.7` dual-cell frequency reuse + 2-slot Jump-Stay (`869.4625` / `869.5875 MHz`; requires `bw_khz <= 125`).
    Eu868H17DualCell125k,
}

impl RegionalChannelPlan {
    pub const fn is_eu_ma_split_ch(self) -> bool {
        matches!(self, Self::Eu868H17MaSplit125k)
    }

    pub const fn is_eu_h17_dual_cell(self) -> bool {
        matches!(self, Self::Eu868H17DualCell125k)
    }
}

/// Simulator-only runtime hooks (zeroed / disabled on production MCU firmware).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimRuntimeHooks {
    /// Optional simulation horizon in ms (`0` = unbounded production runtime).
    pub sim_duration_ms: u64,
    /// Optional beacon emission cap for short simulation runs (`0` = unbounded).
    pub max_beacons_in_sim: u32,
    /// Spammer workload test flag (always `false` on production firmware).
    pub is_spammer: bool,
    /// Simulator-only CPU speedup skipping `JoinReq` Hashcash PoW (always `false` on firmware).
    pub skip_join_pow: bool,
}

impl SimRuntimeHooks {
    /// Production MCU firmware defaults: unbounded runtime, zero spammer bypass,
    /// mandatory real Hashcash PoW on `JoinReq`.
    pub const PRODUCTION: Self = Self {
        sim_duration_ms: 0,
        max_beacons_in_sim: 0,
        is_spammer: false,
        skip_join_pow: false,
    };
}

/// Explicit validation error for incompatible `AnchorAgentConfig` combinations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigValidationError {
    /// `channel_plan` does not match `region` (`Us915Fhss` vs `Eu868*`).
    ChannelPlanRegionMismatch,
    /// `Eu868H17MaSplit125k` or `Eu868H17DualCell125k` requires `base_phy.bw_khz() <= 125`.
    SplitChannelRequiresNarrowPhy,
    /// `ScopedIblt20` or `RatelessIblt` requires `enable_scoped_sync == true`.
    ScopedReconcileRequiresScopedSync,
    /// `enable_eu_sf7_upshift` is only valid on `SimRegime::Eu868`.
    EuSf7UpshiftRequiresEu868,
}

/// Private-field validated witness wrapping an `AnchorAgentConfig` that passed
/// [`AnchorAgentConfig::validate`].
///
/// Direct tuple construction is forbidden at compile time:
///
/// ```compile_fail
/// use meshanthrope_core::agent::{AnchorAgentConfig, ValidatedAnchorAgentConfig};
/// use meshanthrope_core::reconcile::NodeRoleKind;
///
/// let cfg = AnchorAgentConfig::default_us915(1, 0, NodeRoleKind::BatteryLeaf);
/// let _forged = ValidatedAnchorAgentConfig(cfg);
/// ```
///
/// Construct via [`ValidatedAnchorAgentConfig::try_new`] or
/// [`AnchorAgentConfig::into_validated`]:
///
/// ```
/// use meshanthrope_core::agent::{AnchorAgentConfig, ValidatedAnchorAgentConfig};
/// use meshanthrope_core::reconcile::NodeRoleKind;
///
/// let cfg = AnchorAgentConfig::default_us915(1, 0, NodeRoleKind::BatteryLeaf);
/// let validated = ValidatedAnchorAgentConfig::try_new(cfg).expect("default_us915 is valid");
/// assert_eq!(validated.inner().node_uid, 1);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedAnchorAgentConfig(AnchorAgentConfig);

impl ValidatedAnchorAgentConfig {
    /// Validate `cfg` and mint a `ValidatedAnchorAgentConfig` witness.
    pub const fn try_new(cfg: AnchorAgentConfig) -> Result<Self, ConfigValidationError> {
        match cfg.validate() {
            Ok(()) => Ok(Self(cfg)),
            Err(err) => Err(err),
        }
    }

    /// Borrow the validated configuration read-only.
    pub const fn inner(&self) -> &AnchorAgentConfig {
        &self.0
    }

    /// Unwrap the inner `AnchorAgentConfig`.
    pub const fn into_inner(self) -> AnchorAgentConfig {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorAgentConfig {
    pub node_uid: u32,
    pub node_idx: u16,
    pub role: NodeRoleKind,
    pub board: BoardTarget,
    pub power_source: PowerSource,
    pub join_time_ms: u64,
    pub region: SimRegime,
    pub base_phy: PhyModulation,
    pub working_freq_hz: u32,
    pub discovery_freq_hz: u32,
    pub tx_power_cb: i32,
    pub antenna_gain_cb: i32,
    pub xtal_ppm: u32,
    pub beacon_interval_s: u64,
    pub beacon_slot_offset_ms: u64,
    pub inter_anchor_sync_interval_s: u64,
    pub upstream_sync_interval_s: u64,
    pub ferry_sync_interval_ms: u64,
    pub bundle_max_items_per_frame: usize,
    pub bundle_burst_cap: usize,
    pub ma_bundle_burst_cap: usize,
    pub disc_dwell_ms: u32,
    pub p2_suppress_util_pct: u8,
    pub neg_mode1_split_k: usize,
    pub tdma_overlap_beacons: u8,
    pub enable_cell_tdma: bool,
    pub enable_uplink_ack: bool,
    pub enable_adaptive_phy: bool,
    pub enable_fsk_local: bool,
    pub enable_cad_wake: bool,
    pub cad_wake_window_ms: u64,
    pub cad_wake_cooldown_ms: u64,
    pub cursor_backoff_base_ms: u64,
    pub cursor_backoff_snr_scale_ms: u64,
    pub anchor_hyst_db_x4: i16,
    pub uplink_retry_limit: u8,
    pub p2_defer_backoff_ms: u64,
    pub direct_p2p_snr_margin_db_x4: i16,
    pub alligator_cooldown_ms: u64,
    /// Optional automatic Active Chat `RxListen` hold duration (ms) armed when a battery leaf
    /// transmits a record (`0` disables auto-hold; host can always call `enter_active_chat`).
    pub active_chat_hold_ms: u32,
    /// Explicit oscillator/clock source (`Xtal32k`, `CalibratedRc`, or `UncalibratedRc`) used to
    /// size beacon & local-group wake guard bands.
    pub clock_source: ClockSource,
    /// Feature A: broadcast rotating 16-bucket `LatestStateTable` slices during `InterAnchorSync`.
    pub enable_inter_anchor_state_sync: bool,
    /// Feature A: max `LatestStateSlot` entries packed per inter-anchor state-sync burst (`4..=24`).
    pub state_sync_max_items: u8,
    /// Feature B: time-sliced fast broadcast backbone window between `HilltopAnchor`s.
    pub enable_fast_backbone: bool,
    /// Feature B: `0 = ShortTurbo (SF7/500kHz)`, `1 = Fsk50k (50 kbps)`.
    pub backbone_phy_mode: u8,
    /// Feature B: synchronized backbone period (ms, clamped `>= 4_000`).
    pub backbone_period_ms: u32,
    /// Feature B: synchronized backbone window duration (ms, clamped `400..=3_000`).
    pub backbone_window_ms: u16,
    /// Feature C: interest-scoped sync circuit pruning & "I care about this" priority elevation.
    pub enable_sync_circuit: bool,
    /// Feature C: channel utilization % threshold above which off-circuit items are deprioritized.
    pub circuit_p2_suppress_util_pct: u8,
    /// Feature D: compact zig-zag varint + origin back-ref `DataBundle` wire packing (`0xFD`).
    pub enable_compact_bundle: bool,
    /// Mutually exclusive multi-chunk `DataBundle` parity coding mode (`None | XorFec | RlncBroadcast`).
    pub chunk_parity_mode: ChunkParityMode,
    /// Mutually exclusive inter-anchor set-reconciliation protocol (`Negentropy | UnfilteredIblt20 | ScopedIblt20 | RatelessIblt`).
    pub reconcile_mode: InterAnchorReconcileMode,
    /// SACK-driven GF(256) IDNC Coded Repair for anchor-to-leaf downlinks (orthogonal to `chunk_parity_mode`).
    pub enable_sack_rlnc: bool,
    /// Opt-in coalescing schedule for `SyncCursorReq` -> broadcast `DataBundle` replies.
    pub coalesce_schedule: CoalesceSchedule,
    /// Opt-in `MicroAnchor` broadcast coalescing + periodic pull cadence.
    pub enable_ma_coalesce: bool,
    /// Opt-in EU868 `SF7 / 250 kHz` (`SHORT_FAST`) adaptive PHY upshift on high-SNR `MicroAnchor` leased pulls.
    pub enable_eu_sf7_upshift: bool,
    /// Validated regional channel / frequency-reuse plan (`Us915Fhss | Eu868H17Single | Eu868H17MaSplit125k | Eu868H17DualCell125k`).
    pub channel_plan: RegionalChannelPlan,
    /// Extracted Optuna knob: `Immediate` mode anchor flush delay (`50..=2_000 ms`, default `350`).
    pub immediate_flush_delay_ms: u64,
    /// Extracted Optuna knob: `MicroAnchor` coalescing delay (`50..=1_500 ms`, default `250`).
    pub micro_anchor_coalesce_delay_ms: u64,
    /// Extracted Optuna knob: minimum periodic `MicroAnchorPull` cadence in ms (`0` = regional default).
    pub micro_pull_min_interval_ms: u64,
    /// Extracted Optuna knob: leaf `PostBeaconSlot` RX listen window (`400..=3_000 ms`, default `1_500`).
    pub leaf_slot_rx_window_ms: u64,
    /// Extracted Optuna knob: quarter-dB SNR margin offset applied to `select_adaptive_link_phy` upshifts (`-16..=32`, default `0`).
    pub adaptive_phy_snr_margin_qdb: i16,
    /// Path-1 Optuna knob: minimum cooldown between consecutive `MicroAnchor` `DataBundle` replies (`0` = off, `0..=30_000 ms`).
    pub ma_reply_cooldown_ms: u64,
    /// Path-1 Optuna knob: suppress `MicroAnchorPull` whenever the leaf has heard a `HilltopAnchor` beacon within `3×` `beacon_interval_s` (default `false`).
    pub ma_suppress_when_hilltop_heard: bool,
    /// Phase 0A: Opt-in scope-filtered `SyncCursorReq` and anchor downlink `DataBundle`s.
    pub enable_scoped_sync: bool,
    /// Subscribed `ScopeMask64` for this node (leaves propagate this in `SyncCursorReq` when
    /// `enable_scoped_sync == true`; anchors default to `ScopeMask64::ALL` and learn cell demand
    /// dynamically over RF).
    pub local_scope_mask: crate::iblt::ScopeMask64,
    /// Standalone hardware flag (outside Optuna): `true` on `HilltopAnchor` backed by an SX1302
    /// multi-channel/multi-SF LoRaWAN concentrator + UDP forwarder.
    pub is_concentrator: bool,
    /// MA-65: Opt-in closed-loop single-radio adaptive TX power (TPC) & ADR hysteresis.
    /// Default `false` so existing behavior is bit-for-bit preserved when disabled.
    pub enable_tpc: bool,
    /// MA-65: Target SNR margin above demod floor in quarter-dB (`0..=64`, default `24` = `+6.0 dB`).
    pub tpc_target_snr_margin_qdb: i16,
    /// MA-65: Minimum TX power floor in dBm (`2..=22`, default `2` = `+2 dBm`).
    pub tpc_min_power_dbm: i8,
    /// MA-65: Power step-down increment in dB (`1..=6`, default `2` = `2 dB`).
    pub tpc_step_db: u8,
    /// MA-65: Consecutive qualifying ACKs required before stepping down (`1..=16`, default `4`).
    pub tpc_hysteresis_frames: u8,
    /// MA-65: Consecutive missed ACKs/retries triggering immediate full-power restore (`1..=8`, default `2`).
    pub tpc_fail_restore_misses: u8,
    /// Simulator-only runtime hooks (`SimRuntimeHooks::PRODUCTION` on real MCU firmware).
    pub sim: SimRuntimeHooks,
}

impl AnchorAgentConfig {
    /// Validate cross-field regional, PHY bandwidth, and reconciliation invariants.
    pub const fn validate(&self) -> Result<(), ConfigValidationError> {
        let plan_ok = matches!(
            (self.region, self.channel_plan),
            (SimRegime::Us915, RegionalChannelPlan::Us915Fhss)
                | (
                    SimRegime::Eu868,
                    RegionalChannelPlan::Eu868H17Single
                        | RegionalChannelPlan::Eu868H17MaSplit125k
                        | RegionalChannelPlan::Eu868H17DualCell125k,
                )
        );
        if !plan_ok {
            return Err(ConfigValidationError::ChannelPlanRegionMismatch);
        }
        if matches!(
            self.channel_plan,
            RegionalChannelPlan::Eu868H17MaSplit125k | RegionalChannelPlan::Eu868H17DualCell125k
        ) && self.base_phy.bw_khz() > 125
        {
            return Err(ConfigValidationError::SplitChannelRequiresNarrowPhy);
        }
        if matches!(
            self.reconcile_mode,
            InterAnchorReconcileMode::ScopedIblt20 | InterAnchorReconcileMode::RatelessIblt
        ) && !self.enable_scoped_sync
        {
            return Err(ConfigValidationError::ScopedReconcileRequiresScopedSync);
        }
        if self.enable_eu_sf7_upshift && !matches!(self.region, SimRegime::Eu868) {
            return Err(ConfigValidationError::EuSf7UpshiftRequiresEu868);
        }
        Ok(())
    }

    /// Validate `self` and return a compile-time-checked [`ValidatedAnchorAgentConfig`].
    pub const fn into_validated(self) -> Result<ValidatedAnchorAgentConfig, ConfigValidationError> {
        ValidatedAnchorAgentConfig::try_new(self)
    }

    pub const fn default_board_for_role(role: NodeRoleKind) -> BoardTarget {
        match role {
            NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor => {
                BoardTarget::XiaoEsp32S3WioSx1262
            }
            NodeRoleKind::MobileFerry => BoardTarget::LilyGoTBeam,
            NodeRoleKind::BatteryLeaf => BoardTarget::XiaoNrf52840Sx1262,
        }
    }

    pub const fn default_power_for_role(role: NodeRoleKind) -> PowerSource {
        match role {
            NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor => PowerSource::Mains,
            NodeRoleKind::MobileFerry | NodeRoleKind::BatteryLeaf => PowerSource::Battery,
        }
    }

    pub const fn default_us915(node_uid: u32, node_idx: u16, role: NodeRoleKind) -> Self {
        Self {
            node_uid,
            node_idx,
            role,
            board: Self::default_board_for_role(role),
            power_source: Self::default_power_for_role(role),
            join_time_ms: 0,
            region: SimRegime::Us915,
            base_phy: PhyModulation::SHORT_FAST,
            working_freq_hz: 906_875_000,
            discovery_freq_hz: 906_875_000,
            tx_power_cb: 2_000,
            antenna_gain_cb: 0,
            xtal_ppm: 30,
            beacon_interval_s: 70,
            beacon_slot_offset_ms: 0,
            inter_anchor_sync_interval_s: 22,
            upstream_sync_interval_s: 16,
            ferry_sync_interval_ms: 18_000,
            bundle_max_items_per_frame: 18,
            bundle_burst_cap: 80,
            ma_bundle_burst_cap: 28,
            disc_dwell_ms: 1_100,
            p2_suppress_util_pct: 45,
            neg_mode1_split_k: 6,
            tdma_overlap_beacons: 2,
            enable_cell_tdma: true,
            enable_uplink_ack: true,
            enable_adaptive_phy: false,
            enable_fsk_local: false,
            enable_cad_wake: false,
            cad_wake_window_ms: 120,
            cad_wake_cooldown_ms: 1_500,
            cursor_backoff_base_ms: 120,
            cursor_backoff_snr_scale_ms: 15,
            anchor_hyst_db_x4: 24, // 6.0 dB
            uplink_retry_limit: 3,
            p2_defer_backoff_ms: 2_500,
            direct_p2p_snr_margin_db_x4: 16, // 4.0 dB
            alligator_cooldown_ms: 30_000,
            active_chat_hold_ms: 5_000,
            clock_source: ClockSource::Xtal32k { ppm: 30 },
            enable_inter_anchor_state_sync: false,
            state_sync_max_items: 12,
            enable_fast_backbone: false,
            backbone_phy_mode: 0,
            backbone_period_ms: 15_000,
            backbone_window_ms: 1_500,
            enable_sync_circuit: false,
            circuit_p2_suppress_util_pct: 30,
            enable_compact_bundle: true,
            chunk_parity_mode: ChunkParityMode::None,
            reconcile_mode: InterAnchorReconcileMode::UnfilteredIblt20,
            enable_sack_rlnc: true,
            coalesce_schedule: CoalesceSchedule::Immediate,
            enable_ma_coalesce: false,
            enable_eu_sf7_upshift: false,
            channel_plan: RegionalChannelPlan::Us915Fhss,
            immediate_flush_delay_ms: 250,
            micro_anchor_coalesce_delay_ms: 300,
            micro_pull_min_interval_ms: 15_000,
            leaf_slot_rx_window_ms: 1_600,
            adaptive_phy_snr_margin_qdb: 16,
            ma_reply_cooldown_ms: 0,
            ma_suppress_when_hilltop_heard: false,
            enable_scoped_sync: false,
            local_scope_mask: crate::iblt::ScopeMask64::ALL,
            is_concentrator: false,
            enable_tpc: false,
            tpc_target_snr_margin_qdb: TPC_DEFAULT_SNR_MARGIN_QDB,
            tpc_min_power_dbm: 2,
            tpc_step_db: 2,
            tpc_hysteresis_frames: TPC_DEFAULT_HYSTERESIS_FRAMES,
            tpc_fail_restore_misses: TPC_DEFAULT_FAIL_RESTORE_MISSES,
            sim: SimRuntimeHooks::PRODUCTION,
        }
    }

    pub const fn fsk_local_permit(&self) -> Option<FskLocalPermit> {
        if self.enable_fsk_local {
            Some(FskLocalPermit(()))
        } else {
            None
        }
    }

    /// Derive the immutable [`LinkTpcConfig`] for [`LinkTpcOwner`] from this agent config.
    #[inline]
    pub const fn link_tpc_config(&self) -> LinkTpcConfig {
        let configured_max_power_cb = if self.tx_power_cb < 0 {
            0
        } else if self.tx_power_cb > i16::MAX as i32 {
            i16::MAX
        } else {
            self.tx_power_cb as i16
        };
        let reg_max_power_cb = crate::regulatory::max_legal_conducted_power_cb(
            self.region,
            self.working_freq_hz,
            self.base_phy,
            self.antenna_gain_cb,
        );
        let min_dbm = if self.tpc_min_power_dbm < 2 {
            2
        } else if self.tpc_min_power_dbm > 22 {
            22
        } else {
            self.tpc_min_power_dbm
        };
        let step_db = if self.tpc_step_db < 1 {
            1
        } else if self.tpc_step_db > 6 {
            6
        } else {
            self.tpc_step_db
        };
        LinkTpcConfig {
            configured_max_power_cb,
            reg_max_power_cb,
            min_power_cb: (min_dbm as i16) * 100,
            step_cb: (step_db as i16) * 100,
            hysteresis_frames: self.tpc_hysteresis_frames,
            fail_restore_misses: self.tpc_fail_restore_misses,
            max_per_permille: TPC_MAX_PER_PERMILLE,
            snr_floor_base_qdb: TPC_DEFAULT_SNR_FLOOR_BASE_QDB,
            snr_floor_fast_qdb: TPC_DEFAULT_SNR_FLOOR_FAST_QDB,
            snr_margin_qdb: self.tpc_target_snr_margin_qdb,
            snr_step_up_margin_qdb: TPC_DEFAULT_SNR_STEP_UP_MARGIN_QDB,
            max_tx_gen: 255,
        }
    }

    #[inline]
    pub const fn sync_schedule_tuning(&self) -> SyncScheduleTuning {
        SyncScheduleTuning {
            immediate_flush_delay_ms: self.immediate_flush_delay_ms,
            micro_anchor_coalesce_delay_ms: self.micro_anchor_coalesce_delay_ms,
            micro_pull_min_interval_ms: self.micro_pull_min_interval_ms,
            leaf_slot_rx_window_ms: self.leaf_slot_rx_window_ms,
            ma_reply_cooldown_ms: self.ma_reply_cooldown_ms,
        }
    }

    pub const fn default_eu868(node_uid: u32, node_idx: u16, role: NodeRoleKind) -> Self {
        Self {
            node_uid,
            node_idx,
            role,
            board: Self::default_board_for_role(role),
            power_source: Self::default_power_for_role(role),
            join_time_ms: 0,
            region: SimRegime::Eu868,
            base_phy: PhyModulation::SHORT_FAST,
            working_freq_hz: 869_525_000,
            discovery_freq_hz: 868_100_000,
            tx_power_cb: 1_400,
            antenna_gain_cb: 0,
            xtal_ppm: 30,
            beacon_interval_s: 95,
            beacon_slot_offset_ms: 0,
            inter_anchor_sync_interval_s: 16,
            upstream_sync_interval_s: 12,
            ferry_sync_interval_ms: 25_000,
            bundle_max_items_per_frame: 8,
            bundle_burst_cap: 72,
            ma_bundle_burst_cap: 28,
            disc_dwell_ms: 1_400,
            p2_suppress_util_pct: 45,
            neg_mode1_split_k: 8,
            tdma_overlap_beacons: 2,
            enable_cell_tdma: true,
            enable_uplink_ack: true,
            enable_adaptive_phy: false,
            enable_fsk_local: false,
            enable_cad_wake: false,
            cad_wake_window_ms: 200,
            cad_wake_cooldown_ms: 4_000,
            cursor_backoff_base_ms: 200,
            cursor_backoff_snr_scale_ms: 50,
            anchor_hyst_db_x4: 14, // 3.5 dB
            uplink_retry_limit: 2,
            p2_defer_backoff_ms: 1_500,
            direct_p2p_snr_margin_db_x4: 24, // 6.0 dB
            alligator_cooldown_ms: 30_000,
            active_chat_hold_ms: 5_000,
            clock_source: ClockSource::Xtal32k { ppm: 30 },
            enable_inter_anchor_state_sync: false,
            state_sync_max_items: 16,
            enable_fast_backbone: false,
            backbone_phy_mode: 0,
            backbone_period_ms: 15_000,
            backbone_window_ms: 1_500,
            enable_sync_circuit: false,
            circuit_p2_suppress_util_pct: 30,
            enable_compact_bundle: true,
            chunk_parity_mode: ChunkParityMode::None,
            reconcile_mode: InterAnchorReconcileMode::UnfilteredIblt20,
            enable_sack_rlnc: true,
            coalesce_schedule: CoalesceSchedule::NextBeaconEpoch,
            enable_ma_coalesce: false,
            enable_eu_sf7_upshift: false,
            channel_plan: RegionalChannelPlan::Eu868H17Single,
            immediate_flush_delay_ms: 250,
            micro_anchor_coalesce_delay_ms: 200,
            micro_pull_min_interval_ms: 65_000,
            leaf_slot_rx_window_ms: 1_400,
            adaptive_phy_snr_margin_qdb: 20,
            ma_reply_cooldown_ms: 14_000,
            ma_suppress_when_hilltop_heard: false,
            enable_scoped_sync: false,
            local_scope_mask: crate::iblt::ScopeMask64::ALL,
            is_concentrator: false,
            enable_tpc: false,
            tpc_target_snr_margin_qdb: TPC_DEFAULT_SNR_MARGIN_QDB,
            tpc_min_power_dbm: 2,
            tpc_step_db: 2,
            tpc_hysteresis_frames: TPC_DEFAULT_HYSTERESIS_FRAMES,
            tpc_fail_restore_misses: TPC_DEFAULT_FAIL_RESTORE_MISSES,
            sim: SimRuntimeHooks::PRODUCTION,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactItemMeta {
    pub event_id: u32,
    pub origin_uid: u32,
    pub ts_delta_ms: u32,
    pub priority_flags: u8,
    pub occupied: bool,
    pub record_id: Option<[u8; 16]>,
}

impl CompactItemMeta {
    pub const EMPTY: Self = Self {
        event_id: 0,
        origin_uid: 0,
        ts_delta_ms: 0,
        priority_flags: 0,
        occupied: false,
        record_id: None,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingBodyFetch {
    occupied: bool,
    in_flight: bool,
    retries: u8,
    peer_uid: u32,
    event_id: u32,
    index: RecordIndex,
    received_mask: u8,
    total_chunks: u8,
    total_len: u16,
    requested_at_ms: u64,
}

impl PendingBodyFetch {
    const EMPTY: Self = Self {
        occupied: false,
        in_flight: false,
        retries: 0,
        peer_uid: 0,
        event_id: 0,
        index: RecordIndex::EMPTY,
        received_mask: 0,
        total_chunks: 0,
        total_len: 0,
        requested_at_ms: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EventSeenBitmap {
    low_bits: [u64; 64],
    high_ring: [u32; 8],
    high_cursor: u8,
    high_len: u8,
    total_delivered: usize,
}

impl EventSeenBitmap {
    const fn new() -> Self {
        Self {
            low_bits: [0u64; 64],
            high_ring: [u32::MAX; 8],
            high_cursor: 0,
            high_len: 0,
            total_delivered: 0,
        }
    }

    fn contains(&self, event_id: u32) -> bool {
        if event_id < 4096 {
            let word = (event_id as usize) >> 6;
            let bit = (event_id as usize) & 63;
            (self.low_bits[word] & (1u64 << bit)) != 0
        } else {
            let bound = (self.high_len as usize).min(8);
            let mut i = 0;
            while i < bound {
                if self.high_ring[i] == event_id {
                    return true;
                }
                i += 1;
            }
            false
        }
    }

    /// Returns `true` if `event_id` was newly inserted.
    fn insert(&mut self, event_id: u32) -> bool {
        if self.contains(event_id) {
            return false;
        }
        if event_id < 4096 {
            let word = (event_id as usize) >> 6;
            let bit = (event_id as usize) & 63;
            self.low_bits[word] |= 1u64 << bit;
        } else {
            let idx = (self.high_cursor as usize) & 7;
            self.high_ring[idx] = event_id;
            self.high_cursor = self.high_cursor.wrapping_add(1);
            if self.high_len < 8 {
                self.high_len += 1;
            }
        }
        self.total_delivered = self.total_delivered.saturating_add(1);
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrackedAnchor {
    occupied: bool,
    cell_id: u32,
    peer_uid: u32,
    is_micro_anchor: bool,
    is_concentrator: bool,
    last_beacon_had_post_bcast: bool,
    last_snr_db_x4: SnrQuarterDb,
    last_heard_ms: u64,
    last_beacon_seq: u16,
    last_beacon_at_ms: u64,
    next_beacon_at_ms: u64,
    last_beacon_fp: u64,
    last_known_head_seq: u32,
    leaf_cursor: u32,
    sack_bits: u64,
    pending_batches: [(u32, u32); 4],
    uplink_ewma_permille: u16,
    alligator_cooldown_until_ms: u64,
    pending_cursor_tx: Option<TxId>,
    pending_cursor_start_seq: u32,
    pending_cursor_target_seq: u32,
    sync_retry_count: u8,
    handoff_watermark_active: bool,
}

impl TrackedAnchor {
    const EMPTY: Self = Self {
        occupied: false,
        cell_id: 0,
        peer_uid: 0,
        is_micro_anchor: false,
        is_concentrator: false,
        last_beacon_had_post_bcast: false,
        last_snr_db_x4: SnrQuarterDb(i16::MIN),
        last_heard_ms: 0,
        last_beacon_seq: 0,
        last_beacon_at_ms: 0,
        next_beacon_at_ms: 0,
        last_beacon_fp: 0,
        last_known_head_seq: 0,
        leaf_cursor: 0,
        sack_bits: 0,
        pending_batches: [(0, 0); 4],
        uplink_ewma_permille: 750,
        alligator_cooldown_until_ms: 0,
        pending_cursor_tx: None,
        pending_cursor_start_seq: 0,
        pending_cursor_target_seq: 0,
        sync_retry_count: 0,
        handoff_watermark_active: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NeighborEntry {
    occupied: bool,
    uid: u32,
    is_hilltop: bool,
    last_snr_db_x4: SnrQuarterDb,
    last_heard_ms: u64,
    peer_neg_fp: [u8; 16],
}

impl NeighborEntry {
    const EMPTY: Self = Self {
        occupied: false,
        uid: 0,
        is_hilltop: false,
        last_snr_db_x4: SnrQuarterDb(i16::MIN),
        last_heard_ms: 0,
        peer_neg_fp: [0u8; 16],
    };
}

struct ReasmSlot {
    occupied: bool,
    bundle_id: u16,
    sender_uid: u32,
    last_used_ms: u64,
    reasm: DataBundleReassembler<384, 8>,
}

impl ReasmSlot {
    const fn new() -> Self {
        Self {
            occupied: false,
            bundle_id: 0,
            sender_uid: 0,
            last_used_ms: 0,
            reasm: DataBundleReassembler::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum PhyLeaseToken {
    Base,
    Discovery,
    Pull {
        peer: NodeUid,
        reply_phy: PhyModulation,
        reply_freq_hz: u32,
    },
    Peer(rx::PeerTxLease),
    /// Coalesced broadcast reply token minted exclusively by a `MicroAnchor` on its deterministic
    /// EU868 `h1.7` split channel (`869.4625` / `869.5875 MHz`) when `enable_eu_ma_split_ch` is on.
    MicroAnchorSplitChannel {
        freq_hz: u32,
    },
    /// Jump-Stay inter-anchor sync hop token minted exclusively by a `HilltopAnchor` when
    /// `enable_eu_h17_dual_cell` is on to exchange `Iblt20` on the partner `h1.7` channel.
    ScheduledSyncHop {
        freq_hz: u32,
    },
    ScheduledBackbone {
        phy: PhyModulation,
    },
    ConcentratorUplink {
        phy: PhyModulation,
        freq_hz: u32,
    },
    /// Reply-only RX1 token minted exclusively by an `is_concentrator` hilltop anchor
    /// matching the exact `(phy, freq_hz)` of a received off-channel leaf uplink.
    ConcentratorRx1 {
        phy: PhyModulation,
        freq_hz: u32,
    },
}

/// Encode closed-loop concentrator ADR tier + TX power backoff (2 dB steps) into 1 byte
/// carried in `LinkAck` (`body[9]`). High nibble = backoff in 2 dB steps (`0..=10`),
/// low nibble = recommended uplink PHY tier (`0..=5`).
pub const fn encode_concentrator_adr_tpc(region: SimRegime, snr_db_x4: i16) -> u8 {
    let backoff_2db: u8 = if snr_db_x4 >= 56 {
        5 // 10 dB backoff for >= +14 dB SNR
    } else if snr_db_x4 >= 40 {
        3 // 6 dB backoff for >= +10 dB SNR
    } else if snr_db_x4 >= 24 {
        2 // 4 dB backoff for >= +6 dB SNR
    } else {
        0
    };
    let tier: u8 = match region {
        SimRegime::Us915 => {
            if snr_db_x4 >= 48 {
                1 // FSK_50K
            } else if snr_db_x4 >= 16 {
                2 // SHORT_TURBO (SF7/500)
            } else if snr_db_x4 >= -12 {
                3 // base_phy (SF7/250)
            } else if snr_db_x4 >= -32 {
                4 // SF8/125 (SX1302 8x multi-SF bank)
            } else {
                5 // SF9/125 (SX1302 8x multi-SF bank)
            }
        }
        SimRegime::Eu868 => {
            if snr_db_x4 >= 16 {
                3 // EU_DEF_FAST (SF7/125 on h1.3/h1.4)
            } else {
                0 // Stay on +27 dBm h1.6
            }
        }
        SimRegime::Unknown => 0,
    };
    ((backoff_2db & 0x0F) << 4) | (tier & 0x0F)
}

/// Decode closed-loop concentrator ADR tier (`0..=5`) and bounded TX power backoff in centibels
/// (`0..=2_000 cb`, i.e., `0..=20 dB`).
pub const fn decode_concentrator_adr_tpc(byte: u8) -> (u8, u16) {
    let raw_tier = byte & 0x0F;
    let tier = if raw_tier > 5 { 5 } else { raw_tier };
    let raw_backoff = (byte >> 4) & 0x0F;
    let backoff_2db = if raw_backoff > 10 { 10 } else { raw_backoff };
    (tier, (backoff_2db as u16) * 200)
}

#[derive(Clone, Copy)]
struct MtuFrame<'a>(&'a [u8]);

impl<'a> MtuFrame<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, ()> {
        if bytes.is_empty() || bytes.len() > MAX_INNER_MTU {
            return Err(());
        }
        Ok(Self(bytes))
    }
}

#[derive(Clone, Copy)]
enum TxPurpose {
    Traffic(TxTrafficClass),
    Beacon {
        broadcast_base_seq: Option<u32>,
    },
    /// Carries the cursor-sync timeout/tracking obligation across both immediate TX
    /// and deferred `ctrl_queue` TX so queued requests never lose `CursorSyncTimeout`.
    CursorSync {
        peer_cell_id: u32,
        known_seq: u32,
        target_seq: u32,
        attempt: u8,
        is_micro_anchor_pull: bool,
    },
}

#[derive(Clone, Copy)]
struct PostBeaconPlan {
    beacon_tx: TxId,
    base_seq: u32,
    at_ms: u64,
}

enum PostBeaconState {
    AwaitingTimer(PostBeaconPlan),
    Scheduled(PostBeaconPlan),
}

/// Relative post-TX RX listen intent carried on TX submissions and deferred `ctrl_queue` entries
/// so RX window arming happens atomically inside `RadioController::commit_tx_started` only when
/// the frame actually hits the air (zero leak on `Rejected`, zero early expiry on `QueuedCtrl`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PostTxRxIntent {
    /// Preserve any unexpired non-CAD pre-TX `RxWindow`.
    PreservePrior,
    /// Open or extend an `RxKind::Ordinary` listen window at actual TX time `tx_now_ms`:
    /// `until_ms = tx_now_ms + max(min_duration_ms, toa_ms + toa_plus_ms.unwrap_or(0))`.
    OpenWorking {
        freq_hz: u32,
        phy: PhyModulation,
        min_duration_ms: u64,
        toa_plus_ms: Option<u64>,
    },
}

impl PostTxRxIntent {
    pub(super) const fn fixed(freq_hz: u32, phy: PhyModulation, duration_ms: u64) -> Self {
        Self::OpenWorking {
            freq_hz,
            phy,
            min_duration_ms: duration_ms,
            toa_plus_ms: None,
        }
    }

    const fn target_until_ms(self, now_ms: u64, toa_ms: u64) -> Option<(u32, PhyModulation, u64)> {
        match self {
            Self::PreservePrior => None,
            Self::OpenWorking {
                freq_hz,
                phy,
                min_duration_ms,
                toa_plus_ms,
            } => {
                let dur = match toa_plus_ms {
                    Some(extra) => {
                        let toa_dur = toa_ms.saturating_add(extra);
                        if toa_dur > min_duration_ms {
                            toa_dur
                        } else {
                            min_duration_ms
                        }
                    }
                    None => min_duration_ms,
                };
                Some((freq_hz, phy, now_ms.saturating_add(dur)))
            }
        }
    }
}

#[derive(Clone, Copy)]
struct QueuedCtrlTx {
    len: u8,
    phy_token: PhyLeaseToken,
    is_discovery: bool,
    is_p2: bool,
    purpose: TxPurpose,
    post_tx_rx: PostTxRxIntent,
    dst_uid: Option<NodeUid>,
    bytes: [u8; MAX_INNER_MTU],
}

impl QueuedCtrlTx {
    #[cfg(any(test, kani))]
    const EMPTY: Self = Self {
        len: 0,
        phy_token: PhyLeaseToken::Base,
        is_discovery: false,
        is_p2: false,
        purpose: TxPurpose::Traffic(TxTrafficClass::ControlSync),
        post_tx_rx: PostTxRxIntent::PreservePrior,
        dst_uid: None,
        bytes: [0u8; MAX_INNER_MTU],
    };
}

#[derive(Clone, Copy)]
enum BurstProgress {
    CursorReply {
        cur_base_seq: u32,
        target_end_seq: u32,
        remaining_cap: u16,
        scope_mask: crate::iblt::ScopeMask64,
    },
    NegentropyPush {
        eids: [u32; 24],
        count: u8,
        pos: u8,
    },
    StateSync {
        eids: [u32; 24],
        count: u8,
        pos: u8,
    },
}

#[derive(Clone, Copy)]
struct PreparedChunk {
    bundle_id: u16,
    base_seq: u32,
    item_count: u8,
    idx: u8,
    total: u8,
    stride: usize,
    payload_len: usize,
    payload: [u8; 384],
    at_head: bool,
    is_sparse_fallback: bool,
}

#[derive(Clone, Copy)]
struct ActiveBurst {
    id: BurstId,
    dst_uid: u32,
    phy_token: PhyLeaseToken,
    is_inter_anchor: bool,
    is_micro_anchor_pull: bool,
    handoff_safe_base_seq: Option<u32>,
    progress: BurstProgress,
    chunk: Option<PreparedChunk>,
}

const fn phy_to_code(phy: PhyModulation) -> u8 {
    match phy {
        PhyModulation::Lora {
            sf: SpreadingFactor::Sf7,
            bw: BandwidthKhz::Bw500,
            ..
        } => 1,
        PhyModulation::Lora {
            sf: SpreadingFactor::Sf7,
            bw: BandwidthKhz::Bw250,
            ..
        } => 2,
        PhyModulation::Lora {
            sf: SpreadingFactor::Sf8,
            bw: BandwidthKhz::Bw250,
            ..
        } => 3,
        PhyModulation::Lora {
            sf: SpreadingFactor::Sf7,
            bw: BandwidthKhz::Bw125,
            ..
        } => 4,
        PhyModulation::Fsk { bitrate_bps } if bitrate_bps <= 50_000 => 5,
        PhyModulation::Lora {
            sf: SpreadingFactor::Sf11,
            bw: BandwidthKhz::Bw250,
            ..
        } => 6,
        _ => 0,
    }
}

const fn code_to_phy(code: u8, fallback: PhyModulation) -> PhyModulation {
    match code {
        1 => PhyModulation::SHORT_TURBO,
        2 => PhyModulation::SHORT_FAST,
        3 => PhyModulation::SF8_250,
        4 => PhyModulation::EU_DEF_FAST,
        5 => PhyModulation::FSK_50K,
        6 => PhyModulation::LONG_FAST,
        _ => fallback,
    }
}

fn lease_window_ms(phy: PhyModulation) -> u64 {
    u64::from(phy_toa_ms_ceil(phy, MAX_INNER_MTU).max(20))
        .saturating_mul(2)
        .saturating_add(350)
}

const fn demod_snr_x4(phy: PhyModulation) -> i16 {
    match phy {
        PhyModulation::Lora { sf, .. } => (sf.demod_snr_tenths_db() * 4) / 10,
        PhyModulation::Fsk { .. } => 32, // +8.0 dB * 4
    }
}

const fn priority_to_u8(p: Priority) -> u8 {
    match p {
        Priority::P0Sos => 0,
        Priority::P1Standard => 1,
        Priority::P2Backfill => 2,
    }
}

const fn u8_to_priority(v: u8) -> Priority {
    match v & 0x03 {
        0 => Priority::P0Sos,
        1 => Priority::P1Standard,
        _ => Priority::P2Backfill,
    }
}

fn default_cold_state(node_uid: u32, hw: BoardTarget) -> ColdState {
    let mut dev_bytes = [0x42u8; 32];
    let uid_b = node_uid.to_le_bytes();
    dev_bytes[0] = uid_b[0];
    dev_bytes[1] = uid_b[1];
    dev_bytes[2] = uid_b[2];
    dev_bytes[3] = uid_b[3];
    let dev_id = DeviceId(dev_bytes);
    let mut acl = DeviceOwnerAcl::new(1);
    let _ = acl.add_owner(&dev_id, OwnerId([0xA1; 32]), OwnerRole::Admin);
    acl.acl_epoch = 1;
    ColdState {
        device_id: dev_id,
        device_cert: DeviceCert {
            device_id: dev_id,
            issuer_id: [0x99; 32],
            hw_class: hw,
            valid_from_s: 0,
            valid_until_s: 1_000_000,
            serial_hash: [1; 8],
            cert_sig: [0; 64],
        },
        owner_acl: acl,
        board_profile: hw,
        trust_roots: [[0x99; 32], [0; 32], [0; 32], [0; 32]],
        min_allowed_suite: CipherSuite::X25519ChaCha20Poly1305,
        monotonic_reboot_epoch: 1,
        config_epoch_floor: 1,
    }
}

#[derive(Clone, Copy)]
struct RxPhyLease {
    freq_hz: u32,
    phy: PhyModulation,
    peer: NodeUid,
    until_ms: u64,
}

#[derive(Clone, Copy)]
struct AnchorTxMeta {
    then_listen: Option<RxPhyLease>,
    post_beacon: Option<PostBeaconPlan>,
}

#[derive(Clone, Copy)]
enum CadWakeCooldown {
    Ready,
    CoolingDown { last_wake_ms: u64 },
}

impl CadWakeCooldown {
    const fn can_wake(self, now_ms: u64, cooldown_ms: u64) -> bool {
        match self {
            Self::Ready => true,
            Self::CoolingDown { last_wake_ms } => {
                now_ms.saturating_sub(last_wake_ms) >= cooldown_ms
            }
        }
    }
}

struct VolatileRadioState {
    ctrl: RadioController<AnchorTxMeta, Option<RxPhyLease>>,
    ctrl_queue: CtrlTxQueue<QueuedCtrlTx, 4>,
    pending_burst: PendingBurst<ActiveBurst>,
    pending_coalesce: CoalesceWindow,
    inter_anchor_sync_timer: sync_schedule::SingleFlightTimer,
    dtn_drain_timer: sync_schedule::SingleFlightTimer,
    ferry_sync_timer: sync_schedule::SingleFlightTimer,
    last_bcast_base: u32,
    last_bcast_end: u32,
    last_bcast_ms: u64,
    last_ma_reply_ms: u64,
    post_beacon: Option<PostBeaconState>,
    cad_cooldown: CadWakeCooldown,
}

impl VolatileRadioState {
    const fn new_sleep() -> Self {
        Self::new_sleep_with_power(PowerState::DeepSleep)
    }

    const fn new_sleep_with_power(power_state: PowerState) -> Self {
        Self {
            ctrl: RadioController::new_sleep_with_power(power_state),
            ctrl_queue: CtrlTxQueue::new(),
            pending_burst: PendingBurst::idle(),
            pending_coalesce: CoalesceWindow::EMPTY,
            inter_anchor_sync_timer: sync_schedule::SingleFlightTimer::new(),
            dtn_drain_timer: sync_schedule::SingleFlightTimer::new(),
            ferry_sync_timer: sync_schedule::SingleFlightTimer::new(),
            last_bcast_base: 0,
            last_bcast_end: 0,
            last_bcast_ms: 0,
            last_ma_reply_ms: 0,
            post_beacon: None,
            cad_cooldown: CadWakeCooldown::Ready,
        }
    }

    fn new_initial(
        is_always_on: bool,
        working_freq_hz: u32,
        base_phy: PhyModulation,
        until_ms: u64,
    ) -> Self {
        Self {
            ctrl: RadioController::new_initial(
                0,
                is_always_on,
                working_freq_hz,
                base_phy,
                until_ms,
            ),
            ctrl_queue: CtrlTxQueue::new(),
            pending_burst: PendingBurst::idle(),
            pending_coalesce: CoalesceWindow::EMPTY,
            inter_anchor_sync_timer: sync_schedule::SingleFlightTimer::new(),
            dtn_drain_timer: sync_schedule::SingleFlightTimer::new(),
            ferry_sync_timer: sync_schedule::SingleFlightTimer::new(),
            last_bcast_base: 0,
            last_bcast_end: 0,
            last_bcast_ms: 0,
            last_ma_reply_ms: 0,
            post_beacon: None,
            cad_cooldown: CadWakeCooldown::Ready,
        }
    }

    const fn tx_active(&self) -> bool {
        self.ctrl.tx_active()
    }

    const fn rx_until_ms(&self) -> u64 {
        self.ctrl.rx_until_ms()
    }

    const fn discovery_until_ms(&self) -> Option<u64> {
        match self.ctrl.rx_window() {
            Some(win) if matches!(win.kind, RxKind::Discovery) => Some(win.until_ms),
            _ => None,
        }
    }

    const fn rx_lease(&self) -> Option<RxPhyLease> {
        match self.ctrl.rx_meta() {
            Some(lease) => *lease,
            None => None,
        }
    }

    fn set_rx_lease(&mut self, lease: Option<RxPhyLease>) {
        if let Some(slot) = self.ctrl.rx_meta_mut() {
            *slot = lease;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct NodeUid(u32);

/// A full-width cell identifier from a beacon or reconciliation frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CellId(u32);

impl CellId {
    pub const fn from_wire(value: u32) -> Self {
        Self(value)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct SnrQuarterDb(i16);

impl SnrQuarterDb {
    fn mean(self, other: Self) -> Self {
        Self(((i32::from(self.0) + i32::from(other.0)) / 2) as i16)
    }
}

#[derive(Clone, Copy)]
struct Centibel(i32);

impl Centibel {
    fn eu868_discovery_power(self, antenna_gain: Self) -> Self {
        if (1..=2_700).contains(&self.0) {
            Self(self.0.min(1_615i32.saturating_sub(antenna_gain.0).max(0)))
        } else {
            self
        }
    }
}

#[derive(Clone, Copy)]
enum SharedScratch {
    Body([u8; MAX_INNER_MTU]),
    Rateless(crate::rateless_iblt::RatelessPeelSession),
}

impl SharedScratch {
    const EMPTY: Self = Self::Body([0u8; MAX_INNER_MTU]);

    fn body_mut(&mut self) -> &mut [u8; MAX_INNER_MTU] {
        if !matches!(self, Self::Body(_)) {
            *self = Self::Body([0u8; MAX_INNER_MTU]);
        }
        match self {
            Self::Body(b) => b,
            Self::Rateless(_) => unreachable!(),
        }
    }

    fn clear_body(&mut self) {
        *self = Self::Body([0u8; MAX_INNER_MTU]);
    }

    fn rateless_mut(&mut self) -> &mut crate::rateless_iblt::RatelessPeelSession {
        if !matches!(self, Self::Rateless(_)) {
            *self = Self::Rateless(crate::rateless_iblt::RatelessPeelSession::EMPTY);
        }
        match self {
            Self::Rateless(r) => r,
            Self::Body(_) => unreachable!(),
        }
    }
}

pub struct AnchorBeaconedAgent<
    const W: usize,
    H: CryptoHash + CryptoVerifier + AeadCipher,
    const R: usize = DEFAULT_RECORD_ARENA_BYTES,
> {
    cfg: AnchorAgentConfig,
    crypto: H,
    cell_id: CellId,
    active_epoch: u16,
    now_ms: u64,
    last_sync_ms: u64,
    reg: RegulatoryGate,
    deferred_records: DeferredRecordTable<8>,
    mmr: MmrLog<W>,
    neg: NegentropyStore<W>,
    item_meta: [CompactItemMeta; W],
    state_plane: LatestStateTable<W>,
    state_rr_bucket: u8,
    record_store: ScopedRecordStore<W, R>,
    pending_body_fetches: [PendingBodyFetch; MAX_PENDING_BODY_FETCHES],
    scratch: SharedScratch,
    active_chat_until_ms: Option<u64>,
    local_groups: [LocalGroupSchedule; MAX_LOCAL_GROUPS],
    rtc_estimator: RtcMarginEstimator,
    scope_keys: [Option<KeySlot>; MAX_SCOPE_KEYS],
    peer_pubkeys: [Option<KeySlot>; MAX_PEER_PUBKEYS],
    require_signed_discovery: bool,
    nonce_guard: RebootNonceGuard,
    rx_replay: ReplayWindow,
    seen_bitmap: EventSeenBitmap,
    mailbox: [MailboxSlot; 16],
    mailbox_bloom: RecipientBloom64,
    cell_interest_bloom: RecipientBloom64,
    peer_interest_blooms: [u32; MAX_NEIGHBORS],
    backbone_window_until_ms: u64,
    join_admission: JoinAdmissionTable<16>,
    rendezvous: RendezvousState,
    cold: ColdState,
    warm: WarmState,
    rtc_valid: bool,
    rtc_armed: bool,
    ulp_cache: RtcBeaconCache,
    radio: VolatileRadioState,
    next_tx_id: TxId,
    next_burst_id: BurstId,
    airtime_sec_buckets: [u16; 16],
    last_airtime_sec: u64,
    forced_util_pct: Option<u8>,
    util_pct: u8,
    tracked_anchors: [TrackedAnchor; MAX_TRACKED_ANCHORS],
    leaf_sync: LeafSyncFsm,
    discovery_join: DiscoveryJoinFsm,
    micro_upstream_cell_id: Option<u32>,
    micro_policy: Option<MicroAnchorProxyPolicy>,
    neighbors: [NeighborEntry; MAX_NEIGHBORS],
    uplinks: UplinkAttemptTable<8>,
    reassemblers: [ReasmSlot; MAX_ACTIVE_REASSEMBLERS],
    bcast_hist: [u32; 4],
    beacons_emitted: u32,
    next_beacon_seq: u16,
    next_bundle_id: u16,
    next_beacon_at_ms: u64,
    last_beacon_emitted_ms: u64,
    last_beacon_had_post_bcast: bool,
    inter_anchor_rr: usize,
    last_inter_anchor_sync_ms: u64,
    concentrator_adr_tier: u8,
    concentrator_adr_backoff_2db: u8,
    link_tpc: LinkTpcOwner,
    last_ma_sync_sched_ms: u64,
    cell_scope_mask: crate::iblt::ScopeMask64,
    last_telemetry: Option<TxTelemetry>,
    stats: AgentStats,
}

impl<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize>
    AnchorBeaconedAgent<W, H, R>
{
    #[cfg(kani)]
    pub(crate) fn seed_queued_tx_for_proof(&mut self, len: u8) {
        let tx_id = self.next_tx_id;
        self.next_tx_id = tx_id.next();
        self.radio.ctrl.seed_tx_for_proof(
            tx_id,
            1_000,
            AnchorTxMeta {
                then_listen: None,
                post_beacon: None,
            },
        );
        self.radio.ctrl_queue.clear();
        let _ = self.radio.ctrl_queue.push(QueuedCtrlTx {
            len,
            ..QueuedCtrlTx::EMPTY
        });
    }

    #[cfg(kani)]
    pub(crate) fn seed_queued_beacon_for_proof(&mut self, base_seq: u32) {
        self.seed_queued_tx_for_proof(16);
        self.radio.ctrl_queue.clear();
        let _ = self.radio.ctrl_queue.push(QueuedCtrlTx {
            len: 16,
            purpose: TxPurpose::Beacon {
                broadcast_base_seq: Some(base_seq),
            },
            ..QueuedCtrlTx::EMPTY
        });
    }

    #[cfg(kani)]
    pub(crate) fn has_sleep_lock(&self, kind: crate::power::SleepLockKind) -> bool {
        self.radio.ctrl.has_sleep_lock(kind)
    }

    pub const fn zeroed_placeholder(crypto: H) -> Self {
        let cfg = AnchorAgentConfig::default_us915(1, 0, NodeRoleKind::BatteryLeaf);
        let dev = DeviceId([0u8; 32]);
        let cold = ColdState {
            device_id: dev,
            device_cert: DeviceCert {
                device_id: dev,
                issuer_id: [0u8; 32],
                hw_class: BoardTarget::XiaoNrf52840Sx1262,
                valid_from_s: 0,
                valid_until_s: 0,
                serial_hash: [0u8; 8],
                cert_sig: [0u8; 64],
            },
            owner_acl: DeviceOwnerAcl::new(1),
            board_profile: BoardTarget::XiaoNrf52840Sx1262,
            trust_roots: [[0u8; 32]; 4],
            min_allowed_suite: CipherSuite::X25519ChaCha20Poly1305,
            monotonic_reboot_epoch: 1,
            config_epoch_floor: 1,
        };
        Self {
            cfg,
            crypto,
            cell_id: CellId(1),
            active_epoch: 1,
            now_ms: 0,
            last_sync_ms: 0,
            reg: RegulatoryGate::new(0, 60_000),
            deferred_records: DeferredRecordTable::new(),
            mmr: MmrLog::new(1),
            neg: NegentropyStore::new(),
            item_meta: [CompactItemMeta::EMPTY; W],
            state_plane: LatestStateTable::new(),
            state_rr_bucket: 0,
            record_store: ScopedRecordStore::new(),
            pending_body_fetches: [PendingBodyFetch::EMPTY; MAX_PENDING_BODY_FETCHES],
            scratch: SharedScratch::EMPTY,
            active_chat_until_ms: None,
            local_groups: [LocalGroupSchedule::EMPTY; MAX_LOCAL_GROUPS],
            rtc_estimator: RtcMarginEstimator::new(RtcPolicy {
                coverage: Coverage::P99,
                confidence: Confidence::C95,
            }),
            scope_keys: [None; MAX_SCOPE_KEYS],
            peer_pubkeys: [None; MAX_PEER_PUBKEYS],
            require_signed_discovery: false,
            nonce_guard: RebootNonceGuard::new(1),
            rx_replay: ReplayWindow::new(),
            seen_bitmap: EventSeenBitmap::new(),
            mailbox: [MailboxSlot::EMPTY; 16],
            mailbox_bloom: RecipientBloom64::new(),
            cell_interest_bloom: RecipientBloom64::new(),
            peer_interest_blooms: [0u32; MAX_NEIGHBORS],
            backbone_window_until_ms: 0,
            join_admission: JoinAdmissionTable::new(),
            rendezvous: RendezvousState::new(false),
            cold,
            warm: WarmState::empty(),
            rtc_valid: true,
            rtc_armed: true,
            ulp_cache: RtcBeaconCache::EMPTY,
            radio: VolatileRadioState::new_sleep(),
            next_tx_id: TxId(1),
            next_burst_id: BurstId(1),
            airtime_sec_buckets: [0u16; 16],
            last_airtime_sec: 0,
            forced_util_pct: None,
            util_pct: 0,
            tracked_anchors: [TrackedAnchor::EMPTY; MAX_TRACKED_ANCHORS],
            leaf_sync: LeafSyncFsm::new(),
            discovery_join: DiscoveryJoinFsm::new(),
            micro_upstream_cell_id: None,
            micro_policy: None,
            neighbors: [NeighborEntry::EMPTY; MAX_NEIGHBORS],
            uplinks: UplinkAttemptTable::new(),
            reassemblers: [const { ReasmSlot::new() }; MAX_ACTIVE_REASSEMBLERS],
            bcast_hist: [0u32; 4],
            beacons_emitted: 0,
            next_beacon_seq: 1,
            next_bundle_id: 1,
            next_beacon_at_ms: 0,
            last_beacon_emitted_ms: 0,
            last_beacon_had_post_bcast: false,
            inter_anchor_rr: 0,
            last_inter_anchor_sync_ms: 0,
            concentrator_adr_tier: 0,
            concentrator_adr_backoff_2db: 0,
            link_tpc: LinkTpcOwner::new(cfg.link_tpc_config(), 0),
            last_ma_sync_sched_ms: 0,
            cell_scope_mask: crate::iblt::ScopeMask64::EMPTY,
            last_telemetry: None,
            stats: AgentStats::new(),
        }
    }

    /// Construct a new agent from a compile-time-validated configuration witness.
    ///
    /// Passing a raw unvalidated [`AnchorAgentConfig`] is a compile-time error:
    ///
    /// ```compile_fail
    /// use meshanthrope_core::agent::{AnchorAgentConfig, AnchorBeaconedAgent};
    /// use meshanthrope_core::crypto::{AeadCipher, CryptoError};
    /// use meshanthrope_core::identity::{CryptoHash, CryptoVerifier};
    /// use meshanthrope_core::reconcile::NodeRoleKind;
    ///
    /// struct DocCrypto;
    /// impl CryptoHash for DocCrypto {
    ///     fn sha256(&self, _: &[u8]) -> [u8; 32] { [0; 32] }
    /// }
    /// impl CryptoVerifier for DocCrypto {
    ///     fn verify_ed25519(&self, _: &[u8; 32], _: &[u8], _: &[u8; 64]) -> bool { false }
    /// }
    /// impl AeadCipher for DocCrypto {
    ///     fn encrypt_in_place_detached(&self, _: &[u8; 32], _: &[u8; 12], _: &[u8], _: &mut [u8]) -> [u8; 16] { [0; 16] }
    ///     fn decrypt_in_place_detached(&self, _: &[u8; 32], _: &[u8; 12], _: &[u8], _: &mut [u8], _: &[u8; 16]) -> Result<(), CryptoError> { Err(CryptoError::AuthenticationFailed) }
    ///     fn decrypt_in_place_truncated_4b(&self, _: &[u8; 32], _: &[u8; 12], _: &[u8], _: &mut [u8], _: &[u8; 4]) -> Result<(), CryptoError> { Err(CryptoError::AuthenticationFailed) }
    /// }
    ///
    /// let cfg = AnchorAgentConfig::default_us915(1, 0, NodeRoleKind::BatteryLeaf);
    /// let _agent = AnchorBeaconedAgent::<8, _>::new(cfg, DocCrypto);
    /// ```
    ///
    /// Construct via [`AnchorAgentConfig::into_validated`]:
    ///
    /// ```
    /// use meshanthrope_core::agent::{AnchorAgentConfig, AnchorBeaconedAgent};
    /// use meshanthrope_core::crypto::{AeadCipher, CryptoError};
    /// use meshanthrope_core::identity::{CryptoHash, CryptoVerifier};
    /// use meshanthrope_core::reconcile::NodeRoleKind;
    ///
    /// struct DocCrypto;
    /// impl CryptoHash for DocCrypto {
    ///     fn sha256(&self, _: &[u8]) -> [u8; 32] { [0; 32] }
    /// }
    /// impl CryptoVerifier for DocCrypto {
    ///     fn verify_ed25519(&self, _: &[u8; 32], _: &[u8], _: &[u8; 64]) -> bool { false }
    /// }
    /// impl AeadCipher for DocCrypto {
    ///     fn encrypt_in_place_detached(&self, _: &[u8; 32], _: &[u8; 12], _: &[u8], _: &mut [u8]) -> [u8; 16] { [0; 16] }
    ///     fn decrypt_in_place_detached(&self, _: &[u8; 32], _: &[u8; 12], _: &[u8], _: &mut [u8], _: &[u8; 16]) -> Result<(), CryptoError> { Err(CryptoError::AuthenticationFailed) }
    ///     fn decrypt_in_place_truncated_4b(&self, _: &[u8; 32], _: &[u8; 12], _: &[u8], _: &mut [u8], _: &[u8; 4]) -> Result<(), CryptoError> { Err(CryptoError::AuthenticationFailed) }
    /// }
    ///
    /// let cfg = AnchorAgentConfig::default_us915(1, 0, NodeRoleKind::BatteryLeaf)
    ///     .into_validated()
    ///     .expect("default_us915 is valid");
    /// let _agent = AnchorBeaconedAgent::<8, _>::new(cfg, DocCrypto);
    /// ```
    pub fn new(cfg: ValidatedAnchorAgentConfig, crypto: H) -> Self {
        Self::new_inner(cfg.into_inner(), crypto)
    }

    #[cfg(any(test, kani))]
    pub(crate) fn new_unchecked(cfg: AnchorAgentConfig, crypto: H) -> Self {
        Self::new_inner(cfg, crypto)
    }

    fn new_inner(cfg: AnchorAgentConfig, crypto: H) -> Self {
        let cell_id = cfg.node_idx as u32 + 1;
        let is_always_on = matches!(cfg.power_source, PowerSource::Mains);
        let dtn_cap = match cfg.region {
            SimRegime::Eu868 => 360_000,
            SimRegime::Us915 | SimRegime::Unknown => 60_000,
        };
        let cold = default_cold_state(cfg.node_uid, cfg.board);
        let mut warm = WarmState::empty();
        if is_always_on {
            warm.cached_working_cell = Some(WorkingCellLease {
                cell_id,
                working_freq_hz: cfg.working_freq_hz,
                epoch: 1,
                meta: TtlLeaseMeta {
                    issued_at_s: 0,
                    ttl_s: MAX_WORKING_CELL_TTL_S,
                },
            });
        }
        let radio = VolatileRadioState::new_initial(
            is_always_on,
            cfg.working_freq_hz,
            cfg.base_phy,
            cfg.sim.sim_duration_ms.max(60_000),
        );
        let init_hop_cursor = cfg.node_idx as usize;
        Self {
            cfg,
            crypto,
            cell_id: CellId(cell_id),
            active_epoch: 1,
            now_ms: 0,
            last_sync_ms: 0,
            reg: RegulatoryGate::new(init_hop_cursor, dtn_cap),
            deferred_records: DeferredRecordTable::new(),
            mmr: MmrLog::new(cell_id),
            neg: NegentropyStore::new(),
            item_meta: [CompactItemMeta::EMPTY; W],
            state_plane: LatestStateTable::new(),
            state_rr_bucket: 0,
            record_store: ScopedRecordStore::new(),
            pending_body_fetches: [PendingBodyFetch::EMPTY; MAX_PENDING_BODY_FETCHES],
            scratch: SharedScratch::EMPTY,
            active_chat_until_ms: None,
            local_groups: [LocalGroupSchedule::EMPTY; MAX_LOCAL_GROUPS],
            rtc_estimator: RtcMarginEstimator::new(RtcPolicy {
                coverage: Coverage::P99,
                confidence: Confidence::C95,
            }),
            scope_keys: [None; MAX_SCOPE_KEYS],
            peer_pubkeys: [None; MAX_PEER_PUBKEYS],
            require_signed_discovery: false,
            nonce_guard: RebootNonceGuard::new(1),
            rx_replay: ReplayWindow::new(),
            seen_bitmap: EventSeenBitmap::new(),
            mailbox: [MailboxSlot::EMPTY; 16],
            mailbox_bloom: RecipientBloom64::new(),
            cell_interest_bloom: RecipientBloom64::new(),
            peer_interest_blooms: [0u32; MAX_NEIGHBORS],
            backbone_window_until_ms: 0,
            join_admission: JoinAdmissionTable::new(),
            rendezvous: RendezvousState::new(is_always_on),
            cold,
            warm,
            rtc_valid: true,
            rtc_armed: true,
            ulp_cache: RtcBeaconCache::EMPTY,
            radio,
            next_tx_id: TxId(1),
            next_burst_id: BurstId(1),
            airtime_sec_buckets: [0u16; 16],
            last_airtime_sec: 0,
            forced_util_pct: None,
            util_pct: 0,
            tracked_anchors: [TrackedAnchor::EMPTY; MAX_TRACKED_ANCHORS],
            leaf_sync: LeafSyncFsm::new(),
            discovery_join: DiscoveryJoinFsm::new(),
            micro_upstream_cell_id: None,
            micro_policy: None,
            neighbors: [NeighborEntry::EMPTY; MAX_NEIGHBORS],
            uplinks: UplinkAttemptTable::new(),
            reassemblers: [const { ReasmSlot::new() }; MAX_ACTIVE_REASSEMBLERS],
            bcast_hist: [0u32; 4],
            beacons_emitted: 0,
            next_beacon_seq: 1,
            next_bundle_id: 1,
            next_beacon_at_ms: 0,
            last_beacon_emitted_ms: 0,
            last_beacon_had_post_bcast: false,
            inter_anchor_rr: 0,
            last_inter_anchor_sync_ms: 0,
            concentrator_adr_tier: 0,
            concentrator_adr_backoff_2db: 0,
            link_tpc: LinkTpcOwner::new(cfg.link_tpc_config(), 0),
            last_ma_sync_sched_ms: 0,
            cell_scope_mask: crate::iblt::ScopeMask64::EMPTY,
            last_telemetry: None,
            stats: AgentStats::new(),
        }
    }

    /// Reset this agent in place from a compile-time-validated configuration witness.
    pub fn reset_with_config(&mut self, cfg: ValidatedAnchorAgentConfig, crypto: H) {
        self.reset_with_config_inner(cfg.into_inner(), crypto);
    }

    #[cfg(test)]
    pub(crate) fn reset_with_config_unchecked(&mut self, cfg: AnchorAgentConfig, crypto: H) {
        self.reset_with_config_inner(cfg, crypto);
    }

    fn reset_with_config_inner(&mut self, cfg: AnchorAgentConfig, crypto: H) {
        let cell_id = cfg.node_idx as u32 + 1;
        let is_always_on = matches!(cfg.power_source, PowerSource::Mains);
        let dtn_cap = match cfg.region {
            SimRegime::Eu868 => 360_000,
            SimRegime::Us915 | SimRegime::Unknown => 60_000,
        };
        let cold = default_cold_state(cfg.node_uid, cfg.board);
        let mut warm = WarmState::empty();
        if is_always_on {
            warm.cached_working_cell = Some(WorkingCellLease {
                cell_id,
                working_freq_hz: cfg.working_freq_hz,
                epoch: 1,
                meta: TtlLeaseMeta {
                    issued_at_s: 0,
                    ttl_s: MAX_WORKING_CELL_TTL_S,
                },
            });
        }
        let radio = VolatileRadioState::new_initial(
            is_always_on,
            cfg.working_freq_hz,
            cfg.base_phy,
            cfg.sim.sim_duration_ms.max(60_000),
        );

        let init_hop_cursor = cfg.node_idx as usize;
        self.cfg = cfg;
        self.crypto = crypto;
        self.cell_id = CellId(cell_id);
        self.active_epoch = 1;
        self.now_ms = 0;
        self.last_sync_ms = 0;
        self.reg.reset(init_hop_cursor, dtn_cap);
        self.deferred_records.clear();
        self.state_plane.clear();
        self.state_rr_bucket = 0;
        self.cell_interest_bloom = RecipientBloom64::new();
        self.cell_scope_mask = crate::iblt::ScopeMask64::EMPTY;
        self.peer_interest_blooms = [0u32; MAX_NEIGHBORS];
        self.backbone_window_until_ms = 0;
        self.mmr = MmrLog::new(cell_id);
        self.neg = NegentropyStore::new();
        self.item_meta = [CompactItemMeta::EMPTY; W];
        self.record_store.clear();
        self.pending_body_fetches = [PendingBodyFetch::EMPTY; MAX_PENDING_BODY_FETCHES];
        self.scratch = SharedScratch::EMPTY;
        self.active_chat_until_ms = None;
        self.local_groups = [LocalGroupSchedule::EMPTY; MAX_LOCAL_GROUPS];
        self.rtc_estimator.reset();
        self.scope_keys = [None; MAX_SCOPE_KEYS];
        self.peer_pubkeys = [None; MAX_PEER_PUBKEYS];
        self.require_signed_discovery = false;
        self.nonce_guard = RebootNonceGuard::new(1);
        self.rx_replay = ReplayWindow::new();
        self.seen_bitmap = EventSeenBitmap::new();
        self.mailbox = [MailboxSlot::EMPTY; 16];
        self.mailbox_bloom = RecipientBloom64::new();
        self.join_admission = JoinAdmissionTable::new();
        self.rendezvous = RendezvousState::new(is_always_on);
        self.cold = cold;
        self.warm = warm;
        self.rtc_valid = true;
        self.rtc_armed = true;
        self.ulp_cache = RtcBeaconCache::EMPTY;
        self.radio = radio;
        self.airtime_sec_buckets = [0u16; 16];
        self.last_airtime_sec = 0;
        self.forced_util_pct = None;
        self.util_pct = 0;
        self.tracked_anchors = [TrackedAnchor::EMPTY; MAX_TRACKED_ANCHORS];
        self.leaf_sync.reset();
        self.discovery_join.reset();
        self.micro_upstream_cell_id = None;
        self.micro_policy = None;
        self.neighbors = [NeighborEntry::EMPTY; MAX_NEIGHBORS];
        self.uplinks.clear();
        self.reassemblers = [const { ReasmSlot::new() }; MAX_ACTIVE_REASSEMBLERS];
        self.bcast_hist = [0u32; 4];
        self.beacons_emitted = 0;
        self.next_beacon_seq = 1;
        self.next_bundle_id = 1;
        self.next_beacon_at_ms = 0;
        self.inter_anchor_rr = 0;
        self.last_inter_anchor_sync_ms = 0;
        self.concentrator_adr_tier = 0;
        self.concentrator_adr_backoff_2db = 0;
        self.link_tpc.reset_with_config(cfg.link_tpc_config(), 0);
        self.last_ma_sync_sched_ms = 0;
        self.cell_scope_mask = crate::iblt::ScopeMask64::EMPTY;
        self.last_telemetry = None;
        self.concentrator_adr_tier = 0;
        self.concentrator_adr_backoff_2db = 0;
        self.stats = AgentStats::default();
    }

    pub fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.now_ms = now_ms;
        if self.is_always_on() {
            let until = self
                .cfg
                .sim
                .sim_duration_ms
                .max(now_ms.saturating_add(60_000));
            if !self.radio.ctrl.try_bootstrap_always_on(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                until,
                out,
            ) {
                self.stats.radio_output_rejected =
                    self.stats.radio_output_rejected.saturating_add(1);
            }
        } else {
            self.maybe_enter_sleep(now_ms, out);
        }

        if self.is_infra_role() {
            if self.cfg.role == NodeRoleKind::HilltopAnchor {
                let bcn_at = now_ms
                    .saturating_add(1_000)
                    .saturating_add(self.cfg.beacon_slot_offset_ms);
                self.next_beacon_at_ms = bcn_at;
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: bcn_at,
                    timer_id: TimerId::BeaconTick,
                });
                let disc_at = now_ms
                    .saturating_add(2_000)
                    .saturating_add(self.cfg.beacon_slot_offset_ms);
                if out.push(NodeOutput::SetTimer {
                    at_ms: disc_at,
                    timer_id: TimerId::DiscoveryBeaconTick,
                }) {
                    let _ = self.discovery_join.arm_discovery_beacon_timer(disc_at);
                }
                if self.cfg.enable_fast_backbone {
                    let period = (self.cfg.backbone_period_ms as u64).max(4_000);
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: period,
                        timer_id: TimerId::Custom {
                            tag: TIMER_TAG_BACKBONE_START,
                            arg: period,
                        },
                    });
                } else {
                    let ia_at = now_ms
                        .saturating_add(3_000)
                        .saturating_add(self.cfg.beacon_slot_offset_ms);
                    if self.radio.inter_anchor_sync_timer.replace_arm(ia_at) {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: ia_at,
                            timer_id: TimerId::InterAnchorSync,
                        });
                    }
                }
            } else if self.cfg.role == NodeRoleKind::MicroAnchor
                && self.cfg.region == SimRegime::Eu868
            {
                let disc_at = now_ms
                    .saturating_add(1_500)
                    .saturating_add((self.cfg.node_idx as u64 * 410) % 4_000);
                if out.push(NodeOutput::SetTimer {
                    at_ms: disc_at,
                    timer_id: TimerId::DiscoveryBeaconTick,
                }) {
                    let _ = self.discovery_join.arm_discovery_beacon_timer(disc_at);
                }
            }
        } else if !self.cfg.sim.is_spammer {
            let jitter = if self.cfg.join_time_ms > 0 {
                ((self.cfg.node_idx as u64).wrapping_mul(103)) % 250
            } else {
                ((self.cfg.node_idx as u64).wrapping_mul(103)
                    ^ (self.cfg.node_uid as u64 & 0xFF).wrapping_mul(17))
                    % 16_000
            };
            let scan_at = self
                .cfg
                .join_time_ms
                .max(now_ms)
                .saturating_add(200)
                .saturating_add(jitter);
            self.schedule_leaf_scan(now_ms, scan_at, out);
            if self.cfg.role == NodeRoleKind::MobileFerry {
                let ferry_at = now_ms
                    .saturating_add(12_000)
                    .saturating_add((self.cfg.node_idx as u64).saturating_mul(1_700));
                if self.radio.ferry_sync_timer.replace_arm(ferry_at) {
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: ferry_at,
                        timer_id: TimerId::FerrySync,
                    });
                }
            }
        }
    }

    /// Explicit `PowerDown` cold-boot recovery (`WakeKind::PowerDownColdBoot`):
    /// clears volatile `WarmState`, invalidates `rtc_valid`, forces `UnkeyedDiscovery`,
    /// bumps `cold.monotonic_reboot_epoch`, acquires `DiscoveryDwell` lock (`Active`),
    /// and opens `RxListen` on `discovery_freq_hz`.
    /// Drops radio work before reopening discovery (design note 05, Quint `stepColdBoot`).
    pub fn cold_boot(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.now_ms = now_ms;
        let rec = restore_after_wake(
            &mut self.cold,
            &mut self.warm,
            WakeKind::PowerDownColdBoot,
            false,
            now_ms / 1_000,
        );
        self.rtc_valid = false;
        self.rendezvous.force_discovery_reset();
        self.rendezvous.phase = rec.next_phase;
        self.ulp_cache = RtcBeaconCache::EMPTY;
        self.leaf_sync.reset();
        self.discovery_join.reset();
        let prev_power = self.power_state();
        self.radio = VolatileRadioState::new_sleep_with_power(prev_power);
        self.uplinks.clear();
        self.last_telemetry = None;
        self.concentrator_adr_tier = 0;
        self.concentrator_adr_backoff_2db = 0;
        self.link_tpc.cold_boot_reset(0);
        for anchor in &mut self.tracked_anchors {
            anchor.pending_cursor_tx = None;
            anchor.pending_cursor_target_seq = 0;
            anchor.sync_retry_count = 0;
            anchor.sack_bits = 0;
            anchor.pending_batches = [(0, 0); 4];
        }
        self.reg.clear_dtn_queue();
        self.deferred_records.clear();
        self.state_plane.clear();
        self.state_rr_bucket = 0;
        self.cell_interest_bloom = RecipientBloom64::new();
        self.cell_scope_mask = crate::iblt::ScopeMask64::EMPTY;
        self.peer_interest_blooms = [0u32; MAX_NEIGHBORS];
        self.backbone_window_until_ms = 0;
        let mut r = 0;
        while r < MAX_ACTIVE_REASSEMBLERS {
            self.reassemblers[r].occupied = false;
            self.reassemblers[r].bundle_id = 0;
            self.reassemblers[r].sender_uid = 0;
            self.reassemblers[r].last_used_ms = 0;
            self.reassemblers[r].reasm.reset();
            r += 1;
        }
        self.neighbors = [NeighborEntry::EMPTY; MAX_NEIGHBORS];
        self.pending_body_fetches = [PendingBodyFetch::EMPTY; MAX_PENDING_BODY_FETCHES];
        self.scratch = SharedScratch::EMPTY;
        self.active_chat_until_ms = None;
        self.local_groups = [LocalGroupSchedule::EMPTY; MAX_LOCAL_GROUPS];
        self.rtc_estimator.reset();
        self.nonce_guard.bump_reboot_epoch();
        self.rx_replay = ReplayWindow::new();
        self.start_discovery_scan(now_ms, out);
    }

    pub fn reset_cold_boot(
        &mut self,
        cfg: ValidatedAnchorAgentConfig,
        crypto: H,
        now_ms: u64,
        out: &mut dyn OutputSink,
    ) {
        self.reset_with_config(cfg, crypto);
        self.cold_boot(now_ms, out);
    }

    // =====================================================================
    // Public Accessors
    // =====================================================================

    pub const fn phase(&self) -> RendezvousPhase {
        self.rendezvous.phase
    }

    /// Retry phase for diagnostics and the strict EU868 trace replay.
    pub const fn discovery_scan_attempts(&self) -> u8 {
        self.leaf_sync.disc_attempts()
    }

    pub const fn discovery_join(&self) -> &DiscoveryJoinFsm {
        &self.discovery_join
    }

    pub const fn power_state(&self) -> PowerState {
        self.radio.ctrl.power_state()
    }

    /// Read-only view of this node's local `ScopedRecordStore`.
    pub const fn record_store(&self) -> &ScopedRecordStore<W, R> {
        &self.record_store
    }

    /// Read-only check of whether the radio currently has an active transmission in flight.
    pub const fn is_tx_active(&self) -> bool {
        self.radio.tx_active()
    }

    /// Returns `true` if this leaf is currently inside an Active Chat continuous-RX window.
    pub const fn is_active_chat(&self, now_ms: u64) -> bool {
        match self.active_chat_until_ms {
            Some(until_ms) => now_ms < until_ms,
            None => false,
        }
    }

    /// Hold the radio in continuous `RxListen` for up to `MAX_ACTIVE_CHAT_HOLD_MS` (3 min)
    /// while the user has the chat UI open or just sent a message, then settle back to `DeepSleep`.
    pub fn enter_active_chat(&mut self, now_ms: u64, duration_ms: u64, out: &mut dyn OutputSink) {
        if self.is_always_on() || duration_ms == 0 {
            return;
        }
        let clamped = duration_ms.min(MAX_ACTIVE_CHAT_HOLD_MS);
        let until_ms = now_ms.saturating_add(clamped);
        let prev = self.active_chat_until_ms.unwrap_or(0);
        let effective_until = prev.max(until_ms);
        self.active_chat_until_ms = Some(effective_until);
        if !self.radio.tx_active() {
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                effective_until,
                false,
                out,
            );
        }
        let _ = out.push(NodeOutput::SetTimer {
            at_ms: effective_until,
            timer_id: TimerId::ActiveChatEnd {
                until_ms: effective_until,
            },
        });
    }

    /// Current effective oscillator/clock source (combining `cfg.clock_source` with Rodie's
    /// [`RtcMarginEstimator`] when running on a calibrated internal RC oscillator).
    pub const fn effective_clock_source(&self) -> ClockSource {
        match self.cfg.clock_source {
            ClockSource::Xtal32k { ppm } => ClockSource::Xtal32k { ppm },
            ClockSource::CalibratedRc { margin_ppm } => {
                let local_ppm = self.rtc_estimator.effective_ppm();
                let eff = if local_ppm < crate::rtc_margin::RC_STOCK_FALLBACK_PPM {
                    local_ppm
                } else {
                    margin_ppm
                };
                ClockSource::CalibratedRc { margin_ppm: eff }
            }
            ClockSource::UncalibratedRc => ClockSource::UncalibratedRc,
        }
    }

    /// Feed a completed RC oscillator calibration period into Rodie's [`RtcMarginEstimator`],
    /// tightening wake guards under 1% (`< 10,000 ppm`) when stable and failing closed to 7% on glitches.
    pub fn observe_rc_calibration(
        &mut self,
        now_ms: u32,
        old_period: u32,
        new_period: u32,
    ) -> RtcEstimate {
        let est = self.rtc_estimator.observe_at(
            now_ms,
            old_period,
            new_period,
            DEFAULT_OBSERVE_MAX_GAP_MS,
        );
        if matches!(
            self.cfg.clock_source,
            ClockSource::CalibratedRc { .. } | ClockSource::UncalibratedRc
        ) {
            self.cfg.clock_source = ClockSource::CalibratedRc {
                margin_ppm: self.rtc_estimator.effective_ppm(),
            };
        }
        est
    }

    /// Join or update a deterministic local-group wake schedule for direct peer-to-peer group sync
    /// without requiring a hilltop anchor.
    pub fn join_local_group_schedule(
        &mut self,
        now_ms: u64,
        scope_id: u32,
        period_ms: u32,
        slot_offset_ms: u32,
        slot_duration_ms: u32,
        out: &mut dyn OutputSink,
    ) -> bool {
        let Some(sched) = LocalGroupSchedule::new(
            scope_id,
            period_ms,
            slot_offset_ms,
            slot_duration_ms,
            now_ms,
        ) else {
            return false;
        };
        let mut slot_idx = None;
        let mut i = 0;
        while i < MAX_LOCAL_GROUPS {
            if self.local_groups[i].active && self.local_groups[i].scope_id == scope_id {
                slot_idx = Some(i);
                break;
            }
            if !self.local_groups[i].active && slot_idx.is_none() {
                slot_idx = Some(i);
            }
            i += 1;
        }
        let Some(idx) = slot_idx else {
            return false;
        };
        self.local_groups[idx] = sched;
        let clock = self.effective_clock_source();
        let (wake_at, _) = sched.next_wake_window(clock, now_ms);
        if self.cfg.sim.sim_duration_ms == 0 || wake_at < self.cfg.sim.sim_duration_ms {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: wake_at,
                timer_id: TimerId::LocalGroupWake { scope_id },
            });
        }
        true
    }

    /// Read-only view of a joined local-group wake schedule.
    pub fn local_group_schedule(&self, scope_id: u32) -> Option<LocalGroupSchedule> {
        let mut i = 0;
        while i < MAX_LOCAL_GROUPS {
            if self.local_groups[i].active && self.local_groups[i].scope_id == scope_id {
                return Some(self.local_groups[i]);
            }
            i += 1;
        }
        None
    }

    pub(super) fn resync_local_group_phase(&mut self, scope_id: u32, observed_ms: u64) {
        let mut i = 0;
        while i < MAX_LOCAL_GROUPS {
            if self.local_groups[i].active && self.local_groups[i].scope_id == scope_id {
                self.local_groups[i].resync_phase(observed_ms);
                return;
            }
            i += 1;
        }
    }

    /// Register a 256-bit AEAD key for `scope_id` (leaves/authorized members only;
    /// anchors do not register user scope keys and remain cryptographically opaque).
    pub fn register_scope_key(&mut self, scope_id: u32, key: [u8; 32]) -> bool {
        let mut i = 0;
        while i < MAX_SCOPE_KEYS {
            if let Some(slot) = &mut self.scope_keys[i] {
                if slot.id == scope_id {
                    slot.key = key;
                    return true;
                }
            }
            i += 1;
        }
        let mut j = 0;
        while j < MAX_SCOPE_KEYS {
            if self.scope_keys[j].is_none() {
                self.scope_keys[j] = Some(KeySlot { id: scope_id, key });
                return true;
            }
            j += 1;
        }
        false
    }

    pub(super) fn lookup_scope_key(&self, scope_id: u32) -> Option<[u8; 32]> {
        let mut i = 0;
        while i < MAX_SCOPE_KEYS {
            if let Some(slot) = self.scope_keys[i] {
                if slot.id == scope_id {
                    return Some(slot.key);
                }
            }
            i += 1;
        }
        None
    }

    /// Register a peer's Ed25519 verifying key for `SignedDiscoveryAdvert` authentication.
    pub fn register_peer_pubkey(&mut self, peer_uid: u32, pubkey: [u8; 32]) -> bool {
        let mut i = 0;
        while i < MAX_PEER_PUBKEYS {
            if let Some(slot) = &mut self.peer_pubkeys[i] {
                if slot.id == peer_uid {
                    slot.key = pubkey;
                    return true;
                }
            }
            i += 1;
        }
        let mut j = 0;
        while j < MAX_PEER_PUBKEYS {
            if self.peer_pubkeys[j].is_none() {
                self.peer_pubkeys[j] = Some(KeySlot {
                    id: peer_uid,
                    key: pubkey,
                });
                return true;
            }
            j += 1;
        }
        false
    }

    pub(super) fn lookup_peer_pubkey(&self, peer_uid: u32) -> Option<[u8; 32]> {
        let mut i = 0;
        while i < MAX_PEER_PUBKEYS {
            if let Some(slot) = self.peer_pubkeys[i] {
                if slot.id == peer_uid {
                    return Some(slot.key);
                }
            }
            i += 1;
        }
        None
    }

    /// Admit an allowlisted or PoW-backed peer into `JoinAdmissionTable` explicitly.
    pub fn admit_peer(&mut self, peer_uid: u32, tier: RepTier, now_s: u64) -> bool {
        self.join_admission.admit(peer_uid, tier, now_s, 0x0F)
    }

    /// Transmit an AEAD-sealed `HeaderProfile::ScopedAead` frame using the registered `scope_key`.
    /// Fails closed (`false`) if no key is registered for `scope_id` or if `check_tx_legal` blocks.
    #[allow(clippy::too_many_arguments)]
    pub fn send_scoped_aead_frame(
        &mut self,
        now_ms: u64,
        msg_type: MsgType,
        dst_uid: u32,
        scope_id: u32,
        payload: &[u8],
        out: &mut dyn OutputSink,
    ) -> bool {
        let Some(key) = self.lookup_scope_key(scope_id) else {
            return false;
        };
        let saved_nonce = self.nonce_guard;
        let Ok(wire_nonce) = self.nonce_guard.next_wire_nonce() else {
            return false;
        };
        let hdr = FrameHeader {
            msg_type: msg_type as u8,
            proto_ver: PROTO_VER_SCOPED_AEAD,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
            scope_id: Some(scope_id),
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let Ok(len) = seal_frame_header(
            HeaderProfile::ScopedAead,
            &hdr,
            wire_nonce,
            &key,
            payload,
            &mut frame,
            &self.crypto,
        ) else {
            self.nonce_guard = saved_nonce;
            return false;
        };
        let dst_opt = if dst_uid == u32::MAX {
            None
        } else {
            Some(dst_uid)
        };
        let outcome = self.try_transmit_or_queue_ctrl(
            now_ms,
            PhyLeaseToken::Base,
            false,
            false,
            TxTrafficClass::P1,
            dst_opt,
            &frame[..len],
            out,
        );
        if matches!(outcome, TxSubmitOutcome::Rejected(_)) {
            self.nonce_guard = saved_nonce;
        }
        outcome.is_sent()
    }

    /// Enable or disable fail-closed Ed25519 signature verification on `SignedDiscoveryAdvert`.
    /// When `true`, adverts from peers without a registered pubkey are rejected.
    pub fn set_require_signed_discovery(&mut self, require: bool) {
        self.require_signed_discovery = require;
    }

    /// Transmit a host-signed `SignedDiscoveryAdvert` on the regional discovery channel.
    pub fn emit_signed_discovery_advert(
        &mut self,
        now_ms: u64,
        adv: SignedDiscoveryAdvert,
        out: &mut dyn OutputSink,
    ) -> bool {
        let mut body = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
        adv.encode(&mut body);
        let hdr = FrameHeader {
            msg_type: MsgType::DiscoveryAdvert as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: self.cfg.node_uid,
            dst_node: u32::MAX,
            epoch: self.active_epoch,
            flags_suite: 0x01,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) else {
            return false;
        };
        self.try_transmit_or_queue_ctrl(
            now_ms,
            PhyLeaseToken::Discovery,
            true,
            false,
            TxTrafficClass::Discovery,
            None,
            &frame[..len],
            out,
        )
        .is_sent()
    }

    /// Request a record's body chunks (`BODY_REQ`) from `peer_uid` over `DirectP2p`.
    pub fn request_record_body(
        &mut self,
        now_ms: u64,
        peer_uid: u32,
        record_id: [u8; 16],
        start_chunk: u8,
        out: &mut dyn OutputSink,
    ) -> bool {
        let req = BodyReq {
            record_id,
            start_chunk,
            max_chunk_bytes: 192,
        };
        let mut body = [0u8; BODY_REQ_LEN];
        let Ok(blen) = req.encode(&mut body) else {
            return false;
        };
        let hdr = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: self.cfg.node_uid,
            dst_node: peer_uid,
            epoch: self.active_epoch,
            flags_suite: 0x01,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let Ok(flen) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..blen], &mut frame)
        else {
            return false;
        };
        let post_tx_rx = if !self.is_always_on() {
            PostTxRxIntent::fixed(
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                BODY_FETCH_RX_LISTEN_MS,
            )
        } else {
            PostTxRxIntent::PreservePrior
        };
        self.try_transmit_no_queue_with_rx(
            now_ms,
            PhyLeaseToken::Base,
            false,
            false,
            TxTrafficClass::ControlSync,
            post_tx_rx,
            Some(peer_uid),
            &frame[..flen],
            out,
        )
        .is_ok()
    }

    pub const fn active_tx_id(&self) -> Option<TxId> {
        self.radio.ctrl.active_tx_id()
    }

    fn begin_burst(
        &mut self,
        dst_uid: u32,
        phy_token: PhyLeaseToken,
        is_inter_anchor: bool,
        is_micro_anchor_pull: bool,
        progress: BurstProgress,
    ) -> Option<BurstId> {
        // Evict any expired Peer/Backbone lease burst before checking `InFlightChunked`
        // so an expired leased burst can never permanently wedge `pending_burst`.
        if let Some(existing) = self.radio.pending_burst.as_ref() {
            let expired = matches!(existing.phy_token, PhyLeaseToken::Peer(lease) if !lease.is_live(self.now_ms))
                || matches!(existing.phy_token, PhyLeaseToken::ScheduledBackbone { .. } if !self.is_backbone_window_active(self.now_ms));
            if expired {
                self.radio.pending_burst.clear();
            }
        }
        let id = self.next_burst_id;
        let burst = ActiveBurst {
            id,
            dst_uid,
            phy_token,
            is_inter_anchor,
            is_micro_anchor_pull,
            handoff_safe_base_seq: None,
            progress,
            chunk: None,
        };
        if self.radio.pending_burst.try_begin(burst).is_err() {
            return None;
        }
        self.next_burst_id = BurstId(id.0.wrapping_add(1));
        Some(id)
    }

    pub const fn radio_mode(&self) -> RadioMode {
        self.radio.ctrl.radio_mode()
    }

    pub const fn reboot_epoch(&self) -> u32 {
        self.cold.monotonic_reboot_epoch
    }

    pub const fn warm_working_valid(&self) -> bool {
        self.rtc_valid && self.warm.cached_working_cell.is_some()
    }

    pub const fn rtc_valid(&self) -> bool {
        self.rtc_valid
    }

    pub const fn drift_accum_ms(&self) -> u32 {
        self.rendezvous.drift_accum_ms
    }

    pub const fn cell_id(&self) -> u32 {
        self.cell_id.0
    }

    pub const fn config(&self) -> &AnchorAgentConfig {
        &self.cfg
    }

    pub const fn link_tpc(&self) -> &LinkTpcOwner {
        &self.link_tpc
    }

    pub fn leaf_cursor(&self, peer_cell_id: u32) -> u32 {
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied && self.tracked_anchors[i].cell_id == peer_cell_id {
                return self.tracked_anchors[i].leaf_cursor;
            }
            i += 1;
        }
        0
    }

    pub fn max_leaf_cursor(&self) -> u32 {
        let mut best = 0u32;
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied && self.tracked_anchors[i].leaf_cursor > best {
                best = self.tracked_anchors[i].leaf_cursor;
            }
            i += 1;
        }
        best
    }

    /// Number of out-of-order `DataBundle` batches currently buffered behind an unhealed RF hole
    /// across tracked anchors (non-zero indicates transient gap-healing is in progress).
    pub fn pending_gap_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied {
                let cur = self.tracked_anchors[i].leaf_cursor;
                let mut b = 0;
                while b < 4 {
                    let (b_start, b_end) = self.tracked_anchors[i].pending_batches[b];
                    if b_end > cur && b_start > cur {
                        count += 1;
                    }
                    b += 1;
                }
            }
            i += 1;
        }
        count
    }

    pub fn alligator_cooldown_until_ms(&self, peer_cell_id: u32) -> u64 {
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied && self.tracked_anchors[i].cell_id == peer_cell_id {
                return self.tracked_anchors[i].alligator_cooldown_until_ms;
            }
            i += 1;
        }
        0
    }

    pub fn max_alligator_cooldown_until_ms(&self) -> u64 {
        let mut max_cd = 0u64;
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied
                && self.tracked_anchors[i].alligator_cooldown_until_ms > max_cd
            {
                max_cd = self.tracked_anchors[i].alligator_cooldown_until_ms;
            }
            i += 1;
        }
        max_cd
    }

    pub fn best_anchor_id(&self) -> Option<u32> {
        self.leaf_sync.best_anchor_cell_id()
    }

    pub fn best_micro_anchor_id(&self) -> Option<u32> {
        self.leaf_sync.best_micro_cell_id()
    }

    pub fn best_upstream_id(&self) -> Option<u32> {
        self.leaf_sync.primary_cell_id()
    }

    pub fn uplink_ewma_permille(&self, peer_cell_id: u32) -> u16 {
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied && self.tracked_anchors[i].cell_id == peer_cell_id {
                return self.tracked_anchors[i].uplink_ewma_permille;
            }
            i += 1;
        }
        750
    }

    pub fn is_event_delivered(&self, event_id: u32) -> bool {
        self.seen_bitmap.contains(event_id)
    }

    pub const fn delivered_event_count(&self) -> usize {
        self.seen_bitmap.total_delivered
    }

    pub fn sleep_locks(&self) -> SleepLockTable<8> {
        self.radio.ctrl.sleep_locks()
    }

    pub const fn mmr_head_seq(&self) -> u32 {
        self.mmr.head_seq
    }

    pub fn pending_retry_count(&self) -> u8 {
        let mut max_att = self.uplinks.max_pending_retry_attempt();
        let mut j = 0;
        while j < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[j].occupied
                && self.tracked_anchors[j].sync_retry_count > max_att
            {
                max_att = self.tracked_anchors[j].sync_retry_count;
            }
            j += 1;
        }
        max_att
    }

    pub fn set_observed_util_pct(&mut self, util_pct: u8) {
        let clamped = util_pct.min(100);
        self.forced_util_pct = Some(clamped);
        self.util_pct = clamped;
    }

    pub fn clear_forced_util_pct(&mut self) {
        self.forced_util_pct = None;
    }

    pub fn set_rtc_valid(&mut self, valid: bool) {
        self.rtc_valid = valid;
    }

    pub fn set_warm_working_lease(&mut self, cell_id: u32, issued_at_s: u64, ttl_s: u32) {
        self.warm.cached_working_cell = Some(WorkingCellLease {
            cell_id,
            working_freq_hz: self.cfg.working_freq_hz,
            epoch: self.active_epoch,
            meta: TtlLeaseMeta { issued_at_s, ttl_s },
        });
    }

    pub fn advance_crystal_drift_ms(
        &mut self,
        now_ms: u64,
        elapsed_s: u32,
        out: &mut dyn OutputSink,
    ) -> bool {
        self.advance_time(now_ms);
        if self.is_always_on() || elapsed_s == 0 {
            return false;
        }
        let ppm = self.effective_sleep_clock_ppm(now_ms);
        let guard_ms = drift_guard_ms(ppm, self.cfg.beacon_interval_s.max(1) as u32);
        self.rendezvous.max_guard_ms = guard_ms.max(crate::discovery::DEFAULT_MAX_GUARD_MS);
        self.rendezvous.advance_crystal_drift(elapsed_s, ppm);
        self.reap_and_eval_power(now_ms);
        if self.rendezvous.phase == RendezvousPhase::SyncLostFallback {
            self.stats.drift_sync_losses = self.stats.drift_sync_losses.saturating_add(1);
            self.start_discovery_scan(now_ms, out);
            true
        } else {
            false
        }
    }

    // =====================================================================
    // Internal Helpers
    // =====================================================================

    const fn is_always_on(&self) -> bool {
        matches!(self.cfg.power_source, PowerSource::Mains)
    }

    const fn is_infra_role(&self) -> bool {
        matches!(
            self.cfg.role,
            NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor
        )
    }

    const fn uses_cad_wor(&self) -> bool {
        !self.is_always_on() && self.cfg.enable_cad_wake
    }

    const fn discovery_phy(&self) -> PhyModulation {
        match self.cfg.region {
            SimRegime::Eu868 => PhyModulation::EU_DEF_FAST,
            SimRegime::Us915 | SimRegime::Unknown => self.cfg.base_phy,
        }
    }

    fn effective_sleep_clock_ppm(&self, now_ms: u64) -> u32 {
        match self.effective_clock_source() {
            ClockSource::Xtal32k { ppm } => {
                let phase_ms = (now_ms % 86_400_000) as u32;
                let half = 43_200_000u32;
                let temp_delta = if phase_ms <= half {
                    (phase_ms.saturating_mul(10)) / half
                } else {
                    ((86_400_000u32 - phase_ms).saturating_mul(10)) / half
                };
                let base = if matches!(self.cfg.clock_source, ClockSource::Xtal32k { .. }) {
                    self.cfg.xtal_ppm.clamp(20, 50)
                } else {
                    ppm.clamp(20, 100)
                };
                base.saturating_add(temp_delta)
            }
            ClockSource::CalibratedRc { .. } | ClockSource::UncalibratedRc => {
                self.effective_clock_source().effective_ppm()
            }
        }
    }

    fn has_mid_chunk_burst(&self, now_ms: u64) -> bool {
        if !self.radio.pending_burst.is_in_flight_chunked() {
            return false;
        }
        let Some(burst) = self.radio.pending_burst.as_ref() else {
            return false;
        };
        match burst.phy_token {
            PhyLeaseToken::Peer(lease) => lease.is_live(now_ms),
            PhyLeaseToken::ScheduledBackbone { .. } => self.is_backbone_window_active(now_ms),
            _ => true,
        }
    }

    fn advance_time(&mut self, now_ms: u64) {
        if now_ms < self.now_ms {
            return;
        }
        self.now_ms = now_ms;
        self.reg.refill_dtn(now_ms);
        let cur_s = now_ms / 1_000;
        if cur_s > self.last_airtime_sec {
            let gap = cur_s - self.last_airtime_sec;
            if gap >= 16 {
                self.airtime_sec_buckets = [0u16; 16];
            } else {
                let mut i = 1u64;
                while i <= gap && i <= 16 {
                    let s = self.last_airtime_sec.wrapping_add(i);
                    self.airtime_sec_buckets[(s as usize) & 15] = 0;
                    i += 1;
                }
            }
            self.last_airtime_sec = cur_s;
        }
        self.refresh_util_pct();
    }

    fn record_airtime_for_util(&mut self, now_ms: u64, toa_ms: u64) {
        let sec = (now_ms / 1_000) as usize & 15;
        let add = toa_ms.min(u16::MAX as u64) as u16;
        self.airtime_sec_buckets[sec] = self.airtime_sec_buckets[sec].saturating_add(add);
        self.refresh_util_pct();
    }

    fn refresh_util_pct(&mut self) {
        if let Some(forced) = self.forced_util_pct {
            self.util_pct = forced;
            return;
        }
        let mut sum: u64 = 0;
        let mut i = 0;
        while i < 16 {
            sum += self.airtime_sec_buckets[i] as u64;
            i += 1;
        }
        let num_ch = legal_fhss_channels_for_phy(self.cfg.region, self.cfg.base_phy).max(1) as u64;
        let pct = (sum * 100) / (16_000 * num_ch);
        self.util_pct = if pct > 100 { 100 } else { pct as u8 };
    }

    fn power_eval_context(&self) -> PowerEvalContext {
        PowerEvalContext {
            is_always_on: self.is_always_on(),
            uses_cad_wor: self.uses_cad_wor(),
            warm_cache_retained: self.rtc_valid && self.warm.has_valid_working_lease(),
            rtc_armed: self.rtc_armed,
        }
    }

    fn reap_and_eval_power(&mut self, now_ms: u64) {
        let now_s = now_ms / 1_000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let ctx = self.power_eval_context();
        let next_power = self.radio.ctrl.recompute_power_state(now_ms, ctx);
        if matches!(next_power, PowerState::DeepSleep | PowerState::PowerDown) {
            apply_deep_sleep_amnesia(&mut self.warm);
            self.link_tpc.enter_deep_sleep();
        }
    }

    fn open_rx_listen(
        &mut self,
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
        is_discovery: bool,
        out: &mut dyn OutputSink,
    ) -> bool {
        let kind = if is_discovery {
            RxKind::Discovery
        } else {
            RxKind::Ordinary
        };
        self.open_rx_listen_kind(now_ms, freq_hz, phy, until_ms, kind, out)
    }

    fn open_rx_listen_kind(
        &mut self,
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
        kind: RxKind,
        out: &mut dyn OutputSink,
    ) -> bool {
        let now_s = now_ms / 1_000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let ctx = self.power_eval_context();
        let Ok(eff_until) = self.radio.ctrl.try_open_rx(
            now_ms,
            freq_hz,
            phy,
            until_ms,
            kind,
            |prior_lease| {
                prior_lease
                    .flatten()
                    .filter(|l| l.phy == phy && l.freq_hz == freq_hz && l.until_ms > now_ms)
            },
            ctx,
            out,
        ) else {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
            return false;
        };

        if should_arm_rx_reap_timer(
            self.is_always_on(),
            phy,
            self.cfg.base_phy,
            freq_hz,
            self.cfg.working_freq_hz,
        ) {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: eff_until.saturating_add(1),
                timer_id: TimerId::SleepLockReap,
            });
        }
        true
    }

    fn always_on_idle_rx(&mut self, now_ms: u64) -> Option<AlwaysOnIdleRx<Option<RxPhyLease>>> {
        if !self.is_always_on() {
            if let Some(until_ms) = self.active_chat_until_ms {
                if now_ms < until_ms {
                    return Some(AlwaysOnIdleRx {
                        freq_hz: self.cfg.working_freq_hz,
                        phy: self.cfg.base_phy,
                        until_ms,
                        meta: None,
                    });
                }
                self.active_chat_until_ms = None;
            }
            return None;
        }
        let until = self
            .cfg
            .sim
            .sim_duration_ms
            .max(now_ms.saturating_add(60_000));
        // `RadioController::settle_idle` preserves any unexpired non-AlwaysOn window
        // (including `RxKind::Discovery`, off-PHY `RxPhyLease`, and backbone windows).
        Some(AlwaysOnIdleRx {
            freq_hz: self.cfg.working_freq_hz,
            phy: self.cfg.base_phy,
            until_ms: until,
            meta: None,
        })
    }

    fn restore_always_on_idle(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if !self.is_always_on() {
            return;
        }
        let now_s = now_ms / 1_000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let ctx = self.power_eval_context();
        if let Some(idle) = self.always_on_idle_rx(now_ms) {
            if !self
                .radio
                .ctrl
                .restore_always_on_idle(now_ms, ctx, idle, out)
            {
                self.stats.radio_output_rejected =
                    self.stats.radio_output_rejected.saturating_add(1);
            }
        }
    }

    fn maybe_enter_sleep(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let now_s = now_ms / 1_000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let ctx = self.power_eval_context();
        let idle = self.always_on_idle_rx(now_ms);
        if !self.radio.ctrl.settle_idle(now_ms, ctx, idle, out) {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
        }
        if matches!(
            self.power_state(),
            PowerState::DeepSleep | PowerState::PowerDown
        ) {
            apply_deep_sleep_amnesia(&mut self.warm);
            self.link_tpc.enter_deep_sleep();
        }
    }

    fn wake_from_cad(
        &mut self,
        token: CadWakeToken,
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        out: &mut dyn OutputSink,
    ) {
        if !self
            .radio
            .cad_cooldown
            .can_wake(now_ms, self.cfg.cad_wake_cooldown_ms)
        {
            return;
        }
        self.advance_time(now_ms);
        let window_ms = if self.cfg.cad_wake_window_ms > 0 {
            self.cfg.cad_wake_window_ms
        } else {
            (phy_toa_ms_ceil(phy, MAX_INNER_MTU) as u64).saturating_add(80)
        };
        let until_ms = now_ms.saturating_add(window_ms);
        let now_s = now_ms / 1_000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let ctx = self.power_eval_context();
        if let Ok(eff_until) = self
            .radio
            .ctrl
            .wake_from_cad(token, now_ms, freq_hz, phy, until_ms, ctx, out)
        {
            self.radio.cad_cooldown = CadWakeCooldown::CoolingDown {
                last_wake_ms: now_ms,
            };
            if !self.is_always_on() {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: eff_until.saturating_add(1),
                    timer_id: TimerId::SleepLockReap,
                });
            }
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: until_ms,
                timer_id: TimerId::CadPoll {
                    wake_until_ms: until_ms,
                },
            });
        } else {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
        }
    }

    fn schedule_post_beacon_broadcast(&mut self, out: &mut dyn OutputSink) {
        let Some(PostBeaconState::AwaitingTimer(plan)) = self.radio.post_beacon else {
            return;
        };
        if out.push(NodeOutput::SetTimer {
            at_ms: plan.at_ms,
            timer_id: TimerId::PostBeaconBroadcast {
                beacon_tx: plan.beacon_tx,
            },
        }) {
            self.radio.post_beacon = Some(PostBeaconState::Scheduled(plan));
        }
    }

    fn finish_rx_listen(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let now_s = now_ms / 1_000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let ctx = self.power_eval_context();
        let idle = self.always_on_idle_rx(now_ms);
        if !self
            .radio
            .ctrl
            .end_rx_and_settle(now_ms, RxKind::Ordinary, ctx, idle, out)
            && self.radio.ctrl.rx_kind() == Some(RxKind::Ordinary)
            && !self.radio.tx_active()
        {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
        }
        if matches!(
            self.power_state(),
            PowerState::DeepSleep | PowerState::PowerDown
        ) {
            apply_deep_sleep_amnesia(&mut self.warm);
            self.link_tpc.enter_deep_sleep();
        }
    }

    fn start_discovery_scan(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if !self.is_always_on()
            && matches!(
                self.power_state(),
                PowerState::DeepSleep | PowerState::PowerDown
            )
        {
            let rec = restore_after_wake(
                &mut self.cold,
                &mut self.warm,
                WakeKind::DeepSleepWake,
                self.rtc_valid,
                now_ms / 1_000,
            );
            self.rendezvous.phase = rec.next_phase;
            let _ = self.link_tpc.wake_from_deep_sleep();
        }
        self.rendezvous.force_discovery_reset();
        let (attempts_after, is_odd_attempt) = self.leaf_sync.begin_discovery_scan();
        let seed_salt = (self.cfg.node_idx as u64).wrapping_mul(317) ^ now_ms.wrapping_mul(31);
        let plan = DiscoveryJoinFsm::plan_leaf_scan(
            self.cfg.region,
            self.cfg.working_freq_hz,
            self.cfg.discovery_freq_hz,
            self.cfg.base_phy,
            self.discovery_phy(),
            self.cfg.disc_dwell_ms,
            attempts_after,
            is_odd_attempt,
            seed_salt,
        );
        let until = now_ms.saturating_add(plan.dwell_ms as u64);
        let is_listening = self.open_rx_listen(
            now_ms,
            plan.scan_freq_hz,
            plan.scan_phy,
            until,
            plan.is_discovery_ch,
            out,
        );

        // Solicit nearby HilltopAnchors (and escalate to MicroAnchors only after initial
        // hilltop-only scans via `CAP_JOIN_NEEDS_MICRO_ANCHOR`, verified in `eu868_discovery.qnt`).
        if is_listening && !self.cfg.sim.is_spammer {
            self.send_join_req_on_channel(now_ms, 0, plan.is_discovery_ch, plan.solicit_micro, out);
        }

        // Schedule jittered follow-up discovery retry if still unkeyed after dwell
        let retry_at = now_ms.saturating_add(plan.retry_delay_ms);
        if retry_at < self.cfg.sim.sim_duration_ms || self.cfg.sim.sim_duration_ms == 0 {
            self.schedule_leaf_scan(now_ms, retry_at, out);
        }
    }

    fn schedule_leaf_scan(&mut self, now_ms: u64, at_ms: u64, out: &mut dyn OutputSink) {
        if !self.leaf_sync.schedule_scan(now_ms, at_ms, out) {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
        }
    }

    fn retry_leaf_scan(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if !self.leaf_sync.flush_scan(now_ms, out) {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
        }
    }

    pub(super) fn emit_record_deliver(
        &mut self,
        event_id: u32,
        index: RecordIndex,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if !self.seen_bitmap.insert(event_id) {
            return;
        }
        let copy_len = body.len().min(MAX_INNER_MTU);
        if let Ok(envelope) = RecordEnvelope::new(index, &body[..copy_len]) {
            let _ = out.push(NodeOutput::RecordDeliver { event_id, envelope });
        }
    }

    fn active_uplink_protection(&self) -> ActiveUplinkProtection {
        ActiveUplinkProtection {
            best_anchor_cell_id: self.leaf_sync.best_anchor_cell_id(),
            best_micro_cell_id: self.leaf_sync.best_micro_cell_id(),
            micro_upstream_cell_id: self.micro_upstream_cell_id,
        }
    }

    fn tracked_anchor_slot_view(a: &TrackedAnchor) -> TrackedAnchorSlotView {
        TrackedAnchorSlotView {
            occupied: a.occupied,
            cell_id: a.cell_id,
            peer_uid: a.peer_uid,
            is_micro_anchor: a.is_micro_anchor,
            has_beacon_or_cursor: a.last_beacon_at_ms > 0
                || a.last_beacon_seq > 0
                || a.leaf_cursor > 0
                || a.sack_bits != 0
                || a.pending_cursor_tx.is_some()
                || a.pending_batches != [(0, 0); 4],
            has_pending_cursor_tx: a.pending_cursor_tx.is_some(),
            last_heard_ms: a.last_heard_ms,
        }
    }

    #[cfg(test)]
    fn upsert_tracked_anchor(&mut self, cell_id: u32, peer_uid: u32, is_ma: bool) -> Option<usize> {
        self.upsert_tracked_anchor_with_context(cell_id, peer_uid, is_ma, true, false, false)
    }

    fn upsert_tracked_anchor_with_context(
        &mut self,
        cell_id: u32,
        peer_uid: u32,
        is_ma: bool,
        allow_evict_beacon_backed: bool,
        from_discovery_or_join: bool,
        authenticated_advert: bool,
    ) -> Option<usize> {
        let prot = self.active_uplink_protection();
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied && self.tracked_anchors[i].cell_id == cell_id {
                let existing = Self::tracked_anchor_slot_view(&self.tracked_anchors[i]);
                let (allow_uid, allow_ma) = if authenticated_advert {
                    allow_tracked_anchor_authenticated_advert_update(
                        existing, prot, peer_uid, is_ma,
                    )
                } else {
                    allow_tracked_anchor_role_update(
                        existing,
                        prot,
                        peer_uid,
                        is_ma,
                        from_discovery_or_join,
                    )
                };
                if allow_uid && peer_uid != 0 {
                    self.tracked_anchors[i].peer_uid = peer_uid;
                }
                if allow_ma {
                    self.tracked_anchors[i].is_micro_anchor = is_ma;
                }
                return Some(i);
            }
            i += 1;
        }
        let mut j = 0;
        while j < MAX_TRACKED_ANCHORS {
            if !self.tracked_anchors[j].occupied {
                self.tracked_anchors[j] = TrackedAnchor {
                    occupied: true,
                    cell_id,
                    peer_uid: if peer_uid != 0 { peer_uid } else { cell_id },
                    is_micro_anchor: is_ma,
                    ..TrackedAnchor::EMPTY
                };
                return Some(j);
            }
            j += 1;
        }
        let mut views = [TrackedAnchorSlotView {
            occupied: false,
            cell_id: 0,
            peer_uid: 0,
            is_micro_anchor: false,
            has_beacon_or_cursor: false,
            has_pending_cursor_tx: false,
            last_heard_ms: 0,
        }; MAX_TRACKED_ANCHORS];
        let mut k = 0;
        while k < MAX_TRACKED_ANCHORS {
            views[k] = Self::tracked_anchor_slot_view(&self.tracked_anchors[k]);
            k += 1;
        }
        if let Some(idx) =
            select_tracked_anchor_eviction_victim(&views, prot, allow_evict_beacon_backed)
        {
            self.tracked_anchors[idx] = TrackedAnchor {
                occupied: true,
                cell_id,
                peer_uid: if peer_uid != 0 { peer_uid } else { cell_id },
                is_micro_anchor: is_ma,
                ..TrackedAnchor::EMPTY
            };
            Some(idx)
        } else {
            None
        }
    }

    fn find_anchor_idx(&self, cell_id: CellId) -> Option<usize> {
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied && self.tracked_anchors[i].cell_id == cell_id.0 {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_anchor_idx_by_uid(&self, uid: u32) -> Option<usize> {
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied
                && (self.tracked_anchors[i].peer_uid == uid
                    || self.tracked_anchors[i].cell_id == uid)
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn record_neighbor(&mut self, uid: u32, is_hilltop: bool, snr_db_x4: i16, now_ms: u64) {
        if uid == 0 || uid == self.cfg.node_uid {
            return;
        }
        let mut i = 0;
        while i < MAX_NEIGHBORS {
            if self.neighbors[i].occupied && self.neighbors[i].uid == uid {
                if now_ms.saturating_sub(self.neighbors[i].last_heard_ms) < 60_000 {
                    self.neighbors[i].last_snr_db_x4 = self.neighbors[i]
                        .last_snr_db_x4
                        .mean(SnrQuarterDb(snr_db_x4));
                } else {
                    self.neighbors[i].last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
                }
                self.neighbors[i].is_hilltop |= is_hilltop;
                self.neighbors[i].last_heard_ms = now_ms;
                return;
            }
            i += 1;
        }
        let mut j = 0;
        while j < MAX_NEIGHBORS {
            if !self.neighbors[j].occupied {
                self.neighbors[j] = NeighborEntry {
                    occupied: true,
                    uid,
                    is_hilltop,
                    last_snr_db_x4: SnrQuarterDb(snr_db_x4),
                    last_heard_ms: now_ms,
                    peer_neg_fp: [0u8; 16],
                };
                return;
            }
            j += 1;
        }
        // Evict oldest neighbor
        let mut oldest = 0usize;
        let mut k = 1;
        while k < MAX_NEIGHBORS {
            if self.neighbors[k].last_heard_ms < self.neighbors[oldest].last_heard_ms {
                oldest = k;
            }
            k += 1;
        }
        self.neighbors[oldest] = NeighborEntry {
            occupied: true,
            uid,
            is_hilltop,
            last_snr_db_x4: SnrQuarterDb(snr_db_x4),
            last_heard_ms: now_ms,
            peer_neg_fp: [0u8; 16],
        };
    }

    fn lookup_neighbor_snr_x4(&self, uid: u32, now_ms: u64) -> Option<i16> {
        let mut i = 0;
        while i < MAX_NEIGHBORS {
            if self.neighbors[i].occupied && self.neighbors[i].uid == uid {
                if now_ms.saturating_sub(self.neighbors[i].last_heard_ms) <= 120_000 {
                    let s = self.neighbors[i].last_snr_db_x4.0;
                    return Some(if self.cfg.role == NodeRoleKind::MobileFerry {
                        s.saturating_sub(10) // -2.5 dB mobility margin
                    } else {
                        s
                    });
                }
                return None;
            }
            i += 1;
        }
        None
    }

    pub(super) fn try_mint_tx_idle_permit(&self) -> Option<TxIdlePermit> {
        if self.radio.tx_active() {
            None
        } else {
            Some(TxIdlePermit(()))
        }
    }

    fn select_link_phy(&self, SnrQuarterDb(snr_db_x4): SnrQuarterDb) -> PhyModulation {
        select_adaptive_link_phy(
            self.cfg.region,
            self.cfg.base_phy,
            self.cfg.enable_adaptive_phy,
            self.cfg.enable_eu_sf7_upshift,
            self.cfg.fsk_local_permit(),
            snr_db_x4,
            self.cfg.adaptive_phy_snr_margin_qdb,
        )
    }

    fn anchor_score_x4(SnrQuarterDb(snr_db_x4): SnrQuarterDb, ewma_permille: u16) -> i32 {
        // score = snr_db + 12.0 * (ewma - 0.5), scaled *4: snr_x4 + (48 * (ewma - 500)) / 1000
        let ewma_diff = (ewma_permille as i32) - 500;
        (snr_db_x4 as i32) + ((48 * ewma_diff) / 1_000)
    }

    fn penalize_uplink_ewma(&mut self, cell_id: u32, now_ms: u64, halve: bool) {
        let cooldown_ms = self.cfg.alligator_cooldown_ms;
        if let Some(idx) = self.find_anchor_idx(CellId(cell_id)) {
            let cur = self.tracked_anchors[idx].uplink_ewma_permille as u32;
            let next = if halve {
                (cur / 2).max(50)
            } else {
                ((cur * 7) / 10).max(50)
            } as u16;
            self.tracked_anchors[idx].uplink_ewma_permille = next;
            if next < 350 {
                self.tracked_anchors[idx].alligator_cooldown_until_ms =
                    now_ms.saturating_add(cooldown_ms);
                self.failover_from_alligator(cell_id, now_ms);
            }
        }
    }

    fn reward_uplink_ewma(&mut self, cell_id: u32) {
        if let Some(idx) = self.find_anchor_idx(CellId(cell_id)) {
            let cur = self.tracked_anchors[idx].uplink_ewma_permille as u32;
            let next = ((cur * 7 + 3_000) / 10).min(1_000) as u16;
            self.tracked_anchors[idx].uplink_ewma_permille = next;
            if next >= 350 {
                self.tracked_anchors[idx].alligator_cooldown_until_ms = 0;
            }
        }
    }

    fn failover_from_alligator(&mut self, failed_cell_id: u32, now_ms: u64) {
        if self.leaf_sync.best_anchor_cell_id() == Some(failed_cell_id) {
            let mut best_cand: Option<(u32, i32)> = None;
            let mut i = 0;
            while i < MAX_TRACKED_ANCHORS {
                let a = &self.tracked_anchors[i];
                if a.occupied
                    && !a.is_micro_anchor
                    && a.cell_id != failed_cell_id
                    && a.alligator_cooldown_until_ms <= now_ms
                    && a.uplink_ewma_permille >= 350
                {
                    let sc = Self::anchor_score_x4(a.last_snr_db_x4, a.uplink_ewma_permille);
                    if best_cand.is_none_or(|(_, bsc)| sc > bsc) {
                        best_cand = Some((a.cell_id, sc));
                    }
                }
                i += 1;
            }
            if let Some((cid, _)) = best_cand {
                self.leaf_sync.set_best_anchor(Some(cid));
                self.ulp_cache.cell_id = cid;
            } else if self.leaf_sync.best_micro_cell_id().is_some() {
                self.leaf_sync.set_best_anchor(None);
            }
        }
        if self.cfg.role == NodeRoleKind::MicroAnchor
            && self.micro_upstream_cell_id == Some(failed_cell_id)
        {
            let mut best_cand: Option<(u32, i32)> = None;
            let mut i = 0;
            while i < MAX_TRACKED_ANCHORS {
                let a = &self.tracked_anchors[i];
                if a.occupied
                    && !a.is_micro_anchor
                    && a.cell_id != failed_cell_id
                    && a.alligator_cooldown_until_ms <= now_ms
                    && a.uplink_ewma_permille >= 350
                {
                    let sc = Self::anchor_score_x4(a.last_snr_db_x4, a.uplink_ewma_permille);
                    if best_cand.is_none_or(|(_, bsc)| sc > bsc) {
                        best_cand = Some((a.cell_id, sc));
                    }
                }
                i += 1;
            }
            if let Some((cid, _)) = best_cand {
                self.micro_upstream_cell_id = Some(cid);
                let up_uid = self
                    .find_anchor_idx(CellId(cid))
                    .map(|idx| self.tracked_anchors[idx].peer_uid)
                    .unwrap_or(cid);
                self.micro_policy = Some(MicroAnchorProxyPolicy::new_micro_anchor(
                    self.cfg.node_uid,
                    up_uid,
                ));
            }
        }
    }

    fn best_healthy_anchor_uid(&self, now_ms: u64) -> u32 {
        if let Some(cid) = self.leaf_sync.best_anchor_cell_id() {
            if let Some(idx) = self.find_anchor_idx(CellId(cid)) {
                let a = &self.tracked_anchors[idx];
                if a.alligator_cooldown_until_ms <= now_ms && a.uplink_ewma_permille >= 350 {
                    return a.peer_uid;
                }
            }
        }
        // Check other healthy hilltop anchors
        let mut best_hilltop: Option<(u32, i32)> = None;
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            let a = &self.tracked_anchors[i];
            if a.occupied
                && !a.is_micro_anchor
                && a.alligator_cooldown_until_ms <= now_ms
                && a.uplink_ewma_permille >= 350
            {
                let sc = Self::anchor_score_x4(a.last_snr_db_x4, a.uplink_ewma_permille);
                if best_hilltop.is_none_or(|(_, bsc)| sc > bsc) {
                    best_hilltop = Some((a.peer_uid, sc));
                }
            }
            i += 1;
        }
        if let Some((uid, _)) = best_hilltop {
            return uid;
        }
        if let Some(mcid) = self.leaf_sync.best_micro_cell_id() {
            if let Some(idx) = self.find_anchor_idx(CellId(mcid)) {
                return self.tracked_anchors[idx].peer_uid;
            }
        }
        u32::MAX
    }

    /// Direct `RadioRx` entry point (equivalent to `NodeAgent::step(NodeInput::RadioRx { .. })`).
    #[allow(clippy::too_many_arguments)]
    pub fn step_radio_rx(
        &mut self,
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        rssi_dbm: i16,
        snr_db_x4: i16,
        bytes: &[u8],
        out: &mut dyn OutputSink,
    ) {
        self.uplinks.flush_obligations(out);
        self.retry_leaf_scan(now_ms, out);
        self.advance_time(now_ms);
        self.handle_radio_rx(now_ms, freq_hz, phy, rssi_dbm, snr_db_x4, bytes, out);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn step_record_tx(
        &mut self,
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        index: RecordIndex,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        self.uplinks.flush_obligations(out);
        self.retry_leaf_scan(now_ms, out);
        self.advance_time(now_ms);
        self.handle_record_tx(now_ms, event_id, priority, dst, index, body, out);
    }
}

impl<const W: usize, H: CryptoHash + CryptoVerifier + AeadCipher, const R: usize> NodeAgent
    for AnchorBeaconedAgent<W, H, R>
{
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        self.uplinks.flush_obligations(out);
        match input {
            NodeInput::Timer { now_ms, timer_id } => {
                self.retry_leaf_scan(now_ms, out);
                self.advance_time(now_ms);
                self.handle_timer(now_ms, timer_id, out);
            }
            NodeInput::RecordTx {
                now_ms,
                event_id,
                priority,
                dst,
                index,
                body,
            } => {
                self.step_record_tx(now_ms, event_id, priority, dst, index, body, out);
            }
            NodeInput::RadioRx {
                now_ms,
                freq_hz,
                phy,
                rssi_dbm,
                snr_db_x4,
                bytes,
            } => {
                self.step_radio_rx(now_ms, freq_hz, phy, rssi_dbm, snr_db_x4, bytes, out);
            }
            NodeInput::TxDone { now_ms, tx_id } => {
                self.retry_leaf_scan(now_ms, out);
                let now_s = now_ms / 1_000;
                self.warm.reap_expired(self.rtc_valid, now_s);
                let ctx = self.power_eval_context();
                let Some(completed) = self.radio.ctrl.complete_tx(now_ms, tx_id, ctx) else {
                    return;
                };
                self.advance_time(now_ms);
                if let Some(lease) = completed
                    .meta
                    .then_listen
                    .filter(|lease| lease.until_ms > now_ms)
                {
                    if self.open_rx_listen(
                        now_ms,
                        lease.freq_hz,
                        lease.phy,
                        lease.until_ms,
                        false,
                        out,
                    ) {
                        self.radio.set_rx_lease(Some(lease));
                    }
                } else {
                    self.maybe_enter_sleep(now_ms, out);
                }
                if let Some(mut plan) = completed.meta.post_beacon {
                    plan.at_ms = plan.at_ms.max(now_ms);
                    self.radio.post_beacon = Some(PostBeaconState::AwaitingTimer(plan));
                }
                self.schedule_post_beacon_broadcast(out);
                self.pump_queues(now_ms, out);
                return;
            }
            NodeInput::CadActivity {
                now_ms,
                freq_hz,
                phy,
            } => {
                self.retry_leaf_scan(now_ms, out);
                if let Some(token) = self.radio.ctrl.try_mint_cad_wake_token(self.uses_cad_wor()) {
                    self.wake_from_cad(token, now_ms, freq_hz, phy, out);
                }
            }
            NodeInput::ClockSourceUpdated {
                now_ms,
                clock_source,
            } => {
                self.retry_leaf_scan(now_ms, out);
                self.advance_time(now_ms);
                self.cfg.clock_source = clock_source;
                if let ClockSource::Xtal32k { ppm } = clock_source {
                    self.cfg.xtal_ppm = ppm.clamp(20, 100);
                }
            }
        }
        self.schedule_post_beacon_broadcast(out);
    }

    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.last_telemetry
    }

    fn telemetry_stats(&self) -> AgentStats {
        self.stats
    }
}

mod rx;
mod sync;
mod timers;
mod tx;

#[cfg(test)]
mod tests;
