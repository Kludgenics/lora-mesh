//! Pure `#![no_std]` Byte-Only `NodeAgent` Protocol Seam & `AnchorBeaconedAgent`.
//!
//! Zero `std`, zero `alloc`, zero `unsafe`, zero floating-point (`f32`/`f64`).
//! Every RF transmission passes through `DtnPriorityQueue` / `AirtimeBucket` and
//! fail-closed `check_tx_legal` at the exact emitted physical frequency before
//! `NodeOutput::RadioTx` is pushed (`1 <= len <= MAX_INNER_MTU`).
//!
//! Spec: `docs/01`–`docs/15`
//! Formal: `formal/quint/node_agent.qnt`, `crates/meshanthrope-core/src/kani_proofs.rs`

pub mod body_transfer;
pub mod cursor_handoff;
pub mod join;
#[cfg(any(kani, test))]
pub(crate) mod kani_fixtures;
pub mod leaf_sync;
pub mod link_tpc;
pub mod radio_power;
pub mod radio_session;
pub mod regulatory_gate;
pub mod sync_schedule;
pub mod tx_scheduler;
pub mod uplink_attempt;
pub use body_transfer::{
    ActiveReassembler, BodyChunkOutcome, BodyFetchStage, BodyPumpAction, BodyTransferFsm,
    LeaseRenewOutcome, PendingBodyFetch, ReasmIngestOutcome, RxPhyLease, BODY_FETCH_MAX_RETRIES,
    BODY_FETCH_RX_LISTEN_MS, BODY_FETCH_TIMEOUT_MS, BODY_REQ_HOLD_EPOCH_MS,
    BODY_SERVE_RX_LISTEN_MS, MAX_ACTIVE_REASSEMBLERS, MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS,
    MAX_BATTERY_RX_LEASE_HOLD_MS, MAX_PENDING_BODY_FETCHES, REASM_PROTECT_WINDOW_MS,
};
pub use cursor_handoff::{
    coalesce_cursor_seq, resolve_cursor_reply_base, BundleBatchIngestOutcome, CoalesceWindow,
    CodedRepairIngestOutcome, CodedRepairPlan, CursorHandoffOwner, CursorTimeoutOutcome,
    HistoryGapNotice, PendingBatchRange, SnrQuarterDb, TrackedAnchor, COALESCE_WINDOW_CAP,
    MAX_PENDING_BATCHES_PER_ANCHOR, MAX_TRACKED_ANCHORS,
};
pub use join::{
    allow_tracked_anchor_authenticated_advert_update, allow_tracked_anchor_role_update,
    is_protected_anchor, select_tracked_anchor_eviction_victim, ActiveUplinkProtection,
    DiscoveryBeaconPlan, DiscoveryJoinFsm, JoinAckChannel, JoinAckScheduleDecision,
    JoinAckScheduleRequest, JoinAckTimerToken, LeafDiscoveryScanPlan, PendingJoinAck,
    TrackedAnchorSlotView, MAX_PENDING_JOIN_ACKS,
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
pub use radio_session::TxAdmissionMode;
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
pub use sync::{compute_packed_batch_end_seq, SINGLE_FRAME_BUNDLE_PAYLOAD_MAX};
#[cfg(kani)]
pub(crate) use sync::{decode_varint_u32, encode_varint_u32, zigzag_decode_u32, zigzag_encode_i32};
pub use timers::{evaluate_cursor_sync_timeout, CursorTimeoutDecision};

use crate::boards::{BoardTarget, McuSleepCapabilities};
use crate::codec::{
    decode_frame, encode_frame, BeaconFrame, DataBundleHeader, FrameHeader, HeaderProfile, MsgType,
    TransportAdapter, BEACON_EXT_LEN, BEACON_MIN_LEN, BEACON_STD_LEN, MAX_INNER_MTU,
    NEGENTROPY_VERSION,
};
use crate::crypto::{
    open_frame_header, seal_frame_header, AeadCipher, CipherSuite, RebootNonceGuard, ReplayWindow,
};
use crate::discovery::{
    JoinAdmissionTable, RendezvousPhase, ScheduledMicroPull, SignedDiscoveryAdvert,
    SIGNED_DISCOVERY_ADVERT_LEN,
};
use crate::dtn::{Priority, P2_UTIL_SUPPRESS_PCT};
use crate::identity::{CryptoHash, CryptoVerifier, DeviceId};
use crate::mailbox::{insert_mailbox_generic, MailboxSlot, RecipientBloom64, RepTier};
use crate::mission_sleep::{
    power_state_triggers_amnesia, resolve_mission_power_state, IdleSleepPolicy, MissionSleepInputs,
};
use crate::persistence::{ActiveUplinkState, WakeKind, WorkingCellLease};
use crate::power::{PowerState, SleepLockTable};
use crate::rateless_iblt::RatelessPeelSession;
use crate::reconcile::{
    decode_neg_mode1_with_skip, decode_neg_mode2, encode_neg_mode1_with_skip, encode_neg_mode2,
    max_mode1_ranges, max_mode2_ids, MicroAnchorProxyPolicy, MmrError, MmrLog, NegMode, NegRangeFp,
    NegentropyStore, NodeRoleKind, SyncItem, MAX_EPOCH_TS_DELTA_MS,
};
use crate::records::{
    encode_inline_record, BodyChunk, BodyReq, BundleEntry, RecordEnvelope, RecordIndex,
    ScopedRecordStore, StorePolicy, BODY_CHUNK_HDR_LEN, BODY_REQ_LEN, INLINE_BODY_MAX_LEN,
    MAX_RECORD_BODY_BYTES, RECORD_FLAG_INLINE_BODY,
};
use crate::regulatory::{
    legal_fhss_channels_for_phy, phy_max_frame_bytes, select_tx_channel, SimRegime,
};
use crate::rtc_margin::{
    ClockSource, Confidence, Coverage, LocalGroupSchedule, RtcEstimate, RtcMarginEstimator,
    RtcPolicy, DEFAULT_OBSERVE_MAX_GAP_MS,
};
use crate::state_plane::{LatestStateSlot, LatestStateTable};
use crate::toa::{phy_toa_ms_ceil, BandwidthKhz, PhyModulation, SpreadingFactor};
use crate::ulp::{RtcBeaconCache, UlpWakeDecision};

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
pub const MAX_NEIGHBORS: usize = 16;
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
    CtrlPump,
    BodyFetchTimeout {
        slot_idx: u8,
    },
    BackboneStart {
        at_ms: u64,
    },
    BackboneEnd {
        until_ms: u64,
    },
    SyncSlotWake {
        wake_at_ms: u64,
    },
    PendingJoinAck(JoinAckTimerToken),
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

/// Declares `AgentStats` once and derives its field tables, so counters are added in one place
/// and surface automatically in simulator output (no per-field plumbing).
macro_rules! agent_stats {
    (
        counters { $( $(#[$doc:meta])* $name:ident ),+ $(,)? }
        arrays { $( $(#[$adoc:meta])* $aname:ident [$alen:expr] ),+ $(,)? }
    ) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct AgentStats {
            $( $(#[$doc])* pub $name: u64, )+
            $( $(#[$adoc])* pub $aname: [u16; $alen], )+
        }

        impl AgentStats {
            /// Every scalar counter name, in declaration order.
            pub const FIELD_NAMES: &'static [&'static str] = &[$( stringify!($name) ),+];
            /// Every array counter name, in declaration order.
            pub const ARRAY_NAMES: &'static [&'static str] = &[$( stringify!($aname) ),+];

            pub const fn new() -> Self {
                Self { $( $name: 0, )+ $( $aname: [0; $alen], )+ }
            }

            /// `(name, value)` for every scalar counter, in `FIELD_NAMES` order.
            pub fn fields(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
                [$( (stringify!($name), self.$name) ),+].into_iter()
            }

            /// `(name, slice)` for every array counter, in `ARRAY_NAMES` order.
            pub fn arrays(&self) -> impl Iterator<Item = (&'static str, &[u16])> + '_ {
                [$( (stringify!($aname), &self.$aname[..]) ),+].into_iter()
            }

            /// Saturating per-field sum, used to aggregate across nodes.
            pub fn merge(&mut self, other: &Self) {
                $( self.$name = self.$name.saturating_add(other.$name); )+
                $(
                    let mut i = 0;
                    while i < $alen {
                        self.$aname[i] = self.$aname[i].saturating_add(other.$aname[i]);
                        i += 1;
                    }
                )+
            }
        }
    };
}

agent_stats! {
    counters {
        ulp_silent_skips,
        ulp_main_wakes,
        drift_sync_losses,
        spam_rejected,
        legal_tx_blocked,
        ctrl_queue_full_drops,
        phy_lease_rejected,
        radio_output_rejected,
        anchor_switches,
        cursor_timeouts,
        sack_repairs_sent,
        sack_repairs_decoded,
        /// Frames refused because they exceed the legal per-transmission size for the PHY.
        oversize_for_phy,
        /// Record/app payloads refused because they exceed `MAX_RECORD_BODY_BYTES` or cannot fit
        /// even an `IndexOnly` frame at the PHY MTU.
        app_payload_exceeds_mtu,
    }
    arrays {
        /// `oversize_for_phy` broken down by 5-bit wire `msg_type`.
        oversize_by_msg_type[32],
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
    /// Policy controlling whether a joined battery node retains warm SRAM across idle periods
    /// or drops to the lowest wake-capable sleep state (`LowestWakeCapable` default).
    pub idle_sleep_policy: IdleSleepPolicy,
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
            idle_sleep_policy: IdleSleepPolicy::LowestWakeCapable,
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
            idle_sleep_policy: IdleSleepPolicy::LowestWakeCapable,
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
struct NeighborEntry {
    uid: u32,
    is_hilltop: bool,
    last_snr_db_x4: SnrQuarterDb,
    last_heard_ms: u64,
    peer_neg_fp: [u8; 16],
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

/// Preflight-checked transmit frame bundling [`PhyLeaseToken`], [`TxTrafficClass`],
/// destination peer, post-TX RX intent, and bounded `1..=MAX_INNER_MTU` wire bytes.
///
/// Derives `is_discovery()` from [`PhyLeaseToken::Discovery`] and `is_p2_traffic()` from
/// [`TxTrafficClass::P2`] so redundant boolean flags cannot diverge (`AGENTS.md` §5.8).
#[derive(Clone, Copy)]
pub(super) struct ReadyTxFrame<'a> {
    phy_token: PhyLeaseToken,
    class: TxTrafficClass,
    dst_uid: Option<NodeUid>,
    post_tx_rx: PostTxRxIntent,
    bytes: &'a [u8],
}

impl<'a> ReadyTxFrame<'a> {
    fn new(
        phy_token: PhyLeaseToken,
        class: TxTrafficClass,
        dst_uid: Option<u32>,
        post_tx_rx: PostTxRxIntent,
        bytes: &'a [u8],
    ) -> Result<Self, ()> {
        if bytes.is_empty() || bytes.len() > MAX_INNER_MTU {
            return Err(());
        }
        Ok(Self {
            phy_token,
            class,
            dst_uid: dst_uid.map(NodeUid),
            post_tx_rx,
            bytes,
        })
    }

    const fn phy_token(&self) -> PhyLeaseToken {
        self.phy_token
    }

    const fn class(&self) -> TxTrafficClass {
        self.class
    }

    const fn dst_uid(&self) -> Option<NodeUid> {
        self.dst_uid
    }

    const fn post_tx_rx(&self) -> PostTxRxIntent {
        self.post_tx_rx
    }

    const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub(super) const fn is_discovery(&self) -> bool {
        matches!(self.phy_token, PhyLeaseToken::Discovery)
    }

    pub(super) const fn is_p2_traffic(&self) -> bool {
        matches!(self.class, TxTrafficClass::P2)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CursorSyncTxMeta {
    pub peer_cell_id: u32,
    pub known_seq: u32,
    pub target_seq: u32,
    pub attempt: u8,
    pub is_micro_anchor_pull: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum TxPurpose {
    Traffic(TxTrafficClass),
    Beacon {
        broadcast_base_seq: Option<u32>,
    },
    LinkAck,
    /// Carries the cursor-sync timeout/tracking obligation across both immediate TX
    /// and deferred `ctrl_queue` TX so queued requests never lose `CursorSyncTimeout`.
    CursorSync(CursorSyncTxMeta),
}

impl TxPurpose {
    const fn is_reserved_priority(&self) -> bool {
        matches!(
            self,
            Self::Beacon { .. } | Self::LinkAck | Self::Traffic(TxTrafficClass::P0)
        )
    }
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

const fn record_retention_tier(
    priority: Priority,
    index: &RecordIndex,
    trusted: Option<crate::records::TrustedRecordWitness>,
) -> crate::records::RecordRetentionTier {
    if matches!(priority, Priority::P2Backfill) {
        crate::records::RecordRetentionTier::Backfill
    } else if matches!(priority, Priority::P0Sos) || index.is_priority_p0() {
        crate::records::RecordRetentionTier::P0Sos
    } else if index.is_authenticated() && !index.is_latest_wins() {
        match trusted {
            Some(witness) => crate::records::RecordRetentionTier::TrustedPinned(witness),
            None => crate::records::RecordRetentionTier::Standard,
        }
    } else {
        crate::records::RecordRetentionTier::Standard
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

/// Compact persistent node identity retained by [`AnchorBeaconedAgent`] (saves ~2 KB vs
/// duplicating flash `ColdState` + `WarmState` caches in RAM while keeping MCU footprint bounded).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AgentColdIdentity {
    device_id: DeviceId,
    cert_serial_hash: [u8; 8],
    monotonic_reboot_epoch: u32,
}

const fn default_cold_identity(node_uid: u32) -> AgentColdIdentity {
    let mut dev_bytes = [0x42u8; 32];
    let uid_b = node_uid.to_le_bytes();
    dev_bytes[0] = uid_b[0];
    dev_bytes[1] = uid_b[1];
    dev_bytes[2] = uid_b[2];
    dev_bytes[3] = uid_b[3];
    AgentColdIdentity {
        device_id: DeviceId(dev_bytes),
        cert_serial_hash: [1; 8],
        monotonic_reboot_epoch: 1,
    }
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
    ctrl: RadioController<AnchorTxMeta, ()>,
    ctrl_queue: CtrlTxQueue<QueuedCtrlTx, 4>,
    pending_burst: PendingBurst<ActiveBurst>,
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
        initial_sleep_power: PowerState,
    ) -> Self {
        let ctrl = if is_always_on {
            RadioController::new_initial(0, true, working_freq_hz, base_phy, until_ms)
        } else {
            RadioController::new_sleep_with_power(initial_sleep_power)
        };
        Self {
            ctrl,
            ctrl_queue: CtrlTxQueue::new(),
            pending_burst: PendingBurst::idle(),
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
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NodeUid(pub u32);

/// A full-width cell identifier from a beacon or reconciliation frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CellId(u32);

impl CellId {
    pub const fn from_wire(value: u32) -> Self {
        Self(value)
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
    body_transfer: BodyTransferFsm,
    rateless_session: RatelessPeelSession,
    active_chat_until_ms: Option<u64>,
    local_groups: [LocalGroupSchedule; MAX_LOCAL_GROUPS],
    rtc_estimator: RtcMarginEstimator,
    scope_keys: [Option<KeySlot>; MAX_SCOPE_KEYS],
    peer_pubkeys: [Option<KeySlot>; MAX_PEER_PUBKEYS],
    require_signed_discovery: bool,
    nonce_guard: RebootNonceGuard,
    rx_replay: ReplayWindow,
    seen_bitmap: EventSeenBitmap,
    mailbox: [Option<MailboxSlot>; 16],
    mailbox_bloom: RecipientBloom64,
    cell_interest_bloom: RecipientBloom64,
    peer_interest_blooms: [u32; MAX_NEIGHBORS],
    backbone_window_until_ms: u64,
    join_admission: JoinAdmissionTable<16>,
    cold: AgentColdIdentity,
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
    cursor_handoff: CursorHandoffOwner,
    leaf_sync: LeafSyncFsm,
    discovery_join: DiscoveryJoinFsm,
    micro_upstream_cell_id: Option<u32>,
    micro_policy: Option<MicroAnchorProxyPolicy>,
    neighbors: [Option<NeighborEntry>; MAX_NEIGHBORS],
    uplinks: UplinkAttemptTable<8>,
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
        let _ = self.radio.ctrl_queue.push(
            QueuedCtrlTx {
                len,
                ..QueuedCtrlTx::EMPTY
            },
            1,
            |e| matches!(e.purpose, TxPurpose::Beacon { .. } | TxPurpose::LinkAck),
        );
    }

    #[cfg(kani)]
    pub(crate) fn seed_queued_beacon_for_proof(&mut self, base_seq: u32) {
        self.seed_queued_tx_for_proof(16);
        self.radio.ctrl_queue.clear();
        let _ = self.radio.ctrl_queue.push(
            QueuedCtrlTx {
                len: 16,
                purpose: TxPurpose::Beacon {
                    broadcast_base_seq: Some(base_seq),
                },
                ..QueuedCtrlTx::EMPTY
            },
            1,
            |e| matches!(e.purpose, TxPurpose::Beacon { .. } | TxPurpose::LinkAck),
        );
    }

    #[cfg(kani)]
    pub(crate) fn has_sleep_lock(&self, kind: crate::power::SleepLockKind) -> bool {
        self.radio.ctrl.has_sleep_lock(kind)
    }

    pub const fn zeroed_placeholder(crypto: H) -> Self {
        let cfg = AnchorAgentConfig::default_us915(1, 0, NodeRoleKind::BatteryLeaf);
        let cold = AgentColdIdentity {
            device_id: DeviceId([0u8; 32]),
            cert_serial_hash: [0u8; 8],
            monotonic_reboot_epoch: 1,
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
            body_transfer: BodyTransferFsm::new(),
            rateless_session: RatelessPeelSession::EMPTY,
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
            mailbox: [None; 16],
            mailbox_bloom: RecipientBloom64::new(),
            cell_interest_bloom: RecipientBloom64::new(),
            peer_interest_blooms: [0u32; MAX_NEIGHBORS],
            backbone_window_until_ms: 0,
            join_admission: JoinAdmissionTable::new(),
            cold,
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
            cursor_handoff: CursorHandoffOwner::new(),
            leaf_sync: LeafSyncFsm::new(),
            discovery_join: DiscoveryJoinFsm::new(),
            micro_upstream_cell_id: None,
            micro_policy: None,
            neighbors: [None; MAX_NEIGHBORS],
            uplinks: UplinkAttemptTable::new(),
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
    ///     fn encrypt_in_place_detached(&self, _: &[u8; 32], _: &[u8; 12], _: &[u8], _: &mut [u8]) -> Result<[u8; 16], CryptoError> { Ok([0; 16]) }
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
    ///     fn encrypt_in_place_detached(&self, _: &[u8; 32], _: &[u8; 12], _: &[u8], _: &mut [u8]) -> Result<[u8; 16], CryptoError> { Ok([0; 16]) }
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
        let cold = default_cold_identity(cfg.node_uid);
        let leaf_sync = LeafSyncFsm::new_for_role(is_always_on, cell_id, cfg.working_freq_hz, 1);
        let caps = McuSleepCapabilities::for_board(cfg.board);
        let initial_sleep_power = resolve_mission_power_state(MissionSleepInputs {
            is_always_on,
            caps,
            radio_floor: None,
            rail_or_aux_floor: None,
            radio_cad_or_autonomous_rx: false,
            timer_armed: true,
            unpersisted_work_pending: false,
            eu868_duty_cycle_debt_active: false,
            rtc_regulatory_ledger_retained: caps.deep_sleep_timer_wake,
            retain_warm_sram_session: false,
        });
        let radio = VolatileRadioState::new_initial(
            is_always_on,
            cfg.working_freq_hz,
            cfg.base_phy,
            cfg.sim.sim_duration_ms.max(60_000),
            initial_sleep_power,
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
            body_transfer: BodyTransferFsm::new(),
            rateless_session: RatelessPeelSession::EMPTY,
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
            mailbox: [None; 16],
            mailbox_bloom: RecipientBloom64::new(),
            cell_interest_bloom: RecipientBloom64::new(),
            peer_interest_blooms: [0u32; MAX_NEIGHBORS],
            backbone_window_until_ms: 0,
            join_admission: JoinAdmissionTable::new(),
            cold,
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
            cursor_handoff: CursorHandoffOwner::new(),
            leaf_sync,
            discovery_join: DiscoveryJoinFsm::new(),
            micro_upstream_cell_id: None,
            micro_policy: None,
            neighbors: [None; MAX_NEIGHBORS],
            uplinks: UplinkAttemptTable::new(),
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
        let cold = default_cold_identity(cfg.node_uid);
        let working_freq_hz = cfg.working_freq_hz;
        let caps = McuSleepCapabilities::for_board(cfg.board);
        let initial_sleep_power = resolve_mission_power_state(MissionSleepInputs {
            is_always_on,
            caps,
            radio_floor: None,
            rail_or_aux_floor: None,
            radio_cad_or_autonomous_rx: false,
            timer_armed: true,
            unpersisted_work_pending: false,
            eu868_duty_cycle_debt_active: false,
            rtc_regulatory_ledger_retained: caps.deep_sleep_timer_wake,
            retain_warm_sram_session: false,
        });
        let radio = VolatileRadioState::new_initial(
            is_always_on,
            cfg.working_freq_hz,
            cfg.base_phy,
            cfg.sim.sim_duration_ms.max(60_000),
            initial_sleep_power,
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
        self.body_transfer.reset();
        self.rateless_session.reset();
        self.active_chat_until_ms = None;
        self.local_groups = [LocalGroupSchedule::EMPTY; MAX_LOCAL_GROUPS];
        self.rtc_estimator.reset();
        self.scope_keys = [None; MAX_SCOPE_KEYS];
        self.peer_pubkeys = [None; MAX_PEER_PUBKEYS];
        self.require_signed_discovery = false;
        self.nonce_guard = RebootNonceGuard::new(1);
        self.rx_replay = ReplayWindow::new();
        self.seen_bitmap = EventSeenBitmap::new();
        self.mailbox = [None; 16];
        self.mailbox_bloom = RecipientBloom64::new();
        self.join_admission = JoinAdmissionTable::new();
        self.cold = cold;
        self.rtc_valid = true;
        self.rtc_armed = true;
        self.ulp_cache = RtcBeaconCache::EMPTY;
        self.radio = radio;
        self.airtime_sec_buckets = [0u16; 16];
        self.last_airtime_sec = 0;
        self.forced_util_pct = None;
        self.util_pct = 0;
        self.cursor_handoff.reset();
        self.leaf_sync = LeafSyncFsm::new_for_role(is_always_on, cell_id, working_freq_hz, 1);
        self.discovery_join.reset();
        self.micro_upstream_cell_id = None;
        self.micro_policy = None;
        self.neighbors = [None; MAX_NEIGHBORS];
        self.uplinks.clear();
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
                        timer_id: TimerId::BackboneStart { at_ms: period },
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
        self.rtc_valid = false;
        let always_on = self.is_always_on();
        let _ = self.leaf_sync.restore_after_wake(
            &mut self.cold.monotonic_reboot_epoch,
            &mut self.nonce_guard,
            WakeKind::PowerDownColdBoot,
            false,
            now_ms / 1_000,
            always_on,
            &mut self.ulp_cache,
        );
        self.rtc_valid = false;
        self.reg.wake_from_deep_sleep(now_ms, false);
        self.leaf_sync.reset(&mut self.ulp_cache);
        self.discovery_join.reset();
        let prev_power = self.power_state();
        self.radio = VolatileRadioState::new_sleep_with_power(prev_power);
        self.uplinks.clear();
        self.last_telemetry = None;
        self.concentrator_adr_tier = 0;
        self.concentrator_adr_backoff_2db = 0;
        self.link_tpc.cold_boot_reset(0);
        self.cursor_handoff.clear_volatile_on_cold_boot();
        self.reg.clear_dtn_queue();
        self.deferred_records.clear();
        self.state_plane.clear();
        self.state_rr_bucket = 0;
        self.cell_interest_bloom = RecipientBloom64::new();
        self.cell_scope_mask = crate::iblt::ScopeMask64::EMPTY;
        self.peer_interest_blooms = [0u32; MAX_NEIGHBORS];
        self.backbone_window_until_ms = 0;
        self.body_transfer.reset();
        self.rateless_session.reset();
        self.neighbors = [None; MAX_NEIGHBORS];
        self.active_chat_until_ms = None;
        self.local_groups = [LocalGroupSchedule::EMPTY; MAX_LOCAL_GROUPS];
        self.rtc_estimator.reset();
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
        self.leaf_sync.phase()
    }

    pub const fn active_uplink_state(&self) -> ActiveUplinkState {
        self.leaf_sync.active_uplink_state()
    }

    pub const fn working_lease(&self) -> Option<WorkingCellLease> {
        self.leaf_sync.working_lease()
    }

    /// Retry phase for diagnostics and the strict EU868 trace replay.
    pub const fn discovery_scan_attempts(&self) -> u8 {
        self.leaf_sync.disc_attempts()
    }

    pub(super) fn join_tx_ctx(&self) -> join::JoinTxCtx {
        join::JoinTxCtx {
            role: self.cfg.role,
            node_uid: self.cfg.node_uid,
            cell_id: self.cell_id.0,
            working_freq_hz: self.cfg.working_freq_hz,
            base_phy: self.cfg.base_phy,
            active_epoch: self.active_epoch,
            beacon_interval_s: self.cfg.beacon_interval_s,
            next_beacon_at_ms: self.next_beacon_at_ms,
            skip_join_pow: self.cfg.sim.skip_join_pow,
            device_id: self.cold.device_id.0,
            cert_serial_hash: self.cold.cert_serial_hash,
        }
    }

    pub(super) fn join_rx_ctx(&self) -> join::JoinRxCtx {
        join::JoinRxCtx {
            region: self.cfg.region,
            role: self.cfg.role,
            is_infra_role: self.is_infra_role(),
            node_uid: self.cfg.node_uid,
            node_idx: self.cfg.node_idx,
            cell_id: self.cell_id.0,
            working_freq_hz: self.cfg.working_freq_hz,
            discovery_freq_hz: self.cfg.discovery_freq_hz,
            base_phy: self.cfg.base_phy,
            beacon_interval_s: self.cfg.beacon_interval_s,
            enable_sync_circuit: self.cfg.enable_sync_circuit,
            is_eu_h17_dual_cell: self.cfg.channel_plan.is_eu_h17_dual_cell(),
            skip_join_pow: self.cfg.sim.skip_join_pow,
            require_signed_discovery: self.require_signed_discovery,
            util_pct: self.util_pct,
        }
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
            self.open_rx_listen_kind(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                effective_until,
                RxKind::Ordinary,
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
        let Ok((next_counter, wire_nonce)) = self.nonce_guard.peek_next_wire_nonce() else {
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
            return false;
        };
        let dst_opt = if dst_uid == u32::MAX {
            None
        } else {
            Some(dst_uid)
        };
        let Ok(ready) = ReadyTxFrame::new(
            PhyLeaseToken::Base,
            TxTrafficClass::P1,
            dst_opt,
            PostTxRxIntent::PreservePrior,
            &frame[..len],
        ) else {
            return false;
        };
        let outcome = self.try_transmit_or_queue_ctrl(now_ms, ready, out);
        if !matches!(outcome, TxSubmitOutcome::Rejected(_)) {
            self.nonce_guard.commit_wire_nonce(next_counter);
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
        let Ok(ready) = ReadyTxFrame::new(
            PhyLeaseToken::Discovery,
            TxTrafficClass::Discovery,
            None,
            PostTxRxIntent::PreservePrior,
            &frame[..len],
        ) else {
            return false;
        };
        self.try_transmit_or_queue_ctrl(now_ms, ready, out)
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
            max_chunk_bytes: self.body_chunk_max_bytes() as u16,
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
        let (planned_hold_ms, post_tx_rx) = if !self.is_always_on() {
            let Some(hold_ms) =
                self.body_transfer
                    .plan_body_req_rx_hold(now_ms, BODY_FETCH_RX_LISTEN_MS, false)
            else {
                return false;
            };
            (
                Some(hold_ms),
                PostTxRxIntent::fixed(self.cfg.working_freq_hz, self.cfg.base_phy, hold_ms),
            )
        } else {
            (None, PostTxRxIntent::PreservePrior)
        };
        let Ok(ready) = ReadyTxFrame::new(
            PhyLeaseToken::Base,
            TxTrafficClass::ControlSync,
            Some(peer_uid),
            post_tx_rx,
            &frame[..flen],
        ) else {
            return false;
        };
        let sent = self.try_transmit_no_queue(now_ms, ready, out).is_ok();
        if sent {
            if let Some(hold_ms) = planned_hold_ms {
                self.body_transfer.commit_body_req_rx_hold(hold_ms);
            }
        }
        sent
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
        self.rtc_valid && self.leaf_sync.working_lease().is_some()
    }

    pub const fn rtc_valid(&self) -> bool {
        self.rtc_valid
    }

    pub const fn drift_accum_ms(&self) -> u32 {
        self.leaf_sync.drift_accum_ms()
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
        self.cursor_handoff.leaf_cursor(peer_cell_id)
    }

    pub fn max_leaf_cursor(&self) -> u32 {
        self.cursor_handoff.max_leaf_cursor()
    }

    /// Number of out-of-order `DataBundle` batches currently buffered behind an unhealed RF hole
    /// across tracked anchors (non-zero indicates transient gap-healing is in progress).
    pub fn pending_gap_count(&self) -> usize {
        self.cursor_handoff.pending_gap_count()
    }

    pub fn alligator_cooldown_until_ms(&self, peer_cell_id: u32) -> u64 {
        self.cursor_handoff
            .alligator_cooldown_until_ms(peer_cell_id)
    }

    pub fn max_alligator_cooldown_until_ms(&self) -> u64 {
        self.cursor_handoff.max_alligator_cooldown_until_ms()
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
        self.cursor_handoff.uplink_ewma_permille(peer_cell_id)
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
        self.uplinks
            .max_pending_retry_attempt()
            .max(self.cursor_handoff.max_sync_retry_count())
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
        if !valid {
            self.reg.invalidate_rtc();
        }
    }

    pub fn set_warm_working_lease(&mut self, cell_id: u32, issued_at_s: u64, ttl_s: u32) {
        self.leaf_sync.set_warm_working_lease(
            cell_id,
            self.cfg.working_freq_hz,
            self.active_epoch,
            issued_at_s,
            ttl_s,
            &mut self.ulp_cache,
        );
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
        let exceeded =
            self.leaf_sync
                .advance_crystal_drift(elapsed_s, ppm, self.cfg.beacon_interval_s.max(1));
        self.reap_and_eval_power(now_ms);
        if exceeded {
            self.leaf_sync.force_discovery_reset(&mut self.ulp_cache);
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

    /// Largest legal frame (bytes) for `phy` in this agent's region (`<= MAX_INNER_MTU`).
    pub(super) fn tx_mtu(&self, phy: PhyModulation) -> usize {
        phy_max_frame_bytes(self.cfg.region, phy)
    }

    /// Baseline-profile payload budget at the base PHY's effective MTU.
    pub(super) fn base_body_budget(&self) -> usize {
        self.tx_mtu(self.cfg.base_phy)
            .saturating_sub(HeaderProfile::Baseline.header_len())
    }

    /// Negentropy body budget: `base_body_budget` minus the 6 B `NegSyncFrame` prefix.
    pub(super) fn neg_body_budget(&self) -> usize {
        self.base_body_budget().saturating_sub(6)
    }

    /// Maximum `BodyChunk` data slice bytes fitting in one base-PHY frame (`32..=192 B`).
    pub(super) fn body_chunk_max_bytes(&self) -> usize {
        let mtu = self.tx_mtu(self.cfg.base_phy);
        if mtu == 0 {
            192
        } else {
            self.base_body_budget()
                .saturating_sub(BODY_CHUNK_HDR_LEN)
                .clamp(32, 192)
        }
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

    fn has_unpersisted_volatile_work(&self) -> bool {
        if self.uplinks.has_pending_work()
            || !self.deferred_records.is_empty()
            || !self.reg.dtn_queue_is_empty()
            || !self.radio.ctrl_queue.is_empty()
            || self.radio.pending_burst.is_some()
            || self.cursor_handoff.has_pending_coalesce()
            || (self.cfg.role == NodeRoleKind::MobileFerry && !self.neg.is_empty())
        {
            return true;
        }
        self.body_transfer.has_pending_fetches() || self.body_transfer.active_reasm_count() > 0
    }

    #[cfg(test)]
    fn power_eval_context(&self) -> PowerEvalContext {
        self.power_eval_context_at(self.now_ms)
    }

    pub(super) fn power_eval_context_at(&self, now_ms: u64) -> PowerEvalContext {
        let caps = McuSleepCapabilities::for_board(self.cfg.board);
        let retain_warm_sram = matches!(
            self.cfg.idle_sleep_policy,
            IdleSleepPolicy::RetainWarmSramWhileJoined
        ) && self.rtc_valid
            && self.leaf_sync.working_lease().is_some();
        PowerEvalContext {
            is_always_on: self.is_always_on(),
            uses_cad_wor: self.uses_cad_wor(),
            caps,
            warm_cache_retained: retain_warm_sram,
            rtc_armed: self.rtc_armed,
            unpersisted_work_pending: self.has_unpersisted_volatile_work(),
            eu868_duty_cycle_debt_active: self.reg.has_active_eu868_duty_debt_peek(now_ms),
            rtc_regulatory_ledger_retained: caps.deep_sleep_timer_wake && self.rtc_valid,
        }
    }

    pub(super) const fn regional_dtn_cap(&self) -> u32 {
        match self.cfg.region {
            SimRegime::Eu868 => 360_000,
            SimRegime::Us915 | SimRegime::Unknown => 60_000,
        }
    }

    fn apply_amnesia_if_deep_sleep(&mut self, now_ms: u64, was_amnesia_sleep: bool) {
        let pwr = self.power_state();
        if power_state_triggers_amnesia(pwr) && !was_amnesia_sleep {
            let retain_rtc = pwr == PowerState::DeepSleep && self.rtc_valid;
            // Model true ESP32 SRAM loss across DeepSleep/PowerDown inside `RegulatoryGate`:
            // `Awake -> DeepSleepRetained` retains EU868/US915 debt in RTC with 0 extra SRAM.
            self.reg.enter_deep_sleep(
                now_ms,
                self.cfg.node_idx as usize,
                self.regional_dtn_cap(),
                retain_rtc,
            );
            self.body_transfer.release_rx_lease();
            self.link_tpc.enter_deep_sleep();
        }
    }

    pub(super) fn restore_on_deep_sleep_wake(
        &mut self,
        now_ms: u64,
        restore_reg: bool,
        _update_rendezvous_phase: bool,
    ) {
        let always_on = self.is_always_on();
        let _ = self.leaf_sync.restore_after_wake(
            &mut self.cold.monotonic_reboot_epoch,
            &mut self.nonce_guard,
            WakeKind::DeepSleepWake,
            self.rtc_valid,
            now_ms / 1_000,
            always_on,
            &mut self.ulp_cache,
        );
        self.reg
            .wake_from_deep_sleep(now_ms, restore_reg && self.rtc_valid);
        let _ = self.link_tpc.wake_from_deep_sleep();
    }

    fn reap_and_eval_power(&mut self, now_ms: u64) {
        let now_s = now_ms / 1_000;
        let _ = self.leaf_sync.reap_expired_lease(
            self.rtc_valid,
            now_s,
            self.is_always_on(),
            &mut self.ulp_cache,
        );
        let was_amnesia_sleep = power_state_triggers_amnesia(self.power_state());
        let ctx = self.power_eval_context_at(now_ms);
        let _ = self.radio.ctrl.recompute_power_state(now_ms, ctx);
        self.apply_amnesia_if_deep_sleep(now_ms, was_amnesia_sleep);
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
        let _ = self.leaf_sync.reap_expired_lease(
            self.rtc_valid,
            now_s,
            self.is_always_on(),
            &mut self.ulp_cache,
        );
        let was_amnesia_sleep =
            !self.is_always_on() && power_state_triggers_amnesia(self.power_state());
        let ctx = self.power_eval_context_at(now_ms);
        let Ok(eff_until) =
            self.radio
                .ctrl
                .try_open_rx(now_ms, freq_hz, phy, until_ms, kind, |_| (), ctx, out)
        else {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
            return false;
        };
        if was_amnesia_sleep {
            self.restore_on_deep_sleep_wake(now_ms, true, kind != RxKind::Discovery);
        }
        if let Some(lease) = self.body_transfer.rx_lease() {
            if lease.freq_hz != freq_hz || lease.phy != phy || kind != RxKind::Ordinary {
                self.body_transfer.release_rx_lease();
            }
        }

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

    fn always_on_idle_rx(&mut self, now_ms: u64) -> Option<AlwaysOnIdleRx<()>> {
        if !self.is_always_on() {
            if let Some(until_ms) = self.active_chat_until_ms {
                if now_ms < until_ms {
                    return Some(AlwaysOnIdleRx {
                        freq_hz: self.cfg.working_freq_hz,
                        phy: self.cfg.base_phy,
                        until_ms,
                        meta: (),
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
            meta: (),
        })
    }

    fn restore_always_on_idle(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if !self.is_always_on() {
            return;
        }
        let now_s = now_ms / 1_000;
        let _ = self.leaf_sync.reap_expired_lease(
            self.rtc_valid,
            now_s,
            self.is_always_on(),
            &mut self.ulp_cache,
        );
        let ctx = self.power_eval_context_at(now_ms);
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
        let _ = self.leaf_sync.reap_expired_lease(
            self.rtc_valid,
            now_s,
            self.is_always_on(),
            &mut self.ulp_cache,
        );
        let was_amnesia_sleep = power_state_triggers_amnesia(self.power_state());
        let ctx = self.power_eval_context_at(now_ms);
        let idle = self.always_on_idle_rx(now_ms);
        if !self.radio.ctrl.settle_idle(now_ms, ctx, idle, out) {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
            return;
        }
        if self.radio.ctrl.rx_kind() != Some(RxKind::Ordinary) {
            self.body_transfer.release_rx_lease();
        }
        self.apply_amnesia_if_deep_sleep(now_ms, was_amnesia_sleep);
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
        let _ = self.leaf_sync.reap_expired_lease(
            self.rtc_valid,
            now_s,
            self.is_always_on(),
            &mut self.ulp_cache,
        );
        let ctx = self.power_eval_context_at(now_ms);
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
        let _ = self.leaf_sync.reap_expired_lease(
            self.rtc_valid,
            now_s,
            self.is_always_on(),
            &mut self.ulp_cache,
        );
        let was_amnesia_sleep = power_state_triggers_amnesia(self.power_state());
        let ctx = self.power_eval_context_at(now_ms);
        let idle = self.always_on_idle_rx(now_ms);
        if !self
            .radio
            .ctrl
            .end_rx_and_settle(now_ms, RxKind::Ordinary, ctx, idle, out)
        {
            if self.radio.ctrl.rx_kind() == Some(RxKind::Ordinary) && !self.radio.tx_active() {
                self.stats.radio_output_rejected =
                    self.stats.radio_output_rejected.saturating_add(1);
            }
            return;
        }
        if self.radio.ctrl.rx_kind() != Some(RxKind::Ordinary) {
            self.body_transfer.release_rx_lease();
        }
        self.apply_amnesia_if_deep_sleep(now_ms, was_amnesia_sleep);
    }

    fn start_discovery_scan(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let plan = join::plan_leaf_discovery_scan_step(
            &self.cfg,
            self.discovery_phy(),
            now_ms,
            &mut self.leaf_sync,
            &mut self.ulp_cache,
        );
        let until = now_ms.saturating_add(plan.dwell_ms as u64);
        let kind = if plan.is_discovery_ch {
            RxKind::Discovery
        } else {
            RxKind::Ordinary
        };
        let is_listening =
            self.open_rx_listen_kind(now_ms, plan.scan_freq_hz, plan.scan_phy, until, kind, out);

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
        let copy_len = body.len().min(MAX_RECORD_BODY_BYTES);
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

    #[cfg(test)]
    fn upsert_tracked_anchor(&mut self, cell_id: u32, peer_uid: u32, is_ma: bool) -> Option<usize> {
        let prot = self.active_uplink_protection();
        self.cursor_handoff
            .upsert_anchor(cell_id, peer_uid, is_ma, prot, true, false, false)
    }

    fn find_anchor_idx(&self, cell_id: CellId) -> Option<usize> {
        self.cursor_handoff.find_idx_by_cell(cell_id.0)
    }

    fn find_anchor_idx_by_uid(&self, uid: u32) -> Option<usize> {
        self.cursor_handoff.find_idx_by_uid(uid)
    }

    fn record_neighbor(&mut self, uid: u32, is_hilltop: bool, snr_db_x4: i16, now_ms: u64) {
        if uid == 0 || uid == self.cfg.node_uid {
            return;
        }
        let prot_anchor_uid = self
            .leaf_sync
            .best_anchor_cell_id()
            .and_then(|cid| self.find_anchor_idx(CellId(cid)))
            .and_then(|idx| self.cursor_handoff.slot(idx))
            .map(|a| a.peer_uid);
        let prot_micro_uid = self
            .leaf_sync
            .best_micro_cell_id()
            .and_then(|cid| self.find_anchor_idx(CellId(cid)))
            .and_then(|idx| self.cursor_handoff.slot(idx))
            .map(|a| a.peer_uid);
        let prot_upstream_uid = self
            .micro_upstream_cell_id
            .and_then(|cid| self.find_anchor_idx(CellId(cid)))
            .and_then(|idx| self.cursor_handoff.slot(idx))
            .map(|a| a.peer_uid);
        let is_leaf = self.config().role == NodeRoleKind::BatteryLeaf;
        let mut free: Option<usize> = None;
        let mut oldest_unprotected: Option<(usize, u64)> = None;
        let mut oldest_any: Option<(usize, u64)> = None;
        let mut i = 0;
        while i < MAX_NEIGHBORS {
            match &mut self.neighbors[i] {
                Some(nb) => {
                    if nb.uid == uid {
                        if now_ms.saturating_sub(nb.last_heard_ms) < 60_000 {
                            nb.last_snr_db_x4 = nb.last_snr_db_x4.mean(SnrQuarterDb(snr_db_x4));
                        } else {
                            nb.last_snr_db_x4 = SnrQuarterDb(snr_db_x4);
                        }
                        nb.is_hilltop |= is_hilltop;
                        nb.last_heard_ms = now_ms;
                        return;
                    }
                    let is_protected = Some(nb.uid) == prot_anchor_uid
                        || Some(nb.uid) == prot_micro_uid
                        || Some(nb.uid) == prot_upstream_uid
                        || (is_leaf && !is_hilltop && nb.is_hilltop);
                    if !is_protected
                        && oldest_unprotected.is_none_or(|(_, ts)| nb.last_heard_ms < ts)
                    {
                        oldest_unprotected = Some((i, nb.last_heard_ms));
                    }
                    if oldest_any.is_none_or(|(_, ts)| nb.last_heard_ms < ts) {
                        oldest_any = Some((i, nb.last_heard_ms));
                    }
                }
                None => {
                    if free.is_none() {
                        free = Some(i);
                    }
                }
            }
            i += 1;
        }
        let slot_idx = free
            .or(oldest_unprotected.map(|(idx, _)| idx))
            .or(oldest_any.map(|(idx, _)| idx))
            .unwrap_or(0);
        self.peer_interest_blooms[slot_idx] = 0;
        self.neighbors[slot_idx] = Some(NeighborEntry {
            uid,
            is_hilltop,
            last_snr_db_x4: SnrQuarterDb(snr_db_x4),
            last_heard_ms: now_ms,
            peer_neg_fp: [0u8; 16],
        });
    }

    fn lookup_neighbor_snr_x4(&self, uid: u32, now_ms: u64) -> Option<i16> {
        let mut i = 0;
        while i < MAX_NEIGHBORS {
            if let Some(nb) = &self.neighbors[i] {
                if nb.uid == uid {
                    if now_ms.saturating_sub(nb.last_heard_ms) <= 120_000 {
                        let s = nb.last_snr_db_x4.0;
                        return Some(if self.cfg.role == NodeRoleKind::MobileFerry {
                            s.saturating_sub(10) // -2.5 dB mobility margin
                        } else {
                            s
                        });
                    }
                    return None;
                }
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

    fn penalize_uplink_ewma(&mut self, cell_id: u32, now_ms: u64, halve: bool) {
        if self.cursor_handoff.penalize_uplink_ewma(
            cell_id,
            now_ms,
            self.cfg.alligator_cooldown_ms,
            halve,
        ) {
            self.failover_from_alligator(cell_id, true, now_ms);
        }
    }

    fn reward_uplink_ewma(&mut self, cell_id: u32) {
        self.cursor_handoff.reward_uplink_ewma(cell_id);
    }

    pub(super) fn failover_from_alligator(
        &mut self,
        failed_cell_id: u32,
        allow_micro_fallback: bool,
        now_ms: u64,
    ) {
        if self.leaf_sync.best_anchor_cell_id() == Some(failed_cell_id) {
            let next_cid = self
                .cursor_handoff
                .select_healthy_hilltop_fallback(failed_cell_id, now_ms)
                .map(|(cid, _)| cid);
            if next_cid.is_some()
                || (allow_micro_fallback && self.leaf_sync.best_micro_cell_id().is_some())
            {
                self.leaf_sync.failover_hilltop_anchor(
                    next_cid,
                    self.cfg.working_freq_hz,
                    self.active_epoch,
                    now_ms / 1_000,
                    &mut self.ulp_cache,
                );
            }
        }
        if self.cfg.role == NodeRoleKind::MicroAnchor
            && self.micro_upstream_cell_id == Some(failed_cell_id)
        {
            if let Some((cid, up_uid)) = self
                .cursor_handoff
                .select_healthy_hilltop_fallback(failed_cell_id, now_ms)
            {
                self.micro_upstream_cell_id = Some(cid);
                self.micro_policy = Some(MicroAnchorProxyPolicy::new_micro_anchor(
                    self.cfg.node_uid,
                    up_uid,
                ));
            }
        }
    }

    fn best_healthy_anchor_uid(&self, now_ms: u64) -> u32 {
        self.cursor_handoff.best_healthy_anchor_uid(
            self.leaf_sync.best_anchor_cell_id(),
            self.leaf_sync.best_micro_cell_id(),
            now_ms,
        )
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
                let _ = self.leaf_sync.reap_expired_lease(
                    self.rtc_valid,
                    now_s,
                    self.is_always_on(),
                    &mut self.ulp_cache,
                );
                let ctx = self.power_eval_context_at(now_ms);
                let Some(completed) = radio_session::RadioSession::complete_tx_done(
                    &mut self.radio.ctrl,
                    now_ms,
                    tx_id,
                    ctx,
                ) else {
                    return;
                };
                self.advance_time(now_ms);
                if let Some(lease) = completed
                    .meta
                    .then_listen
                    .filter(|lease| lease.until_ms > now_ms)
                {
                    let dur = lease.until_ms.saturating_sub(now_ms);
                    if let Some(armed) = self.body_transfer.arm_rx_lease(
                        lease.freq_hz,
                        lease.phy,
                        lease.peer,
                        now_ms,
                        dur,
                        !self.is_always_on(),
                    ) {
                        if !self.open_rx_listen_kind(
                            now_ms,
                            armed.freq_hz,
                            armed.phy,
                            armed.until_ms,
                            RxKind::Ordinary,
                            out,
                        ) {
                            self.body_transfer.release_rx_lease();
                        }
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
