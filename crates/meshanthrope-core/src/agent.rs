//! Pure `#![no_std]` Byte-Only `NodeAgent` Protocol Seam & `AnchorBeaconedAgent`.
//!
//! Zero `std`, zero `alloc`, zero `unsafe`, zero floating-point (`f32`/`f64`).
//! Every RF transmission passes through `DtnPriorityQueue` / `AirtimeBucket` and
//! fail-closed `check_tx_legal` at the exact emitted physical frequency before
//! `NodeOutput::RadioTx` is pushed (`1 <= len <= MAX_INNER_MTU`).
//!
//! Spec: `docs/01`–`docs/15`
//! Formal: `formal/quint/node_agent.qnt`, `crates/meshanthrope-core/src/kani_proofs.rs`

use crate::boards::BoardTarget;
use crate::codec::{
    decode_frame, encode_frame, BeaconFrame, DataBundleChunker, DataBundleHeader,
    DataBundleReassembler, FrameHeader, HeaderProfile, MsgType, SyncCursorReq, TransportAdapter,
    BEACON_EXT_LEN, BEACON_MIN_LEN, BEACON_STD_LEN, MAX_INNER_MTU, NEGENTROPY_VERSION,
};
use crate::crypto::CipherSuite;
use crate::discovery::{
    drift_guard_ms, required_pow_bits, JoinAdmissionTable, RendezvousPhase, RendezvousState,
    SignedDiscoveryAdvert, SIGNED_DISCOVERY_ADVERT_LEN,
};
use crate::dtn::{AirtimeBucket, DtnPriorityQueue, Priority, P2_UTIL_SUPPRESS_PCT};
use crate::identity::{CryptoHash, DeviceCert, DeviceId, DeviceOwnerAcl, OwnerId, OwnerRole};
use crate::mailbox::{insert_mailbox_generic, MailboxSlot, RecipientBloom64, RepTier};
use crate::persistence::{
    restore_after_wake, ColdState, TtlLeaseMeta, WakeKind, WarmState, WorkingCellLease,
    MAX_WORKING_CELL_TTL_S,
};
use crate::power::{apply_deep_sleep_amnesia, PowerState, SleepLockKind, SleepLockTable};
use crate::reconcile::{
    decode_neg_mode1_with_skip, decode_neg_mode2, encode_neg_mode1_with_skip, encode_neg_mode2,
    max_mode2_ids, MicroAnchorProxyPolicy, MmrError, MmrLog, NegMode, NegRangeFp, NegentropyStore,
    NodeRoleKind, SyncItem, MAX_EPOCH_TS_DELTA_MS,
};
use crate::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, is_freq_in_regional_band,
    legal_fhss_channels_for_phy, select_tx_channel, subband_or_ch_for_freq, AirtimeTokenBucket,
    SimRegime,
};
use crate::toa::{phy_toa_ms_ceil, phy_toa_us, BandwidthKhz, PhyModulation, SpreadingFactor};
use crate::ulp::{evaluate_ulp_beacon_check, RtcBeaconCache, UlpWakeDecision};

pub const DEFAULT_AGENT_OUT_CAP: usize = 16;
pub const MAX_TRACKED_ANCHORS: usize = 16;
pub const MAX_NEIGHBORS: usize = 16;
pub const MAX_ACTIVE_REASSEMBLERS: usize = 4;
pub const FLAG_BEACON_POST_BCAST: u8 = 0x01;
pub const APP_PAYLOAD_PLI_PREFIX: &[u8; 4] = b"PLI\x01";

const FLAG_SYNC_MICRO_ANCHOR_PULL: u8 = 0x08;
const FLAG_SYNC_SENDER_MICRO_ANCHOR: u8 = 0x10;

const FLAG_BUNDLE_MICRO_ANCHOR_PULL: u8 = 0x08;
const FLAG_BUNDLE_INTER_ANCHOR: u8 = 0x10;
const FLAG_BUNDLE_SPARSE_FALLBACK: u8 = 0x20;
const FLAG_BUNDLE_UPLINK: u8 = 0x40;
const FLAG_BUNDLE_AT_HEAD: u8 = 0x80;

const FLAG_NEG_INTER_ANCHOR: u8 = 0x10;
const FLAG_NEG_FERRY: u8 = 0x20;

const DIRECT_P2P_SUBTYPE_DATA: u8 = 0x01;
const DIRECT_P2P_SUBTYPE_LINK_ACK: u8 = 0x02;

const ITEM_FLAG_IS_PLI: u8 = 0x04;
const ITEM_FLAG_SUPERSEDED: u8 = 0x08;

const TIMER_TAG_BURST_PUMP: u16 = 1;
const TIMER_TAG_CTRL_PUMP: u16 = 2;
const TIMER_TAG_END_DISC_WINDOW: u16 = 3;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimerId {
    BeaconTick,
    PostBeaconBroadcast,
    FlushCoalescedSync,
    DiscoveryBeaconTick,
    DiscoveryScan,
    LeafCursorSync {
        peer_idx: u16,
        attempt: u8,
    },
    CursorSyncTimeout {
        peer_idx: u16,
        attempt: u8,
    },
    MicroAnchorPull {
        peer_idx: u16,
        attempt: u8,
        periodic: bool,
    },
    MicroAnchorUpstreamSync,
    InterAnchorSync,
    FerrySync,
    AppOriginRetry {
        event_id: u32,
        attempt: u8,
    },
    UplinkAckCheck {
        event_id: u32,
        attempt: u8,
    },
    P2pFallbackCheck {
        event_id: u32,
    },
    DtnDrain,
    SleepLockReap,
    CadPoll,
    Custom {
        tag: u16,
        arg: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeInput<'a> {
    Timer {
        now_ms: u64,
        timer_id: TimerId,
    },
    AppTx {
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        payload: &'a [u8],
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
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum NodeOutput {
    RadioTx {
        freq_hz: u32,
        phy: PhyModulation,
        bytes: [u8; MAX_INNER_MTU],
        len: usize,
    },
    SetRadioMode(RadioMode),
    SetTimer {
        at_ms: u64,
        timer_id: TimerId,
    },
    AppDeliver {
        event_id: u32,
    },
}

pub trait OutputSink {
    /// Push an output; returns `false` if bounded capacity is exhausted (never panics).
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
}

impl AgentStats {
    pub const fn new() -> Self {
        Self {
            ulp_silent_skips: 0,
            ulp_main_wakes: 0,
            drift_sync_losses: 0,
            spam_rejected: 0,
            legal_tx_blocked: 0,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorAgentConfig {
    pub node_uid: u32,
    pub node_idx: u16,
    pub role: NodeRoleKind,
    pub is_spammer: bool,
    pub join_time_ms: u64,
    pub region: SimRegime,
    pub base_phy: PhyModulation,
    pub working_freq_hz: u32,
    pub discovery_freq_hz: u32,
    pub tx_power_cb: i32,
    pub antenna_gain_cb: i32,
    pub xtal_ppm: u32,
    pub sim_duration_ms: u64,
    pub beacon_interval_s: u64,
    pub beacon_slot_offset_ms: u64,
    pub max_beacons_in_sim: u32,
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
    pub cursor_backoff_base_ms: u64,
    pub cursor_backoff_snr_scale_ms: u64,
    pub anchor_hyst_db_x4: i16,
    pub uplink_retry_limit: u8,
    pub p2_defer_backoff_ms: u64,
    pub direct_p2p_snr_margin_db_x4: i16,
    pub alligator_cooldown_ms: u64,
}

impl AnchorAgentConfig {
    pub const fn default_us915(node_uid: u32, node_idx: u16, role: NodeRoleKind) -> Self {
        Self {
            node_uid,
            node_idx,
            role,
            is_spammer: false,
            join_time_ms: 0,
            region: SimRegime::Us915,
            base_phy: PhyModulation::SHORT_FAST,
            working_freq_hz: 906_875_000,
            discovery_freq_hz: 906_875_000,
            tx_power_cb: 2_000,
            antenna_gain_cb: 0,
            xtal_ppm: 30,
            sim_duration_ms: 300_000,
            beacon_interval_s: 55,
            beacon_slot_offset_ms: 0,
            max_beacons_in_sim: 64,
            inter_anchor_sync_interval_s: 8,
            upstream_sync_interval_s: 10,
            ferry_sync_interval_ms: 18_000,
            bundle_max_items_per_frame: 12,
            bundle_burst_cap: 128,
            ma_bundle_burst_cap: 32,
            disc_dwell_ms: 600,
            p2_suppress_util_pct: 37,
            neg_mode1_split_k: 4,
            tdma_overlap_beacons: 2,
            enable_cell_tdma: true,
            enable_uplink_ack: true,
            enable_adaptive_phy: false,
            enable_fsk_local: false,
            cursor_backoff_base_ms: 80,
            cursor_backoff_snr_scale_ms: 20,
            anchor_hyst_db_x4: 18, // 4.5 dB
            uplink_retry_limit: 2,
            p2_defer_backoff_ms: 2_000,
            direct_p2p_snr_margin_db_x4: 28, // 7.0 dB
            alligator_cooldown_ms: 30_000,
        }
    }

    pub const fn default_eu868(node_uid: u32, node_idx: u16, role: NodeRoleKind) -> Self {
        Self {
            node_uid,
            node_idx,
            role,
            is_spammer: false,
            join_time_ms: 0,
            region: SimRegime::Eu868,
            base_phy: PhyModulation::EU_DEF_FAST,
            working_freq_hz: 869_525_000,
            discovery_freq_hz: 868_100_000,
            tx_power_cb: 1_400,
            antenna_gain_cb: 0,
            xtal_ppm: 30,
            sim_duration_ms: 300_000,
            beacon_interval_s: 85,
            beacon_slot_offset_ms: 0,
            max_beacons_in_sim: 64,
            inter_anchor_sync_interval_s: 30,
            upstream_sync_interval_s: 18,
            ferry_sync_interval_ms: 25_000,
            bundle_max_items_per_frame: 14,
            bundle_burst_cap: 32,
            ma_bundle_burst_cap: 56,
            disc_dwell_ms: 1_200,
            p2_suppress_util_pct: 37,
            neg_mode1_split_k: 2,
            tdma_overlap_beacons: 2,
            enable_cell_tdma: true,
            enable_uplink_ack: true,
            enable_adaptive_phy: true,
            enable_fsk_local: false,
            cursor_backoff_base_ms: 100,
            cursor_backoff_snr_scale_ms: 45,
            anchor_hyst_db_x4: 20, // 5.0 dB
            uplink_retry_limit: 3,
            p2_defer_backoff_ms: 2_500,
            direct_p2p_snr_margin_db_x4: 28, // 7.0 dB
            alligator_cooldown_ms: 30_000,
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
}

impl CompactItemMeta {
    pub const EMPTY: Self = Self {
        event_id: 0,
        origin_uid: 0,
        ts_delta_ms: 0,
        priority_flags: 0,
        occupied: false,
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
    last_snr_db_x4: i16,
    last_heard_ms: u64,
    last_beacon_seq: u16,
    last_beacon_at_ms: u64,
    next_beacon_at_ms: u64,
    last_beacon_fp: u64,
    last_known_head_seq: u32,
    leaf_cursor: u32,
    pending_batches: [(u32, u32); 8],
    uplink_ewma_permille: u16,
    alligator_cooldown_until_ms: u64,
    pending_cursor_req_sent_ms: Option<u64>,
    pending_cursor_target_seq: u32,
    sync_retry_count: u8,
}

impl TrackedAnchor {
    const EMPTY: Self = Self {
        occupied: false,
        cell_id: 0,
        peer_uid: 0,
        is_micro_anchor: false,
        last_snr_db_x4: i16::MIN,
        last_heard_ms: 0,
        last_beacon_seq: 0,
        last_beacon_at_ms: 0,
        next_beacon_at_ms: 0,
        last_beacon_fp: 0,
        last_known_head_seq: 0,
        leaf_cursor: 0,
        pending_batches: [(0, 0); 8],
        uplink_ewma_permille: 750,
        alligator_cooldown_until_ms: 0,
        pending_cursor_req_sent_ms: None,
        pending_cursor_target_seq: 0,
        sync_retry_count: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NeighborEntry {
    occupied: bool,
    uid: u32,
    is_hilltop: bool,
    last_snr_db_x4: i16,
    last_heard_ms: u64,
    peer_neg_fp: [u8; 16],
}

impl NeighborEntry {
    const EMPTY: Self = Self {
        occupied: false,
        uid: 0,
        is_hilltop: false,
        last_snr_db_x4: i16::MIN,
        last_heard_ms: 0,
        peer_neg_fp: [0u8; 16],
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingUplink {
    occupied: bool,
    event_id: u32,
    priority: Priority,
    dst_uid: Option<u32>,
    is_direct_p2p: bool,
    acked: bool,
    attempt: u8,
    is_pli: bool,
    payload_len: u8,
    payload: [u8; 64],
}

impl PendingUplink {
    const EMPTY: Self = Self {
        occupied: false,
        event_id: 0,
        priority: Priority::P1Standard,
        dst_uid: None,
        is_direct_p2p: false,
        acked: false,
        attempt: 0,
        is_pli: false,
        payload_len: 0,
        payload: [0u8; 64],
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PhyLeaseToken(PhyModulation);

impl PhyLeaseToken {
    const fn base(base_phy: PhyModulation) -> Self {
        Self(base_phy)
    }

    const fn discovery(phy: PhyModulation) -> Self {
        Self(phy)
    }

    const fn from_peer_request(requested_phy: PhyModulation) -> Self {
        Self(requested_phy)
    }

    const fn phy(self) -> PhyModulation {
        self.0
    }
}

#[derive(Clone, Copy)]
struct QueuedCtrlTx {
    occupied: bool,
    len: u8,
    phy_token: PhyLeaseToken,
    is_discovery: bool,
    is_p2: bool,
    class: TxTrafficClass,
    dst_uid: Option<u32>,
    bytes: [u8; MAX_INNER_MTU],
}

impl QueuedCtrlTx {
    const EMPTY: Self = Self {
        occupied: false,
        len: 0,
        phy_token: PhyLeaseToken::base(PhyModulation::SHORT_FAST),
        is_discovery: false,
        is_p2: false,
        class: TxTrafficClass::ControlSync,
        dst_uid: None,
        bytes: [0u8; MAX_INNER_MTU],
    };
}

#[derive(Clone, Copy)]
struct PendingBurst {
    active: bool,
    is_neg_push: bool,
    is_inter_anchor: bool,
    is_micro_anchor_pull: bool,
    is_sparse_fallback: bool,
    dst_uid: u32,
    phy: PhyModulation,
    cur_base_seq: u32,
    target_end_seq: u32,
    remaining_cap: u16,
    at_head: bool,
    // Active multi-chunk payload buffer
    chunk_active: bool,
    chunk_bundle_id: u16,
    chunk_base_seq: u32,
    chunk_item_count: u8,
    chunk_idx: u8,
    chunk_total: u8,
    chunk_stride: usize,
    chunk_payload_len: usize,
    chunk_payload: [u8; 384],
    // For NegSync pushes (event IDs to transmit)
    neg_push_eids: [u32; 24],
    neg_push_count: u8,
    neg_push_pos: u8,
}

impl PendingBurst {
    const EMPTY: Self = Self {
        active: false,
        is_neg_push: false,
        is_inter_anchor: false,
        is_micro_anchor_pull: false,
        is_sparse_fallback: false,
        dst_uid: u32::MAX,
        phy: PhyModulation::SHORT_FAST,
        cur_base_seq: 0,
        target_end_seq: 0,
        remaining_cap: 0,
        at_head: false,
        chunk_active: false,
        chunk_bundle_id: 0,
        chunk_base_seq: 0,
        chunk_item_count: 0,
        chunk_idx: 0,
        chunk_total: 0,
        chunk_stride: 0,
        chunk_payload_len: 0,
        chunk_payload: [0u8; 384],
        neg_push_eids: [0u32; 24],
        neg_push_count: 0,
        neg_push_pos: 0,
    };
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

fn default_cold_state(node_uid: u32, role: NodeRoleKind) -> ColdState {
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
    let hw = match role {
        NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor => {
            BoardTarget::XiaoEsp32S3WioSx1262
        }
        NodeRoleKind::MobileFerry => BoardTarget::LilyGoTBeam,
        NodeRoleKind::BatteryLeaf => BoardTarget::XiaoNrf52840Sx1262,
    };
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

pub struct AnchorBeaconedAgent<const W: usize, H: CryptoHash> {
    cfg: AnchorAgentConfig,
    crypto: H,
    cell_id: u32,
    active_epoch: u16,
    now_ms: u64,
    eu_last_update_ms: [u64; 8],
    us_dwell_last_update_ms: [u64; 50],
    last_dtn_refill_ms: u64,
    last_sync_ms: u64,
    eu_buckets: [AirtimeTokenBucket; 8],
    us_dwell_buckets: [AirtimeTokenBucket; 50],
    fhss_hop_cursor: usize,
    dtn_bucket: AirtimeBucket,
    dtn_queue: DtnPriorityQueue<16>,
    deferred_items: [PendingUplink; 8],
    mmr: MmrLog<W>,
    neg: NegentropyStore<W>,
    item_meta: [CompactItemMeta; W],
    latest_pli_by_origin: [(u32, u32); 16],
    seen_bitmap: EventSeenBitmap,
    mailbox: [MailboxSlot; 16],
    mailbox_bloom: RecipientBloom64,
    join_admission: JoinAdmissionTable<16>,
    rendezvous: RendezvousState,
    power_state: PowerState,
    sleep_locks: SleepLockTable<8>,
    cold: ColdState,
    warm: WarmState,
    rtc_valid: bool,
    rtc_armed: bool,
    ulp_cache: RtcBeaconCache,
    radio_mode: RadioMode,
    tx_in_flight: bool,
    tx_busy_until_ms: u64,
    rx_listen_until_ms: u64,
    in_post_beacon_snoop: bool,
    pending_rx_phy_lease: Option<(PhyModulation, u64)>,
    in_discovery_window: bool,
    disc_window_until_ms: u64,
    airtime_sec_buckets: [u16; 16],
    last_airtime_sec: u64,
    forced_util_pct: Option<u8>,
    util_pct: u8,
    tracked_anchors: [TrackedAnchor; MAX_TRACKED_ANCHORS],
    best_anchor_cell_id: Option<u32>,
    best_micro_cell_id: Option<u32>,
    micro_upstream_cell_id: Option<u32>,
    micro_policy: Option<MicroAnchorProxyPolicy>,
    neighbors: [NeighborEntry; MAX_NEIGHBORS],
    pending_uplinks: [PendingUplink; 8],
    reassemblers: [ReasmSlot; MAX_ACTIVE_REASSEMBLERS],
    bcast_hist: [u32; 4],
    pending_coalesce: Option<(u32, u32)>,
    beacons_emitted: u32,
    next_beacon_seq: u16,
    next_bundle_id: u16,
    next_beacon_at_ms: u64,
    scheduled_beacon_wake_ms: u64,
    last_bcn_wake_ms: u64,
    disc_attempts: u8,
    inter_anchor_rr: usize,
    last_inter_anchor_sync_ms: u64,
    last_ma_sync_sched_ms: u64,
    pending_burst: PendingBurst,
    ctrl_queue: [QueuedCtrlTx; 4],
    last_telemetry: Option<TxTelemetry>,
    stats: AgentStats,
}

impl<const W: usize, H: CryptoHash> AnchorBeaconedAgent<W, H> {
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
            cell_id: 1,
            active_epoch: 1,
            now_ms: 0,
            eu_last_update_ms: [0u64; 8],
            us_dwell_last_update_ms: [0u64; 50],
            last_dtn_refill_ms: 0,
            last_sync_ms: 0,
            eu_buckets: default_eu868_buckets(),
            us_dwell_buckets: default_us915_dwell_buckets(),
            fhss_hop_cursor: 0,
            dtn_bucket: AirtimeBucket::new(60_000),
            dtn_queue: DtnPriorityQueue::new(),
            deferred_items: [PendingUplink::EMPTY; 8],
            mmr: MmrLog::new(1),
            neg: NegentropyStore::new(),
            item_meta: [CompactItemMeta::EMPTY; W],
            latest_pli_by_origin: [(0, 0); 16],
            seen_bitmap: EventSeenBitmap::new(),
            mailbox: [MailboxSlot::EMPTY; 16],
            mailbox_bloom: RecipientBloom64::new(),
            join_admission: JoinAdmissionTable::new(),
            rendezvous: RendezvousState::new(false),
            power_state: PowerState::DeepSleep,
            sleep_locks: SleepLockTable::new(),
            cold,
            warm: WarmState::empty(),
            rtc_valid: true,
            rtc_armed: true,
            ulp_cache: RtcBeaconCache::EMPTY,
            radio_mode: RadioMode::Sleep,
            tx_in_flight: false,
            tx_busy_until_ms: 0,
            rx_listen_until_ms: 0,
            in_post_beacon_snoop: false,
            pending_rx_phy_lease: None,
            in_discovery_window: false,
            disc_window_until_ms: 0,
            airtime_sec_buckets: [0u16; 16],
            last_airtime_sec: 0,
            forced_util_pct: None,
            util_pct: 0,
            tracked_anchors: [TrackedAnchor::EMPTY; MAX_TRACKED_ANCHORS],
            best_anchor_cell_id: None,
            best_micro_cell_id: None,
            micro_upstream_cell_id: None,
            micro_policy: None,
            neighbors: [NeighborEntry::EMPTY; MAX_NEIGHBORS],
            pending_uplinks: [PendingUplink::EMPTY; 8],
            reassemblers: [const { ReasmSlot::new() }; MAX_ACTIVE_REASSEMBLERS],
            bcast_hist: [0u32; 4],
            pending_coalesce: None,
            beacons_emitted: 0,
            next_beacon_seq: 1,
            next_bundle_id: 1,
            next_beacon_at_ms: 0,
            scheduled_beacon_wake_ms: 0,
            last_bcn_wake_ms: 0,
            disc_attempts: 0,
            inter_anchor_rr: 0,
            last_inter_anchor_sync_ms: 0,
            last_ma_sync_sched_ms: 0,
            pending_burst: PendingBurst::EMPTY,
            ctrl_queue: [QueuedCtrlTx::EMPTY; 4],
            last_telemetry: None,
            stats: AgentStats::new(),
        }
    }

    pub fn new(cfg: AnchorAgentConfig, crypto: H) -> Self {
        let cell_id = cfg.node_idx as u32 + 1;
        let is_always_on = matches!(
            cfg.role,
            NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor
        );
        let dtn_cap = match cfg.region {
            SimRegime::Eu868 => 360_000,
            SimRegime::Us915 | SimRegime::Unknown => 60_000,
        };
        let cold = default_cold_state(cfg.node_uid, cfg.role);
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
        let radio_mode = if is_always_on {
            RadioMode::RxListen {
                freq_hz: cfg.working_freq_hz,
                phy: cfg.base_phy,
                until_ms: cfg.sim_duration_ms.max(60_000),
            }
        } else {
            RadioMode::Sleep
        };
        let init_hop_cursor = cfg.node_idx as usize;
        Self {
            cfg,
            crypto,
            cell_id,
            active_epoch: 1,
            now_ms: 0,
            eu_last_update_ms: [0u64; 8],
            us_dwell_last_update_ms: [0u64; 50],
            last_dtn_refill_ms: 0,
            last_sync_ms: 0,
            eu_buckets: default_eu868_buckets(),
            us_dwell_buckets: default_us915_dwell_buckets(),
            fhss_hop_cursor: init_hop_cursor,
            dtn_bucket: AirtimeBucket::new(dtn_cap),
            dtn_queue: DtnPriorityQueue::new(),
            deferred_items: [PendingUplink::EMPTY; 8],
            mmr: MmrLog::new(cell_id),
            neg: NegentropyStore::new(),
            item_meta: [CompactItemMeta::EMPTY; W],
            latest_pli_by_origin: [(0, 0); 16],
            seen_bitmap: EventSeenBitmap::new(),
            mailbox: [MailboxSlot::EMPTY; 16],
            mailbox_bloom: RecipientBloom64::new(),
            join_admission: JoinAdmissionTable::new(),
            rendezvous: RendezvousState::new(is_always_on),
            power_state: if is_always_on {
                PowerState::Active
            } else {
                PowerState::DeepSleep
            },
            sleep_locks: SleepLockTable::new(),
            cold,
            warm,
            rtc_valid: true,
            rtc_armed: true,
            ulp_cache: RtcBeaconCache::EMPTY,
            radio_mode,
            tx_in_flight: false,
            tx_busy_until_ms: 0,
            rx_listen_until_ms: if is_always_on {
                cfg.sim_duration_ms.max(60_000)
            } else {
                0
            },
            in_post_beacon_snoop: false,
            pending_rx_phy_lease: None,
            in_discovery_window: false,
            disc_window_until_ms: 0,
            airtime_sec_buckets: [0u16; 16],
            last_airtime_sec: 0,
            forced_util_pct: None,
            util_pct: 0,
            tracked_anchors: [TrackedAnchor::EMPTY; MAX_TRACKED_ANCHORS],
            best_anchor_cell_id: None,
            best_micro_cell_id: None,
            micro_upstream_cell_id: None,
            micro_policy: None,
            neighbors: [NeighborEntry::EMPTY; MAX_NEIGHBORS],
            pending_uplinks: [PendingUplink::EMPTY; 8],
            reassemblers: [const { ReasmSlot::new() }; MAX_ACTIVE_REASSEMBLERS],
            bcast_hist: [0u32; 4],
            pending_coalesce: None,
            beacons_emitted: 0,
            next_beacon_seq: 1,
            next_bundle_id: 1,
            next_beacon_at_ms: 0,
            scheduled_beacon_wake_ms: 0,
            last_bcn_wake_ms: 0,
            disc_attempts: 0,
            inter_anchor_rr: 0,
            last_inter_anchor_sync_ms: 0,
            last_ma_sync_sched_ms: 0,
            pending_burst: PendingBurst::EMPTY,
            ctrl_queue: [QueuedCtrlTx::EMPTY; 4],
            last_telemetry: None,
            stats: AgentStats::new(),
        }
    }

    pub fn reset_with_config(&mut self, cfg: AnchorAgentConfig, crypto: H) {
        let cell_id = cfg.node_idx as u32 + 1;
        let is_always_on = matches!(
            cfg.role,
            NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor
        );
        let dtn_cap = match cfg.region {
            SimRegime::Eu868 => 360_000,
            SimRegime::Us915 | SimRegime::Unknown => 60_000,
        };
        let cold = default_cold_state(cfg.node_uid, cfg.role);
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
        let radio_mode = if is_always_on {
            RadioMode::RxListen {
                freq_hz: cfg.working_freq_hz,
                phy: cfg.base_phy,
                until_ms: cfg.sim_duration_ms.max(60_000),
            }
        } else {
            RadioMode::Sleep
        };

        let init_hop_cursor = cfg.node_idx as usize;
        self.cfg = cfg;
        self.crypto = crypto;
        self.cell_id = cell_id;
        self.active_epoch = 1;
        self.now_ms = 0;
        self.eu_last_update_ms = [0u64; 8];
        self.us_dwell_last_update_ms = [0u64; 50];
        self.last_dtn_refill_ms = 0;
        self.last_sync_ms = 0;
        self.eu_buckets = default_eu868_buckets();
        self.us_dwell_buckets = default_us915_dwell_buckets();
        self.fhss_hop_cursor = init_hop_cursor;
        self.dtn_bucket = AirtimeBucket::new(dtn_cap);
        self.dtn_queue = DtnPriorityQueue::new();
        self.deferred_items = [PendingUplink::EMPTY; 8];
        self.mmr = MmrLog::new(cell_id);
        self.neg = NegentropyStore::new();
        self.item_meta = [CompactItemMeta::EMPTY; W];
        self.latest_pli_by_origin = [(0, 0); 16];
        self.seen_bitmap = EventSeenBitmap::new();
        self.mailbox = [MailboxSlot::EMPTY; 16];
        self.mailbox_bloom = RecipientBloom64::new();
        self.join_admission = JoinAdmissionTable::new();
        self.rendezvous = RendezvousState::new(is_always_on);
        self.power_state = if is_always_on {
            PowerState::Active
        } else {
            PowerState::DeepSleep
        };
        self.sleep_locks = SleepLockTable::new();
        self.cold = cold;
        self.warm = warm;
        self.rtc_valid = true;
        self.rtc_armed = true;
        self.ulp_cache = RtcBeaconCache::EMPTY;
        self.radio_mode = radio_mode;
        self.tx_in_flight = false;
        self.tx_busy_until_ms = 0;
        self.rx_listen_until_ms = if is_always_on {
            cfg.sim_duration_ms.max(60_000)
        } else {
            0
        };
        self.in_post_beacon_snoop = false;
        self.pending_rx_phy_lease = None;
        self.in_discovery_window = false;
        self.disc_window_until_ms = 0;
        self.airtime_sec_buckets = [0u16; 16];
        self.last_airtime_sec = 0;
        self.forced_util_pct = None;
        self.util_pct = 0;
        self.tracked_anchors = [TrackedAnchor::EMPTY; MAX_TRACKED_ANCHORS];
        self.best_anchor_cell_id = None;
        self.best_micro_cell_id = None;
        self.scheduled_beacon_wake_ms = 0;
        self.last_bcn_wake_ms = 0;
        self.disc_attempts = 0;
        self.micro_upstream_cell_id = None;
        self.micro_policy = None;
        self.neighbors = [NeighborEntry::EMPTY; MAX_NEIGHBORS];
        self.pending_uplinks = [PendingUplink::EMPTY; 8];
        self.reassemblers = [const { ReasmSlot::new() }; MAX_ACTIVE_REASSEMBLERS];
        self.bcast_hist = [0u32; 4];
        self.pending_coalesce = None;
        self.beacons_emitted = 0;
        self.next_beacon_seq = 1;
        self.next_bundle_id = 1;
        self.next_beacon_at_ms = 0;
        self.scheduled_beacon_wake_ms = 0;
        self.last_bcn_wake_ms = 0;
        self.disc_attempts = 0;
        self.inter_anchor_rr = 0;
        self.last_inter_anchor_sync_ms = 0;
        self.last_ma_sync_sched_ms = 0;
        self.pending_burst = PendingBurst::EMPTY;
        self.ctrl_queue = [QueuedCtrlTx::EMPTY; 4];
        self.last_telemetry = None;
        self.stats = AgentStats::default();
    }

    pub fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.now_ms = now_ms;
        if self.is_always_on() {
            let until = self.cfg.sim_duration_ms.max(now_ms.saturating_add(60_000));
            self.rx_listen_until_ms = until;
            self.radio_mode = RadioMode::RxListen {
                freq_hz: self.cfg.working_freq_hz,
                phy: self.cfg.base_phy,
                until_ms: until,
            };
            self.power_state = PowerState::Active;
            let _ = out.push(NodeOutput::SetRadioMode(self.radio_mode));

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
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: disc_at,
                    timer_id: TimerId::DiscoveryBeaconTick,
                });
                let ia_at = now_ms
                    .saturating_add(3_000)
                    .saturating_add(self.cfg.beacon_slot_offset_ms);
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: ia_at,
                    timer_id: TimerId::InterAnchorSync,
                });
            } else if self.cfg.role == NodeRoleKind::MicroAnchor
                && self.cfg.region == SimRegime::Eu868
            {
                let disc_at = now_ms
                    .saturating_add(1_500)
                    .saturating_add((self.cfg.node_idx as u64 * 410) % 4_000);
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: disc_at,
                    timer_id: TimerId::DiscoveryBeaconTick,
                });
            }
        } else if !self.cfg.is_spammer {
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
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: scan_at,
                timer_id: TimerId::DiscoveryScan,
            });
            if self.cfg.role == NodeRoleKind::MobileFerry {
                let ferry_at = now_ms
                    .saturating_add(12_000)
                    .saturating_add((self.cfg.node_idx as u64).saturating_mul(1_700));
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: ferry_at,
                    timer_id: TimerId::FerrySync,
                });
            }
        }
    }

    /// Explicit `PowerDown` cold-boot recovery (`WakeKind::PowerDownColdBoot`):
    /// clears volatile `WarmState`, invalidates `rtc_valid`, forces `UnkeyedDiscovery`,
    /// bumps `cold.monotonic_reboot_epoch`, acquires `DiscoveryDwell` lock (`Active`),
    /// and opens `RxListen` on `discovery_freq_hz`.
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
        self.best_anchor_cell_id = None;
        self.best_micro_cell_id = None;
        self.scheduled_beacon_wake_ms = 0;
        self.last_bcn_wake_ms = 0;
        self.disc_attempts = 0;
        self.pending_rx_phy_lease = None;
        self.in_post_beacon_snoop = false;
        self.tx_in_flight = false;
        self.tx_busy_until_ms = now_ms;
        self.ctrl_queue = [QueuedCtrlTx::EMPTY; 4];
        self.pending_burst = PendingBurst::EMPTY;
        self.deferred_items = [PendingUplink::EMPTY; 8];
        self.pending_coalesce = None;
        let mut r = 0;
        while r < MAX_ACTIVE_REASSEMBLERS {
            self.reassemblers[r].occupied = false;
            self.reassemblers[r].bundle_id = 0;
            self.reassemblers[r].sender_uid = 0;
            self.reassemblers[r].last_used_ms = 0;
            self.reassemblers[r].reasm.reset();
            r += 1;
        }
        self.sleep_locks = SleepLockTable::new();
        self.neighbors = [NeighborEntry::EMPTY; MAX_NEIGHBORS];
        self.start_discovery_scan(now_ms, out);
    }

    pub fn reset_cold_boot(
        &mut self,
        cfg: AnchorAgentConfig,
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

    pub const fn power_state(&self) -> PowerState {
        self.power_state
    }

    pub const fn radio_mode(&self) -> RadioMode {
        self.radio_mode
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
        self.cell_id
    }

    pub const fn config(&self) -> &AnchorAgentConfig {
        &self.cfg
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
        self.best_anchor_cell_id
    }

    pub fn best_micro_anchor_id(&self) -> Option<u32> {
        self.best_micro_cell_id
    }

    pub fn best_upstream_id(&self) -> Option<u32> {
        self.best_anchor_cell_id.or(self.best_micro_cell_id)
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

    pub const fn sleep_locks(&self) -> &SleepLockTable<8> {
        &self.sleep_locks
    }

    pub const fn mmr_head_seq(&self) -> u32 {
        self.mmr.head_seq
    }

    pub fn pending_retry_count(&self) -> u8 {
        let mut max_att = 0u8;
        let mut i = 0;
        while i < self.pending_uplinks.len() {
            if self.pending_uplinks[i].occupied
                && !self.pending_uplinks[i].acked
                && self.pending_uplinks[i].attempt > max_att
            {
                max_att = self.pending_uplinks[i].attempt;
            }
            i += 1;
        }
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
        let ppm = self.effective_xtal_ppm(now_ms);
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
        matches!(
            self.cfg.role,
            NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor
        )
    }

    const fn discovery_phy(&self) -> PhyModulation {
        match self.cfg.region {
            SimRegime::Eu868 => PhyModulation::EU_DEF_FAST,
            SimRegime::Us915 | SimRegime::Unknown => self.cfg.base_phy,
        }
    }

    fn effective_xtal_ppm(&self, now_ms: u64) -> u32 {
        let phase_ms = (now_ms % 86_400_000) as u32;
        let half = 43_200_000u32;
        let temp_delta = if phase_ms <= half {
            (phase_ms.saturating_mul(10)) / half
        } else {
            ((86_400_000u32 - phase_ms).saturating_mul(10)) / half
        };
        self.cfg.xtal_ppm.clamp(20, 50).saturating_add(temp_delta)
    }

    fn advance_time(&mut self, now_ms: u64) {
        if now_ms < self.now_ms {
            return;
        }
        self.now_ms = now_ms;
        if now_ms > self.last_dtn_refill_ms {
            let delta = (now_ms - self.last_dtn_refill_ms) as u32;
            self.last_dtn_refill_ms = now_ms;
            self.dtn_bucket.refill(delta / 2);
        }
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

    fn reap_and_eval_power(&mut self, now_ms: u64) {
        let is_rep = self.is_always_on();
        let now_s = now_ms / 1_000;
        self.warm.reap_expired(self.rtc_valid, now_s);
        let warm_ok = self.rtc_valid && self.warm.has_valid_working_lease();
        self.power_state =
            self.sleep_locks
                .evaluate_power_state(now_ms, is_rep, warm_ok, self.rtc_armed);
        if matches!(
            self.power_state,
            PowerState::DeepSleep | PowerState::PowerDown
        ) {
            apply_deep_sleep_amnesia(&mut self.warm);
        }
    }

    fn has_active_tx_or_rx_lock(&self) -> bool {
        self.sleep_locks.has_lock(SleepLockKind::RadioTxActive)
            || self.sleep_locks.has_lock(SleepLockKind::RadioRxWindow)
            || self.sleep_locks.has_lock(SleepLockKind::DiscoveryDwell)
    }

    fn open_rx_listen(
        &mut self,
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
        until_ms: u64,
        is_discovery: bool,
        out: &mut dyn OutputSink,
    ) {
        let target_until = until_ms.max(now_ms);
        let eff_until = match self.radio_mode {
            RadioMode::RxListen {
                freq_hz: cur_f,
                phy: cur_p,
                until_ms: cur_u,
            } if cur_f == freq_hz && cur_p == phy && cur_u >= now_ms => cur_u.max(target_until),
            _ => target_until,
        };
        self.rx_listen_until_ms = eff_until;

        let kind = if is_discovery {
            SleepLockKind::DiscoveryDwell
        } else {
            SleepLockKind::RadioRxWindow
        };
        let dur_ms = eff_until
            .saturating_sub(now_ms)
            .max(1)
            .min(kind.max_ttl_ms() as u64) as u32;
        let _ = self.sleep_locks.acquire(kind, now_ms, dur_ms, false);
        self.reap_and_eval_power(now_ms);

        let next_mode = RadioMode::RxListen {
            freq_hz,
            phy,
            until_ms: eff_until,
        };
        if self.radio_mode != next_mode {
            self.radio_mode = next_mode;
            let _ = out.push(NodeOutput::SetRadioMode(next_mode));
        }
        if !self.is_always_on() {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: eff_until.saturating_add(1),
                timer_id: TimerId::SleepLockReap,
            });
        }
    }

    fn maybe_enter_sleep(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.reap_and_eval_power(now_ms);
        if self.is_always_on() {
            let until = self.cfg.sim_duration_ms.max(now_ms.saturating_add(60_000));
            let mode = if self.in_discovery_window && now_ms < self.disc_window_until_ms {
                RadioMode::RxListen {
                    freq_hz: self.cfg.discovery_freq_hz,
                    phy: self.discovery_phy(),
                    until_ms: self.disc_window_until_ms,
                }
            } else {
                self.in_discovery_window = false;
                RadioMode::RxListen {
                    freq_hz: self.cfg.working_freq_hz,
                    phy: self.cfg.base_phy,
                    until_ms: until,
                }
            };
            if self.radio_mode != mode {
                self.radio_mode = mode;
                let _ = out.push(NodeOutput::SetRadioMode(mode));
            }
            return;
        }
        if !self.tx_in_flight
            && !self.has_active_tx_or_rx_lock()
            && now_ms >= self.rx_listen_until_ms
        {
            self.in_post_beacon_snoop = false;
            if self.radio_mode != RadioMode::Sleep {
                self.radio_mode = RadioMode::Sleep;
                let _ = out.push(NodeOutput::SetRadioMode(RadioMode::Sleep));
            }
        }
    }

    fn start_discovery_scan(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let dwell_ms = self
            .cfg
            .disc_dwell_ms
            .clamp(100, SleepLockKind::DiscoveryDwell.max_ttl_ms());
        if !self.is_always_on()
            && matches!(
                self.power_state,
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
        }
        self.rendezvous.force_discovery_reset();
        let disc_phy = self.discovery_phy();
        let until = now_ms.saturating_add(dwell_ms as u64);
        self.open_rx_listen(
            now_ms,
            self.cfg.discovery_freq_hz,
            disc_phy,
            until,
            true,
            out,
        );

        // Solicit nearby anchors / 1-hop MicroAnchors via JoinReq
        if !self.cfg.is_spammer {
            self.send_join_req(now_ms, 0, out);
        }

        // Schedule jittered follow-up discovery retry if still unkeyed after dwell
        self.disc_attempts = self.disc_attempts.saturating_add(1);
        let backoff =
            4_000u64.saturating_add((self.disc_attempts.min(5) as u64).saturating_mul(3_000));
        let jitter =
            ((self.cfg.node_idx as u64).wrapping_mul(317) ^ now_ms.wrapping_mul(31)) % 4_500;
        let retry_at = until.saturating_add(backoff).saturating_add(jitter);
        if retry_at < self.cfg.sim_duration_ms || self.cfg.sim_duration_ms == 0 {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: retry_at,
                timer_id: TimerId::DiscoveryScan,
            });
        }
    }

    fn emit_app_deliver_once(&mut self, event_id: u32, out: &mut dyn OutputSink) {
        if self.seen_bitmap.insert(event_id) {
            let _ = out.push(NodeOutput::AppDeliver { event_id });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_transmit_frame(
        &mut self,
        now_ms: u64,
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2_traffic: bool,
        class: TxTrafficClass,
        dst_uid: Option<u32>,
        frame_bytes: &[u8],
        out: &mut dyn OutputSink,
    ) -> Result<u64, ()> {
        let phy = phy_token.phy();
        let len = frame_bytes.len();
        if len == 0 || len > MAX_INNER_MTU {
            return Err(());
        }
        if self.tx_in_flight || now_ms < self.tx_busy_until_ms {
            self.enqueue_ctrl_tx(
                frame_bytes,
                phy_token,
                is_discovery,
                is_p2_traffic,
                class,
                dst_uid,
            );
            return Err(());
        }

        let bw_khz = phy.bw_khz();
        let num_fhss = legal_fhss_channels_for_phy(self.cfg.region, phy);
        let nominal_freq = if is_discovery {
            self.cfg.discovery_freq_hz
        } else {
            self.cfg.working_freq_hz
        };

        let (subband_or_ch, phys_freq_hz) = if self.cfg.region == SimRegime::Unknown
            || !is_freq_in_regional_band(self.cfg.region, bw_khz as u32, nominal_freq)
        {
            (0, nominal_freq)
        } else {
            match self.cfg.region {
                SimRegime::Eu868 => {
                    let sb =
                        subband_or_ch_for_freq(SimRegime::Eu868, bw_khz as u32, 1, nominal_freq)
                            .unwrap_or(0);
                    (sb, nominal_freq)
                }
                SimRegime::Us915 => {
                    let (ch, hop_freq) = select_tx_channel(
                        SimRegime::Us915,
                        is_discovery,
                        bw_khz as u32,
                        num_fhss,
                        self.fhss_hop_cursor,
                    );
                    if num_fhss > 1 && bw_khz < 500 {
                        self.fhss_hop_cursor = self.fhss_hop_cursor.wrapping_add(1);
                    }
                    (ch, hop_freq)
                }
                SimRegime::Unknown => (0, nominal_freq),
            }
        };

        let toa_us = phy_toa_us(phy, len);
        let toa_ms = toa_us.div_ceil(1_000).max(1);
        let eff_power_cb =
            if is_discovery && self.cfg.region == SimRegime::Eu868 && self.cfg.tx_power_cb <= 2_700
            {
                if self.cfg.tx_power_cb > 0 {
                    self.cfg
                        .tx_power_cb
                        .min(1_615i32.saturating_sub(self.cfg.antenna_gain_cb).max(0))
                } else {
                    self.cfg.tx_power_cb
                }
            } else {
                self.cfg.tx_power_cb
            };

        // Lazy O(1) per-channel bucket decay before check_tx_legal
        match self.cfg.region {
            SimRegime::Eu868 if subband_or_ch < 8 => {
                let prev = self.eu_last_update_ms[subband_or_ch];
                if now_ms > prev {
                    self.eu_buckets[subband_or_ch].advance_time_ms(now_ms - prev);
                    self.eu_last_update_ms[subband_or_ch] = now_ms;
                }
            }
            SimRegime::Us915 if subband_or_ch < 50 => {
                let prev = self.us_dwell_last_update_ms[subband_or_ch];
                if now_ms > prev {
                    self.us_dwell_buckets[subband_or_ch].advance_time_ms(now_ms - prev);
                    self.us_dwell_last_update_ms[subband_or_ch] = now_ms;
                }
            }
            _ => {}
        }

        if check_tx_legal(
            self.cfg.region,
            phys_freq_hz,
            subband_or_ch,
            num_fhss as u16,
            bw_khz,
            toa_us,
            eff_power_cb,
            self.cfg.antenna_gain_cb,
            self.util_pct,
            is_p2_traffic,
            &mut self.eu_buckets,
            &mut self.us_dwell_buckets,
        )
        .is_err()
        {
            self.stats.legal_tx_blocked = self.stats.legal_tx_blocked.saturating_add(1);
            if self.cfg.is_spammer {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
            }
            return Err(());
        }

        if !self.is_always_on()
            && matches!(
                self.power_state,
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
        }
        let lock_ttl = (toa_ms as u32)
            .saturating_add(2)
            .min(SleepLockKind::RadioTxActive.max_ttl_ms());
        let _ = self
            .sleep_locks
            .acquire(SleepLockKind::RadioTxActive, now_ms, lock_ttl, false);
        self.reap_and_eval_power(now_ms);
        self.tx_in_flight = true;
        self.tx_busy_until_ms = now_ms.saturating_add(toa_ms).saturating_add(1);
        self.last_telemetry = Some(TxTelemetry {
            class,
            dst_uid,
            is_discovery,
        });
        if !(is_discovery && self.cfg.region == SimRegime::Eu868) {
            self.record_airtime_for_util(now_ms, toa_ms);
        }

        let mut bytes = [0u8; MAX_INNER_MTU];
        bytes[..len].copy_from_slice(frame_bytes);
        let _ = out.push(NodeOutput::RadioTx {
            freq_hz: phys_freq_hz,
            phy,
            bytes,
            len,
        });
        Ok(toa_ms)
    }

    fn enqueue_ctrl_tx(
        &mut self,
        frame_bytes: &[u8],
        phy_token: PhyLeaseToken,
        is_discovery: bool,
        is_p2: bool,
        class: TxTrafficClass,
        dst_uid: Option<u32>,
    ) {
        if frame_bytes.is_empty() || frame_bytes.len() > MAX_INNER_MTU {
            return;
        }
        let mut i = 0;
        while i < self.ctrl_queue.len() {
            if !self.ctrl_queue[i].occupied {
                let mut bytes = [0u8; MAX_INNER_MTU];
                bytes[..frame_bytes.len()].copy_from_slice(frame_bytes);
                self.ctrl_queue[i] = QueuedCtrlTx {
                    occupied: true,
                    len: frame_bytes.len() as u8,
                    phy_token,
                    is_discovery,
                    is_p2,
                    class,
                    dst_uid,
                    bytes,
                };
                return;
            }
            i += 1;
        }
    }

    fn pump_queues(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.tx_in_flight || now_ms < self.tx_busy_until_ms {
            return;
        }
        // 1. Control queue first
        let mut i = 0;
        while i < self.ctrl_queue.len() {
            if self.ctrl_queue[i].occupied {
                let item = self.ctrl_queue[i];
                self.ctrl_queue[i].occupied = false;
                let len = item.len as usize;
                let _ = self.try_transmit_frame(
                    now_ms,
                    item.phy_token,
                    item.is_discovery,
                    item.is_p2,
                    item.class,
                    item.dst_uid,
                    &item.bytes[..len],
                    out,
                );
                return;
            }
            i += 1;
        }
        // 2. Active DataBundle burst
        if self.pending_burst.active {
            self.pump_burst_frame(now_ms, out);
        }
    }

    fn upsert_tracked_anchor(&mut self, cell_id: u32, peer_uid: u32, is_ma: bool) -> Option<usize> {
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied && self.tracked_anchors[i].cell_id == cell_id {
                if peer_uid != 0 && peer_uid != cell_id {
                    self.tracked_anchors[i].peer_uid = peer_uid;
                }
                self.tracked_anchors[i].is_micro_anchor = is_ma;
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
        // Evict oldest heard anchor not currently best_anchor
        let mut victim: Option<usize> = None;
        let mut k = 0;
        while k < MAX_TRACKED_ANCHORS {
            let cid = self.tracked_anchors[k].cell_id;
            if Some(cid) != self.best_anchor_cell_id && Some(cid) != self.best_micro_cell_id {
                let better = match victim {
                    None => true,
                    Some(v) => {
                        self.tracked_anchors[k].last_heard_ms
                            < self.tracked_anchors[v].last_heard_ms
                    }
                };
                if better {
                    victim = Some(k);
                }
            }
            k += 1;
        }
        if let Some(idx) = victim {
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

    fn find_anchor_idx(&self, cell_id: u32) -> Option<usize> {
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            if self.tracked_anchors[i].occupied && self.tracked_anchors[i].cell_id == cell_id {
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
                    let prev = self.neighbors[i].last_snr_db_x4 as i32;
                    self.neighbors[i].last_snr_db_x4 = ((prev + snr_db_x4 as i32) / 2) as i16;
                } else {
                    self.neighbors[i].last_snr_db_x4 = snr_db_x4;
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
                    last_snr_db_x4: snr_db_x4,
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
            last_snr_db_x4: snr_db_x4,
            last_heard_ms: now_ms,
            peer_neg_fp: [0u8; 16],
        };
    }

    fn lookup_neighbor_snr_x4(&self, uid: u32, now_ms: u64) -> Option<i16> {
        let mut i = 0;
        while i < MAX_NEIGHBORS {
            if self.neighbors[i].occupied && self.neighbors[i].uid == uid {
                if now_ms.saturating_sub(self.neighbors[i].last_heard_ms) <= 120_000 {
                    let s = self.neighbors[i].last_snr_db_x4;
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

    fn select_link_phy(&self, snr_db_x4: i16) -> PhyModulation {
        if !self.cfg.enable_adaptive_phy {
            return if self.cfg.enable_fsk_local && snr_db_x4 >= 48 {
                PhyModulation::FSK_50K
            } else {
                self.cfg.base_phy
            };
        }
        match self.cfg.region {
            SimRegime::Us915 => {
                if snr_db_x4 >= 48 {
                    PhyModulation::FSK_50K
                } else if snr_db_x4 >= 4 {
                    PhyModulation::SHORT_TURBO
                } else if snr_db_x4 >= -22 {
                    PhyModulation::SHORT_FAST
                } else {
                    PhyModulation::SF8_250
                }
            }
            SimRegime::Eu868 => {
                if snr_db_x4 >= 48 {
                    PhyModulation::FSK_50K
                } else {
                    self.cfg.base_phy
                }
            }
            SimRegime::Unknown => self.cfg.base_phy,
        }
    }

    fn anchor_score_x4(snr_db_x4: i16, ewma_permille: u16) -> i32 {
        // score = snr_db + 12.0 * (ewma - 0.5), scaled *4: snr_x4 + (48 * (ewma - 500)) / 1000
        let ewma_diff = (ewma_permille as i32) - 500;
        (snr_db_x4 as i32) + ((48 * ewma_diff) / 1_000)
    }

    fn penalize_uplink_ewma(&mut self, cell_id: u32, now_ms: u64, halve: bool) {
        let cooldown_ms = self.cfg.alligator_cooldown_ms;
        if let Some(idx) = self.find_anchor_idx(cell_id) {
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
        if let Some(idx) = self.find_anchor_idx(cell_id) {
            let cur = self.tracked_anchors[idx].uplink_ewma_permille as u32;
            let next = ((cur * 7 + 3_000) / 10).min(1_000) as u16;
            self.tracked_anchors[idx].uplink_ewma_permille = next;
            if next >= 350 {
                self.tracked_anchors[idx].alligator_cooldown_until_ms = 0;
            }
        }
    }

    fn failover_from_alligator(&mut self, failed_cell_id: u32, now_ms: u64) {
        if self.best_anchor_cell_id == Some(failed_cell_id) {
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
                self.best_anchor_cell_id = Some(cid);
                self.ulp_cache.cell_id = cid;
            } else if self.best_micro_cell_id.is_some() {
                self.best_anchor_cell_id = None;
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
                    .find_anchor_idx(cid)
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
        if let Some(cid) = self.best_anchor_cell_id {
            if let Some(idx) = self.find_anchor_idx(cid) {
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
        if let Some(mcid) = self.best_micro_cell_id {
            if let Some(idx) = self.find_anchor_idx(mcid) {
                return self.tracked_anchors[idx].peer_uid;
            }
        }
        u32::MAX
    }

    fn record_item_in_mmr(
        &mut self,
        event_id: u32,
        origin_uid: u32,
        ts_delta_ms: u32,
        priority: Priority,
        is_pli: bool,
    ) -> u32 {
        // Check if already present in MMR/Negentropy
        let mut id16 = [0u8; 16];
        id16[0..4].copy_from_slice(&event_id.to_le_bytes());
        id16[4..8].copy_from_slice(&origin_uid.to_le_bytes());
        if self.neg.contains_id(&id16) {
            return self.mmr.head_seq;
        }

        // Latest-wins PLI replacement
        if is_pli {
            let mut prev_old_eid = None;
            let mut p_idx = 0;
            while p_idx < self.latest_pli_by_origin.len() {
                if self.latest_pli_by_origin[p_idx].0 == origin_uid {
                    prev_old_eid = Some(self.latest_pli_by_origin[p_idx].1);
                    self.latest_pli_by_origin[p_idx].1 = event_id;
                    break;
                }
                if self.latest_pli_by_origin[p_idx].0 == 0 {
                    self.latest_pli_by_origin[p_idx] = (origin_uid, event_id);
                    break;
                }
                p_idx += 1;
            }
            if let Some(old_eid) = prev_old_eid {
                let mut m = 0;
                while m < W {
                    if self.item_meta[m].occupied && self.item_meta[m].event_id == old_eid {
                        self.item_meta[m].priority_flags |= ITEM_FLAG_SUPERSEDED;
                    }
                    m += 1;
                }
            }
        }

        let item = SyncItem {
            ts_delta_ms: ts_delta_ms.min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1)),
            id: id16,
        };
        let slot = if W > 0 {
            (self.mmr.total_appends() as usize) % W
        } else {
            0
        };
        let seq = self.mmr.append(item, &self.crypto);
        self.neg.insert(item);
        if W > 0 {
            let mut pf = priority_to_u8(priority);
            if is_pli {
                pf |= ITEM_FLAG_IS_PLI;
            }
            self.item_meta[slot] = CompactItemMeta {
                event_id,
                origin_uid,
                ts_delta_ms: item.ts_delta_ms,
                priority_flags: pf,
                occupied: true,
            };
        }
        seq
    }

    fn lookup_item_meta(&self, event_id: u32) -> CompactItemMeta {
        let mut i = 0;
        while i < W {
            if self.item_meta[i].occupied && self.item_meta[i].event_id == event_id {
                return self.item_meta[i];
            }
            i += 1;
        }
        CompactItemMeta {
            event_id,
            origin_uid: self.cfg.node_uid,
            ts_delta_ms: (self.now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1)),
            priority_flags: priority_to_u8(Priority::P1Standard),
            occupied: true,
        }
    }

    fn send_join_req(&mut self, now_ms: u64, target_uid: u32, out: &mut dyn OutputSink) {
        let mut body = [0u8; 60];
        body[0..4].copy_from_slice(&target_uid.to_le_bytes());
        body[4..36].copy_from_slice(&self.cold.device_id.0);
        body[36..44].copy_from_slice(&self.cold.device_cert.serial_hash);
        body[44..47].copy_from_slice(&[1, 2, 3]);
        body[47..55].copy_from_slice(&0u64.to_le_bytes());
        body[55..59].copy_from_slice(&0x0Fu32.to_le_bytes());
        body[59] = self.cfg.role as u8;

        let hdr = FrameHeader {
            msg_type: MsgType::JoinReq as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: if target_uid != 0 {
                target_uid
            } else {
                u32::MAX
            },
            epoch: self.active_epoch,
            flags_suite: 0x01,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) {
            let _ = self.try_transmit_frame(
                now_ms,
                PhyLeaseToken::discovery(self.discovery_phy()),
                true,
                false,
                TxTrafficClass::Discovery,
                if target_uid != 0 {
                    Some(target_uid)
                } else {
                    None
                },
                &frame[..len],
                out,
            );
        }
    }

    fn send_sync_cursor_req(
        &mut self,
        now_ms: u64,
        anchor_idx: usize,
        target_seq: u32,
        attempt: u8,
        is_micro_anchor_pull: bool,
        out: &mut dyn OutputSink,
    ) {
        let peer_uid = self.tracked_anchors[anchor_idx].peer_uid;
        let peer_cell_id = self.tracked_anchors[anchor_idx].cell_id;
        let known_seq = self.tracked_anchors[anchor_idx].leaf_cursor;
        let mmr_tip_trunc = (self.tracked_anchors[anchor_idx].last_beacon_fp & 0xFFFF) as u16;
        let snr_x4 = self.tracked_anchors[anchor_idx].last_snr_db_x4;
        let seq_diff = target_seq.saturating_sub(known_seq);
        let unknown_diff = self.tracked_anchors[anchor_idx].last_known_head_seq <= known_seq;
        let candidate_phy = if is_micro_anchor_pull {
            self.select_link_phy(snr_x4)
        } else {
            self.cfg.base_phy
        };
        let requested_phy = if !is_micro_anchor_pull || candidate_phy == self.cfg.base_phy {
            self.cfg.base_phy
        } else if snr_x4 < -22 {
            // Weak shadowed indoor link: allow robustness downshift even for small diffs
            candidate_phy
        } else {
            let est_bytes = if unknown_diff {
                MAX_INNER_MTU
            } else {
                (seq_diff.max(1) as usize)
                    .saturating_mul(48)
                    .min(MAX_INNER_MTU)
            };
            let base_toa = phy_toa_ms_ceil(self.cfg.base_phy, est_bytes);
            let cand_toa = phy_toa_ms_ceil(candidate_phy, est_bytes);
            if cand_toa.saturating_mul(2) <= base_toa
                || ((unknown_diff || seq_diff >= 3) && cand_toa < base_toa)
            {
                candidate_phy
            } else {
                self.cfg.base_phy
            }
        };

        let mut flags_suite = (phy_to_code(requested_phy) & 0x07) | 0x20;
        if is_micro_anchor_pull {
            flags_suite |= FLAG_SYNC_MICRO_ANCHOR_PULL;
        }
        if self.cfg.role == NodeRoleKind::MicroAnchor {
            flags_suite |= FLAG_SYNC_SENDER_MICRO_ANCHOR;
        }

        let req = SyncCursorReq {
            cell_id: peer_cell_id,
            last_seq: known_seq,
            mmr_tip_trunc,
        };
        let mut req_buf = [0u8; MAX_INNER_MTU];
        let Ok(req_len) = req.encode_full(
            self.cfg.node_uid,
            peer_uid,
            self.active_epoch,
            flags_suite,
            &mut req_buf,
        ) else {
            return;
        };

        if !self.is_always_on() {
            let rx_win_ms: u64 = if is_micro_anchor_pull {
                550
            } else if self.cfg.enable_cell_tdma {
                2_000
            } else {
                1_500
            };
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(rx_win_ms),
                false,
                out,
            );
        }

        if let Ok(req_toa) = self.try_transmit_frame(
            now_ms,
            PhyLeaseToken::base(self.cfg.base_phy),
            false,
            false,
            TxTrafficClass::ControlSync,
            Some(peer_uid),
            &req_buf[..req_len],
            out,
        ) {
            self.tracked_anchors[anchor_idx].pending_cursor_req_sent_ms = Some(now_ms);
            self.tracked_anchors[anchor_idx].pending_cursor_target_seq = target_seq;
            let timeout_ms = if is_micro_anchor_pull {
                1_200
            } else if self.cfg.enable_cell_tdma {
                1_800
            } else {
                1_200
            };
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(timeout_ms),
                timer_id: TimerId::CursorSyncTimeout {
                    peer_idx: peer_cell_id as u16,
                    attempt,
                },
            });
            if requested_phy != self.cfg.base_phy {
                let chunk_ms = phy_toa_ms_ceil(requested_phy, MAX_INNER_MTU).max(20) as u64;
                self.pending_rx_phy_lease = Some((
                    requested_phy,
                    now_ms
                        .saturating_add(req_toa)
                        .saturating_add(chunk_ms.saturating_mul(2))
                        .saturating_add(250),
                ));
            }
        } else if attempt < self.cfg.uplink_retry_limit {
            let retry_timer = if is_micro_anchor_pull {
                TimerId::MicroAnchorPull {
                    peer_idx: peer_cell_id as u16,
                    attempt: attempt + 1,
                    periodic: false,
                }
            } else {
                TimerId::LeafCursorSync {
                    peer_idx: peer_cell_id as u16,
                    attempt: attempt + 1,
                }
            };
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(800),
                timer_id: retry_timer,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_bundle_burst(
        &mut self,
        now_ms: u64,
        base_seq: u32,
        end_seq: u32,
        burst_cap: usize,
        dst_uid: u32,
        phy: PhyModulation,
        is_micro_anchor_pull: bool,
        out: &mut dyn OutputSink,
    ) -> bool {
        let mut test_items = [SyncItem::EMPTY; 1];
        let is_sparse_fallback = matches!(
            self.mmr.deltas_since(base_seq, &mut test_items),
            Err(MmrError::HistoryEvicted)
        );
        self.pending_burst = PendingBurst {
            active: true,
            is_neg_push: false,
            is_inter_anchor: false,
            is_micro_anchor_pull,
            is_sparse_fallback,
            dst_uid,
            phy,
            cur_base_seq: base_seq,
            target_end_seq: end_seq.max(self.mmr.head_seq),
            remaining_cap: burst_cap.min(u16::MAX as usize) as u16,
            at_head: false,
            chunk_active: false,
            ..PendingBurst::EMPTY
        };
        self.pump_burst_frame(now_ms, out)
    }

    fn prepare_next_burst_chunk(&mut self) -> bool {
        if !self.pending_burst.active {
            return false;
        }
        if self.pending_burst.is_neg_push {
            let pos = self.pending_burst.neg_push_pos as usize;
            let total = self.pending_burst.neg_push_count as usize;
            if pos >= total {
                self.pending_burst.active = false;
                return false;
            }
            let max_per = self.cfg.bundle_max_items_per_frame.clamp(4, 24);
            let take = (total - pos).min(max_per);
            let is_final: u32 = if pos + take >= total { 1 } else { 0 };
            let mut plen = 7usize;
            self.pending_burst.chunk_payload[0..4].copy_from_slice(&is_final.to_le_bytes());
            self.pending_burst.chunk_payload[4..6].copy_from_slice(&(take as u16).to_le_bytes());
            self.pending_burst.chunk_payload[6] = 9;
            let mut i = 0;
            while i < take {
                let eid = self.pending_burst.neg_push_eids[pos + i];
                let meta = self.lookup_item_meta(eid);
                self.pending_burst.chunk_payload[plen..plen + 4]
                    .copy_from_slice(&meta.event_id.to_le_bytes());
                self.pending_burst.chunk_payload[plen + 4..plen + 8]
                    .copy_from_slice(&meta.origin_uid.to_le_bytes());
                self.pending_burst.chunk_payload[plen + 8..plen + 12]
                    .copy_from_slice(&meta.ts_delta_ms.to_le_bytes());
                self.pending_burst.chunk_payload[plen + 12] = meta.priority_flags;
                plen += 13;
                i += 1;
            }
            self.pending_burst.neg_push_pos = (pos + take) as u8;
            self.setup_chunker_buffer(0, take as u8, plen, is_final == 1);
            return true;
        }

        if self.pending_burst.remaining_cap == 0 {
            self.pending_burst.active = false;
            return false;
        }
        let max_per = self.cfg.bundle_max_items_per_frame.clamp(4, 24);
        let take_cap = max_per.min(self.pending_burst.remaining_cap as usize);
        let mut sync_buf = [SyncItem::EMPTY; 24];
        let base = self.pending_burst.cur_base_seq;

        let mut eids = [0u32; 24];
        let mut seqs = [0u32; 24];
        let mut collected = 0usize;
        let mut total_avail = 0usize;

        // Gather up to take_cap items from MMR
        if !self.pending_burst.is_sparse_fallback {
            match self.mmr.deltas_since(base, &mut sync_buf[..take_cap]) {
                Ok(cnt) => {
                    total_avail = cnt;
                    let mut i = 0;
                    while i < cnt {
                        let item_seq = base.wrapping_add(i as u32 + 1);
                        let eid = u32::from_le_bytes([
                            sync_buf[i].id[0],
                            sync_buf[i].id[1],
                            sync_buf[i].id[2],
                            sync_buf[i].id[3],
                        ]);
                        let meta = self.lookup_item_meta(eid);
                        if (meta.priority_flags & ITEM_FLAG_SUPERSEDED) == 0 {
                            eids[collected] = eid;
                            seqs[collected] = item_seq;
                            collected += 1;
                        } else if collected == 0 && i + 1 == cnt {
                            seqs[0] = item_seq;
                        }
                        i += 1;
                    }
                }
                Err(MmrError::HistoryEvicted) => {
                    self.pending_burst.is_sparse_fallback = true;
                }
                Err(MmrError::BufferTooSmall) => {
                    let mmr_len = self.mmr.len();
                    let total_app = self.mmr.total_appends();
                    let oldest_idx = total_app.saturating_sub(mmr_len as u64);
                    let head_seq = self.mmr.head_seq;
                    let mut k = 0usize;
                    while k < mmr_len && W > 0 {
                        let slot = ((oldest_idx + k as u64) % (W as u64)) as usize;
                        let item_seq = head_seq.wrapping_sub((mmr_len - 1 - k) as u32);
                        let rel = item_seq.wrapping_sub(base);
                        if rel > 0 && rel <= mmr_len as u32 && self.item_meta[slot].occupied {
                            total_avail += 1;
                            if collected < take_cap
                                && (self.item_meta[slot].priority_flags & ITEM_FLAG_SUPERSEDED) == 0
                            {
                                eids[collected] = self.item_meta[slot].event_id;
                                seqs[collected] = item_seq;
                                collected += 1;
                            }
                        }
                        k += 1;
                    }
                }
                Err(_) => {
                    self.pending_burst.active = false;
                    return false;
                }
            }
        }

        if self.pending_burst.is_sparse_fallback {
            let mut m = 0;
            while m < W && collected < take_cap {
                if self.item_meta[m].occupied
                    && (self.item_meta[m].priority_flags & ITEM_FLAG_SUPERSEDED) == 0
                {
                    eids[collected] = self.item_meta[m].event_id;
                    seqs[collected] = base.wrapping_add(collected as u32 + 1);
                    collected += 1;
                }
                m += 1;
            }
            total_avail = collected;
        }

        if collected == 0 && self.mmr.head_seq <= base {
            self.pending_burst.active = false;
            return false;
        }

        let batch_end_seq = if collected > 0 {
            let last_s = seqs[collected - 1];
            if total_avail < take_cap && self.mmr.head_seq > last_s {
                self.mmr.head_seq
            } else {
                last_s.max(base)
            }
        } else {
            self.mmr.head_seq
        };
        let at_head = batch_end_seq >= self.mmr.head_seq;

        let mut plen = 7usize;
        self.pending_burst.chunk_payload[0..4].copy_from_slice(&batch_end_seq.to_le_bytes());
        self.pending_burst.chunk_payload[4..6].copy_from_slice(&(collected as u16).to_le_bytes());
        self.pending_burst.chunk_payload[6] = 9;
        let mut i = 0;
        while i < collected {
            let meta = self.lookup_item_meta(eids[i]);
            self.pending_burst.chunk_payload[plen..plen + 4]
                .copy_from_slice(&meta.event_id.to_le_bytes());
            self.pending_burst.chunk_payload[plen + 4..plen + 8]
                .copy_from_slice(&meta.origin_uid.to_le_bytes());
            self.pending_burst.chunk_payload[plen + 8..plen + 12]
                .copy_from_slice(&meta.ts_delta_ms.to_le_bytes());
            self.pending_burst.chunk_payload[plen + 12] = meta.priority_flags;
            plen += 13;
            i += 1;
        }

        self.pending_burst.cur_base_seq = batch_end_seq;
        self.pending_burst.remaining_cap = self
            .pending_burst
            .remaining_cap
            .saturating_sub(collected as u16);
        if at_head || collected == 0 {
            self.pending_burst.remaining_cap = 0;
        }
        self.setup_chunker_buffer(base, collected as u8, plen, at_head);
        true
    }

    fn setup_chunker_buffer(
        &mut self,
        base_seq: u32,
        item_count: u8,
        payload_len: usize,
        at_head: bool,
    ) {
        let bid = self.next_bundle_id;
        self.next_bundle_id = self.next_bundle_id.wrapping_add(1);
        let max_body = TransportAdapter::NativeLora.max_payload(HeaderProfile::Baseline);
        let overhead = crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN;
        let stride = max_body - overhead;
        let total = if payload_len == 0 {
            1
        } else {
            payload_len.div_ceil(stride).min(u8::MAX as usize)
        };
        self.pending_burst.chunk_active = true;
        self.pending_burst.chunk_bundle_id = bid;
        self.pending_burst.chunk_base_seq = base_seq;
        self.pending_burst.chunk_item_count = item_count;
        self.pending_burst.chunk_idx = 0;
        self.pending_burst.chunk_total = total as u8;
        self.pending_burst.chunk_stride = stride;
        self.pending_burst.chunk_payload_len = payload_len;
        self.pending_burst.at_head = at_head;
    }

    fn pump_burst_frame(&mut self, now_ms: u64, out: &mut dyn OutputSink) -> bool {
        if !self.pending_burst.active {
            return false;
        }
        if !self.pending_burst.chunk_active && !self.prepare_next_burst_chunk() {
            return false;
        }
        if !self.pending_burst.chunk_active {
            return false;
        }
        let idx = self.pending_burst.chunk_idx as usize;
        let stride = self.pending_burst.chunk_stride;
        let plen = self.pending_burst.chunk_payload_len;
        let start = idx.saturating_mul(stride);
        let end = start.saturating_add(stride).min(plen);
        let slice = if start <= plen {
            &self.pending_burst.chunk_payload[start..end]
        } else {
            &[]
        };

        let mut body = [0u8; MAX_INNER_MTU];
        let bh = DataBundleHeader {
            cell_id: self.cell_id,
            base_seq: self.pending_burst.chunk_base_seq,
            count: self.pending_burst.chunk_item_count,
            flags: crate::codec::FLAG_CHUNKED,
        };
        let mut bh_bytes = [0u8; crate::codec::DATA_BUNDLE_HDR_LEN];
        bh.encode(&mut bh_bytes);
        body[0..crate::codec::DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_bytes);

        let ch = crate::codec::ChunkHeader {
            bundle_id: self.pending_burst.chunk_bundle_id,
            chunk_idx: self.pending_burst.chunk_idx,
            total_chunks: self.pending_burst.chunk_total,
        };
        let mut ch_bytes = [0u8; crate::codec::CHUNK_HDR_LEN];
        ch.encode(&mut ch_bytes);
        body[crate::codec::DATA_BUNDLE_HDR_LEN
            ..crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN]
            .copy_from_slice(&ch_bytes);

        let body_len =
            crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN + slice.len();
        body[crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN..body_len]
            .copy_from_slice(slice);

        let mut flags_suite = 0x01u8;
        if self.pending_burst.is_micro_anchor_pull {
            flags_suite |= FLAG_BUNDLE_MICRO_ANCHOR_PULL;
        }
        if self.pending_burst.is_inter_anchor {
            flags_suite |= FLAG_BUNDLE_INTER_ANCHOR;
        }
        if self.pending_burst.is_sparse_fallback {
            flags_suite |= FLAG_BUNDLE_SPARSE_FALLBACK;
        }
        if self.pending_burst.at_head
            && self.pending_burst.chunk_idx + 1 == self.pending_burst.chunk_total
        {
            flags_suite |= FLAG_BUNDLE_AT_HEAD;
        }

        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: self.pending_burst.dst_uid,
            epoch: self.active_epoch,
            flags_suite,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        let Ok(flen) = encode_frame(HeaderProfile::Baseline, &hdr, &body[..body_len], &mut frame)
        else {
            self.pending_burst.active = false;
            return false;
        };

        let dst_opt = if self.pending_burst.dst_uid == u32::MAX {
            None
        } else {
            Some(self.pending_burst.dst_uid)
        };
        let phy = self.pending_burst.phy;
        if let Ok(toa_ms) = self.try_transmit_frame(
            now_ms,
            PhyLeaseToken::from_peer_request(phy),
            false,
            false,
            TxTrafficClass::P1,
            dst_opt,
            &frame[..flen],
            out,
        ) {
            self.pending_burst.chunk_idx = self.pending_burst.chunk_idx.saturating_add(1);
            if self.pending_burst.chunk_idx >= self.pending_burst.chunk_total {
                self.pending_burst.chunk_active = false;
                if self.pending_burst.is_neg_push {
                    if self.pending_burst.neg_push_pos >= self.pending_burst.neg_push_count {
                        self.pending_burst.active = false;
                    }
                } else if self.pending_burst.remaining_cap == 0
                    || self.pending_burst.cur_base_seq >= self.pending_burst.target_end_seq
                {
                    self.pending_burst.active = false;
                }
            }
            if self.pending_burst.active {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(toa_ms).saturating_add(8),
                    timer_id: TimerId::Custom {
                        tag: TIMER_TAG_BURST_PUMP,
                        arg: 0,
                    },
                });
            }
            true
        } else {
            false
        }
    }

    // =====================================================================
    // AppTx & Retry Handling
    // =====================================================================

    #[allow(clippy::too_many_arguments)]
    fn handle_app_tx(
        &mut self,
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        payload: &[u8],
        attempt: u8,
        out: &mut dyn OutputSink,
    ) {
        if now_ms < self.cfg.join_time_ms {
            return;
        }
        let is_pli = payload.starts_with(APP_PAYLOAD_PLI_PREFIX);

        // TDMA snoop deferral for leaves listening to PostBeaconBroadcast
        if self.cfg.enable_cell_tdma
            && self.cfg.role == NodeRoleKind::BatteryLeaf
            && !self.cfg.is_spammer
            && self.in_post_beacon_snoop
            && now_ms < self.rx_listen_until_ms
        {
            self.store_pending_uplink(event_id, priority, dst, false, attempt, is_pli, payload);
            let jitter = ((self.cfg.node_idx as u64).wrapping_mul(43)
                + (attempt as u64).wrapping_mul(97))
                % 240;
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: self
                    .rx_listen_until_ms
                    .saturating_add(40)
                    .saturating_add(jitter),
                timer_id: TimerId::AppOriginRetry { event_id, attempt },
            });
            return;
        }

        // DTN AirtimeBucket admission & P2 deferral (always on base_phy; non-base_phy requires peer lease)
        let tx_phy = self.cfg.base_phy;
        let approx_len = (payload.len() + 42).min(MAX_INNER_MTU);
        let toa_ms = phy_toa_ms_ceil(tx_phy, approx_len);
        let effective_util =
            if self.util_pct >= self.cfg.p2_suppress_util_pct.min(P2_UTIL_SUPPRESS_PCT) {
                P2_UTIL_SUPPRESS_PCT
            } else {
                self.util_pct
            };
        if !self.dtn_bucket.admit(priority, toa_ms, effective_util) {
            if self.cfg.is_spammer {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
            } else if priority == Priority::P2Backfill
                && self
                    .dtn_queue
                    .enqueue(priority, toa_ms as u16, event_id, now_ms)
            {
                self.store_deferred_item(event_id, priority, dst, is_pli, payload);
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(self.cfg.p2_defer_backoff_ms),
                    timer_id: TimerId::DtnDrain,
                });
            }
            return;
        }

        // DirectP2p eligibility check
        let is_direct_p2p = dst.is_some_and(|dst_uid| {
            self.lookup_neighbor_snr_x4(dst_uid, now_ms)
                .is_some_and(|snr| {
                    snr >= demod_snr_x4(self.cfg.base_phy)
                        .saturating_add(self.cfg.direct_p2p_snr_margin_db_x4.max(24))
                })
        });

        let mut frame = [0u8; MAX_INNER_MTU];
        let (tx_len, dst_uid_wire) = if is_direct_p2p {
            let d_uid = dst.unwrap_or(u32::MAX);
            let mut body = [0u8; 216];
            body[0] = DIRECT_P2P_SUBTYPE_DATA;
            body[1..5].copy_from_slice(&event_id.to_le_bytes());
            body[5..9].copy_from_slice(&self.cfg.node_uid.to_le_bytes());
            let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
            body[9..13].copy_from_slice(&ts_d.to_le_bytes());
            let mut pf = priority_to_u8(priority);
            if is_pli {
                pf |= ITEM_FLAG_IS_PLI;
            }
            body[13] = pf;
            let app_copy = payload.len().min(202);
            body[14..14 + app_copy].copy_from_slice(&payload[..app_copy]);
            let hdr = FrameHeader {
                msg_type: MsgType::DirectP2p as u8,
                proto_ver: 1,
                src_node: self.cfg.node_uid,
                dst_node: d_uid,
                epoch: self.active_epoch,
                flags_suite: 0x01,
                scope_id: None,
            };
            let Ok(flen) = encode_frame(
                HeaderProfile::Baseline,
                &hdr,
                &body[..14 + app_copy],
                &mut frame,
            ) else {
                return;
            };
            (flen, d_uid)
        } else {
            let target_uid = if self.is_always_on() {
                dst.unwrap_or(u32::MAX)
            } else {
                self.best_healthy_anchor_uid(now_ms)
            };
            let mut bpayload = [0u8; 200];
            bpayload[0..4].copy_from_slice(&0u32.to_le_bytes());
            bpayload[4..6].copy_from_slice(&1u16.to_le_bytes());
            bpayload[6] = 9;
            bpayload[7..11].copy_from_slice(&event_id.to_le_bytes());
            bpayload[11..15].copy_from_slice(&self.cfg.node_uid.to_le_bytes());
            let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
            bpayload[15..19].copy_from_slice(&ts_d.to_le_bytes());
            let mut pf = priority_to_u8(priority);
            if is_pli {
                pf |= ITEM_FLAG_IS_PLI;
            }
            bpayload[19] = pf;
            let app_copy = payload.len().min(180);
            bpayload[20..20 + app_copy].copy_from_slice(&payload[..app_copy]);

            let bid = self.next_bundle_id;
            self.next_bundle_id = self.next_bundle_id.wrapping_add(1);
            let Ok(mut chunker) = DataBundleChunker::with_item_count(
                HeaderProfile::Baseline,
                TransportAdapter::NativeLora,
                self.cell_id,
                0,
                1,
                bid,
                &bpayload[..20 + app_copy],
            ) else {
                return;
            };
            let flags_suite = if !self.is_always_on() {
                0x01 | FLAG_BUNDLE_UPLINK
            } else {
                0x01
            };
            let Ok(Some(flen)) = chunker.next_frame(
                self.cfg.node_uid,
                target_uid,
                self.active_epoch,
                flags_suite,
                None,
                &mut frame,
            ) else {
                return;
            };
            (flen, target_uid)
        };

        let class = match priority {
            Priority::P0Sos => TxTrafficClass::P0,
            Priority::P1Standard => TxTrafficClass::P1,
            Priority::P2Backfill => TxTrafficClass::P2,
        };
        let dst_opt = if dst_uid_wire == u32::MAX {
            None
        } else {
            Some(dst_uid_wire)
        };

        if let Ok(actual_toa) = self.try_transmit_frame(
            now_ms,
            PhyLeaseToken::base(self.cfg.base_phy),
            false,
            priority == Priority::P2Backfill,
            class,
            dst_opt,
            &frame[..tx_len],
            out,
        ) {
            self.emit_app_deliver_once(event_id, out);
            if self.is_always_on() || self.cfg.role == NodeRoleKind::MobileFerry {
                let ts_d = (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1));
                self.record_item_in_mmr(event_id, self.cfg.node_uid, ts_d, priority, is_pli);
            }
            if is_direct_p2p {
                self.store_pending_uplink(event_id, priority, dst, true, attempt, is_pli, payload);
                self.open_rx_listen(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    now_ms.saturating_add(actual_toa).saturating_add(450),
                    false,
                    out,
                );
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(actual_toa).saturating_add(450),
                    timer_id: TimerId::P2pFallbackCheck { event_id },
                });
            } else if !self.is_always_on()
                && !self.cfg.is_spammer
                && self.cfg.enable_uplink_ack
                && matches!(priority, Priority::P0Sos | Priority::P1Standard)
            {
                self.store_pending_uplink(event_id, priority, dst, false, attempt, is_pli, payload);
                self.open_rx_listen(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    now_ms.saturating_add(actual_toa).saturating_add(250),
                    false,
                    out,
                );
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(actual_toa).saturating_add(250),
                    timer_id: TimerId::UplinkAckCheck { event_id, attempt },
                });
            }
        } else if !self.is_always_on()
            && !self.cfg.is_spammer
            && self.cfg.enable_uplink_ack
            && !is_direct_p2p
            && matches!(priority, Priority::P0Sos | Priority::P1Standard)
            && attempt < self.cfg.uplink_retry_limit
        {
            // Only retry if blocked by transient busy radio (not illegal region/power config)
            if self.stats.legal_tx_blocked == 0 || self.tx_in_flight {
                self.store_pending_uplink(
                    event_id,
                    priority,
                    dst,
                    false,
                    attempt + 1,
                    is_pli,
                    payload,
                );
                let jitter = ((self.cfg.node_idx as u64).wrapping_mul(97)) % 900;
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(450).saturating_add(jitter),
                    timer_id: TimerId::AppOriginRetry {
                        event_id,
                        attempt: attempt + 1,
                    },
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store_pending_uplink(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        is_direct_p2p: bool,
        attempt: u8,
        is_pli: bool,
        payload: &[u8],
    ) {
        let len = payload.len().min(64);
        let mut buf = [0u8; 64];
        buf[..len].copy_from_slice(&payload[..len]);
        let mut i = 0;
        while i < self.pending_uplinks.len() {
            if self.pending_uplinks[i].occupied && self.pending_uplinks[i].event_id == event_id {
                self.pending_uplinks[i].attempt = attempt;
                self.pending_uplinks[i].is_direct_p2p = is_direct_p2p;
                return;
            }
            i += 1;
        }
        let mut j = 0;
        while j < self.pending_uplinks.len() {
            if !self.pending_uplinks[j].occupied {
                self.pending_uplinks[j] = PendingUplink {
                    occupied: true,
                    event_id,
                    priority,
                    dst_uid: dst,
                    is_direct_p2p,
                    acked: false,
                    attempt,
                    is_pli,
                    payload_len: len as u8,
                    payload: buf,
                };
                return;
            }
            j += 1;
        }
        self.pending_uplinks[0] = PendingUplink {
            occupied: true,
            event_id,
            priority,
            dst_uid: dst,
            is_direct_p2p,
            acked: false,
            attempt,
            is_pli,
            payload_len: len as u8,
            payload: buf,
        };
    }

    fn store_deferred_item(
        &mut self,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        is_pli: bool,
        payload: &[u8],
    ) {
        let len = payload.len().min(64);
        let mut buf = [0u8; 64];
        buf[..len].copy_from_slice(&payload[..len]);
        let mut j = 0;
        while j < self.deferred_items.len() {
            if !self.deferred_items[j].occupied {
                self.deferred_items[j] = PendingUplink {
                    occupied: true,
                    event_id,
                    priority,
                    dst_uid: dst,
                    is_direct_p2p: false,
                    acked: false,
                    attempt: 0,
                    is_pli,
                    payload_len: len as u8,
                    payload: buf,
                };
                return;
            }
            j += 1;
        }
    }

    fn take_pending_uplink(&self, event_id: u32) -> Option<PendingUplink> {
        let mut i = 0;
        while i < self.pending_uplinks.len() {
            if self.pending_uplinks[i].occupied && self.pending_uplinks[i].event_id == event_id {
                return Some(self.pending_uplinks[i]);
            }
            i += 1;
        }
        None
    }

    fn mark_uplink_acked(&mut self, event_id: u32) {
        let mut i = 0;
        while i < self.pending_uplinks.len() {
            if self.pending_uplinks[i].occupied && self.pending_uplinks[i].event_id == event_id {
                self.pending_uplinks[i].acked = true;
            }
            i += 1;
        }
    }

    // =====================================================================
    // Timer Handlers
    // =====================================================================

    fn handle_timer(&mut self, now_ms: u64, timer_id: TimerId, out: &mut dyn OutputSink) {
        match timer_id {
            TimerId::BeaconTick => self.on_beacon_tick(now_ms, out),
            TimerId::PostBeaconBroadcast => self.on_post_beacon_broadcast(now_ms, out),
            TimerId::FlushCoalescedSync => self.on_flush_coalesced_sync(now_ms, out),
            TimerId::DiscoveryBeaconTick => self.on_discovery_beacon_tick(now_ms, out),
            TimerId::DiscoveryScan => {
                if !self.is_always_on()
                    && self.rendezvous.phase != RendezvousPhase::LocalWorkingSlot
                {
                    self.start_discovery_scan(now_ms, out);
                }
            }
            TimerId::LeafCursorSync { peer_idx, attempt } => {
                let target_cid = peer_idx as u32;
                if let Some(a_idx) = self.find_anchor_idx(target_cid) {
                    let known = self.tracked_anchors[a_idx].leaf_cursor;
                    let target = self.tracked_anchors[a_idx].pending_cursor_target_seq;
                    // Sibling DataBundle overhearing suppression!
                    if known >= target && target > 0 {
                        return;
                    }
                    self.send_sync_cursor_req(now_ms, a_idx, target, attempt, false, out);
                }
            }
            TimerId::CursorSyncTimeout { peer_idx, attempt } => {
                let target_cid = peer_idx as u32;
                if let Some(a_idx) = self.find_anchor_idx(target_cid) {
                    if self.tracked_anchors[a_idx]
                        .pending_cursor_req_sent_ms
                        .is_none()
                    {
                        return;
                    }
                    self.tracked_anchors[a_idx].pending_cursor_req_sent_ms = None;
                    let is_ma = self.tracked_anchors[a_idx].is_micro_anchor;
                    let known = self.tracked_anchors[a_idx].leaf_cursor;
                    let target = self.tracked_anchors[a_idx].pending_cursor_target_seq;
                    let seen_head = self.tracked_anchors[a_idx].last_known_head_seq;
                    if is_ma && seen_head <= known && known > 0 {
                        return;
                    }
                    self.penalize_uplink_ewma(target_cid, now_ms, true);
                    if !is_ma
                        && !self.is_always_on()
                        && known < target
                        && attempt < self.cfg.uplink_retry_limit
                    {
                        let next_attempt = attempt.saturating_add(1);
                        self.tracked_anchors[a_idx].sync_retry_count = next_attempt;
                        let r_backoff = 900
                            + (((self.cfg.node_idx as u64)
                                .wrapping_mul(173)
                                .wrapping_add(now_ms))
                                % 1_600);
                        let latest_target = if seen_head > 0 { seen_head } else { target };
                        self.tracked_anchors[a_idx].pending_cursor_target_seq = latest_target;
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: now_ms.saturating_add(r_backoff),
                            timer_id: TimerId::LeafCursorSync {
                                peer_idx,
                                attempt: next_attempt,
                            },
                        });
                    }
                }
            }
            TimerId::MicroAnchorPull {
                peer_idx,
                attempt,
                periodic,
            } => {
                let ma_cid = peer_idx as u32;
                if self.best_micro_cell_id != Some(ma_cid) {
                    return;
                }
                if periodic {
                    let ma_ms =
                        (self.cfg.upstream_sync_interval_s.clamp(5, 60) * 1_000).max(25_000);
                    if self.cfg.sim_duration_ms == 0
                        || now_ms.saturating_add(ma_ms) < self.cfg.sim_duration_ms
                    {
                        let _ = out.push(NodeOutput::SetTimer {
                            at_ms: now_ms.saturating_add(ma_ms),
                            timer_id: TimerId::MicroAnchorPull {
                                peer_idx,
                                attempt: 0,
                                periodic: true,
                            },
                        });
                    }
                }
                let has_healthy_hilltop = self.best_anchor_cell_id.is_some_and(|cid| {
                    self.find_anchor_idx(cid).is_some_and(|idx| {
                        self.tracked_anchors[idx].uplink_ewma_permille >= 450
                            && self.tracked_anchors[idx].alligator_cooldown_until_ms <= now_ms
                    })
                });
                if has_healthy_hilltop {
                    return;
                }
                if let Some(a_idx) = self.find_anchor_idx(ma_cid) {
                    let target = self.tracked_anchors[a_idx]
                        .last_known_head_seq
                        .max(self.tracked_anchors[a_idx].leaf_cursor.saturating_add(1));
                    self.send_sync_cursor_req(now_ms, a_idx, target, attempt, true, out);
                }
            }
            TimerId::MicroAnchorUpstreamSync => {
                if self.cfg.role != NodeRoleKind::MicroAnchor {
                    return;
                }
                let Some(up_cid) = self.micro_upstream_cell_id else {
                    return;
                };
                if let Some(a_idx) = self.find_anchor_idx(up_cid) {
                    let known = self.tracked_anchors[a_idx].leaf_cursor;
                    let head = self.tracked_anchors[a_idx].last_known_head_seq;
                    if head > known {
                        self.send_sync_cursor_req(now_ms, a_idx, head, 0, false, out);
                    }
                }
            }
            TimerId::InterAnchorSync => self.on_inter_anchor_sync(now_ms, out),
            TimerId::FerrySync => self.on_ferry_sync(now_ms, out),
            TimerId::AppOriginRetry { event_id, attempt } => {
                if let Some(up) = self.take_pending_uplink(event_id) {
                    if up.acked {
                        return;
                    }
                    let mut p = [0u8; 64];
                    let plen = (up.payload_len as usize).min(64);
                    p[..plen].copy_from_slice(&up.payload[..plen]);
                    self.handle_app_tx(
                        now_ms,
                        event_id,
                        up.priority,
                        up.dst_uid,
                        &p[..plen],
                        attempt,
                        out,
                    );
                }
            }
            TimerId::UplinkAckCheck { event_id, attempt } => {
                if now_ms >= self.rx_listen_until_ms {
                    let _ = self.sleep_locks.release(SleepLockKind::RadioRxWindow);
                    self.maybe_enter_sleep(now_ms, out);
                }
                let Some(up) = self.take_pending_uplink(event_id) else {
                    return;
                };
                if up.acked {
                    return;
                }
                if let Some(cid) = self.best_anchor_cell_id {
                    self.penalize_uplink_ewma(cid, now_ms, false);
                }
                if attempt < self.cfg.uplink_retry_limit {
                    let next_attempt = attempt.saturating_add(1);
                    let backoff =
                        350 + ((self.cfg.node_idx as u64 * 131 + attempt as u64 * 257) % 1_100);
                    self.store_pending_uplink(
                        event_id,
                        up.priority,
                        up.dst_uid,
                        false,
                        next_attempt,
                        up.is_pli,
                        &up.payload[..(up.payload_len as usize).min(64)],
                    );
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(backoff),
                        timer_id: TimerId::AppOriginRetry {
                            event_id,
                            attempt: next_attempt,
                        },
                    });
                }
            }
            TimerId::P2pFallbackCheck { event_id } => {
                let _ = self.sleep_locks.release(SleepLockKind::RadioRxWindow);
                let Some(up) = self.take_pending_uplink(event_id) else {
                    self.maybe_enter_sleep(now_ms, out);
                    return;
                };
                if up.acked {
                    self.maybe_enter_sleep(now_ms, out);
                    return;
                }
                // 1-attempt fallback to anchor (send without DirectP2p)
                self.mark_uplink_acked(event_id); // prevent further P2P retries
                let plen = (up.payload_len as usize).min(64);
                let mut p = [0u8; 64];
                p[..plen].copy_from_slice(&up.payload[..plen]);
                self.handle_app_tx(
                    now_ms,
                    event_id,
                    up.priority,
                    None,
                    &p[..plen],
                    self.cfg.uplink_retry_limit,
                    out,
                );
            }
            TimerId::DtnDrain => {
                if let Some(item) = self
                    .dtn_queue
                    .pop_admitted(&mut self.dtn_bucket, self.util_pct)
                {
                    let mut found: Option<PendingUplink> = None;
                    let mut i = 0;
                    while i < self.deferred_items.len() {
                        if self.deferred_items[i].occupied
                            && self.deferred_items[i].event_id == item.event_id
                        {
                            found = Some(self.deferred_items[i]);
                            self.deferred_items[i].occupied = false;
                            break;
                        }
                        i += 1;
                    }
                    if let Some(def) = found {
                        let plen = (def.payload_len as usize).min(64);
                        self.handle_app_tx(
                            now_ms,
                            def.event_id,
                            def.priority,
                            def.dst_uid,
                            &def.payload[..plen],
                            0,
                            out,
                        );
                    }
                } else if !self.dtn_queue.is_empty()
                    && (self.cfg.sim_duration_ms == 0
                        || now_ms.saturating_add(self.cfg.p2_defer_backoff_ms)
                            < self.cfg.sim_duration_ms)
                {
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(self.cfg.p2_defer_backoff_ms),
                        timer_id: TimerId::DtnDrain,
                    });
                }
            }
            TimerId::SleepLockReap => {
                self.maybe_enter_sleep(now_ms, out);
            }
            TimerId::CadPoll => {
                self.maybe_enter_sleep(now_ms, out);
            }
            TimerId::Custom { tag, .. } => {
                if tag == TIMER_TAG_BURST_PUMP {
                    self.pump_burst_frame(now_ms, out);
                } else if tag == TIMER_TAG_CTRL_PUMP {
                    self.pump_queues(now_ms, out);
                } else if tag == TIMER_TAG_END_DISC_WINDOW {
                    self.in_discovery_window = false;
                    self.maybe_enter_sleep(now_ms, out);
                }
            }
        }
    }

    fn on_beacon_tick(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.cfg.role == NodeRoleKind::BatteryLeaf {
            self.last_bcn_wake_ms = now_ms;
            self.scheduled_beacon_wake_ms = 0;
            // Slotted wake window around expected anchor beacon
            let elapsed_s = (now_ms.saturating_sub(self.last_sync_ms) / 1_000) as u32;
            if self.rendezvous.phase == RendezvousPhase::LocalWorkingSlot
                && elapsed_s > 0
                && self.advance_crystal_drift_ms(now_ms, elapsed_s, out)
            {
                return;
            }
            let guard = self.rendezvous.max_guard_ms as u64;
            let bcn_toa = phy_toa_ms_ceil(self.cfg.base_phy, BEACON_EXT_LEN) as u64;
            let win = bcn_toa.saturating_add(guard * 2).saturating_add(120);
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(win),
                false,
                out,
            );
            self.schedule_next_slotted_beacon_wake(now_ms, out);
            return;
        }

        // MicroAnchor NEVER emits beacons!
        if self.cfg.role != NodeRoleKind::HilltopAnchor {
            return;
        }

        // Schedule next periodic BeaconTick
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        self.next_beacon_at_ms = now_ms.saturating_add(interval_ms);
        if self.cfg.sim_duration_ms == 0
            || now_ms.saturating_add(interval_ms) < self.cfg.sim_duration_ms
        {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(interval_ms),
                timer_id: TimerId::BeaconTick,
            });
        }

        if self.cfg.max_beacons_in_sim > 0 && self.beacons_emitted >= self.cfg.max_beacons_in_sim {
            return;
        }

        let head_seq = self.mmr.head_seq;
        let allow_overlap = match self.cfg.region {
            SimRegime::Us915 => true,
            SimRegime::Eu868 => self.util_pct < 25,
            SimRegime::Unknown => false,
        };
        let overlap_idx = if allow_overlap {
            (self.cfg.tdma_overlap_beacons.clamp(1, 3) - 1) as usize
        } else {
            0
        };
        let latest_bcast = self.bcast_hist[0];
        let raw_base = self.bcast_hist[overlap_idx];
        let bcast_base_seq = if self.cfg.enable_cell_tdma
            && (head_seq > latest_bcast || (allow_overlap && latest_bcast > raw_base))
        {
            Some(raw_base.max(head_seq.saturating_sub(self.cfg.bundle_burst_cap as u32)))
        } else {
            None
        };

        let ver_flags = if bcast_base_seq.is_some() {
            0x10 | FLAG_BEACON_POST_BCAST
        } else {
            0x10
        };
        let beacon = BeaconFrame {
            ver_flags,
            cell_id: self.cell_id,
            beacon_seq: self.next_beacon_seq,
            epoch: self.active_epoch,
            util_pct: self.util_pct,
            active_cnt: (head_seq & 0xFFFF) as u16,
            cell_state_fp: self.mmr.state_fp,
            mac_trunc: 0xA5A5_5A5A,
            ext_mailbox_bloom: if self.mailbox_bloom.0 != 0 {
                Some(self.mailbox_bloom.0)
            } else {
                None
            },
        };
        let mut bbuf = [0u8; BEACON_EXT_LEN];
        let blen = beacon.encode(&mut bbuf);

        if let Ok(bcn_toa) = self.try_transmit_frame(
            now_ms,
            PhyLeaseToken::base(self.cfg.base_phy),
            false,
            false,
            TxTrafficClass::Beacon,
            None,
            &bbuf[..blen],
            out,
        ) {
            self.beacons_emitted = self.beacons_emitted.saturating_add(1);
            self.next_beacon_seq = self.next_beacon_seq.wrapping_add(1);
            if let Some(base_seq) = bcast_base_seq {
                self.pending_burst.cur_base_seq = base_seq;
                self.pending_burst.target_end_seq = head_seq;
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(bcn_toa).saturating_add(80),
                    timer_id: TimerId::PostBeaconBroadcast,
                });
            }
        }
    }

    fn on_post_beacon_broadcast(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.cfg.role != NodeRoleKind::HilltopAnchor {
            return;
        }
        let base_seq = self.pending_burst.cur_base_seq;
        let end_seq = self.mmr.head_seq;
        if end_seq <= base_seq {
            let new_head = self.bcast_hist[0].max(end_seq);
            self.bcast_hist.rotate_right(1);
            self.bcast_hist[0] = new_head;
            return;
        }
        let started = self.start_bundle_burst(
            now_ms,
            base_seq,
            end_seq,
            self.cfg.bundle_burst_cap,
            u32::MAX,
            self.cfg.base_phy,
            false,
            out,
        );
        let new_head = if started {
            self.bcast_hist[0].max(end_seq)
        } else {
            self.bcast_hist[0]
        };
        self.bcast_hist.rotate_right(1);
        self.bcast_hist[0] = new_head;
    }

    fn on_flush_coalesced_sync(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        let Some((min_seq, first_leaf_uid)) = self.pending_coalesce.take() else {
            return;
        };
        if !self.is_always_on() {
            return;
        }
        let head = self.mmr.head_seq;
        if head <= min_seq {
            return;
        }
        let _ = self.start_bundle_burst(
            now_ms.saturating_add(6),
            min_seq,
            head,
            self.cfg.bundle_burst_cap,
            first_leaf_uid,
            self.cfg.base_phy,
            false,
            out,
        );
    }

    fn on_discovery_beacon_tick(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if !self.is_always_on() {
            return;
        }
        let interval_ms = if self.cfg.role == NodeRoleKind::MicroAnchor {
            12_000
        } else {
            self.cfg.beacon_interval_s.clamp(30, 600) * 1_000
        };
        if self.cfg.sim_duration_ms == 0
            || now_ms.saturating_add(interval_ms) < self.cfg.sim_duration_ms
        {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(interval_ms),
                timer_id: TimerId::DiscoveryBeaconTick,
            });
        }

        // Single-radio EU868 discovery time-sharing on h1.5 (868.1 MHz)
        let disc_phy = self.discovery_phy();
        if self.cfg.region == SimRegime::Eu868 {
            let dwell = self.cfg.disc_dwell_ms.clamp(200, 2_000) as u64;
            self.in_discovery_window = true;
            self.disc_window_until_ms = now_ms.saturating_add(dwell);
            self.open_rx_listen(
                now_ms,
                self.cfg.discovery_freq_hz,
                disc_phy,
                self.disc_window_until_ms,
                true,
                out,
            );
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: self.disc_window_until_ms,
                timer_id: TimerId::Custom {
                    tag: TIMER_TAG_END_DISC_WINDOW,
                    arg: 0,
                },
            });
        }

        // Only HilltopAnchor emits periodic DiscoveryAdvert; MicroAnchor listens for JoinReq
        if self.cfg.role == NodeRoleKind::HilltopAnchor {
            let bcn_interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
            let ms_until_bcn = if self.next_beacon_at_ms > now_ms {
                self.next_beacon_at_ms - now_ms
            } else {
                bcn_interval_ms
            };
            let adv = SignedDiscoveryAdvert {
                repeater_id: self.cell_id,
                working_freq_hz: self.cfg.working_freq_hz,
                working_phy: phy_to_code(self.cfg.base_phy) as u16,
                tdma_phase_ms: ms_until_bcn.min(u32::MAX as u64) as u32,
                frame_len_ms: bcn_interval_ms.min(u16::MAX as u64) as u16,
                epoch: self.active_epoch,
                pow_bits: required_pow_bits(self.util_pct),
                epoch_challenge: [1, 2, 3],
                cap_bitmap: 0x01,
                ed25519_sig: [0x5A; 64],
            };
            let mut body = [0u8; SIGNED_DISCOVERY_ADVERT_LEN];
            adv.encode(&mut body);
            let hdr = FrameHeader {
                msg_type: MsgType::DiscoveryAdvert as u8,
                proto_ver: 1,
                src_node: self.cfg.node_uid,
                dst_node: u32::MAX,
                epoch: self.active_epoch,
                flags_suite: 0x01,
                scope_id: None,
            };
            let mut frame = [0u8; MAX_INNER_MTU];
            if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) {
                let _ = self.try_transmit_frame(
                    now_ms,
                    PhyLeaseToken::discovery(disc_phy),
                    true,
                    false,
                    TxTrafficClass::Discovery,
                    None,
                    &frame[..len],
                    out,
                );
            }
        }
    }

    fn on_inter_anchor_sync(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.cfg.role != NodeRoleKind::HilltopAnchor {
            return;
        }
        let inter_ms = self.cfg.inter_anchor_sync_interval_s.clamp(4, 60) * 1_000;
        if self.cfg.sim_duration_ms == 0
            || now_ms.saturating_add(inter_ms) < self.cfg.sim_duration_ms
        {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(inter_ms),
                timer_id: TimerId::InterAnchorSync,
            });
        }
        if self.neg.is_empty() {
            return;
        }

        let full_fp = self.neg.fingerprint_range(0, u32::MAX, &self.crypto);
        // Find next audible hilltop neighbor whose peer_neg_fp != full_fp
        let mut target_idx: Option<usize> = None;
        let start = self.inter_anchor_rr % MAX_NEIGHBORS;
        let mut off = 0usize;
        while off < MAX_NEIGHBORS {
            let idx = (start + off) % MAX_NEIGHBORS;
            let nb = &self.neighbors[idx];
            if nb.occupied
                && nb.is_hilltop
                && now_ms.saturating_sub(nb.last_heard_ms) <= 240_000
                && nb.last_snr_db_x4 >= demod_snr_x4(self.cfg.base_phy)
                && nb.peer_neg_fp != full_fp
            {
                target_idx = Some(idx);
                self.inter_anchor_rr = (idx + 1) % MAX_NEIGHBORS;
                break;
            }
            off += 1;
        }
        let Some(t_idx) = target_idx else {
            return;
        };
        let target_uid = self.neighbors[t_idx].uid;
        let peer_fp = self.neighbors[t_idx].peer_neg_fp;
        let hi_ts = ((now_ms as u32).saturating_add(10)).min(MAX_EPOCH_TS_DELTA_MS);
        self.send_neg_sync_frame(
            now_ms, 0, hi_ts, &peer_fp, 0, target_uid, true, false, false, out,
        );
        self.last_inter_anchor_sync_ms = now_ms;
    }

    fn on_ferry_sync(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.cfg.role != NodeRoleKind::MobileFerry {
            return;
        }
        let interval = self.cfg.ferry_sync_interval_ms.max(5_000);
        if self.cfg.sim_duration_ms == 0
            || now_ms.saturating_add(interval) < self.cfg.sim_duration_ms
        {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(interval),
                timer_id: TimerId::FerrySync,
            });
        }
        let mut best: Option<(u32, i16)> = None;
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            let a = &self.tracked_anchors[i];
            if a.occupied
                && !a.is_micro_anchor
                && now_ms.saturating_sub(a.last_heard_ms) <= 60_000
                && a.last_snr_db_x4 >= demod_snr_x4(self.cfg.base_phy)
                && best.is_none_or(|(_, bs)| a.last_snr_db_x4 > bs)
            {
                best = Some((a.peer_uid, a.last_snr_db_x4));
            }
            i += 1;
        }
        let Some((dst_uid, _)) = best else {
            return;
        };
        let hi_ts = ((now_ms as u32).saturating_add(10)).min(MAX_EPOCH_TS_DELTA_MS);
        let mut sentinel_fp = [0xFFu8; 16];
        if self.neg.fingerprint_range(0, hi_ts, &self.crypto) == sentinel_fp {
            sentinel_fp[0] ^= 0x01;
        }
        self.open_rx_listen(
            now_ms,
            self.cfg.working_freq_hz,
            self.cfg.base_phy,
            now_ms.saturating_add(1_500),
            false,
            out,
        );
        self.send_neg_sync_frame(
            now_ms,
            0,
            hi_ts,
            &sentinel_fp,
            0,
            dst_uid,
            false,
            true,
            self.neg.is_empty(),
            out,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn send_neg_sync_frame(
        &mut self,
        now_ms: u64,
        lo_ts: u32,
        hi_ts: u32,
        peer_fp: &[u8; 16],
        depth: u8,
        dst_uid: u32,
        is_inter_anchor: bool,
        is_ferry: bool,
        force_mode2_if_small: bool,
        out: &mut dyn OutputSink,
    ) {
        let hi_clamped = hi_ts.clamp(lo_ts.saturating_add(1), MAX_EPOCH_TS_DELTA_MS);
        let mut neg_buf = [0u8; MAX_INNER_MTU];
        let neg_len = if force_mode2_if_small {
            let mut ids = [[0u8; 16]; 12];
            let mut cnt = 0usize;
            let items = self.neg.as_slice();
            let mut i = 0;
            while i < items.len() {
                if items[i].ts_delta_ms >= lo_ts && items[i].ts_delta_ms < hi_clamped {
                    if cnt < max_mode2_ids(HeaderProfile::Baseline) {
                        ids[cnt] = items[i].id;
                        cnt += 1;
                    } else {
                        cnt = usize::MAX;
                        break;
                    }
                }
                i += 1;
            }
            if cnt <= max_mode2_ids(HeaderProfile::Baseline) {
                let Ok(n) = encode_neg_mode2(
                    HeaderProfile::Baseline,
                    hi_clamped as u64,
                    &ids[..cnt],
                    &mut neg_buf,
                ) else {
                    return;
                };
                n
            } else {
                let Some(n) = self.encode_neg_mode1_bounded(lo_ts, hi_clamped, &mut neg_buf) else {
                    return;
                };
                n
            }
        } else {
            let local_fp = self.neg.fingerprint_range(lo_ts, hi_clamped, &self.crypto);
            if local_fp == *peer_fp {
                return;
            }
            let items = self.neg.as_slice();
            let mut in_range = 0usize;
            let mut i = 0;
            while i < items.len() {
                if items[i].ts_delta_ms >= lo_ts && items[i].ts_delta_ms < hi_clamped {
                    in_range += 1;
                }
                i += 1;
            }
            if in_range <= max_mode2_ids(HeaderProfile::Baseline) {
                let mut ids = [[0u8; 16]; 12];
                let mut c = 0usize;
                let mut j = 0;
                while j < items.len() && c < 12 {
                    if items[j].ts_delta_ms >= lo_ts && items[j].ts_delta_ms < hi_clamped {
                        ids[c] = items[j].id;
                        c += 1;
                    }
                    j += 1;
                }
                let Ok(n) = encode_neg_mode2(
                    HeaderProfile::Baseline,
                    hi_clamped as u64,
                    &ids[..c],
                    &mut neg_buf,
                ) else {
                    return;
                };
                n
            } else {
                let Some(n) = self.encode_neg_mode1_bounded(lo_ts, hi_clamped, &mut neg_buf) else {
                    return;
                };
                n
            }
        };

        if 6 + neg_len > HeaderProfile::Baseline.max_payload() {
            return;
        }
        let mut body = [0u8; 216];
        body[0..4].copy_from_slice(&lo_ts.to_le_bytes());
        body[4] = depth;
        body[5] = 0; // req_phy_hint
        body[6..6 + neg_len].copy_from_slice(&neg_buf[..neg_len]);

        let mut flags_suite = 0x01u8;
        if is_inter_anchor {
            flags_suite |= FLAG_NEG_INTER_ANCHOR;
        }
        if is_ferry {
            flags_suite |= FLAG_NEG_FERRY;
        }

        let hdr = FrameHeader {
            msg_type: MsgType::NegSyncFrame as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(
            HeaderProfile::Baseline,
            &hdr,
            &body[..6 + neg_len],
            &mut frame,
        ) {
            let class = if is_ferry {
                TxTrafficClass::Ferry
            } else {
                TxTrafficClass::ControlSync
            };
            let _ = self.try_transmit_frame(
                now_ms,
                PhyLeaseToken::base(self.cfg.base_phy),
                false,
                false,
                class,
                Some(dst_uid),
                &frame[..len],
                out,
            );
        }
    }

    fn encode_neg_mode1_bounded(
        &self,
        lo_ts: u32,
        hi_ts: u32,
        out_buf: &mut [u8; MAX_INNER_MTU],
    ) -> Option<usize> {
        let span = hi_ts.saturating_sub(lo_ts);
        let max_k = if lo_ts > 0 { 6 } else { 7 };
        let k = self
            .cfg
            .neg_mode1_split_k
            .clamp(2, max_k)
            .min(span as usize);
        if k >= 2 && span >= k as u32 {
            let mut ranges = [NegRangeFp::ZERO; 7];
            let mut prev_t = lo_ts;
            let mut i = 1usize;
            while i <= k {
                let up_t = if i == k {
                    hi_ts
                } else {
                    let cand = lo_ts + ((span as u64 * i as u64) / (k as u64)) as u32;
                    cand.max(prev_t + 1).min(hi_ts - (k - i) as u32)
                };
                ranges[i - 1] = NegRangeFp {
                    upper_ts_delta_ms: up_t,
                    id_prefix: [0; 4],
                    fingerprint: self.neg.fingerprint_range_bound(
                        prev_t,
                        [0; 4],
                        up_t,
                        [0; 4],
                        &self.crypto,
                    ),
                };
                prev_t = up_t;
                i += 1;
            }
            encode_neg_mode1_with_skip(
                HeaderProfile::Baseline,
                lo_ts,
                [0; 4],
                &ranges[..k],
                out_buf,
            )
            .ok()
        } else {
            let mid_p = [0x80, 0x00, 0x00, 0x00];
            let ranges = [
                NegRangeFp {
                    upper_ts_delta_ms: lo_ts,
                    id_prefix: mid_p,
                    fingerprint: self.neg.fingerprint_range_bound(
                        lo_ts,
                        [0; 4],
                        lo_ts,
                        mid_p,
                        &self.crypto,
                    ),
                },
                NegRangeFp {
                    upper_ts_delta_ms: hi_ts,
                    id_prefix: [0; 4],
                    fingerprint: self.neg.fingerprint_range_bound(
                        lo_ts,
                        mid_p,
                        hi_ts,
                        [0; 4],
                        &self.crypto,
                    ),
                },
            ];
            encode_neg_mode1_with_skip(HeaderProfile::Baseline, lo_ts, [0; 4], &ranges, out_buf)
                .ok()
        }
    }

    // =====================================================================
    // RadioRx Decoding & Handling
    // =====================================================================

    #[allow(clippy::too_many_arguments)]
    fn handle_radio_rx(
        &mut self,
        now_ms: u64,
        _freq_hz: u32,
        phy: PhyModulation,
        _rssi_dbm: i16,
        snr_db_x4: i16,
        bytes: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if now_ms < self.cfg.join_time_ms {
            return;
        }
        if bytes.is_empty() || bytes.len() > MAX_INNER_MTU {
            return;
        }
        let allow_neg_sync = self.is_always_on() || self.cfg.role == NodeRoleKind::MobileFerry;
        let rx_toa_ms = phy_toa_ms_ceil(phy, bytes.len()) as u64;
        self.record_airtime_for_util(now_ms, rx_toa_ms);

        // 1. Check for BeaconFrame (16/24/32 B with ver_flags high nibble 0x10)
        if matches!(
            bytes.len(),
            BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN
        ) && (bytes[0] & 0xF0) == 0x10
        {
            if let Ok(beacon) = BeaconFrame::decode(bytes) {
                self.on_rx_beacon(now_ms, snr_db_x4, &beacon, out);
            }
            return;
        }

        // 2. Decode FrameHeader (21 B Baseline)
        let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) else {
            return;
        };
        if hdr.src_node == self.cfg.node_uid {
            return;
        }

        match MsgType::from_u8(hdr.msg_type) {
            Some(MsgType::DiscoveryAdvert) => {
                self.on_rx_discovery_advert(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::JoinReq) => {
                self.on_rx_join_req(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::JoinAck) => {
                self.on_rx_join_ack(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::SyncCursorReq) => {
                self.on_rx_sync_cursor_req(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::DataBundle) => {
                self.on_rx_data_bundle(now_ms, phy, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::NegSyncFrame) if allow_neg_sync => {
                self.on_rx_neg_sync(now_ms, snr_db_x4, &hdr, body, out);
            }
            Some(MsgType::DirectP2p) => {
                self.on_rx_direct_p2p(now_ms, snr_db_x4, &hdr, body, out);
            }
            _ => {}
        }
    }

    fn on_rx_beacon(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        beacon: &BeaconFrame,
        out: &mut dyn OutputSink,
    ) {
        if beacon.cell_id == self.cell_id {
            return;
        }
        if beacon.util_pct > self.util_pct && self.forced_util_pct.is_none() {
            self.util_pct = beacon.util_pct.min(100);
        }

        // HilltopAnchor learns hilltop reachability/SNR via SignedDiscoveryAdvert (carries src_node uid)
        if self.cfg.role == NodeRoleKind::HilltopAnchor {
            return;
        }

        let Some(a_idx) = self.upsert_tracked_anchor(beacon.cell_id, 0, false) else {
            return;
        };
        self.tracked_anchors[a_idx].last_snr_db_x4 = snr_db_x4;
        self.tracked_anchors[a_idx].last_heard_ms = now_ms;
        self.tracked_anchors[a_idx].last_beacon_seq = beacon.beacon_seq;
        self.tracked_anchors[a_idx].last_beacon_at_ms = now_ms;
        let bcn_interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        self.tracked_anchors[a_idx].next_beacon_at_ms = now_ms.saturating_add(bcn_interval_ms);
        self.tracked_anchors[a_idx].last_beacon_fp = beacon.cell_state_fp;
        if beacon.active_cnt > 0 {
            let cnt32 = beacon.active_cnt as u32;
            if cnt32 > self.tracked_anchors[a_idx].last_known_head_seq {
                self.tracked_anchors[a_idx].last_known_head_seq = cnt32;
            }
        }

        // MicroAnchor listening to HilltopAnchor beacon
        if self.cfg.role == NodeRoleKind::MicroAnchor {
            let up_ewma = self.tracked_anchors[a_idx].uplink_ewma_permille;
            let score = Self::anchor_score_x4(snr_db_x4, up_ewma);
            let update_up = match self.micro_upstream_cell_id {
                None => true,
                Some(cur_cid) => {
                    if cur_cid == beacon.cell_id {
                        false
                    } else if let Some(c_idx) = self.find_anchor_idx(cur_cid) {
                        let cur_ewma = self.tracked_anchors[c_idx].uplink_ewma_permille;
                        let cur_sc = Self::anchor_score_x4(
                            self.tracked_anchors[c_idx].last_snr_db_x4,
                            cur_ewma,
                        );
                        (cur_ewma < 350 && up_ewma > cur_ewma + 150)
                            || score >= cur_sc + (self.cfg.anchor_hyst_db_x4 as i32)
                    } else {
                        true
                    }
                }
            };
            if update_up {
                self.micro_upstream_cell_id = Some(beacon.cell_id);
                let up_uid = self.tracked_anchors[a_idx].peer_uid;
                self.micro_policy = Some(MicroAnchorProxyPolicy::new_micro_anchor(
                    self.cfg.node_uid,
                    up_uid,
                ));
            }
            if self.micro_upstream_cell_id == Some(beacon.cell_id) {
                let known_seq = self.tracked_anchors[a_idx].leaf_cursor;
                if (beacon.active_cnt as u32) > known_seq {
                    let delay = 3_500 + ((self.cfg.node_idx as u64 * 271) % 6_000);
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(delay),
                        timer_id: TimerId::MicroAnchorUpstreamSync,
                    });
                } else if beacon.cell_state_fp != 0 {
                    self.ulp_cache.cached_state_fp = beacon.cell_state_fp;
                }
            }
            return;
        }

        // BatteryLeaf / MobileFerry handling HilltopAnchor beacon
        if matches!(
            self.power_state,
            PowerState::DeepSleep | PowerState::PowerDown
        ) {
            let rec = restore_after_wake(
                &mut self.cold,
                &mut self.warm,
                WakeKind::DeepSleepWake,
                self.rtc_valid,
                now_ms / 1_000,
            );
            self.rendezvous.phase = rec.next_phase;
        }

        // Crystal/temp drift check across sleep interval
        let elapsed_s = (now_ms.saturating_sub(self.last_sync_ms) / 1_000) as u32;
        if self.rendezvous.phase == RendezvousPhase::LocalWorkingSlot
            && elapsed_s > 0
            && self.advance_crystal_drift_ms(now_ms, elapsed_s, out)
        {
            return;
        }

        // ULP beacon fingerprint offload check
        let drift_now = self.rendezvous.drift_accum_ms;
        let guard_now = self.rendezvous.max_guard_ms;
        let ulp_decision = evaluate_ulp_beacon_check(
            &mut self.ulp_cache,
            beacon,
            self.active_epoch,
            Some(self.cfg.node_uid as u64),
            drift_now,
            guard_now,
        );
        if matches!(ulp_decision, UlpWakeDecision::StayInLowPower) {
            self.stats.ulp_silent_skips = self.stats.ulp_silent_skips.saturating_add(1);
            self.last_sync_ms = now_ms;
            self.schedule_next_slotted_beacon_wake(now_ms, out);
            self.maybe_enter_sleep(now_ms, out);
            return;
        }

        self.stats.ulp_main_wakes = self.stats.ulp_main_wakes.saturating_add(1);
        self.last_sync_ms = now_ms;
        self.rtc_valid = true;
        self.disc_attempts = 0;
        self.rendezvous
            .record_beacon_lock(beacon.cell_id, beacon.epoch.max(1));
        self.warm.cached_working_cell = Some(WorkingCellLease {
            cell_id: beacon.cell_id,
            working_freq_hz: self.cfg.working_freq_hz,
            epoch: beacon.epoch.max(1),
            meta: TtlLeaseMeta {
                issued_at_s: now_ms / 1_000,
                ttl_s: MAX_WORKING_CELL_TTL_S,
            },
        });
        let _ = self.sleep_locks.release(SleepLockKind::DiscoveryDwell);

        // Bidirectional anchor selection
        let up_ewma = self.tracked_anchors[a_idx].uplink_ewma_permille;
        let score = Self::anchor_score_x4(snr_db_x4, up_ewma);
        let update_anchor = match self.best_anchor_cell_id {
            None => true,
            Some(cur_cid) => {
                if cur_cid == beacon.cell_id {
                    true
                } else if let Some(c_idx) = self.find_anchor_idx(cur_cid) {
                    let cur_ewma = self.tracked_anchors[c_idx].uplink_ewma_permille;
                    let cur_sc =
                        Self::anchor_score_x4(self.tracked_anchors[c_idx].last_snr_db_x4, cur_ewma);
                    let cur_cd = self.tracked_anchors[c_idx].alligator_cooldown_until_ms;
                    (cur_cd > now_ms
                        && self.tracked_anchors[a_idx].alligator_cooldown_until_ms <= now_ms)
                        || (cur_ewma < 350 && up_ewma > cur_ewma + 150)
                        || score >= cur_sc + (self.cfg.anchor_hyst_db_x4 as i32)
                } else {
                    true
                }
            }
        };
        if update_anchor {
            self.best_anchor_cell_id = Some(beacon.cell_id);
            self.ulp_cache.cell_id = beacon.cell_id;
        }
        self.schedule_next_slotted_beacon_wake(now_ms, out);
        let has_post_bcast = (beacon.ver_flags & FLAG_BEACON_POST_BCAST) != 0;
        if self.best_anchor_cell_id != Some(beacon.cell_id) {
            if has_post_bcast {
                self.in_post_beacon_snoop = true;
                self.open_rx_listen(
                    now_ms,
                    self.cfg.working_freq_hz,
                    self.cfg.base_phy,
                    now_ms.saturating_add(1_500),
                    false,
                    out,
                );
            }
            return;
        }

        let known_seq = self.tracked_anchors[a_idx].leaf_cursor;
        let need_sync = (beacon.active_cnt as u32) > known_seq;

        if need_sync || has_post_bcast {
            if need_sync {
                let target_seq = beacon.active_cnt as u32;
                self.tracked_anchors[a_idx].pending_cursor_target_seq = target_seq;
                self.tracked_anchors[a_idx].sync_retry_count = 0;
            }

            let (snoop_ms, jitter_ms) = if self.cfg.enable_cell_tdma {
                let slot_hash = (self.cfg.node_uid as u64).wrapping_mul(2_654_435_761)
                    ^ (beacon.beacon_seq as u64).wrapping_mul(40_503);
                let slot_idx = slot_hash % 32;
                if has_post_bcast {
                    (2_200u64, 2_200 + slot_idx * 60)
                } else {
                    (1_500u64, 100 + slot_idx * 60)
                }
            } else {
                let excess = snr_db_x4
                    .saturating_sub(demod_snr_x4(self.cfg.base_phy))
                    .clamp(0, 220) as u64;
                let delay = self.cfg.cursor_backoff_base_ms
                    + ((220 - excess) * self.cfg.cursor_backoff_snr_scale_ms) / 4
                    + ((self.cfg.node_idx as u64 * 173 + beacon.beacon_seq as u64 * 43) % 700);
                (1_200u64, delay)
            };

            if has_post_bcast {
                self.in_post_beacon_snoop = true;
            }
            // Open RxListen window for PostBeaconBroadcast (even in one-way RX-only alligator state!)
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(snoop_ms),
                false,
                out,
            );

            // Only schedule SyncCursorReq if anchor is not in alligator cooldown and cursor lags
            let in_cooldown = self.tracked_anchors[a_idx].alligator_cooldown_until_ms > now_ms;
            if !in_cooldown && need_sync {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(jitter_ms),
                    timer_id: TimerId::LeafCursorSync {
                        peer_idx: beacon.cell_id as u16,
                        attempt: 0,
                    },
                });
            }
        }
        if !need_sync && beacon.cell_state_fp != 0 {
            self.ulp_cache.cached_state_fp = beacon.cell_state_fp;
        }
    }

    fn schedule_next_slotted_beacon_wake(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.is_always_on() {
            return;
        }
        if self.scheduled_beacon_wake_ms > now_ms {
            return;
        }
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let guard = (self.rendezvous.max_guard_ms as u64).max(40);
        let min_t = now_ms.saturating_add(guard).saturating_add(60);
        let min_gap_ms = (interval_ms / 3).max(16_000);
        let spaced_floor = self.last_bcn_wake_ms.saturating_add(min_gap_ms).max(min_t);

        let mut best_anchor_next: Option<u64> = None;
        let mut earliest_spaced: Option<u64> = None;
        let mut i = 0;
        while i < MAX_TRACKED_ANCHORS {
            let a = &self.tracked_anchors[i];
            if a.occupied && !a.is_micro_anchor && a.next_beacon_at_ms > 0 {
                let raw_t = a.next_beacon_at_ms;
                let t = if raw_t <= min_t {
                    let steps = ((min_t - raw_t) / interval_ms).saturating_add(1);
                    raw_t.saturating_add(steps.saturating_mul(interval_ms))
                } else {
                    raw_t
                };
                if self.best_anchor_cell_id == Some(a.cell_id)
                    && best_anchor_next.is_none_or(|b| t < b)
                {
                    best_anchor_next = Some(t);
                }
                let t_spaced = if t < spaced_floor {
                    let steps = ((spaced_floor - t) / interval_ms).saturating_add(1);
                    t.saturating_add(steps.saturating_mul(interval_ms))
                } else {
                    t
                };
                if earliest_spaced.is_none_or(|e| t_spaced < e) {
                    earliest_spaced = Some(t_spaced);
                }
            }
            i += 1;
        }

        let target_bcn = match (best_anchor_next, earliest_spaced) {
            (Some(b), Some(e)) => b.min(e),
            (Some(b), None) => b,
            (None, Some(e)) => e,
            (None, None) => now_ms.saturating_add(interval_ms),
        };
        let wake_at = target_bcn
            .saturating_sub(guard)
            .saturating_sub(20)
            .max(now_ms.saturating_add(50));
        if self.cfg.sim_duration_ms == 0 || wake_at < self.cfg.sim_duration_ms {
            self.scheduled_beacon_wake_ms = wake_at;
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: wake_at,
                timer_id: TimerId::BeaconTick,
            });
        }
    }

    fn on_rx_discovery_advert(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if self.cfg.role == NodeRoleKind::HilltopAnchor {
            self.record_neighbor(hdr.src_node, true, snr_db_x4, now_ms);
            return;
        }
        let Ok(adv) = SignedDiscoveryAdvert::decode(body) else {
            return;
        };
        let is_ma = (adv.cap_bitmap & 0x02) != 0;
        if self.cfg.role == NodeRoleKind::MicroAnchor && is_ma {
            return; // Never chain MicroAnchor -> MicroAnchor
        }
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let phase_ms = if adv.tdma_phase_ms > 0 && (adv.tdma_phase_ms as u64) <= interval_ms {
            adv.tdma_phase_ms as u64
        } else {
            interval_ms
        };
        if let Some(a_idx) = self.upsert_tracked_anchor(adv.repeater_id, hdr.src_node, is_ma) {
            self.tracked_anchors[a_idx].last_snr_db_x4 = snr_db_x4;
            self.tracked_anchors[a_idx].last_heard_ms = now_ms;
            if !is_ma {
                self.tracked_anchors[a_idx].next_beacon_at_ms = now_ms.saturating_add(phase_ms);
            }
        }
        if self.is_always_on() {
            return;
        }
        if !is_ma && self.best_anchor_cell_id.is_none() {
            self.best_anchor_cell_id = Some(adv.repeater_id);
            self.ulp_cache.cell_id = adv.repeater_id;
            self.disc_attempts = 0;
            self.schedule_next_slotted_beacon_wake(now_ms, out);
        }
        if self.rendezvous.phase != RendezvousPhase::LocalWorkingSlot {
            self.last_sync_ms = now_ms;
            self.rtc_valid = true;
            self.disc_attempts = 0;
            self.rendezvous
                .record_beacon_lock(adv.repeater_id, adv.epoch.max(1));
            self.warm.cached_working_cell = Some(WorkingCellLease {
                cell_id: adv.repeater_id,
                working_freq_hz: adv.working_freq_hz,
                epoch: adv.epoch.max(1),
                meta: TtlLeaseMeta {
                    issued_at_s: now_ms / 1_000,
                    ttl_s: MAX_WORKING_CELL_TTL_S,
                },
            });
            if !is_ma {
                self.best_anchor_cell_id.get_or_insert(adv.repeater_id);
                self.ulp_cache.cell_id = adv.repeater_id;
                self.schedule_next_slotted_beacon_wake(now_ms, out);
            } else {
                self.best_micro_cell_id.get_or_insert(adv.repeater_id);
            }
            let _ = self.sleep_locks.release(SleepLockKind::DiscoveryDwell);
            // Switch RxListen to working channel for initial sync
            let sync_delay = 90 + ((self.cfg.node_idx as u64 * 41) % 300);
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(sync_delay).saturating_add(1_500),
                false,
                out,
            );
            if let Some(a_idx) = self.find_anchor_idx(adv.repeater_id) {
                let seen_head = self.tracked_anchors[a_idx].last_known_head_seq;
                let known = self.tracked_anchors[a_idx].leaf_cursor;
                if seen_head > known {
                    self.tracked_anchors[a_idx].pending_cursor_target_seq = seen_head;
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(sync_delay),
                        timer_id: TimerId::LeafCursorSync {
                            peer_idx: adv.repeater_id as u16,
                            attempt: 0,
                        },
                    });
                }
            }
        }
    }

    fn on_rx_join_req(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if !self.is_always_on() || body.len() < 60 {
            return;
        }
        let target_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if target_id != 0 && target_id != self.cell_id && hdr.dst_node != self.cfg.node_uid {
            return;
        }
        let sender_role = body[59];
        // Enforce MicroAnchor never chains with another MicroAnchor!
        if self.cfg.role == NodeRoleKind::MicroAnchor
            && (sender_role == NodeRoleKind::MicroAnchor as u8
                || sender_role == NodeRoleKind::HilltopAnchor as u8)
        {
            return;
        }
        // On US915, MicroAnchor ignores far-away untargeted broadcast JoinReq (1-hop local leaves only)
        if self.cfg.role == NodeRoleKind::MicroAnchor
            && self.cfg.region == SimRegime::Us915
            && target_id == 0
            && snr_db_x4 < demod_snr_x4(self.cfg.base_phy).saturating_add(8)
        {
            return;
        }
        let cap_bitmap = u32::from_le_bytes([body[55], body[56], body[57], body[58]]);
        let _ =
            self.join_admission
                .admit(hdr.src_node, RepTier::PowBacked, now_ms / 1_000, cap_bitmap);
        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        // Reply with JoinAck (24 B body -> 45 B frame)
        let interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        let ms_until_bcn =
            if self.cfg.role == NodeRoleKind::HilltopAnchor && self.next_beacon_at_ms > now_ms {
                self.next_beacon_at_ms - now_ms
            } else {
                interval_ms
            };
        let mut ack_body = [0u8; 24];
        ack_body[0..4].copy_from_slice(&self.cell_id.to_le_bytes());
        ack_body[4..8].copy_from_slice(&self.cfg.working_freq_hz.to_le_bytes());
        ack_body[8..10].copy_from_slice(&(phy_to_code(self.cfg.base_phy) as u16).to_le_bytes());
        ack_body[10..14].copy_from_slice(&(ms_until_bcn.min(u32::MAX as u64) as u32).to_le_bytes());
        ack_body[14..16].copy_from_slice(&self.active_epoch.to_le_bytes());
        ack_body[16..20].copy_from_slice(&MAX_WORKING_CELL_TTL_S.to_le_bytes());
        ack_body[20..24].copy_from_slice(&self.mmr.head_seq.to_le_bytes());

        let flags_suite = if self.cfg.role == NodeRoleKind::MicroAnchor {
            0x01 | FLAG_SYNC_SENDER_MICRO_ANCHOR
        } else {
            0x01
        };
        let ack_hdr = FrameHeader {
            msg_type: MsgType::JoinAck as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: hdr.src_node,
            epoch: self.active_epoch,
            flags_suite,
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &ack_hdr, &ack_body, &mut frame) {
            let _ = self.try_transmit_frame(
                now_ms,
                PhyLeaseToken::discovery(self.discovery_phy()),
                true,
                false,
                TxTrafficClass::Discovery,
                Some(hdr.src_node),
                &frame[..len],
                out,
            );
        }
    }

    fn on_rx_join_ack(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if self.is_always_on() || body.len() < 24 {
            return;
        }
        if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
            return;
        }
        let cell_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let working_freq_hz = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        let ms_until_bcn = u32::from_le_bytes([body[10], body[11], body[12], body[13]]) as u64;
        let active_epoch = u16::from_le_bytes([body[14], body[15]]).max(1);
        let head_seq = u32::from_le_bytes([body[20], body[21], body[22], body[23]]);
        let is_ma = (hdr.flags_suite & FLAG_SYNC_SENDER_MICRO_ANCHOR) != 0;

        let Some(a_idx) = self.upsert_tracked_anchor(cell_id, hdr.src_node, is_ma) else {
            return;
        };
        self.tracked_anchors[a_idx].last_snr_db_x4 = snr_db_x4;
        self.tracked_anchors[a_idx].last_heard_ms = now_ms;
        if head_seq > self.tracked_anchors[a_idx].last_known_head_seq {
            self.tracked_anchors[a_idx].last_known_head_seq = head_seq;
        }
        let bcn_interval_ms = self.cfg.beacon_interval_s.clamp(30, 600) * 1_000;
        if !is_ma {
            let phase_ms = if ms_until_bcn > 0 && ms_until_bcn <= bcn_interval_ms {
                ms_until_bcn
            } else {
                bcn_interval_ms
            };
            self.tracked_anchors[a_idx].next_beacon_at_ms = now_ms.saturating_add(phase_ms);
        }

        self.last_sync_ms = now_ms;
        self.rtc_valid = true;
        self.disc_attempts = 0;
        self.rendezvous.record_beacon_lock(cell_id, active_epoch);
        self.warm.cached_working_cell = Some(WorkingCellLease {
            cell_id,
            working_freq_hz,
            epoch: active_epoch,
            meta: TtlLeaseMeta {
                issued_at_s: now_ms / 1_000,
                ttl_s: MAX_WORKING_CELL_TTL_S,
            },
        });
        let _ = self.sleep_locks.release(SleepLockKind::DiscoveryDwell);

        if is_ma {
            if self.best_micro_cell_id.is_none() {
                self.best_micro_cell_id = Some(cell_id);
                let grace = if self.best_anchor_cell_id.is_none() {
                    22_000 + ((self.cfg.node_idx as u64 * 173) % 5_000)
                } else {
                    (self.cfg.upstream_sync_interval_s.clamp(5, 60) * 1_000).max(20_000)
                };
                if self.cfg.sim_duration_ms == 0
                    || now_ms.saturating_add(grace) < self.cfg.sim_duration_ms
                {
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(grace),
                        timer_id: TimerId::MicroAnchorPull {
                            peer_idx: cell_id as u16,
                            attempt: 0,
                            periodic: true,
                        },
                    });
                }
            }
        } else {
            self.best_anchor_cell_id.get_or_insert(cell_id);
            self.ulp_cache.cell_id = cell_id;
            self.schedule_next_slotted_beacon_wake(now_ms, out);
        }

        let known = self.tracked_anchors[a_idx].leaf_cursor;
        if head_seq > known {
            self.tracked_anchors[a_idx].pending_cursor_target_seq = head_seq;
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(1_800),
                false,
                out,
            );
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(100),
                timer_id: if is_ma {
                    TimerId::MicroAnchorPull {
                        peer_idx: cell_id as u16,
                        attempt: 0,
                        periodic: false,
                    }
                } else {
                    TimerId::LeafCursorSync {
                        peer_idx: cell_id as u16,
                        attempt: 0,
                    }
                },
            });
        }
    }

    fn on_rx_sync_cursor_req(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if !self.is_always_on() {
            return;
        }
        let Ok(req) = SyncCursorReq::decode_body(body) else {
            return;
        };
        if req.cell_id != self.cell_id && hdr.dst_node != self.cfg.node_uid {
            return;
        }
        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        let is_micro_pull = (hdr.flags_suite & FLAG_SYNC_MICRO_ANCHOR_PULL) != 0;
        let sender_is_ma = (hdr.flags_suite & FLAG_SYNC_SENDER_MICRO_ANCHOR) != 0;
        let requested_phy = code_to_phy(hdr.flags_suite & 0x07, self.cfg.base_phy);

        if self.cfg.role == NodeRoleKind::MicroAnchor {
            let Some(policy) = self.micro_policy.as_ref() else {
                return;
            };
            let sender_role = if sender_is_ma {
                NodeRoleKind::MicroAnchor
            } else {
                NodeRoleKind::BatteryLeaf
            };
            if policy
                .validate_unicast_pull(sender_role, 0, MsgType::SyncCursorReq, false, Some(&req))
                .is_err()
            {
                return;
            }
        }

        // 350 ms coalesced fallback window on HilltopAnchor
        if self.cfg.enable_cell_tdma
            && !is_micro_pull
            && requested_phy == self.cfg.base_phy
            && self.cfg.role == NodeRoleKind::HilltopAnchor
        {
            match &mut self.pending_coalesce {
                None => {
                    self.pending_coalesce = Some((req.last_seq, hdr.src_node));
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(350),
                        timer_id: TimerId::FlushCoalescedSync,
                    });
                }
                Some((min_seq, _)) => {
                    *min_seq = (*min_seq).min(req.last_seq);
                }
            }
            return;
        }

        let burst_cap = if self.cfg.role == NodeRoleKind::MicroAnchor {
            self.cfg.ma_bundle_burst_cap
        } else {
            self.cfg.bundle_burst_cap
        };
        let head = self.mmr.head_seq;
        if head <= req.last_seq {
            return;
        }
        let _ = self.start_bundle_burst(
            now_ms.saturating_add(6),
            req.last_seq,
            head,
            burst_cap,
            hdr.src_node,
            requested_phy,
            is_micro_pull,
            out,
        );
    }

    fn on_rx_data_bundle(
        &mut self,
        now_ms: u64,
        phy: PhyModulation,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        let always_on = self.is_always_on();
        let is_hilltop = self.cfg.role == NodeRoleKind::HilltopAnchor;
        let is_micro = self.cfg.role == NodeRoleKind::MicroAnchor;
        let is_leaf = self.cfg.role == NodeRoleKind::BatteryLeaf;
        let track_mmr = always_on || self.cfg.role == NodeRoleKind::MobileFerry;
        let Ok(bh) = DataBundleHeader::decode(body) else {
            return;
        };
        let is_target = hdr.dst_node == self.cfg.node_uid;
        let is_broadcast = hdr.dst_node == u32::MAX;
        let is_inter_anchor = (hdr.flags_suite & FLAG_BUNDLE_INTER_ANCHOR) != 0;
        let is_micro_pull = (hdr.flags_suite & FLAG_BUNDLE_MICRO_ANCHOR_PULL) != 0;
        let is_sparse_fallback = (hdr.flags_suite & FLAG_BUNDLE_SPARSE_FALLBACK) != 0;
        let is_uplink = (hdr.flags_suite & FLAG_BUNDLE_UPLINK) != 0;
        let at_head = (hdr.flags_suite & FLAG_BUNDLE_AT_HEAD) != 0;

        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);

        // If target leaf received DataBundle reply to its SyncCursorReq, reward uplink EWMA
        if (is_target || is_broadcast) && !is_inter_anchor && !is_uplink {
            if let Some(a_idx) = self.upsert_tracked_anchor(bh.cell_id, hdr.src_node, is_micro_pull)
            {
                self.tracked_anchors[a_idx].last_snr_db_x4 = snr_db_x4;
                self.tracked_anchors[a_idx].last_heard_ms = now_ms;
                if self.tracked_anchors[a_idx]
                    .pending_cursor_req_sent_ms
                    .take()
                    .is_some()
                {
                    self.tracked_anchors[a_idx].sync_retry_count = 0;
                    self.reward_uplink_ewma(bh.cell_id);
                }
            }
        }

        if is_target && phy != self.cfg.base_phy && !always_on {
            let chunk_ms = phy_toa_ms_ceil(phy, MAX_INNER_MTU).max(20) as u64;
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                phy,
                now_ms.saturating_add(chunk_ms).saturating_add(80),
                false,
                out,
            );
        }

        if self.cfg.enable_cell_tdma && !is_inter_anchor && !is_uplink && is_leaf && !at_head {
            self.open_rx_listen(
                now_ms,
                self.cfg.working_freq_hz,
                self.cfg.base_phy,
                now_ms.saturating_add(450),
                false,
                out,
            );
        }

        // Single-frame DataBundles (unchunked or total_chunks == 1) bypass reassembler slots
        let single_chunk_raw: Option<(&[u8], u16)> = if (bh.flags & crate::codec::FLAG_CHUNKED) == 0
        {
            Some((&body[crate::codec::DATA_BUNDLE_HDR_LEN..], 0))
        } else {
            let Ok(ch) =
                crate::codec::ChunkHeader::decode(&body[crate::codec::DATA_BUNDLE_HDR_LEN..])
            else {
                return;
            };
            if ch.total_chunks == 0 || ch.chunk_idx >= ch.total_chunks {
                return;
            }
            if ch.total_chunks == 1 {
                Some((
                    &body[crate::codec::DATA_BUNDLE_HDR_LEN + crate::codec::CHUNK_HDR_LEN..],
                    ch.bundle_id,
                ))
            } else {
                None
            }
        };

        let raw: &[u8] = if let Some((direct, _)) = single_chunk_raw {
            direct
        } else {
            // Find or allocate reassembler slot (bounded MAX_ACTIVE_REASSEMBLERS = 4)
            let bundle_id =
                crate::codec::ChunkHeader::decode(&body[crate::codec::DATA_BUNDLE_HDR_LEN..])
                    .map(|c| c.bundle_id)
                    .unwrap_or(0);
            let slot_idx = {
                let mut found = None;
                let mut free = None;
                let mut oldest = 0usize;
                let mut i = 0;
                while i < MAX_ACTIVE_REASSEMBLERS {
                    if self.reassemblers[i].occupied
                        && self.reassemblers[i].bundle_id == bundle_id
                        && self.reassemblers[i].sender_uid == hdr.src_node
                    {
                        found = Some(i);
                        break;
                    }
                    if !self.reassemblers[i].occupied && free.is_none() {
                        free = Some(i);
                    }
                    if self.reassemblers[i].last_used_ms < self.reassemblers[oldest].last_used_ms {
                        oldest = i;
                    }
                    i += 1;
                }
                let idx = found.or(free).unwrap_or(oldest);
                if found.is_none() {
                    self.reassemblers[idx].occupied = true;
                    self.reassemblers[idx].bundle_id = bundle_id;
                    self.reassemblers[idx].sender_uid = hdr.src_node;
                    self.reassemblers[idx].reasm.reset();
                }
                self.reassemblers[idx].last_used_ms = now_ms;
                idx
            };

            let Ok(Some(_)) = self.reassemblers[slot_idx].reasm.ingest_body(body) else {
                return;
            };
            self.reassemblers[slot_idx].reasm.reassembled_bytes()
        };

        // Unpack items strictly from wire bytes
        if raw.len() < 7 {
            return;
        }
        let batch_end_seq = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let cnt = u16::from_le_bytes([raw[4], raw[5]]) as usize;
        let pad = raw[6] as usize;
        let stride = 4usize.saturating_add(pad);
        let mut unpacked = [CompactItemMeta::EMPTY; 24];
        let mut unpacked_cnt = 0usize;
        let mut pos = 7usize;
        while unpacked_cnt < cnt && unpacked_cnt < 24 && pos + 4 <= raw.len() {
            let eid = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
            let (origin_uid, ts_delta_ms, pf) = if pad >= 9 && pos + 13 <= raw.len() {
                (
                    u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]),
                    u32::from_le_bytes([raw[pos + 8], raw[pos + 9], raw[pos + 10], raw[pos + 11]]),
                    raw[pos + 12],
                )
            } else {
                (
                    hdr.src_node,
                    (now_ms as u32).min(MAX_EPOCH_TS_DELTA_MS.saturating_sub(1)),
                    priority_to_u8(Priority::P1Standard),
                )
            };
            unpacked[unpacked_cnt] = CompactItemMeta {
                event_id: eid,
                origin_uid,
                ts_delta_ms,
                priority_flags: pf,
                occupied: true,
            };
            unpacked_cnt += 1;
            pos = pos.saturating_add(stride);
        }

        // Mailbox anti-DoS enforcement on HilltopAnchor for leaf uplinks
        if is_hilltop && is_uplink && unpacked_cnt > 0 {
            let tier = if hdr.src_node == 0xDEAD_BEEF {
                RepTier::Unverified
            } else {
                RepTier::Allowlisted
            };
            let is_p0 = u8_to_priority(unpacked[0].priority_flags) == Priority::P0Sos;
            if !insert_mailbox_generic(
                &mut self.mailbox,
                hdr.src_node,
                hdr.dst_node as u64,
                is_p0,
                tier,
            ) {
                self.stats.spam_rejected = self.stats.spam_rejected.saturating_add(1);
                return;
            }
            if hdr.dst_node != u32::MAX && hdr.dst_node != 0 {
                self.mailbox_bloom.insert(hdr.dst_node as u64);
            }
        }

        // Contiguous batch cursor advancement (never skips an unreceived earlier batch!)
        if batch_end_seq > 0
            && !is_inter_anchor
            && !is_uplink
            && (!is_sparse_fallback || is_target)
            && !is_hilltop
        {
            if let Some(a_idx) = self.upsert_tracked_anchor(bh.cell_id, hdr.src_node, is_micro_pull)
            {
                let mut cur = self.tracked_anchors[a_idx].leaf_cursor;
                if batch_end_seq > cur && bh.base_seq <= batch_end_seq {
                    // Insert (bh.base_seq, batch_end_seq) into bounded pending_batches
                    let mut inserted = false;
                    let mut p = 0;
                    while p < 8 {
                        if self.tracked_anchors[a_idx].pending_batches[p] == (0, 0) {
                            self.tracked_anchors[a_idx].pending_batches[p] =
                                (bh.base_seq, batch_end_seq);
                            inserted = true;
                            break;
                        }
                        p += 1;
                    }
                    if !inserted {
                        // Replace entry with largest b_start so earliest contiguous batch is never evicted
                        let mut max_p = 0usize;
                        let mut q = 1;
                        while q < 8 {
                            if self.tracked_anchors[a_idx].pending_batches[q].0
                                > self.tracked_anchors[a_idx].pending_batches[max_p].0
                            {
                                max_p = q;
                            }
                            q += 1;
                        }
                        if bh.base_seq < self.tracked_anchors[a_idx].pending_batches[max_p].0 {
                            self.tracked_anchors[a_idx].pending_batches[max_p] =
                                (bh.base_seq, batch_end_seq);
                        }
                    }

                    // Advance strictly contiguously (bounded to 8 rounds)
                    let mut round = 0;
                    while round < 8 {
                        let mut best_next: Option<u32> = None;
                        let mut b = 0;
                        while b < 8 {
                            let (b_start, b_end) = self.tracked_anchors[a_idx].pending_batches[b];
                            if b_end > cur && b_start <= cur {
                                best_next = Some(best_next.map_or(b_end, |m| m.max(b_end)));
                            }
                            b += 1;
                        }
                        if let Some(nxt) = best_next {
                            cur = nxt;
                        } else {
                            break;
                        }
                        round += 1;
                    }
                    let mut c = 0;
                    while c < 8 {
                        if self.tracked_anchors[a_idx].pending_batches[c].1 <= cur {
                            self.tracked_anchors[a_idx].pending_batches[c] = (0, 0);
                        }
                        c += 1;
                    }
                    self.tracked_anchors[a_idx].leaf_cursor = cur;
                    if at_head && cur >= batch_end_seq {
                        self.tracked_anchors[a_idx].last_known_head_seq = cur;
                        if self.tracked_anchors[a_idx].last_beacon_fp != 0
                            && (self.best_anchor_cell_id == Some(bh.cell_id)
                                || self.micro_upstream_cell_id == Some(bh.cell_id))
                        {
                            self.ulp_cache.cached_state_fp =
                                self.tracked_anchors[a_idx].last_beacon_fp;
                        }
                        if is_leaf && is_target && !self.in_post_beacon_snoop {
                            let _ = self.sleep_locks.release(SleepLockKind::RadioRxWindow);
                            self.rx_listen_until_ms = now_ms;
                            self.maybe_enter_sleep(now_ms, out);
                        }
                    } else if is_leaf && is_target && is_micro_pull && phy != self.cfg.base_phy {
                        let chunk_ms = phy_toa_ms_ceil(phy, MAX_INNER_MTU).max(20) as u64;
                        self.open_rx_listen(
                            now_ms,
                            self.cfg.working_freq_hz,
                            phy,
                            now_ms
                                .saturating_add(chunk_ms.saturating_mul(2))
                                .saturating_add(250),
                            false,
                            out,
                        );
                    }
                }
            }
        }

        // Deliver items & update local MMR/Negentropy on relays/ferries
        let mut u = 0;
        while u < unpacked_cnt {
            self.emit_app_deliver_once(unpacked[u].event_id, out);
            u += 1;
        }
        let mut last_seq = self.mmr.head_seq;
        if track_mmr {
            let mut m = 0;
            while m < unpacked_cnt {
                let it = unpacked[m];
                let prio = u8_to_priority(it.priority_flags);
                let is_pli = (it.priority_flags & ITEM_FLAG_IS_PLI) != 0;
                last_seq = self.record_item_in_mmr(
                    it.event_id,
                    it.origin_uid,
                    it.ts_delta_ms,
                    prio,
                    is_pli,
                );
                m += 1;
            }
        }

        // Uplink handling on HilltopAnchor / MicroAnchor
        if always_on && is_uplink && unpacked_cnt > 0 {
            if self.cfg.enable_uplink_ack
                && is_target
                && matches!(
                    u8_to_priority(unpacked[0].priority_flags),
                    Priority::P0Sos | Priority::P1Standard
                )
            {
                self.send_link_ack(
                    now_ms,
                    hdr.src_node,
                    unpacked[0].event_id,
                    last_seq,
                    false,
                    out,
                );
            }

            if is_hilltop {
                let min_gap = self
                    .cfg
                    .inter_anchor_sync_interval_s
                    .saturating_mul(1_000)
                    .max(6_000);
                if now_ms.saturating_sub(self.last_inter_anchor_sync_ms) >= min_gap {
                    self.last_inter_anchor_sync_ms = now_ms;
                    let delay = 300 + ((self.cfg.node_idx as u64 * 430) % 2_000);
                    let _ = out.push(NodeOutput::SetTimer {
                        at_ms: now_ms.saturating_add(delay),
                        timer_id: TimerId::InterAnchorSync,
                    });
                }
            } else if is_micro && is_target {
                // MicroAnchor forwards opaque uplink 1-hop to upstream HilltopAnchor (never to another MicroAnchor!)
                let sender_is_anchor = self
                    .find_anchor_idx_by_uid(hdr.src_node)
                    .is_some_and(|idx| self.tracked_anchors[idx].cell_id == bh.cell_id);
                if !sender_is_anchor {
                    if let Some(up_cid) = self.micro_upstream_cell_id {
                        let up_uid = self
                            .find_anchor_idx(up_cid)
                            .map(|idx| self.tracked_anchors[idx].peer_uid)
                            .unwrap_or(up_cid);
                        let _ = self.start_bundle_burst(
                            now_ms.saturating_add(60),
                            last_seq.saturating_sub(1),
                            last_seq,
                            1,
                            up_uid,
                            self.cfg.base_phy,
                            false,
                            out,
                        );
                    }
                }
            }
        }
    }

    fn on_rx_neg_sync(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if !self.is_always_on() && self.cfg.role != NodeRoleKind::MobileFerry {
            return;
        }
        if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
            return;
        }
        if body.len() < 7 || body[6] != NEGENTROPY_VERSION {
            return;
        }
        let lo_ts = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let depth = body[4];
        let neg_body = &body[6..];
        let is_inter_anchor = (hdr.flags_suite & FLAG_NEG_INTER_ANCHOR) != 0;
        let is_ferry = (hdr.flags_suite & FLAG_NEG_FERRY) != 0;

        self.record_neighbor(hdr.src_node, is_inter_anchor, snr_db_x4, now_ms);

        if neg_body.len() >= 9 && neg_body[7] == NegMode::IdList as u8 {
            let mut peer_ids = [[0u8; 16]; 12];
            let Ok((ub_ms, id_cnt)) = decode_neg_mode2(neg_body, &mut peer_ids) else {
                return;
            };
            let sub_hi = (ub_ms as u32).clamp(lo_ts.saturating_add(1), MAX_EPOCH_TS_DELTA_MS);
            let mut missing_from_dst = [[0u8; 16]; 24];
            let mut needed_by_src = [[0u8; 16]; 24];
            let (miss_cnt, need_cnt) = if self.neg.is_empty() {
                (id_cnt.min(missing_from_dst.len()), 0)
            } else {
                self.neg.diff_mode2_ids(
                    lo_ts,
                    sub_hi,
                    &peer_ids[..id_cnt],
                    &mut missing_from_dst,
                    &mut needed_by_src,
                )
            };
            if need_cnt > 0 {
                let mut eids = [0u32; 24];
                let take = need_cnt.min(24);
                let mut i = 0;
                while i < take {
                    eids[i] = u32::from_le_bytes([
                        needed_by_src[i][0],
                        needed_by_src[i][1],
                        needed_by_src[i][2],
                        needed_by_src[i][3],
                    ]);
                    i += 1;
                }
                self.pending_burst = PendingBurst {
                    active: true,
                    is_neg_push: true,
                    is_inter_anchor,
                    is_micro_anchor_pull: !is_inter_anchor
                        && self.cfg.role == NodeRoleKind::HilltopAnchor,
                    is_sparse_fallback: false,
                    dst_uid: hdr.src_node,
                    phy: self.cfg.base_phy,
                    neg_push_eids: eids,
                    neg_push_count: take as u8,
                    neg_push_pos: 0,
                    ..PendingBurst::EMPTY
                };
                self.pump_burst_frame(now_ms, out);
            }
            if miss_cnt == 0 && need_cnt == 0 && !self.neg.is_empty() {
                let full_fp = self.neg.fingerprint_range(0, u32::MAX, &self.crypto);
                let mut k = 0;
                while k < MAX_NEIGHBORS {
                    if self.neighbors[k].occupied && self.neighbors[k].uid == hdr.src_node {
                        self.neighbors[k].peer_neg_fp = full_fp;
                        break;
                    }
                    k += 1;
                }
            }
            if miss_cnt > 0 && depth < 2 {
                self.send_neg_sync_frame(
                    now_ms,
                    lo_ts,
                    sub_hi,
                    &[0xFF; 16],
                    depth.saturating_add(1),
                    hdr.src_node,
                    is_inter_anchor,
                    is_ferry,
                    true,
                    out,
                );
            }
        } else {
            let mut ranges = [NegRangeFp::ZERO; 8];
            let Ok((wire_lo_ts, wire_lo_p, r_cnt)) =
                decode_neg_mode1_with_skip(neg_body, &mut ranges)
            else {
                return;
            };
            let mut cur_ts = wire_lo_ts;
            let mut cur_p = wire_lo_p;
            let mut mismatches = [(0u32, 0u32, [0u8; 16]); 8];
            let mut m_cnt = 0usize;
            let mut r = 0;
            let neg_empty = self.neg.is_empty();
            while r < r_cnt {
                let fp = if neg_empty {
                    [0u8; 16]
                } else {
                    self.neg.fingerprint_range_bound(
                        cur_ts,
                        cur_p,
                        ranges[r].upper_ts_delta_ms,
                        ranges[r].id_prefix,
                        &self.crypto,
                    )
                };
                if fp != ranges[r].fingerprint && m_cnt < 8 {
                    let sub_hi = ranges[r].upper_ts_delta_ms.max(cur_ts.saturating_add(1));
                    mismatches[m_cnt] = (cur_ts, sub_hi, ranges[r].fingerprint);
                    m_cnt += 1;
                }
                cur_ts = ranges[r].upper_ts_delta_ms;
                cur_p = ranges[r].id_prefix;
                r += 1;
            }
            if m_cnt > 0 && depth < 3 {
                let mut m = 0;
                while m < m_cnt && m < 2 {
                    self.send_neg_sync_frame(
                        now_ms,
                        mismatches[m].0,
                        mismatches[m].1,
                        &mismatches[m].2,
                        depth.saturating_add(1),
                        hdr.src_node,
                        is_inter_anchor,
                        is_ferry,
                        true,
                        out,
                    );
                    m += 1;
                }
            }
        }
    }

    fn on_rx_direct_p2p(
        &mut self,
        now_ms: u64,
        snr_db_x4: i16,
        hdr: &FrameHeader,
        body: &[u8],
        out: &mut dyn OutputSink,
    ) {
        if body.is_empty() {
            return;
        }
        self.record_neighbor(hdr.src_node, false, snr_db_x4, now_ms);
        match body[0] {
            DIRECT_P2P_SUBTYPE_DATA if body.len() >= 14 => {
                if hdr.dst_node != self.cfg.node_uid && hdr.dst_node != u32::MAX {
                    return;
                }
                let event_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                self.emit_app_deliver_once(event_id, out);
                self.send_link_ack(now_ms, hdr.src_node, event_id, 0, true, out);
            }
            DIRECT_P2P_SUBTYPE_LINK_ACK if body.len() >= 9 => {
                let is_target = hdr.dst_node == self.cfg.node_uid;
                let event_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                let head_seq = u32::from_le_bytes([body[5], body[6], body[7], body[8]]);
                if is_target {
                    self.mark_uplink_acked(event_id);
                    if now_ms >= self.rx_listen_until_ms {
                        let _ = self.sleep_locks.release(SleepLockKind::RadioRxWindow);
                        self.maybe_enter_sleep(now_ms, out);
                    }
                    if let Some(a_idx) = self.find_anchor_idx_by_uid(hdr.src_node) {
                        let cid = self.tracked_anchors[a_idx].cell_id;
                        self.reward_uplink_ewma(cid);
                        if head_seq > 0 {
                            if head_seq > self.tracked_anchors[a_idx].last_known_head_seq {
                                self.tracked_anchors[a_idx].last_known_head_seq = head_seq;
                            }
                            if head_seq == self.tracked_anchors[a_idx].leaf_cursor.saturating_add(1)
                            {
                                self.tracked_anchors[a_idx].leaf_cursor = head_seq;
                            }
                        }
                    }
                }
                if head_seq > 0 && self.cfg.role == NodeRoleKind::MicroAnchor {
                    if let Some(up_cid) = self.micro_upstream_cell_id {
                        if let Some(a_idx) = self.find_anchor_idx(up_cid) {
                            if self.tracked_anchors[a_idx].peer_uid == hdr.src_node
                                || self.tracked_anchors[a_idx].cell_id == hdr.src_node
                            {
                                if head_seq > self.tracked_anchors[a_idx].last_known_head_seq {
                                    self.tracked_anchors[a_idx].last_known_head_seq = head_seq;
                                }
                                let known = self.tracked_anchors[a_idx].leaf_cursor;
                                if head_seq > known
                                    && now_ms.saturating_sub(self.last_ma_sync_sched_ms) >= 3_000
                                {
                                    self.last_ma_sync_sched_ms = now_ms;
                                    let delay = 1_200 + ((self.cfg.node_idx as u64 * 173) % 2_500);
                                    let _ = out.push(NodeOutput::SetTimer {
                                        at_ms: now_ms.saturating_add(delay),
                                        timer_id: TimerId::MicroAnchorUpstreamSync,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn send_link_ack(
        &mut self,
        now_ms: u64,
        dst_uid: u32,
        event_id: u32,
        head_seq: u32,
        is_direct_p2p: bool,
        out: &mut dyn OutputSink,
    ) {
        // 21 B FrameHeader + 9 B body = 30 B LinkAck
        let mut body = [0u8; 9];
        body[0] = DIRECT_P2P_SUBTYPE_LINK_ACK;
        body[1..5].copy_from_slice(&event_id.to_le_bytes());
        body[5..9].copy_from_slice(&head_seq.to_le_bytes());
        let hdr = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: 1,
            src_node: self.cfg.node_uid,
            dst_node: dst_uid,
            epoch: self.active_epoch,
            flags_suite: if is_direct_p2p { 0x01 } else { 0x00 },
            scope_id: None,
        };
        let mut frame = [0u8; MAX_INNER_MTU];
        if let Ok(len) = encode_frame(HeaderProfile::Baseline, &hdr, &body, &mut frame) {
            let _ = self.try_transmit_frame(
                now_ms,
                PhyLeaseToken::base(self.cfg.base_phy),
                false,
                false,
                TxTrafficClass::ControlSync,
                Some(dst_uid),
                &frame[..len],
                out,
            );
        }
    }
    /// Direct `AppTx` entry point (equivalent to `NodeAgent::step(NodeInput::AppTx { .. })`).
    #[allow(clippy::too_many_arguments)]
    pub fn step_app_tx(
        &mut self,
        now_ms: u64,
        event_id: u32,
        priority: Priority,
        dst: Option<u32>,
        payload: &[u8],
        out: &mut dyn OutputSink,
    ) {
        self.advance_time(now_ms);
        self.handle_app_tx(now_ms, event_id, priority, dst, payload, 0, out);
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
        self.advance_time(now_ms);
        self.handle_radio_rx(now_ms, freq_hz, phy, rssi_dbm, snr_db_x4, bytes, out);
    }
}

impl<const W: usize, H: CryptoHash> NodeAgent for AnchorBeaconedAgent<W, H> {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        match input {
            NodeInput::Timer { now_ms, timer_id } => {
                self.advance_time(now_ms);
                self.handle_timer(now_ms, timer_id, out);
            }
            NodeInput::AppTx {
                now_ms,
                event_id,
                priority,
                dst,
                payload,
            } => {
                self.step_app_tx(now_ms, event_id, priority, dst, payload, out);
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
            NodeInput::TxDone { now_ms } => {
                self.advance_time(now_ms);
                self.tx_in_flight = false;
                self.tx_busy_until_ms = now_ms;
                let _ = self.sleep_locks.release(SleepLockKind::RadioTxActive);
                if let Some((leased_phy, lease_until)) = self.pending_rx_phy_lease.take() {
                    if lease_until > now_ms {
                        self.open_rx_listen(
                            now_ms,
                            self.cfg.working_freq_hz,
                            leased_phy,
                            lease_until,
                            false,
                            out,
                        );
                    } else {
                        self.maybe_enter_sleep(now_ms, out);
                    }
                } else {
                    self.maybe_enter_sleep(now_ms, out);
                }
                self.pump_queues(now_ms, out);
            }
        }
    }

    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.last_telemetry
    }

    fn telemetry_stats(&self) -> AgentStats {
        self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeterministicTestHash;
    use crate::regulatory::TxLegalError;

    fn make_agent(
        uid: u32,
        idx: u16,
        role: NodeRoleKind,
        region: SimRegime,
    ) -> AnchorBeaconedAgent<16, DeterministicTestHash> {
        let cfg = match region {
            SimRegime::Eu868 => AnchorAgentConfig::default_eu868(uid, idx, role),
            _ => AnchorAgentConfig::default_us915(uid, idx, role),
        };
        AnchorBeaconedAgent::new(cfg, DeterministicTestHash)
    }

    #[test]
    fn fail_closed_unknown_region_out_of_band_and_long_fast() {
        let mut out = AgentOutputBuf::<16>::new();

        // 1. Unknown region -> 0 RadioTx
        let mut cfg_unk = AnchorAgentConfig::default_us915(10, 1, NodeRoleKind::BatteryLeaf);
        cfg_unk.region = SimRegime::Unknown;
        let mut a_unk = AnchorBeaconedAgent::<8, _>::new(cfg_unk, DeterministicTestHash);
        a_unk.step(
            NodeInput::AppTx {
                now_ms: 100,
                event_id: 1,
                priority: Priority::P0Sos,
                dst: None,
                payload: b"sos",
            },
            &mut out,
        );
        assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
        assert!(a_unk.telemetry_stats().legal_tx_blocked > 0);

        // 2. Out-of-band frequency -> 0 RadioTx
        out.clear();
        let mut cfg_oob = AnchorAgentConfig::default_us915(11, 2, NodeRoleKind::BatteryLeaf);
        cfg_oob.working_freq_hz = 433_920_000;
        let mut a_oob = AnchorBeaconedAgent::<8, _>::new(cfg_oob, DeterministicTestHash);
        a_oob.step(
            NodeInput::AppTx {
                now_ms: 100,
                event_id: 2,
                priority: Priority::P1Standard,
                dst: None,
                payload: b"msg",
            },
            &mut out,
        );
        assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));

        // 3. US915 1-ch LongFast -> 0 RadioTx
        out.clear();
        let mut cfg_lf = AnchorAgentConfig::default_us915(12, 3, NodeRoleKind::BatteryLeaf);
        cfg_lf.base_phy = PhyModulation::LONG_FAST;
        let mut a_lf = AnchorBeaconedAgent::<8, _>::new(cfg_lf, DeterministicTestHash);
        a_lf.step(
            NodeInput::AppTx {
                now_ms: 100,
                event_id: 3,
                priority: Priority::P1Standard,
                dst: None,
                payload: b"longfast",
            },
            &mut out,
        );
        assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    }

    #[test]
    fn radio_tx_enforces_237b_mtu_and_valid_us915_fhss_freq() {
        let mut agent = make_agent(100, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
        let mut out = AgentOutputBuf::<16>::new();
        let big = [0x5Au8; 237];
        agent.step(
            NodeInput::AppTx {
                now_ms: 500,
                event_id: 1,
                priority: Priority::P0Sos,
                dst: None,
                payload: &big,
            },
            &mut out,
        );
        let txs: [Option<(u32, usize)>; 16] = {
            let mut arr = [None; 16];
            for (idx, o) in out.iter().enumerate() {
                if let NodeOutput::RadioTx { freq_hz, len, .. } = o {
                    arr[idx] = Some((*freq_hz, *len));
                }
            }
            arr
        };
        let mut count = 0usize;
        for item in txs.into_iter().flatten() {
            count += 1;
            let (freq_hz, len) = item;
            assert!(len > 0 && len <= MAX_INNER_MTU);
            assert!(subband_or_ch_for_freq(SimRegime::Us915, 250, 25, freq_hz).is_some());
        }
        assert_eq!(count, 1);
    }

    #[test]
    fn ulp_silent_skip_and_sibling_overhearing_suppression() {
        let mut anchor = make_agent(0xA000, 0, NodeRoleKind::HilltopAnchor, SimRegime::Us915);
        let mut leaf = make_agent(0x1001, 1, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
        let mut out_a = AgentOutputBuf::<16>::new();
        let mut out_l = AgentOutputBuf::<16>::new();

        // Anchor ingests 1 event and emits beacon 1
        anchor.step(
            NodeInput::AppTx {
                now_ms: 100,
                event_id: 1,
                priority: Priority::P1Standard,
                dst: None,
                payload: b"hello",
            },
            &mut out_a,
        );
        anchor.step(NodeInput::TxDone { now_ms: 200 }, &mut out_a);
        out_a.clear();
        anchor.step(
            NodeInput::Timer {
                now_ms: 1_000,
                timer_id: TimerId::BeaconTick,
            },
            &mut out_a,
        );
        let mut bcn1 = None;
        for o in out_a.iter() {
            if let NodeOutput::RadioTx { bytes, len, .. } = o {
                bcn1 = Some((*bytes, *len));
            }
        }
        let (b1_bytes, b1_len) = bcn1.expect("anchor must emit beacon");

        // Leaf hears beacon 1 -> wakes main core, schedules LeafCursorSync
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 1_040,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -80,
                snr_db_x4: 40,
                bytes: &b1_bytes[..b1_len],
            },
            &mut out_l,
        );
        assert_eq!(leaf.telemetry_stats().ulp_main_wakes, 1);
        let mut sync_timer = None;
        for o in out_l.iter() {
            if let NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::LeafCursorSync { peer_idx, attempt },
            } = o
            {
                sync_timer = Some((*at_ms, *peer_idx, *attempt));
            }
        }
        let (sync_at, peer_idx, attempt) = sync_timer.expect("leaf must schedule LeafCursorSync");

        // Anchor emits PostBeaconBroadcast before LeafCursorSync fires
        anchor.step(NodeInput::TxDone { now_ms: 1_040 }, &mut out_a);
        out_a.clear();
        anchor.step(
            NodeInput::Timer {
                now_ms: 1_120,
                timer_id: TimerId::PostBeaconBroadcast,
            },
            &mut out_a,
        );
        let mut bundle = None;
        for o in out_a.iter() {
            if let NodeOutput::RadioTx { bytes, len, .. } = o {
                bundle = Some((*bytes, *len));
            }
        }
        let (bnd_bytes, bnd_len) = bundle.expect("anchor must broadcast bundle");

        // Sibling DataBundle snooped -> delivers event 1 and advances cursor
        out_l.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 1_200,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -80,
                snr_db_x4: 40,
                bytes: &bnd_bytes[..bnd_len],
            },
            &mut out_l,
        );
        assert!(leaf.is_event_delivered(1));
        assert!(leaf.leaf_cursor(anchor.cell_id()) >= 1);

        // LeafCursorSync fires -> suppressed (0 RadioTx)!
        out_l.clear();
        leaf.step(
            NodeInput::Timer {
                now_ms: sync_at,
                timer_id: TimerId::LeafCursorSync { peer_idx, attempt },
            },
            &mut out_l,
        );
        assert!(!out_l
            .iter()
            .any(|o| matches!(o, NodeOutput::RadioTx { .. })));

        // Next beacon with unchanged fingerprint -> ULP silent skip (0 wakes, 0 RadioTx)
        anchor.step(NodeInput::TxDone { now_ms: 1_300 }, &mut out_a);
        out_a.clear();
        anchor.step(
            NodeInput::Timer {
                now_ms: 56_000,
                timer_id: TimerId::BeaconTick,
            },
            &mut out_a,
        );
        let mut bcn2 = None;
        for o in out_a.iter() {
            if let NodeOutput::RadioTx { bytes, len, .. } = o {
                bcn2 = Some((*bytes, *len));
            }
        }
        let (b2_bytes, b2_len) = bcn2.expect("beacon 2");
        out_l.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 56_040,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -80,
                snr_db_x4: 40,
                bytes: &b2_bytes[..b2_len],
            },
            &mut out_l,
        );
        assert_eq!(leaf.telemetry_stats().ulp_silent_skips, 1);
        assert!(!out_l
            .iter()
            .any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    }

    #[test]
    fn alligator_failover_and_one_way_rx_progress() {
        let mut leaf = make_agent(0x1002, 2, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
        let mut out = AgentOutputBuf::<16>::new();

        // Hear beacon from anchor cell 1 and anchor cell 2
        let b1 = BeaconFrame {
            ver_flags: 0x10 | FLAG_BEACON_POST_BCAST,
            cell_id: 1,
            beacon_seq: 1,
            epoch: 1,
            util_pct: 5,
            active_cnt: 2,
            cell_state_fp: 0x1111,
            mac_trunc: 0,
            ext_mailbox_bloom: None,
        };
        let mut bbuf = [0u8; BEACON_EXT_LEN];
        let blen = b1.encode(&mut bbuf);
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 1_000,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -70,
                snr_db_x4: 40,
                bytes: &bbuf[..blen],
            },
            &mut out,
        );
        assert_eq!(leaf.best_anchor_id(), Some(1));

        let b2 = BeaconFrame {
            cell_id: 2,
            cell_state_fp: 0x2222,
            ..b1
        };
        let blen2 = b2.encode(&mut bbuf);
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 1_500,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -85,
                snr_db_x4: 10,
                bytes: &bbuf[..blen2],
            },
            &mut out,
        );
        assert_eq!(leaf.best_anchor_id(), Some(1)); // hysteresis keeps cell 1

        // Repeated CursorSyncTimeout on cell 1 drops EWMA < 350 -> alligator cooldown + failover to cell 2!
        for att in 0..=2u8 {
            if let Some(a_idx) = leaf.find_anchor_idx(1) {
                leaf.tracked_anchors[a_idx].pending_cursor_req_sent_ms =
                    Some(2_000 + att as u64 * 100);
            }
            leaf.step(
                NodeInput::Timer {
                    now_ms: 3_000 + att as u64 * 1_000,
                    timer_id: TimerId::CursorSyncTimeout {
                        peer_idx: 1,
                        attempt: att,
                    },
                },
                &mut out,
            );
        }
        assert!(leaf.uplink_ewma_permille(1) < 350);
        assert!(leaf.alligator_cooldown_until_ms(1) > 5_000);
        assert_eq!(leaf.best_anchor_id(), Some(2));

        // Even with cell 1 in cooldown (one-way RX-only), beacon from cell 1 still opens RxListen and delivers passive broadcast
        out.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 6_000,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -70,
                snr_db_x4: 40,
                bytes: &bbuf[..blen],
            },
            &mut out,
        );
        assert!(matches!(leaf.radio_mode(), RadioMode::RxListen { .. }));
    }

    #[test]
    fn crystal_drift_and_cold_boot_amnesia_recovery() {
        let mut leaf = make_agent(0x1003, 3, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
        let mut out = AgentOutputBuf::<16>::new();

        // Lock onto anchor 1
        let b1 = BeaconFrame {
            ver_flags: 0x10,
            cell_id: 1,
            beacon_seq: 1,
            epoch: 1,
            util_pct: 5,
            active_cnt: 0,
            cell_state_fp: 0xABCD,
            mac_trunc: 0,
            ext_mailbox_bloom: None,
        };
        let mut bbuf = [0u8; BEACON_EXT_LEN];
        let blen = b1.encode(&mut bbuf);
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 1_000,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -80,
                snr_db_x4: 30,
                bytes: &bbuf[..blen],
            },
            &mut out,
        );
        assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);

        // Long sleep interval causes drift overflow -> UnkeyedDiscovery scan
        out.clear();
        assert!(leaf.advance_crystal_drift_ms(2_000_000, 1_999, &mut out));
        assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
        assert!(leaf.telemetry_stats().drift_sync_losses >= 1);

        // Cold boot bumps reboot_epoch, clears warm lease, sets rtc_valid=false, forces UnkeyedDiscovery
        let prev_epoch = leaf.reboot_epoch();
        out.clear();
        leaf.cold_boot(2_005_000, &mut out);
        assert_eq!(leaf.reboot_epoch(), prev_epoch + 1);
        assert!(!leaf.rtc_valid());
        assert!(!leaf.warm_working_valid());
        assert_eq!(leaf.phase(), RendezvousPhase::UnkeyedDiscovery);
        assert_eq!(leaf.power_state(), PowerState::Active);
        assert!(matches!(leaf.radio_mode(), RadioMode::RxListen { .. }));
    }

    #[test]
    fn micro_anchor_zero_beacons_no_chaining_and_eu868_discovery_timeshare() {
        let mut ma = make_agent(0x2001, 10, NodeRoleKind::MicroAnchor, SimRegime::Eu868);
        let mut ma2 = make_agent(0x2002, 11, NodeRoleKind::MicroAnchor, SimRegime::Eu868);
        let mut out = AgentOutputBuf::<16>::new();

        // MicroAnchor emits 0 BeaconFrames even if BeaconTick fires
        ma.step(
            NodeInput::Timer {
                now_ms: 1_000,
                timer_id: TimerId::BeaconTick,
            },
            &mut out,
        );
        assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));

        // EU868 DiscoveryBeaconTick switches RxListen to 868_100_000 (EuDefFast) temporarily
        ma.step(
            NodeInput::Timer {
                now_ms: 2_000,
                timer_id: TimerId::DiscoveryBeaconTick,
            },
            &mut out,
        );
        assert!(matches!(
            ma.radio_mode(),
            RadioMode::RxListen {
                freq_hz: 868_100_000,
                phy: PhyModulation::EU_DEF_FAST,
                ..
            }
        ));

        // MicroAnchor -> MicroAnchor JoinReq is rejected (0 JoinAck)
        let mut out2 = AgentOutputBuf::<16>::new();
        ma2.send_join_req(2_050, 0, &mut out2);
        let mut req_frame = None;
        for o in out2.iter() {
            if let NodeOutput::RadioTx { bytes, len, .. } = o {
                req_frame = Some((*bytes, *len));
            }
        }
        let (rf, rlen) = req_frame.expect("join req");
        out.clear();
        ma.step(
            NodeInput::RadioRx {
                now_ms: 2_100,
                freq_hz: 868_100_000,
                phy: PhyModulation::EU_DEF_FAST,
                rssi_dbm: -70,
                snr_db_x4: 40,
                bytes: &rf[..rlen],
            },
            &mut out,
        );
        assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));

        // End of EU868 discovery window returns RxListen to 869_525_000
        ma.step(
            NodeInput::Timer {
                now_ms: 3_500,
                timer_id: TimerId::Custom {
                    tag: TIMER_TAG_END_DISC_WINDOW,
                    arg: 0,
                },
            },
            &mut out,
        );
        assert!(matches!(
            ma.radio_mode(),
            RadioMode::RxListen {
                freq_hz: 869_525_000,
                ..
            }
        ));
        let _ = TxLegalError::UnknownRegion;
    }

    #[test]
    fn direct_p2p_and_1attempt_fallback() {
        let mut a = make_agent(0x3001, 4, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
        let mut b = make_agent(0x3002, 5, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
        let mut out_a = AgentOutputBuf::<16>::new();
        let mut out_b = AgentOutputBuf::<16>::new();

        // A learns B has high SNR (+15 dB = 60 x4) via a dummy frame
        a.record_neighbor(0x3002, false, 60, 1_000);
        a.step(
            NodeInput::AppTx {
                now_ms: 2_000,
                event_id: 77,
                priority: Priority::P1Standard,
                dst: Some(0x3002),
                payload: b"p2p-ping",
            },
            &mut out_a,
        );
        let mut tx = None;
        for o in out_a.iter() {
            if let NodeOutput::RadioTx { bytes, len, .. } = o {
                tx = Some((*bytes, *len));
            }
        }
        let (bytes, len) = tx.expect("DirectP2p TX");
        let (hdr, body) = decode_frame(HeaderProfile::Baseline, &bytes[..len]).unwrap();
        assert_eq!(hdr.msg_type, MsgType::DirectP2p as u8);
        assert_eq!(body[0], DIRECT_P2P_SUBTYPE_DATA);

        // B receives DirectP2p -> emits AppDeliver + 30 B LinkAck
        b.step(
            NodeInput::RadioRx {
                now_ms: 2_040,
                freq_hz: 906_875_000,
                phy: PhyModulation::SHORT_FAST,
                rssi_dbm: -70,
                snr_db_x4: 60,
                bytes: &bytes[..len],
            },
            &mut out_b,
        );
        assert!(b.is_event_delivered(77));
        let mut ack_len = 0usize;
        for o in out_b.iter() {
            if let NodeOutput::RadioTx { len, .. } = o {
                ack_len = *len;
            }
        }
        assert_eq!(ack_len, 30);

        // If ACK is missed and P2pFallbackCheck fires, A falls back once to anchor upload
        a.step(NodeInput::TxDone { now_ms: 2_040 }, &mut out_a);
        out_a.clear();
        a.step(
            NodeInput::Timer {
                now_ms: 2_600,
                timer_id: TimerId::P2pFallbackCheck { event_id: 77 },
            },
            &mut out_a,
        );
        assert!(out_a
            .iter()
            .any(|o| matches!(o, NodeOutput::RadioTx { .. })));
    }

    #[test]
    fn dtn_p2_suppression_deferral_and_drain() {
        let mut leaf = make_agent(0x4001, 6, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
        let mut out = AgentOutputBuf::<16>::new();

        // High channel utilization (>= 40%) defers P2Backfill without dropping
        leaf.set_observed_util_pct(45);
        leaf.step(
            NodeInput::AppTx {
                now_ms: 1_000,
                event_id: 101,
                priority: Priority::P2Backfill,
                dst: None,
                payload: b"telemetry-p2",
            },
            &mut out,
        );
        assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
        assert!(out.iter().any(|o| matches!(
            o,
            NodeOutput::SetTimer {
                timer_id: TimerId::DtnDrain,
                ..
            }
        )));

        // P0 SOS still admitted even under high util
        out.clear();
        leaf.step(
            NodeInput::AppTx {
                now_ms: 1_100,
                event_id: 102,
                priority: Priority::P0Sos,
                dst: None,
                payload: b"sos",
            },
            &mut out,
        );
        assert!(out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
        leaf.step(NodeInput::TxDone { now_ms: 1_200 }, &mut out);

        // Once util recovers (< 37%), DtnDrain transmits deferred P2 item
        out.clear();
        leaf.set_observed_util_pct(10);
        leaf.step(
            NodeInput::Timer {
                now_ms: 3_000,
                timer_id: TimerId::DtnDrain,
            },
            &mut out,
        );
        assert!(out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
        assert!(leaf.is_event_delivered(101));
    }

    #[test]
    fn eu868_discovery_join_and_adaptive_phy_lease() {
        let mut cfg_ma = AnchorAgentConfig::default_eu868(0x5001, 12, NodeRoleKind::MicroAnchor);
        cfg_ma.enable_adaptive_phy = true;
        cfg_ma.enable_fsk_local = true;
        let mut ma = AnchorBeaconedAgent::<16, _>::new(cfg_ma, DeterministicTestHash);
        // MicroAnchor learns upstream HilltopAnchor (cell_id = 1) via beacon
        let mut hilltop_bcn = [0u8; BEACON_EXT_LEN];
        let hb_len = BeaconFrame {
            ver_flags: 0x10,
            cell_id: 1,
            beacon_seq: 1,
            epoch: 1,
            util_pct: 5,
            active_cnt: 2,
            cell_state_fp: 0x9999,
            mac_trunc: 0,
            ext_mailbox_bloom: None,
        }
        .encode(&mut hilltop_bcn);
        let mut out_ma = AgentOutputBuf::<16>::new();
        ma.step(
            NodeInput::RadioRx {
                now_ms: 500,
                freq_hz: 869_525_000,
                phy: PhyModulation::EU_DEF_FAST,
                rssi_dbm: -75,
                snr_db_x4: 32,
                bytes: &hilltop_bcn[..hb_len],
            },
            &mut out_ma,
        );
        out_ma.clear();
        ma.record_item_in_mmr(3001, 0xA000, 500, Priority::P1Standard, false);
        ma.record_item_in_mmr(3002, 0xA000, 600, Priority::P1Standard, false);

        let mut cfg_leaf = AnchorAgentConfig::default_eu868(0x5002, 13, NodeRoleKind::BatteryLeaf);
        cfg_leaf.enable_adaptive_phy = true;
        cfg_leaf.enable_fsk_local = true;
        let mut leaf = AnchorBeaconedAgent::<16, _>::new(cfg_leaf, DeterministicTestHash);

        let mut out_l = AgentOutputBuf::<16>::new();

        // MicroAnchor opens EU868 868.1 MHz discovery window
        ma.step(
            NodeInput::Timer {
                now_ms: 1_000,
                timer_id: TimerId::DiscoveryBeaconTick,
            },
            &mut out_ma,
        );

        // Leaf enters DiscoveryScan -> sends JoinReq on 868.1 MHz
        leaf.step(
            NodeInput::Timer {
                now_ms: 1_050,
                timer_id: TimerId::DiscoveryScan,
            },
            &mut out_l,
        );
        let mut join_req = None;
        for o in out_l.iter() {
            if let NodeOutput::RadioTx {
                freq_hz,
                phy,
                bytes,
                len,
            } = o
            {
                assert_eq!(*freq_hz, 868_100_000);
                assert_eq!(*phy, PhyModulation::EU_DEF_FAST);
                join_req = Some((*bytes, *len));
            }
        }
        let (jreq_b, jreq_l) = join_req.expect("JoinReq emitted");
        leaf.step(NodeInput::TxDone { now_ms: 1_120 }, &mut out_l);

        // MicroAnchor receives JoinReq -> emits JoinAck on 868.1 MHz
        out_ma.clear();
        ma.step(
            NodeInput::RadioRx {
                now_ms: 1_120,
                freq_hz: 868_100_000,
                phy: PhyModulation::EU_DEF_FAST,
                rssi_dbm: -70,
                snr_db_x4: 52, // +13 dB -> selects Fsk50k
                bytes: &jreq_b[..jreq_l],
            },
            &mut out_ma,
        );
        let mut join_ack = None;
        for o in out_ma.iter() {
            if let NodeOutput::RadioTx {
                freq_hz,
                phy,
                bytes,
                len,
            } = o
            {
                assert_eq!(*freq_hz, 868_100_000);
                assert_eq!(*phy, PhyModulation::EU_DEF_FAST);
                join_ack = Some((*bytes, *len));
            }
        }
        let (jack_b, jack_l) = join_ack.expect("JoinAck emitted");
        ma.step(NodeInput::TxDone { now_ms: 1_180 }, &mut out_ma);

        // Leaf receives JoinAck -> switches to LocalWorkingSlot, picks MicroAnchor
        out_l.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 1_180,
                freq_hz: 868_100_000,
                phy: PhyModulation::EU_DEF_FAST,
                rssi_dbm: -70,
                snr_db_x4: 52, // +13 dB -> adaptive PHY selects FSK_50K for data burst
                bytes: &jack_b[..jack_l],
            },
            &mut out_l,
        );
        assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
        assert_eq!(leaf.best_micro_anchor_id(), Some(ma.cell_id()));

        // Leaf sends MicroAnchorPull SyncCursorReq with FSK_50K hint; TxDone arms RxListen(FSK_50K)!
        out_l.clear();
        leaf.step(
            NodeInput::Timer {
                now_ms: 1_300,
                timer_id: TimerId::MicroAnchorPull {
                    peer_idx: ma.cell_id() as u16,
                    attempt: 0,
                    periodic: false,
                },
            },
            &mut out_l,
        );
        let mut req_tx = None;
        for o in out_l.iter() {
            if let NodeOutput::RadioTx {
                freq_hz,
                phy,
                bytes,
                len,
            } = o
            {
                assert_eq!(*freq_hz, 869_525_000);
                assert_eq!(*phy, PhyModulation::EU_DEF_FAST); // control stays on base_phy
                req_tx = Some((*bytes, *len));
            }
        }
        let (req_b, req_l) = req_tx.expect("SyncCursorReq emitted");
        out_l.clear();
        leaf.step(NodeInput::TxDone { now_ms: 1_380 }, &mut out_l);
        assert!(matches!(
            leaf.radio_mode(),
            RadioMode::RxListen {
                freq_hz: 869_525_000,
                phy: PhyModulation::FSK_50K,
                ..
            }
        ));

        // MicroAnchor receives SyncCursorReq -> replies with DataBundle on FSK_50K
        ma.step(
            NodeInput::Timer {
                now_ms: 2_300,
                timer_id: TimerId::Custom {
                    tag: TIMER_TAG_END_DISC_WINDOW,
                    arg: 0,
                },
            },
            &mut out_ma,
        );
        out_ma.clear();
        ma.step(
            NodeInput::RadioRx {
                now_ms: 2_350,
                freq_hz: 869_525_000,
                phy: PhyModulation::EU_DEF_FAST,
                rssi_dbm: -70,
                snr_db_x4: 52,
                bytes: &req_b[..req_l],
            },
            &mut out_ma,
        );
        let mut bundle_tx = None;
        for o in out_ma.iter() {
            if let NodeOutput::RadioTx {
                phy, bytes, len, ..
            } = o
            {
                assert_eq!(*phy, PhyModulation::FSK_50K);
                bundle_tx = Some((*bytes, *len));
            }
        }
        let (bnd_b, bnd_l) = bundle_tx.expect("FSK DataBundle emitted");

        // Leaf receives FSK DataBundle -> delivers event IDs (> 1350) cleanly!
        out_l.clear();
        leaf.step(
            NodeInput::RadioRx {
                now_ms: 2_380,
                freq_hz: 869_525_000,
                phy: PhyModulation::FSK_50K,
                rssi_dbm: -70,
                snr_db_x4: 52,
                bytes: &bnd_b[..bnd_l],
            },
            &mut out_l,
        );
        assert!(leaf.is_event_delivered(3001));
        assert!(leaf.is_event_delivered(3002));
        assert!(leaf.leaf_cursor(ma.cell_id()) >= 2);
    }

    #[test]
    fn bounded_uplink_retries_never_exceed_limit() {
        let mut leaf = make_agent(0x6001, 14, NodeRoleKind::BatteryLeaf, SimRegime::Us915);
        let mut out = AgentOutputBuf::<16>::new();

        leaf.step(
            NodeInput::AppTx {
                now_ms: 100,
                event_id: 55,
                priority: Priority::P1Standard,
                dst: None,
                payload: b"retry-test",
            },
            &mut out,
        );
        leaf.step(NodeInput::TxDone { now_ms: 160 }, &mut out);

        let mut retries_scheduled = 0u8;
        let mut next_attempt = 0u8;
        let mut t = 400u64;
        for _ in 0..6 {
            out.clear();
            leaf.step(
                NodeInput::Timer {
                    now_ms: t,
                    timer_id: TimerId::UplinkAckCheck {
                        event_id: 55,
                        attempt: next_attempt,
                    },
                },
                &mut out,
            );
            let mut scheduled = false;
            for o in out.iter() {
                if let NodeOutput::SetTimer {
                    at_ms,
                    timer_id: TimerId::AppOriginRetry { attempt, .. },
                } = o
                {
                    retries_scheduled += 1;
                    next_attempt = *attempt;
                    t = *at_ms;
                    scheduled = true;
                }
            }
            if !scheduled {
                break;
            }
            out.clear();
            leaf.step(
                NodeInput::Timer {
                    now_ms: t,
                    timer_id: TimerId::AppOriginRetry {
                        event_id: 55,
                        attempt: next_attempt,
                    },
                },
                &mut out,
            );
            leaf.step(NodeInput::TxDone { now_ms: t + 60 }, &mut out);
            t += 350;
        }
        assert_eq!(retries_scheduled, leaf.config().uplink_retry_limit);
        assert!(leaf.pending_retry_count() <= leaf.config().uplink_retry_limit);
    }

    #[test]
    fn eu868_discovery_negative_power_and_high_gain_fail_closed_no_panic() {
        let mut cfg_neg = AnchorAgentConfig::default_eu868(0x6101, 15, NodeRoleKind::BatteryLeaf);
        cfg_neg.tx_power_cb = -100;
        let mut leaf_neg = AnchorBeaconedAgent::<8, _>::new(cfg_neg, DeterministicTestHash);
        let mut out = AgentOutputBuf::<16>::new();
        leaf_neg.step(
            NodeInput::Timer {
                now_ms: 1_000,
                timer_id: TimerId::DiscoveryScan,
            },
            &mut out,
        );
        assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
        assert!(leaf_neg.telemetry_stats().legal_tx_blocked >= 1);

        let mut cfg_gain = AnchorAgentConfig::default_eu868(0x6102, 16, NodeRoleKind::BatteryLeaf);
        cfg_gain.tx_power_cb = 1_400;
        cfg_gain.antenna_gain_cb = 2_000;
        let mut leaf_gain = AnchorBeaconedAgent::<8, _>::new(cfg_gain, DeterministicTestHash);
        out.clear();
        leaf_gain.step(
            NodeInput::Timer {
                now_ms: 1_000,
                timer_id: TimerId::DiscoveryScan,
            },
            &mut out,
        );
        assert!(!out.iter().any(|o| matches!(o, NodeOutput::RadioTx { .. })));
        assert!(leaf_gain.telemetry_stats().legal_tx_blocked >= 1);
    }
}
