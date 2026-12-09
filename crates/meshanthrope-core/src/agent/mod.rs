//! Pure `#![no_std]` Byte-Only `NodeAgent` Protocol Seam & `AnchorBeaconedAgent`.
//!
//! Zero `std`, zero `alloc`, zero `unsafe`, zero floating-point (`f32`/`f64`).
//! Every RF transmission passes through `DtnPriorityQueue` / `AirtimeBucket` and
//! fail-closed `check_tx_legal` at the exact emitted physical frequency before
//! `NodeOutput::RadioTx` is pushed (`1 <= len <= MAX_INNER_MTU`).
//!
//! Spec: `docs/01`–`docs/15`
//! Formal: `formal/quint/node_agent.qnt`, `crates/meshanthrope-core/src/kani_proofs.rs`

pub mod radio_power;
pub use radio_power::{
    AlwaysOnIdleRx, AuxSleepLockKind, CadWakeToken, CompletedTx, PowerEvalContext, RadioController,
    RadioPowerState, RadioTransitionError, RxKind, RxWindow,
};

use crate::boards::BoardTarget;
use crate::codec::{
    decode_frame, encode_frame, BeaconFrame, DataBundleHeader, DataBundleReassembler, FrameHeader,
    HeaderProfile, MsgType, SyncCursorReq, BEACON_EXT_LEN, BEACON_MIN_LEN,
    BEACON_STD_LEN, MAX_INNER_MTU, NEGENTROPY_VERSION,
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
    max_mode1_ranges, max_mode2_ids, MicroAnchorProxyPolicy, MmrError, MmrLog, NegMode, NegRangeFp, NegentropyStore,
    NodeRoleKind, SyncItem, MAX_EPOCH_TS_DELTA_MS,
};
use crate::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, is_freq_in_regional_band,
    legal_fhss_channels_for_phy, phy_max_frame_bytes, select_tx_channel, subband_or_ch_for_freq, AirtimeTokenBucket,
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

const TIMER_TAG_CTRL_PUMP: u16 = 2;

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
    CadPoll {
        wake_until_ms: u64,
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
        tx_id: TxId,
    },
    /// Hardware carrier-detect / preamble wake while the radio is armed in `RadioMode::Cad`.
    CadActivity {
        now_ms: u64,
        freq_hz: u32,
        phy: PhyModulation,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum NodeOutput {
    RadioTx {
        tx_id: TxId,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TxReceipt {
    tx_id: TxId,
    toa_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxError {
    Blocked,
    OutputRejected,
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

/// Declares `AgentStats` once and derives its field table, so counters are added in one place
/// and surface automatically in simulator output (no per-field plumbing).
macro_rules! agent_stats {
    (
        counters { $( $(#[$doc:meta])* $name:ident ),+ $(,)? }
        arrays { $( $(#[$adoc:meta])* $aname:ident [$alen:expr] ),+ $(,)? }
    ) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct AgentStats {
            $( $(#[$doc])* pub $name: u64, )+
            $( $(#[$adoc])* pub $aname: [u64; $alen], )+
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
            pub fn arrays(&self) -> impl Iterator<Item = (&'static str, &[u64])> + '_ {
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
        /// Frames refused because they exceed the legal per-transmission size for the PHY.
        oversize_for_phy,
        /// App payloads refused before framing because they cannot fit one frame at the PHY MTU.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorAgentConfig {
    pub node_uid: u32,
    pub node_idx: u16,
    pub role: NodeRoleKind,
    pub board: BoardTarget,
    pub power_source: PowerSource,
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
}

impl AnchorAgentConfig {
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
            enable_cad_wake: false,
            cad_wake_window_ms: 0,
            cad_wake_cooldown_ms: 0,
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
            board: Self::default_board_for_role(role),
            power_source: Self::default_power_for_role(role),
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
            enable_cad_wake: false,
            cad_wake_window_ms: 0,
            cad_wake_cooldown_ms: 0,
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
    last_snr_db_x4: SnrQuarterDb,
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
    pending_cursor_tx: Option<TxId>,
    pending_cursor_target_seq: u32,
    sync_retry_count: u8,
}

impl TrackedAnchor {
    const EMPTY: Self = Self {
        occupied: false,
        cell_id: 0,
        peer_uid: 0,
        is_micro_anchor: false,
        last_snr_db_x4: SnrQuarterDb(i16::MIN),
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
        pending_cursor_tx: None,
        pending_cursor_target_seq: 0,
        sync_retry_count: 0,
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

#[derive(Clone, Copy)]
enum PhyLeaseToken {
    Base,
    Discovery,
    Pull {
        peer: NodeUid,
        reply_phy: PhyModulation,
    },
    Peer(rx::PeerTxLease),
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
    Beacon { broadcast_base_seq: Option<u32> },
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

#[derive(Clone, Copy)]
struct QueuedCtrlTx {
    occupied: bool,
    len: u8,
    phy_token: PhyLeaseToken,
    is_discovery: bool,
    is_p2: bool,
    purpose: TxPurpose,
    dst_uid: Option<NodeUid>,
    bytes: [u8; MAX_INNER_MTU],
}

impl QueuedCtrlTx {
    const EMPTY: Self = Self {
        occupied: false,
        len: 0,
        phy_token: PhyLeaseToken::Base,
        is_discovery: false,
        is_p2: false,
        purpose: TxPurpose::Traffic(TxTrafficClass::ControlSync),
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
        is_sparse_fallback: bool,
    },
    NegentropyPush {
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
}

#[derive(Clone, Copy)]
struct ActiveBurst {
    id: BurstId,
    dst_uid: u32,
    phy_token: PhyLeaseToken,
    is_inter_anchor: bool,
    is_micro_anchor_pull: bool,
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
        .saturating_add(250)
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
    discovery_until_ms: Option<u64>,
    ctrl_queue: [QueuedCtrlTx; 4],
    pending_burst: Option<ActiveBurst>,
    pending_coalesce: Option<(u32, u32)>,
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
            discovery_until_ms: None,
            ctrl_queue: [QueuedCtrlTx::EMPTY; 4],
            pending_burst: None,
            pending_coalesce: None,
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
            discovery_until_ms: None,
            ctrl_queue: [QueuedCtrlTx::EMPTY; 4],
            pending_burst: None,
            pending_coalesce: None,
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

pub struct AnchorBeaconedAgent<const W: usize, H: CryptoHash> {
    cfg: AnchorAgentConfig,
    crypto: H,
    cell_id: CellId,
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
    best_anchor_cell_id: Option<u32>,
    best_micro_cell_id: Option<u32>,
    micro_upstream_cell_id: Option<u32>,
    micro_policy: Option<MicroAnchorProxyPolicy>,
    neighbors: [NeighborEntry; MAX_NEIGHBORS],
    pending_uplinks: [PendingUplink; 8],
    reassemblers: [ReasmSlot; MAX_ACTIVE_REASSEMBLERS],
    bcast_hist: [u32; 4],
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
    last_telemetry: Option<TxTelemetry>,
    stats: AgentStats,
}

impl<const W: usize, H: CryptoHash> AnchorBeaconedAgent<W, H> {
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
        self.radio.ctrl_queue[0] = QueuedCtrlTx {
            occupied: true,
            len,
            ..QueuedCtrlTx::EMPTY
        };
    }

    #[cfg(kani)]
    pub(crate) fn seed_queued_beacon_for_proof(&mut self, base_seq: u32) {
        self.seed_queued_tx_for_proof(16);
        self.radio.ctrl_queue[0].purpose = TxPurpose::Beacon {
            broadcast_base_seq: Some(base_seq),
        };
    }

    #[cfg(kani)]
    pub(crate) fn has_sleep_lock(&self, kind: SleepLockKind) -> bool {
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
            best_anchor_cell_id: None,
            best_micro_cell_id: None,
            micro_upstream_cell_id: None,
            micro_policy: None,
            neighbors: [NeighborEntry::EMPTY; MAX_NEIGHBORS],
            pending_uplinks: [PendingUplink::EMPTY; 8],
            reassemblers: [const { ReasmSlot::new() }; MAX_ACTIVE_REASSEMBLERS],
            bcast_hist: [0u32; 4],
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
            last_telemetry: None,
            stats: AgentStats::new(),
        }
    }

    pub fn new(cfg: AnchorAgentConfig, crypto: H) -> Self {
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
            cfg.sim_duration_ms.max(60_000),
        );
        let init_hop_cursor = cfg.node_idx as usize;
        Self {
            cfg,
            crypto,
            cell_id: CellId(cell_id),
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
            best_anchor_cell_id: None,
            best_micro_cell_id: None,
            micro_upstream_cell_id: None,
            micro_policy: None,
            neighbors: [NeighborEntry::EMPTY; MAX_NEIGHBORS],
            pending_uplinks: [PendingUplink::EMPTY; 8],
            reassemblers: [const { ReasmSlot::new() }; MAX_ACTIVE_REASSEMBLERS],
            bcast_hist: [0u32; 4],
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
            last_telemetry: None,
            stats: AgentStats::new(),
        }
    }

    pub fn reset_with_config(&mut self, cfg: AnchorAgentConfig, crypto: H) {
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
            cfg.sim_duration_ms.max(60_000),
        );

        let init_hop_cursor = cfg.node_idx as usize;
        self.cfg = cfg;
        self.crypto = crypto;
        self.cell_id = CellId(cell_id);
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
        self.last_telemetry = None;
        self.stats = AgentStats::default();
    }

    pub fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.now_ms = now_ms;
        if self.is_always_on() {
            let until = self.cfg.sim_duration_ms.max(now_ms.saturating_add(60_000));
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
        self.best_anchor_cell_id = None;
        self.best_micro_cell_id = None;
        self.scheduled_beacon_wake_ms = 0;
        self.last_bcn_wake_ms = 0;
        self.disc_attempts = 0;
        let prev_power = self.power_state();
        self.radio = VolatileRadioState::new_sleep_with_power(prev_power);
        self.pending_uplinks = [PendingUplink::EMPTY; 8];
        self.last_telemetry = None;
        for anchor in &mut self.tracked_anchors {
            anchor.pending_cursor_tx = None;
            anchor.pending_cursor_target_seq = 0;
            anchor.sync_retry_count = 0;
            anchor.pending_batches = [(0, 0); 8];
        }
        self.dtn_queue = DtnPriorityQueue::new();
        self.deferred_items = [PendingUplink::EMPTY; 8];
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
        self.radio.ctrl.power_state()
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
    ) -> BurstId {
        let id = self.next_burst_id;
        self.next_burst_id = BurstId(id.0.wrapping_add(1));
        self.radio.pending_burst = Some(ActiveBurst {
            id,
            dst_uid,
            phy_token,
            is_inter_anchor,
            is_micro_anchor_pull,
            progress,
            chunk: None,
        });
        id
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

    pub fn sleep_locks(&self) -> SleepLockTable<8> {
        self.radio.ctrl.sleep_locks()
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
    fn tx_mtu(&self, phy: PhyModulation) -> usize {
        phy_max_frame_bytes(self.cfg.region, phy)
    }

    /// Baseline-profile payload budget at the base PHY's effective MTU.
    fn base_body_budget(&self) -> usize {
        self.tx_mtu(self.cfg.base_phy)
            .saturating_sub(HeaderProfile::Baseline.header_len())
    }

    /// Negentropy body budget: `base_body_budget` minus the 6 B `NegSyncFrame` prefix.
    fn neg_body_budget(&self) -> usize {
        self.base_body_budget().saturating_sub(6)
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
                    .filter(|l| l.phy == phy && l.until_ms > now_ms)
            },
            ctx,
            out,
        ) else {
            self.stats.radio_output_rejected = self.stats.radio_output_rejected.saturating_add(1);
            return false;
        };

        if !self.is_always_on() {
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: eff_until.saturating_add(1),
                timer_id: TimerId::SleepLockReap,
            });
        }
        true
    }

    fn always_on_idle_rx(&mut self, now_ms: u64) -> Option<AlwaysOnIdleRx<Option<RxPhyLease>>> {
        if !self.is_always_on() {
            return None;
        }
        let until = self.cfg.sim_duration_ms.max(now_ms.saturating_add(60_000));
        if let Some(until_ms) = self
            .radio
            .discovery_until_ms
            .filter(|&until_ms| now_ms < until_ms)
        {
            Some(AlwaysOnIdleRx {
                freq_hz: self.cfg.discovery_freq_hz,
                phy: self.discovery_phy(),
                until_ms,
                meta: None,
            })
        } else {
            self.radio.discovery_until_ms = None;
            Some(AlwaysOnIdleRx {
                freq_hz: self.cfg.working_freq_hz,
                phy: self.cfg.base_phy,
                until_ms: until,
                meta: None,
            })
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
        }
        let dwell_ms = self
            .cfg
            .disc_dwell_ms
            .clamp(100, SleepLockKind::DiscoveryDwell.max_ttl_ms());
        self.rendezvous.force_discovery_reset();
        let disc_phy = self.discovery_phy();
        let until = now_ms.saturating_add(dwell_ms as u64);
        let is_listening = self.open_rx_listen(
            now_ms,
            self.cfg.discovery_freq_hz,
            disc_phy,
            until,
            true,
            out,
        );

        // Solicit nearby anchors / 1-hop MicroAnchors via JoinReq
        if is_listening && !self.cfg.is_spammer {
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

    fn select_link_phy(&self, SnrQuarterDb(snr_db_x4): SnrQuarterDb) -> PhyModulation {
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
        if let Some(cid) = self.best_anchor_cell_id {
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
        if let Some(mcid) = self.best_micro_cell_id {
            if let Some(idx) = self.find_anchor_idx(CellId(mcid)) {
                return self.tracked_anchors[idx].peer_uid;
            }
        }
        u32::MAX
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
            NodeInput::TxDone { now_ms, tx_id } => {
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
                        self.cfg.working_freq_hz,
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
                if let Some(token) = self.radio.ctrl.try_mint_cad_wake_token(self.uses_cad_wor()) {
                    self.wake_from_cad(token, now_ms, freq_hz, phy, out);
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
