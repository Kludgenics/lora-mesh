//! Deterministic injective identity mapping, explicit exclusion accounting,
//! payload-length validation, and audience attribution for scoped trace replay (`MA-47`).
//!
//! Extracted into `mesh-sim-scoring` so `< 30 s` (`~1 s`) Kani CBMC proofs verify the
//! exact production mapping and conservation rules without heavy Parquet/I/O deps.

use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;

/// Reserved Meshtastic / Meshanthrope broadcast sentinel (`0xFFFF_FFFF`).
pub const BROADCAST_NODE_ID: u32 = u32::MAX;

/// Default maximum wire payload length permitted during strict trace replay (`237 B`).
pub const DEFAULT_REPLAY_MAX_PAYLOAD_BYTES: usize = MAX_LORA_PAYLOAD_BYTES;

/// Explicit attribution provenance for a replayed event or scope.
///
/// Channel labels observed on MQTT NEVER establish private squad membership; they
/// are tagged `InferredChannelLabel` so downstream reports keep inference transparent.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplayAudienceAttribution {
    /// Ground-truth scope/membership metadata supplied explicitly by the input trace.
    ExplicitScope = 0,
    /// Derived solely from an observed channel label (not verified private membership).
    InferredChannelLabel = 1,
    /// Missing or ambiguous audience attribution kept explicitly visible.
    Unknown = 2,
}

/// Errors returned by [`map_raw_node_injective`] and [`InjectiveNodeMap`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayMapError {
    /// Attempted to map the broadcast sentinel `0xFFFF_FFFF` as a concrete node identity.
    ReservedBroadcastId = 0,
    /// All `available_leaves` slots are already bound to distinct raw node IDs.
    CapacityOverflow = 1,
    /// Requested leaf capacity is zero, exceeds `u16::MAX` (sentinel reserve), or
    /// the backing slice invariant was violated.
    InvalidLeafCapacity = 2,
}

/// Result of resolving a raw destination identifier against already-bound leaf slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationMapOutcome {
    /// Raw destination was the broadcast sentinel `0xFFFF_FFFF`.
    Broadcast,
    /// Raw destination matched an existing injectively bound leaf slot.
    Directed(u16),
    /// Raw destination is neither broadcast nor bound to any known leaf slot.
    UnknownRecipient,
}

/// Explicit reason a source trace record was excluded rather than coerced or clamped.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplayExclusionReason {
    Oversized = 0,
    UnknownRecipient = 1,
    CapacityOverflow = 2,
    MissingChannel = 3,
    Malformed = 4,
    ControlPlane = 5,
    UnmappedOrigin = 6,
}

/// Per-reason exclusion counters maintaining `mapped + exclusions.total() == total`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayExclusionCounts {
    pub oversized: u64,
    pub unknown_recipient: u64,
    pub capacity_overflow: u64,
    pub missing_channel: u64,
    pub malformed: u64,
    pub control_plane: u64,
    pub unmapped_origin: u64,
}

impl ReplayExclusionCounts {
    /// Record one excluded source event under `reason` (saturating arithmetic).
    #[inline]
    pub const fn record(&mut self, reason: ReplayExclusionReason) {
        match reason {
            ReplayExclusionReason::Oversized => {
                self.oversized = self.oversized.saturating_add(1);
            }
            ReplayExclusionReason::UnknownRecipient => {
                self.unknown_recipient = self.unknown_recipient.saturating_add(1);
            }
            ReplayExclusionReason::CapacityOverflow => {
                self.capacity_overflow = self.capacity_overflow.saturating_add(1);
            }
            ReplayExclusionReason::MissingChannel => {
                self.missing_channel = self.missing_channel.saturating_add(1);
            }
            ReplayExclusionReason::Malformed => {
                self.malformed = self.malformed.saturating_add(1);
            }
            ReplayExclusionReason::ControlPlane => {
                self.control_plane = self.control_plane.saturating_add(1);
            }
            ReplayExclusionReason::UnmappedOrigin => {
                self.unmapped_origin = self.unmapped_origin.saturating_add(1);
            }
        }
    }

    /// Total number of excluded source records across all reasons.
    #[inline]
    pub const fn total(&self) -> u64 {
        self.oversized
            .saturating_add(self.unknown_recipient)
            .saturating_add(self.capacity_overflow)
            .saturating_add(self.missing_channel)
            .saturating_add(self.malformed)
            .saturating_add(self.control_plane)
            .saturating_add(self.unmapped_origin)
    }

    /// Check exact record conservation: `mapped + total_excluded == total_source`.
    #[inline]
    pub const fn is_conserved(&self, total_source: u64, mapped: u64) -> bool {
        mapped.saturating_add(self.total()) == total_source
    }
}

/// Canonical payload-length histogram bucket used for source vs. replay comparison.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PayloadLenBucket {
    B0 = 0,
    B1_16 = 1,
    B17_32 = 2,
    B33_64 = 3,
    B65_128 = 4,
    B129_196 = 5,
    B197_237 = 6,
    Over237 = 7,
}

impl PayloadLenBucket {
    /// Classify a payload length in bytes without clamping.
    #[inline]
    pub const fn of(len: usize) -> Self {
        if len == 0 {
            Self::B0
        } else if len <= 16 {
            Self::B1_16
        } else if len <= 32 {
            Self::B17_32
        } else if len <= 64 {
            Self::B33_64
        } else if len <= 128 {
            Self::B65_128
        } else if len <= 196 {
            Self::B129_196
        } else if len <= MAX_LORA_PAYLOAD_BYTES {
            Self::B197_237
        } else {
            Self::Over237
        }
    }

    /// Stable human-readable label for JSON/report output.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::B0 => "0",
            Self::B1_16 => "1-16",
            Self::B17_32 => "17-32",
            Self::B33_64 => "33-64",
            Self::B65_128 => "65-128",
            Self::B129_196 => "129-196",
            Self::B197_237 => "197-237",
            Self::Over237 => ">237",
        }
    }
}

/// Returns `true` iff `portnum` is an excluded Meshtastic control-plane packet type
/// (mirrors `tools/mqtt-capture/mqtt_capture.py::EXCLUDED_CONTROL_PORTNUMS`).
#[inline]
pub fn is_control_plane_portnum(portnum: &str) -> bool {
    matches!(portnum, "ROUTING_APP" | "TRACEROUTE_APP")
}

/// Validate a replay record payload length against `max_payload_bytes` without clamping.
///
/// Zero-byte payloads are rejected as [`ReplayExclusionReason::Malformed`]; payloads
/// exceeding `max_payload_bytes` (or when `max_payload_bytes == 0`) are rejected as
/// [`ReplayExclusionReason::Oversized`].
#[inline]
pub const fn validate_replay_payload_len(
    payload_len: usize,
    max_payload_bytes: usize,
) -> Result<usize, ReplayExclusionReason> {
    if payload_len == 0 {
        return Err(ReplayExclusionReason::Malformed);
    }
    if max_payload_bytes == 0 || payload_len > max_payload_bytes {
        return Err(ReplayExclusionReason::Oversized);
    }
    Ok(payload_len)
}

/// Map `raw_id` injectively into `[0, available_leaves)` without modulo collisions.
///
/// - Rejects [`BROADCAST_NODE_ID`] (`0xFFFF_FFFF`) with [`ReplayMapError::ReservedBroadcastId`]
///   without mutating `bindings` or `bound_len`.
/// - Returns the existing leaf slot if `raw_id` is already present in `bindings[..*bound_len]`.
/// - Otherwise appends `raw_id` at `*bound_len` iff `*bound_len < available_leaves`; on
///   overflow returns [`ReplayMapError::CapacityOverflow`] leaving all existing bindings untouched.
pub fn map_raw_node_injective(
    raw_id: u32,
    bindings: &mut [Option<u32>],
    bound_len: &mut usize,
    available_leaves: usize,
) -> Result<u16, ReplayMapError> {
    if raw_id == BROADCAST_NODE_ID {
        return Err(ReplayMapError::ReservedBroadcastId);
    }
    if available_leaves == 0
        || available_leaves > bindings.len()
        || available_leaves > (u16::MAX as usize)
        || *bound_len > available_leaves
    {
        return Err(ReplayMapError::InvalidLeafCapacity);
    }

    let mut i = 0usize;
    while i < *bound_len {
        if let Some(existing) = bindings[i] {
            if existing == raw_id {
                return Ok(i as u16);
            }
        }
        i += 1;
    }

    if *bound_len >= available_leaves {
        return Err(ReplayMapError::CapacityOverflow);
    }
    let slot = *bound_len;
    if bindings[slot].is_some() {
        return Err(ReplayMapError::InvalidLeafCapacity);
    }
    bindings[slot] = Some(raw_id);
    *bound_len = slot + 1;
    Ok(slot as u16)
}

/// Resolve a raw destination identifier against existing injective bindings without mutating state.
///
/// Distinguishes broadcast (`0xFFFF_FFFF`), bound directed leaf slots, and unknown recipients
/// so callers never confuse broadcast traffic with dropped directed traffic.
pub fn lookup_destination_injective(
    raw_dest_id: u32,
    bindings: &[Option<u32>],
    bound_len: usize,
) -> DestinationMapOutcome {
    if raw_dest_id == BROADCAST_NODE_ID {
        return DestinationMapOutcome::Broadcast;
    }
    let limit = if bound_len < bindings.len() {
        bound_len
    } else {
        bindings.len()
    };
    let mut i = 0usize;
    while i < limit {
        if let Some(existing) = bindings[i] {
            if existing == raw_dest_id {
                return DestinationMapOutcome::Directed(i as u16);
            }
        }
        i += 1;
    }
    DestinationMapOutcome::UnknownRecipient
}

/// Heap-backed owner delegating every mapping operation to [`map_raw_node_injective`]
/// and [`lookup_destination_injective`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectiveNodeMap {
    bindings: Vec<Option<u32>>,
    bound_len: usize,
}

impl InjectiveNodeMap {
    /// Allocate an empty injective mapper for exactly `available_leaves` slots
    /// (`1..=u16::MAX`, keeping slot indices `< u16::MAX`).
    pub fn new(available_leaves: usize) -> Result<Self, ReplayMapError> {
        if available_leaves == 0 || available_leaves > (u16::MAX as usize) {
            return Err(ReplayMapError::InvalidLeafCapacity);
        }
        Ok(Self {
            bindings: vec![None; available_leaves],
            bound_len: 0,
        })
    }

    /// Bind or look up `raw_id` injectively in `[0, available_leaves)`.
    pub fn map_origin(&mut self, raw_id: u32) -> Result<u16, ReplayMapError> {
        let cap = self.bindings.len();
        map_raw_node_injective(raw_id, &mut self.bindings, &mut self.bound_len, cap)
    }

    /// Look up an already-bound origin without allocating a new slot.
    pub fn lookup_origin(&self, raw_id: u32) -> Option<u16> {
        match lookup_destination_injective(raw_id, &self.bindings, self.bound_len) {
            DestinationMapOutcome::Directed(slot) => Some(slot),
            DestinationMapOutcome::Broadcast | DestinationMapOutcome::UnknownRecipient => None,
        }
    }

    /// Resolve a destination raw node ID into broadcast, directed leaf slot, or unknown recipient.
    pub fn lookup_destination(&self, raw_dest_id: u32) -> DestinationMapOutcome {
        lookup_destination_injective(raw_dest_id, &self.bindings, self.bound_len)
    }

    /// Total capacity in leaf slots.
    #[inline]
    pub fn available_leaves(&self) -> usize {
        self.bindings.len()
    }

    /// Number of distinct raw node IDs currently bound.
    #[inline]
    pub fn bound_len(&self) -> usize {
        self.bound_len
    }

    /// Read-only view of bound raw node IDs in slot order (`0..bound_len`).
    #[inline]
    pub fn bound_slots(&self) -> &[Option<u32>] {
        &self.bindings[..self.bound_len]
    }
}
