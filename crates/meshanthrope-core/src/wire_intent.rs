//! Single-pass borrowed semantic wire-frame decoder (`DecodedWireFrame<'a>`)
//! and derived `WireIntentTag`.
//!
//! Keeps the compact `<= 237 B` wire encoding unchanged while decoding and
//! validating overloaded `MsgType` + `flags_suite` + byte-0 subtype + body-length
//! combinations **once** at the codec boundary into a zero-allocation borrowed
//! domain enum (`WireDecodeOutcome<'a>`).
//!
//! Shared identically between `meshanthrope-core::agent::rx` (which consumes
//! validated `DecodedWireFrame<'a>` values directly without re-decoding) and
//! `mesh-sim` Parquet telemetry (`tx_frames.parquet` `wire_intent` and
//! `rx_outcomes.parquet` `rx_wire_intent` / `rx_decode_outcome`).

use crate::codec::{
    decode_frame, unpack_ver_type, AppUplinkHeader, BeaconFrame, ChunkHeader, DataBundleHeader,
    FrameHeader, HeaderProfile, MsgType, SyncCursorReq, APP_UPLINK_HDR_LEN, BEACON_EXT_LEN,
    BEACON_MIN_LEN, BEACON_STD_LEN, DATA_BUNDLE_HDR_LEN, DIRECT_P2P_DATA_HDR_LEN, FLAG_CHUNKED,
    FLAG_CHUNK_RLNC, MAX_INNER_MTU, NEGENTROPY_VERSION,
};
use crate::discovery::{JoinAck, JoinReq, SignedDiscoveryAdvert, CAP_JOIN_NEEDS_MICRO_ANCHOR};
use crate::iblt::{ScopeMask64, IBLT_WIRE_LEN, NEG_SUBTYPE_SCOPED_IBLT_20, SCOPED_IBLT_WIRE_LEN};
use crate::rateless_iblt::{
    RatelessIbltHeader, NEG_SUBTYPE_RATELESS_IBLT, RATELESS_HDR_LEN, RATELESS_SYM_WIRE_LEN,
};
use crate::records::{
    decode_inline_record, BodyChunk, BodyReq, RecordIndex, SUBTYPE_BODY_CHUNK, SUBTYPE_BODY_REQ,
};
use crate::rlnc::CodedRepairHeader;

/// Wire-header flag constants (single source of truth shared with `agent/`).
pub const FLAG_SYNC_MICRO_ANCHOR_PULL: u8 = 0x08;
pub const FLAG_SYNC_SENDER_MICRO_ANCHOR: u8 = 0x10;

pub const FLAG_BUNDLE_HANDOFF_SAFE: u8 = 0x02;
pub const FLAG_BUNDLE_STATE_SYNC: u8 = 0x04;
pub const FLAG_BUNDLE_MICRO_ANCHOR_PULL: u8 = 0x08;
pub const FLAG_BUNDLE_INTER_ANCHOR: u8 = 0x10;
pub const FLAG_BUNDLE_SPARSE_FALLBACK: u8 = 0x20;
pub const FLAG_BUNDLE_UPLINK: u8 = 0x40;
pub const FLAG_BUNDLE_AT_HEAD: u8 = 0x80;

pub const FLAG_NEG_INTER_ANCHOR: u8 = 0x10;
pub const FLAG_NEG_FERRY: u8 = 0x20;

pub const DIRECT_P2P_SUBTYPE_DATA: u8 = 0x01;
pub const DIRECT_P2P_SUBTYPE_LINK_ACK: u8 = 0x02;
pub const DIRECT_P2P_LINK_ACK_MIN_LEN: usize = 9;
pub const NEG_SUBTYPE_IBLT_20: u8 = 0x63;
pub const NEG_IBLT_20_EXACT_LEN: usize = 5 + IBLT_WIRE_LEN;

pub const PROTO_VER_BASELINE: u8 = 1;
pub const PROTO_VER_SCOPED_AEAD: u8 = 2;

/// Explicit wire form of a validated `SyncCursorReq` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorReqForm {
    /// 10-byte base cursor (`cell_id`, `last_seq`, `mmr_tip_trunc`).
    Len10,
    /// 18-byte scoped cursor (`+ ScopeMask64`).
    Scope18,
    /// 26-byte scoped + SACK bitmap cursor (`+ ScopeMask64 + u64 sack_bits`).
    ScopeSack26,
    /// 30-byte scoped + SACK + cross-anchor handoff watermark (`+ u32 since_ts_ms`).
    ScopeSackWatermark30,
}

/// Orthogonal semantic purpose of a decoded `DataBundle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundlePurpose {
    PostBeaconDelta,
    PostBeaconStateSync,
    CoalescedCursorReply,
    MicroAnchorPullReply,
    InterAnchor,
    Uplink,
}

/// Orthogonal coding / framing mode of a decoded `DataBundle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleCodingMode {
    Plain,
    Chunked,
    ChunkedRlnc,
    SackCodedRepair,
}

/// Validated, single-pass decoded `JoinReq` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedJoinRequest {
    pub req: JoinReq,
    pub sender_role: u8,
    pub solicits_micro: bool,
}

/// Validated, single-pass decoded `JoinAck` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedJoinAck {
    pub ack: JoinAck,
    pub head_seq: u32,
    pub from_micro: bool,
}

/// Validated, single-pass decoded `SyncCursorReq` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedCursorPull {
    pub req: SyncCursorReq,
    pub scope_mask: ScopeMask64,
    pub sack_bitmap: u64,
    pub since_ts_ms: u32,
    pub target_micro: bool,
    pub sender_is_micro: bool,
    pub form: CursorReqForm,
}

/// Validated, single-pass decoded `DataBundle` preserving all independent wire flags
/// and orthogonal dimensions (so coexisting flags never lose protocol semantics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedBundle<'a> {
    pub header: DataBundleHeader,
    pub purpose: BundlePurpose,
    pub coding: BundleCodingMode,
    pub is_inter_anchor: bool,
    pub is_uplink: bool,
    pub is_micro_pull: bool,
    pub is_state_sync: bool,
    pub handoff_safe: bool,
    pub at_head: bool,
    pub sparse_fallback: bool,
    pub raw_body: &'a [u8],
}

impl<'a> DecodedBundle<'a> {
    /// Derive the stable reporting [`WireIntentTag`] from orthogonal bundle dimensions.
    pub const fn intent_tag(&self) -> WireIntentTag {
        if matches!(self.coding, BundleCodingMode::SackCodedRepair) {
            return WireIntentTag::SackCodedRepair;
        }
        match self.purpose {
            BundlePurpose::InterAnchor => WireIntentTag::InterAnchorBundle,
            BundlePurpose::MicroAnchorPullReply => WireIntentTag::MicroAnchorPullReply {
                at_head: self.at_head,
            },
            BundlePurpose::PostBeaconStateSync => {
                WireIntentTag::PostBeaconDelta { state_sync: true }
            }
            BundlePurpose::PostBeaconDelta => WireIntentTag::PostBeaconDelta { state_sync: false },
            BundlePurpose::CoalescedCursorReply => WireIntentTag::CoalescedCursorReply {
                handoff_safe: self.handoff_safe,
                at_head: self.at_head,
            },
            BundlePurpose::Uplink => WireIntentTag::BundleUplink,
        }
    }
}

/// Validated, single-pass decoded `DirectP2p` link ACK (`0x02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedLinkAck {
    pub event_id: u32,
    pub head_seq: u32,
    pub adr_tpc_byte: Option<u8>,
}

/// Validated, single-pass decoded `DirectP2p` indexed-record data frame (`0x01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedDirectData<'a> {
    pub event_id: u32,
    pub index: RecordIndex,
    pub record_body: &'a [u8],
}

/// Validated, single-pass decoded `AppUplink` indexed-record frame (`0x0E`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedAppUplink<'a> {
    pub header: AppUplinkHeader,
    pub index: RecordIndex,
    pub record_body: &'a [u8],
}

/// Validated, single-pass decoded `NegSyncFrame` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedNegSync<'a> {
    Negentropy {
        inter_anchor: bool,
        ferry: bool,
        body: &'a [u8],
    },
    UnfilteredIblt20 {
        inter_anchor: bool,
        body: &'a [u8],
    },
    ScopedIblt20 {
        inter_anchor: bool,
        body: &'a [u8],
    },
    RatelessIblt {
        inter_anchor: bool,
        body: &'a [u8],
    },
}

/// Borrowed, validated single-pass semantic representation of a decoded wire frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedWireFrame<'a> {
    Beacon(BeaconFrame),
    DiscoveryAdvert(SignedDiscoveryAdvert),
    JoinRequest(DecodedJoinRequest),
    JoinAck(DecodedJoinAck),
    CursorPull(DecodedCursorPull),
    Bundle(DecodedBundle<'a>),
    NegSync(DecodedNegSync<'a>),
    DirectData(DecodedDirectData<'a>),
    LinkAck(DecodedLinkAck),
    BodyReq(BodyReq),
    BodyChunk { header: BodyChunk, data: &'a [u8] },
    AppUplink(DecodedAppUplink<'a>),
}

impl<'a> DecodedWireFrame<'a> {
    /// Derive the canonical reporting [`WireIntentTag`] from the validated semantic frame.
    pub const fn intent_tag(&self) -> WireIntentTag {
        match self {
            Self::Beacon(_) => WireIntentTag::Beacon,
            Self::DiscoveryAdvert(_) => WireIntentTag::DiscoveryAdvert,
            Self::JoinRequest(j) => WireIntentTag::JoinReq {
                solicits_micro: j.solicits_micro,
            },
            Self::JoinAck(a) => WireIntentTag::JoinAck {
                from_micro: a.from_micro,
            },
            Self::CursorPull(c) => WireIntentTag::SyncCursorPull {
                target_micro: c.target_micro,
                form: c.form,
            },
            Self::Bundle(b) => b.intent_tag(),
            Self::NegSync(DecodedNegSync::Negentropy {
                inter_anchor,
                ferry,
                ..
            }) => WireIntentTag::NegentropySync {
                inter_anchor: *inter_anchor,
                ferry: *ferry,
            },
            Self::NegSync(DecodedNegSync::UnfilteredIblt20 { .. }) => {
                WireIntentTag::UnfilteredIblt20Sync
            }
            Self::NegSync(DecodedNegSync::ScopedIblt20 { .. }) => WireIntentTag::ScopedIblt20Sync,
            Self::NegSync(DecodedNegSync::RatelessIblt { .. }) => WireIntentTag::RatelessIbltSync,
            Self::DirectData(_) => WireIntentTag::DirectP2pData,
            Self::LinkAck(_) => WireIntentTag::UplinkLinkAck,
            Self::BodyReq(_) => WireIntentTag::BodyReqFrame,
            Self::BodyChunk { .. } => WireIntentTag::BodyChunkFrame,
            Self::AppUplink(_) => WireIntentTag::LeafAppUplink,
        }
    }
}

/// Explicit 4-way semantic wire decode outcome (no permissive fallbacks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireDecodeOutcome<'a> {
    /// Validated semantic frame ready for direct handler consumption.
    Decoded(DecodedWireFrame<'a>),
    /// Sealed `ScopedAead` (`proto_ver == 2`) frame whose plaintext cannot be inferred
    /// without the scope key.
    EncryptedOpaque {
        profile: HeaderProfile,
        header: FrameHeader,
    },
    /// Well-formed `MsgType` that is currently unsupported by this node agent.
    Unsupported { msg_type: MsgType },
    /// Truncated, oversized, invalid-length, unknown `MsgType`, or undecodable body.
    Malformed,
}

impl<'a> WireDecodeOutcome<'a> {
    /// Stable telemetry outcome label for `rx_outcomes.parquet` (`rx_decode_outcome`).
    pub const fn outcome_str(&self) -> &'static str {
        match self {
            Self::Decoded(_) => "accepted",
            Self::EncryptedOpaque { .. } => "opaque",
            Self::Unsupported { .. } => "unsupported",
            Self::Malformed => "malformed",
        }
    }

    /// Derive the canonical [`WireIntentTag`] for this decode outcome.
    pub const fn intent_tag(&self) -> WireIntentTag {
        match self {
            Self::Decoded(f) => f.intent_tag(),
            Self::EncryptedOpaque { profile, .. } => {
                WireIntentTag::EncryptedOpaque { profile: *profile }
            }
            Self::Unsupported { .. } => WireIntentTag::Unsupported,
            Self::Malformed => WireIntentTag::Malformed,
        }
    }
}

/// Semantic protocol conversation intent derived from [`WireDecodeOutcome`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireIntentTag {
    Beacon,
    DiscoveryAdvert,
    JoinReq {
        solicits_micro: bool,
    },
    JoinAck {
        from_micro: bool,
    },
    SyncCursorPull {
        target_micro: bool,
        form: CursorReqForm,
    },
    PostBeaconDelta {
        state_sync: bool,
    },
    CoalescedCursorReply {
        handoff_safe: bool,
        at_head: bool,
    },
    MicroAnchorPullReply {
        at_head: bool,
    },
    InterAnchorBundle,
    BundleUplink,
    SackCodedRepair,
    BodyReqFrame,
    BodyChunkFrame,
    NegentropySync {
        inter_anchor: bool,
        ferry: bool,
    },
    UnfilteredIblt20Sync,
    ScopedIblt20Sync,
    RatelessIbltSync,
    DirectP2pData,
    UplinkLinkAck,
    LeafAppUplink,
    EncryptedOpaque {
        profile: HeaderProfile,
    },
    Unsupported,
    Malformed,
}

impl WireIntentTag {
    /// Zero-allocation static label for Parquet (`tx_frames.parquet` `wire_intent`
    /// and `rx_outcomes.parquet` `rx_wire_intent`) and DuckDB forensic queries.
    pub const fn as_static_str(self) -> &'static str {
        match self {
            Self::Beacon => "Beacon",
            Self::DiscoveryAdvert => "DiscoveryAdvert",
            Self::JoinReq {
                solicits_micro: false,
            } => "JoinReqHilltopOnly",
            Self::JoinReq {
                solicits_micro: true,
            } => "JoinReqSolicitsMicro",
            Self::JoinAck { from_micro: false } => "JoinAckHilltop",
            Self::JoinAck { from_micro: true } => "JoinAckMicro",
            Self::SyncCursorPull {
                target_micro: false,
                form: CursorReqForm::Len10,
            } => "SyncCursorPull10",
            Self::SyncCursorPull {
                target_micro: false,
                form: CursorReqForm::Scope18,
            } => "SyncCursorPullScope18",
            Self::SyncCursorPull {
                target_micro: false,
                form: CursorReqForm::ScopeSack26,
            } => "SyncCursorPullSack26",
            Self::SyncCursorPull {
                target_micro: false,
                form: CursorReqForm::ScopeSackWatermark30,
            } => "SyncCursorPullWatermark30",
            Self::SyncCursorPull {
                target_micro: true,
                form: CursorReqForm::Len10,
            } => "MicroPull10",
            Self::SyncCursorPull {
                target_micro: true,
                form: CursorReqForm::Scope18,
            } => "MicroPullScope18",
            Self::SyncCursorPull {
                target_micro: true,
                form: CursorReqForm::ScopeSack26,
            } => "MicroPullSack26",
            Self::SyncCursorPull {
                target_micro: true,
                form: CursorReqForm::ScopeSackWatermark30,
            } => "MicroPullWatermark30",
            Self::PostBeaconDelta { state_sync: false } => "PostBeaconDelta",
            Self::PostBeaconDelta { state_sync: true } => "PostBeaconStateSync",
            Self::CoalescedCursorReply {
                handoff_safe: false,
                ..
            } => "CoalescedCursorReply",
            Self::CoalescedCursorReply {
                handoff_safe: true, ..
            } => "HandoffCertifiedReply",
            Self::MicroAnchorPullReply { .. } => "MicroAnchorPullReply",
            Self::InterAnchorBundle => "InterAnchorBundle",
            Self::BundleUplink => "BundleUplink",
            Self::SackCodedRepair => "SackCodedRepair",
            Self::BodyReqFrame => "BodyReq",
            Self::BodyChunkFrame => "BodyChunk",
            Self::NegentropySync {
                inter_anchor: true, ..
            } => "InterAnchorNegentropy",
            Self::NegentropySync { ferry: true, .. } => "FerryNegentropy",
            Self::NegentropySync {
                inter_anchor: false,
                ferry: false,
            } => "NegentropySync",
            Self::UnfilteredIblt20Sync => "Iblt20Sync",
            Self::ScopedIblt20Sync => "ScopedIblt20Sync",
            Self::RatelessIbltSync => "RatelessIbltSync",
            Self::DirectP2pData => "DirectP2pData",
            Self::UplinkLinkAck => "UplinkLinkAck",
            Self::LeafAppUplink => "LeafAppUplink",
            Self::EncryptedOpaque { .. } => "EncryptedOpaque",
            Self::Unsupported => "Unsupported",
            Self::Malformed => "Malformed",
        }
    }
}

/// Decode and validate an already-framed `(FrameHeader, body)` pair into a
/// borrowed [`WireDecodeOutcome`]. Zero heap allocation, zero panics, zero
/// permissive fallbacks.
pub fn decode_decoded_frame<'a>(hdr: &FrameHeader, body: &'a [u8]) -> WireDecodeOutcome<'a> {
    if hdr.proto_ver != PROTO_VER_BASELINE && hdr.proto_ver != PROTO_VER_SCOPED_AEAD {
        return WireDecodeOutcome::Malformed;
    }
    let Some(msg_type) = MsgType::from_u8(hdr.msg_type) else {
        return WireDecodeOutcome::Malformed;
    };
    match msg_type {
        // Beacons are raw 16/24/32 B frames, never wrapped inside a FrameHeader.
        MsgType::Beacon => WireDecodeOutcome::Malformed,
        MsgType::DiscoveryAdvert => match SignedDiscoveryAdvert::decode(body) {
            Ok(adv) => WireDecodeOutcome::Decoded(DecodedWireFrame::DiscoveryAdvert(adv)),
            Err(_) => WireDecodeOutcome::Malformed,
        },
        MsgType::JoinReq => match JoinReq::decode_with_role(body) {
            Ok((req, sender_role)) => {
                WireDecodeOutcome::Decoded(DecodedWireFrame::JoinRequest(DecodedJoinRequest {
                    solicits_micro: (req.cap_bitmap & CAP_JOIN_NEEDS_MICRO_ANCHOR) != 0,
                    req,
                    sender_role,
                }))
            }
            Err(_) => WireDecodeOutcome::Malformed,
        },
        MsgType::JoinAck => match JoinAck::decode_with_head_seq(body) {
            Ok((ack, head_seq)) => {
                WireDecodeOutcome::Decoded(DecodedWireFrame::JoinAck(DecodedJoinAck {
                    ack,
                    head_seq,
                    from_micro: (hdr.flags_suite & FLAG_SYNC_SENDER_MICRO_ANCHOR) != 0,
                }))
            }
            Err(_) => WireDecodeOutcome::Malformed,
        },
        MsgType::SyncCursorReq => {
            let Ok((req, scope_mask, sack_bitmap, since_ts_ms)) =
                SyncCursorReq::decode_body_full(body)
            else {
                return WireDecodeOutcome::Malformed;
            };
            let form = if body.len() == SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN {
                CursorReqForm::ScopeSackWatermark30
            } else if body.len() == SyncCursorReq::BODY_WITH_SCOPE_AND_SACK_LEN {
                CursorReqForm::ScopeSack26
            } else if body.len() == SyncCursorReq::BODY_WITH_SCOPE_LEN {
                CursorReqForm::Scope18
            } else if body.len() == SyncCursorReq::BODY_LEN {
                CursorReqForm::Len10
            } else {
                return WireDecodeOutcome::Malformed;
            };
            WireDecodeOutcome::Decoded(DecodedWireFrame::CursorPull(DecodedCursorPull {
                req,
                scope_mask,
                sack_bitmap,
                since_ts_ms,
                target_micro: (hdr.flags_suite & FLAG_SYNC_MICRO_ANCHOR_PULL) != 0,
                sender_is_micro: (hdr.flags_suite & FLAG_SYNC_SENDER_MICRO_ANCHOR) != 0,
                form,
            }))
        }
        MsgType::DataBundle => decode_data_bundle(hdr, body),
        MsgType::NegSyncFrame => decode_neg_sync(hdr, body),
        MsgType::DirectP2p => decode_direct_p2p(body),
        MsgType::AppUplink => match AppUplinkHeader::decode(body) {
            Ok(header) => match decode_inline_record(&body[APP_UPLINK_HDR_LEN..]) {
                Ok((index, record_body)) => {
                    WireDecodeOutcome::Decoded(DecodedWireFrame::AppUplink(DecodedAppUplink {
                        header,
                        index,
                        record_body,
                    }))
                }
                Err(_) => WireDecodeOutcome::Malformed,
            },
            Err(_) => WireDecodeOutcome::Malformed,
        },
        MsgType::MailboxIndex
        | MsgType::ConfigEpoch
        | MsgType::PhyLease
        | MsgType::OwnerControl
        | MsgType::KemHandshake => WireDecodeOutcome::Unsupported { msg_type },
    }
}

fn decode_data_bundle<'a>(hdr: &FrameHeader, body: &'a [u8]) -> WireDecodeOutcome<'a> {
    let Ok(header) = DataBundleHeader::decode(body) else {
        return WireDecodeOutcome::Malformed;
    };
    let is_chunked = (header.flags & FLAG_CHUNKED) != 0;
    let is_rlnc = (header.flags & FLAG_CHUNK_RLNC) != 0;
    let coding = match (is_chunked, is_rlnc) {
        (false, false) => BundleCodingMode::Plain,
        (true, false) => {
            let Ok(ch) = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..]) else {
                return WireDecodeOutcome::Malformed;
            };
            if !ch.is_valid_wire_chunk(header.flags) {
                return WireDecodeOutcome::Malformed;
            }
            BundleCodingMode::Chunked
        }
        (true, true) => {
            let Ok(ch) = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..]) else {
                return WireDecodeOutcome::Malformed;
            };
            if !ch.is_valid_wire_chunk(header.flags) {
                return WireDecodeOutcome::Malformed;
            }
            BundleCodingMode::ChunkedRlnc
        }
        (false, true) => {
            if !CodedRepairHeader::is_canonical_wire_slice(
                &body[DATA_BUNDLE_HDR_LEN..],
                header.count,
            ) {
                return WireDecodeOutcome::Malformed;
            }
            BundleCodingMode::SackCodedRepair
        }
    };
    let is_inter_anchor = (hdr.flags_suite & FLAG_BUNDLE_INTER_ANCHOR) != 0;
    let is_uplink = (hdr.flags_suite & FLAG_BUNDLE_UPLINK) != 0;
    let is_micro_pull = (hdr.flags_suite & FLAG_BUNDLE_MICRO_ANCHOR_PULL) != 0;
    let is_state_sync = (hdr.flags_suite & FLAG_BUNDLE_STATE_SYNC) != 0;
    let handoff_safe = (hdr.flags_suite & FLAG_BUNDLE_HANDOFF_SAFE) != 0;
    let at_head = (hdr.flags_suite & FLAG_BUNDLE_AT_HEAD) != 0;
    let sparse_fallback = (hdr.flags_suite & FLAG_BUNDLE_SPARSE_FALLBACK) != 0;
    let purpose = if is_inter_anchor {
        BundlePurpose::InterAnchor
    } else if is_uplink {
        BundlePurpose::Uplink
    } else if is_micro_pull {
        BundlePurpose::MicroAnchorPullReply
    } else if is_state_sync {
        BundlePurpose::PostBeaconStateSync
    } else if hdr.dst_node == u32::MAX && !handoff_safe {
        BundlePurpose::PostBeaconDelta
    } else {
        BundlePurpose::CoalescedCursorReply
    };
    WireDecodeOutcome::Decoded(DecodedWireFrame::Bundle(DecodedBundle {
        header,
        purpose,
        coding,
        is_inter_anchor,
        is_uplink,
        is_micro_pull,
        is_state_sync,
        handoff_safe,
        at_head,
        sparse_fallback,
        raw_body: body,
    }))
}

fn decode_neg_sync<'a>(hdr: &FrameHeader, body: &'a [u8]) -> WireDecodeOutcome<'a> {
    let Some(&sub) = body.first() else {
        return WireDecodeOutcome::Malformed;
    };
    let inter_anchor = (hdr.flags_suite & FLAG_NEG_INTER_ANCHOR) != 0;
    let ferry = (hdr.flags_suite & FLAG_NEG_FERRY) != 0;
    // Match exact (subtype && canonical wire length/header) so classic Negentropy-LoRa
    // frames whose `lo_ts: u32` low byte happens to equal `0x63`, `0x64`, or `0x65`
    // fall through cleanly to the `body[6] == NEGENTROPY_VERSION (0x61)` check.
    if sub == NEG_SUBTYPE_SCOPED_IBLT_20 && body.len() == SCOPED_IBLT_WIRE_LEN {
        return WireDecodeOutcome::Decoded(DecodedWireFrame::NegSync(
            DecodedNegSync::ScopedIblt20 { inter_anchor, body },
        ));
    }
    if sub == NEG_SUBTYPE_RATELESS_IBLT && body.len() >= RATELESS_HDR_LEN {
        let rhdr = RatelessIbltHeader {
            scope_mask: ScopeMask64::from_raw(u64::from_le_bytes([
                body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
            ])),
            view_seq: u32::from_le_bytes([body[9], body[10], body[11], body[12]]),
            min_ts_ms: u32::from_le_bytes([body[13], body[14], body[15], body[16]]),
            start_sym: u16::from_le_bytes([body[17], body[18]]),
            sym_count: body[19],
            flags: body[20],
        };
        let expected_len = RATELESS_HDR_LEN + (rhdr.sym_count as usize) * RATELESS_SYM_WIRE_LEN;
        if rhdr.is_valid() && body.len() == expected_len {
            return WireDecodeOutcome::Decoded(DecodedWireFrame::NegSync(
                DecodedNegSync::RatelessIblt { inter_anchor, body },
            ));
        }
    }
    if sub == NEG_SUBTYPE_IBLT_20 && body.len() == NEG_IBLT_20_EXACT_LEN {
        return WireDecodeOutcome::Decoded(DecodedWireFrame::NegSync(
            DecodedNegSync::UnfilteredIblt20 { inter_anchor, body },
        ));
    }
    if body.len() >= 7 && body[6] == NEGENTROPY_VERSION {
        return WireDecodeOutcome::Decoded(DecodedWireFrame::NegSync(DecodedNegSync::Negentropy {
            inter_anchor,
            ferry,
            body,
        }));
    }
    WireDecodeOutcome::Malformed
}

fn decode_direct_p2p<'a>(body: &'a [u8]) -> WireDecodeOutcome<'a> {
    let Some(&sub) = body.first() else {
        return WireDecodeOutcome::Malformed;
    };
    if sub == DIRECT_P2P_SUBTYPE_LINK_ACK {
        if body.len() < DIRECT_P2P_LINK_ACK_MIN_LEN {
            return WireDecodeOutcome::Malformed;
        }
        let event_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
        let head_seq = u32::from_le_bytes([body[5], body[6], body[7], body[8]]);
        let adr_tpc_byte = if body.len() >= 10 && body[9] != 0 {
            Some(body[9])
        } else {
            None
        };
        return WireDecodeOutcome::Decoded(DecodedWireFrame::LinkAck(DecodedLinkAck {
            event_id,
            head_seq,
            adr_tpc_byte,
        }));
    }
    if sub == DIRECT_P2P_SUBTYPE_DATA {
        if body.len() < DIRECT_P2P_DATA_HDR_LEN {
            return WireDecodeOutcome::Malformed;
        }
        let event_id = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
        return match decode_inline_record(&body[DIRECT_P2P_DATA_HDR_LEN..]) {
            Ok((index, record_body)) => {
                WireDecodeOutcome::Decoded(DecodedWireFrame::DirectData(DecodedDirectData {
                    event_id,
                    index,
                    record_body,
                }))
            }
            Err(_) => WireDecodeOutcome::Malformed,
        };
    }
    if sub == SUBTYPE_BODY_REQ {
        return match BodyReq::decode(body) {
            Ok(req) => WireDecodeOutcome::Decoded(DecodedWireFrame::BodyReq(req)),
            Err(_) => WireDecodeOutcome::Malformed,
        };
    }
    if sub == SUBTYPE_BODY_CHUNK {
        return match BodyChunk::decode_with_data(body) {
            Ok((header, data)) => {
                WireDecodeOutcome::Decoded(DecodedWireFrame::BodyChunk { header, data })
            }
            Err(_) => WireDecodeOutcome::Malformed,
        };
    }
    WireDecodeOutcome::Malformed
}

/// Decode raw `<= 237 B` wire bytes directly (e.g. post-hoc `SimEther` / Parquet telemetry).
/// Never panics on arbitrary or truncated byte slices.
pub fn decode_raw_wire_frame<'a>(bytes: &'a [u8]) -> WireDecodeOutcome<'a> {
    if bytes.is_empty() || bytes.len() > MAX_INNER_MTU {
        return WireDecodeOutcome::Malformed;
    }
    if matches!(
        bytes.len(),
        BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN
    ) && (bytes[0] & 0xF0) == 0x10
    {
        if let Ok(beacon) = BeaconFrame::decode(bytes) {
            return WireDecodeOutcome::Decoded(DecodedWireFrame::Beacon(beacon));
        }
    }
    let (proto_ver, _, _) = unpack_ver_type(bytes[0]);
    if proto_ver == PROTO_VER_SCOPED_AEAD {
        return match decode_frame(HeaderProfile::ScopedAead, bytes) {
            Ok((header, _)) => WireDecodeOutcome::EncryptedOpaque {
                profile: HeaderProfile::ScopedAead,
                header,
            },
            Err(_) => WireDecodeOutcome::Malformed,
        };
    }
    if proto_ver != PROTO_VER_BASELINE {
        return WireDecodeOutcome::Malformed;
    }
    if let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) {
        return decode_decoded_frame(&hdr, body);
    }
    WireDecodeOutcome::Malformed
}

/// Classify an already-decoded `(FrameHeader, body)` pair into its [`WireIntentTag`].
/// Single-source wrapper over [`decode_decoded_frame`].
pub fn classify_decoded_frame(hdr: &FrameHeader, body: &[u8]) -> WireIntentTag {
    decode_decoded_frame(hdr, body).intent_tag()
}

/// Classify raw `<= 237 B` wire bytes into their [`WireIntentTag`].
/// Single-source wrapper over [`decode_raw_wire_frame`].
pub fn classify_raw_wire_frame(bytes: &[u8]) -> WireIntentTag {
    decode_raw_wire_frame(bytes).intent_tag()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_frame, DataBundleHeader};

    #[test]
    fn classifies_all_key_wire_intents_and_rejects_malformed_inputs() {
        let mut frame = [0u8; MAX_INNER_MTU];

        // 1. DirectP2pData vs UplinkLinkAck + truncated rejection
        let hdr_p2p = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 10,
            dst_node: 20,
            epoch: 1,
            flags_suite: 1,
            scope_id: None,
        };
        let n = encode_frame(
            HeaderProfile::Baseline,
            &hdr_p2p,
            &[DIRECT_P2P_SUBTYPE_LINK_ACK, 1, 0, 0, 0, 2, 0, 0, 0],
            &mut frame,
        )
        .unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::UplinkLinkAck
        );
        // 1-byte LinkAck MUST be Malformed (not UplinkLinkAck).
        assert_eq!(
            decode_decoded_frame(&hdr_p2p, &[DIRECT_P2P_SUBTYPE_LINK_ACK]),
            WireDecodeOutcome::Malformed
        );

        let mut p2p_data = [0u8; DIRECT_P2P_DATA_HDR_LEN + 33];
        p2p_data[0] = DIRECT_P2P_SUBTYPE_DATA;
        let rec_len = crate::records::encode_inline_record(
            &RecordIndex::EMPTY,
            &[],
            &mut p2p_data[DIRECT_P2P_DATA_HDR_LEN..],
        )
        .unwrap();
        let n = encode_frame(
            HeaderProfile::Baseline,
            &hdr_p2p,
            &p2p_data[..DIRECT_P2P_DATA_HDR_LEN + rec_len],
            &mut frame,
        )
        .unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::DirectP2pData
        );
        // Unindexed DirectP2p data (without SUBTYPE_RECORD_INLINE + RecordIndex) MUST be Malformed!
        let mut unindexed_p2p = [0u8; DIRECT_P2P_DATA_HDR_LEN];
        unindexed_p2p[0] = DIRECT_P2P_SUBTYPE_DATA;
        assert_eq!(
            decode_decoded_frame(&hdr_p2p, &unindexed_p2p),
            WireDecodeOutcome::Malformed
        );
        assert_eq!(
            decode_decoded_frame(&hdr_p2p, &[DIRECT_P2P_SUBTYPE_DATA, 1]),
            WireDecodeOutcome::Malformed
        );

        // 2. 30 B SyncCursorReq with watermark + invalid length rejection
        let req = SyncCursorReq {
            cell_id: 2,
            last_seq: 0,
            mmr_tip_trunc: 0,
        };
        let mut req_body = [0u8; SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN];
        req.encode_body_with_watermark(ScopeMask64::ALL, 0, 4_000, &mut req_body);
        let hdr_req = FrameHeader {
            msg_type: MsgType::SyncCursorReq as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 10,
            dst_node: 1,
            epoch: 1,
            flags_suite: 0x01,
            scope_id: None,
        };
        let n = encode_frame(HeaderProfile::Baseline, &hdr_req, &req_body, &mut frame).unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::SyncCursorPull {
                target_micro: false,
                form: CursorReqForm::ScopeSackWatermark30,
            }
        );
        // Invalid cursor length (e.g. 12 B) MUST be Malformed (not Len10).
        assert_eq!(
            decode_decoded_frame(&hdr_req, &[0u8; 12]),
            WireDecodeOutcome::Malformed
        );

        // 3. Handoff-safe DataBundle vs SackCodedRepair + truncated DataBundle rejection
        let mut b_body = [0u8; 27];
        let mut bh_bytes = [0u8; 9];
        DataBundleHeader {
            cell_id: 1,
            base_seq: 3,
            flags: FLAG_CHUNK_RLNC,
            count: 2,
        }
        .encode(&mut bh_bytes);
        b_body[..9].copy_from_slice(&bh_bytes);
        let rhdr = CodedRepairHeader {
            gen_id: 1,
            coded_idx: 0,
            k: 2,
            seq_deltas: [0, 1, 0, 0],
            eids: [101, 102, 0, 0],
            item_lens: [2, 2, 0, 0],
        };
        let rlen = rhdr.encode(&[0xAA, 0xBB], &mut b_body[9..]).unwrap();
        let hdr_b = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 1,
            dst_node: u32::MAX,
            epoch: 1,
            flags_suite: 0x01 | FLAG_BUNDLE_HANDOFF_SAFE | FLAG_BUNDLE_AT_HEAD,
            scope_id: None,
        };
        let n = encode_frame(
            HeaderProfile::Baseline,
            &hdr_b,
            &b_body[..9 + rlen],
            &mut frame,
        )
        .unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::SackCodedRepair
        );
        // Truncated DataBundle (< 9 B) or missing CodedRepairHeader MUST be Malformed.
        assert_eq!(
            decode_decoded_frame(&hdr_b, &b_body[..8]),
            WireDecodeOutcome::Malformed
        );
        assert_eq!(
            decode_decoded_frame(&hdr_b, &b_body[..9]),
            WireDecodeOutcome::Malformed
        );

        DataBundleHeader {
            cell_id: 1,
            base_seq: 3,
            flags: 0,
            count: 2,
        }
        .encode(&mut bh_bytes);
        let n = encode_frame(HeaderProfile::Baseline, &hdr_b, &bh_bytes, &mut frame).unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::CoalescedCursorReply {
                handoff_safe: true,
                at_head: true,
            }
        );

        // 4. Negentropy with lo_ts & 0xFF == 0x64 (100 ms) MUST NOT collide with ScopedIblt20!
        let hdr_neg = FrameHeader {
            msg_type: MsgType::NegSyncFrame as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 1,
            dst_node: 2,
            epoch: 1,
            flags_suite: 0x01 | FLAG_NEG_INTER_ANCHOR,
            scope_id: None,
        };
        let mut neg_mode1 = [0u8; 23];
        neg_mode1[0..4].copy_from_slice(&100u32.to_le_bytes()); // byte 0 == 0x64!
        neg_mode1[6] = NEGENTROPY_VERSION;
        assert_eq!(
            classify_decoded_frame(&hdr_neg, &neg_mode1),
            WireIntentTag::NegentropySync {
                inter_anchor: true,
                ferry: false,
            }
        );
        let mut scoped_iblt = [0u8; SCOPED_IBLT_WIRE_LEN];
        scoped_iblt[0] = NEG_SUBTYPE_SCOPED_IBLT_20;
        let n = encode_frame(HeaderProfile::Baseline, &hdr_neg, &scoped_iblt, &mut frame).unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::ScopedIblt20Sync
        );
        assert_eq!(
            decode_decoded_frame(&hdr_neg, &[]),
            WireDecodeOutcome::Malformed
        );
        assert_eq!(
            decode_decoded_frame(&hdr_neg, &[NEG_SUBTYPE_SCOPED_IBLT_20, 0, 0]),
            WireDecodeOutcome::Malformed
        );

        // 5. Undecodable JoinReq MUST be Malformed, and unsupported MsgType -> Unsupported.
        let hdr_join = FrameHeader {
            msg_type: MsgType::JoinReq as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 10,
            dst_node: u32::MAX,
            epoch: 1,
            flags_suite: 1,
            scope_id: None,
        };
        assert_eq!(
            decode_decoded_frame(&hdr_join, &[0u8; 3]),
            WireDecodeOutcome::Malformed
        );
        let hdr_unsup = FrameHeader {
            msg_type: MsgType::ConfigEpoch as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 10,
            dst_node: u32::MAX,
            epoch: 1,
            flags_suite: 1,
            scope_id: None,
        };
        assert_eq!(
            decode_decoded_frame(&hdr_unsup, &[]),
            WireDecodeOutcome::Unsupported {
                msg_type: MsgType::ConfigEpoch
            }
        );
    }
}
