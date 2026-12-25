//! Single-pass semantic wire-frame classifier (`WireIntentTag`).
//!
//! Keeps the compact `<= 237 B` wire encoding unchanged while decoding overloaded
//! `MsgType` + `flags_suite` + byte-0 subtype + body-length combinations **once**
//! at the codec boundary into an exhaustive domain enum with zero heap allocation.
//!
//! Shared identically between `meshanthrope-core::agent::rx` and `mesh-sim`
//! Parquet telemetry (`tx_frames.parquet` `wire_intent` column).

use crate::codec::{
    decode_frame, unpack_ver_type, BeaconFrame, DataBundleHeader, FrameHeader, HeaderProfile,
    MsgType, SyncCursorReq, BEACON_EXT_LEN, BEACON_MIN_LEN, BEACON_STD_LEN, FLAG_CHUNKED,
    FLAG_CHUNK_RLNC, MAX_INNER_MTU,
};
use crate::discovery::{JoinReq, CAP_JOIN_NEEDS_MICRO_ANCHOR};
use crate::iblt::NEG_SUBTYPE_SCOPED_IBLT_20;
use crate::rateless_iblt::NEG_SUBTYPE_RATELESS_IBLT;
use crate::records::{SUBTYPE_BODY_CHUNK, SUBTYPE_BODY_REQ};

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
pub const NEG_SUBTYPE_IBLT_20: u8 = 0x63;

pub const PROTO_VER_BASELINE: u8 = 1;
pub const PROTO_VER_SCOPED_AEAD: u8 = 2;

/// Explicit wire form of a decoded `SyncCursorReq` body.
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

/// Semantic protocol conversation intent decoded from a `<= 237 B` wire frame.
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
    Unknown,
}

impl WireIntentTag {
    /// Zero-allocation static label for Parquet `tx_frames.parquet` (`wire_intent` column)
    /// and DuckDB forensic queries.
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
            Self::Unknown => "Unknown",
        }
    }
}

/// Classify an already-decoded `(FrameHeader, body)` pair into its semantic [`WireIntentTag`].
/// Never panics on any body slice length or malformed payload.
pub fn classify_decoded_frame(hdr: &FrameHeader, body: &[u8]) -> WireIntentTag {
    let Some(msg_type) = MsgType::from_u8(hdr.msg_type) else {
        return WireIntentTag::Unknown;
    };
    match msg_type {
        MsgType::Beacon => WireIntentTag::Beacon,
        MsgType::DiscoveryAdvert => WireIntentTag::DiscoveryAdvert,
        MsgType::JoinReq => {
            let solicits_micro = JoinReq::decode(body)
                .map(|r| (r.cap_bitmap & CAP_JOIN_NEEDS_MICRO_ANCHOR) != 0)
                .unwrap_or(false);
            WireIntentTag::JoinReq { solicits_micro }
        }
        MsgType::JoinAck => WireIntentTag::JoinAck {
            from_micro: (hdr.flags_suite & FLAG_SYNC_SENDER_MICRO_ANCHOR) != 0,
        },
        MsgType::SyncCursorReq => {
            let target_micro = (hdr.flags_suite & FLAG_SYNC_MICRO_ANCHOR_PULL) != 0;
            let form = if body.len() == SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN {
                CursorReqForm::ScopeSackWatermark30
            } else if body.len() == SyncCursorReq::BODY_WITH_SCOPE_AND_SACK_LEN {
                CursorReqForm::ScopeSack26
            } else if body.len() == SyncCursorReq::BODY_WITH_SCOPE_LEN {
                CursorReqForm::Scope18
            } else {
                CursorReqForm::Len10
            };
            WireIntentTag::SyncCursorPull { target_micro, form }
        }
        MsgType::DataBundle => classify_data_bundle(hdr, body),
        MsgType::NegSyncFrame => {
            if let Some(&sub) = body.first() {
                if sub == NEG_SUBTYPE_IBLT_20 {
                    return WireIntentTag::UnfilteredIblt20Sync;
                }
                if sub == NEG_SUBTYPE_SCOPED_IBLT_20 {
                    return WireIntentTag::ScopedIblt20Sync;
                }
                if sub == NEG_SUBTYPE_RATELESS_IBLT {
                    return WireIntentTag::RatelessIbltSync;
                }
            }
            WireIntentTag::NegentropySync {
                inter_anchor: (hdr.flags_suite & FLAG_NEG_INTER_ANCHOR) != 0,
                ferry: (hdr.flags_suite & FLAG_NEG_FERRY) != 0,
            }
        }
        MsgType::DirectP2p => {
            if let Some(&sub) = body.first() {
                if sub == DIRECT_P2P_SUBTYPE_LINK_ACK {
                    WireIntentTag::UplinkLinkAck
                } else if sub == DIRECT_P2P_SUBTYPE_DATA {
                    WireIntentTag::DirectP2pData
                } else if sub == SUBTYPE_BODY_REQ {
                    WireIntentTag::BodyReqFrame
                } else if sub == SUBTYPE_BODY_CHUNK {
                    WireIntentTag::BodyChunkFrame
                } else {
                    WireIntentTag::Unknown
                }
            } else {
                WireIntentTag::Unknown
            }
        }
        MsgType::AppUplink => WireIntentTag::LeafAppUplink,
        MsgType::MailboxIndex
        | MsgType::ConfigEpoch
        | MsgType::PhyLease
        | MsgType::OwnerControl
        | MsgType::KemHandshake => WireIntentTag::Unknown,
    }
}

fn classify_data_bundle(hdr: &FrameHeader, body: &[u8]) -> WireIntentTag {
    if let Ok(bh) = DataBundleHeader::decode(body) {
        if (bh.flags & FLAG_CHUNK_RLNC) != 0 && (bh.flags & FLAG_CHUNKED) == 0 {
            return WireIntentTag::SackCodedRepair;
        }
    }
    if (hdr.flags_suite & FLAG_BUNDLE_INTER_ANCHOR) != 0 {
        return WireIntentTag::InterAnchorBundle;
    }
    let at_head = (hdr.flags_suite & FLAG_BUNDLE_AT_HEAD) != 0;
    if (hdr.flags_suite & FLAG_BUNDLE_MICRO_ANCHOR_PULL) != 0 {
        return WireIntentTag::MicroAnchorPullReply { at_head };
    }
    if (hdr.flags_suite & FLAG_BUNDLE_STATE_SYNC) != 0 {
        return WireIntentTag::PostBeaconDelta { state_sync: true };
    }
    let handoff_safe = (hdr.flags_suite & FLAG_BUNDLE_HANDOFF_SAFE) != 0;
    if hdr.dst_node == u32::MAX && !handoff_safe {
        return WireIntentTag::PostBeaconDelta { state_sync: false };
    }
    WireIntentTag::CoalescedCursorReply {
        handoff_safe,
        at_head,
    }
}

/// Classify raw `<= 237 B` wire bytes directly (e.g. post-hoc `SimEther` / Parquet telemetry).
/// Never panics on arbitrary or truncated byte slices.
pub fn classify_raw_wire_frame(bytes: &[u8]) -> WireIntentTag {
    if bytes.is_empty() || bytes.len() > MAX_INNER_MTU {
        return WireIntentTag::Unknown;
    }
    if matches!(
        bytes.len(),
        BEACON_MIN_LEN | BEACON_STD_LEN | BEACON_EXT_LEN
    ) && (bytes[0] & 0xF0) == 0x10
        && BeaconFrame::decode(bytes).is_ok()
    {
        return WireIntentTag::Beacon;
    }
    let (proto_ver, _, _) = unpack_ver_type(bytes[0]);
    if proto_ver == PROTO_VER_SCOPED_AEAD {
        return if decode_frame(HeaderProfile::ScopedAead, bytes).is_ok() {
            WireIntentTag::EncryptedOpaque {
                profile: HeaderProfile::ScopedAead,
            }
        } else {
            WireIntentTag::Unknown
        };
    }
    if let Ok((hdr, body)) = decode_frame(HeaderProfile::Baseline, bytes) {
        return classify_decoded_frame(&hdr, body);
    }
    WireIntentTag::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{encode_frame, DataBundleHeader};
    use crate::iblt::ScopeMask64;

    #[test]
    fn classifies_all_key_wire_intents_cleanly() {
        // 1. DirectP2pData vs UplinkLinkAck
        let mut frame = [0u8; MAX_INNER_MTU];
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
            &[DIRECT_P2P_SUBTYPE_LINK_ACK, 0, 0, 0, 0],
            &mut frame,
        )
        .unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::UplinkLinkAck
        );
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]).as_static_str(),
            "UplinkLinkAck"
        );

        let n = encode_frame(
            HeaderProfile::Baseline,
            &hdr_p2p,
            &[DIRECT_P2P_SUBTYPE_DATA, 0, 0, 0, 0],
            &mut frame,
        )
        .unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::DirectP2pData
        );

        // 2. 30 B SyncCursorReq with watermark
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

        // 3. Handoff-safe DataBundle vs SackCodedRepair
        let mut b_body = [0u8; 9];
        DataBundleHeader {
            cell_id: 1,
            base_seq: 3,
            flags: FLAG_CHUNK_RLNC,
            count: 2,
        }
        .encode(&mut b_body);
        let hdr_b = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 1,
            dst_node: u32::MAX,
            epoch: 1,
            flags_suite: 0x01 | FLAG_BUNDLE_HANDOFF_SAFE | FLAG_BUNDLE_AT_HEAD,
            scope_id: None,
        };
        let n = encode_frame(HeaderProfile::Baseline, &hdr_b, &b_body, &mut frame).unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::SackCodedRepair
        );

        DataBundleHeader {
            cell_id: 1,
            base_seq: 3,
            flags: 0,
            count: 2,
        }
        .encode(&mut b_body);
        let n = encode_frame(HeaderProfile::Baseline, &hdr_b, &b_body, &mut frame).unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::CoalescedCursorReply {
                handoff_safe: true,
                at_head: true,
            }
        );

        // 4. ScopedIblt20Sync
        let hdr_neg = FrameHeader {
            msg_type: MsgType::NegSyncFrame as u8,
            proto_ver: PROTO_VER_BASELINE,
            src_node: 1,
            dst_node: 2,
            epoch: 1,
            flags_suite: 0x01 | FLAG_NEG_INTER_ANCHOR,
            scope_id: None,
        };
        let n = encode_frame(
            HeaderProfile::Baseline,
            &hdr_neg,
            &[NEG_SUBTYPE_SCOPED_IBLT_20, 0, 0],
            &mut frame,
        )
        .unwrap();
        assert_eq!(
            classify_raw_wire_frame(&frame[..n]),
            WireIntentTag::ScopedIblt20Sync
        );
    }
}
