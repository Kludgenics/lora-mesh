//! Layer-2 vertical protocol-action module for Direct P2P data & Mailbox admission (`MA-61` Slice `5c-2e`).
//!
//! Pure `#![no_std]`, zero heap, zero floats, `#![forbid(unsafe_code)]`.
//! Zero `&mut AnchorBeaconedAgent` god-borrows, zero `.slot(...)` reach-ins,
//! flat guard-clause control flow (`<= 3` indent, `<= 60 L` per handler).

use crate::agent::link_tpc::encode_single_radio_tpc_snr_byte;
use crate::agent::{demod_snr_x4, record_retention_tier, u8_to_priority, PROTO_VER_SCOPED_AEAD};
use crate::codec::FrameHeader;
use crate::dtn::Priority;
use crate::mailbox::{drain_mailbox_epoch, insert_mailbox_generic, MailboxSlot, RepTier};
use crate::records::{RecordIndex, ScopedRecordStore, StorePolicy, TrustedRecordWitness};
use crate::toa::PhyModulation;
use crate::wire_intent::DecodedDirectData;

/// Read-only context for inbound `DirectP2p` data handling.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirectP2pCtx {
    pub node_uid: u32,
    pub enable_tpc: bool,
    pub is_concentrator: bool,
}

/// Action returned by [`on_rx_direct_data`] for the thin caller glue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectDataOutcome {
    Ignored,
    FetchBody {
        src_node: u32,
        event_id: u32,
        index: RecordIndex,
        prio: Priority,
    },
    Delivered {
        event_id: u32,
        index: RecordIndex,
        adr_tpc_byte: u8,
    },
}

/// Returns `true` iff a cached neighbor SNR justifies attempting direct P2P before anchor fallback.
#[inline]
pub(crate) const fn is_direct_p2p_eligible(
    neighbor_snr_x4: Option<i16>,
    base_phy: PhyModulation,
    margin_db_x4: i16,
) -> bool {
    let Some(snr) = neighbor_snr_x4 else {
        return false;
    };
    let eff_margin = if margin_db_x4 > 24 { margin_db_x4 } else { 24 };
    snr >= demod_snr_x4(base_phy).saturating_add(eff_margin)
}

/// Enforce HilltopAnchor per-epoch anti-DoS mailbox admission via [`insert_mailbox_generic`].
#[inline]
pub(crate) fn admit_mailbox_entry<const N: usize>(
    slots: &mut [Option<MailboxSlot>; N],
    sender_uid: u32,
    recipient_tag: u64,
    is_p0: bool,
    tier: RepTier,
) -> bool {
    insert_mailbox_generic(slots, sender_uid, recipient_tag, is_p0, tier)
}

/// Drain all per-epoch mailbox slots after `PostBeaconBroadcast` completes.
#[inline]
pub(crate) fn drain_epoch_mailbox<const N: usize>(slots: &mut [Option<MailboxSlot>; N]) {
    drain_mailbox_epoch(slots);
}

/// Narrow-borrow inbound `DirectP2p` data handler (`zero &mut AnchorBeaconedAgent`,
/// `zero .slot(...)` reach-ins).
pub(crate) fn on_rx_direct_data<const W: usize, const R: usize>(
    ctx: &DirectP2pCtx,
    snr_db_x4: i16,
    hdr: &FrameHeader,
    decoded: DecodedDirectData<'_>,
    sender_tier: RepTier,
    record_store: &mut ScopedRecordStore<W, R>,
) -> DirectDataOutcome {
    if hdr.dst_node != ctx.node_uid && hdr.dst_node != u32::MAX {
        return DirectDataOutcome::Ignored;
    }
    let event_id = decoded.event_id;
    let wire_prio = u8_to_priority(decoded.prio_flags);
    let idx = decoded.index;
    let rec_body = decoded.record_body;

    if !idx.is_tombstone() && rec_body.len() < idx.body_len as usize {
        if record_store.contains(&idx.record_id) {
            return DirectDataOutcome::Ignored;
        }
        let prio = if wire_prio == Priority::P2Backfill {
            Priority::P2Backfill
        } else if wire_prio == Priority::P0Sos || idx.is_priority_p0() {
            Priority::P0Sos
        } else {
            Priority::P1Standard
        };
        return DirectDataOutcome::FetchBody {
            src_node: hdr.src_node,
            event_id,
            index: idx,
            prio,
        };
    }

    let policy = if idx.is_latest_wins() {
        StorePolicy::LatestWins
    } else {
        StorePolicy::AppendOnly
    };
    let trusted = (hdr.proto_ver == PROTO_VER_SCOPED_AEAD || sender_tier == RepTier::Allowlisted)
        .then(TrustedRecordWitness::mint_for_verified_source);
    let tier = record_retention_tier(wire_prio, &idx, trusted);
    let _ = record_store.insert(idx, rec_body, policy, tier);
    let adr_tpc_byte = if ctx.enable_tpc && !ctx.is_concentrator {
        encode_single_radio_tpc_snr_byte(snr_db_x4)
    } else {
        0
    };
    DirectDataOutcome::Delivered {
        event_id,
        index: idx,
        adr_tpc_byte,
    }
}
