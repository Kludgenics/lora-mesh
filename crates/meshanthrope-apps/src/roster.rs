//! `NodeRosterApp` (`KIND_NODE_INFO = 1`, latest-wins per `origin_uid`).
//!
//! Encodes compact binary node identity/capability cards (`<= 115 B`, well within `237 B` LoRa MTU)
//! and maintains a bounded `256`-entry `NodeListView` tracking last-heard timestamps,
//! cell/direct provenance, and immediate-hop SNR.

use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use meshanthrope_core::identity::{CryptoHash, DeviceId, OwnerId};
use meshanthrope_core::reconcile::NodeRoleKind;

use crate::{
    board_target_from_u8, node_role_from_u8, AppError, DEFAULT_PEER_TABLE_CAP, KIND_NODE_INFO,
};

pub const NODE_INFO_SCHEMA_VER: u8 = 1;
pub const MAX_LONG_NAME_LEN: usize = 24;
pub const NODE_INFO_MIN_WIRE_LEN: usize = 75; // 1+1+2+1+1+4+1+0+32+32
pub const NODE_INFO_MAX_WIRE_LEN: usize = 115; // 75 + 24 + 16
/// Compact eager display stub (`10 B` vs `75–115 B` full `NodeInfoCard` with `64 B` pubkeys).
/// Synced eagerly in partial-sync bundles; full `NodeInfoCard` keys/long_name fetched lazily via `BODY_REQ`.
pub const ROSTER_STUB_WIRE_LEN: usize = 10;
const FLAG_HAS_OWNER_DIGEST: u8 = 0x01;

/// Compact `10 B` invariant-stripped display stub for eager roster sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RosterStub {
    pub version: u16,
    pub short_name: [u8; 4],
    pub board: BoardTarget,
    pub role: NodeRoleKind,
    pub flags: u8,
    pub key_fp: u8,
}

impl RosterStub {
    pub const WIRE_LEN: usize = ROSTER_STUB_WIRE_LEN;

    /// Derive a compact `10 B` stub from a full `NodeInfoCard`.
    pub const fn from_card(card: &NodeInfoCard) -> Self {
        let flags = if card.owner_id_digest.is_some() {
            FLAG_HAS_OWNER_DIGEST
        } else {
            0
        };
        let key_fp = card.ed25519_pk[0] ^ card.x25519_pk[0];
        Self {
            version: card.version,
            short_name: card.short_name,
            board: card.board,
            role: card.role,
            flags,
            key_fp,
        }
    }

    /// Encode into exactly `10 B`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if self.version == 0 {
            return Err(AppError::InvalidRequest);
        }
        if out.len() < ROSTER_STUB_WIRE_LEN {
            return Err(AppError::BufferTooSmall);
        }
        out[0..2].copy_from_slice(&self.version.to_le_bytes());
        out[2..6].copy_from_slice(&self.short_name);
        out[6] = self.board as u8;
        out[7] = self.role as u8;
        out[8] = self.flags;
        out[9] = self.key_fp;
        Ok(ROSTER_STUB_WIRE_LEN)
    }

    /// Decode from exactly `10 B`, validating board/role enums and non-zero version.
    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() != ROSTER_STUB_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        let version = u16::from_le_bytes([buf[0], buf[1]]);
        if version == 0 {
            return Err(AppError::InvalidRequest);
        }
        let mut short_name = [0u8; 4];
        short_name.copy_from_slice(&buf[2..6]);
        let board = board_target_from_u8(buf[6]).ok_or(AppError::InvalidEnumTag)?;
        let role = node_role_from_u8(buf[7]).ok_or(AppError::InvalidEnumTag)?;
        Ok(Self {
            version,
            short_name,
            board,
            role,
            flags: buf[8],
            key_fp: buf[9],
        })
    }
}

/// Compute the compact 16-byte owner digest embedded in `NodeInfoCard`.
pub fn owner_id_digest(owner_id: &OwnerId, hasher: &impl CryptoHash) -> [u8; 16] {
    let mut input = [0u8; 42];
    input[0..10].copy_from_slice(b"OWN-DIG-V1");
    input[10..42].copy_from_slice(&owner_id.0);
    let full = hasher.sha256(&input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[0..16]);
    out
}

/// Compact node identity & capability card (`KIND_NODE_INFO = 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeInfoCard {
    pub version: u16,
    pub short_name: [u8; 4],
    pub long_name: [u8; MAX_LONG_NAME_LEN],
    pub long_name_len: u8,
    pub board: BoardTarget,
    pub role: NodeRoleKind,
    pub ed25519_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub owner_id_digest: Option<[u8; 16]>,
}

impl NodeInfoCard {
    pub const KIND: u8 = KIND_NODE_INFO;

    /// Construct a validated `NodeInfoCard`. Rejects `long_name.len() > 24` or `version == 0`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        version: u16,
        short_name: [u8; 4],
        long_name: &[u8],
        board: BoardTarget,
        role: NodeRoleKind,
        ed25519_pk: [u8; 32],
        x25519_pk: [u8; 32],
        owner_id_digest: Option<[u8; 16]>,
    ) -> Result<Self, AppError> {
        if version == 0 {
            return Err(AppError::InvalidRequest);
        }
        if long_name.len() > MAX_LONG_NAME_LEN {
            return Err(AppError::FieldTooLong);
        }
        let mut buf = [0u8; MAX_LONG_NAME_LEN];
        buf[..long_name.len()].copy_from_slice(long_name);
        Ok(Self {
            version,
            short_name,
            long_name: buf,
            long_name_len: long_name.len() as u8,
            board,
            role,
            ed25519_pk,
            x25519_pk,
            owner_id_digest,
        })
    }

    pub fn long_name_bytes(&self) -> &[u8] {
        let len = (self.long_name_len as usize).min(MAX_LONG_NAME_LEN);
        &self.long_name[..len]
    }

    /// Derive the canonical 32-bit `node_uid` from `ed25519_pk`.
    pub fn derived_node_uid(&self, hasher: &impl CryptoHash) -> u32 {
        DeviceId(self.ed25519_pk).node_uid(hasher)
    }

    /// Verify that `origin_uid` matches `DeviceId(self.ed25519_pk).node_uid(hasher)`.
    pub fn verify_origin_uid(&self, origin_uid: u32, hasher: &impl CryptoHash) -> bool {
        self.ed25519_pk != [0u8; 32] && self.derived_node_uid(hasher) == origin_uid
    }

    pub fn encoded_len(&self) -> usize {
        let name_len = (self.long_name_len as usize).min(MAX_LONG_NAME_LEN);
        let owner_len = if self.owner_id_digest.is_some() {
            16
        } else {
            0
        };
        NODE_INFO_MIN_WIRE_LEN + name_len + owner_len
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if self.version == 0 {
            return Err(AppError::InvalidRequest);
        }
        let name_len = self.long_name_len as usize;
        if name_len > MAX_LONG_NAME_LEN {
            return Err(AppError::FieldTooLong);
        }
        let mut tail = name_len;
        let mut dirty = false;
        while tail < MAX_LONG_NAME_LEN {
            dirty |= self.long_name[tail] != 0;
            tail += 1;
        }
        if dirty {
            return Err(AppError::InvalidRequest);
        }
        let needed = self.encoded_len();
        if needed > MAX_LORA_PAYLOAD_BYTES {
            return Err(AppError::PayloadExceedsMtu);
        }
        if out.len() < needed {
            return Err(AppError::BufferTooSmall);
        }

        let mut flags = 0u8;
        if self.owner_id_digest.is_some() {
            flags |= FLAG_HAS_OWNER_DIGEST;
        }

        let mut pos = 0usize;
        out[pos] = NODE_INFO_SCHEMA_VER;
        pos += 1;
        out[pos] = flags;
        pos += 1;
        out[pos..pos + 2].copy_from_slice(&self.version.to_le_bytes());
        pos += 2;
        out[pos] = self.board as u8;
        pos += 1;
        out[pos] = self.role as u8;
        pos += 1;
        out[pos..pos + 4].copy_from_slice(&self.short_name);
        pos += 4;
        out[pos] = self.long_name_len;
        pos += 1;
        out[pos..pos + name_len].copy_from_slice(&self.long_name[..name_len]);
        pos += name_len;
        out[pos..pos + 32].copy_from_slice(&self.ed25519_pk);
        pos += 32;
        out[pos..pos + 32].copy_from_slice(&self.x25519_pk);
        pos += 32;
        if let Some(digest) = &self.owner_id_digest {
            out[pos..pos + 16].copy_from_slice(digest);
            pos += 16;
        }
        Ok(pos)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() < NODE_INFO_MIN_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        if buf.len() > MAX_LORA_PAYLOAD_BYTES {
            return Err(AppError::PayloadExceedsMtu);
        }
        if buf[0] != NODE_INFO_SCHEMA_VER {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let flags = buf[1];
        if (flags & !FLAG_HAS_OWNER_DIGEST) != 0 {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let version = u16::from_le_bytes([buf[2], buf[3]]);
        if version == 0 {
            return Err(AppError::InvalidRequest);
        }
        let board = board_target_from_u8(buf[4]).ok_or(AppError::InvalidEnumTag)?;
        let role = node_role_from_u8(buf[5]).ok_or(AppError::InvalidEnumTag)?;
        let short_name = [buf[6], buf[7], buf[8], buf[9]];
        let long_name_len = buf[10];
        if (long_name_len as usize) > MAX_LONG_NAME_LEN {
            return Err(AppError::FieldTooLong);
        }
        let has_owner = (flags & FLAG_HAS_OWNER_DIGEST) != 0;
        let expected_len =
            NODE_INFO_MIN_WIRE_LEN + (long_name_len as usize) + if has_owner { 16 } else { 0 };
        if buf.len() != expected_len {
            return Err(AppError::TruncatedInput);
        }

        let mut pos = 11usize;
        let mut long_name = [0u8; MAX_LONG_NAME_LEN];
        long_name[..long_name_len as usize]
            .copy_from_slice(&buf[pos..pos + long_name_len as usize]);
        pos += long_name_len as usize;

        let mut ed25519_pk = [0u8; 32];
        ed25519_pk.copy_from_slice(&buf[pos..pos + 32]);
        pos += 32;

        let mut x25519_pk = [0u8; 32];
        x25519_pk.copy_from_slice(&buf[pos..pos + 32]);
        pos += 32;

        let owner_id_digest = if has_owner {
            let mut dig = [0u8; 16];
            dig.copy_from_slice(&buf[pos..pos + 16]);
            Some(dig)
        } else {
            None
        };

        Ok(Self {
            version,
            short_name,
            long_name,
            long_name_len,
            board,
            role,
            ed25519_pk,
            x25519_pk,
            owner_id_digest,
        })
    }
}

/// How a peer's `NodeInfoCard` was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeardProvenance {
    /// Observed directly over 1-hop RF.
    Direct,
    /// Reconciled via an anchor cell ID.
    ViaCell(u32),
}

/// Single entry inside [`NodeListView`] — the Single Source of Truth (SSOT) for a peer's
/// verified identity card (`NodeInfoCard`), rotated `KeyAnnounceRecord` key epoch/validity,
/// and last-heard provenance/SNR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeListEntry {
    pub origin_uid: u32,
    pub card: NodeInfoCard,
    pub key_epoch: u16,
    pub key_valid_until_s: u64,
    pub last_heard_ms: u64,
    pub provenance: HeardProvenance,
    pub last_snr_db_x4: Option<i16>,
}

/// Result of inserting or updating a peer in [`NodeListView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterUpdateOutcome {
    Inserted,
    Superseded { old_version: u16 },
    Refreshed,
    EvictedOldest { evicted_uid: u32 },
}

/// Bounded `256`-entry latest-wins roster view (`#![no_std]`, zero heap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeListView<const CAP: usize = DEFAULT_PEER_TABLE_CAP> {
    entries: [Option<NodeListEntry>; CAP],
    count: usize,
    evictions: u32,
    stale_rejects: u32,
}

impl<const CAP: usize> Default for NodeListView<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> NodeListView<CAP> {
    pub const fn new() -> Self {
        Self {
            entries: [None; CAP],
            count: 0,
            evictions: 0,
            stale_rejects: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub const fn evictions(&self) -> u32 {
        self.evictions
    }

    pub const fn stale_rejects(&self) -> u32 {
        self.stale_rejects
    }

    /// Clear all roster entries and counters atomically (`AGENTS.md` §5.4).
    pub fn reset(&mut self) {
        let mut i = 0;
        while i < CAP {
            self.entries[i] = None;
            i += 1;
        }
        self.count = 0;
        self.evictions = 0;
        self.stale_rejects = 0;
    }

    pub fn get(&self, origin_uid: u32) -> Option<&NodeListEntry> {
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = &self.entries[i] {
                if entry.origin_uid == origin_uid {
                    return Some(entry);
                }
            }
            i += 1;
        }
        None
    }

    pub fn iter(&self) -> impl Iterator<Item = &NodeListEntry> {
        self.entries.iter().filter_map(|slot| slot.as_ref())
    }

    /// Upsert a `NodeInfoCard` with strict latest-wins version monotonicity per `origin_uid`.
    pub fn upsert(
        &mut self,
        origin_uid: u32,
        card: NodeInfoCard,
        now_ms: u64,
        provenance: HeardProvenance,
        snr_db_x4: Option<i16>,
    ) -> Result<RosterUpdateOutcome, AppError> {
        if CAP == 0 {
            return Err(AppError::TableFull);
        }

        // 1. Check for existing origin_uid.
        let mut empty_idx: Option<usize> = None;
        let mut i = 0;
        while i < CAP {
            match &mut self.entries[i] {
                Some(existing) if existing.origin_uid == origin_uid => {
                    if card.version < existing.card.version {
                        self.stale_rejects = self.stale_rejects.saturating_add(1);
                        return Err(AppError::StaleVersion);
                    }
                    if card.version == existing.card.version {
                        // Same version: refresh observation metadata without overwriting keys/card.
                        if now_ms >= existing.last_heard_ms {
                            existing.last_heard_ms = now_ms;
                            existing.provenance = provenance;
                            if snr_db_x4.is_some() {
                                existing.last_snr_db_x4 = snr_db_x4;
                            }
                        }
                        return Ok(RosterUpdateOutcome::Refreshed);
                    }
                    let old_version = existing.card.version;
                    let preserved_key_epoch = existing.key_epoch;
                    let preserved_key_valid = existing.key_valid_until_s;
                    let preserved_x25519 = existing.card.x25519_pk;
                    let mut updated_card = card;
                    // Never let an older NodeInfoCard downgrade a key rotated via KeyAnnounceRecord.
                    if preserved_key_epoch > 0 {
                        updated_card.x25519_pk = preserved_x25519;
                    }
                    *existing = NodeListEntry {
                        origin_uid,
                        card: updated_card,
                        key_epoch: preserved_key_epoch,
                        key_valid_until_s: preserved_key_valid,
                        last_heard_ms: now_ms,
                        provenance,
                        last_snr_db_x4: snr_db_x4,
                    };
                    return Ok(RosterUpdateOutcome::Superseded { old_version });
                }
                None if empty_idx.is_none() => {
                    empty_idx = Some(i);
                }
                _ => {}
            }
            i += 1;
        }

        // 2. Insert into free slot if available.
        if let Some(slot_idx) = empty_idx {
            self.entries[slot_idx] = Some(NodeListEntry {
                origin_uid,
                card,
                key_epoch: 0,
                key_valid_until_s: 0,
                last_heard_ms: now_ms,
                provenance,
                last_snr_db_x4: snr_db_x4,
            });
            self.count += 1;
            return Ok(RosterUpdateOutcome::Inserted);
        }

        // 3. Deterministic LRU eviction by oldest `last_heard_ms` (tie-break: lowest `origin_uid`).
        let mut victim_idx = 0usize;
        let mut victim_ts = u64::MAX;
        let mut victim_uid = u32::MAX;
        let mut j = 0;
        while j < CAP {
            if let Some(entry) = &self.entries[j] {
                if entry.last_heard_ms < victim_ts
                    || (entry.last_heard_ms == victim_ts && entry.origin_uid < victim_uid)
                {
                    victim_idx = j;
                    victim_ts = entry.last_heard_ms;
                    victim_uid = entry.origin_uid;
                }
            }
            j += 1;
        }
        self.entries[victim_idx] = Some(NodeListEntry {
            origin_uid,
            card,
            key_epoch: 0,
            key_valid_until_s: 0,
            last_heard_ms: now_ms,
            provenance,
            last_snr_db_x4: snr_db_x4,
        });
        self.evictions = self.evictions.saturating_add(1);
        Ok(RosterUpdateOutcome::EvictedOldest {
            evicted_uid: victim_uid,
        })
    }

    /// Upsert verified Ed25519 + X25519 keys from a `KeyAnnounceRecord` directly into the
    /// authoritative [`NodeListView`] SSOT (no duplicate peer key table).
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_verified_keys(
        &mut self,
        origin_uid: u32,
        ed25519_pk: [u8; 32],
        x25519_pk: [u8; 32],
        key_epoch: u16,
        valid_until_s: u64,
        now_ms: u64,
    ) -> Result<RosterUpdateOutcome, AppError> {
        if CAP == 0 {
            return Err(AppError::TableFull);
        }

        let mut empty_idx: Option<usize> = None;
        let mut i = 0;
        while i < CAP {
            match &mut self.entries[i] {
                Some(existing) if existing.origin_uid == origin_uid => {
                    if key_epoch <= existing.key_epoch {
                        self.stale_rejects = self.stale_rejects.saturating_add(1);
                        return Err(AppError::StaleVersion);
                    }
                    let old_epoch = existing.key_epoch;
                    existing.card.ed25519_pk = ed25519_pk;
                    existing.card.x25519_pk = x25519_pk;
                    existing.key_epoch = key_epoch;
                    existing.key_valid_until_s = valid_until_s;
                    if now_ms >= existing.last_heard_ms {
                        existing.last_heard_ms = now_ms;
                    }
                    return Ok(RosterUpdateOutcome::Superseded {
                        old_version: old_epoch,
                    });
                }
                None if empty_idx.is_none() => empty_idx = Some(i),
                _ => {}
            }
            i += 1;
        }

        let placeholder_card = NodeInfoCard {
            version: 0,
            short_name: *b"KEY?",
            long_name: [0u8; MAX_LONG_NAME_LEN],
            long_name_len: 0,
            board: BoardTarget::XiaoNrf52840Sx1262,
            role: NodeRoleKind::BatteryLeaf,
            ed25519_pk,
            x25519_pk,
            owner_id_digest: None,
        };
        let new_entry = NodeListEntry {
            origin_uid,
            card: placeholder_card,
            key_epoch,
            key_valid_until_s: valid_until_s,
            last_heard_ms: now_ms,
            provenance: HeardProvenance::Direct,
            last_snr_db_x4: None,
        };

        if let Some(slot_idx) = empty_idx {
            self.entries[slot_idx] = Some(new_entry);
            self.count += 1;
            return Ok(RosterUpdateOutcome::Inserted);
        }

        // Deterministic LRU eviction by oldest `last_heard_ms` (tie-break: lowest `origin_uid`).
        let mut victim_idx = 0usize;
        let mut victim_ts = u64::MAX;
        let mut victim_uid = u32::MAX;
        let mut j = 0;
        while j < CAP {
            if let Some(entry) = &self.entries[j] {
                if entry.last_heard_ms < victim_ts
                    || (entry.last_heard_ms == victim_ts && entry.origin_uid < victim_uid)
                {
                    victim_idx = j;
                    victim_ts = entry.last_heard_ms;
                    victim_uid = entry.origin_uid;
                }
            }
            j += 1;
        }
        self.entries[victim_idx] = Some(new_entry);
        self.evictions = self.evictions.saturating_add(1);
        Ok(RosterUpdateOutcome::EvictedOldest {
            evicted_uid: victim_uid,
        })
    }

    /// Prune entries older than `max_age_ms` relative to `now_ms`.
    pub fn prune_expired(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let mut pruned = 0usize;
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = &self.entries[i] {
                if now_ms.saturating_sub(entry.last_heard_ms) > max_age_ms {
                    self.entries[i] = None;
                    self.count -= 1;
                    pruned += 1;
                }
            }
            i += 1;
        }
        pruned
    }
}

/// Application owner for `KIND_NODE_INFO = 1` cards and the bounded `NodeListView`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeRosterApp<const CAP: usize = DEFAULT_PEER_TABLE_CAP> {
    view: NodeListView<CAP>,
}

impl<const CAP: usize> Default for NodeRosterApp<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> NodeRosterApp<CAP> {
    pub const KIND: u8 = KIND_NODE_INFO;

    pub const fn new() -> Self {
        Self {
            view: NodeListView::new(),
        }
    }

    pub const fn view(&self) -> &NodeListView<CAP> {
        &self.view
    }

    pub fn view_mut(&mut self) -> &mut NodeListView<CAP> {
        &mut self.view
    }

    pub fn reset(&mut self) {
        self.view.reset();
    }

    /// Encode a `NodeInfoCard` into `out` for uplink/reconciliation as `KIND_NODE_INFO`.
    pub fn encode_card(&self, card: &NodeInfoCard, out: &mut [u8]) -> Result<usize, AppError> {
        card.encode(out)
    }

    /// Decode a `NodeInfoCard` payload, optionally binding `origin_uid` to `DeviceId(ed25519_pk).node_uid(hasher)`,
    /// and apply latest-wins update to the bounded `NodeListView`.
    pub fn ingest_verified_payload(
        &mut self,
        origin_uid: u32,
        payload: &[u8],
        now_ms: u64,
        provenance: HeardProvenance,
        snr_db_x4: Option<i16>,
        hasher: &impl CryptoHash,
    ) -> Result<RosterUpdateOutcome, AppError> {
        let card = NodeInfoCard::decode(payload)?;
        if !card.verify_origin_uid(origin_uid, hasher) {
            return Err(AppError::OriginUidMismatch);
        }
        self.view
            .upsert(origin_uid, card, now_ms, provenance, snr_db_x4)
    }

    /// Decode and upsert without checking `origin_uid == DeviceId::node_uid` (for unauthenticated/legacy hints).
    pub fn ingest_unverified_payload(
        &mut self,
        origin_uid: u32,
        payload: &[u8],
        now_ms: u64,
        provenance: HeardProvenance,
        snr_db_x4: Option<i16>,
    ) -> Result<RosterUpdateOutcome, AppError> {
        let card = NodeInfoCard::decode(payload)?;
        self.view
            .upsert(origin_uid, card, now_ms, provenance, snr_db_x4)
    }

    pub fn prune_expired(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        self.view.prune_expired(now_ms, max_age_ms)
    }
}
