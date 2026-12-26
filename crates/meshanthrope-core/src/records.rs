//! Generic, schema-blind `#![no_std]` scoped record index, envelope, body-fetch codec,
//! and fixed-capacity `ScopedRecordStore` (append-only & supersede-by-key latest-wins).
//!
//! Zero heap, `#![forbid(unsafe_code)]`, integer-only math. Application schemas (`NodeInfo`,
//! `MessageBoard`, `Location`, `KeyExchange`, `TelemetryRpc`) live outside `meshanthrope-core`.
//!
//! Spec: `docs/22-mesh-data-records-and-stores.md`
//! Formal: `kani_proofs.rs` (`proof_record_index_codec_roundtrip_and_bounds`,
//!                           `proof_scoped_record_store_latest_wins_monotonic`,
//!                           `proof_scoped_record_store_arena_compaction_and_eviction`)

use crate::codec::{BufferTooSmall, CodecError, FramePayloadWriter, MAX_INNER_MTU};
use crate::identity::CryptoHash;

/// Minimum wire length of a `RecordIndex` (no optional `key`/`version` or `recipient_tag`).
pub const RECORD_INDEX_MIN_LEN: usize = 32;
/// Maximum wire length of a `RecordIndex` (with `key`, `version`, and `recipient_tag`).
pub const RECORD_INDEX_MAX_LEN: usize = 42;
/// Minimum compact bundle wire length (`1 B` compact_flags + `4 B` origin + `2 B` ts_delta16 + `1 B` kind + `1 B` flags + `1 B` body_len8 = `10 B`).
pub const RECORD_INDEX_COMPACT_MIN_LEN: usize = 10;
/// Maximum compact bundle wire length (`1 + 4 + 4 + 1 + 4 + 1 + 2 + 6 + 4 = 27 B`).
pub const RECORD_INDEX_COMPACT_MAX_LEN: usize = 27;
/// Small-body inline threshold (`<= 160 B` bodies ride inline in broadcast `DataBundle`s,
/// eliminating unicast `BODY_REQ`/`BODY_CHUNK` storms for NodeInfo, Chat, KeyAnnounce, DM, and TelemetryResp).
pub const INLINE_BODY_MAX_LEN: usize = 160;
/// Maximum supported record body size across single-frame and multi-chunk `BODY_CHUNK` transfer.
pub const MAX_RECORD_BODY_BYTES: usize = 512;

const COMPACT_FLAG_SAME_SCOPE: u8 = 0x01;
const COMPACT_FLAG_DELTA_TS16: u8 = 0x02;
const COMPACT_FLAG_BODY_LEN8: u8 = 0x04;

/// Fixed wire length of a `BODY_REQ` control payload (`1 + 16 + 1 + 2 = 20 B`).
pub const BODY_REQ_LEN: usize = 20;
/// Fixed wire header length of a `BODY_CHUNK` payload (`1 + 16 + 1 + 1 + 2 = 21 B`).
pub const BODY_CHUNK_HDR_LEN: usize = 21;

/// Subtype byte for `BODY_REQ` frames carried over `DataBundle` / `DirectP2p`.
pub const SUBTYPE_BODY_REQ: u8 = 0xB1;
/// Subtype byte for `BODY_CHUNK` frames carried over `DataBundle` / `DirectP2p`.
pub const SUBTYPE_BODY_CHUNK: u8 = 0xB2;
/// Subtype byte for inline record frames (`RecordIndex` + optional `<= 48 B` or frame-fit body).
pub const SUBTYPE_RECORD_INLINE: u8 = 0xB3;

/// `RecordIndex.flags` bit 0: `key` (4 B) and `version` (2 B) are present on wire.
pub const RECORD_FLAG_HAS_KEY: u8 = 0x01;
/// `RecordIndex.flags` bit 1: `recipient_tag` (4 B) is present on wire.
pub const RECORD_FLAG_HAS_RECIPIENT: u8 = 0x02;
/// `RecordIndex.flags` bit 2: body is AEAD-encrypted (opaque to anchors).
pub const RECORD_FLAG_ENCRYPTED: u8 = 0x04;
/// `RecordIndex.flags` bit 3: body/index carries cryptographic authentication.
pub const RECORD_FLAG_AUTHENTICATED: u8 = 0x08;
/// `RecordIndex.flags` bit 4: record is a tombstone superseding prior versions of `(origin, kind, scope, key)`.
pub const RECORD_FLAG_TOMBSTONE: u8 = 0x10;
/// `RecordIndex.flags` bit 5: small body is carried inline alongside the index.
pub const RECORD_FLAG_INLINE_BODY: u8 = 0x20;
/// `RecordIndex.flags` bit 6: store policy is latest-wins (`StorePolicy::LatestWins`).
pub const RECORD_FLAG_LATEST_WINS: u8 = 0x40;
/// `RecordIndex.flags` bit 7: high-priority (`P0`) record.
pub const RECORD_FLAG_PRIORITY_P0: u8 = 0x80;

/// Retention/update policy for a stored record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StorePolicy {
    /// Append-only record (e.g., group chat message, telemetry event, DM).
    AppendOnly = 0,
    /// Latest-wins per `(origin_uid, kind, scope_id, key)` with monotonic `version`.
    LatestWins = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    TruncatedInput,
    BufferTooSmall,
    BodyTooLarge,
    StaleVersion,
    DuplicateRecord,
    StoreFull,
    NotFound,
    InvalidChunk,
    Codec(CodecError),
}

impl From<CodecError> for RecordError {
    fn from(value: CodecError) -> Self {
        Self::Codec(value)
    }
}

impl From<BufferTooSmall> for RecordError {
    fn from(_: BufferTooSmall) -> Self {
        Self::BufferTooSmall
    }
}

/// Loop-free 128-bit equality for 16-byte `record_id` digests (avoids `memcmp` loops on MCUs and CBMC).
#[inline]
pub const fn record_id_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    u128::from_le_bytes(*a) == u128::from_le_bytes(*b)
}

/// Compact, schema-blind record index reconciled across anchors, ferries, and leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordIndex {
    pub origin_uid: u32,
    pub ts_delta_ms: u32,
    pub scope_id: u32,
    pub key: u32,
    pub recipient_tag: u32,
    pub version: u16,
    pub body_len: u16,
    pub record_id: [u8; 16],
    pub kind: u8,
    pub flags: u8,
}

impl RecordIndex {
    pub const EMPTY: Self = Self {
        record_id: [0u8; 16],
        origin_uid: 0,
        ts_delta_ms: 0,
        kind: 0,
        scope_id: 0,
        key: 0,
        version: 0,
        recipient_tag: 0,
        flags: 0,
        body_len: 0,
    };

    /// Start building a validated [`RecordIndex`] enforcing flag/key/recipient/inline-length consistency.
    pub const fn builder(
        origin_uid: u32,
        ts_delta_ms: u32,
        kind: u8,
        scope_id: u32,
    ) -> RecordIndexBuilder {
        RecordIndexBuilder::new(origin_uid, ts_delta_ms, kind, scope_id)
    }

    /// Derive deterministic 16-byte `record_id = Trunc128(SHA256(origin_uid || kind || scope_id || key || version))`.
    pub fn compute_record_id(
        origin_uid: u32,
        kind: u8,
        scope_id: u32,
        key: u32,
        version: u16,
        hasher: &impl CryptoHash,
    ) -> [u8; 16] {
        let mut pre = [0u8; 15];
        pre[0..4].copy_from_slice(&origin_uid.to_le_bytes());
        pre[4] = kind;
        pre[5..9].copy_from_slice(&scope_id.to_le_bytes());
        pre[9..13].copy_from_slice(&key.to_le_bytes());
        pre[13..15].copy_from_slice(&version.to_le_bytes());
        let digest = hasher.sha256(&pre);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }

    pub const fn has_key(&self) -> bool {
        (self.flags & RECORD_FLAG_HAS_KEY) != 0
    }

    pub const fn has_recipient(&self) -> bool {
        (self.flags & RECORD_FLAG_HAS_RECIPIENT) != 0
    }

    pub const fn is_encrypted(&self) -> bool {
        (self.flags & RECORD_FLAG_ENCRYPTED) != 0
    }

    pub const fn is_tombstone(&self) -> bool {
        (self.flags & RECORD_FLAG_TOMBSTONE) != 0
    }

    pub const fn is_inline_body(&self) -> bool {
        (self.flags & RECORD_FLAG_INLINE_BODY) != 0
    }

    pub const fn is_latest_wins(&self) -> bool {
        (self.flags & RECORD_FLAG_LATEST_WINS) != 0
    }

    pub const fn is_priority_p0(&self) -> bool {
        (self.flags & RECORD_FLAG_PRIORITY_P0) != 0
    }

    pub const fn is_authenticated(&self) -> bool {
        (self.flags & RECORD_FLAG_AUTHENTICATED) != 0
    }

    pub const fn is_addressed_to(&self, uid: u32) -> bool {
        self.has_recipient() && self.recipient_tag == uid
    }

    pub const fn wire_len(&self) -> usize {
        let mut n = RECORD_INDEX_MIN_LEN;
        if self.has_key() {
            n += 6;
        }
        if self.has_recipient() {
            n += 4;
        }
        n
    }

    /// Encode this `RecordIndex` into `out` (`32..=42 B`, always `<= MAX_INNER_MTU`).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, RecordError> {
        if (self.body_len as usize) > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        if (!self.has_key() && (self.key != 0 || self.version != 0))
            || (!self.has_recipient() && self.recipient_tag != 0)
        {
            return Err(RecordError::InvalidChunk);
        }
        let need = self.wire_len();
        if out.len() < need {
            return Err(RecordError::BufferTooSmall);
        }
        out[0..16].copy_from_slice(&self.record_id);
        out[16..20].copy_from_slice(&self.origin_uid.to_le_bytes());
        out[20..24].copy_from_slice(&self.ts_delta_ms.to_le_bytes());
        out[24] = self.kind;
        out[25..29].copy_from_slice(&self.scope_id.to_le_bytes());
        out[29] = self.flags;
        out[30..32].copy_from_slice(&self.body_len.to_le_bytes());
        let mut off = RECORD_INDEX_MIN_LEN;
        if self.has_key() {
            out[off..off + 4].copy_from_slice(&self.key.to_le_bytes());
            out[off + 4..off + 6].copy_from_slice(&self.version.to_le_bytes());
            off += 6;
        }
        if self.has_recipient() {
            out[off..off + 4].copy_from_slice(&self.recipient_tag.to_le_bytes());
            off += 4;
        }
        Ok(off)
    }

    /// Decode a `RecordIndex` from `buf`, returning `(index, bytes_consumed)`.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), RecordError> {
        if buf.len() < RECORD_INDEX_MIN_LEN {
            return Err(RecordError::TruncatedInput);
        }
        let mut record_id = [0u8; 16];
        record_id.copy_from_slice(&buf[0..16]);
        let origin_uid = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let ts_delta_ms = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let kind = buf[24];
        let scope_id = u32::from_le_bytes([buf[25], buf[26], buf[27], buf[28]]);
        let flags = buf[29];
        let body_len = u16::from_le_bytes([buf[30], buf[31]]);
        if (body_len as usize) > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        let has_key = (flags & RECORD_FLAG_HAS_KEY) != 0;
        let has_recipient = (flags & RECORD_FLAG_HAS_RECIPIENT) != 0;
        let mut need = RECORD_INDEX_MIN_LEN;
        if has_key {
            need += 6;
        }
        if has_recipient {
            need += 4;
        }
        if buf.len() < need {
            return Err(RecordError::TruncatedInput);
        }
        let mut off = RECORD_INDEX_MIN_LEN;
        let (key, version) = if has_key {
            let k = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let v = u16::from_le_bytes([buf[off + 4], buf[off + 5]]);
            off += 6;
            (k, v)
        } else {
            (0, 0)
        };
        let recipient_tag = if has_recipient {
            let r = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            off += 4;
            r
        } else {
            0
        };
        Ok((
            Self {
                record_id,
                origin_uid,
                ts_delta_ms,
                kind,
                scope_id,
                key,
                version,
                recipient_tag,
                flags,
                body_len,
            },
            off,
        ))
    }

    /// Encode this `RecordIndex` in lossless compact form (`10..=27 B`) for `DataBundle` packing:
    /// omits the 16 B `record_id` (recomputed on decode when `record_id == compute_record_id`),
    /// omits `scope_id` (4 B) when equal to `prev_scope_id`, delta-encodes `ts_delta_ms` as `u16`
    /// when within `0..=65535` of `prev_ts_delta_ms`, and encodes `body_len <= 255` in 1 byte.
    /// Returns `Ok(None)` if `self.record_id` is custom (not derived by `compute_record_id`),
    /// signaling the caller to fall back to canonical `encode()`.
    pub fn encode_compact(
        &self,
        prev_scope_id: Option<u32>,
        prev_ts_delta_ms: Option<u32>,
        hasher: &impl CryptoHash,
        out: &mut [u8],
    ) -> Result<Option<usize>, RecordError> {
        if (self.body_len as usize) > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        if (!self.has_key() && (self.key != 0 || self.version != 0))
            || (!self.has_recipient() && self.recipient_tag != 0)
        {
            return Err(RecordError::InvalidChunk);
        }
        let derived = Self::compute_record_id(
            self.origin_uid,
            self.kind,
            self.scope_id,
            self.key,
            self.version,
            hasher,
        );
        if self.record_id != derived {
            return Ok(None);
        }

        let same_scope = prev_scope_id == Some(self.scope_id);
        let delta_ts = prev_ts_delta_ms.and_then(|prev| {
            self.ts_delta_ms
                .checked_sub(prev)
                .and_then(|d| u16::try_from(d).ok())
        });
        let len8 = self.body_len <= u8::MAX as u16;

        let mut cflags = 0u8;
        if same_scope {
            cflags |= COMPACT_FLAG_SAME_SCOPE;
        }
        if delta_ts.is_some() {
            cflags |= COMPACT_FLAG_DELTA_TS16;
        }
        if len8 {
            cflags |= COMPACT_FLAG_BODY_LEN8;
        }

        let need = 1
            + 4
            + if delta_ts.is_some() { 2 } else { 4 }
            + 1
            + if same_scope { 0 } else { 4 }
            + 1
            + if len8 { 1 } else { 2 }
            + if self.has_key() { 6 } else { 0 }
            + if self.has_recipient() { 4 } else { 0 };
        if out.len() < need {
            return Err(RecordError::BufferTooSmall);
        }

        let mut off = 0usize;
        out[off] = cflags;
        off += 1;
        out[off..off + 4].copy_from_slice(&self.origin_uid.to_le_bytes());
        off += 4;
        if let Some(d16) = delta_ts {
            out[off..off + 2].copy_from_slice(&d16.to_le_bytes());
            off += 2;
        } else {
            out[off..off + 4].copy_from_slice(&self.ts_delta_ms.to_le_bytes());
            off += 4;
        }
        out[off] = self.kind;
        off += 1;
        if !same_scope {
            out[off..off + 4].copy_from_slice(&self.scope_id.to_le_bytes());
            off += 4;
        }
        out[off] = self.flags;
        off += 1;
        if len8 {
            out[off] = self.body_len as u8;
            off += 1;
        } else {
            out[off..off + 2].copy_from_slice(&self.body_len.to_le_bytes());
            off += 2;
        }
        if self.has_key() {
            out[off..off + 4].copy_from_slice(&self.key.to_le_bytes());
            out[off + 4..off + 6].copy_from_slice(&self.version.to_le_bytes());
            off += 6;
        }
        if self.has_recipient() {
            out[off..off + 4].copy_from_slice(&self.recipient_tag.to_le_bytes());
            off += 4;
        }
        Ok(Some(off))
    }

    /// Decode a compact `RecordIndex` encoded by [`Self::encode_compact`], deterministically
    /// reconstructing `record_id` via `compute_record_id`.
    pub fn decode_compact(
        buf: &[u8],
        prev_scope_id: Option<u32>,
        prev_ts_delta_ms: Option<u32>,
        hasher: &impl CryptoHash,
    ) -> Result<(Self, usize), RecordError> {
        if buf.len() < RECORD_INDEX_COMPACT_MIN_LEN {
            return Err(RecordError::TruncatedInput);
        }
        let cflags = buf[0];
        if (cflags & !(COMPACT_FLAG_SAME_SCOPE | COMPACT_FLAG_DELTA_TS16 | COMPACT_FLAG_BODY_LEN8))
            != 0
        {
            return Err(RecordError::InvalidChunk);
        }
        let same_scope = (cflags & COMPACT_FLAG_SAME_SCOPE) != 0;
        let delta_ts = (cflags & COMPACT_FLAG_DELTA_TS16) != 0;
        let len8 = (cflags & COMPACT_FLAG_BODY_LEN8) != 0;

        let mut off = 1usize;
        if buf.len() < off + 4 {
            return Err(RecordError::TruncatedInput);
        }
        let origin_uid = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        off += 4;

        let ts_delta_ms = if delta_ts {
            let prev = prev_ts_delta_ms.ok_or(RecordError::TruncatedInput)?;
            if buf.len() < off + 2 {
                return Err(RecordError::TruncatedInput);
            }
            let d16 = u16::from_le_bytes([buf[off], buf[off + 1]]) as u32;
            off += 2;
            prev.wrapping_add(d16)
        } else {
            if buf.len() < off + 4 {
                return Err(RecordError::TruncatedInput);
            }
            let ts = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            off += 4;
            ts
        };

        if buf.len() < off + 1 {
            return Err(RecordError::TruncatedInput);
        }
        let kind = buf[off];
        off += 1;

        let scope_id = if same_scope {
            prev_scope_id.ok_or(RecordError::TruncatedInput)?
        } else {
            if buf.len() < off + 4 {
                return Err(RecordError::TruncatedInput);
            }
            let s = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            off += 4;
            s
        };

        if buf.len() < off + 1 {
            return Err(RecordError::TruncatedInput);
        }
        let flags = buf[off];
        off += 1;

        let body_len = if len8 {
            if buf.len() < off + 1 {
                return Err(RecordError::TruncatedInput);
            }
            let n = buf[off] as u16;
            off += 1;
            n
        } else {
            if buf.len() < off + 2 {
                return Err(RecordError::TruncatedInput);
            }
            let n = u16::from_le_bytes([buf[off], buf[off + 1]]);
            off += 2;
            n
        };
        if (body_len as usize) > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }

        let has_key = (flags & RECORD_FLAG_HAS_KEY) != 0;
        let has_recipient = (flags & RECORD_FLAG_HAS_RECIPIENT) != 0;
        let (key, version) = if has_key {
            if buf.len() < off + 6 {
                return Err(RecordError::TruncatedInput);
            }
            let k = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let v = u16::from_le_bytes([buf[off + 4], buf[off + 5]]);
            off += 6;
            (k, v)
        } else {
            (0, 0)
        };
        let recipient_tag = if has_recipient {
            if buf.len() < off + 4 {
                return Err(RecordError::TruncatedInput);
            }
            let r = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            off += 4;
            r
        } else {
            0
        };

        let record_id = Self::compute_record_id(origin_uid, kind, scope_id, key, version, hasher);
        Ok((
            Self {
                record_id,
                origin_uid,
                ts_delta_ms,
                kind,
                scope_id,
                key,
                version,
                recipient_tag,
                flags,
                body_len,
            },
            off,
        ))
    }
}

/// Bounded `#![no_std]` record delivery envelope carrying `RecordIndex` + up to `MAX_RECORD_BODY_BYTES` (`512 B`) body bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordEnvelope {
    pub index: RecordIndex,
    pub body: [u8; MAX_RECORD_BODY_BYTES],
    pub body_len: u16,
}

impl RecordEnvelope {
    pub const EMPTY: Self = Self {
        index: RecordIndex::EMPTY,
        body: [0u8; MAX_RECORD_BODY_BYTES],
        body_len: 0,
    };

    pub fn new(mut index: RecordIndex, body: &[u8]) -> Result<Self, RecordError> {
        if body.len() > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        let mut buf = [0u8; MAX_RECORD_BODY_BYTES];
        buf[..body.len()].copy_from_slice(body);
        index.body_len = body.len() as u16;
        Ok(Self {
            index,
            body: buf,
            body_len: body.len() as u16,
        })
    }

    pub fn body_slice(&self) -> &[u8] {
        let len = (self.body_len as usize).min(MAX_RECORD_BODY_BYTES);
        &self.body[..len]
    }
}

/// Preflight-checked builder for [`RecordIndex`] enforcing consistent `RECORD_FLAG_HAS_KEY`,
/// `RECORD_FLAG_HAS_RECIPIENT`, `RECORD_FLAG_INLINE_BODY`, `RECORD_FLAG_TOMBSTONE`, and `body_len`.
///
/// ```
/// use meshanthrope_core::identity::CryptoHash;
/// use meshanthrope_core::records::{RecordError, RecordIndex};
///
/// struct DocHash;
/// impl CryptoHash for DocHash {
///     fn sha256(&self, _: &[u8]) -> [u8; 32] { [0x5A; 32] }
/// }
///
/// let idx = RecordIndex::builder(10, 500, 4, 1)
///     .key_version(7, 2)
///     .recipient(99)
///     .latest_wins(true)
///     .body_len(32)
///     .inline_body(true)
///     .build(&DocHash)
///     .expect("consistent RecordIndex builds");
/// assert!(idx.has_key());
/// assert!(idx.has_recipient());
/// assert!(idx.is_inline_body());
///
/// let bad = RecordIndex::builder(10, 500, 4, 1)
///     .body_len(200)
///     .inline_body(true)
///     .build(&DocHash);
/// assert_eq!(bad, Err(RecordError::InvalidChunk));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordIndexBuilder {
    origin_uid: u32,
    ts_delta_ms: u32,
    kind: u8,
    scope_id: u32,
    key_version: Option<(u32, u16)>,
    recipient_tag: Option<u32>,
    encrypted: bool,
    authenticated: bool,
    tombstone: bool,
    inline_body: bool,
    latest_wins: bool,
    priority_p0: bool,
    body_len: u16,
}

impl RecordIndexBuilder {
    pub const fn new(origin_uid: u32, ts_delta_ms: u32, kind: u8, scope_id: u32) -> Self {
        Self {
            origin_uid,
            ts_delta_ms,
            kind,
            scope_id,
            key_version: None,
            recipient_tag: None,
            encrypted: false,
            authenticated: false,
            tombstone: false,
            inline_body: false,
            latest_wins: false,
            priority_p0: false,
            body_len: 0,
        }
    }

    pub const fn key_version(mut self, key: u32, version: u16) -> Self {
        self.key_version = Some((key, version));
        self
    }

    pub const fn recipient(mut self, recipient_tag: u32) -> Self {
        self.recipient_tag = Some(recipient_tag);
        self
    }

    pub const fn encrypted(mut self, v: bool) -> Self {
        self.encrypted = v;
        self
    }

    pub const fn authenticated(mut self, v: bool) -> Self {
        self.authenticated = v;
        self
    }

    pub const fn tombstone(mut self, v: bool) -> Self {
        self.tombstone = v;
        self
    }

    pub const fn inline_body(mut self, v: bool) -> Self {
        self.inline_body = v;
        self
    }

    pub const fn latest_wins(mut self, v: bool) -> Self {
        self.latest_wins = v;
        self
    }

    pub const fn priority_p0(mut self, v: bool) -> Self {
        self.priority_p0 = v;
        self
    }

    pub const fn body_len(mut self, body_len: u16) -> Self {
        self.body_len = body_len;
        self
    }

    pub fn build_with_id(self, record_id: [u8; 16]) -> Result<RecordIndex, RecordError> {
        let len = self.body_len as usize;
        if len > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        if self.inline_body && len > INLINE_BODY_MAX_LEN {
            return Err(RecordError::InvalidChunk);
        }
        if self.tombstone && self.inline_body && len == 0 {
            return Err(RecordError::InvalidChunk);
        }
        if !self.tombstone && !self.inline_body && len == 0 {
            return Err(RecordError::InvalidChunk);
        }
        let mut flags = 0u8;
        let (key, version) = match self.key_version {
            Some((k, v)) => {
                flags |= RECORD_FLAG_HAS_KEY;
                (k, v)
            }
            None => (0, 0),
        };
        let recipient_tag = match self.recipient_tag {
            Some(r) => {
                flags |= RECORD_FLAG_HAS_RECIPIENT;
                r
            }
            None => 0,
        };
        if self.encrypted {
            flags |= RECORD_FLAG_ENCRYPTED;
        }
        if self.authenticated {
            flags |= RECORD_FLAG_AUTHENTICATED;
        }
        if self.tombstone {
            flags |= RECORD_FLAG_TOMBSTONE;
        }
        if self.inline_body {
            flags |= RECORD_FLAG_INLINE_BODY;
        }
        if self.latest_wins {
            flags |= RECORD_FLAG_LATEST_WINS;
        }
        if self.priority_p0 {
            flags |= RECORD_FLAG_PRIORITY_P0;
        }
        Ok(RecordIndex {
            record_id,
            origin_uid: self.origin_uid,
            ts_delta_ms: self.ts_delta_ms,
            kind: self.kind,
            scope_id: self.scope_id,
            key,
            version,
            recipient_tag,
            flags,
            body_len: self.body_len,
        })
    }

    pub fn build(self, hasher: &impl CryptoHash) -> Result<RecordIndex, RecordError> {
        let (key, version) = self.key_version.unwrap_or((0, 0));
        let rid = RecordIndex::compute_record_id(
            self.origin_uid,
            self.kind,
            self.scope_id,
            key,
            version,
            hasher,
        );
        self.build_with_id(rid)
    }
}

/// Wire entry tag inside a `DataBundle` payload (`1..=4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BundleEntryTag {
    CanonicalInline = 1,
    CanonicalIndexOnly = 2,
    CompactInline = 3,
    CompactIndexOnly = 4,
}

impl BundleEntryTag {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::CanonicalInline),
            2 => Some(Self::CanonicalIndexOnly),
            3 => Some(Self::CompactInline),
            4 => Some(Self::CompactIndexOnly),
            _ => None,
        }
    }

    pub const fn is_compact(self) -> bool {
        matches!(self, Self::CompactInline | Self::CompactIndexOnly)
    }

    pub const fn is_inline(self) -> bool {
        matches!(self, Self::CanonicalInline | Self::CompactInline)
    }
}

/// Typed payload carried inside a [`BundleEntry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleEntryPayload<'a> {
    Inline(&'a [u8]),
    IndexOnly,
}

/// Typed `DataBundle` item entry replacing raw `entry_tag` `1..=4` byte slicing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleEntry<'a> {
    pub event_id: u32,
    pub index: RecordIndex,
    pub payload: BundleEntryPayload<'a>,
}

impl<'a> BundleEntry<'a> {
    /// Construct a [`BundleEntry`] from a stored `(index, body)` pair, carrying bodies
    /// `<= INLINE_BODY_MAX_LEN` inline and larger bodies as `IndexOnly`.
    pub const fn from_record(event_id: u32, index: RecordIndex, body: &'a [u8]) -> Self {
        let payload =
            if body.len() <= INLINE_BODY_MAX_LEN && (index.body_len as usize) == body.len() {
                BundleEntryPayload::Inline(body)
            } else {
                BundleEntryPayload::IndexOnly
            };
        Self {
            event_id,
            index,
            payload,
        }
    }

    /// Encode this entry into `writer` atomically (`event_id || tag || RecordIndex || inline_body`),
    /// rolling back `writer` completely on `BufferTooSmall` or invalid `RecordIndex`.
    pub fn encode_into<const CAP: usize>(
        &self,
        writer: &mut FramePayloadWriter<CAP>,
        use_compact: bool,
        prev_scope_id: Option<u32>,
        prev_ts_delta_ms: Option<u32>,
        hasher: &impl CryptoHash,
    ) -> Result<(), RecordError> {
        let inline_body: Option<&[u8]> = match self.payload {
            BundleEntryPayload::Inline(b) => {
                if b.len() > INLINE_BODY_MAX_LEN {
                    return Err(RecordError::BodyTooLarge);
                }
                if b.len() != self.index.body_len as usize {
                    return Err(RecordError::InvalidChunk);
                }
                Some(b)
            }
            BundleEntryPayload::IndexOnly => None,
        };
        let mut tmp_idx = [0u8; RECORD_INDEX_MAX_LEN];
        let compact_res = if use_compact {
            self.index
                .encode_compact(prev_scope_id, prev_ts_delta_ms, hasher, &mut tmp_idx)
        } else {
            Ok(None)
        };
        let (tag, idx_len) = match compact_res {
            Ok(Some(n)) => (
                if inline_body.is_some() {
                    BundleEntryTag::CompactInline
                } else {
                    BundleEntryTag::CompactIndexOnly
                },
                n,
            ),
            _ => {
                let n = self.index.encode(&mut tmp_idx)?;
                (
                    if inline_body.is_some() {
                        BundleEntryTag::CanonicalInline
                    } else {
                        BundleEntryTag::CanonicalIndexOnly
                    },
                    n,
                )
            }
        };
        writer.try_with_rollback(|w| {
            w.push_u32_le(self.event_id)?;
            w.push_u8(tag as u8)?;
            w.push_slice(&tmp_idx[..idx_len])?;
            if let Some(body) = inline_body {
                w.push_slice(body)?;
            }
            Ok(())
        })
    }

    /// Strictly decode one `DataBundle` entry from `buf`, returning `(BundleEntry, bytes_consumed)`.
    pub fn decode(
        buf: &'a [u8],
        prev_scope_id: Option<u32>,
        prev_ts_delta_ms: Option<u32>,
        hasher: &impl CryptoHash,
    ) -> Result<(Self, usize), RecordError> {
        if buf.len() < 5 {
            return Err(RecordError::TruncatedInput);
        }
        let event_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let tag = BundleEntryTag::from_u8(buf[4]).ok_or(RecordError::InvalidChunk)?;
        let mut off = 5usize;
        let (index, used) = if tag.is_compact() {
            RecordIndex::decode_compact(&buf[off..], prev_scope_id, prev_ts_delta_ms, hasher)?
        } else {
            RecordIndex::decode(&buf[off..])?
        };
        off += used;
        let payload = if tag.is_inline() {
            let blen = index.body_len as usize;
            if blen > INLINE_BODY_MAX_LEN {
                return Err(RecordError::BodyTooLarge);
            }
            if off + blen > buf.len() {
                return Err(RecordError::TruncatedInput);
            }
            let body = &buf[off..off + blen];
            off += blen;
            BundleEntryPayload::Inline(body)
        } else {
            BundleEntryPayload::IndexOnly
        };
        Ok((
            Self {
                event_id,
                index,
                payload,
            },
            off,
        ))
    }
}

/// `BODY_REQ` control payload (`20 B`) requesting body chunks for a `record_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyReq {
    pub record_id: [u8; 16],
    pub start_chunk: u8,
    pub max_chunk_bytes: u16,
}

impl BodyReq {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, RecordError> {
        if out.len() < BODY_REQ_LEN {
            return Err(RecordError::BufferTooSmall);
        }
        out[0] = SUBTYPE_BODY_REQ;
        out[1..17].copy_from_slice(&self.record_id);
        out[17] = self.start_chunk;
        out[18..20].copy_from_slice(&self.max_chunk_bytes.to_le_bytes());
        Ok(BODY_REQ_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, RecordError> {
        if buf.len() != BODY_REQ_LEN || buf[0] != SUBTYPE_BODY_REQ {
            return Err(RecordError::TruncatedInput);
        }
        let mut record_id = [0u8; 16];
        record_id.copy_from_slice(&buf[1..17]);
        Ok(Self {
            record_id,
            start_chunk: buf[17],
            max_chunk_bytes: u16::from_le_bytes([buf[18], buf[19]]),
        })
    }
}

/// `BODY_CHUNK` payload header (`21 B` + chunk data slice) transferring record bodies over `<= 237 B` frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyChunk {
    pub record_id: [u8; 16],
    pub chunk_idx: u8,
    pub total_chunks: u8,
    pub total_body_len: u16,
}

impl BodyChunk {
    pub fn total_chunks_for(body_len: usize, max_chunk_bytes: usize) -> Result<u8, RecordError> {
        if body_len > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        if max_chunk_bytes == 0 {
            return Err(RecordError::InvalidChunk);
        }
        if body_len == 0 {
            return Ok(1);
        }
        let chunks = body_len.div_ceil(max_chunk_bytes);
        if chunks > u8::MAX as usize {
            return Err(RecordError::InvalidChunk);
        }
        Ok(chunks as u8)
    }

    pub fn chunk_slice(body: &[u8], chunk_idx: u8, max_chunk_bytes: usize) -> Option<&[u8]> {
        if max_chunk_bytes == 0 {
            return None;
        }
        if body.is_empty() {
            return if chunk_idx == 0 { Some(&[]) } else { None };
        }
        let start = (chunk_idx as usize).checked_mul(max_chunk_bytes)?;
        if start >= body.len() {
            return None;
        }
        let end = start.saturating_add(max_chunk_bytes).min(body.len());
        Some(&body[start..end])
    }

    pub fn encode_with_data(
        &self,
        chunk_data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, RecordError> {
        if self.total_chunks == 0
            || self.chunk_idx >= self.total_chunks
            || (self.total_body_len as usize) > MAX_RECORD_BODY_BYTES
        {
            return Err(RecordError::InvalidChunk);
        }
        let total = BODY_CHUNK_HDR_LEN.saturating_add(chunk_data.len());
        if total > MAX_INNER_MTU || out.len() < total {
            return Err(RecordError::BufferTooSmall);
        }
        out[0] = SUBTYPE_BODY_CHUNK;
        out[1..17].copy_from_slice(&self.record_id);
        out[17] = self.chunk_idx;
        out[18] = self.total_chunks;
        out[19..21].copy_from_slice(&self.total_body_len.to_le_bytes());
        out[BODY_CHUNK_HDR_LEN..total].copy_from_slice(chunk_data);
        Ok(total)
    }

    pub fn decode_with_data(buf: &[u8]) -> Result<(Self, &[u8]), RecordError> {
        if buf.len() < BODY_CHUNK_HDR_LEN
            || buf.len() > MAX_INNER_MTU
            || buf[0] != SUBTYPE_BODY_CHUNK
        {
            return Err(RecordError::TruncatedInput);
        }
        let mut record_id = [0u8; 16];
        record_id.copy_from_slice(&buf[1..17]);
        let chunk_idx = buf[17];
        let total_chunks = buf[18];
        let total_body_len = u16::from_le_bytes([buf[19], buf[20]]);
        if total_chunks == 0
            || chunk_idx >= total_chunks
            || (total_body_len as usize) > MAX_RECORD_BODY_BYTES
        {
            return Err(RecordError::InvalidChunk);
        }
        Ok((
            Self {
                record_id,
                chunk_idx,
                total_chunks,
                total_body_len,
            },
            &buf[BODY_CHUNK_HDR_LEN..],
        ))
    }
}

/// Encode an inline record payload (`SUBTYPE_RECORD_INLINE || RecordIndex || body[..inline_len]`).
/// Typed wire representation of a `SUBTYPE_RECORD_INLINE` payload (`Inline | IndexOnly | Tombstone`).
///
/// Makes illegal `(RecordIndex, body)` combinations (truncated inline bodies, trailing bytes,
/// non-empty bodies on tombstones or index-only ads, or mismatched `RECORD_FLAG_INLINE_BODY`)
/// unrepresentable on the wire boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireRecordPayload<'a> {
    /// Full body is carried inline (`body.len() == index.body_len as usize`, `!is_tombstone()`, `is_inline()`).
    Inline { index: RecordIndex, body: &'a [u8] },
    /// Index-only advertisement for a multi-chunk body fetched via `BODY_REQ`/`BODY_CHUNK`
    /// (`body_len > 0`, `!is_tombstone()`, `!is_inline()`).
    IndexOnly { index: RecordIndex },
    /// Tombstone superseding prior versions (`is_tombstone()`; may carry a signed inline body
    /// when `body.len() == index.body_len as usize`, or be empty when `body_len == 0`).
    Tombstone { index: RecordIndex, body: &'a [u8] },
}

impl<'a> WireRecordPayload<'a> {
    /// Construct a validated `WireRecordPayload` from a `RecordIndex` and optional inline body slice,
    /// normalizing `RECORD_FLAG_INLINE_BODY` only when consistent and rejecting partial/truncated,
    /// oversized, or flag-inconsistent payloads.
    pub fn from_parts(mut index: RecordIndex, body: &'a [u8]) -> Result<Self, RecordError> {
        if (index.body_len as usize) > MAX_RECORD_BODY_BYTES || body.len() > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        if (!index.has_key() && (index.key != 0 || index.version != 0))
            || (!index.has_recipient() && index.recipient_tag != 0)
        {
            return Err(RecordError::InvalidChunk);
        }
        if index.is_tombstone() {
            if body.len() != index.body_len as usize {
                return Err(RecordError::InvalidChunk);
            }
            if body.is_empty() {
                index.flags &= !RECORD_FLAG_INLINE_BODY;
            } else {
                index.flags |= RECORD_FLAG_INLINE_BODY;
            }
            return Ok(Self::Tombstone { index, body });
        }
        if body.is_empty() && index.body_len > 0 {
            index.flags &= !RECORD_FLAG_INLINE_BODY;
            return Ok(Self::IndexOnly { index });
        }
        if body.len() != index.body_len as usize {
            return Err(RecordError::InvalidChunk);
        }
        index.flags |= RECORD_FLAG_INLINE_BODY;
        Ok(Self::Inline { index, body })
    }

    pub fn index(&self) -> RecordIndex {
        match *self {
            Self::Inline { index, .. }
            | Self::IndexOnly { index }
            | Self::Tombstone { index, .. } => index,
        }
    }

    pub fn body(&self) -> &'a [u8] {
        match *self {
            Self::Inline { body, .. } | Self::Tombstone { body, .. } => body,
            Self::IndexOnly { .. } => &[],
        }
    }

    /// Encode `SUBTYPE_RECORD_INLINE || RecordIndex || inline_body` with full preflight
    /// validation so `out` is untouched on any `Err`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, RecordError> {
        let index = self.index();
        let body = self.body();
        if (index.body_len as usize) > MAX_RECORD_BODY_BYTES || body.len() > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        if (!index.has_key() && (index.key != 0 || index.version != 0))
            || (!index.has_recipient() && index.recipient_tag != 0)
        {
            return Err(RecordError::InvalidChunk);
        }
        let idx_len = index.wire_len();
        let total = 1usize.saturating_add(idx_len).saturating_add(body.len());
        if total > MAX_INNER_MTU || out.len() < total {
            return Err(RecordError::BufferTooSmall);
        }
        // All error conditions are preflight-checked above (including `RecordIndex::encode`'s
        // checks), so `out` is never partially mutated on Err and no extra stack buffer is needed.
        out[0] = SUBTYPE_RECORD_INLINE;
        let written = index.encode(&mut out[1..])?;
        out[1 + written..1 + written + body.len()].copy_from_slice(body);
        Ok(1 + written + body.len())
    }

    /// Strictly decode `SUBTYPE_RECORD_INLINE || RecordIndex || inline_body`, rejecting
    /// truncated inline bodies, trailing bytes, oversized bodies, non-canonical
    /// `RECORD_FLAG_INLINE_BODY` bits, and flag/length mismatches so `decode` and `encode`
    /// form a strict 1-to-1 bijection.
    pub fn decode(buf: &'a [u8]) -> Result<Self, RecordError> {
        if buf.is_empty() || buf[0] != SUBTYPE_RECORD_INLINE {
            return Err(RecordError::TruncatedInput);
        }
        let (index, used) = RecordIndex::decode(&buf[1..])?;
        if (index.body_len as usize) > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::BodyTooLarge);
        }
        if (!index.has_key() && (index.key != 0 || index.version != 0))
            || (!index.has_recipient() && index.recipient_tag != 0)
        {
            return Err(RecordError::InvalidChunk);
        }
        let rem = &buf[1 + used..];
        if index.is_tombstone() {
            if rem.len() != index.body_len as usize || index.is_inline_body() != !rem.is_empty() {
                return Err(RecordError::InvalidChunk);
            }
            return Ok(Self::Tombstone { index, body: rem });
        }
        if index.is_inline_body() {
            if rem.len() != index.body_len as usize {
                return Err(RecordError::InvalidChunk);
            }
            return Ok(Self::Inline { index, body: rem });
        }
        // Canonical IndexOnly advertisement: zero trailing bytes and non-zero logical body_len.
        if !rem.is_empty() || index.body_len == 0 {
            return Err(RecordError::InvalidChunk);
        }
        Ok(Self::IndexOnly { index })
    }
}

/// Encode an inline or index-only record payload (`SUBTYPE_RECORD_INLINE || RecordIndex || body`)
/// through the validated `WireRecordPayload` sum type.
pub fn encode_inline_record(
    index: &RecordIndex,
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, RecordError> {
    WireRecordPayload::from_parts(*index, body)?.encode(out)
}

/// Strictly decode an inline or index-only record payload (`SUBTYPE_RECORD_INLINE || RecordIndex || body`)
/// through the validated `WireRecordPayload` sum type.
pub fn decode_inline_record(buf: &[u8]) -> Result<(RecordIndex, &[u8]), RecordError> {
    let payload = WireRecordPayload::decode(buf)?;
    Ok((payload.index(), payload.body()))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordStoreStats {
    pub inserts: u32,
    pub supersedes: u32,
    pub tombstones: u32,
    pub stale_version_rejects: u32,
    pub evictions_capacity: u32,
    pub evictions_arena: u32,
    pub oversize_rejects: u32,
}

impl RecordStoreStats {
    pub const fn new() -> Self {
        Self {
            inserts: 0,
            supersedes: 0,
            tombstones: 0,
            stale_version_rejects: 0,
            evictions_capacity: 0,
            evictions_arena: 0,
            oversize_rejects: 0,
        }
    }
}

/// Unforgeable witness minted only at verified ingress/origin boundaries (local origin TX,
/// AEAD-opened `HeaderProfile::ScopedAead` frame, or `JoinAdmissionTable` `RepTier::Allowlisted`
/// peer) to authorize [`RecordRetentionTier::TrustedPinned`] storage (`AGENTS.md` §5.1).
///
/// ```compile_fail
/// use meshanthrope_core::records::{RecordRetentionTier, TrustedRecordWitness};
/// // External callers cannot forge `TrustedRecordWitness` to elevate retention tier:
/// let forged = TrustedRecordWitness { _private: () };
/// let _tier = RecordRetentionTier::TrustedPinned(forged);
/// ```
///
/// ```
/// use meshanthrope_core::records::RecordRetentionTier;
/// // Unverified callers use `Standard` or `Backfill` (never `TrustedPinned` without a witness):
/// let tier = RecordRetentionTier::Standard;
/// assert!(tier.can_evict(RecordRetentionTier::Backfill));
/// ```
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrustedRecordWitness {
    _private: (),
}

impl TrustedRecordWitness {
    /// Mint a witness strictly at a verified origin/AEAD/allowlisted boundary inside `meshanthrope-core`.
    pub(crate) const fn mint_for_verified_source() -> Self {
        Self { _private: () }
    }
}

/// Eviction-protection tier inside [`ScopedRecordStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordRetentionTier {
    /// Unverified / `P2Backfill` bulk records (lowest retention; capped at `MAX_RECORDS / 2` when `MAX_RECORDS >= 4`).
    Backfill,
    /// Normal `P1Standard` records.
    Standard,
    /// Cryptographically authenticated / pinned identity or key records (`RECORD_FLAG_AUTHENTICATED`),
    /// constructible only with a verified [`TrustedRecordWitness`].
    TrustedPinned(TrustedRecordWitness),
    /// Life-safety `P0Sos` records (`RECORD_FLAG_PRIORITY_P0`; never evicted by lower tiers, 1 slot reserved when `MAX_RECORDS >= 4`).
    P0Sos,
}

impl RecordRetentionTier {
    pub const fn can_evict(self, victim_tier: Self) -> bool {
        match self {
            Self::Backfill => matches!(victim_tier, Self::Backfill),
            Self::Standard => matches!(victim_tier, Self::Backfill | Self::Standard),
            Self::TrustedPinned(_) => matches!(
                victim_tier,
                Self::Backfill | Self::Standard | Self::TrustedPinned(_)
            ),
            Self::P0Sos => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordSlot {
    occupied: bool,
    policy: StorePolicy,
    tier: RecordRetentionTier,
    index: RecordIndex,
    arena_offset: u16,
    arena_len: u16,
    seq: u32,
}

impl RecordSlot {
    const EMPTY: Self = Self {
        occupied: false,
        policy: StorePolicy::AppendOnly,
        tier: RecordRetentionTier::Standard,
        index: RecordIndex::EMPTY,
        arena_offset: 0,
        arena_len: 0,
        seq: 0,
    };
}

/// Fixed-capacity, zero-heap, fragmentation-free scoped record store supporting both
/// `StorePolicy::AppendOnly` and `StorePolicy::LatestWins` (monotonic version + tombstones).
pub struct ScopedRecordStore<const MAX_RECORDS: usize, const ARENA_BYTES: usize> {
    slots: [RecordSlot; MAX_RECORDS],
    arena: [u8; ARENA_BYTES],
    arena_head: usize,
    occupied_high_water: usize,
    id_bloom: [u64; 8],
    next_seq: u32,
    stats: RecordStoreStats,
}

impl<const MAX_RECORDS: usize, const ARENA_BYTES: usize>
    ScopedRecordStore<MAX_RECORDS, ARENA_BYTES>
{
    pub const fn new() -> Self {
        Self {
            slots: [RecordSlot::EMPTY; MAX_RECORDS],
            arena: [0u8; ARENA_BYTES],
            arena_head: 0,
            occupied_high_water: 0,
            id_bloom: [0u64; 8],
            next_seq: 1,
            stats: RecordStoreStats::new(),
        }
    }

    #[inline]
    const fn id_bloom_bits(record_id: &[u8; 16]) -> (usize, u64, usize, u64) {
        let h1 = (((record_id[0] as usize) << 1) | ((record_id[1] as usize) & 1)) & 511;
        let h2 = (((record_id[2] as usize) << 1) | ((record_id[3] as usize) & 1)) & 511;
        (h1 >> 6, 1u64 << (h1 & 63), h2 >> 6, 1u64 << (h2 & 63))
    }

    #[inline]
    const fn bloom_maybe_contains(&self, record_id: &[u8; 16]) -> bool {
        let (w1, m1, w2, m2) = Self::id_bloom_bits(record_id);
        (self.id_bloom[w1] & m1) != 0 && (self.id_bloom[w2] & m2) != 0
    }

    #[inline]
    fn bloom_insert(&mut self, record_id: &[u8; 16]) {
        let (w1, m1, w2, m2) = Self::id_bloom_bits(record_id);
        self.id_bloom[w1] |= m1;
        self.id_bloom[w2] |= m2;
    }

    fn rebuild_bloom_and_high_water(&mut self) {
        self.id_bloom = [0u64; 8];
        let mut hw = 0usize;
        let mut i = 0usize;
        while i < self.occupied_high_water {
            if self.slots[i].occupied {
                let (w1, m1, w2, m2) = Self::id_bloom_bits(&self.slots[i].index.record_id);
                self.id_bloom[w1] |= m1;
                self.id_bloom[w2] |= m2;
                hw = i + 1;
            }
            i += 1;
        }
        self.occupied_high_water = hw;
    }

    pub fn clear(&mut self) {
        let mut i = 0;
        while i < self.occupied_high_water {
            self.slots[i] = RecordSlot::EMPTY;
            i += 1;
        }
        self.arena_head = 0;
        self.occupied_high_water = 0;
        self.id_bloom = [0u64; 8];
        self.next_seq = 1;
        self.stats = RecordStoreStats::new();
    }

    pub const fn stats(&self) -> RecordStoreStats {
        self.stats
    }

    pub const fn arena_used(&self) -> usize {
        self.arena_head
    }

    pub fn live_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < self.occupied_high_water {
            if self.slots[i].occupied {
                count += 1;
            }
            i += 1;
        }
        count
    }

    pub fn contains(&self, record_id: &[u8; 16]) -> bool {
        if !self.bloom_maybe_contains(record_id) {
            return false;
        }
        let mut i = 0;
        while i < self.occupied_high_water {
            if self.slots[i].occupied && record_id_eq(&self.slots[i].index.record_id, record_id) {
                return true;
            }
            i += 1;
        }
        false
    }

    pub fn get(&self, record_id: &[u8; 16]) -> Option<(&RecordIndex, &[u8])> {
        if !self.bloom_maybe_contains(record_id) {
            return None;
        }
        let mut i = 0;
        while i < self.occupied_high_water {
            let slot = &self.slots[i];
            if slot.occupied && record_id_eq(&slot.index.record_id, record_id) {
                let start = slot.arena_offset as usize;
                let end = start.saturating_add(slot.arena_len as usize);
                if end <= ARENA_BYTES {
                    return Some((&slot.index, &self.arena[start..end]));
                }
            }
            i += 1;
        }
        None
    }

    /// Touch a record in the LRU cache (bumping its recency so hot records stay cached),
    /// returning `true` if present.
    pub fn touch(&mut self, record_id: &[u8; 16]) -> bool {
        if !self.bloom_maybe_contains(record_id) {
            return false;
        }
        let mut i = 0;
        while i < self.occupied_high_water {
            if self.slots[i].occupied && record_id_eq(&self.slots[i].index.record_id, record_id) {
                self.slots[i].seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1).max(1);
                return true;
            }
            i += 1;
        }
        false
    }

    /// Retrieve a record and bump its LRU recency so frequently-served items stay cached.
    pub fn get_lru(&mut self, record_id: &[u8; 16]) -> Option<(&RecordIndex, &[u8])> {
        if !self.bloom_maybe_contains(record_id) {
            return None;
        }
        let mut found: Option<usize> = None;
        let mut i = 0;
        while i < self.occupied_high_water {
            if self.slots[i].occupied && record_id_eq(&self.slots[i].index.record_id, record_id) {
                found = Some(i);
                break;
            }
            i += 1;
        }
        let idx = found?;
        self.slots[idx].seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let slot = &self.slots[idx];
        let start = slot.arena_offset as usize;
        let end = start.saturating_add(slot.arena_len as usize);
        if end <= ARENA_BYTES {
            Some((&slot.index, &self.arena[start..end]))
        } else {
            None
        }
    }

    /// Retrieve the latest live record for `(origin_uid, kind, scope_id, key)`.
    pub fn get_latest(
        &self,
        origin_uid: u32,
        kind: u8,
        scope_id: u32,
        key: u32,
    ) -> Option<(&RecordIndex, &[u8])> {
        let mut best: Option<usize> = None;
        let mut i = 0;
        while i < self.occupied_high_water {
            let slot = &self.slots[i];
            if slot.occupied
                && slot.index.origin_uid == origin_uid
                && slot.index.kind == kind
                && slot.index.scope_id == scope_id
                && slot.index.key == key
            {
                let better = match best {
                    None => true,
                    Some(b) => slot.index.version >= self.slots[b].index.version,
                };
                if better {
                    best = Some(i);
                }
            }
            i += 1;
        }
        let idx = best?;
        let slot = &self.slots[idx];
        let start = slot.arena_offset as usize;
        let end = start.saturating_add(slot.arena_len as usize);
        if end <= ARENA_BYTES {
            Some((&slot.index, &self.arena[start..end]))
        } else {
            None
        }
    }

    /// Collect indices belonging to `scope_id` into `out`, returning count written.
    pub fn collect_scope_indices(&self, scope_id: u32, out: &mut [RecordIndex]) -> usize {
        let mut written = 0;
        let mut i = 0;
        while i < self.occupied_high_water && written < out.len() {
            if self.slots[i].occupied && self.slots[i].index.scope_id == scope_id {
                out[written] = self.slots[i].index;
                written += 1;
            }
            i += 1;
        }
        written
    }

    /// Collect indices addressed to `recipient_tag` into `out`, returning count written.
    pub fn collect_recipient_indices(&self, recipient_tag: u32, out: &mut [RecordIndex]) -> usize {
        let mut written = 0;
        let mut i = 0;
        while i < self.occupied_high_water && written < out.len() {
            if self.slots[i].occupied
                && self.slots[i].index.has_recipient()
                && self.slots[i].index.recipient_tag == recipient_tag
            {
                out[written] = self.slots[i].index;
                written += 1;
            }
            i += 1;
        }
        written
    }

    /// Insert a record and its opaque body slice with an explicit [`RecordRetentionTier`]
    /// (`Backfill | Standard | TrustedPinned | P0Sos`), enforcing monotonic versions for
    /// `LatestWins`, P0 slot reservation, tier-isolated eviction (unverified/`Backfill` floods
    /// can never evict `P0Sos` or `TrustedPinned` entries), and preflight-atomic arena compaction.
    pub fn insert(
        &mut self,
        mut index: RecordIndex,
        body: &[u8],
        policy: StorePolicy,
        requested_tier: RecordRetentionTier,
    ) -> Result<(), RecordError> {
        if MAX_RECORDS == 0 {
            return Err(RecordError::StoreFull);
        }
        let effective_body: &[u8] = if index.is_tombstone() && index.body_len == 0 {
            &[]
        } else {
            body
        };
        if effective_body.len() > MAX_RECORD_BODY_BYTES || effective_body.len() > ARENA_BYTES {
            self.stats.oversize_rejects = self.stats.oversize_rejects.saturating_add(1);
            return Err(RecordError::BodyTooLarge);
        }
        index.body_len = effective_body.len() as u16;
        let effective_policy = if index.is_latest_wins() {
            StorePolicy::LatestWins
        } else {
            policy
        };
        let tier = requested_tier;

        // Single pass over `0..occupied_high_water` combining duplicate check (Bloom-gated),
        // LatestWins version check, first free slot, tier counts, and lowest-tier/oldest victim.
        let check_dup = self.bloom_maybe_contains(&index.record_id);
        let check_lw = effective_policy == StorePolicy::LatestWins;
        let mut superseded_slot: Option<usize> = None;
        let mut first_free: Option<usize> = None;
        let mut evict_victim: Option<usize> = None;
        let mut backfill_count = 0usize;
        let mut non_p0_count = 0usize;
        let mut live_bytes = 0usize;
        let mut evictable_bytes = 0usize;
        let hw = self.occupied_high_water;
        let mut i = 0usize;
        while i < hw {
            let s = &self.slots[i];
            if s.occupied {
                if check_dup && record_id_eq(&s.index.record_id, &index.record_id) {
                    return Err(RecordError::DuplicateRecord);
                }
                if check_lw
                    && superseded_slot.is_none()
                    && s.index.origin_uid == index.origin_uid
                    && s.index.kind == index.kind
                    && s.index.scope_id == index.scope_id
                    && s.index.key == index.key
                {
                    if index.version <= s.index.version {
                        self.stats.stale_version_rejects =
                            self.stats.stale_version_rejects.saturating_add(1);
                        return Err(RecordError::StaleVersion);
                    }
                    superseded_slot = Some(i);
                }
                live_bytes = live_bytes.saturating_add(s.arena_len as usize);
                if s.tier == RecordRetentionTier::Backfill {
                    backfill_count += 1;
                }
                if s.tier != RecordRetentionTier::P0Sos {
                    non_p0_count += 1;
                }
                if tier.can_evict(s.tier) {
                    evictable_bytes = evictable_bytes.saturating_add(s.arena_len as usize);
                    let better = match evict_victim {
                        None => true,
                        Some(v) => (s.tier, s.seq) < (self.slots[v].tier, self.slots[v].seq),
                    };
                    if better {
                        evict_victim = Some(i);
                    }
                }
            } else if first_free.is_none() {
                first_free = Some(i);
            }
            i += 1;
        }

        let need = effective_body.len();
        let sup_bytes = match superseded_slot {
            Some(old_idx) => self.slots[old_idx].arena_len as usize,
            None => 0,
        };
        let protected_bytes = live_bytes.saturating_sub(evictable_bytes).saturating_sub(
            if let Some(old_idx) = superseded_slot {
                if tier.can_evict(self.slots[old_idx].tier) {
                    0
                } else {
                    sup_bytes
                }
            } else {
                0
            },
        );
        // Preflight arena capacity BEFORE mutating any slot so failed inserts leave store intact.
        if protected_bytes.saturating_add(need) > ARENA_BYTES {
            return Err(RecordError::StoreFull);
        }

        let backfill_cap = if MAX_RECORDS >= 4 {
            MAX_RECORDS / 2
        } else {
            MAX_RECORDS
        };
        let non_p0_cap = if MAX_RECORDS >= 4 {
            MAX_RECORDS - 1
        } else {
            MAX_RECORDS
        };
        let must_evict_backfill = superseded_slot.is_none()
            && tier == RecordRetentionTier::Backfill
            && backfill_count >= backfill_cap;
        let must_evict_non_p0 = superseded_slot.is_none()
            && tier != RecordRetentionTier::P0Sos
            && non_p0_count >= non_p0_cap;
        if (must_evict_backfill || must_evict_non_p0) && evict_victim.is_none() {
            return Err(RecordError::StoreFull);
        }
        if superseded_slot.is_none()
            && first_free.is_none()
            && hw >= MAX_RECORDS
            && evict_victim.is_none()
        {
            return Err(RecordError::StoreFull);
        }

        let mut removed_any = false;
        if let Some(old_idx) = superseded_slot {
            self.slots[old_idx] = RecordSlot::EMPTY;
            self.stats.supersedes = self.stats.supersedes.saturating_add(1);
            removed_any = true;
            if first_free.is_none_or(|f| old_idx < f) {
                first_free = Some(old_idx);
            }
        }

        // Ensure a free slot respecting Backfill cap, P0Sos reserve slot, & tier protection.
        let target_slot = if must_evict_backfill || must_evict_non_p0 {
            let victim = evict_victim.ok_or(RecordError::StoreFull)?;
            self.slots[victim] = RecordSlot::EMPTY;
            self.stats.evictions_capacity = self.stats.evictions_capacity.saturating_add(1);
            removed_any = true;
            victim
        } else if let Some(idx) = first_free {
            idx
        } else if hw < MAX_RECORDS {
            hw
        } else {
            let victim = evict_victim.ok_or(RecordError::StoreFull)?;
            self.slots[victim] = RecordSlot::EMPTY;
            self.stats.evictions_capacity = self.stats.evictions_capacity.saturating_add(1);
            removed_any = true;
            victim
        };

        // Ensure contiguous arena space: evict lowest-tier oldest eligible slots until
        // total live bytes + need <= ARENA_BYTES, then compact once.
        if self.arena_head.saturating_add(need) > ARENA_BYTES {
            let mut cur_live = self.live_arena_bytes();
            let mut evict_guard = 0;
            while cur_live.saturating_add(need) > ARENA_BYTES && evict_guard < MAX_RECORDS {
                let Some(victim) = self.find_oldest_evictable_slot(tier) else {
                    break;
                };
                cur_live = cur_live.saturating_sub(self.slots[victim].arena_len as usize);
                self.slots[victim] = RecordSlot::EMPTY;
                self.stats.evictions_arena = self.stats.evictions_arena.saturating_add(1);
                removed_any = true;
                evict_guard += 1;
            }
            self.compact_arena();
            if self.arena_head.saturating_add(need) > ARENA_BYTES {
                if removed_any {
                    self.rebuild_bloom_and_high_water();
                }
                return Err(RecordError::StoreFull);
            }
        }

        let write_off = self.arena_head;
        if need > 0 {
            let mut c = 0usize;
            while c < need && c < ARENA_BYTES {
                self.arena[write_off + c] = effective_body[c];
                c += 1;
            }
            self.arena_head = write_off + need;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.slots[target_slot] = RecordSlot {
            occupied: true,
            policy: effective_policy,
            tier,
            index,
            arena_offset: write_off as u16,
            arena_len: need as u16,
            seq,
        };
        if target_slot + 1 > self.occupied_high_water {
            self.occupied_high_water = target_slot + 1;
        }
        if removed_any {
            self.rebuild_bloom_and_high_water();
        } else {
            self.bloom_insert(&index.record_id);
        }
        self.stats.inserts = self.stats.inserts.saturating_add(1);
        if index.is_tombstone() {
            self.stats.tombstones = self.stats.tombstones.saturating_add(1);
        }
        Ok(())
    }

    fn live_arena_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut i = 0;
        while i < self.occupied_high_water {
            if self.slots[i].occupied {
                total = total.saturating_add(self.slots[i].arena_len as usize);
            }
            i += 1;
        }
        total
    }

    fn find_oldest_evictable_slot(&self, incoming_tier: RecordRetentionTier) -> Option<usize> {
        let mut victim: Option<usize> = None;
        let mut i = 0;
        while i < self.occupied_high_water {
            let s = &self.slots[i];
            if s.occupied && incoming_tier.can_evict(s.tier) {
                let older = match victim {
                    None => true,
                    Some(v) => (s.tier, s.seq) < (self.slots[v].tier, self.slots[v].seq),
                };
                if older {
                    victim = Some(i);
                }
            }
            i += 1;
        }
        victim
    }

    /// Slide all live non-empty arena allocations left in ascending offset order,
    /// eliminating all fragmentation with zero heap allocation.
    fn compact_arena(&mut self) {
        let mut processed = [false; MAX_RECORDS];
        let mut write_cursor = 0usize;
        let mut step = 0usize;
        while step < MAX_RECORDS {
            // Find unprocessed occupied slot with smallest arena_offset
            let mut next_slot: Option<usize> = None;
            let mut i = 0usize;
            while i < MAX_RECORDS {
                if !processed[i] && self.slots[i].occupied && self.slots[i].arena_len > 0 {
                    let smaller = match next_slot {
                        None => true,
                        Some(best) => self.slots[i].arena_offset < self.slots[best].arena_offset,
                    };
                    if smaller {
                        next_slot = Some(i);
                    }
                }
                i += 1;
            }
            let Some(idx) = next_slot else {
                break;
            };
            processed[idx] = true;
            let old_off = self.slots[idx].arena_offset as usize;
            let len = (self.slots[idx].arena_len as usize).min(ARENA_BYTES);
            if write_cursor < old_off && old_off + len <= ARENA_BYTES {
                let mut b = 0usize;
                while b < len && b < ARENA_BYTES {
                    self.arena[write_cursor + b] = self.arena[old_off + b];
                    b += 1;
                }
                self.slots[idx].arena_offset = write_cursor as u16;
            }
            write_cursor = write_cursor.saturating_add(len);
            step += 1;
        }
        // Reset zero-length occupied slots' offsets to 0 for cleanliness
        let mut z = 0;
        while z < MAX_RECORDS {
            if self.slots[z].occupied && self.slots[z].arena_len == 0 {
                self.slots[z].arena_offset = 0;
            }
            z += 1;
        }
        self.arena_head = write_cursor;
    }

    /// Verify internal bounds and non-overlap invariants across all live slots.
    pub fn invariants_hold(&self) -> bool {
        if self.arena_head > ARENA_BYTES {
            return false;
        }
        let mut i = 0;
        while i < MAX_RECORDS {
            let a = &self.slots[i];
            if a.occupied {
                let a_start = a.arena_offset as usize;
                let a_len = a.arena_len as usize;
                let a_end = a_start.saturating_add(a_len);
                if a_len != a.index.body_len as usize || a_end > self.arena_head {
                    return false;
                }
                if a_len > 0 {
                    let mut j = i + 1;
                    while j < MAX_RECORDS {
                        let b = &self.slots[j];
                        if b.occupied && b.arena_len > 0 {
                            let b_start = b.arena_offset as usize;
                            let b_end = b_start.saturating_add(b.arena_len as usize);
                            if a_start < b_end && b_start < a_end {
                                return false;
                            }
                        }
                        j += 1;
                    }
                }
            }
            i += 1;
        }
        true
    }
}

impl<const MAX_RECORDS: usize, const ARENA_BYTES: usize> Default
    for ScopedRecordStore<MAX_RECORDS, ARENA_BYTES>
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeterministicTestHash;

    #[allow(clippy::too_many_arguments)]
    fn make_index(
        origin_uid: u32,
        kind: u8,
        scope_id: u32,
        key: u32,
        version: u16,
        recipient_tag: Option<u32>,
        flags: u8,
        body_len: u16,
    ) -> RecordIndex {
        let mut f = flags | RECORD_FLAG_HAS_KEY;
        let rtag = if let Some(r) = recipient_tag {
            f |= RECORD_FLAG_HAS_RECIPIENT;
            r
        } else {
            0
        };
        RecordIndex {
            record_id: RecordIndex::compute_record_id(
                origin_uid,
                kind,
                scope_id,
                key,
                version,
                &DeterministicTestHash,
            ),
            origin_uid,
            ts_delta_ms: 1_000,
            kind,
            scope_id,
            key,
            version,
            recipient_tag: rtag,
            flags: f,
            body_len,
        }
    }

    #[test]
    fn record_index_encode_decode_roundtrip_minimal_and_full() {
        let minimal = RecordIndex {
            record_id: [0x11; 16],
            origin_uid: 42,
            ts_delta_ms: 12_345,
            kind: 2,
            scope_id: 7,
            key: 0,
            version: 0,
            recipient_tag: 0,
            flags: RECORD_FLAG_ENCRYPTED,
            body_len: 30,
        };
        let mut buf = [0u8; RECORD_INDEX_MAX_LEN];
        let n = minimal.encode(&mut buf).unwrap();
        assert_eq!(n, RECORD_INDEX_MIN_LEN);
        let (dec, used) = RecordIndex::decode(&buf[..n]).unwrap();
        assert_eq!(used, RECORD_INDEX_MIN_LEN);
        assert_eq!(dec, minimal);

        let full = make_index(99, 3, 10, 55, 4, Some(0xABCD), RECORD_FLAG_LATEST_WINS, 128);
        let n2 = full.encode(&mut buf).unwrap();
        assert_eq!(n2, RECORD_INDEX_MAX_LEN);
        let (dec2, used2) = RecordIndex::decode(&buf[..n2]).unwrap();
        assert_eq!(used2, RECORD_INDEX_MAX_LEN);
        assert_eq!(dec2, full);
    }

    #[test]
    fn scoped_record_store_latest_wins_monotonic_tombstone_and_compaction() {
        let mut store = ScopedRecordStore::<4, 64>::new();
        let idx1 = make_index(10, 4, 1, 10, 1, None, RECORD_FLAG_LATEST_WINS, 20);
        store
            .insert(
                idx1,
                &[0xAA; 20],
                StorePolicy::LatestWins,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        assert!(store.invariants_hold());

        // Stale version rejected
        let stale = make_index(10, 4, 1, 10, 1, None, RECORD_FLAG_LATEST_WINS, 20);
        assert_eq!(
            store.insert(
                stale,
                &[0xBB; 20],
                StorePolicy::LatestWins,
                RecordRetentionTier::Standard
            ),
            Err(RecordError::DuplicateRecord)
        );
        let older = make_index(10, 4, 1, 10, 0, None, RECORD_FLAG_LATEST_WINS, 20);
        assert_eq!(
            store.insert(
                older,
                &[0xBB; 20],
                StorePolicy::LatestWins,
                RecordRetentionTier::Standard
            ),
            Err(RecordError::StaleVersion)
        );
        assert_eq!(store.stats().stale_version_rejects, 1);

        // Newer version supersedes
        let idx2 = make_index(10, 4, 1, 10, 2, None, RECORD_FLAG_LATEST_WINS, 24);
        store
            .insert(
                idx2,
                &[0xCC; 24],
                StorePolicy::LatestWins,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        assert_eq!(store.stats().supersedes, 1);
        assert_eq!(store.live_count(), 1);
        let (got_idx, got_body) = store.get_latest(10, 4, 1, 10).unwrap();
        assert_eq!(got_idx.version, 2);
        assert_eq!(got_body, &[0xCC; 24]);

        // Fill arena and force compaction + eviction
        let a1 = make_index(20, 2, 2, 1, 1, None, 0, 30);
        let a2 = make_index(21, 2, 2, 2, 1, None, 0, 30);
        store
            .insert(
                a1,
                &[0x11; 30],
                StorePolicy::AppendOnly,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        store
            .insert(
                a2,
                &[0x22; 30],
                StorePolicy::AppendOnly,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        assert!(store.invariants_hold());
        assert!(store.stats().evictions_arena >= 1);

        // Tombstone supersedes latest-wins entry with 0-byte body
        let idx3 = make_index(
            10,
            4,
            1,
            10,
            3,
            None,
            RECORD_FLAG_LATEST_WINS | RECORD_FLAG_TOMBSTONE,
            0,
        );
        store
            .insert(
                idx3,
                &[0xFF; 10],
                StorePolicy::LatestWins,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        let (tomb_idx, tomb_body) = store.get_latest(10, 4, 1, 10).unwrap();
        assert!(tomb_idx.is_tombstone());
        assert!(tomb_body.is_empty());
        assert!(store.invariants_hold());
    }

    #[test]
    fn tombstone_preserves_sealed_body_and_strips_zero_len_body() {
        let mut store: ScopedRecordStore<4, 256> = ScopedRecordStore::new();
        let idx_empty = make_index(
            10,
            4,
            1,
            11,
            1,
            None,
            RECORD_FLAG_LATEST_WINS | RECORD_FLAG_TOMBSTONE,
            0,
        );
        store
            .insert(
                idx_empty,
                &[0xAA; 12],
                StorePolicy::LatestWins,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        let (got_empty_idx, got_empty_body) = store.get_latest(10, 4, 1, 11).unwrap();
        assert!(got_empty_idx.is_tombstone());
        assert_eq!(got_empty_idx.body_len, 0);
        assert!(got_empty_body.is_empty());

        let sealed_tomb = [0x5Au8; 33];
        let idx_sealed = make_index(
            10,
            4,
            1,
            11,
            2,
            None,
            RECORD_FLAG_LATEST_WINS | RECORD_FLAG_TOMBSTONE | RECORD_FLAG_INLINE_BODY,
            sealed_tomb.len() as u16,
        );
        store
            .insert(
                idx_sealed,
                &sealed_tomb,
                StorePolicy::LatestWins,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        let (got_sealed_idx, got_sealed_body) = store.get_latest(10, 4, 1, 11).unwrap();
        assert!(got_sealed_idx.is_tombstone());
        assert_eq!(got_sealed_idx.body_len as usize, sealed_tomb.len());
        assert_eq!(got_sealed_body, &sealed_tomb);
        assert!(store.invariants_hold());
    }

    #[test]
    fn body_req_and_body_chunk_roundtrip() {
        let req = BodyReq {
            record_id: [0x5A; 16],
            start_chunk: 1,
            max_chunk_bytes: 160,
        };
        let mut wire = [0u8; MAX_INNER_MTU];
        let n = req.encode(&mut wire).unwrap();
        assert_eq!(BodyReq::decode(&wire[..n]).unwrap(), req);

        let body = [0x77u8; 300];
        let total_chunks = BodyChunk::total_chunks_for(body.len(), 160).unwrap();
        assert_eq!(total_chunks, 2);
        let slice0 = BodyChunk::chunk_slice(&body, 0, 160).unwrap();
        let slice1 = BodyChunk::chunk_slice(&body, 1, 160).unwrap();
        assert_eq!(slice0.len(), 160);
        assert_eq!(slice1.len(), 140);

        let hdr = BodyChunk {
            record_id: [0x5A; 16],
            chunk_idx: 0,
            total_chunks,
            total_body_len: body.len() as u16,
        };
        let wn = hdr.encode_with_data(slice0, &mut wire).unwrap();
        let (dec_hdr, dec_slice) = BodyChunk::decode_with_data(&wire[..wn]).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_slice, slice0);
    }

    #[test]
    fn compact_record_index_roundtrip_and_lru_eviction() {
        let h = DeterministicTestHash;
        let rid1 = RecordIndex::compute_record_id(42, 4, 0x0000_0002, 42, 1, &h);
        let idx1 = RecordIndex {
            record_id: rid1,
            origin_uid: 42,
            ts_delta_ms: 10_000,
            kind: 4,
            scope_id: 0x0000_0002,
            key: 42,
            version: 1,
            recipient_tag: 0,
            flags: RECORD_FLAG_HAS_KEY | RECORD_FLAG_LATEST_WINS | RECORD_FLAG_INLINE_BODY,
            body_len: 20,
        };
        let rid2 = RecordIndex::compute_record_id(43, 4, 0x0000_0002, 43, 1, &h);
        let idx2 = RecordIndex {
            record_id: rid2,
            origin_uid: 43,
            ts_delta_ms: 12_500,
            kind: 4,
            scope_id: 0x0000_0002,
            key: 43,
            version: 1,
            recipient_tag: 0,
            flags: RECORD_FLAG_HAS_KEY | RECORD_FLAG_LATEST_WINS | RECORD_FLAG_INLINE_BODY,
            body_len: 20,
        };

        let mut buf = [0u8; RECORD_INDEX_MAX_LEN];
        let n1 = idx1
            .encode_compact(None, None, &h, &mut buf)
            .unwrap()
            .expect("derived record_id encodes compactly");
        assert!(
            n1 < idx1.wire_len() - 10,
            "first compact index ({n1} B) must save >10 B vs full ({} B)",
            idx1.wire_len()
        );
        let (dec1, u1) = RecordIndex::decode_compact(&buf[..n1], None, None, &h).unwrap();
        assert_eq!(u1, n1);
        assert_eq!(dec1, idx1);

        // Second item in same scope & within 65s delta saves scope_id (4B) + ts_delta (2B) + record_id (16B)!
        let n2 = idx2
            .encode_compact(Some(idx1.scope_id), Some(idx1.ts_delta_ms), &h, &mut buf)
            .unwrap()
            .expect("second derived record_id encodes compactly");
        assert!(
            n2 <= 16,
            "same-scope delta-ts compact index must be <=16 B (got {n2} B vs full {} B)",
            idx2.wire_len()
        );
        let (dec2, u2) = RecordIndex::decode_compact(
            &buf[..n2],
            Some(idx1.scope_id),
            Some(idx1.ts_delta_ms),
            &h,
        )
        .unwrap();
        assert_eq!(u2, n2);
        assert_eq!(dec2, idx2);

        // True LRU eviction: insert A, insert B, touch A via get_lru, insert C into cap=2 -> B evicted, A stays!
        let mut store: ScopedRecordStore<2, 128> = ScopedRecordStore::new();
        store
            .insert(
                idx1,
                &[1u8; 20],
                StorePolicy::AppendOnly,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        store
            .insert(
                idx2,
                &[2u8; 20],
                StorePolicy::AppendOnly,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        assert!(store.get_lru(&rid1).is_some());
        let rid3 = RecordIndex::compute_record_id(44, 4, 0x0000_0002, 44, 1, &h);
        let idx3 = RecordIndex {
            record_id: rid3,
            origin_uid: 44,
            ts_delta_ms: 15_000,
            kind: 4,
            scope_id: 0x0000_0002,
            key: 44,
            version: 1,
            recipient_tag: 0,
            flags: RECORD_FLAG_HAS_KEY | RECORD_FLAG_LATEST_WINS | RECORD_FLAG_INLINE_BODY,
            body_len: 20,
        };
        store
            .insert(
                idx3,
                &[3u8; 20],
                StorePolicy::AppendOnly,
                RecordRetentionTier::Standard,
            )
            .unwrap();
        assert!(store.contains(&rid1), "hot LRU entry A must stay cached");
        assert!(!store.contains(&rid2), "cold LRU entry B must be evicted");
        assert!(
            store.contains(&rid3),
            "newly inserted entry C must be cached"
        );
        assert!(store.invariants_hold());
    }
}
