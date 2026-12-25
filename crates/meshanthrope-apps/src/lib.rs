#![no_std]
#![forbid(unsafe_code)]

//! Pure `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]` Meshanthrope application extensions.
//!
//! Built on top of `meshanthrope-core`'s schema-blind record, identity, and AEAD traits
//! (`docs/19-layered-protocol-composition.md`, `docs/22-mesh-data-records-and-stores.md`):
//! - [`roster`]: `NodeRosterApp` (`KIND_NODE_INFO = 1`) — latest-wins node cards & bounded `NodeListView`.
//! - [`board`]: `MessageBoardApp` (`KIND_CHAT_MSG = 2`, `KIND_BULLETIN_POST = 3`) — scoped chat & versioned/tombstoned bulletins with `AeadCipher` confidentiality.
//! - [`location`]: `LocationApp` (`KIND_POSITION = 4`) — `20 B` packed GNSS fixes & bounded `LocationTable`.
//! - [`keys`]: `KeyExchangeApp` (`KIND_KEY_ANNOUNCE = 5`, `KIND_OWNER_BINDING = 6`) — signed peer key announcements, `OwnerDeviceBinding` verification, pairwise DM keys, rotating `recipient_tag`s, and wrapped `scope_key`s.
//! - [`telemetry`]: `TelemetryRpcApp` (`KIND_TELEMETRY_REQ = 7` -> `KIND_TELEMETRY_RESP = 8`) — strictly on-demand addressed telemetry with `DeviceOwnerAcl` gating for owner diagnostics.

use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::crypto::CryptoError;
use meshanthrope_core::identity::{CryptoHash, IdentityError};
use meshanthrope_core::power::PowerState;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::records::{
    RecordIndex, INLINE_BODY_MAX_LEN, RECORD_FLAG_AUTHENTICATED, RECORD_FLAG_ENCRYPTED,
    RECORD_FLAG_HAS_KEY, RECORD_FLAG_HAS_RECIPIENT, RECORD_FLAG_INLINE_BODY,
    RECORD_FLAG_LATEST_WINS, RECORD_FLAG_TOMBSTONE,
};

pub mod board;
pub mod keys;
pub mod location;
pub mod roster;
pub mod state_digest;
pub mod telemetry;

#[cfg(kani)]
mod kani_proofs;

/// Record kind IDs registered by `meshanthrope-apps` (`docs/22` §3).
pub const KIND_NODE_INFO: u8 = 1;
pub const KIND_CHAT_MSG: u8 = 2;
pub const KIND_BULLETIN_POST: u8 = 3;
pub const KIND_POSITION: u8 = 4;
pub const KIND_KEY_ANNOUNCE: u8 = 5;
pub const KIND_OWNER_BINDING: u8 = 6;
pub const KIND_TELEMETRY_REQ: u8 = 7;
pub const KIND_TELEMETRY_RESP: u8 = 8;

/// Default bounded capacity for peer roster and location tables (`256` entries).
pub const DEFAULT_PEER_TABLE_CAP: usize = 256;

/// Private-field bounded byte buffer whose constructors guarantee `len <= N` and zeroed tail bytes.
///
/// Prevents constructing dirty tails or out-of-bounds lengths at compile time (`AGENTS.md` §5.8).
///
/// ```compile_fail
/// use meshanthrope_apps::BoundedBytes;
/// // Private fields prevent mutating the tail or forging `len > N`.
/// let _bad = BoundedBytes::<8> { buf: [1; 8], len: 9 };
/// ```
///
/// ```
/// use meshanthrope_apps::{AppError, BoundedBytes};
/// let b = BoundedBytes::<8>::new(b"hi").unwrap();
/// assert_eq!(b.as_bytes(), b"hi");
/// assert_eq!(BoundedBytes::<2>::new(b"abc"), Err(AppError::FieldTooLong));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundedBytes<const N: usize> {
    buf: [u8; N],
    len: u16,
}

impl<const N: usize> BoundedBytes<N> {
    pub const EMPTY: Self = Self {
        buf: [0u8; N],
        len: 0,
    };

    pub fn new(src: &[u8]) -> Result<Self, AppError> {
        if src.len() > N || src.len() > (u16::MAX as usize) {
            return Err(AppError::FieldTooLong);
        }
        let mut buf = [0u8; N];
        buf[..src.len()].copy_from_slice(src);
        Ok(Self {
            buf,
            len: src.len() as u16,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    pub const fn len(&self) -> usize {
        self.len as usize
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Typed errors returned by `meshanthrope-apps` codecs, tables, and ACL/crypto checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppError {
    BufferTooSmall,
    TruncatedInput,
    InvalidMagicOrVersion,
    InvalidEnumTag,
    FieldTooLong,
    PayloadExceedsMtu,
    Crypto(CryptoError),
    Identity(IdentityError),
    StaleVersion,
    DuplicateRecord,
    TableFull,
    NotFound,
    Unauthorized,
    InvalidRequest,
    NonceMismatch,
    OriginUidMismatch,
    ChunkOutOfRange,
    ChunkMismatch,
}

impl From<CryptoError> for AppError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<IdentityError> for AppError {
    fn from(value: IdentityError) -> Self {
        Self::Identity(value)
    }
}

/// Convert wire byte to `NodeRoleKind`.
pub(crate) const fn node_role_from_u8(v: u8) -> Option<NodeRoleKind> {
    match v {
        0 => Some(NodeRoleKind::HilltopAnchor),
        1 => Some(NodeRoleKind::MicroAnchor),
        2 => Some(NodeRoleKind::MobileFerry),
        3 => Some(NodeRoleKind::BatteryLeaf),
        _ => None,
    }
}

/// Convert wire byte to `PowerState`.
pub(crate) const fn power_state_from_u8(v: u8) -> Option<PowerState> {
    match v {
        0 => Some(PowerState::PowerDown),
        1 => Some(PowerState::DeepSleep),
        2 => Some(PowerState::WarmSleep),
        3 => Some(PowerState::Active),
        _ => None,
    }
}

/// Convert wire byte to `BoardTarget`.
pub(crate) const fn board_target_from_u8(v: u8) -> Option<BoardTarget> {
    BoardTarget::from_u8(v)
}

/// Parameters for constructing a `meshanthrope_core::records::RecordIndex` for any app payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordIndexSpec {
    pub origin_uid: u32,
    pub ts_delta_ms: u32,
    pub kind: u8,
    pub scope_id: u32,
    pub key_and_version: Option<(u32, u16)>,
    pub recipient_tag: Option<u32>,
    pub encrypted: bool,
    pub authenticated: bool,
    pub tombstone: bool,
    pub latest_wins: bool,
    pub body_len: u16,
}

/// Build a canonical `meshanthrope_core::records::RecordIndex` with deterministic `record_id`
/// and consistent `RECORD_FLAG_*` bits.
pub fn build_record_index(spec: RecordIndexSpec, hasher: &impl CryptoHash) -> RecordIndex {
    let (key, version, key_flag) = match spec.key_and_version {
        Some((k, v)) => (k, v, RECORD_FLAG_HAS_KEY),
        None => (0, 0, 0),
    };
    let (recipient_tag, rcpt_flag) = match spec.recipient_tag {
        Some(tag) => (tag, RECORD_FLAG_HAS_RECIPIENT),
        None => (0, 0),
    };
    let mut flags = key_flag | rcpt_flag;
    if spec.encrypted {
        flags |= RECORD_FLAG_ENCRYPTED;
    }
    if spec.authenticated {
        flags |= RECORD_FLAG_AUTHENTICATED;
    }
    if spec.tombstone {
        flags |= RECORD_FLAG_TOMBSTONE;
    }
    if spec.latest_wins {
        flags |= RECORD_FLAG_LATEST_WINS;
    }
    if (spec.body_len as usize) <= INLINE_BODY_MAX_LEN {
        flags |= RECORD_FLAG_INLINE_BODY;
    }
    let record_id = RecordIndex::compute_record_id(
        spec.origin_uid,
        spec.kind,
        spec.scope_id,
        key,
        version,
        hasher,
    );
    RecordIndex {
        record_id,
        origin_uid: spec.origin_uid,
        ts_delta_ms: spec.ts_delta_ms,
        kind: spec.kind,
        scope_id: spec.scope_id,
        key,
        version,
        recipient_tag,
        flags,
        body_len: spec.body_len,
    }
}

/// Build a latest-wins `RecordIndex` for `KIND_NODE_INFO = 1`.
pub fn node_info_record_index(
    origin_uid: u32,
    scope_id: u32,
    ts_delta_ms: u32,
    version: u16,
    body_len: u16,
    hasher: &impl CryptoHash,
) -> RecordIndex {
    build_record_index(
        RecordIndexSpec {
            origin_uid,
            ts_delta_ms,
            kind: KIND_NODE_INFO,
            scope_id,
            key_and_version: Some((origin_uid, version)),
            recipient_tag: None,
            encrypted: false,
            authenticated: true,
            tombstone: false,
            latest_wins: true,
            body_len,
        },
        hasher,
    )
}

/// Build a latest-wins `RecordIndex` for `KIND_POSITION = 4`.
pub fn position_record_index(
    origin_uid: u32,
    scope_id: u32,
    ts_delta_ms: u32,
    version: u16,
    body_len: u16,
    hasher: &impl CryptoHash,
) -> RecordIndex {
    build_record_index(
        RecordIndexSpec {
            origin_uid,
            ts_delta_ms,
            kind: KIND_POSITION,
            scope_id,
            key_and_version: Some((origin_uid, version)),
            recipient_tag: None,
            encrypted: false,
            authenticated: false,
            tombstone: false,
            latest_wins: true,
            body_len,
        },
        hasher,
    )
}

/// Build an append-only `RecordIndex` for `KIND_CHAT_MSG = 2`.
pub fn chat_msg_record_index(
    origin_uid: u32,
    scope_id: u32,
    ts_delta_ms: u32,
    msg_seq: u32,
    encrypted: bool,
    body_len: u16,
    hasher: &impl CryptoHash,
) -> RecordIndex {
    build_record_index(
        RecordIndexSpec {
            origin_uid,
            ts_delta_ms,
            kind: KIND_CHAT_MSG,
            scope_id,
            key_and_version: Some((msg_seq, 1)),
            recipient_tag: None,
            encrypted,
            authenticated: encrypted,
            tombstone: false,
            latest_wins: false,
            body_len,
        },
        hasher,
    )
}

/// Build a latest-wins / tombstone `RecordIndex` for `KIND_BULLETIN_POST = 3`.
#[allow(clippy::too_many_arguments)]
pub fn bulletin_post_record_index(
    origin_uid: u32,
    scope_id: u32,
    ts_delta_ms: u32,
    post_key: u32,
    version: u16,
    encrypted: bool,
    tombstone: bool,
    body_len: u16,
    hasher: &impl CryptoHash,
) -> RecordIndex {
    build_record_index(
        RecordIndexSpec {
            origin_uid,
            ts_delta_ms,
            kind: KIND_BULLETIN_POST,
            scope_id,
            key_and_version: Some((post_key, version)),
            recipient_tag: None,
            encrypted,
            authenticated: encrypted,
            tombstone,
            latest_wins: true,
            body_len,
        },
        hasher,
    )
}

/// Build an addressed `RecordIndex` for `KIND_TELEMETRY_REQ = 7` or `KIND_TELEMETRY_RESP = 8`.
#[allow(clippy::too_many_arguments)]
pub fn telemetry_record_index(
    kind: u8,
    origin_uid: u32,
    scope_id: u32,
    ts_delta_ms: u32,
    request_nonce: u32,
    recipient_tag: u32,
    authenticated: bool,
    body_len: u16,
    hasher: &impl CryptoHash,
) -> RecordIndex {
    build_record_index(
        RecordIndexSpec {
            origin_uid,
            ts_delta_ms,
            kind,
            scope_id,
            key_and_version: Some((request_nonce, 1)),
            recipient_tag: Some(recipient_tag),
            encrypted: false,
            authenticated,
            tombstone: false,
            latest_wins: false,
            body_len,
        },
        hasher,
    )
}
