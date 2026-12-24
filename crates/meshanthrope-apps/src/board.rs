//! `MessageBoardApp` (`KIND_CHAT_MSG = 2` append + `KIND_BULLETIN_POST = 3` latest-wins/tombstone).
//!
//! Channel-scoped group chat and persistent bulletin board supporting:
//! - Edits (`version + 1`) and tombstones per `(scope_id, post_key)`
//! - Deterministic converged board views (canonical ordering independent of arrival order)
//! - `AeadCipher` confidentiality under a `scope_key` so anchors store and sync only opaque ciphertext
//! - Bounded multi-chunk framing (`<= 237 B` per LoRa frame, up to `512 B` bulletin body)

use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use meshanthrope_core::crypto::{AeadCipher, CryptoError};

use crate::{AppError, KIND_BULLETIN_POST, KIND_CHAT_MSG};

pub const BOARD_WIRE_MAGIC: u8 = 0xB1;
pub const BOARD_SCHEMA_VER: u8 = 1;
pub const BOARD_INNER_HEADER_LEN: usize = 28;
pub const BOARD_PUBLIC_OUTER_LEN: usize = 6; // magic(1) + enc_flag(1) + scope_id(4)
pub const BOARD_ENCRYPTED_OUTER_LEN: usize = 34; // magic(1) + enc_flag(1) + scope_id(4) + nonce12(12) + tag16(16)
pub const BOARD_AAD_LEN: usize = 18; // magic(1) + enc_flag(1) + scope_id(4) + nonce12(12)

/// Maximum chat message body size (`160 B`, fits encrypted in a single `<= 237 B` LoRa frame).
pub const MAX_CHAT_BODY_LEN: usize = 160;
/// Maximum bulletin post body size (`512 B`, single-frame up to `175 B` encrypted or chunked up to `512 B`).
pub const MAX_BULLETIN_BODY_LEN: usize = 512;
/// Maximum sealed outer payload size (`34 + 28 + 512 = 574 B`).
pub const MAX_SEALED_BOARD_PAYLOAD: usize =
    BOARD_ENCRYPTED_OUTER_LEN + BOARD_INNER_HEADER_LEN + MAX_BULLETIN_BODY_LEN;

pub const BOARD_CHUNK_MAGIC: u8 = 0xB2;
pub const BOARD_CHUNK_HEADER_LEN: usize = 10; // magic(1) + chunk_idx(1) + total_chunks(1) + reserved(1) + transfer_id(4) + data_len(2)
pub const MAX_BOARD_CHUNK_DATA: usize = MAX_LORA_PAYLOAD_BYTES - BOARD_CHUNK_HEADER_LEN; // 227 B
pub const MAX_BOARD_CHUNKS: usize = 4; // 4 * 227 = 908 B >= 574 B

pub const DEFAULT_MAX_CHAT_MSGS: usize = 64;
pub const DEFAULT_MAX_BULLETINS: usize = 32;

const INNER_FLAG_TOMBSTONE: u8 = 0x01;

/// Inclusive range of missing monotonic `msg_seq` values for a single chat author in a scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChatSeqGap {
    pub author_uid: u32,
    pub missing_from_seq: u32,
    pub missing_to_seq: u32,
}

/// Append-only channel-scoped group chat message (`KIND_CHAT_MSG = 2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatMessage {
    pub scope_id: u32,
    pub origin_uid: u32,
    pub msg_seq: u32,
    pub ts_ms: u64,
    pub body: [u8; MAX_CHAT_BODY_LEN],
    pub body_len: u16,
}

impl ChatMessage {
    pub const KIND: u8 = KIND_CHAT_MSG;

    pub fn new(
        scope_id: u32,
        origin_uid: u32,
        msg_seq: u32,
        ts_ms: u64,
        text: &[u8],
    ) -> Result<Self, AppError> {
        if text.len() > MAX_CHAT_BODY_LEN {
            return Err(AppError::FieldTooLong);
        }
        let mut body = [0u8; MAX_CHAT_BODY_LEN];
        body[..text.len()].copy_from_slice(text);
        Ok(Self {
            scope_id,
            origin_uid,
            msg_seq,
            ts_ms,
            body,
            body_len: text.len() as u16,
        })
    }

    pub fn body_bytes(&self) -> &[u8] {
        let len = (self.body_len as usize).min(MAX_CHAT_BODY_LEN);
        &self.body[..len]
    }
}

/// Latest-wins / tombstoned persistent bulletin post (`KIND_BULLETIN_POST = 3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BulletinPost {
    pub scope_id: u32,
    pub post_key: u32,
    pub origin_uid: u32,
    pub version: u16,
    pub ts_ms: u64,
    pub tombstone: bool,
    pub body: [u8; MAX_BULLETIN_BODY_LEN],
    pub body_len: u16,
}

impl BulletinPost {
    pub const KIND: u8 = KIND_BULLETIN_POST;

    pub fn new(
        scope_id: u32,
        post_key: u32,
        origin_uid: u32,
        version: u16,
        ts_ms: u64,
        text: &[u8],
    ) -> Result<Self, AppError> {
        if version == 0 {
            return Err(AppError::InvalidRequest);
        }
        if text.len() > MAX_BULLETIN_BODY_LEN {
            return Err(AppError::FieldTooLong);
        }
        let mut body = [0u8; MAX_BULLETIN_BODY_LEN];
        body[..text.len()].copy_from_slice(text);
        Ok(Self {
            scope_id,
            post_key,
            origin_uid,
            version,
            ts_ms,
            tombstone: false,
            body,
            body_len: text.len() as u16,
        })
    }

    /// Construct a tombstone record superseding `(scope_id, post_key)` at `version`.
    pub fn tombstone(
        scope_id: u32,
        post_key: u32,
        origin_uid: u32,
        version: u16,
        ts_ms: u64,
    ) -> Result<Self, AppError> {
        if version == 0 {
            return Err(AppError::InvalidRequest);
        }
        Ok(Self {
            scope_id,
            post_key,
            origin_uid,
            version,
            ts_ms,
            tombstone: true,
            body: [0u8; MAX_BULLETIN_BODY_LEN],
            body_len: 0,
        })
    }

    pub fn body_bytes(&self) -> &[u8] {
        if self.tombstone {
            &[]
        } else {
            let len = (self.body_len as usize).min(MAX_BULLETIN_BODY_LEN);
            &self.body[..len]
        }
    }
}

/// Decoded board record union (`KIND_CHAT_MSG` or `KIND_BULLETIN_POST`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum BoardRecord {
    Chat(ChatMessage),
    Bulletin(BulletinPost),
}

impl BoardRecord {
    pub const fn scope_id(&self) -> u32 {
        match self {
            Self::Chat(m) => m.scope_id,
            Self::Bulletin(b) => b.scope_id,
        }
    }

    pub const fn kind(&self) -> u8 {
        match self {
            Self::Chat(_) => KIND_CHAT_MSG,
            Self::Bulletin(_) => KIND_BULLETIN_POST,
        }
    }
}

fn build_board_aad(enc_flag: u8, scope_id: u32, nonce12: &[u8; 12]) -> [u8; BOARD_AAD_LEN] {
    let mut aad = [0u8; BOARD_AAD_LEN];
    aad[0] = BOARD_WIRE_MAGIC;
    aad[1] = enc_flag;
    aad[2..6].copy_from_slice(&scope_id.to_le_bytes());
    aad[6..18].copy_from_slice(nonce12);
    aad
}

const ZERO_BOARD_TAIL: [u8; MAX_BULLETIN_BODY_LEN] = [0u8; MAX_BULLETIN_BODY_LEN];

#[inline]
fn has_nonzero_tail(buf: &[u8], start: usize) -> bool {
    let tail = &buf[start..];
    tail != &ZERO_BOARD_TAIL[..tail.len()]
}

/// Canonical 28-byte inner header shared by `ChatMessage` and `BulletinPost`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BoardInnerHeader {
    pub kind: u8,
    pub flags: u8,
    pub scope_id: u32,
    pub origin_uid: u32,
    pub key_or_seq: u32,
    pub version: u16,
    pub ts_ms: u64,
    pub body_len: u16,
}

impl BoardInnerHeader {
    pub(crate) fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if out.len() < BOARD_INNER_HEADER_LEN {
            return Err(AppError::BufferTooSmall);
        }
        match self.kind {
            KIND_CHAT_MSG => {
                if self.flags != 0 || self.version != 1 {
                    return Err(AppError::InvalidRequest);
                }
                if (self.body_len as usize) > MAX_CHAT_BODY_LEN {
                    return Err(AppError::FieldTooLong);
                }
            }
            KIND_BULLETIN_POST => {
                if (self.flags & !INNER_FLAG_TOMBSTONE) != 0 || self.version == 0 {
                    return Err(AppError::InvalidRequest);
                }
                let is_tomb = (self.flags & INNER_FLAG_TOMBSTONE) != 0;
                if is_tomb && self.body_len != 0 {
                    return Err(AppError::InvalidRequest);
                }
                if (self.body_len as usize) > MAX_BULLETIN_BODY_LEN {
                    return Err(AppError::FieldTooLong);
                }
            }
            _ => return Err(AppError::InvalidEnumTag),
        }
        out[0] = BOARD_SCHEMA_VER;
        out[1] = self.kind;
        out[2] = self.flags;
        out[3] = 0;
        out[4..8].copy_from_slice(&self.scope_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.origin_uid.to_le_bytes());
        out[12..16].copy_from_slice(&self.key_or_seq.to_le_bytes());
        out[16..18].copy_from_slice(&self.version.to_le_bytes());
        out[18..26].copy_from_slice(&self.ts_ms.to_le_bytes());
        out[26..28].copy_from_slice(&self.body_len.to_le_bytes());
        Ok(BOARD_INNER_HEADER_LEN)
    }

    pub(crate) fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() < BOARD_INNER_HEADER_LEN {
            return Err(AppError::TruncatedInput);
        }
        if buf[0] != BOARD_SCHEMA_VER {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let kind = buf[1];
        let flags = buf[2];
        if (flags & !INNER_FLAG_TOMBSTONE) != 0 || buf[3] != 0 {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let scope_id = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let origin_uid = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let key_or_seq = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let version = u16::from_le_bytes([buf[16], buf[17]]);
        let ts_ms = u64::from_le_bytes([
            buf[18], buf[19], buf[20], buf[21], buf[22], buf[23], buf[24], buf[25],
        ]);
        let body_len = u16::from_le_bytes([buf[26], buf[27]]);
        match kind {
            KIND_CHAT_MSG => {
                if flags != 0 || version != 1 {
                    return Err(AppError::InvalidRequest);
                }
                if (body_len as usize) > MAX_CHAT_BODY_LEN {
                    return Err(AppError::FieldTooLong);
                }
            }
            KIND_BULLETIN_POST => {
                if version == 0 {
                    return Err(AppError::InvalidRequest);
                }
                let is_tomb = (flags & INNER_FLAG_TOMBSTONE) != 0;
                if is_tomb && body_len != 0 {
                    return Err(AppError::InvalidRequest);
                }
                if (body_len as usize) > MAX_BULLETIN_BODY_LEN {
                    return Err(AppError::FieldTooLong);
                }
            }
            _ => return Err(AppError::InvalidEnumTag),
        }
        Ok(Self {
            kind,
            flags,
            scope_id,
            origin_uid,
            key_or_seq,
            version,
            ts_ms,
            body_len,
        })
    }
}

fn encode_inner(record: &BoardRecord, out: &mut [u8]) -> Result<usize, AppError> {
    let (hdr, body): (BoardInnerHeader, &[u8]) = match record {
        BoardRecord::Chat(m) => {
            let len = m.body_len as usize;
            if len > MAX_CHAT_BODY_LEN {
                return Err(AppError::FieldTooLong);
            }
            if has_nonzero_tail(&m.body, len) {
                return Err(AppError::InvalidRequest);
            }
            (
                BoardInnerHeader {
                    kind: KIND_CHAT_MSG,
                    flags: 0,
                    scope_id: m.scope_id,
                    origin_uid: m.origin_uid,
                    key_or_seq: m.msg_seq,
                    version: 1,
                    ts_ms: m.ts_ms,
                    body_len: m.body_len,
                },
                &m.body[..len],
            )
        }
        BoardRecord::Bulletin(b) => {
            if b.version == 0 {
                return Err(AppError::InvalidRequest);
            }
            if b.tombstone && b.body_len != 0 {
                return Err(AppError::InvalidRequest);
            }
            let len = if b.tombstone { 0 } else { b.body_len as usize };
            if len > MAX_BULLETIN_BODY_LEN {
                return Err(AppError::FieldTooLong);
            }
            if has_nonzero_tail(&b.body, len) {
                return Err(AppError::InvalidRequest);
            }
            (
                BoardInnerHeader {
                    kind: KIND_BULLETIN_POST,
                    flags: if b.tombstone { INNER_FLAG_TOMBSTONE } else { 0 },
                    scope_id: b.scope_id,
                    origin_uid: b.origin_uid,
                    key_or_seq: b.post_key,
                    version: b.version,
                    ts_ms: b.ts_ms,
                    body_len: len as u16,
                },
                &b.body[..len],
            )
        }
    };

    let needed = BOARD_INNER_HEADER_LEN + body.len();
    if out.len() < needed {
        return Err(AppError::BufferTooSmall);
    }
    hdr.encode(out)?;
    out[BOARD_INNER_HEADER_LEN..needed].copy_from_slice(body);
    Ok(needed)
}

fn decode_inner(buf: &[u8]) -> Result<BoardRecord, AppError> {
    let hdr = BoardInnerHeader::decode(buf)?;
    let body_len = hdr.body_len as usize;
    if buf.len() != BOARD_INNER_HEADER_LEN + body_len {
        return Err(AppError::TruncatedInput);
    }
    let body_slice = &buf[BOARD_INNER_HEADER_LEN..];
    match hdr.kind {
        KIND_CHAT_MSG => Ok(BoardRecord::Chat(ChatMessage::new(
            hdr.scope_id,
            hdr.origin_uid,
            hdr.key_or_seq,
            hdr.ts_ms,
            body_slice,
        )?)),
        KIND_BULLETIN_POST => {
            let is_tombstone = (hdr.flags & INNER_FLAG_TOMBSTONE) != 0;
            if is_tombstone {
                Ok(BoardRecord::Bulletin(BulletinPost::tombstone(
                    hdr.scope_id,
                    hdr.key_or_seq,
                    hdr.origin_uid,
                    hdr.version,
                    hdr.ts_ms,
                )?))
            } else {
                Ok(BoardRecord::Bulletin(BulletinPost::new(
                    hdr.scope_id,
                    hdr.key_or_seq,
                    hdr.origin_uid,
                    hdr.version,
                    hdr.ts_ms,
                    body_slice,
                )?))
            }
        }
        _ => Err(AppError::InvalidEnumTag),
    }
}

/// Seal a `BoardRecord` for wire transport.
///
/// - When `scope_key` is `Some((key, nonce12))`, encrypts the inner record in place using
///   `AeadCipher` with AAD binding `(magic, enc_flag=1, scope_id, nonce12)` so opaque anchors
///   cannot read or re-scope ciphertext.
/// - When `scope_key` is `None`, encodes cleartext for public unencrypted boards.
pub fn seal_board_record(
    record: &BoardRecord,
    scope_key: Option<(&[u8; 32], &[u8; 12])>,
    cipher: &impl AeadCipher,
    out: &mut [u8],
) -> Result<usize, AppError> {
    let scope_id = record.scope_id();
    match scope_key {
        None => {
            if out.len() < BOARD_PUBLIC_OUTER_LEN {
                return Err(AppError::BufferTooSmall);
            }
            out[0] = BOARD_WIRE_MAGIC;
            out[1] = 0;
            out[2..6].copy_from_slice(&scope_id.to_le_bytes());
            let inner_len = encode_inner(record, &mut out[BOARD_PUBLIC_OUTER_LEN..])?;
            Ok(BOARD_PUBLIC_OUTER_LEN + inner_len)
        }
        Some((key, nonce12)) => {
            if out.len() < BOARD_ENCRYPTED_OUTER_LEN {
                return Err(AppError::BufferTooSmall);
            }
            out[0] = BOARD_WIRE_MAGIC;
            out[1] = 1;
            out[2..6].copy_from_slice(&scope_id.to_le_bytes());
            out[6..18].copy_from_slice(nonce12);
            let inner_len = encode_inner(record, &mut out[BOARD_ENCRYPTED_OUTER_LEN..])?;
            let aad = build_board_aad(1, scope_id, nonce12);
            let tag = cipher.encrypt_in_place_detached(
                key,
                nonce12,
                &aad,
                &mut out[BOARD_ENCRYPTED_OUTER_LEN..BOARD_ENCRYPTED_OUTER_LEN + inner_len],
            );
            out[18..34].copy_from_slice(&tag);
            Ok(BOARD_ENCRYPTED_OUTER_LEN + inner_len)
        }
    }
}

/// Inspect the outer `(scope_id, is_encrypted)` header without decrypting (for opaque routing/dispatch).
pub fn peek_board_header(payload: &[u8]) -> Result<(u32, bool), AppError> {
    if payload.len() < BOARD_PUBLIC_OUTER_LEN {
        return Err(AppError::TruncatedInput);
    }
    if payload[0] != BOARD_WIRE_MAGIC {
        return Err(AppError::InvalidMagicOrVersion);
    }
    let enc = match payload[1] {
        0 => false,
        1 => true,
        _ => return Err(AppError::InvalidMagicOrVersion),
    };
    let scope_id = u32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]);
    Ok((scope_id, enc))
}

/// Open (authenticate and decode) a wire `BoardRecord`.
///
/// Fails closed if the payload is encrypted and `scope_key` is `None` or wrong,
/// if `expected_scope_id` mismatches the header or inner `scope_id`, or if the AEAD tag fails.
pub fn open_board_record(
    payload: &[u8],
    expected_scope_id: u32,
    scope_key: Option<&[u8; 32]>,
    cipher: &impl AeadCipher,
) -> Result<BoardRecord, AppError> {
    let (hdr_scope_id, is_encrypted) = peek_board_header(payload)?;
    if hdr_scope_id != expected_scope_id {
        return Err(AppError::Crypto(CryptoError::ScopeMismatch));
    }

    if !is_encrypted {
        let rec = decode_inner(&payload[BOARD_PUBLIC_OUTER_LEN..])?;
        if rec.scope_id() != expected_scope_id {
            return Err(AppError::Crypto(CryptoError::ScopeMismatch));
        }
        return Ok(rec);
    }

    if payload.len() < BOARD_ENCRYPTED_OUTER_LEN + BOARD_INNER_HEADER_LEN {
        return Err(AppError::TruncatedInput);
    }
    let Some(key) = scope_key else {
        return Err(AppError::Unauthorized);
    };
    let ct_len = payload.len() - BOARD_ENCRYPTED_OUTER_LEN;
    if ct_len > BOARD_INNER_HEADER_LEN + MAX_BULLETIN_BODY_LEN {
        return Err(AppError::FieldTooLong);
    }

    let mut nonce12 = [0u8; 12];
    nonce12.copy_from_slice(&payload[6..18]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&payload[18..34]);

    let mut scratch = [0u8; BOARD_INNER_HEADER_LEN + MAX_BULLETIN_BODY_LEN];
    scratch[..ct_len].copy_from_slice(&payload[BOARD_ENCRYPTED_OUTER_LEN..]);
    let aad = build_board_aad(1, hdr_scope_id, &nonce12);
    cipher.decrypt_in_place_detached(key, &nonce12, &aad, &mut scratch[..ct_len], &tag)?;

    let rec = decode_inner(&scratch[..ct_len])?;
    if rec.scope_id() != expected_scope_id {
        return Err(AppError::Crypto(CryptoError::ScopeMismatch));
    }
    Ok(rec)
}

/// Encode a single `<= 237 B` chunk of a multi-chunk sealed board payload.
pub fn encode_board_chunk(
    transfer_id: u32,
    sealed_payload: &[u8],
    chunk_idx: u8,
    out: &mut [u8],
) -> Result<(usize, u8), AppError> {
    if sealed_payload.is_empty() || sealed_payload.len() > MAX_SEALED_BOARD_PAYLOAD {
        return Err(AppError::FieldTooLong);
    }
    let total_chunks = sealed_payload.len().div_ceil(MAX_BOARD_CHUNK_DATA);
    if total_chunks > MAX_BOARD_CHUNKS || (chunk_idx as usize) >= total_chunks {
        return Err(AppError::ChunkOutOfRange);
    }
    let start = (chunk_idx as usize) * MAX_BOARD_CHUNK_DATA;
    let end = (start + MAX_BOARD_CHUNK_DATA).min(sealed_payload.len());
    let data = &sealed_payload[start..end];
    let needed = BOARD_CHUNK_HEADER_LEN + data.len();
    if needed > MAX_LORA_PAYLOAD_BYTES {
        return Err(AppError::PayloadExceedsMtu);
    }
    if out.len() < needed {
        return Err(AppError::BufferTooSmall);
    }
    out[0] = BOARD_CHUNK_MAGIC;
    out[1] = chunk_idx;
    out[2] = total_chunks as u8;
    out[3] = 0;
    out[4..8].copy_from_slice(&transfer_id.to_le_bytes());
    out[8..10].copy_from_slice(&(data.len() as u16).to_le_bytes());
    out[10..needed].copy_from_slice(data);
    Ok((needed, total_chunks as u8))
}

/// Bounded `#![no_std]` reassembler for multi-chunk sealed board payloads (`<= 574 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardChunkReassembler {
    active_transfer_id: Option<u32>,
    total_chunks: u8,
    received_mask: u8,
    chunk_lens: [u16; MAX_BOARD_CHUNKS],
    buf: [u8; MAX_BOARD_CHUNKS * MAX_BOARD_CHUNK_DATA],
}

impl Default for BoardChunkReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl BoardChunkReassembler {
    pub const fn new() -> Self {
        Self {
            active_transfer_id: None,
            total_chunks: 0,
            received_mask: 0,
            chunk_lens: [0; MAX_BOARD_CHUNKS],
            buf: [0; MAX_BOARD_CHUNKS * MAX_BOARD_CHUNK_DATA],
        }
    }

    pub fn reset(&mut self) {
        self.active_transfer_id = None;
        self.total_chunks = 0;
        self.received_mask = 0;
        self.chunk_lens = [0; MAX_BOARD_CHUNKS];
    }

    /// Feed a chunk frame (`<= 237 B`). Returns `Ok(Some(total_len))` when complete;
    /// the assembled payload is then available via [`Self::assembled_bytes`].
    pub fn push_chunk(&mut self, frame: &[u8]) -> Result<Option<usize>, AppError> {
        if frame.len() < BOARD_CHUNK_HEADER_LEN {
            return Err(AppError::TruncatedInput);
        }
        if frame.len() > MAX_LORA_PAYLOAD_BYTES {
            return Err(AppError::PayloadExceedsMtu);
        }
        if frame[0] != BOARD_CHUNK_MAGIC || frame[3] != 0 {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let chunk_idx = frame[1] as usize;
        let total_chunks = frame[2] as usize;
        let transfer_id = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let data_len = u16::from_le_bytes([frame[8], frame[9]]) as usize;
        if total_chunks == 0 || total_chunks > MAX_BOARD_CHUNKS || chunk_idx >= total_chunks {
            return Err(AppError::ChunkOutOfRange);
        }
        if data_len > MAX_BOARD_CHUNK_DATA || frame.len() != BOARD_CHUNK_HEADER_LEN + data_len {
            return Err(AppError::TruncatedInput);
        }

        if self.active_transfer_id != Some(transfer_id) {
            self.reset();
            self.active_transfer_id = Some(transfer_id);
            self.total_chunks = total_chunks as u8;
        } else if self.total_chunks != total_chunks as u8 {
            return Err(AppError::ChunkMismatch);
        }

        let offset = chunk_idx * MAX_BOARD_CHUNK_DATA;
        self.buf[offset..offset + data_len]
            .copy_from_slice(&frame[BOARD_CHUNK_HEADER_LEN..BOARD_CHUNK_HEADER_LEN + data_len]);
        self.chunk_lens[chunk_idx] = data_len as u16;
        self.received_mask |= 1u8 << chunk_idx;

        let full_mask = (1u8 << total_chunks) - 1;
        if self.received_mask == full_mask {
            let mut total_len = 0usize;
            let mut i = 0;
            while i < total_chunks {
                total_len += self.chunk_lens[i] as usize;
                i += 1;
            }
            if total_len > MAX_SEALED_BOARD_PAYLOAD {
                self.reset();
                return Err(AppError::FieldTooLong);
            }
            Ok(Some(total_len))
        } else {
            Ok(None)
        }
    }

    /// Copy the completed reassembled payload into `out`.
    pub fn copy_assembled(&self, out: &mut [u8]) -> Result<usize, AppError> {
        let total_chunks = self.total_chunks as usize;
        if total_chunks == 0 || self.received_mask != ((1u8 << total_chunks) - 1) {
            return Err(AppError::TruncatedInput);
        }
        let mut pos = 0usize;
        let mut i = 0;
        while i < total_chunks {
            let clen = self.chunk_lens[i] as usize;
            if pos + clen > out.len() {
                return Err(AppError::BufferTooSmall);
            }
            let src_off = i * MAX_BOARD_CHUNK_DATA;
            out[pos..pos + clen].copy_from_slice(&self.buf[src_off..src_off + clen]);
            pos += clen;
            i += 1;
        }
        Ok(pos)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardIngestOutcome {
    ChatAppended,
    BulletinInserted,
    BulletinSuperseded { old_version: u16, tombstoned: bool },
}

/// Bounded `#![no_std]` channel-scoped chat + persistent bulletin board state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageBoardApp<
    const MAX_CHAT: usize = DEFAULT_MAX_CHAT_MSGS,
    const MAX_BULLETINS: usize = DEFAULT_MAX_BULLETINS,
> {
    chat: [Option<ChatMessage>; MAX_CHAT],
    chat_count: usize,
    bulletins: [Option<BulletinPost>; MAX_BULLETINS],
    bulletin_count: usize,
    chat_evictions: u32,
    bulletin_evictions: u32,
    stale_rejects: u32,
    duplicate_rejects: u32,
    decrypt_failures: u32,
}

impl<const MAX_CHAT: usize, const MAX_BULLETINS: usize> Default
    for MessageBoardApp<MAX_CHAT, MAX_BULLETINS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_CHAT: usize, const MAX_BULLETINS: usize> MessageBoardApp<MAX_CHAT, MAX_BULLETINS> {
    pub const CHAT_KIND: u8 = KIND_CHAT_MSG;
    pub const BULLETIN_KIND: u8 = KIND_BULLETIN_POST;

    pub const fn new() -> Self {
        Self {
            chat: [None; MAX_CHAT],
            chat_count: 0,
            bulletins: [None; MAX_BULLETINS],
            bulletin_count: 0,
            chat_evictions: 0,
            bulletin_evictions: 0,
            stale_rejects: 0,
            duplicate_rejects: 0,
            decrypt_failures: 0,
        }
    }

    pub const fn chat_len(&self) -> usize {
        self.chat_count
    }

    pub const fn bulletin_len(&self) -> usize {
        self.bulletin_count
    }

    pub const fn chat_evictions(&self) -> u32 {
        self.chat_evictions
    }

    pub const fn bulletin_evictions(&self) -> u32 {
        self.bulletin_evictions
    }

    pub const fn stale_rejects(&self) -> u32 {
        self.stale_rejects
    }

    pub const fn duplicate_rejects(&self) -> u32 {
        self.duplicate_rejects
    }

    pub const fn decrypt_failures(&self) -> u32 {
        self.decrypt_failures
    }

    pub fn reset(&mut self) {
        let mut i = 0;
        while i < MAX_CHAT {
            self.chat[i] = None;
            i += 1;
        }
        let mut j = 0;
        while j < MAX_BULLETINS {
            self.bulletins[j] = None;
            j += 1;
        }
        self.chat_count = 0;
        self.bulletin_count = 0;
        self.chat_evictions = 0;
        self.bulletin_evictions = 0;
        self.stale_rejects = 0;
        self.duplicate_rejects = 0;
        self.decrypt_failures = 0;
    }

    /// Open a wire payload (decrypting with `scope_key` if encrypted) and apply it to the board.
    pub fn ingest_wire_payload(
        &mut self,
        payload: &[u8],
        expected_scope_id: u32,
        scope_key: Option<&[u8; 32]>,
        cipher: &impl AeadCipher,
    ) -> Result<BoardIngestOutcome, AppError> {
        let record = match open_board_record(payload, expected_scope_id, scope_key, cipher) {
            Ok(r) => r,
            Err(e) => {
                if matches!(e, AppError::Crypto(_) | AppError::Unauthorized) {
                    self.decrypt_failures = self.decrypt_failures.saturating_add(1);
                }
                return Err(e);
            }
        };
        self.apply_record(record)
    }

    /// Apply a decoded [`BoardRecord`] directly.
    pub fn apply_record(&mut self, record: BoardRecord) -> Result<BoardIngestOutcome, AppError> {
        match record {
            BoardRecord::Chat(msg) => self.append_chat(msg),
            BoardRecord::Bulletin(post) => self.upsert_bulletin(post),
        }
    }

    pub fn append_chat(&mut self, msg: ChatMessage) -> Result<BoardIngestOutcome, AppError> {
        if MAX_CHAT == 0 {
            return Err(AppError::TableFull);
        }
        let mut empty_idx: Option<usize> = None;
        let mut i = 0;
        while i < MAX_CHAT {
            match &self.chat[i] {
                Some(existing)
                    if existing.scope_id == msg.scope_id
                        && existing.origin_uid == msg.origin_uid
                        && existing.msg_seq == msg.msg_seq =>
                {
                    self.duplicate_rejects = self.duplicate_rejects.saturating_add(1);
                    return Err(AppError::DuplicateRecord);
                }
                None if empty_idx.is_none() => {
                    empty_idx = Some(i);
                }
                _ => {}
            }
            i += 1;
        }
        if let Some(slot) = empty_idx {
            self.chat[slot] = Some(msg);
            self.chat_count += 1;
            return Ok(BoardIngestOutcome::ChatAppended);
        }

        // Evict oldest chat message by canonical `(ts_ms, origin_uid, msg_seq)`.
        let mut victim_idx = 0usize;
        let mut victim_key = (u64::MAX, u32::MAX, u32::MAX);
        let mut j = 0;
        while j < MAX_CHAT {
            if let Some(existing) = &self.chat[j] {
                let k = (existing.ts_ms, existing.origin_uid, existing.msg_seq);
                if k < victim_key {
                    victim_key = k;
                    victim_idx = j;
                }
            }
            j += 1;
        }
        self.chat[victim_idx] = Some(msg);
        self.chat_evictions = self.chat_evictions.saturating_add(1);
        Ok(BoardIngestOutcome::ChatAppended)
    }

    pub fn upsert_bulletin(&mut self, post: BulletinPost) -> Result<BoardIngestOutcome, AppError> {
        if MAX_BULLETINS == 0 {
            return Err(AppError::TableFull);
        }
        if post.version == 0 {
            return Err(AppError::InvalidRequest);
        }
        let mut empty_idx: Option<usize> = None;
        let mut i = 0;
        while i < MAX_BULLETINS {
            match &mut self.bulletins[i] {
                Some(existing)
                    if existing.scope_id == post.scope_id && existing.post_key == post.post_key =>
                {
                    if post.version <= existing.version {
                        self.stale_rejects = self.stale_rejects.saturating_add(1);
                        return Err(AppError::StaleVersion);
                    }
                    let old_version = existing.version;
                    *existing = post;
                    return Ok(BoardIngestOutcome::BulletinSuperseded {
                        old_version,
                        tombstoned: post.tombstone,
                    });
                }
                None if empty_idx.is_none() => {
                    empty_idx = Some(i);
                }
                _ => {}
            }
            i += 1;
        }

        if let Some(slot) = empty_idx {
            self.bulletins[slot] = Some(post);
            self.bulletin_count += 1;
            return Ok(BoardIngestOutcome::BulletinInserted);
        }

        // Evict oldest bulletin (tombstones first, then lowest `ts_ms`, then lowest `post_key`).
        let mut victim_idx = 0usize;
        let mut victim_rank = (1u8, u64::MAX, u32::MAX);
        let mut j = 0;
        while j < MAX_BULLETINS {
            if let Some(existing) = &self.bulletins[j] {
                let rank = (
                    if existing.tombstone { 0u8 } else { 1u8 },
                    existing.ts_ms,
                    existing.post_key,
                );
                if rank < victim_rank {
                    victim_rank = rank;
                    victim_idx = j;
                }
            }
            j += 1;
        }
        self.bulletins[victim_idx] = Some(post);
        self.bulletin_evictions = self.bulletin_evictions.saturating_add(1);
        Ok(BoardIngestOutcome::BulletinInserted)
    }

    pub fn get_bulletin(&self, scope_id: u32, post_key: u32) -> Option<&BulletinPost> {
        let mut i = 0;
        while i < MAX_BULLETINS {
            if let Some(b) = &self.bulletins[i] {
                if b.scope_id == scope_id && b.post_key == post_key {
                    return Some(b);
                }
            }
            i += 1;
        }
        None
    }

    /// Collect a deterministic, canonically ordered chat timeline for `scope_id`
    /// sorted by `(ts_ms, origin_uid, msg_seq)`.
    pub fn collect_chat_for_scope(&self, scope_id: u32, out: &mut [ChatMessage]) -> usize {
        let mut n = 0usize;
        let mut i = 0;
        while i < MAX_CHAT && n < out.len() {
            if let Some(m) = self.chat[i] {
                if m.scope_id == scope_id {
                    out[n] = m;
                    n += 1;
                }
            }
            i += 1;
        }
        // Insertion sort for deterministic #![no_std] canonical ordering.
        let mut a = 1;
        while a < n {
            let key = out[a];
            let mut b = a;
            while b > 0 {
                let prev = out[b - 1];
                if (prev.ts_ms, prev.origin_uid, prev.msg_seq)
                    > (key.ts_ms, key.origin_uid, key.msg_seq)
                {
                    out[b] = prev;
                    b -= 1;
                } else {
                    break;
                }
            }
            out[b] = key;
            a += 1;
        }
        n
    }

    /// Collect a deterministic, canonically ordered bulletin view for `scope_id`
    /// sorted by `(post_key, origin_uid)`.
    pub fn collect_bulletins_for_scope(
        &self,
        scope_id: u32,
        include_tombstones: bool,
        out: &mut [BulletinPost],
    ) -> usize {
        let mut n = 0usize;
        let mut i = 0;
        while i < MAX_BULLETINS && n < out.len() {
            if let Some(b) = self.bulletins[i] {
                if b.scope_id == scope_id && (include_tombstones || !b.tombstone) {
                    out[n] = b;
                    n += 1;
                }
            }
            i += 1;
        }
        let mut a = 1;
        while a < n {
            let key = out[a];
            let mut b = a;
            while b > 0 {
                let prev = out[b - 1];
                if (prev.post_key, prev.origin_uid) > (key.post_key, key.origin_uid) {
                    out[b] = prev;
                    b -= 1;
                } else {
                    break;
                }
            }
            out[b] = key;
            a += 1;
        }
        n
    }

    /// Detect missing monotonic `msg_seq` ranges per author within `scope_id`
    /// (e.g., if `msg_seq` 1 and 4 arrived from author `A`, reports `(A, 2..=3)`).
    ///
    /// Writes up to `out.len()` gaps in canonical `(author_uid, missing_from_seq)` order
    /// and returns the number of gaps written. Pure `#![no_std]`, zero heap.
    pub fn missing_seq_gaps(&self, scope_id: u32, out: &mut [ChatSeqGap]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let mut pairs = [(0u32, 0u32); MAX_CHAT];
        let mut n = 0usize;
        let mut i = 0;
        while i < MAX_CHAT {
            if let Some(m) = self.chat[i] {
                if m.scope_id == scope_id {
                    pairs[n] = (m.origin_uid, m.msg_seq);
                    n += 1;
                }
            }
            i += 1;
        }
        // Insertion sort by (origin_uid, msg_seq)
        let mut a = 1;
        while a < n {
            let key = pairs[a];
            let mut b = a;
            while b > 0 && pairs[b - 1] > key {
                pairs[b] = pairs[b - 1];
                b -= 1;
            }
            pairs[b] = key;
            a += 1;
        }
        let mut gaps = 0usize;
        let mut k = 1;
        while k < n && gaps < out.len() {
            let (prev_uid, prev_seq) = pairs[k - 1];
            let (cur_uid, cur_seq) = pairs[k];
            if prev_uid == cur_uid && cur_seq > prev_seq.saturating_add(1) {
                out[gaps] = ChatSeqGap {
                    author_uid: cur_uid,
                    missing_from_seq: prev_seq.saturating_add(1),
                    missing_to_seq: cur_seq - 1,
                };
                gaps += 1;
            }
            k += 1;
        }
        gaps
    }
}
