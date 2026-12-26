//! Pure `#![no_std]` `237 B` LoRa MTU wire codec for Meshanthrope Anchor-Beaconed Mesh.
//!
//! Supports `21 B / 33 B / 41 B` inner headers, `16 / 24 / 32 B` native L2 beacons,
//! `31 B` `SYNC_CURSOR_REQ`, `DATA_BUNDLE` multi-frame chunking, `Negentropy-LoRa (0x61)`,
//! `DISCOVERY_ADVERT`, and `TransportAdapter` underlay MTU bounds.
//!
//! Spec: `docs/01-architecture-and-reconciliation.md` §1.1, `docs/13-compatibility-and-border-gateways.md` §1.2
//! Formal: `kani_proofs.rs` (`proof_frame_codec_237b_roundtrip_no_panic`,
//!                           `proof_beacon_codec_roundtrip_no_panic`,
//!                           `proof_databundle_chunk_reassembly_237b_bounds`)

pub const MAX_LORA_PAYLOAD_BYTES: usize = 237;
pub const MAX_INNER_MTU: usize = MAX_LORA_PAYLOAD_BYTES;
pub const HDR_BASELINE_LEN: usize = 19;
pub const HDR_FULL_AEAD_LEN: usize = 31;
pub const HDR_SCOPED_AEAD_LEN: usize = 39;
pub const HDR_BCAST_SAVINGS: usize = 4;
pub const BEACON_MIN_LEN: usize = 16;
pub const BEACON_STD_LEN: usize = 24;
pub const BEACON_EXT_LEN: usize = 32;
pub const SYNC_CURSOR_REQ_LEN: usize = 29;
pub const NEGENTROPY_VERSION: u8 = 0x61;

pub const DATA_BUNDLE_HDR_LEN: usize = 9;
pub const CHUNK_HDR_LEN: usize = 4;
pub const APP_UPLINK_HDR_LEN: usize = 8;
pub const DIRECT_P2P_DATA_HDR_LEN: usize = 9;
pub const FLAG_CHUNKED: u8 = 0x01;
/// Chunk carries a GF(256) Random Linear Network Coding (RLNC) linear combination.
pub const FLAG_CHUNK_RLNC: u8 = 0x04;
/// Maximum item count encoded in `DataBundleHeader` byte 8 bits `0..=5` (bit 7 = `FLAG_CHUNKED`, bit 6 = `FLAG_CHUNK_RLNC`).
pub const DATA_BUNDLE_MAX_ITEM_COUNT: u8 = 0x3F;

/// Validated `DataBundle` item count (`0..=63`, fitting in `DataBundleHeader` byte 8 bits `0..=5`).
///
/// ```compile_fail
/// use meshanthrope_core::codec::BundleCount;
/// // Private inner field prevents constructing an out-of-range (> 63) count.
/// let _bad = BundleCount(64);
/// ```
///
/// ```
/// use meshanthrope_core::codec::BundleCount;
/// assert!(BundleCount::new(63).is_some());
/// assert!(BundleCount::new(64).is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleCount(u8);

impl BundleCount {
    pub const fn new(count: u8) -> Option<Self> {
        if count <= DATA_BUNDLE_MAX_ITEM_COUNT {
            Some(Self(count))
        } else {
            None
        }
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Exhaustive wire classification of a `ChunkHeader` under `DataBundleHeader.flags`.
///
/// Forces receivers (`on_rx_data_bundle`, `DataBundleReassembler`) to handle systematic,
/// single-parity XOR FEC, and GF(256) RLNC coded chunks explicitly at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireChunk {
    Systematic { idx: u8, total: u8 },
    XorParity { total: u8 },
    RlncCoded { parity_idx: u8, total: u8 },
}

/// Pack 28-bit `ts_delta_ms` (low 28 bits) and 4-bit `prio_flags` (high 4 bits) into one `u32`.
pub const fn pack_ts_prio(ts_delta_ms: u32, prio_flags: u8) -> u32 {
    (ts_delta_ms & 0x0FFF_FFFF) | (((prio_flags as u32) & 0x0F) << 28)
}

/// Unpack `(ts_delta_ms, prio_flags)` from a packed `ts_prio` word.
pub const fn unpack_ts_prio(word: u32) -> (u32, u8) {
    (word & 0x0FFF_FFFF, ((word >> 28) & 0x0F) as u8)
}

/// Compact `8 B` `APP_UPLINK` (`MsgType = 0x0E`) body header.
/// `origin_uid` is inherited from `FrameHeader.src_node`, and `cell_id` from `dst_node`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppUplinkHeader {
    pub event_id: u32,
    pub ts_delta_ms: u32,
    pub prio_flags: u8,
}

impl AppUplinkHeader {
    pub fn encode(&self, out: &mut [u8; APP_UPLINK_HDR_LEN]) {
        out[0..4].copy_from_slice(&self.event_id.to_le_bytes());
        out[4..8].copy_from_slice(&pack_ts_prio(self.ts_delta_ms, self.prio_flags).to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < APP_UPLINK_HDR_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let event_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let ts_prio = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let (ts_delta_ms, prio_flags) = unpack_ts_prio(ts_prio);
        Ok(Self {
            event_id,
            ts_delta_ms,
            prio_flags,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HeaderProfile {
    /// 21 B: 13 B base + 4 B nonce_trunc + 4 B mic_trunc -> 216 B payload
    Baseline = 0,
    /// 33 B: 13 B base + 4 B nonce_trunc + 16 B tag -> 204 B payload
    FullAead = 1,
    /// 41 B: 13 B base + 4 B scope_id + 8 B nonce + 16 B tag -> 196 B payload
    ScopedAead = 2,
}

impl HeaderProfile {
    pub const fn header_len(self) -> usize {
        match self {
            Self::Baseline => HDR_BASELINE_LEN,
            Self::FullAead => HDR_FULL_AEAD_LEN,
            Self::ScopedAead => HDR_SCOPED_AEAD_LEN,
        }
    }

    pub const fn max_payload(self) -> usize {
        MAX_INNER_MTU - self.header_len()
    }
}

/// Transport underlay adapter enforcing exact per-underlay MTU ceilings (`docs/13` §1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TransportAdapter {
    /// Native Meshanthrope L2 framing (237 B inner MTU)
    NativeLora = 0,
    /// Meshtastic opaque secondary PSK relay (237 B inner MTU)
    MeshtasticOpaquePsk = 1,
    /// Meshtastic AQ== outer wrapper + PRIVATE_APP portnum (227 B inner MTU)
    MeshtasticPrivateApp = 2,
    /// MeshCore PAYLOAD_TYPE_RAW_CUSTOM (0x0F) tunnel (164 B inner MTU)
    MeshCoreRawCustom = 3,
}

impl TransportAdapter {
    pub const fn max_inner_mtu(self) -> usize {
        match self {
            Self::NativeLora | Self::MeshtasticOpaquePsk => 237,
            Self::MeshtasticPrivateApp => 227,
            Self::MeshCoreRawCustom => 164,
        }
    }

    pub const fn allows_p2_bulk(self) -> bool {
        matches!(self, Self::NativeLora)
    }

    pub const fn max_payload(self, profile: HeaderProfile) -> usize {
        self.max_inner_mtu().saturating_sub(profile.header_len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Beacon = 0x01,
    SyncCursorReq = 0x02,
    DataBundle = 0x03,
    NegSyncFrame = 0x04,
    DiscoveryAdvert = 0x05,
    MailboxIndex = 0x06,
    DirectP2p = 0x07,
    JoinReq = 0x08,
    JoinAck = 0x09,
    ConfigEpoch = 0x0A,
    PhyLease = 0x0B,
    OwnerControl = 0x0C,
    KemHandshake = 0x0D,
    AppUplink = 0x0E,
}

impl MsgType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Beacon),
            0x02 => Some(Self::SyncCursorReq),
            0x03 => Some(Self::DataBundle),
            0x04 => Some(Self::NegSyncFrame),
            0x05 => Some(Self::DiscoveryAdvert),
            0x06 => Some(Self::MailboxIndex),
            0x07 => Some(Self::DirectP2p),
            0x08 => Some(Self::JoinReq),
            0x09 => Some(Self::JoinAck),
            0x0A => Some(Self::ConfigEpoch),
            0x0B => Some(Self::PhyLease),
            0x0C => Some(Self::OwnerControl),
            0x0D => Some(Self::KemHandshake),
            0x0E => Some(Self::AppUplink),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub msg_type: u8,
    pub proto_ver: u8,
    pub src_node: u32,
    pub dst_node: u32,
    pub epoch: u16,
    pub flags_suite: u8,
    pub scope_id: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    TruncatedInput,
    PayloadExceedsMtu,
    InvalidProfile,
    InvalidBeaconLen,
    InvalidVersion,
    NonMonotonicRange,
    InvalidNegMode,
    BufferTooSmall,
    InvalidChunkIndex,
    ChunkBundleMismatch,
    DuplicateOrTooManyChunks,
    NonCanonicalVarint,
}

/// Word-wise GF(2) rotate-XOR checksum bit-for-bit identical to
/// `miser::retention::checksum_slot` (verified by cross-crate parity test in
/// `meshanthrope-device::retention`). Keeps `meshanthrope-core` strictly
/// zero-dependency while avoiding 64-bit multipliers or CRC bit-blasting in Kani.
#[inline]
pub const fn checksum_words_miser_compat<const N: usize>(header: u32, payload: &[u32; N]) -> u32 {
    let mut acc: u32 = 0xA55A_3C96 ^ header;
    let mut i = 0usize;
    while i < N {
        acc = acc.rotate_left(5) ^ payload[i];
        i += 1;
    }
    acc
}

/// Deterministic header-binding digest for `encode_frame` so header bytes `13..hlen`
/// are never left as an unauthenticated all-zero placeholder.
/// Uses [`checksum_words_miser_compat`] (`miser::retention::checksum_slot`-identical
/// GF(2) rotate-XOR) with zero 64-bit multipliers or CRC bit-blasting.
pub(crate) const fn compute_header_binding_bytes(
    profile: HeaderProfile,
    hdr: &FrameHeader,
    payload: &[u8],
) -> [u8; 28] {
    let hdr_tag = ((profile as u32) << 24)
        | ((hdr.msg_type as u32) << 16)
        | ((hdr.proto_ver as u32) << 8)
        | (hdr.flags_suite as u32);
    let sid = match hdr.scope_id {
        Some(v) => v,
        None => 0,
    };
    let hdr_words = [hdr.src_node, hdr.dst_node, hdr.epoch as u32, sid];
    let w0 = checksum_words_miser_compat(hdr_tag, &hdr_words);
    let mut p_acc = w0 ^ (payload.len() as u32);
    let mut j = 0usize;
    while j < payload.len() && j < MAX_INNER_MTU {
        p_acc = p_acc.rotate_left(5) ^ (payload[j] as u32);
        j += 1;
    }
    let w1 = checksum_words_miser_compat(p_acc, &hdr_words);
    let words = [
        w0,
        w1,
        w0 ^ w1.rotate_left(7),
        w1 ^ w0.rotate_left(13),
        w0.wrapping_add(w1),
        w1.rotate_left(5) ^ p_acc,
        w0.rotate_left(11) ^ (payload.len() as u32),
    ];
    let mut out = [0u8; 28];
    let mut i = 0usize;
    while i < 7 {
        let bytes = words[i].to_le_bytes();
        out[i * 4] = bytes[0];
        out[i * 4 + 1] = bytes[1];
        out[i * 4 + 2] = bytes[2];
        out[i * 4 + 3] = bytes[3];
        i += 1;
    }
    out
}

/// Pack 2-bit `proto_ver` (bits 6..7), 1-bit `is_broadcast` (bit 5), and 5-bit `msg_type` (bits 0..4).
pub const fn pack_ver_type(proto_ver: u8, is_bcast: bool, msg_type: u8) -> u8 {
    ((proto_ver & 0x03) << 6) | (if is_bcast { 0x20 } else { 0 }) | (msg_type & 0x1F)
}

/// Unpack `(proto_ver, is_broadcast, msg_type)` from byte 0 of `FrameHeader`.
pub const fn unpack_ver_type(byte: u8) -> (u8, bool, u8) {
    ((byte >> 6) & 0x03, (byte & 0x20) != 0, byte & 0x1F)
}

/// Wire header length for a given `(HeaderProfile, dst_node == u32::MAX)`.
pub const fn wire_header_len(profile: HeaderProfile, is_bcast: bool) -> usize {
    let base = profile.header_len();
    if is_bcast {
        base - HDR_BCAST_SAVINGS
    } else {
        base
    }
}

/// Encode an inner Anchor protocol frame into a fixed `237 B` MTU buffer.
/// Broadcast frames (`dst_node == u32::MAX`) omit the 4-byte `dst_node` via bit 5 of byte 0
/// (`15 B` Baseline / `27 B` FullAead / `35 B` ScopedAead).
pub fn encode_frame(
    profile: HeaderProfile,
    hdr: &FrameHeader,
    payload: &[u8],
    out: &mut [u8; MAX_INNER_MTU],
) -> Result<usize, CodecError> {
    let is_bcast = hdr.dst_node == u32::MAX;
    let hlen = wire_header_len(profile, is_bcast);
    if payload.len() > MAX_INNER_MTU - hlen {
        return Err(CodecError::PayloadExceedsMtu);
    }
    out[0] = pack_ver_type(hdr.proto_ver, is_bcast, hdr.msg_type);
    out[1..5].copy_from_slice(&hdr.src_node.to_le_bytes());
    let mut off = 5usize;
    if !is_bcast {
        out[5..9].copy_from_slice(&hdr.dst_node.to_le_bytes());
        off = 9;
    }
    out[off] = hdr.epoch as u8;
    out[off + 1] = hdr.flags_suite;
    off += 2;

    let binding = compute_header_binding_bytes(profile, hdr, payload);
    match profile {
        HeaderProfile::Baseline => {
            // 4 B derived nonce_trunc + 4 B mic_trunc
            out[off..off + 8].copy_from_slice(&binding[0..8]);
        }
        HeaderProfile::FullAead => {
            // 4 B derived nonce_trunc + 16 B tag
            out[off..off + 20].copy_from_slice(&binding[0..20]);
        }
        HeaderProfile::ScopedAead => {
            let sid = hdr.scope_id.unwrap_or(0);
            out[off..off + 4].copy_from_slice(&sid.to_le_bytes());
            // 8 B nonce + 16 B tag
            out[off + 4..off + 28].copy_from_slice(&binding[0..24]);
        }
    }

    let total = hlen + payload.len();
    out[hlen..total].copy_from_slice(payload);
    Ok(total)
}

/// Decode an inner Anchor protocol frame from a byte slice (zero-panic, `<= 237 B`).
pub fn decode_frame(
    profile: HeaderProfile,
    buf: &[u8],
) -> Result<(FrameHeader, &[u8]), CodecError> {
    if buf.is_empty() || buf.len() > MAX_INNER_MTU {
        return Err(CodecError::TruncatedInput);
    }
    let (proto_ver, is_bcast, msg_type) = unpack_ver_type(buf[0]);
    let hlen = wire_header_len(profile, is_bcast);
    if buf.len() < hlen {
        return Err(CodecError::TruncatedInput);
    }
    let src_node = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let (dst_node, off) = if is_bcast {
        (u32::MAX, 5usize)
    } else {
        (u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]), 9usize)
    };
    let epoch = buf[off] as u16;
    let flags_suite = buf[off + 1];
    let suffix_off = off + 2;
    let scope_id = if matches!(profile, HeaderProfile::ScopedAead) {
        Some(u32::from_le_bytes([
            buf[suffix_off],
            buf[suffix_off + 1],
            buf[suffix_off + 2],
            buf[suffix_off + 3],
        ]))
    } else {
        None
    };
    let hdr = FrameHeader {
        msg_type,
        proto_ver,
        src_node,
        dst_node,
        epoch,
        flags_suite,
        scope_id,
    };
    Ok((hdr, &buf[hlen..]))
}

/// `DATA_BUNDLE` (`MsgType = 0x03`) 9 B metadata header.
/// Packs `FLAG_CHUNKED` in bit 7 (`0x80`), `FLAG_CHUNK_RLNC` in bit 6 (`0x40`), and `count` (`0..=63`) in bits `0..=5` (`0x3F`) of byte 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataBundleHeader {
    pub cell_id: u32,
    pub base_seq: u32,
    pub count: u8,
    pub flags: u8,
}

impl DataBundleHeader {
    pub fn encode(&self, out: &mut [u8; DATA_BUNDLE_HDR_LEN]) {
        out[0..4].copy_from_slice(&self.cell_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.base_seq.to_le_bytes());
        let chunked_bit = if (self.flags & FLAG_CHUNKED) != 0 {
            0x80
        } else {
            0
        };
        let rlnc_bit = if (self.flags & FLAG_CHUNK_RLNC) != 0 {
            0x40
        } else {
            0
        };
        out[8] = chunked_bit | rlnc_bit | (self.count & DATA_BUNDLE_MAX_ITEM_COUNT);
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < DATA_BUNDLE_HDR_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let packed = buf[8];
        let mut flags = 0u8;
        if (packed & 0x80) != 0 {
            flags |= FLAG_CHUNKED;
        }
        if (packed & 0x40) != 0 {
            flags |= FLAG_CHUNK_RLNC;
        }
        Ok(Self {
            cell_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            base_seq: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            count: packed & DATA_BUNDLE_MAX_ITEM_COUNT,
            flags,
        })
    }
}

/// Optional 4 B chunking header appended right after `DataBundleHeader` when `flags & FLAG_CHUNKED != 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkHeader {
    pub bundle_id: u16,
    pub chunk_idx: u8,
    pub total_chunks: u8,
}

impl ChunkHeader {
    /// Classify `(chunk_idx, total_chunks)` against `bundle_flags` into an exhaustive [`WireChunk`],
    /// returning `None` for illegal chunk indices or zero `total_chunks`.
    pub const fn classify(&self, bundle_flags: u8) -> Option<WireChunk> {
        if self.total_chunks == 0 {
            return None;
        }
        if self.chunk_idx < self.total_chunks {
            return Some(WireChunk::Systematic {
                idx: self.chunk_idx,
                total: self.total_chunks,
            });
        }
        if self.total_chunks < 2 {
            return None;
        }
        if (bundle_flags & FLAG_CHUNK_RLNC) != 0 {
            if (self.total_chunks as usize) <= crate::rlnc::RLNC_MAX_K
                && self.chunk_idx < self.total_chunks.saturating_add(2)
            {
                Some(WireChunk::RlncCoded {
                    parity_idx: self.chunk_idx - self.total_chunks,
                    total: self.total_chunks,
                })
            } else {
                None
            }
        } else if self.chunk_idx == self.total_chunks {
            Some(WireChunk::XorParity {
                total: self.total_chunks,
            })
        } else {
            None
        }
    }

    /// True iff `(chunk_idx, total_chunks)` is a legal systematic, XOR FEC, or GF(256) RLNC wire chunk for `bundle_flags`.
    pub const fn is_valid_wire_chunk(&self, bundle_flags: u8) -> bool {
        self.classify(bundle_flags).is_some()
    }

    pub fn encode(&self, out: &mut [u8; CHUNK_HDR_LEN]) {
        out[0..2].copy_from_slice(&self.bundle_id.to_le_bytes());
        out[2] = self.chunk_idx;
        out[3] = self.total_chunks;
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < CHUNK_HDR_LEN {
            return Err(CodecError::TruncatedInput);
        }
        Ok(Self {
            bundle_id: u16::from_le_bytes([buf[0], buf[1]]),
            chunk_idx: buf[2],
            total_chunks: buf[3],
        })
    }
}

/// Bounded `#![no_std]` multi-frame `DATA_BUNDLE` chunker enforcing `<= 237 B` (or adapter MTU).
#[derive(Clone, Copy, Debug)]
pub struct DataBundleChunker<'a> {
    pub profile: HeaderProfile,
    pub adapter: TransportAdapter,
    pub cell_id: u32,
    pub base_seq: u32,
    pub item_count: u8,
    pub bundle_id: u16,
    pub data: &'a [u8],
    total_chunks: u8,
    chunk_payload_cap: usize,
    next_idx: u8,
}

impl<'a> DataBundleChunker<'a> {
    pub fn new(
        profile: HeaderProfile,
        adapter: TransportAdapter,
        cell_id: u32,
        base_seq: u32,
        bundle_id: u16,
        data: &'a [u8],
    ) -> Result<Self, CodecError> {
        Self::with_item_count(profile, adapter, cell_id, base_seq, 1, bundle_id, data)
    }

    pub fn with_item_count(
        profile: HeaderProfile,
        adapter: TransportAdapter,
        cell_id: u32,
        base_seq: u32,
        item_count: u8,
        bundle_id: u16,
        data: &'a [u8],
    ) -> Result<Self, CodecError> {
        let overhead = DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN;
        let max_body = adapter.max_payload(profile);
        if max_body <= overhead {
            return Err(CodecError::BufferTooSmall);
        }
        let chunk_payload_cap = max_body - overhead;
        let total = if data.is_empty() {
            1
        } else {
            data.len().div_ceil(chunk_payload_cap)
        };
        if total > u8::MAX as usize {
            return Err(CodecError::DuplicateOrTooManyChunks);
        }
        Ok(Self {
            profile,
            adapter,
            cell_id,
            base_seq,
            item_count,
            bundle_id,
            data,
            total_chunks: total as u8,
            chunk_payload_cap,
            next_idx: 0,
        })
    }

    pub const fn total_chunks(&self) -> u8 {
        self.total_chunks
    }

    pub const fn remaining_chunks(&self) -> u8 {
        self.total_chunks.saturating_sub(self.next_idx)
    }

    /// Encode the next `<= 237 B` `DataBundle` frame into `out`, returning `Ok(Some(frame_len))` or `Ok(None)` when finished.
    pub fn next_frame(
        &mut self,
        src_node: u32,
        dst_node: u32,
        epoch: u16,
        flags_suite: u8,
        scope_id: Option<u32>,
        out: &mut [u8; MAX_INNER_MTU],
    ) -> Result<Option<usize>, CodecError> {
        if self.next_idx >= self.total_chunks {
            return Ok(None);
        }
        let idx = self.next_idx as usize;
        let start = idx.saturating_mul(self.chunk_payload_cap);
        let end = start
            .saturating_add(self.chunk_payload_cap)
            .min(self.data.len());
        let slice = if start <= self.data.len() {
            &self.data[start..end]
        } else {
            &[]
        };

        let mut body = [0u8; MAX_INNER_MTU];
        let bh = DataBundleHeader {
            cell_id: self.cell_id,
            base_seq: self.base_seq,
            count: self.item_count,
            flags: FLAG_CHUNKED,
        };
        let mut bh_bytes = [0u8; DATA_BUNDLE_HDR_LEN];
        bh.encode(&mut bh_bytes);
        body[0..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_bytes);

        let ch = ChunkHeader {
            bundle_id: self.bundle_id,
            chunk_idx: self.next_idx,
            total_chunks: self.total_chunks,
        };
        let mut ch_bytes = [0u8; CHUNK_HDR_LEN];
        ch.encode(&mut ch_bytes);
        body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_bytes);

        let body_len = DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + slice.len();
        if body_len > self.adapter.max_payload(self.profile) {
            return Err(CodecError::PayloadExceedsMtu);
        }
        body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..body_len].copy_from_slice(slice);

        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node,
            dst_node,
            epoch,
            flags_suite,
            scope_id,
        };
        let written = encode_frame(self.profile, &hdr, &body[..body_len], out)?;
        if written > self.adapter.max_inner_mtu() {
            return Err(CodecError::PayloadExceedsMtu);
        }
        self.next_idx = self.next_idx.saturating_add(1);
        Ok(Some(written))
    }
}

/// Zero-panic, zero-heap multi-frame `DATA_BUNDLE` reassembler with bitmask tracking.
pub struct DataBundleReassembler<const MAX_BUF: usize, const MAX_CHUNKS: usize> {
    cell_id: u32,
    base_seq: u32,
    item_count: u8,
    bundle_id: u16,
    total_chunks: u8,
    chunk_stride: usize,
    total_len: usize,
    last_chunk_len: usize,
    last_chunk_stashed: bool,
    received_mask: [u64; 4], // Supports up to 256 chunks
    received_count: u8,
    active: bool,
    buf: [u8; MAX_BUF],
}

impl<const MAX_BUF: usize, const MAX_CHUNKS: usize> DataBundleReassembler<MAX_BUF, MAX_CHUNKS> {
    pub const fn new() -> Self {
        Self {
            cell_id: 0,
            base_seq: 0,
            item_count: 0,
            bundle_id: 0,
            total_chunks: 0,
            chunk_stride: 0,
            total_len: 0,
            last_chunk_len: 0,
            last_chunk_stashed: false,
            received_mask: [0u64; 4],
            received_count: 0,
            active: false,
            buf: [0u8; MAX_BUF],
        }
    }

    pub fn reset(&mut self) {
        self.cell_id = 0;
        self.base_seq = 0;
        self.item_count = 0;
        self.bundle_id = 0;
        self.total_chunks = 0;
        self.chunk_stride = 0;
        self.total_len = 0;
        self.last_chunk_len = 0;
        self.last_chunk_stashed = false;
        self.received_mask = [0u64; 4];
        self.received_count = 0;
        self.active = false;
    }

    fn is_received(&self, idx: u8) -> bool {
        let word = (idx as usize) / 64;
        let bit = (idx as usize) % 64;
        if word >= 4 {
            return false;
        }
        (self.received_mask[word] & (1u64 << bit)) != 0
    }

    fn mark_received(&mut self, idx: u8) {
        let word = (idx as usize) / 64;
        let bit = (idx as usize) % 64;
        if word < 4 {
            self.received_mask[word] |= 1u64 << bit;
        }
    }

    /// Ingest a decoded `DataBundle` frame body (`DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + payload`).
    /// Returns `Ok(Some(reassembled_len))` when all chunks `0..total_chunks` have been received.
    pub fn ingest_body(&mut self, body: &[u8]) -> Result<Option<usize>, CodecError> {
        let bh = DataBundleHeader::decode(body)?;
        if (bh.flags & FLAG_CHUNKED) == 0 {
            let payload = &body[DATA_BUNDLE_HDR_LEN..];
            if payload.len() > MAX_BUF {
                return Err(CodecError::BufferTooSmall);
            }
            self.buf[..payload.len()].copy_from_slice(payload);
            self.total_len = payload.len();
            self.active = false;
            return Ok(Some(payload.len()));
        }

        if body.len() < DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let ch = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..])?;
        // GF(256) RLNC coded chunk (`FLAG_CHUNK_RLNC`, `total_chunks in 2..=4`, `chunk_idx >= total_chunks`).
        // Payload layout: `[orig_total_len_le: u16][coeffs: [u8; 4]][coded_bytes; stride]`.
        if (bh.flags & FLAG_CHUNK_RLNC) != 0
            && ch.total_chunks >= 2
            && (ch.total_chunks as usize) <= crate::rlnc::RLNC_MAX_K
            && ch.chunk_idx >= ch.total_chunks
            && ch.chunk_idx < ch.total_chunks.saturating_add(2)
        {
            let payload = &body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..];
            if payload.len() < 7 {
                return Ok(None);
            }
            if !self.active
                || self.bundle_id != ch.bundle_id
                || self.total_chunks != ch.total_chunks
                || self.cell_id != bh.cell_id
                || self.base_seq != bh.base_seq
                || self.item_count != bh.count
            {
                return Ok(None);
            }
            let orig_total_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
            let coeffs = [payload[2], payload[3], payload[4], payload[5]];
            let coded = &payload[6..];
            let stride = coded.len();
            if stride == 0
                || orig_total_len == 0
                || orig_total_len > MAX_BUF
                || orig_total_len > (ch.total_chunks as usize).saturating_mul(stride)
                || (self.chunk_stride != 0 && self.chunk_stride != stride)
            {
                return Ok(None);
            }
            // Fast path: 1 missing systematic chunk `m` -> recover directly via GF(256) inverse!
            if self.received_count.saturating_add(1) == self.total_chunks {
                let mut missing = None;
                let mut c = 0usize;
                while c < ch.total_chunks as usize {
                    if (self.received_mask[c / 64] & (1u64 << (c % 64))) == 0 {
                        missing = Some(c);
                        break;
                    }
                    c += 1;
                }
                let Some(m) = missing else {
                    return Ok(None);
                };
                let cm = coeffs[m];
                if cm == 0 {
                    return Ok(None);
                }
                // Unstash last chunk if it arrived alone earlier so `self.buf[off]` reads real bytes.
                if self.last_chunk_stashed {
                    if self.last_chunk_len > stride {
                        return Ok(None);
                    }
                    let last_off = ((self.total_chunks as usize) - 1).saturating_mul(stride);
                    let last_end = match last_off.checked_add(self.last_chunk_len) {
                        Some(v) if v <= MAX_BUF => v,
                        _ => return Ok(None),
                    };
                    let stash_start = MAX_BUF.saturating_sub(self.last_chunk_len);
                    if last_off != stash_start {
                        self.buf.copy_within(stash_start..MAX_BUF, last_off);
                    }
                    self.chunk_stride = stride;
                    self.last_chunk_stashed = false;
                    if last_end > self.total_len {
                        self.total_len = last_end;
                    }
                }
                let inv_cm = crate::rlnc::gf256_inv(cm);
                let m_start = m.saturating_mul(stride);
                let m_end = m_start.saturating_add(stride).min(orig_total_len);
                let mut j = 0usize;
                while m_start + j < m_end {
                    let mut rhs = coded[j];
                    let mut k = 0usize;
                    while k < ch.total_chunks as usize {
                        if k != m {
                            let off = k.saturating_mul(stride) + j;
                            if off < orig_total_len {
                                rhs ^= crate::rlnc::gf256_mul(coeffs[k], self.buf[off]);
                            }
                        }
                        k += 1;
                    }
                    self.buf[m_start + j] = crate::rlnc::gf256_mul(rhs, inv_cm);
                    j += 1;
                }
                self.received_mask[m / 64] |= 1u64 << (m % 64);
                self.received_count = self.total_chunks;
                self.total_len = orig_total_len;
                self.active = false;
                return Ok(Some(orig_total_len));
            }
            return Ok(None);
        }
        // Patent-free Single-Parity XOR FEC chunk (`chunk_idx == total_chunks`, `total_chunks >= 2`).
        // Payload layout: `[orig_total_len_le: u16][xor_parity_bytes; stride]`.
        if ch.total_chunks >= 2
            && ch.chunk_idx == ch.total_chunks
            && (ch.total_chunks as usize) <= MAX_CHUNKS
            && MAX_CHUNKS <= 256
        {
            let payload = &body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..];
            if payload.len() < 3 {
                return Ok(None);
            }
            if !self.active
                || self.bundle_id != ch.bundle_id
                || self.total_chunks != ch.total_chunks
                || self.cell_id != bh.cell_id
                || self.base_seq != bh.base_seq
                || self.item_count != bh.count
                || self.received_count.saturating_add(1) != self.total_chunks
            {
                return Ok(None);
            }
            let orig_total_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
            let parity = &payload[2..];
            let stride = parity.len();
            if stride == 0 || orig_total_len == 0 || orig_total_len > MAX_BUF {
                return Ok(None);
            }
            if self.chunk_stride != 0 && self.chunk_stride != stride {
                return Ok(None);
            }
            // Find the single missing chunk index.
            let mut missing_idx: Option<usize> = None;
            let mut c = 0usize;
            while c < self.total_chunks as usize {
                if !self.is_received(c as u8) {
                    missing_idx = Some(c);
                    break;
                }
                c += 1;
            }
            let Some(miss) = missing_idx else {
                return Ok(None);
            };
            // Unstash last chunk if it arrived alone earlier.
            if self.last_chunk_stashed {
                if self.last_chunk_len > stride {
                    return Ok(None);
                }
                let last_off = ((self.total_chunks as usize) - 1).saturating_mul(stride);
                let last_end = match last_off.checked_add(self.last_chunk_len) {
                    Some(v) if v <= MAX_BUF => v,
                    _ => return Ok(None),
                };
                let stash_start = MAX_BUF.saturating_sub(self.last_chunk_len);
                if last_off != stash_start {
                    self.buf.copy_within(stash_start..MAX_BUF, last_off);
                }
                self.chunk_stride = stride;
                self.last_chunk_stashed = false;
                if last_end > self.total_len {
                    self.total_len = last_end;
                }
            }
            let miss_off = miss.saturating_mul(stride);
            let miss_len = if miss + 1 == self.total_chunks as usize {
                orig_total_len.saturating_sub(miss_off)
            } else {
                stride
            };
            if miss_len > stride || miss_off.saturating_add(miss_len) > MAX_BUF {
                return Ok(None);
            }
            let mut j = 0usize;
            while j < miss_len && j < MAX_BUF {
                let mut acc = parity[j];
                let mut k = 0usize;
                while k < self.total_chunks as usize && k < MAX_CHUNKS {
                    if k != miss {
                        let k_off = k.saturating_mul(stride) + j;
                        if k_off < orig_total_len && k_off < MAX_BUF {
                            acc ^= self.buf[k_off];
                        }
                    }
                    k += 1;
                }
                self.buf[miss_off + j] = acc;
                j += 1;
            }
            self.chunk_stride = stride;
            self.total_len = orig_total_len;
            self.mark_received(miss as u8);
            self.received_count = self.total_chunks;
            return Ok(Some(self.total_len));
        }
        if ch.total_chunks == 0
            || ch.chunk_idx >= ch.total_chunks
            || (ch.total_chunks as usize) > MAX_CHUNKS
            || MAX_CHUNKS > 256
        {
            return Err(CodecError::InvalidChunkIndex);
        }
        let payload = &body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..];

        if !self.active || self.bundle_id != ch.bundle_id {
            self.reset();
            self.active = true;
            self.cell_id = bh.cell_id;
            self.base_seq = bh.base_seq;
            self.item_count = bh.count;
            self.bundle_id = ch.bundle_id;
            self.total_chunks = ch.total_chunks;
        } else if self.total_chunks != ch.total_chunks
            || self.cell_id != bh.cell_id
            || self.base_seq != bh.base_seq
            || self.item_count != bh.count
        {
            return Err(CodecError::ChunkBundleMismatch);
        }

        if self.is_received(ch.chunk_idx) {
            return if self.received_count == self.total_chunks {
                Ok(Some(self.total_len))
            } else {
                Ok(None)
            };
        }

        let is_last = ch.chunk_idx + 1 == ch.total_chunks;
        if ch.total_chunks == 1 {
            if payload.len() > MAX_BUF {
                return Err(CodecError::BufferTooSmall);
            }
            self.buf[..payload.len()].copy_from_slice(payload);
            self.chunk_stride = payload.len();
            self.total_len = payload.len();
            self.mark_received(ch.chunk_idx);
            self.received_count = 1;
            return Ok(Some(self.total_len));
        }

        if is_last && self.chunk_stride == 0 {
            if payload.len() > MAX_BUF {
                return Err(CodecError::BufferTooSmall);
            }
            let stash_start = MAX_BUF - payload.len();
            self.buf[stash_start..MAX_BUF].copy_from_slice(payload);
            self.last_chunk_len = payload.len();
            self.last_chunk_stashed = true;
            self.mark_received(ch.chunk_idx);
            self.received_count = self.received_count.saturating_add(1);
            return Ok(None);
        }

        // Compute candidate stride without mutating state until all bounds pass
        let next_stride = if !is_last {
            if self.chunk_stride == 0 {
                if payload.is_empty() {
                    return Err(CodecError::TruncatedInput);
                }
                payload.len()
            } else if payload.len() != self.chunk_stride {
                return Err(CodecError::ChunkBundleMismatch);
            } else {
                self.chunk_stride
            }
        } else {
            if payload.len() > self.chunk_stride {
                return Err(CodecError::ChunkBundleMismatch);
            }
            self.chunk_stride
        };

        let offset = (ch.chunk_idx as usize).saturating_mul(next_stride);
        let end = offset
            .checked_add(payload.len())
            .ok_or(CodecError::BufferTooSmall)?;
        if end > MAX_BUF {
            return Err(CodecError::BufferTooSmall);
        }

        let stash_start = MAX_BUF.saturating_sub(self.last_chunk_len);
        if self.last_chunk_stashed {
            if self.last_chunk_len > next_stride {
                return Err(CodecError::ChunkBundleMismatch);
            }
            let last_off = ((self.total_chunks as usize) - 1).saturating_mul(next_stride);
            let last_end = last_off
                .checked_add(self.last_chunk_len)
                .ok_or(CodecError::BufferTooSmall)?;
            if last_end > MAX_BUF {
                return Err(CodecError::BufferTooSmall);
            }
            self.chunk_stride = next_stride;
            if last_off != stash_start {
                self.buf.copy_within(stash_start..MAX_BUF, last_off);
            }
            self.last_chunk_stashed = false;
            if last_end > self.total_len {
                self.total_len = last_end;
            }
        } else {
            self.chunk_stride = next_stride;
        }

        self.buf[offset..end].copy_from_slice(payload);
        self.mark_received(ch.chunk_idx);
        self.received_count = self.received_count.saturating_add(1);
        if end > self.total_len {
            self.total_len = end;
        }

        if self.received_count == self.total_chunks {
            Ok(Some(self.total_len))
        } else {
            Ok(None)
        }
    }

    pub fn reassembled_bytes(&self) -> &[u8] {
        &self.buf[..self.total_len.min(MAX_BUF)]
    }

    pub const fn received_count(&self) -> u8 {
        self.received_count
    }

    #[cfg(kani)]
    pub(crate) const fn with_received_count_for_kani(
        bundle_id: u16,
        total_chunks: u8,
        received_count: u8,
    ) -> Self {
        let mut r = Self::new();
        r.bundle_id = bundle_id;
        r.total_chunks = total_chunks;
        r.received_count = received_count;
        r.active = received_count > 0;
        r
    }

    pub const fn is_active(&self) -> bool {
        self.active
    }
}

/// Capacity exhaustion error returned by [`FramePayloadWriter::reserve`] without mutating the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferTooSmall;

impl From<BufferTooSmall> for CodecError {
    fn from(_: BufferTooSmall) -> Self {
        Self::BufferTooSmall
    }
}

/// Preflight-checked, transactional fixed-capacity wire payload writer (`#![no_std]`, zero heap).
///
/// ```
/// use meshanthrope_core::codec::{BufferTooSmall, FramePayloadWriter};
///
/// let mut w = FramePayloadWriter::<8>::new();
/// assert!(w.push_u32_le(0xDEAD_BEEF).is_ok());
/// assert_eq!(w.len(), 4);
/// // Capacity preflight fails atomically without advancing the cursor:
/// assert_eq!(w.reserve(5), Err(BufferTooSmall));
/// assert_eq!(w.len(), 4);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramePayloadWriter<const CAP: usize> {
    buf: [u8; CAP],
    len: usize,
}

impl<const CAP: usize> FramePayloadWriter<CAP> {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; CAP],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn remaining(&self) -> usize {
        CAP.saturating_sub(self.len)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub const fn into_array(self) -> ([u8; CAP], usize) {
        (self.buf, self.len)
    }

    /// Preflight and reserve `len` bytes, advancing the cursor only when `self.len + len <= CAP`.
    pub fn reserve(&mut self, len: usize) -> Result<&mut [u8], BufferTooSmall> {
        let Some(end) = self.len.checked_add(len) else {
            return Err(BufferTooSmall);
        };
        if end > CAP {
            return Err(BufferTooSmall);
        }
        let start = self.len;
        self.len = end;
        Ok(&mut self.buf[start..end])
    }

    pub fn push_u8(&mut self, v: u8) -> Result<(), BufferTooSmall> {
        let slot = self.reserve(1)?;
        slot[0] = v;
        Ok(())
    }

    pub fn push_u16_le(&mut self, v: u16) -> Result<(), BufferTooSmall> {
        let slot = self.reserve(2)?;
        slot.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    pub fn push_u32_le(&mut self, v: u32) -> Result<(), BufferTooSmall> {
        let slot = self.reserve(4)?;
        slot.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    pub fn push_slice(&mut self, data: &[u8]) -> Result<(), BufferTooSmall> {
        let slot = self.reserve(data.len())?;
        slot.copy_from_slice(data);
        Ok(())
    }

    pub fn write_at_u16_le(&mut self, off: usize, v: u16) -> Result<(), BufferTooSmall> {
        let Some(end) = off.checked_add(2) else {
            return Err(BufferTooSmall);
        };
        if end > self.len {
            return Err(BufferTooSmall);
        }
        self.buf[off..end].copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    pub fn write_at_u32_le(&mut self, off: usize, v: u32) -> Result<(), BufferTooSmall> {
        let Some(end) = off.checked_add(4) else {
            return Err(BufferTooSmall);
        };
        if end > self.len {
            return Err(BufferTooSmall);
        }
        self.buf[off..end].copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    /// Run `f` against `self`, rolling back `self.len` and zeroing any dirty tail bytes
    /// atomically if `f` returns `Err`.
    pub fn try_with_rollback<R, E>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<R, E> {
        let saved = self.len;
        match f(self) {
            Ok(v) => Ok(v),
            Err(e) => {
                let dirty_end = self.len.min(CAP);
                let mut i = saved;
                while i < dirty_end {
                    self.buf[i] = 0;
                    i += 1;
                }
                self.len = saved;
                Err(e)
            }
        }
    }
}

impl<const CAP: usize> Default for FramePayloadWriter<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_BUF: usize, const MAX_CHUNKS: usize> Default
    for DataBundleReassembler<MAX_BUF, MAX_CHUNKS>
{
    fn default() -> Self {
        Self::new()
    }
}

/// Compact L2 native Anchor Beacon (`16 B` Minimal / `24 B` Standard / `32 B` Extended).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeaconFrame {
    pub ver_flags: u8,
    pub cell_id: u32,
    pub beacon_seq: u16,
    pub epoch: u16,
    pub util_pct: u8,
    pub active_cnt: u16,
    pub cell_state_fp: u64,
    pub mac_trunc: u32,
    /// Optional 8 B inline 64-bit `recipient_hint` Bloom filter or extended state fp (`32 B` variant).
    pub ext_mailbox_bloom: Option<u64>,
}

impl BeaconFrame {
    /// Encode as `24 B` Standard Beacon or `32 B` Extended Beacon (if `ext_mailbox_bloom.is_some()`).
    pub fn encode(&self, out: &mut [u8; BEACON_EXT_LEN]) -> usize {
        out[0] = self.ver_flags;
        out[1..5].copy_from_slice(&self.cell_id.to_le_bytes());
        out[5..7].copy_from_slice(&self.beacon_seq.to_le_bytes());
        out[7..9].copy_from_slice(&self.epoch.to_le_bytes());
        out[9] = self.util_pct;
        out[10..12].copy_from_slice(&self.active_cnt.to_le_bytes());
        out[12..20].copy_from_slice(&self.cell_state_fp.to_le_bytes());
        out[20..24].copy_from_slice(&self.mac_trunc.to_le_bytes());
        if let Some(bloom) = self.ext_mailbox_bloom {
            out[24..32].copy_from_slice(&bloom.to_le_bytes());
            BEACON_EXT_LEN
        } else {
            BEACON_STD_LEN
        }
    }

    /// Encode as `16 B` Minimal Beacon (discovery / marginal links).
    pub fn encode_minimal(&self, out: &mut [u8; BEACON_MIN_LEN]) -> usize {
        out[0] = self.ver_flags;
        out[1..5].copy_from_slice(&self.cell_id.to_le_bytes());
        out[5..7].copy_from_slice(&self.beacon_seq.to_le_bytes());
        out[7] = self.util_pct;
        out[8..16].copy_from_slice(&self.cell_state_fp.to_le_bytes());
        BEACON_MIN_LEN
    }

    /// Compute keyed 32-bit `SHA-256` truncated MAC (`mac_trunc`) over beacon metadata + `cell_state_fp`.
    pub fn compute_mac_trunc(
        &self,
        cell_key: &[u8; 32],
        hasher: &impl crate::identity::CryptoHash,
    ) -> u32 {
        let mut msg = [0u8; 63];
        msg[0..12].copy_from_slice(b"MSH-BCN-MAC1");
        msg[12..44].copy_from_slice(cell_key);
        msg[44] = self.ver_flags;
        msg[45..49].copy_from_slice(&self.cell_id.to_le_bytes());
        msg[49..51].copy_from_slice(&self.beacon_seq.to_le_bytes());
        msg[51..53].copy_from_slice(&self.epoch.to_le_bytes());
        msg[53] = self.util_pct;
        msg[54] = (self.active_cnt & 0xFF) as u8;
        msg[55..63].copy_from_slice(&self.cell_state_fp.to_le_bytes());
        let d = hasher.sha256(&msg);
        u32::from_le_bytes([d[0], d[1], d[2], d[3]])
    }

    /// Verify `mac_trunc` against `cell_key`.
    pub fn verify_mac(
        &self,
        cell_key: &[u8; 32],
        hasher: &impl crate::identity::CryptoHash,
    ) -> bool {
        self.mac_trunc == self.compute_mac_trunc(cell_key, hasher)
    }

    /// Decode a `16 B`, `24 B`, or `32 B` beacon.
    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        match buf.len() {
            BEACON_MIN_LEN => Ok(Self {
                ver_flags: buf[0],
                cell_id: u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]),
                beacon_seq: u16::from_le_bytes([buf[5], buf[6]]),
                epoch: 0,
                util_pct: buf[7],
                active_cnt: 0,
                cell_state_fp: u64::from_le_bytes([
                    buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                ]),
                mac_trunc: 0,
                ext_mailbox_bloom: None,
            }),
            BEACON_STD_LEN | BEACON_EXT_LEN => {
                let ext_mailbox_bloom = if buf.len() == BEACON_EXT_LEN {
                    Some(u64::from_le_bytes([
                        buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
                    ]))
                } else {
                    None
                };
                Ok(Self {
                    ver_flags: buf[0],
                    cell_id: u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]),
                    beacon_seq: u16::from_le_bytes([buf[5], buf[6]]),
                    epoch: u16::from_le_bytes([buf[7], buf[8]]),
                    util_pct: buf[9],
                    active_cnt: u16::from_le_bytes([buf[10], buf[11]]),
                    cell_state_fp: u64::from_le_bytes([
                        buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
                    ]),
                    mac_trunc: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
                    ext_mailbox_bloom,
                })
            }
            _ => Err(CodecError::InvalidBeaconLen),
        }
    }
}

/// Stage 1 `SYNC_CURSOR_REQ` body (`10 B` body + `21 B` baseline header = `31 B` total).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncCursorReq {
    pub cell_id: u32,
    pub last_seq: u32,
    pub mmr_tip_trunc: u16,
}

impl SyncCursorReq {
    pub const BODY_LEN: usize = 10;
    /// Extended `SYNC_CURSOR_REQ` body carrying an 8-byte `ScopeMask64` trailer (`18 B`).
    pub const BODY_WITH_SCOPE_LEN: usize = 18;
    /// Extended `SYNC_CURSOR_REQ` body carrying an 8-byte `ScopeMask64` + 8-byte SACK bitmap (`26 B`).
    /// Bit `i` (`0..64`) of `sack_bitmap` is `1` iff the leaf already holds anchor sequence
    /// `last_seq + 1 + i` (received out-of-order or via coded repair).
    pub const BODY_WITH_SCOPE_AND_SACK_LEN: usize = 26;
    /// Extended `SYNC_CURSOR_REQ` body carrying `ScopeMask64` + SACK bitmap + 4-byte cross-anchor
    /// `since_ts_ms: u32` sync watermark (`30 B`), used when `last_seq == 0` on anchor handoff so
    /// the new anchor skips already-synced pre-watermark history without losing newer records.
    pub const BODY_WITH_SCOPE_SACK_WATERMARK_LEN: usize = 30;

    pub fn encode_body(&self, out: &mut [u8; Self::BODY_LEN]) {
        out[0..4].copy_from_slice(&self.cell_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.last_seq.to_le_bytes());
        out[8..10].copy_from_slice(&self.mmr_tip_trunc.to_le_bytes());
    }

    pub fn encode_body_with_scope_mask(
        &self,
        scope_mask: crate::iblt::ScopeMask64,
        out: &mut [u8; Self::BODY_WITH_SCOPE_LEN],
    ) {
        out[0..4].copy_from_slice(&self.cell_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.last_seq.to_le_bytes());
        out[8..10].copy_from_slice(&self.mmr_tip_trunc.to_le_bytes());
        out[10..18].copy_from_slice(&scope_mask.raw().to_le_bytes());
    }

    pub fn encode_body_with_scope_and_sack(
        &self,
        scope_mask: crate::iblt::ScopeMask64,
        sack_bitmap: u64,
        out: &mut [u8; Self::BODY_WITH_SCOPE_AND_SACK_LEN],
    ) {
        out[0..4].copy_from_slice(&self.cell_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.last_seq.to_le_bytes());
        out[8..10].copy_from_slice(&self.mmr_tip_trunc.to_le_bytes());
        out[10..18].copy_from_slice(&scope_mask.raw().to_le_bytes());
        out[18..26].copy_from_slice(&sack_bitmap.to_le_bytes());
    }

    pub fn encode_body_with_watermark(
        &self,
        scope_mask: crate::iblt::ScopeMask64,
        sack_bitmap: u64,
        since_ts_ms: u32,
        out: &mut [u8; Self::BODY_WITH_SCOPE_SACK_WATERMARK_LEN],
    ) {
        out[0..4].copy_from_slice(&self.cell_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.last_seq.to_le_bytes());
        out[8..10].copy_from_slice(&self.mmr_tip_trunc.to_le_bytes());
        out[10..18].copy_from_slice(&scope_mask.raw().to_le_bytes());
        out[18..26].copy_from_slice(&sack_bitmap.to_le_bytes());
        out[26..30].copy_from_slice(&since_ts_ms.to_le_bytes());
    }

    pub fn decode_body(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() != Self::BODY_LEN {
            return Err(CodecError::TruncatedInput);
        }
        Ok(Self {
            cell_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            last_seq: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            mmr_tip_trunc: u16::from_le_bytes([buf[8], buf[9]]),
        })
    }

    /// Decode either the canonical `10 B` body (returning `ScopeMask64::ALL`) or the
    /// extended `18 B` scope-filtered body (returning the explicit `ScopeMask64`).
    /// Rejects any other length.
    pub fn decode_body_with_scope_mask(
        buf: &[u8],
    ) -> Result<(Self, crate::iblt::ScopeMask64), CodecError> {
        if buf.len() == Self::BODY_LEN {
            return Ok((Self::decode_body(buf)?, crate::iblt::ScopeMask64::ALL));
        }
        if buf.len() != Self::BODY_WITH_SCOPE_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let base = Self {
            cell_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            last_seq: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            mmr_tip_trunc: u16::from_le_bytes([buf[8], buf[9]]),
        };
        let mask = crate::iblt::ScopeMask64::from_raw(u64::from_le_bytes([
            buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16], buf[17],
        ]));
        Ok((base, mask))
    }

    /// Decode `10 B` legacy, `18 B` scoped, or `26 B` scoped+SACK `SYNC_CURSOR_REQ` body.
    /// Rejects any other length.
    pub fn decode_body_extended(
        buf: &[u8],
    ) -> Result<(Self, crate::iblt::ScopeMask64, u64), CodecError> {
        if buf.len() == Self::BODY_WITH_SCOPE_SACK_WATERMARK_LEN {
            return Err(CodecError::TruncatedInput);
        }
        let (base, mask, sack, _) = Self::decode_body_full(buf)?;
        Ok((base, mask, sack))
    }

    /// Decode `10 B` legacy, `18 B` scoped, `26 B` scoped+SACK, or `30 B` scoped+SACK+watermark
    /// `SYNC_CURSOR_REQ` body. Rejects any other length.
    pub fn decode_body_full(
        buf: &[u8],
    ) -> Result<(Self, crate::iblt::ScopeMask64, u64, u32), CodecError> {
        if buf.len() == Self::BODY_LEN {
            return Ok((Self::decode_body(buf)?, crate::iblt::ScopeMask64::ALL, 0, 0));
        }
        if buf.len() == Self::BODY_WITH_SCOPE_LEN {
            let (base, mask) = Self::decode_body_with_scope_mask(buf)?;
            return Ok((base, mask, 0, 0));
        }
        if buf.len() != Self::BODY_WITH_SCOPE_AND_SACK_LEN
            && buf.len() != Self::BODY_WITH_SCOPE_SACK_WATERMARK_LEN
        {
            return Err(CodecError::TruncatedInput);
        }
        let base = Self {
            cell_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            last_seq: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            mmr_tip_trunc: u16::from_le_bytes([buf[8], buf[9]]),
        };
        let mask = crate::iblt::ScopeMask64::from_raw(u64::from_le_bytes([
            buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16], buf[17],
        ]));
        let sack = u64::from_le_bytes([
            buf[18], buf[19], buf[20], buf[21], buf[22], buf[23], buf[24], buf[25],
        ]);
        let since_ts_ms = if buf.len() == Self::BODY_WITH_SCOPE_SACK_WATERMARK_LEN {
            u32::from_le_bytes([buf[26], buf[27], buf[28], buf[29]])
        } else {
            0
        };
        Ok((base, mask, sack, since_ts_ms))
    }

    /// Encode full `31 B` baseline `SYNC_CURSOR_REQ` frame.
    pub fn encode_full(
        &self,
        src_node: u32,
        dst_node: u32,
        epoch: u16,
        flags_suite: u8,
        out: &mut [u8; MAX_INNER_MTU],
    ) -> Result<usize, CodecError> {
        let mut body = [0u8; Self::BODY_LEN];
        self.encode_body(&mut body);
        let hdr = FrameHeader {
            msg_type: MsgType::SyncCursorReq as u8,
            proto_ver: 1,
            src_node,
            dst_node,
            epoch,
            flags_suite,
            scope_id: None,
        };
        encode_frame(HeaderProfile::Baseline, &hdr, &body, out)
    }

    /// Encode full `39 B` baseline `SYNC_CURSOR_REQ` frame carrying an explicit `ScopeMask64`.
    pub fn encode_full_with_scope_mask(
        &self,
        scope_mask: crate::iblt::ScopeMask64,
        src_node: u32,
        dst_node: u32,
        epoch: u16,
        flags_suite: u8,
        out: &mut [u8; MAX_INNER_MTU],
    ) -> Result<usize, CodecError> {
        let mut body = [0u8; Self::BODY_WITH_SCOPE_LEN];
        self.encode_body_with_scope_mask(scope_mask, &mut body);
        let hdr = FrameHeader {
            msg_type: MsgType::SyncCursorReq as u8,
            proto_ver: 1,
            src_node,
            dst_node,
            epoch,
            flags_suite,
            scope_id: None,
        };
        encode_frame(HeaderProfile::Baseline, &hdr, &body, out)
    }

    /// Encode full `47 B` baseline `SYNC_CURSOR_REQ` frame carrying both `ScopeMask64` and a
    /// 64-bit SACK bitmap of out-of-order sequences received above `last_seq`.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_full_with_scope_and_sack(
        &self,
        scope_mask: crate::iblt::ScopeMask64,
        sack_bitmap: u64,
        src_node: u32,
        dst_node: u32,
        epoch: u16,
        flags_suite: u8,
        out: &mut [u8; MAX_INNER_MTU],
    ) -> Result<usize, CodecError> {
        let mut body = [0u8; Self::BODY_WITH_SCOPE_AND_SACK_LEN];
        self.encode_body_with_scope_and_sack(scope_mask, sack_bitmap, &mut body);
        let hdr = FrameHeader {
            msg_type: MsgType::SyncCursorReq as u8,
            proto_ver: 1,
            src_node,
            dst_node,
            epoch,
            flags_suite,
            scope_id: None,
        };
        encode_frame(HeaderProfile::Baseline, &hdr, &body, out)
    }

    /// Encode full `51 B` baseline `SYNC_CURSOR_REQ` frame carrying `ScopeMask64`, SACK bitmap,
    /// and a 4-byte cross-anchor `since_ts_ms` mesh-sync watermark.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_full_with_watermark(
        &self,
        scope_mask: crate::iblt::ScopeMask64,
        sack_bitmap: u64,
        since_ts_ms: u32,
        src_node: u32,
        dst_node: u32,
        epoch: u16,
        flags_suite: u8,
        out: &mut [u8; MAX_INNER_MTU],
    ) -> Result<usize, CodecError> {
        SyncCursorReqBuilder::new(self.cell_id, self.last_seq, self.mmr_tip_trunc)
            .with_watermark(scope_mask, sack_bitmap, since_ts_ms)
            .encode_frame(src_node, dst_node, epoch, flags_suite, out)
    }
}

/// Explicit wire form of a validated `SyncCursorReq` body (`10 / 18 / 26 / 30 B`).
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

/// Typed `SyncCursorReq` builder mapping 1-to-1 to [`CursorReqForm`] (`10 / 18 / 26 / 30 B`)
/// so callers cannot produce truncated or mismatched-length cursor requests.
///
/// ```
/// use meshanthrope_core::codec::{CursorReqForm, SyncCursorReq, SyncCursorReqBuilder, MAX_INNER_MTU};
/// use meshanthrope_core::iblt::ScopeMask64;
///
/// let b10 = SyncCursorReqBuilder::new(7, 42, 0x1234);
/// assert_eq!(b10.form(), CursorReqForm::Len10);
/// assert_eq!(b10.body_len(), SyncCursorReq::BODY_LEN);
///
/// let b30 = b10.with_watermark(ScopeMask64::ALL, 0xAA, 9_000);
/// assert_eq!(b30.form(), CursorReqForm::ScopeSackWatermark30);
/// assert_eq!(b30.body_len(), SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN);
///
/// let mut frame = [0u8; MAX_INNER_MTU];
/// assert!(b30.encode_frame(1, 2, 1, 0x01, &mut frame).is_ok());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncCursorReqBuilder {
    req: SyncCursorReq,
    form: CursorReqForm,
    scope_mask: crate::iblt::ScopeMask64,
    sack_bitmap: u64,
    since_ts_ms: u32,
}

impl SyncCursorReqBuilder {
    pub const fn new(cell_id: u32, last_seq: u32, mmr_tip_trunc: u16) -> Self {
        Self {
            req: SyncCursorReq {
                cell_id,
                last_seq,
                mmr_tip_trunc,
            },
            form: CursorReqForm::Len10,
            scope_mask: crate::iblt::ScopeMask64::ALL,
            sack_bitmap: 0,
            since_ts_ms: 0,
        }
    }

    pub const fn with_scope(mut self, scope_mask: crate::iblt::ScopeMask64) -> Self {
        self.scope_mask = scope_mask;
        if matches!(self.form, CursorReqForm::Len10) {
            self.form = CursorReqForm::Scope18;
        }
        self
    }

    pub const fn with_scope_and_sack(
        mut self,
        scope_mask: crate::iblt::ScopeMask64,
        sack_bitmap: u64,
    ) -> Self {
        self.scope_mask = scope_mask;
        self.sack_bitmap = sack_bitmap;
        if matches!(self.form, CursorReqForm::Len10 | CursorReqForm::Scope18) {
            self.form = CursorReqForm::ScopeSack26;
        }
        self
    }

    pub const fn with_watermark(
        mut self,
        scope_mask: crate::iblt::ScopeMask64,
        sack_bitmap: u64,
        since_ts_ms: u32,
    ) -> Self {
        self.scope_mask = scope_mask;
        self.sack_bitmap = sack_bitmap;
        self.since_ts_ms = since_ts_ms;
        self.form = CursorReqForm::ScopeSackWatermark30;
        self
    }

    pub const fn form(&self) -> CursorReqForm {
        self.form
    }

    pub const fn body_len(&self) -> usize {
        match self.form {
            CursorReqForm::Len10 => SyncCursorReq::BODY_LEN,
            CursorReqForm::Scope18 => SyncCursorReq::BODY_WITH_SCOPE_LEN,
            CursorReqForm::ScopeSack26 => SyncCursorReq::BODY_WITH_SCOPE_AND_SACK_LEN,
            CursorReqForm::ScopeSackWatermark30 => {
                SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN
            }
        }
    }

    pub fn encode_body_into<const CAP: usize>(
        &self,
        writer: &mut FramePayloadWriter<CAP>,
    ) -> Result<CursorReqForm, BufferTooSmall> {
        writer.try_with_rollback(|w| {
            w.push_u32_le(self.req.cell_id)?;
            w.push_u32_le(self.req.last_seq)?;
            w.push_u16_le(self.req.mmr_tip_trunc)?;
            match self.form {
                CursorReqForm::Len10 => {}
                CursorReqForm::Scope18 => {
                    w.push_u64_le_or_bytes(self.scope_mask.raw())?;
                }
                CursorReqForm::ScopeSack26 => {
                    w.push_u64_le_or_bytes(self.scope_mask.raw())?;
                    w.push_u64_le_or_bytes(self.sack_bitmap)?;
                }
                CursorReqForm::ScopeSackWatermark30 => {
                    w.push_u64_le_or_bytes(self.scope_mask.raw())?;
                    w.push_u64_le_or_bytes(self.sack_bitmap)?;
                    w.push_u32_le(self.since_ts_ms)?;
                }
            }
            Ok(self.form)
        })
    }

    pub fn encode_frame(
        &self,
        src_node: u32,
        dst_node: u32,
        epoch: u16,
        flags_suite: u8,
        out: &mut [u8; MAX_INNER_MTU],
    ) -> Result<usize, CodecError> {
        let mut writer =
            FramePayloadWriter::<{ SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN }>::new();
        let _ = self.encode_body_into(&mut writer)?;
        let hdr = FrameHeader {
            msg_type: MsgType::SyncCursorReq as u8,
            proto_ver: 1,
            src_node,
            dst_node,
            epoch,
            flags_suite,
            scope_id: None,
        };
        encode_frame(HeaderProfile::Baseline, &hdr, writer.as_slice(), out)
    }
}

impl<const CAP: usize> FramePayloadWriter<CAP> {
    #[inline]
    pub fn push_u64_le_or_bytes(&mut self, v: u64) -> Result<(), BufferTooSmall> {
        self.push_slice(&v.to_le_bytes())
    }
}

/// Compact unkeyed regional `DISCOVERY_ADVERT` body (`18 B` body).
/// For the full `90 B` Ed25519-signed advert, see `discovery::SignedDiscoveryAdvert`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryAdvert {
    pub cell_id: u32,
    pub working_freq_khz: u32,
    pub phy_profile_id: u8,
    pub pow_difficulty: u8,
    pub slot_offset_ms: u16,
    pub beacon_interval_s: u16,
    pub active_epoch: u16,
    pub pending_epoch: u16,
}

impl DiscoveryAdvert {
    pub const BODY_LEN: usize = 18;

    pub fn encode_body(&self, out: &mut [u8; Self::BODY_LEN]) {
        out[0..4].copy_from_slice(&self.cell_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.working_freq_khz.to_le_bytes());
        out[8] = self.phy_profile_id;
        out[9] = self.pow_difficulty;
        out[10..12].copy_from_slice(&self.slot_offset_ms.to_le_bytes());
        out[12..14].copy_from_slice(&self.beacon_interval_s.to_le_bytes());
        out[14..16].copy_from_slice(&self.active_epoch.to_le_bytes());
        out[16..18].copy_from_slice(&self.pending_epoch.to_le_bytes());
    }

    pub fn decode_body(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() != Self::BODY_LEN {
            return Err(CodecError::TruncatedInput);
        }
        Ok(Self {
            cell_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            working_freq_khz: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            phy_profile_id: buf[8],
            pow_difficulty: buf[9],
            slot_offset_ms: u16::from_le_bytes([buf[10], buf[11]]),
            beacon_interval_s: u16::from_le_bytes([buf[12], buf[13]]),
            active_epoch: u16::from_le_bytes([buf[14], buf[15]]),
            pending_epoch: u16::from_le_bytes([buf[16], buf[17]]),
        })
    }
}

/// Encode an unsigned LEB128 varint (strictly canonical, at most 4 bytes for values `<= 2^28 - 1`).
pub fn encode_varint_u32(mut v: u32, out: &mut [u8]) -> Result<usize, CodecError> {
    if v > ((1u32 << 28) - 1) {
        return Err(CodecError::PayloadExceedsMtu);
    }
    let mut idx = 0;
    loop {
        if idx >= out.len() {
            return Err(CodecError::BufferTooSmall);
        }
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out[idx] = byte;
            return Ok(idx + 1);
        } else {
            out[idx] = byte | 0x80;
            idx += 1;
        }
    }
}

/// Decode an unsigned LEB128 varint (bounded to `<= 4` bytes, rejects non-canonical overlong forms, zero panic).
pub fn decode_varint_u32(buf: &[u8]) -> Result<(u32, usize), CodecError> {
    let mut val: u32 = 0;
    let mut shift: u32 = 0;
    let mut i = 0;
    while i < buf.len() && i < 4 {
        let b = buf[i];
        val |= ((b & 0x7F) as u32) << shift;
        i += 1;
        if (b & 0x80) == 0 {
            if i > 1 && b == 0 {
                return Err(CodecError::NonCanonicalVarint);
            }
            return Ok((val, i));
        }
        shift += 7;
    }
    Err(CodecError::TruncatedInput)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_roundtrip_all_variants() {
        let b = BeaconFrame {
            ver_flags: 0x12,
            cell_id: 0xAABB_CCDD,
            beacon_seq: 42,
            epoch: 3,
            util_pct: 17,
            active_cnt: 35,
            cell_state_fp: 0x0123_4567_89AB_CDEF,
            mac_trunc: 0xCAFE_BABE,
            ext_mailbox_bloom: None,
        };
        let mut buf32 = [0u8; BEACON_EXT_LEN];
        let n = b.encode(&mut buf32);
        assert_eq!(n, BEACON_STD_LEN);
        assert_eq!(BeaconFrame::decode(&buf32[..n]).unwrap(), b);

        let b_ext = BeaconFrame {
            ext_mailbox_bloom: Some(0xF00D_FACE_1234_5678),
            ..b
        };
        let n_ext = b_ext.encode(&mut buf32);
        assert_eq!(n_ext, BEACON_EXT_LEN);
        assert_eq!(BeaconFrame::decode(&buf32[..n_ext]).unwrap(), b_ext);

        let mut buf16 = [0u8; BEACON_MIN_LEN];
        let n_min = b.encode_minimal(&mut buf16);
        assert_eq!(n_min, BEACON_MIN_LEN);
        let dec_min = BeaconFrame::decode(&buf16[..n_min]).unwrap();
        assert_eq!(dec_min.cell_id, b.cell_id);
        assert_eq!(dec_min.cell_state_fp, b.cell_state_fp);
    }

    #[test]
    fn sync_cursor_req_is_31_bytes() {
        let req = SyncCursorReq {
            cell_id: 7,
            last_seq: 1024,
            mmr_tip_trunc: 0xBEEF,
        };
        let mut out = [0u8; MAX_INNER_MTU];
        let written = req.encode_full(101, 7, 1, 0x01, &mut out).unwrap();
        assert_eq!(written, SYNC_CURSOR_REQ_LEN);
        let (hdr, body) = decode_frame(HeaderProfile::Baseline, &out[..written]).unwrap();
        assert_eq!(hdr.msg_type, MsgType::SyncCursorReq as u8);
        assert_eq!(SyncCursorReq::decode_body(body).unwrap(), req);
    }

    #[test]
    fn discovery_advert_roundtrip() {
        let adv = DiscoveryAdvert {
            cell_id: 3,
            working_freq_khz: 906_875,
            phy_profile_id: 1,
            pow_difficulty: 12,
            slot_offset_ms: 4500,
            beacon_interval_s: 60,
            active_epoch: 5,
            pending_epoch: 6,
        };
        let mut body = [0u8; DiscoveryAdvert::BODY_LEN];
        adv.encode_body(&mut body);
        assert_eq!(DiscoveryAdvert::decode_body(&body).unwrap(), adv);
    }

    #[test]
    fn data_bundle_chunk_and_reassemble_out_of_order() {
        let mut payload = [0u8; 500];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        let mut chunker = DataBundleChunker::new(
            HeaderProfile::ScopedAead,
            TransportAdapter::NativeLora,
            9,
            100,
            77,
            &payload,
        )
        .unwrap();
        assert_eq!(chunker.total_chunks(), 3);

        let mut frames = [[0u8; MAX_INNER_MTU]; 3];
        let mut lens = [0usize; 3];
        for i in 0..3 {
            lens[i] = chunker
                .next_frame(11, 22, 1, 0x01, Some(5), &mut frames[i])
                .unwrap()
                .unwrap();
            assert!(lens[i] <= MAX_INNER_MTU);
        }
        assert!(chunker
            .next_frame(11, 22, 1, 0x01, Some(5), &mut frames[0])
            .unwrap()
            .is_none());

        let mut reasm = DataBundleReassembler::<600, 16>::new();
        // Deliver out of order: chunk 2, 0, 1
        for idx in [2usize, 0, 1] {
            let (_hdr, body) =
                decode_frame(HeaderProfile::ScopedAead, &frames[idx][..lens[idx]]).unwrap();
            let res = reasm.ingest_body(body).unwrap();
            if idx == 1 {
                assert_eq!(res, Some(500));
            } else {
                assert_eq!(res, None);
            }
        }
        assert_eq!(reasm.reassembled_bytes(), &payload[..]);
    }

    #[test]
    fn data_bundle_reassembler_rejects_oversized_last_chunk_and_preserves_state() {
        let mut reasm = DataBundleReassembler::<24, 4>::new();
        let mut body0 = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 10];
        let bh = DataBundleHeader {
            cell_id: 1,
            base_seq: 1,
            count: 1,
            flags: FLAG_CHUNKED,
        };
        let mut bh_b = [0u8; DATA_BUNDLE_HDR_LEN];
        bh.encode(&mut bh_b);
        body0[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);

        // Chunk 0 of 2 with stride 10 -> OK
        let mut ch0 = [0u8; CHUNK_HDR_LEN];
        ChunkHeader {
            bundle_id: 5,
            chunk_idx: 0,
            total_chunks: 2,
        }
        .encode(&mut ch0);
        body0[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch0);
        assert_eq!(reasm.ingest_body(&body0), Ok(None));

        // Oversized last chunk (len 12 > stride 10) -> ChunkBundleMismatch
        let mut body1_bad = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 12];
        body1_bad[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
        let mut ch1 = [0u8; CHUNK_HDR_LEN];
        ChunkHeader {
            bundle_id: 5,
            chunk_idx: 1,
            total_chunks: 2,
        }
        .encode(&mut ch1);
        body1_bad[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch1);
        assert_eq!(
            reasm.ingest_body(&body1_bad),
            Err(CodecError::ChunkBundleMismatch)
        );

        // Out-of-order stash BufferTooSmall before stride mutation preserves chunk_stride == 0
        let mut reasm2 = DataBundleReassembler::<16, 4>::new();
        let mut stash_last = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 10];
        stash_last[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
        stash_last[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch1);
        assert_eq!(reasm2.ingest_body(&stash_last), Ok(None));

        let mut chunk0_too_big = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 10];
        chunk0_too_big[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
        chunk0_too_big[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN]
            .copy_from_slice(&ch0);
        assert_eq!(
            reasm2.ingest_body(&chunk0_too_big),
            Err(CodecError::BufferTooSmall)
        );
        assert_eq!(reasm2.chunk_stride, 0);
        assert!(reasm2.last_chunk_stashed);
    }

    #[test]
    fn transport_adapter_mtu_and_p2_rules() {
        assert_eq!(TransportAdapter::NativeLora.max_inner_mtu(), 237);
        assert_eq!(TransportAdapter::MeshtasticOpaquePsk.max_inner_mtu(), 237);
        assert_eq!(TransportAdapter::MeshtasticPrivateApp.max_inner_mtu(), 227);
        assert_eq!(TransportAdapter::MeshCoreRawCustom.max_inner_mtu(), 164);
        assert!(TransportAdapter::NativeLora.allows_p2_bulk());
        assert!(!TransportAdapter::MeshtasticOpaquePsk.allows_p2_bulk());
        assert!(!TransportAdapter::MeshtasticPrivateApp.allows_p2_bulk());
        assert!(!TransportAdapter::MeshCoreRawCustom.allows_p2_bulk());
    }

    #[test]
    fn app_uplink_header_and_ts_prio_roundtrip() {
        let up = AppUplinkHeader {
            event_id: 0xDEAD_BEEF,
            ts_delta_ms: 0x0ABC_DEF1,
            prio_flags: 0x07,
        };
        let mut buf = [0u8; APP_UPLINK_HDR_LEN];
        up.encode(&mut buf);
        assert_eq!(AppUplinkHeader::decode(&buf).unwrap(), up);
        assert_eq!(
            AppUplinkHeader::decode(&buf[..APP_UPLINK_HDR_LEN - 1]),
            Err(CodecError::TruncatedInput)
        );
    }
}
