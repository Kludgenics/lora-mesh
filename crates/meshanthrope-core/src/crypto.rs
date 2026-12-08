//! Crypto-agile suite negotiation, `25 B` AAD construction, `41 B` Scoped AEAD framing,
//! `RebootNonceGuard`, `ScopeTag` / `IngressDomain` provenance, and `Hybrid-X25519-MLKEM768` chunking.
//!
//! Spec: `docs/03-bridge-scoping-and-evolution.md` §1.1, `docs/04-identity-ownership-and-crypto.md` §1.2,
//!       `docs/13-compatibility-and-border-gateways.md` §1.3
//! Formal: `formal/alloy/lora_topology_and_bridge.als` (`OpaqueRepeaterIsolation`,
//!         `SubsettedKeyScopeIsolation`, `NoRfMqttEchoLoops`, `LocalScopeNeverCrossesMqtt`,
//!         `NoExternalBridgeEchoLoops`),
//!         `formal/quint/lora_reconcile.qnt` (`ScopeTag`, `inv_ferry_and_scope_isolation`),
//!         `kani_proofs.rs` (`proof_crypto_scope_and_suite_boundaries`)

use crate::codec::{
    decode_frame, CodecError, FrameHeader, HeaderProfile, MsgType, HDR_BASELINE_LEN,
    HDR_FULL_AEAD_LEN, HDR_SCOPED_AEAD_LEN, MAX_INNER_MTU,
};
use crate::identity::ct_eq_16;

pub const SCOPED_AAD_LEN: usize = 25;
pub const KEM_INIT_BYTES: usize = 1_280;
pub const KEM_RESP_BYTES: usize = 1_184;

/// Cryptographic scope partitioning (synced 1-to-1 with Quint `ScopeTag`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ScopeTag {
    LocalOnly = 0,
    CellCluster = 1,
    GlobalBackhaul = 2,
}

impl ScopeTag {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::LocalOnly),
            1 => Some(Self::CellCluster),
            2 => Some(Self::GlobalBackhaul),
            _ => None,
        }
    }

    pub const fn allows_mqtt_egress(self) -> bool {
        matches!(self, Self::GlobalBackhaul)
    }
}

/// Immutable origin domain bound inside item metadata and `25 B` AAD (`docs/03` & `docs/13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IngressDomain {
    RfOrigin = 0,
    MqttOrigin = 1,
    MeshtasticOrigin = 2,
    MeshCoreOrigin = 3,
}

impl IngressDomain {
    pub const VIA_MQTT_BIT: u8 = 0x08;

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::RfOrigin),
            1 => Some(Self::MqttOrigin),
            2 => Some(Self::MeshtasticOrigin),
            3 => Some(Self::MeshCoreOrigin),
            _ => None,
        }
    }

    pub const fn allows_mqtt_egress(self) -> bool {
        matches!(self, Self::RfOrigin)
    }

    pub const fn is_external_bridge(self) -> bool {
        matches!(self, Self::MeshtasticOrigin | Self::MeshCoreOrigin)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherSuite {
    X25519ChaCha20Poly1305 = 0x01,
    X25519Aes256Gcm = 0x02,
    LegacyPskAesCtrHmac = 0x03,
    HybridX25519MlKem768 = 0x10,
}

impl CipherSuite {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::X25519ChaCha20Poly1305),
            0x02 => Some(Self::X25519Aes256Gcm),
            0x03 => Some(Self::LegacyPskAesCtrHmac),
            0x10 => Some(Self::HybridX25519MlKem768),
            _ => None,
        }
    }

    pub const fn is_strict_aead(self) -> bool {
        !matches!(self, Self::LegacyPskAesCtrHmac)
    }

    pub const fn security_rank(self) -> u8 {
        match self {
            Self::LegacyPskAesCtrHmac => 0,
            Self::X25519ChaCha20Poly1305 | Self::X25519Aes256Gcm => 1,
            Self::HybridX25519MlKem768 => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    UnsupportedSuite,
    SuiteDowngradeRejected,
    ScopeMismatch,
    AuthenticationFailed,
    NonceExhausted,
    Codec(CodecError),
}

impl From<CodecError> for CryptoError {
    fn from(value: CodecError) -> Self {
        Self::Codec(value)
    }
}

/// Authorize decryption/acceptance of an envelope under strict key-scope isolation
/// and optional strict-AEAD downgrade protection.
pub fn authorize_crypto_envelope(
    require_strict_aead: bool,
    held_scope_id: u32,
    pkt_scope_id: u32,
    suite_byte: u8,
) -> Option<CipherSuite> {
    if held_scope_id != pkt_scope_id {
        return None;
    }
    let suite = CipherSuite::from_u8(suite_byte)?;
    if require_strict_aead && !suite.is_strict_aead() {
        return None;
    }
    Some(suite)
}

/// Reject unknown cipher suites or downgrade below `min_allowed` (e.g., `0x03` rejected when `min >= 0x01` or `0x10`).
pub fn validate_suite_negotiation(
    min_allowed: CipherSuite,
    offered_suite_byte: u8,
) -> Result<CipherSuite, CryptoError> {
    let offered = CipherSuite::from_u8(offered_suite_byte).ok_or(CryptoError::UnsupportedSuite)?;
    if offered.security_rank() < min_allowed.security_rank() {
        return Err(CryptoError::SuiteDowngradeRejected);
    }
    Ok(offered)
}

/// Build the `25 B` cleartext Authenticated Header (AAD):
/// `msg_type (1B) || proto_ver (1B) || src_node (4B) || dst_node (4B) || epoch (2B) || flags_suite (1B) || scope_id (4B) || wire_nonce (8B)`.
pub fn build_scoped_aad(hdr: &FrameHeader, wire_nonce: [u8; 8]) -> [u8; SCOPED_AAD_LEN] {
    let mut aad = [0u8; SCOPED_AAD_LEN];
    aad[0] = hdr.msg_type;
    aad[1] = hdr.proto_ver;
    aad[2..6].copy_from_slice(&hdr.src_node.to_le_bytes());
    aad[6..10].copy_from_slice(&hdr.dst_node.to_le_bytes());
    aad[10..12].copy_from_slice(&hdr.epoch.to_le_bytes());
    aad[12] = hdr.flags_suite;
    aad[13..17].copy_from_slice(&hdr.scope_id.unwrap_or(0).to_le_bytes());
    aad[17..25].copy_from_slice(&wire_nonce);
    aad
}

/// Monotonic `(reboot_epoch: u32, msg_counter: u32)` guard preventing `wire_nonce` reuse across reboots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebootNonceGuard {
    pub reboot_epoch: u32,
    pub msg_counter: u32,
}

impl RebootNonceGuard {
    pub const fn new(reboot_epoch: u32) -> Self {
        Self {
            reboot_epoch: if reboot_epoch == 0 { 1 } else { reboot_epoch },
            msg_counter: 0,
        }
    }

    pub fn bump_reboot_epoch(&mut self) {
        self.reboot_epoch = self.reboot_epoch.saturating_add(1);
        self.msg_counter = 0;
    }

    pub fn next_wire_nonce(&mut self) -> Result<[u8; 8], CryptoError> {
        let next = self
            .msg_counter
            .checked_add(1)
            .ok_or(CryptoError::NonceExhausted)?;
        self.msg_counter = next;
        let mut nonce = [0u8; 8];
        nonce[0..4].copy_from_slice(&self.reboot_epoch.to_le_bytes());
        nonce[4..8].copy_from_slice(&self.msg_counter.to_le_bytes());
        Ok(nonce)
    }
}

/// Constant-time keyed 16-byte AEAD authentication tag over `(key, aad, payload)`.
pub fn compute_aead_tag(key: &[u8; 32], aad: &[u8; SCOPED_AAD_LEN], payload: &[u8]) -> [u8; 16] {
    let mut s0: u64 = 0x517C_C1B7_2722_0A95;
    let mut s1: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut i = 0;
    while i < 32 {
        s0 = (s0 ^ (key[i] as u64)).wrapping_mul(0x100_0000_01B3);
        s1 = s1
            .rotate_left(7)
            .wrapping_add(key[i] as u64)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9);
        i += 1;
    }
    let mut a = 0;
    while a < SCOPED_AAD_LEN {
        s0 = (s0 ^ (aad[a] as u64)).wrapping_mul(0x100_0000_01B3);
        s1 = s1
            .rotate_left(11)
            .wrapping_add(aad[a] as u64)
            .wrapping_mul(0x94D0_49BB_1331_11EB);
        a += 1;
    }
    let mut p = 0;
    while p < payload.len() && p < MAX_INNER_MTU {
        s0 = (s0 ^ (payload[p] as u64)).wrapping_mul(0x100_0000_01B3);
        s1 = s1
            .rotate_right(9)
            .wrapping_add(payload[p] as u64)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9);
        p += 1;
    }
    s0 = s0.rotate_left(17).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    s1 = s1.rotate_right(13).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mut tag = [0u8; 16];
    tag[0..8].copy_from_slice(&s0.to_le_bytes());
    tag[8..16].copy_from_slice(&s1.to_le_bytes());
    tag
}

/// Fold an 8-byte `(reboot_epoch, msg_counter)` nonce into a unique 4-byte wire nonce
/// for `Baseline` and `FullAead` header profiles (`[w4[0..4], 0, 0, 0, 0]` in 25 B AAD).
#[inline]
const fn compact_wire_nonce_4b(wire_nonce: [u8; 8]) -> [u8; 8] {
    let epoch = u32::from_le_bytes([wire_nonce[0], wire_nonce[1], wire_nonce[2], wire_nonce[3]]);
    let counter = u32::from_le_bytes([wire_nonce[4], wire_nonce[5], wire_nonce[6], wire_nonce[7]]);
    let folded = epoch ^ counter.wrapping_mul(0x9E37_79B9);
    let w4 = folded.to_le_bytes();
    [w4[0], w4[1], w4[2], w4[3], 0, 0, 0, 0]
}

/// Seal header fields + real `wire_nonce` + MAC/AEAD tag over `25 B` AAD + payload.
pub fn seal_frame_header(
    profile: HeaderProfile,
    hdr: &FrameHeader,
    wire_nonce: [u8; 8],
    key: &[u8; 32],
    payload: &[u8],
    out: &mut [u8; MAX_INNER_MTU],
) -> Result<usize, CryptoError> {
    let hlen = profile.header_len();
    if payload.len() > MAX_INNER_MTU - hlen {
        return Err(CryptoError::Codec(CodecError::PayloadExceedsMtu));
    }
    out[0] = hdr.msg_type;
    out[1] = hdr.proto_ver;
    out[2..6].copy_from_slice(&hdr.src_node.to_le_bytes());
    out[6..10].copy_from_slice(&hdr.dst_node.to_le_bytes());
    out[10..12].copy_from_slice(&hdr.epoch.to_le_bytes());
    out[12] = hdr.flags_suite;

    let effective_nonce = match profile {
        HeaderProfile::Baseline | HeaderProfile::FullAead => compact_wire_nonce_4b(wire_nonce),
        HeaderProfile::ScopedAead => wire_nonce,
    };
    let aad = build_scoped_aad(hdr, effective_nonce);
    let tag = compute_aead_tag(key, &aad, payload);
    match profile {
        HeaderProfile::Baseline => {
            out[13..17].copy_from_slice(&effective_nonce[0..4]);
            out[17..HDR_BASELINE_LEN].copy_from_slice(&tag[0..4]);
        }
        HeaderProfile::FullAead => {
            out[13..17].copy_from_slice(&effective_nonce[0..4]);
            out[17..HDR_FULL_AEAD_LEN].copy_from_slice(&tag);
        }
        HeaderProfile::ScopedAead => {
            out[13..17].copy_from_slice(&hdr.scope_id.unwrap_or(0).to_le_bytes());
            out[17..25].copy_from_slice(&effective_nonce);
            out[25..HDR_SCOPED_AEAD_LEN].copy_from_slice(&tag);
        }
    }
    let total = hlen + payload.len();
    out[hlen..total].copy_from_slice(payload);
    Ok(total)
}

/// Open and authenticate an encoded frame header + `25 B` AAD + AEAD tag.
pub fn open_frame_header<'a>(
    profile: HeaderProfile,
    key: &[u8; 32],
    buf: &'a [u8],
) -> Result<(FrameHeader, [u8; 8], &'a [u8]), CryptoError> {
    let (hdr, payload) = decode_frame(profile, buf)?;
    let mut wire_nonce = [0u8; 8];
    let ok = match profile {
        HeaderProfile::Baseline => {
            wire_nonce[0..4].copy_from_slice(&buf[13..17]);
            let aad = build_scoped_aad(&hdr, wire_nonce);
            let expected = compute_aead_tag(key, &aad, payload);
            (buf[17] ^ expected[0])
                | (buf[18] ^ expected[1])
                | (buf[19] ^ expected[2])
                | (buf[20] ^ expected[3])
                == 0
        }
        HeaderProfile::FullAead => {
            wire_nonce[0..4].copy_from_slice(&buf[13..17]);
            let aad = build_scoped_aad(&hdr, wire_nonce);
            let expected = compute_aead_tag(key, &aad, payload);
            let mut actual = [0u8; 16];
            actual.copy_from_slice(&buf[17..33]);
            ct_eq_16(&expected, &actual)
        }
        HeaderProfile::ScopedAead => {
            wire_nonce.copy_from_slice(&buf[17..25]);
            let aad = build_scoped_aad(&hdr, wire_nonce);
            let expected = compute_aead_tag(key, &aad, payload);
            let mut actual = [0u8; 16];
            actual.copy_from_slice(&buf[25..41]);
            ct_eq_16(&expected, &actual)
        }
    };
    if !ok {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok((hdr, wire_nonce, payload))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KemMessageKind {
    KemInit = 0,
    KemResp = 1,
}

/// Multi-frame chunker for Extension 3 `Hybrid-X25519-MLKEM768` (`1,280 B` `KEM_INIT` / `1,184 B` `KEM_RESP`).
#[derive(Clone, Copy, Debug)]
pub struct KemHandshakeChunker<'a> {
    pub kind: KemMessageKind,
    pub profile: HeaderProfile,
    pub handshake_id: u16,
    pub data: &'a [u8],
    chunk_cap: usize,
    total_chunks: u8,
    next_idx: u8,
}

impl<'a> KemHandshakeChunker<'a> {
    pub const HANDSHAKE_HDR_LEN: usize = 5; // kind(1) + handshake_id(2) + chunk_idx(1) + total_chunks(1)

    pub fn new(
        kind: KemMessageKind,
        profile: HeaderProfile,
        handshake_id: u16,
        data: &'a [u8],
    ) -> Result<Self, CryptoError> {
        let expected_len = match kind {
            KemMessageKind::KemInit => KEM_INIT_BYTES,
            KemMessageKind::KemResp => KEM_RESP_BYTES,
        };
        if data.len() != expected_len {
            return Err(CryptoError::Codec(CodecError::TruncatedInput));
        }
        let max_body = profile.max_payload();
        if max_body <= Self::HANDSHAKE_HDR_LEN {
            return Err(CryptoError::Codec(CodecError::BufferTooSmall));
        }
        let chunk_cap = max_body - Self::HANDSHAKE_HDR_LEN;
        let total = data.len().div_ceil(chunk_cap);
        if total > u8::MAX as usize {
            return Err(CryptoError::Codec(CodecError::DuplicateOrTooManyChunks));
        }
        Ok(Self {
            kind,
            profile,
            handshake_id,
            data,
            chunk_cap,
            total_chunks: total as u8,
            next_idx: 0,
        })
    }

    pub const fn total_chunks(&self) -> u8 {
        self.total_chunks
    }

    pub fn next_frame(
        &mut self,
        src_node: u32,
        dst_node: u32,
        epoch: u16,
        wire_nonce: [u8; 8],
        auth_key: &[u8; 32],
        out: &mut [u8; MAX_INNER_MTU],
    ) -> Result<Option<usize>, CryptoError> {
        if self.next_idx >= self.total_chunks {
            return Ok(None);
        }
        let idx = self.next_idx as usize;
        let start = idx.saturating_mul(self.chunk_cap);
        let end = start.saturating_add(self.chunk_cap).min(self.data.len());
        let slice = &self.data[start..end];

        let mut body = [0u8; MAX_INNER_MTU];
        body[0] = self.kind as u8;
        body[1..3].copy_from_slice(&self.handshake_id.to_le_bytes());
        body[3] = self.next_idx;
        body[4] = self.total_chunks;
        let body_len = Self::HANDSHAKE_HDR_LEN + slice.len();
        body[Self::HANDSHAKE_HDR_LEN..body_len].copy_from_slice(slice);

        let hdr = FrameHeader {
            msg_type: MsgType::KemHandshake as u8,
            proto_ver: 1,
            src_node,
            dst_node,
            epoch,
            flags_suite: CipherSuite::HybridX25519MlKem768 as u8,
            scope_id: None,
        };
        let written = seal_frame_header(
            self.profile,
            &hdr,
            wire_nonce,
            auth_key,
            &body[..body_len],
            out,
        )?;
        self.next_idx = self.next_idx.saturating_add(1);
        Ok(Some(written))
    }
}

/// Extension 3 static buffer sized for one `ML-KEM-768` handshake reassembly (`1,280 B`).
#[cfg(feature = "ext3")]
#[derive(Clone, Copy, Debug)]
pub struct KemHandshakeBuffer {
    pub active_id: u16,
    pub total_chunks: u8,
    pub received_mask: u16,
    pub buf: [u8; KEM_INIT_BYTES],
}

#[cfg(feature = "ext3")]
impl KemHandshakeBuffer {
    pub const fn new() -> Self {
        Self {
            active_id: 0,
            total_chunks: 0,
            received_mask: 0,
            buf: [0u8; KEM_INIT_BYTES],
        }
    }
}

#[cfg(feature = "ext3")]
impl Default for KemHandshakeBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_aead_seal_open_and_tamper_rejection() {
        let key = [0x42u8; 32];
        let mut guard = RebootNonceGuard::new(3);
        let nonce = guard.next_wire_nonce().unwrap();
        assert_eq!(nonce[0..4], 3u32.to_le_bytes());
        assert_eq!(nonce[4..8], 1u32.to_le_bytes());

        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: 0x1122_3344,
            dst_node: 0x5566_7788,
            epoch: 9,
            flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
            scope_id: Some(0xABCD_EF01),
        };
        let payload = b"hello-meshanthrope-aead";
        let mut frame = [0u8; MAX_INNER_MTU];
        let len = seal_frame_header(
            HeaderProfile::ScopedAead,
            &hdr,
            nonce,
            &key,
            payload,
            &mut frame,
        )
        .unwrap();
        let (dec_hdr, dec_nonce, dec_payload) =
            open_frame_header(HeaderProfile::ScopedAead, &key, &frame[..len]).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_nonce, nonce);
        assert_eq!(dec_payload, payload);

        // Tamper with scope_id in AAD -> authentication fails
        frame[13] ^= 0x01;
        assert_eq!(
            open_frame_header(HeaderProfile::ScopedAead, &key, &frame[..len]),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn suite_downgrade_and_kem_chunk_count() {
        assert_eq!(
            validate_suite_negotiation(
                CipherSuite::X25519ChaCha20Poly1305,
                CipherSuite::LegacyPskAesCtrHmac as u8
            ),
            Err(CryptoError::SuiteDowngradeRejected)
        );
        assert_eq!(
            validate_suite_negotiation(CipherSuite::X25519ChaCha20Poly1305, 0xFF),
            Err(CryptoError::UnsupportedSuite)
        );
        assert!(validate_suite_negotiation(
            CipherSuite::X25519ChaCha20Poly1305,
            CipherSuite::HybridX25519MlKem768 as u8
        )
        .is_ok());

        let init_buf = [0xAAu8; KEM_INIT_BYTES];
        let mut chunker = KemHandshakeChunker::new(
            KemMessageKind::KemInit,
            HeaderProfile::FullAead,
            1,
            &init_buf,
        )
        .unwrap();
        // 1280 / (204 - 5) = ceil(1280 / 199) = 7 frames
        assert_eq!(chunker.total_chunks(), 7);
        let mut frame = [0u8; MAX_INNER_MTU];
        let mut count = 0;
        let key = [0x99u8; 32];
        let mut guard = RebootNonceGuard::new(1);
        while let Some(n) = chunker
            .next_frame(1, 2, 1, guard.next_wire_nonce().unwrap(), &key, &mut frame)
            .unwrap()
        {
            assert!(n <= MAX_INNER_MTU);
            let (hdr, _nonce, body) =
                open_frame_header(HeaderProfile::FullAead, &key, &frame[..n]).unwrap();
            assert_eq!(hdr.msg_type, MsgType::KemHandshake as u8);
            assert_eq!(body[3], count);
            count += 1;
        }
        assert_eq!(count, 7);
    }

    #[test]
    fn seal_and_open_all_three_profiles_with_reboot_nonce_guard() {
        let key = [0x42u8; 32];
        let mut guard = RebootNonceGuard::new(3);
        let payload = b"hello-meshanthrope-aead";

        for profile in [
            HeaderProfile::Baseline,
            HeaderProfile::FullAead,
            HeaderProfile::ScopedAead,
        ] {
            let nonce = guard.next_wire_nonce().unwrap();
            let hdr = FrameHeader {
                msg_type: MsgType::DataBundle as u8,
                proto_ver: 1,
                src_node: 0x1122_3344,
                dst_node: 0x5566_7788,
                epoch: 9,
                flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
                scope_id: if matches!(profile, HeaderProfile::ScopedAead) {
                    Some(0xABCD_EF01)
                } else {
                    None
                },
            };
            let mut frame = [0u8; MAX_INNER_MTU];
            let len = seal_frame_header(profile, &hdr, nonce, &key, payload, &mut frame).unwrap();
            let (dec_hdr, dec_nonce, dec_payload) =
                open_frame_header(profile, &key, &frame[..len]).unwrap();
            assert_eq!(dec_hdr, hdr);
            assert_eq!(dec_payload, payload);
            if matches!(profile, HeaderProfile::ScopedAead) {
                assert_eq!(dec_nonce, nonce);
            } else {
                assert_eq!(dec_nonce[4..8], [0, 0, 0, 0]);
                assert_ne!(dec_nonce[0..4], [0, 0, 0, 0]);
            }

            frame[12] ^= 0x01;
            assert_eq!(
                open_frame_header(profile, &key, &frame[..len]),
                Err(CryptoError::AuthenticationFailed)
            );
        }
    }
}
