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
    decode_frame, pack_ver_type, wire_header_len, CodecError, FrameHeader, HeaderProfile, MsgType,
    MAX_INNER_MTU,
};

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
    ReplayDetected,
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

/// Pluggable AEAD cipher (`12 B` nonce, `25 B` AAD, `16 B` tag),
/// backed in production by audited RustCrypto `chacha20poly1305` in `meshanthrope-crypto`.
pub trait AeadCipher {
    fn encrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError>;

    fn decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError>;

    /// Authenticate a 4-byte truncated tag (`HeaderProfile::Baseline`) and decrypt in place.
    fn decrypt_in_place_truncated_4b(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag4: &[u8; 4],
    ) -> Result<(), CryptoError>;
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
        let (next, nonce) = self.peek_next_wire_nonce()?;
        self.msg_counter = next;
        Ok(nonce)
    }

    /// Preview the next wire nonce `(next_counter, nonce_bytes)` **without** mutating `msg_counter`.
    /// Pair with [`Self::commit_wire_nonce`] after `OutputSink` acceptance so rejected TX attempts
    /// can never burn a nonce (`AGENTS.md` §5.9).
    pub const fn peek_next_wire_nonce(&self) -> Result<(u32, [u8; 8]), CryptoError> {
        let Some(next) = self.msg_counter.checked_add(1) else {
            return Err(CryptoError::NonceExhausted);
        };
        let mut nonce = [0u8; 8];
        let e = self.reboot_epoch.to_le_bytes();
        let c = next.to_le_bytes();
        nonce[0] = e[0];
        nonce[1] = e[1];
        nonce[2] = e[2];
        nonce[3] = e[3];
        nonce[4] = c[0];
        nonce[5] = c[1];
        nonce[6] = c[2];
        nonce[7] = c[3];
        Ok((next, nonce))
    }

    /// Commit a previously peeked wire nonce after `OutputSink` acceptance.
    #[inline]
    pub fn commit_wire_nonce(&mut self, next_counter: u32) {
        if next_counter > self.msg_counter {
            self.msg_counter = next_counter;
        }
    }
}

/// Bijectively pack `(reboot_epoch: u16, msg_counter: u16)` into a non-colliding 4-byte wire nonce
/// for `Baseline` and `FullAead` header profiles, rejecting exhaustion instead of colliding (`F5` fix).
#[inline]
const fn compact_wire_nonce_4b(wire_nonce: [u8; 8]) -> Result<[u8; 8], CryptoError> {
    let epoch = u32::from_le_bytes([wire_nonce[0], wire_nonce[1], wire_nonce[2], wire_nonce[3]]);
    let counter = u32::from_le_bytes([wire_nonce[4], wire_nonce[5], wire_nonce[6], wire_nonce[7]]);
    if epoch > (u16::MAX as u32) || counter > (u16::MAX as u32) {
        return Err(CryptoError::NonceExhausted);
    }
    let e = (epoch as u16).to_le_bytes();
    let c = (counter as u16).to_le_bytes();
    Ok([e[0], e[1], c[0], c[1], 0, 0, 0, 0])
}

/// Sliding-window 64-packet RX replay guard over `(reboot_epoch, msg_counter)` / compact wire nonces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayWindow {
    pub last_epoch: u32,
    pub highest_seq: u32,
    pub bitmap: u64,
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            last_epoch: 0,
            highest_seq: 0,
            bitmap: 0,
        }
    }

    pub fn check_and_accept(
        &mut self,
        profile: HeaderProfile,
        wire_nonce: [u8; 8],
    ) -> Result<(), CryptoError> {
        let (epoch, seq) = match profile {
            HeaderProfile::ScopedAead => (
                u32::from_le_bytes([wire_nonce[0], wire_nonce[1], wire_nonce[2], wire_nonce[3]]),
                u32::from_le_bytes([wire_nonce[4], wire_nonce[5], wire_nonce[6], wire_nonce[7]]),
            ),
            HeaderProfile::Baseline | HeaderProfile::FullAead => (
                u16::from_le_bytes([wire_nonce[0], wire_nonce[1]]) as u32,
                u16::from_le_bytes([wire_nonce[2], wire_nonce[3]]) as u32,
            ),
        };
        if epoch == 0 || seq == 0 {
            return Err(CryptoError::ReplayDetected);
        }
        if epoch < self.last_epoch {
            return Err(CryptoError::ReplayDetected);
        }
        if epoch > self.last_epoch {
            self.last_epoch = epoch;
            self.highest_seq = seq;
            self.bitmap = 1;
            return Ok(());
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest_seq = seq;
            return Ok(());
        }
        let age = self.highest_seq - seq;
        if age >= 64 || ((self.bitmap >> age) & 1) != 0 {
            return Err(CryptoError::ReplayDetected);
        }
        self.bitmap |= 1u64 << age;
        Ok(())
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// Seal header fields, AEAD-encrypt `payload` via `cipher`, and write wire tag over `25 B` AAD + ciphertext.
pub fn seal_frame_header(
    profile: HeaderProfile,
    hdr: &FrameHeader,
    wire_nonce: [u8; 8],
    key: &[u8; 32],
    payload: &[u8],
    out: &mut [u8; MAX_INNER_MTU],
    cipher: &impl AeadCipher,
) -> Result<usize, CryptoError> {
    let is_bcast = hdr.dst_node == u32::MAX;
    let hlen = wire_header_len(profile, is_bcast);
    if payload.len() > MAX_INNER_MTU - hlen {
        return Err(CryptoError::Codec(CodecError::PayloadExceedsMtu));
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

    let effective_nonce = match profile {
        HeaderProfile::Baseline | HeaderProfile::FullAead => compact_wire_nonce_4b(wire_nonce)?,
        HeaderProfile::ScopedAead => wire_nonce,
    };
    let normalized_hdr = FrameHeader {
        msg_type: hdr.msg_type & 0x1F,
        proto_ver: hdr.proto_ver & 0x03,
        epoch: (hdr.epoch as u8) as u16,
        ..*hdr
    };
    let aad = build_scoped_aad(&normalized_hdr, effective_nonce);
    let total = hlen + payload.len();
    out[hlen..total].copy_from_slice(payload);

    let mut nonce12 = [0u8; 12];
    nonce12[0..4].copy_from_slice(&aad[2..6]);
    nonce12[4..12].copy_from_slice(&aad[17..25]);
    let tag = cipher.encrypt_in_place_detached(key, &nonce12, &aad, &mut out[hlen..total])?;

    match profile {
        HeaderProfile::Baseline => {
            out[off..off + 4].copy_from_slice(&effective_nonce[0..4]);
            out[off + 4..off + 8].copy_from_slice(&tag[0..4]);
        }
        HeaderProfile::FullAead => {
            out[off..off + 4].copy_from_slice(&effective_nonce[0..4]);
            out[off + 4..off + 20].copy_from_slice(&tag);
        }
        HeaderProfile::ScopedAead => {
            out[off..off + 4].copy_from_slice(&hdr.scope_id.unwrap_or(0).to_le_bytes());
            out[off + 4..off + 12].copy_from_slice(&effective_nonce);
            out[off + 12..off + 28].copy_from_slice(&tag);
        }
    }
    Ok(total)
}

/// Verify AEAD tag over `25 B` AAD + ciphertext via `cipher` and decrypt payload into `out_plaintext`.
pub fn open_frame_header(
    profile: HeaderProfile,
    key: &[u8; 32],
    buf: &[u8],
    out_plaintext: &mut [u8; MAX_INNER_MTU],
    cipher: &impl AeadCipher,
) -> Result<(FrameHeader, [u8; 8], usize), CryptoError> {
    let (hdr, ciphertext) = decode_frame(profile, buf)?;
    let pt_len = ciphertext.len();
    out_plaintext[..pt_len].copy_from_slice(ciphertext);

    let suffix_off = if hdr.dst_node == u32::MAX {
        7usize
    } else {
        11usize
    };
    let mut wire_nonce = [0u8; 8];
    match profile {
        HeaderProfile::Baseline => {
            wire_nonce[0..4].copy_from_slice(&buf[suffix_off..suffix_off + 4])
        }
        HeaderProfile::FullAead => {
            wire_nonce[0..4].copy_from_slice(&buf[suffix_off..suffix_off + 4])
        }
        HeaderProfile::ScopedAead => {
            wire_nonce.copy_from_slice(&buf[suffix_off + 4..suffix_off + 12])
        }
    }

    let aad = build_scoped_aad(&hdr, wire_nonce);
    let mut nonce12 = [0u8; 12];
    nonce12[0..4].copy_from_slice(&hdr.src_node.to_le_bytes());
    nonce12[4..12].copy_from_slice(&wire_nonce);

    match profile {
        HeaderProfile::Baseline => {
            let tag4 = [
                buf[suffix_off + 4],
                buf[suffix_off + 5],
                buf[suffix_off + 6],
                buf[suffix_off + 7],
            ];
            cipher.decrypt_in_place_truncated_4b(
                key,
                &nonce12,
                &aad,
                &mut out_plaintext[..pt_len],
                &tag4,
            )?;
        }
        HeaderProfile::FullAead => {
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&buf[suffix_off + 4..suffix_off + 20]);
            cipher.decrypt_in_place_detached(
                key,
                &nonce12,
                &aad,
                &mut out_plaintext[..pt_len],
                &tag,
            )?;
        }
        HeaderProfile::ScopedAead => {
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&buf[suffix_off + 12..suffix_off + 28]);
            cipher.decrypt_in_place_detached(
                key,
                &nonce12,
                &aad,
                &mut out_plaintext[..pt_len],
                &tag,
            )?;
        }
    }
    Ok((hdr, wire_nonce, pt_len))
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

    #[allow(clippy::too_many_arguments)]
    pub fn next_frame(
        &mut self,
        src_node: u32,
        dst_node: u32,
        epoch: u16,
        wire_nonce: [u8; 8],
        auth_key: &[u8; 32],
        out: &mut [u8; MAX_INNER_MTU],
        cipher: &impl AeadCipher,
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
            cipher,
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
pub(crate) mod tests {
    use super::*;

    pub(crate) struct DeterministicTestAead;

    impl DeterministicTestAead {
        fn ks(key: &[u8; 32], nonce12: &[u8; 12], idx: usize) -> u8 {
            key[idx & 31] ^ nonce12[idx % 12] ^ (idx as u8).wrapping_mul(0x9E).wrapping_add(17)
        }

        fn mac(key: &[u8; 32], nonce12: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
            let mut s = [0x6A09_E667u32, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A];
            for (i, &b) in key.iter().chain(nonce12).chain(aad).chain(ct).enumerate() {
                s[0] = s[0].wrapping_add(b as u32).wrapping_mul(0x0100_0193);
                s[i & 3] ^= s[0].rotate_left((i % 29) as u32);
                s[0] = s[0].rotate_left(5) ^ s[(i + 1) & 3];
            }
            let mut tag = [0u8; 16];
            for (w, chunk) in s.iter().zip(tag.as_chunks_mut::<4>().0.iter_mut()) {
                chunk.copy_from_slice(&w.to_le_bytes());
            }
            tag
        }
    }

    impl AeadCipher for DeterministicTestAead {
        fn encrypt_in_place_detached(
            &self,
            key: &[u8; 32],
            nonce12: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> Result<[u8; 16], CryptoError> {
            for (i, b) in buffer.iter_mut().enumerate() {
                *b ^= Self::ks(key, nonce12, i);
            }
            Ok(Self::mac(key, nonce12, aad, buffer))
        }

        fn decrypt_in_place_detached(
            &self,
            key: &[u8; 32],
            nonce12: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
            tag: &[u8; 16],
        ) -> Result<(), CryptoError> {
            let expected = Self::mac(key, nonce12, aad, buffer);
            let mut diff = 0u8;
            for i in 0..16 {
                diff |= expected[i] ^ tag[i];
            }
            if diff != 0 {
                return Err(CryptoError::AuthenticationFailed);
            }
            for (i, b) in buffer.iter_mut().enumerate() {
                *b ^= Self::ks(key, nonce12, i);
            }
            Ok(())
        }

        fn decrypt_in_place_truncated_4b(
            &self,
            key: &[u8; 32],
            nonce12: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
            tag4: &[u8; 4],
        ) -> Result<(), CryptoError> {
            let expected = Self::mac(key, nonce12, aad, buffer);
            if (expected[0] ^ tag4[0])
                | (expected[1] ^ tag4[1])
                | (expected[2] ^ tag4[2])
                | (expected[3] ^ tag4[3])
                != 0
            {
                return Err(CryptoError::AuthenticationFailed);
            }
            for (i, b) in buffer.iter_mut().enumerate() {
                *b ^= Self::ks(key, nonce12, i);
            }
            Ok(())
        }
    }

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
            &DeterministicTestAead,
        )
        .unwrap();
        let mut pt = [0u8; MAX_INNER_MTU];
        let (dec_hdr, dec_nonce, dec_len) = open_frame_header(
            HeaderProfile::ScopedAead,
            &key,
            &frame[..len],
            &mut pt,
            &DeterministicTestAead,
        )
        .unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_nonce, nonce);
        assert_eq!(&pt[..dec_len], payload);
        // Verify payload bytes are encrypted on air
        assert_ne!(&frame[41..len], payload);

        // Tamper with scope_id in AAD -> authentication fails
        frame[13] ^= 0x01;
        assert_eq!(
            open_frame_header(
                HeaderProfile::ScopedAead,
                &key,
                &frame[..len],
                &mut pt,
                &DeterministicTestAead,
            ),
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
            .next_frame(
                1,
                2,
                1,
                guard.next_wire_nonce().unwrap(),
                &key,
                &mut frame,
                &DeterministicTestAead,
            )
            .unwrap()
        {
            assert!(n <= MAX_INNER_MTU);
            let mut pt = [0u8; MAX_INNER_MTU];
            let (hdr, _nonce, pt_len) = open_frame_header(
                HeaderProfile::FullAead,
                &key,
                &frame[..n],
                &mut pt,
                &DeterministicTestAead,
            )
            .unwrap();
            assert_eq!(hdr.msg_type, MsgType::KemHandshake as u8);
            assert_eq!(pt[..pt_len][3], count);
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
            let len = seal_frame_header(
                profile,
                &hdr,
                nonce,
                &key,
                payload,
                &mut frame,
                &DeterministicTestAead,
            )
            .unwrap();
            let mut pt = [0u8; MAX_INNER_MTU];
            let (dec_hdr, dec_nonce, dec_len) = open_frame_header(
                profile,
                &key,
                &frame[..len],
                &mut pt,
                &DeterministicTestAead,
            )
            .unwrap();
            assert_eq!(dec_hdr, hdr);
            assert_eq!(&pt[..dec_len], payload);
            if matches!(profile, HeaderProfile::ScopedAead) {
                assert_eq!(dec_nonce, nonce);
            } else {
                assert_eq!(dec_nonce[4..8], [0, 0, 0, 0]);
                assert_ne!(dec_nonce[0..4], [0, 0, 0, 0]);
            }

            frame[12] ^= 0x01;
            assert_eq!(
                open_frame_header(
                    profile,
                    &key,
                    &frame[..len],
                    &mut pt,
                    &DeterministicTestAead,
                ),
                Err(CryptoError::AuthenticationFailed)
            );
        }
    }

    #[test]
    fn replay_window_rejects_duplicates_and_stale_epochs() {
        let mut rw = ReplayWindow::new();
        let n1 = RebootNonceGuard {
            reboot_epoch: 2,
            msg_counter: 10,
        }
        .next_wire_nonce()
        .unwrap();
        let n2 = RebootNonceGuard {
            reboot_epoch: 2,
            msg_counter: 12,
        }
        .next_wire_nonce()
        .unwrap();
        let n_old = RebootNonceGuard {
            reboot_epoch: 1,
            msg_counter: 99,
        }
        .next_wire_nonce()
        .unwrap();
        assert!(rw.check_and_accept(HeaderProfile::ScopedAead, n2).is_ok());
        assert!(rw.check_and_accept(HeaderProfile::ScopedAead, n1).is_ok());
        assert_eq!(
            rw.check_and_accept(HeaderProfile::ScopedAead, n1),
            Err(CryptoError::ReplayDetected)
        );
        assert_eq!(
            rw.check_and_accept(HeaderProfile::ScopedAead, n_old),
            Err(CryptoError::ReplayDetected)
        );
    }
}
