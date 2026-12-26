//! `KeyExchangeApp` (`KIND_KEY_ANNOUNCE = 5`, `KIND_OWNER_BINDING = 6`).
//!
//! Announces and verifies peer `Ed25519`/`X25519` public keys and `OwnerDeviceBinding`s,
//! derives pairwise DM keys (over `X25519` ECDH or `Hybrid-X25519-MLKEM768` shared secrets),
//! computes rotating `recipient_tag`s per `docs/22` Q3 Option D, wraps/unwraps group `scope_key`s,
//! and seals/opens pairwise AEAD direct messages.

use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use meshanthrope_core::crypto::AeadCipher;
use meshanthrope_core::identity::{
    CryptoHash, CryptoVerifier, DeviceId, OwnerDeviceBinding, OwnerId, OwnerRole,
};

use crate::roster::NodeListView;
use crate::{AppError, KIND_KEY_ANNOUNCE, KIND_OWNER_BINDING};

pub const KEYS_SCHEMA_VER: u8 = 1;
pub const KEY_ANNOUNCE_WIRE_LEN: usize = 139; // 1 + 32 + 32 + 2 + 8 + 64
pub const OWNER_BINDING_WIRE_LEN: usize = 138; // 1 + 73 + 64
pub const WRAPPED_SCOPE_KEY_WIRE_LEN: usize = 71; // 1 + 4 + 2 + 4 + 12 + 32 + 16
pub const DM_ENVELOPE_OVERHEAD: usize = 39; // 1(ver) + 4(sender) + 4(rtag) + 2(epoch) + 12(nonce) + 16(tag)
pub const MAX_DM_BODY_LEN: usize = MAX_LORA_PAYLOAD_BYTES - DM_ENVELOPE_OVERHEAD; // 198 B
pub const DEFAULT_MAX_OWNER_BINDINGS: usize = 64;

fn owner_role_from_u8(v: u8) -> Option<OwnerRole> {
    match v {
        0 => Some(OwnerRole::Viewer),
        1 => Some(OwnerRole::Operator),
        2 => Some(OwnerRole::Admin),
        _ => None,
    }
}

/// Pluggable Diffie-Hellman key agreement trait (backed by `x25519-dalek` in host/firmware).
pub trait KeyAgreement {
    fn x25519_shared_secret(&self, local_secret: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32];
}

/// Signed peer public-key announcement (`KIND_KEY_ANNOUNCE = 5`, `139 B` wire frame).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyAnnounceRecord {
    pub ed25519_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub key_epoch: u16,
    pub valid_until_s: u64,
    pub sig: [u8; 64],
}

impl KeyAnnounceRecord {
    pub const KIND: u8 = KIND_KEY_ANNOUNCE;
    pub const WIRE_LEN: usize = KEY_ANNOUNCE_WIRE_LEN;

    /// Canonical `88 B` signed transcript: `"MSH-KEY-ANN-V1" || ed25519_pk || x25519_pk || key_epoch || valid_until_s`.
    pub fn canonical_body(&self) -> [u8; 88] {
        let mut buf = [0u8; 88];
        buf[0..14].copy_from_slice(b"MSH-KEY-ANN-V1");
        buf[14..46].copy_from_slice(&self.ed25519_pk);
        buf[46..78].copy_from_slice(&self.x25519_pk);
        buf[78..80].copy_from_slice(&self.key_epoch.to_le_bytes());
        buf[80..88].copy_from_slice(&self.valid_until_s.to_le_bytes());
        buf
    }

    pub fn derived_node_uid(&self, hasher: &impl CryptoHash) -> u32 {
        DeviceId(self.ed25519_pk).node_uid(hasher)
    }

    pub fn verify(
        &self,
        expected_origin_uid: u32,
        now_s: u64,
        hasher: &impl CryptoHash,
        verifier: &dyn CryptoVerifier,
    ) -> Result<(), AppError> {
        if self.ed25519_pk == [0u8; 32] || self.x25519_pk == [0u8; 32] || self.key_epoch == 0 {
            return Err(AppError::InvalidRequest);
        }
        if now_s > self.valid_until_s {
            return Err(AppError::Unauthorized);
        }
        if self.derived_node_uid(hasher) != expected_origin_uid {
            return Err(AppError::OriginUidMismatch);
        }
        let body = self.canonical_body();
        if !verifier.verify_ed25519(&self.ed25519_pk, &body, &self.sig) {
            return Err(AppError::Unauthorized);
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if out.len() < KEY_ANNOUNCE_WIRE_LEN {
            return Err(AppError::BufferTooSmall);
        }
        out[0] = KEYS_SCHEMA_VER;
        out[1..33].copy_from_slice(&self.ed25519_pk);
        out[33..65].copy_from_slice(&self.x25519_pk);
        out[65..67].copy_from_slice(&self.key_epoch.to_le_bytes());
        out[67..75].copy_from_slice(&self.valid_until_s.to_le_bytes());
        out[75..139].copy_from_slice(&self.sig);
        Ok(KEY_ANNOUNCE_WIRE_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() != KEY_ANNOUNCE_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        if buf[0] != KEYS_SCHEMA_VER {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let mut ed25519_pk = [0u8; 32];
        ed25519_pk.copy_from_slice(&buf[1..33]);
        let mut x25519_pk = [0u8; 32];
        x25519_pk.copy_from_slice(&buf[33..65]);
        let key_epoch = u16::from_le_bytes([buf[65], buf[66]]);
        let valid_until_s = u64::from_le_bytes([
            buf[67], buf[68], buf[69], buf[70], buf[71], buf[72], buf[73], buf[74],
        ]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&buf[75..139]);
        Ok(Self {
            ed25519_pk,
            x25519_pk,
            key_epoch,
            valid_until_s,
            sig,
        })
    }
}

/// Encode `OwnerDeviceBinding` as `KIND_OWNER_BINDING = 6` (`138 B`).
pub fn encode_owner_binding(
    binding: &OwnerDeviceBinding,
    out: &mut [u8],
) -> Result<usize, AppError> {
    if out.len() < OWNER_BINDING_WIRE_LEN {
        return Err(AppError::BufferTooSmall);
    }
    out[0] = KEYS_SCHEMA_VER;
    let body = binding.canonical_body();
    out[1..74].copy_from_slice(&body);
    out[74..138].copy_from_slice(&binding.binding_sig);
    Ok(OWNER_BINDING_WIRE_LEN)
}

/// Decode `OwnerDeviceBinding` from `KIND_OWNER_BINDING = 6` (`138 B`).
pub fn decode_owner_binding(buf: &[u8]) -> Result<OwnerDeviceBinding, AppError> {
    if buf.len() != OWNER_BINDING_WIRE_LEN {
        return Err(AppError::TruncatedInput);
    }
    if buf[0] != KEYS_SCHEMA_VER {
        return Err(AppError::InvalidMagicOrVersion);
    }
    let mut owner_id = [0u8; 32];
    owner_id.copy_from_slice(&buf[1..33]);
    let mut device_id = [0u8; 32];
    device_id.copy_from_slice(&buf[33..65]);
    let role = owner_role_from_u8(buf[65]).ok_or(AppError::InvalidEnumTag)?;
    let valid_until_s = u64::from_le_bytes([
        buf[66], buf[67], buf[68], buf[69], buf[70], buf[71], buf[72], buf[73],
    ]);
    let mut binding_sig = [0u8; 64];
    binding_sig.copy_from_slice(&buf[74..138]);
    Ok(OwnerDeviceBinding {
        owner_id: OwnerId(owner_id),
        device_id: DeviceId(device_id),
        role,
        valid_until_s,
        binding_sig,
    })
}

/// Rotating `recipient_tag` policy per `docs/22` Q3 Option D.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientTagPolicy {
    /// Option A: cleartext `recipient_uid` (for `RequiredNot` crypto / Part 97).
    CleartextUid { recipient_uid: u32 },
    /// Option B: public rotating tag `Trunc32(H("MSH-RTAG-PUB-V1" || recipient_ed25519_pk || epoch))`.
    PublicRotating {
        recipient_ed25519_pk: [u8; 32],
        epoch: u16,
    },
    /// Option C: pairwise secret rotating tag `Trunc32(H("MSH-RTAG-PAIR-V1" || shared_secret || epoch))`.
    PairwiseSecret { shared_secret: [u8; 32], epoch: u16 },
}

impl RecipientTagPolicy {
    /// Compute the 32-bit `recipient_tag` for index matching and per-tag mailbox accounting.
    pub fn compute_tag(&self, hasher: &impl CryptoHash) -> u32 {
        match *self {
            Self::CleartextUid { recipient_uid } => recipient_uid,
            Self::PublicRotating {
                recipient_ed25519_pk,
                epoch,
            } => {
                let mut input = [0u8; 15 + 32 + 2];
                input[0..15].copy_from_slice(b"MSH-RTAG-PUB-V1");
                input[15..47].copy_from_slice(&recipient_ed25519_pk);
                input[47..49].copy_from_slice(&epoch.to_le_bytes());
                let digest = hasher.sha256(&input);
                u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
            }
            Self::PairwiseSecret {
                shared_secret,
                epoch,
            } => {
                let mut input = [0u8; 16 + 32 + 2];
                input[0..16].copy_from_slice(b"MSH-RTAG-PAIR-V1");
                input[16..48].copy_from_slice(&shared_secret);
                input[48..50].copy_from_slice(&epoch.to_le_bytes());
                let digest = hasher.sha256(&input);
                u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
            }
        }
    }
}

/// Derive a symmetric 32-byte pairwise DM key from an `X25519` ECDH (or `Hybrid-X25519-MLKEM768`)
/// shared secret, canonically ordering `(min(uid_a, uid_b), max(uid_a, uid_b))`.
pub fn derive_pairwise_dm_key(
    shared_secret: &[u8; 32],
    uid_a: u32,
    uid_b: u32,
    epoch: u16,
    hasher: &impl CryptoHash,
) -> [u8; 32] {
    let (lo, hi) = if uid_a <= uid_b {
        (uid_a, uid_b)
    } else {
        (uid_b, uid_a)
    };
    let mut input = [0u8; 13 + 32 + 4 + 4 + 2];
    input[0..13].copy_from_slice(b"MSH-DM-KEY-V1");
    input[13..45].copy_from_slice(shared_secret);
    input[45..49].copy_from_slice(&lo.to_le_bytes());
    input[49..53].copy_from_slice(&hi.to_le_bytes());
    input[53..55].copy_from_slice(&epoch.to_le_bytes());
    hasher.sha256(&input)
}

/// Combine an `X25519` shared secret and an `ML-KEM-768` shared secret into a hybrid DM key.
pub fn derive_hybrid_dm_key(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    uid_a: u32,
    uid_b: u32,
    epoch: u16,
    hasher: &impl CryptoHash,
) -> [u8; 32] {
    let (lo, hi) = if uid_a <= uid_b {
        (uid_a, uid_b)
    } else {
        (uid_b, uid_a)
    };
    let mut input = [0u8; 17 + 32 + 32 + 4 + 4 + 2];
    input[0..17].copy_from_slice(b"MSH-HYB-DM-KEY-V1");
    input[17..49].copy_from_slice(x25519_ss);
    input[49..81].copy_from_slice(mlkem_ss);
    input[81..85].copy_from_slice(&lo.to_le_bytes());
    input[85..89].copy_from_slice(&hi.to_le_bytes());
    input[89..91].copy_from_slice(&epoch.to_le_bytes());
    hasher.sha256(&input)
}

/// Derive a private `scope_id` from a 32-byte group `scope_key` (`docs/22` Q4).
pub fn derive_private_scope_id(scope_key: &[u8; 32], hasher: &impl CryptoHash) -> u32 {
    let mut input = [0u8; 15 + 32];
    input[0..15].copy_from_slice(b"MSH-SCOPE-ID-V1");
    input[15..47].copy_from_slice(scope_key);
    let digest = hasher.sha256(&input);
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// AEAD-wrapped group `scope_key` (`71 B`) encrypted under a pairwise DM key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrappedScopeKey {
    pub scope_id: u32,
    pub key_epoch: u16,
    pub recipient_tag: u32,
    pub nonce12: [u8; 12],
    pub ciphertext: [u8; 32],
    pub tag: [u8; 16],
}

impl WrappedScopeKey {
    pub const WIRE_LEN: usize = WRAPPED_SCOPE_KEY_WIRE_LEN;

    fn aad(scope_id: u32, key_epoch: u16, recipient_tag: u32, nonce12: &[u8; 12]) -> [u8; 23] {
        let mut aad = [0u8; 23];
        aad[0] = KEYS_SCHEMA_VER;
        aad[1..5].copy_from_slice(&scope_id.to_le_bytes());
        aad[5..7].copy_from_slice(&key_epoch.to_le_bytes());
        aad[7..11].copy_from_slice(&recipient_tag.to_le_bytes());
        aad[11..23].copy_from_slice(nonce12);
        aad
    }

    pub fn wrap(
        scope_id: u32,
        key_epoch: u16,
        recipient_tag: u32,
        scope_key: &[u8; 32],
        pairwise_dm_key: &[u8; 32],
        nonce12: [u8; 12],
        cipher: &impl AeadCipher,
    ) -> Result<Self, AppError> {
        let mut ciphertext = *scope_key;
        let aad = Self::aad(scope_id, key_epoch, recipient_tag, &nonce12);
        let tag =
            cipher.encrypt_in_place_detached(pairwise_dm_key, &nonce12, &aad, &mut ciphertext)?;
        Ok(Self {
            scope_id,
            key_epoch,
            recipient_tag,
            nonce12,
            ciphertext,
            tag,
        })
    }

    pub fn unwrap(
        &self,
        pairwise_dm_key: &[u8; 32],
        cipher: &impl AeadCipher,
    ) -> Result<[u8; 32], AppError> {
        let mut plaintext = self.ciphertext;
        let aad = Self::aad(
            self.scope_id,
            self.key_epoch,
            self.recipient_tag,
            &self.nonce12,
        );
        cipher.decrypt_in_place_detached(
            pairwise_dm_key,
            &self.nonce12,
            &aad,
            &mut plaintext,
            &self.tag,
        )?;
        Ok(plaintext)
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if out.len() < WRAPPED_SCOPE_KEY_WIRE_LEN {
            return Err(AppError::BufferTooSmall);
        }
        out[0] = KEYS_SCHEMA_VER;
        out[1..5].copy_from_slice(&self.scope_id.to_le_bytes());
        out[5..7].copy_from_slice(&self.key_epoch.to_le_bytes());
        out[7..11].copy_from_slice(&self.recipient_tag.to_le_bytes());
        out[11..23].copy_from_slice(&self.nonce12);
        out[23..55].copy_from_slice(&self.ciphertext);
        out[55..71].copy_from_slice(&self.tag);
        Ok(WRAPPED_SCOPE_KEY_WIRE_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() != WRAPPED_SCOPE_KEY_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        if buf[0] != KEYS_SCHEMA_VER {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let scope_id = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let key_epoch = u16::from_le_bytes([buf[5], buf[6]]);
        let recipient_tag = u32::from_le_bytes([buf[7], buf[8], buf[9], buf[10]]);
        let mut nonce12 = [0u8; 12];
        nonce12.copy_from_slice(&buf[11..23]);
        let mut ciphertext = [0u8; 32];
        ciphertext.copy_from_slice(&buf[23..55]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&buf[55..71]);
        Ok(Self {
            scope_id,
            key_epoch,
            recipient_tag,
            nonce12,
            ciphertext,
            tag,
        })
    }
}

/// Seal a pairwise AEAD direct message (`<= 237 B` total wire length).
#[allow(clippy::too_many_arguments)]
pub fn seal_pairwise_dm(
    sender_uid: u32,
    recipient_tag: u32,
    epoch: u16,
    pairwise_dm_key: &[u8; 32],
    nonce12: &[u8; 12],
    plaintext: &[u8],
    cipher: &impl AeadCipher,
    out: &mut [u8],
) -> Result<usize, AppError> {
    if plaintext.len() > MAX_DM_BODY_LEN {
        return Err(AppError::PayloadExceedsMtu);
    }
    let needed = DM_ENVELOPE_OVERHEAD + plaintext.len();
    if out.len() < needed {
        return Err(AppError::BufferTooSmall);
    }
    out[0] = KEYS_SCHEMA_VER;
    out[1..5].copy_from_slice(&sender_uid.to_le_bytes());
    out[5..9].copy_from_slice(&recipient_tag.to_le_bytes());
    out[9..11].copy_from_slice(&epoch.to_le_bytes());
    out[11..23].copy_from_slice(nonce12);
    out[DM_ENVELOPE_OVERHEAD..needed].copy_from_slice(plaintext);

    let mut aad = [0u8; 23];
    aad.copy_from_slice(&out[0..23]);
    let tag = cipher.encrypt_in_place_detached(
        pairwise_dm_key,
        nonce12,
        &aad,
        &mut out[DM_ENVELOPE_OVERHEAD..needed],
    )?;
    out[23..39].copy_from_slice(&tag);
    Ok(needed)
}

/// Decoded pairwise DM metadata returned by [`open_pairwise_dm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedDmHeader {
    pub sender_uid: u32,
    pub recipient_tag: u32,
    pub epoch: u16,
    pub plaintext_len: usize,
}

/// Open (authenticate and decrypt) a pairwise AEAD direct message into `plaintext_out`.
pub fn open_pairwise_dm(
    payload: &[u8],
    expected_recipient_tag: u32,
    pairwise_dm_key: &[u8; 32],
    cipher: &impl AeadCipher,
    plaintext_out: &mut [u8],
) -> Result<DecodedDmHeader, AppError> {
    if payload.len() < DM_ENVELOPE_OVERHEAD {
        return Err(AppError::TruncatedInput);
    }
    if payload.len() > MAX_LORA_PAYLOAD_BYTES {
        return Err(AppError::PayloadExceedsMtu);
    }
    if payload[0] != KEYS_SCHEMA_VER {
        return Err(AppError::InvalidMagicOrVersion);
    }
    let sender_uid = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let recipient_tag = u32::from_le_bytes([payload[5], payload[6], payload[7], payload[8]]);
    if recipient_tag != expected_recipient_tag {
        return Err(AppError::Unauthorized);
    }
    let epoch = u16::from_le_bytes([payload[9], payload[10]]);
    let mut nonce12 = [0u8; 12];
    nonce12.copy_from_slice(&payload[11..23]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&payload[23..39]);

    let ct_len = payload.len() - DM_ENVELOPE_OVERHEAD;
    if plaintext_out.len() < ct_len {
        return Err(AppError::BufferTooSmall);
    }
    plaintext_out[..ct_len].copy_from_slice(&payload[DM_ENVELOPE_OVERHEAD..]);
    let mut aad = [0u8; 23];
    aad.copy_from_slice(&payload[0..23]);
    cipher.decrypt_in_place_detached(
        pairwise_dm_key,
        &nonce12,
        &aad,
        &mut plaintext_out[..ct_len],
        &tag,
    )?;

    Ok(DecodedDmHeader {
        sender_uid,
        recipient_tag,
        epoch,
        plaintext_len: ct_len,
    })
}

/// Verified peer key directory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerKeyEntry {
    pub origin_uid: u32,
    pub ed25519_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub key_epoch: u16,
    pub valid_until_s: u64,
}

/// Bounded `#![no_std]` owner-binding verification owner & key-announcement processor.
///
/// Peer `ed25519_pk`/`x25519_pk` keys are stored solely in [`NodeListView`] (Single Source of Truth)
/// to avoid duplicating a 256-entry peer key table in SRAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyExchangeApp<const MAX_BINDINGS: usize = DEFAULT_MAX_OWNER_BINDINGS> {
    bindings: [Option<OwnerDeviceBinding>; MAX_BINDINGS],
    binding_count: usize,
    verification_failures: u32,
    stale_rejects: u32,
    evictions: u32,
}

impl<const MAX_BINDINGS: usize> Default for KeyExchangeApp<MAX_BINDINGS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_BINDINGS: usize> KeyExchangeApp<MAX_BINDINGS> {
    pub const ANNOUNCE_KIND: u8 = KIND_KEY_ANNOUNCE;
    pub const BINDING_KIND: u8 = KIND_OWNER_BINDING;

    pub const fn new() -> Self {
        Self {
            bindings: [None; MAX_BINDINGS],
            binding_count: 0,
            verification_failures: 0,
            stale_rejects: 0,
            evictions: 0,
        }
    }

    pub const fn binding_count(&self) -> usize {
        self.binding_count
    }

    pub const fn verification_failures(&self) -> u32 {
        self.verification_failures
    }

    pub const fn stale_rejects(&self) -> u32 {
        self.stale_rejects
    }

    pub const fn evictions(&self) -> u32 {
        self.evictions
    }

    pub fn reset(&mut self) {
        let mut j = 0;
        while j < MAX_BINDINGS {
            self.bindings[j] = None;
            j += 1;
        }
        self.binding_count = 0;
        self.verification_failures = 0;
        self.stale_rejects = 0;
        self.evictions = 0;
    }

    /// Read a peer's verified keys from the authoritative [`NodeListView`] SSOT.
    pub fn get_peer<const CAP: usize>(
        &self,
        roster: &NodeListView<CAP>,
        origin_uid: u32,
    ) -> Option<PeerKeyEntry> {
        roster.get(origin_uid).map(|entry| PeerKeyEntry {
            origin_uid: entry.origin_uid,
            ed25519_pk: entry.card.ed25519_pk,
            x25519_pk: entry.card.x25519_pk,
            key_epoch: entry.key_epoch,
            valid_until_s: entry.key_valid_until_s,
        })
    }

    pub fn has_verified_binding(
        &self,
        owner_id: &OwnerId,
        device_id: &DeviceId,
        now_s: u64,
    ) -> Option<OwnerRole> {
        let mut i = 0;
        while i < MAX_BINDINGS {
            if let Some(b) = &self.bindings[i] {
                if b.owner_id == *owner_id && b.device_id == *device_id && now_s <= b.valid_until_s
                {
                    return Some(b.role);
                }
            }
            i += 1;
        }
        None
    }

    /// Decode, verify Ed25519 signature + `origin_uid` binding, and upsert into the
    /// authoritative [`NodeListView`] SSOT.
    pub fn ingest_key_announce<const CAP: usize>(
        &mut self,
        roster: &mut NodeListView<CAP>,
        origin_uid: u32,
        payload: &[u8],
        now_s: u64,
        hasher: &impl CryptoHash,
        verifier: &dyn CryptoVerifier,
    ) -> Result<(), AppError> {
        let rec = KeyAnnounceRecord::decode(payload)?;
        if let Err(e) = rec.verify(origin_uid, now_s, hasher, verifier) {
            self.verification_failures = self.verification_failures.saturating_add(1);
            return Err(e);
        }
        match roster.upsert_verified_keys(
            origin_uid,
            rec.ed25519_pk,
            rec.x25519_pk,
            rec.key_epoch,
            rec.valid_until_s,
            now_s.saturating_mul(1_000),
        ) {
            Ok(_) => Ok(()),
            Err(AppError::StaleVersion) => {
                self.stale_rejects = self.stale_rejects.saturating_add(1);
                Err(AppError::StaleVersion)
            }
            Err(e) => Err(e),
        }
    }

    /// Decode, verify via `OwnerDeviceBinding::verify`, and store a `KIND_OWNER_BINDING` record.
    pub fn ingest_owner_binding(
        &mut self,
        payload: &[u8],
        now_s: u64,
        verifier: &dyn CryptoVerifier,
    ) -> Result<(), AppError> {
        let binding = decode_owner_binding(payload)?;
        if let Err(e) = binding.verify(now_s, verifier) {
            self.verification_failures = self.verification_failures.saturating_add(1);
            return Err(AppError::Identity(e));
        }
        if MAX_BINDINGS == 0 {
            return Err(AppError::TableFull);
        }

        let mut empty_idx: Option<usize> = None;
        let mut i = 0;
        while i < MAX_BINDINGS {
            match &mut self.bindings[i] {
                Some(existing)
                    if existing.owner_id == binding.owner_id
                        && existing.device_id == binding.device_id =>
                {
                    if binding.valid_until_s < existing.valid_until_s {
                        self.stale_rejects = self.stale_rejects.saturating_add(1);
                        return Err(AppError::StaleVersion);
                    }
                    *existing = binding;
                    return Ok(());
                }
                None if empty_idx.is_none() => empty_idx = Some(i),
                _ => {}
            }
            i += 1;
        }

        if let Some(slot) = empty_idx {
            self.bindings[slot] = Some(binding);
            self.binding_count += 1;
            return Ok(());
        }

        let mut victim_idx = 0usize;
        let mut victim_exp = u64::MAX;
        let mut j = 0;
        while j < MAX_BINDINGS {
            if let Some(existing) = &self.bindings[j] {
                if existing.valid_until_s < victim_exp {
                    victim_exp = existing.valid_until_s;
                    victim_idx = j;
                }
            }
            j += 1;
        }
        self.bindings[victim_idx] = Some(binding);
        self.evictions = self.evictions.saturating_add(1);
        Ok(())
    }

    /// Derive a pairwise DM key for a verified peer in the authoritative [`NodeListView`] SSOT.
    #[allow(clippy::too_many_arguments)]
    pub fn derive_dm_key_for_peer<const CAP: usize>(
        &self,
        roster: &NodeListView<CAP>,
        local_uid: u32,
        local_x25519_secret: &[u8; 32],
        peer_uid: u32,
        epoch: u16,
        dh: &impl KeyAgreement,
        hasher: &impl CryptoHash,
    ) -> Result<([u8; 32], [u8; 32]), AppError> {
        let peer = self.get_peer(roster, peer_uid).ok_or(AppError::NotFound)?;
        let shared_secret = dh.x25519_shared_secret(local_x25519_secret, &peer.x25519_pk);
        let dm_key = derive_pairwise_dm_key(&shared_secret, local_uid, peer_uid, epoch, hasher);
        Ok((shared_secret, dm_key))
    }
}
