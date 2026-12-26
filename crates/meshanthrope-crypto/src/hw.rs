//! `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]` hardware-accelerator trait
//! boundaries and generic crypto provider for Meshanthrope.
//!
//! Adapted from OpenDisplay/Rodie's `OD-184` / `OD-193` hardware-crypto architecture:
//! - Narrow, object-safe primitive traits ([`Sha256Engine`], [`Aes256BlockEngine`],
//!   [`Aes128BlockEngine`]) allow silicon drivers (`ESP32-S3`/`C6` SHA/AES, `nRF52840`
//!   `ECB` AES-128, `nRF54L15` CRACEN) to accelerate SHA-256, HKDF-SHA256, AES-128, and
//!   AES-256-GCM (`CipherSuite::X25519Aes256Gcm = 0x02`) without implementing custom crypto.
//! - Software defaults (`SoftwareSha256Engine`, `SoftwareAes256Engine`,
//!   `SoftwareAes128Engine`, ChaCha20-Poly1305) are gated behind `sw-sha256`, `sw-aes256`,
//!   `sw-aes128`, and `sw-chacha` Cargo features (`OD-193`) so hardware-only firmware omits
//!   software cipher crates from flash completely.
//! - [`AcceleratedCryptoProvider`] (aliased as [`HardwareCryptoProvider`]) implements
//!   `meshanthrope_core::identity::{CryptoHash, CryptoVerifier}` and
//!   `meshanthrope_core::crypto::AeadCipher`, routing every SHA-256 / HKDF / AES-256-GCM
//!   operation through the injected engines.

#[cfg(feature = "sw-aes128")]
use aes::Aes128;
#[cfg(feature = "sw-aes256")]
use aes::Aes256;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::AesGcm;
#[cfg(feature = "sw-chacha")]
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
#[cfg(feature = "sw-chacha")]
use chacha20::ChaCha20;
#[cfg(feature = "sw-chacha")]
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use cipher::consts::{U1, U12, U16};
use cipher::inout::InOut;
#[cfg(any(feature = "sw-aes128", feature = "sw-aes256", feature = "sw-chacha"))]
use cipher::KeyInit as _;
use cipher::{
    Block, BlockBackend, BlockCipher, BlockClosure, BlockEncrypt, BlockSizeUser, InnerIvInit,
    ParBlocksSizeUser, StreamCipherCore,
};
#[cfg(not(any(feature = "sw-aes128", feature = "sw-aes256", feature = "sw-chacha")))]
use ghash::universal_hash::KeyInit as _;
use ghash::universal_hash::UniversalHash;
use ghash::GHash;
use meshanthrope_core::crypto::{AeadCipher, CipherSuite, CryptoError};
use meshanthrope_core::identity::{CryptoHash, CryptoVerifier};
#[cfg(feature = "sw-chacha")]
use poly1305::Poly1305;
#[cfg(feature = "sw-sha256")]
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::Ed25519Verifier;

/// SHA-256 block size in bytes (FIPS 180-4).
const SHA256_BLOCK_LEN: usize = 64;
/// SHA-256 digest size in bytes (FIPS 180-4).
const SHA256_DIGEST_LEN: usize = 32;
/// Maximum HKDF-SHA256 output length in bytes (`255 * HashLen`, RFC 5869 §2.3).
pub const HKDF_SHA256_MAX_OUTPUT_LEN: usize = 255 * SHA256_DIGEST_LEN;

// ---------------------------------------------------------------------------
// Narrow hardware-accelerator traits (`OD-184` / `OD-193` pattern)
// ---------------------------------------------------------------------------

/// Pluggable FIPS 180-4 SHA-256 engine (software default or MCU hardware peripheral
/// such as `ESP32-S3` `SHA` or `nRF52840` CryptoCell `CC310`).
///
/// Uses `&self` so board singletons with interior-mutability peripheral guards
/// (`RefCell` on single-core Embassy or critical-section mutex) can satisfy
/// `meshanthrope_core::identity::CryptoHash` without changing core trait signatures.
pub trait Sha256Engine {
    /// Computes the FIPS 180-4 SHA-256 digest over a sequence of disjoint slices.
    fn sha256_parts(&self, parts: &[&[u8]]) -> [u8; 32];

    /// Computes the one-shot FIPS 180-4 SHA-256 digest of `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        self.sha256_parts(&[data])
    }

    /// Coerces this engine to `&dyn Sha256Engine` without double-indirection.
    fn as_dyn(&self) -> &dyn Sha256Engine
    where
        Self: Sized,
    {
        self
    }
}

impl Sha256Engine for &dyn Sha256Engine {
    fn sha256_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
        (**self).sha256_parts(parts)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        (**self).sha256(data)
    }

    fn as_dyn(&self) -> &dyn Sha256Engine {
        *self
    }
}

impl<T: Sha256Engine> Sha256Engine for &T {
    fn sha256_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
        (**self).sha256_parts(parts)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        (**self).sha256(data)
    }

    fn as_dyn(&self) -> &dyn Sha256Engine {
        *self
    }
}

/// Pluggable AES-256 single-block encryptor (software default or MCU hardware peripheral
/// such as `ESP32-S3` `AES` in 256-bit mode or `nRF52840` CryptoCell `CC310`).
pub trait Aes256BlockEngine {
    /// Encrypts a single 16-byte block in place under a 256-bit key.
    fn encrypt_block(&self, key: &[u8; 32], block: &mut [u8; 16]);

    /// Coerces this engine to `&dyn Aes256BlockEngine` without double-indirection.
    fn as_dyn(&self) -> &dyn Aes256BlockEngine
    where
        Self: Sized,
    {
        self
    }
}

impl Aes256BlockEngine for &dyn Aes256BlockEngine {
    fn encrypt_block(&self, key: &[u8; 32], block: &mut [u8; 16]) {
        (**self).encrypt_block(key, block);
    }

    fn as_dyn(&self) -> &dyn Aes256BlockEngine {
        *self
    }
}

impl<T: Aes256BlockEngine> Aes256BlockEngine for &T {
    fn encrypt_block(&self, key: &[u8; 32], block: &mut [u8; 16]) {
        (**self).encrypt_block(key, block);
    }

    fn as_dyn(&self) -> &dyn Aes256BlockEngine {
        *self
    }
}

/// Pluggable AES-128 single-block encryptor (software default or MCU hardware peripheral
/// such as `nRF52840` `ECB`, `ESP32-S3`/`C6` `AES`, or `nRF54L15` `CRACEN`).
///
/// Used by companion BLE SMP (`trouble-host`) and OpenThread (`otPlatCryptoAes*`) stacks;
/// Meshanthrope packet AEAD uses 256-bit keys (`AES-256-GCM` or `ChaCha20-Poly1305`).
pub trait Aes128BlockEngine {
    /// Encrypts a single 16-byte block in place under a 128-bit key.
    fn encrypt_block(&self, key: &[u8; 16], block: &mut [u8; 16]);

    /// Coerces this engine to `&dyn Aes128BlockEngine` without double-indirection.
    fn as_dyn(&self) -> &dyn Aes128BlockEngine
    where
        Self: Sized,
    {
        self
    }
}

impl Aes128BlockEngine for &dyn Aes128BlockEngine {
    fn encrypt_block(&self, key: &[u8; 16], block: &mut [u8; 16]) {
        (**self).encrypt_block(key, block);
    }

    fn as_dyn(&self) -> &dyn Aes128BlockEngine {
        *self
    }
}

impl<T: Aes128BlockEngine> Aes128BlockEngine for &T {
    fn encrypt_block(&self, key: &[u8; 16], block: &mut [u8; 16]) {
        (**self).encrypt_block(key, block);
    }

    fn as_dyn(&self) -> &dyn Aes128BlockEngine {
        *self
    }
}

/// Default pure-Rust constant-time SHA-256 engine backed by RustCrypto `sha2::Sha256`.
#[cfg(feature = "sw-sha256")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftwareSha256Engine;

#[cfg(feature = "sw-sha256")]
impl Sha256Engine for SoftwareSha256Engine {
    fn sha256_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }
}

/// Default pure-Rust constant-time AES-256 single-block encryptor backed by RustCrypto `aes::Aes256`.
#[cfg(feature = "sw-aes256")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftwareAes256Engine;

/// Ergonomic alias for [`SoftwareAes256Engine`].
#[cfg(feature = "sw-aes256")]
pub type SoftwareAesEngine = SoftwareAes256Engine;

#[cfg(feature = "sw-aes256")]
impl Aes256BlockEngine for SoftwareAes256Engine {
    fn encrypt_block(&self, key: &[u8; 32], block: &mut [u8; 16]) {
        let cipher = Aes256::new(key.into());
        cipher.encrypt_block(block.into());
    }
}

/// Default pure-Rust constant-time AES-128 single-block encryptor backed by RustCrypto `aes::Aes128`.
#[cfg(feature = "sw-aes128")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftwareAes128Engine;

#[cfg(feature = "sw-aes128")]
impl Aes128BlockEngine for SoftwareAes128Engine {
    fn encrypt_block(&self, key: &[u8; 16], block: &mut [u8; 16]) {
        let cipher = Aes128::new(key.into());
        cipher.encrypt_block(block.into());
    }
}

// ---------------------------------------------------------------------------
// RustCrypto `cipher::BlockEncrypt` adapter over `&dyn Aes256BlockEngine`
// ---------------------------------------------------------------------------

/// Adapter exposing any [`Aes256BlockEngine`] + 256-bit key as a RustCrypto
/// `BlockCipher + BlockEncrypt` for `aes-gcm` and `ctr`.
///
/// Key material is zeroized on drop.
struct KeyedAes256BlockCipher<'a> {
    engine: &'a dyn Aes256BlockEngine,
    key: [u8; 32],
}

impl Clone for KeyedAes256BlockCipher<'_> {
    fn clone(&self) -> Self {
        Self {
            engine: self.engine,
            key: self.key,
        }
    }
}

impl Drop for KeyedAes256BlockCipher<'_> {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl BlockSizeUser for KeyedAes256BlockCipher<'_> {
    type BlockSize = U16;
}

impl BlockCipher for KeyedAes256BlockCipher<'_> {}

impl ParBlocksSizeUser for KeyedAes256BlockCipher<'_> {
    type ParBlocksSize = U1;
}

impl BlockBackend for KeyedAes256BlockCipher<'_> {
    fn proc_block(&mut self, mut block: InOut<'_, '_, Block<Self>>) {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(block.get_in());
        self.engine.encrypt_block(&self.key, &mut raw);
        block.get_out().copy_from_slice(&raw);
    }
}

impl BlockEncrypt for KeyedAes256BlockCipher<'_> {
    fn encrypt_with_backend(&self, f: impl BlockClosure<BlockSize = Self::BlockSize>) {
        let mut backend = Self {
            engine: self.engine,
            key: self.key,
        };
        f.call(&mut backend);
    }
}

// ---------------------------------------------------------------------------
// Hardware-routed AES-256-GCM (NIST SP 800-38D) over `aes-gcm` + `ghash` + `ctr`
// ---------------------------------------------------------------------------

/// Encrypts `buffer` in place under AES-256-GCM (`12 B` nonce, `16 B` tag), routing every
/// AES-256 block encryption through `engine`.
pub fn aes256_gcm_encrypt_in_place_detached(
    engine: &dyn Aes256BlockEngine,
    key: &[u8; 32],
    nonce12: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; 16], CryptoError> {
    let cipher = AesGcm::<KeyedAes256BlockCipher<'_>, U12>::from(KeyedAes256BlockCipher {
        engine,
        key: *key,
    });
    let tag = cipher
        .encrypt_in_place_detached(nonce12.into(), aad, buffer)
        .map_err(|_| CryptoError::Codec(meshanthrope_core::codec::CodecError::PayloadExceedsMtu))?;
    Ok(tag.into())
}

/// Authenticates the full 16-byte tag and decrypts `buffer` in place under AES-256-GCM,
/// routing every AES-256 block encryption through `engine`.
pub fn aes256_gcm_decrypt_in_place_detached(
    engine: &dyn Aes256BlockEngine,
    key: &[u8; 32],
    nonce12: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), CryptoError> {
    let cipher = AesGcm::<KeyedAes256BlockCipher<'_>, U12>::from(KeyedAes256BlockCipher {
        engine,
        key: *key,
    });
    cipher
        .decrypt_in_place_detached(nonce12.into(), aad, buffer, tag.into())
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Authenticates a 4-byte truncated AES-256-GCM tag (`HeaderProfile::Baseline`) in constant
/// time via RustCrypto `ghash::GHash` before decrypting `buffer` in place via RustCrypto
/// `ctr::CtrCore<_, Ctr32BE>`, routing every AES-256 block encryption through `engine`.
///
/// Leaves `buffer` untouched on authentication failure.
pub fn aes256_gcm_decrypt_in_place_truncated_4b(
    engine: &dyn Aes256BlockEngine,
    key: &[u8; 32],
    nonce12: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag4: &[u8; 4],
) -> Result<(), CryptoError> {
    // 1. Derive GHASH subkey H = E_K(0^128) through the injected engine.
    let mut h = [0u8; 16];
    engine.encrypt_block(key, &mut h);
    let mut ghash = GHash::new((&h).into());
    h.zeroize();

    // 2. Construct J0 = nonce12 || 0x00000001 and initialize RustCrypto Ctr32BE.
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce12);
    j0[15] = 1;

    let keyed = KeyedAes256BlockCipher { engine, key: *key };
    let mut ctr = ctr::CtrCore::<KeyedAes256BlockCipher<'_>, ctr::flavors::Ctr32BE>::inner_iv_init(
        keyed,
        (&j0).into(),
    );
    let mut tag_mask = cipher::Block::<KeyedAes256BlockCipher<'_>>::default();
    ctr.write_keystream_block(&mut tag_mask);

    // 3. Compute full 16-byte NIST SP 800-38D tag via GHASH(H, AAD, ciphertext).
    ghash.update_padded(aad);
    ghash.update_padded(buffer);
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((buffer.len() as u64) * 8).to_be_bytes());
    ghash.update(&[len_block.into()]);
    let mut expected: [u8; 16] = ghash.finalize().into();
    for (a, b) in expected.iter_mut().zip(tag_mask.as_slice()) {
        *a ^= *b;
    }
    tag_mask.as_mut_slice().zeroize();

    // 4. Constant-time compare truncated 4-byte tag before decrypting.
    if !bool::from(expected[..4].ct_eq(tag4)) {
        return Err(CryptoError::AuthenticationFailed);
    }

    ctr.apply_keystream_partial(buffer.into());
    Ok(())
}

// ---------------------------------------------------------------------------
// Hardware-routed HMAC-SHA256 (RFC 2104) & HKDF-SHA256 (RFC 5869)
// ---------------------------------------------------------------------------

/// Maximum number of disjoint message slices accepted by [`hmac_sha256_parts`].
pub const MAX_HMAC_PARTS: usize = 7;

/// Computes RFC 2104 HMAC-SHA256 over up to [`MAX_HMAC_PARTS`] disjoint message slices
/// using any [`Sha256Engine`].
///
/// Panics if `parts.len() > MAX_HMAC_PARTS` (never silently truncates).
/// Zeroizes intermediate key pads before returning.
pub fn hmac_sha256_parts(
    engine: &dyn Sha256Engine,
    key: &[u8],
    parts: &[&[u8]],
) -> [u8; SHA256_DIGEST_LEN] {
    assert!(
        parts.len() <= MAX_HMAC_PARTS,
        "hmac_sha256_parts supports at most {} slices",
        MAX_HMAC_PARTS
    );
    let mut key_block = [0u8; SHA256_BLOCK_LEN];
    if key.len() > SHA256_BLOCK_LEN {
        let hashed = engine.sha256(key);
        key_block[..SHA256_DIGEST_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA256_BLOCK_LEN];
    let mut opad = [0x5Cu8; SHA256_BLOCK_LEN];
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    key_block.zeroize();

    let mut inner_parts: [&[u8]; MAX_HMAC_PARTS + 1] = [&[]; MAX_HMAC_PARTS + 1];
    inner_parts[0] = &ipad;
    let mut i = 0;
    while i < parts.len() {
        inner_parts[i + 1] = parts[i];
        i += 1;
    }
    let inner = engine.sha256_parts(&inner_parts[..parts.len() + 1]);
    ipad.zeroize();

    let out = engine.sha256_parts(&[&opad, &inner]);
    opad.zeroize();
    out
}

/// Computes RFC 5869 `HKDF-Extract(salt, ikm)` via `engine`.
pub fn hkdf_sha256_extract(
    engine: &dyn Sha256Engine,
    salt: Option<&[u8]>,
    ikm: &[u8],
) -> [u8; SHA256_DIGEST_LEN] {
    const ZERO_SALT: [u8; SHA256_DIGEST_LEN] = [0u8; SHA256_DIGEST_LEN];
    let effective_salt = match salt {
        Some(s) if !s.is_empty() => s,
        _ => &ZERO_SALT,
    };
    hmac_sha256_parts(engine, effective_salt, &[ikm])
}

/// Computes RFC 5869 `HKDF-Expand(prk, info, out.len())` via `engine`.
///
/// Fails closed with [`CryptoError::AuthenticationFailed`] if `out.len() > 255 * 32`.
pub fn hkdf_sha256_expand(
    engine: &dyn Sha256Engine,
    prk: &[u8; SHA256_DIGEST_LEN],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if out.len() > HKDF_SHA256_MAX_OUTPUT_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    if out.is_empty() {
        return Ok(());
    }
    let mut prev = [0u8; SHA256_DIGEST_LEN];
    let mut offset = 0usize;
    let mut counter: u8 = 1;
    while offset < out.len() {
        let prev_slice: &[u8] = if counter == 1 { &[] } else { &prev };
        let ctr_byte = [counter];
        prev = hmac_sha256_parts(engine, prk, &[prev_slice, info, &ctr_byte]);
        let take = (out.len() - offset).min(SHA256_DIGEST_LEN);
        out[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }
    prev.zeroize();
    Ok(())
}

/// One-shot RFC 5869 `HKDF-SHA256(salt, ikm, info)` routed through `engine`.
pub fn hkdf_sha256(
    engine: &dyn Sha256Engine,
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut prk = hkdf_sha256_extract(engine, salt, ikm);
    let res = hkdf_sha256_expand(engine, &prk, info, out);
    prk.zeroize();
    res
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 shared helpers (RFC 8439)
// ---------------------------------------------------------------------------

#[cfg(feature = "sw-chacha")]
pub(crate) fn chacha20_poly1305_encrypt_in_place_detached(
    key: &[u8; 32],
    nonce12: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; 16], CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let tag = cipher
        .encrypt_in_place_detached(ChaChaNonce::from_slice(nonce12), aad, buffer)
        .map_err(|_| CryptoError::Codec(meshanthrope_core::codec::CodecError::PayloadExceedsMtu))?;
    Ok(tag.into())
}

#[cfg(feature = "sw-chacha")]
pub(crate) fn chacha20_poly1305_decrypt_in_place_detached(
    key: &[u8; 32],
    nonce12: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_in_place_detached(ChaChaNonce::from_slice(nonce12), aad, buffer, tag.into())
        .map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(feature = "sw-chacha")]
pub(crate) fn chacha20_poly1305_decrypt_in_place_truncated_4b(
    key: &[u8; 32],
    nonce12: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag4: &[u8; 4],
) -> Result<(), CryptoError> {
    let mut otk = [0u8; 32];
    let mut chacha = ChaCha20::new(key.into(), nonce12.into());
    chacha.apply_keystream(&mut otk);

    let mut poly = Poly1305::new((&otk).into());
    otk.zeroize();
    poly.update_padded(aad);
    poly.update_padded(buffer);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(buffer.len() as u64).to_le_bytes());
    poly.update_padded(&lens);
    let expected: [u8; 16] = poly.finalize().into();

    if !bool::from(expected[..4].ct_eq(tag4)) {
        return Err(CryptoError::AuthenticationFailed);
    }

    chacha.seek(64u32);
    chacha.apply_keystream(buffer);
    Ok(())
}

// ---------------------------------------------------------------------------
// Active AEAD suite selector & generic AcceleratedCryptoProvider
// ---------------------------------------------------------------------------

/// Active AEAD algorithm used by [`AcceleratedCryptoProvider`]'s [`AeadCipher`] impl.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadSuite {
    /// RFC 8439 ChaCha20-Poly1305 (`CipherSuite::X25519ChaCha20Poly1305 = 0x01`,
    /// `CipherSuite::HybridX25519MlKem768 = 0x10`).
    #[cfg(feature = "sw-chacha")]
    ChaCha20Poly1305,
    /// NIST SP 800-38D AES-256-GCM (`CipherSuite::X25519Aes256Gcm = 0x02`),
    /// routed through the injected [`Aes256BlockEngine`].
    Aes256Gcm,
}

/// Lightweight [`AeadCipher`] adapter for `CipherSuite::X25519Aes256Gcm` (`0x02`)
/// backed by any [`Aes256BlockEngine`].
#[cfg(feature = "sw-aes256")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmCipher<A = SoftwareAes256Engine> {
    aes256: A,
}

/// Lightweight [`AeadCipher`] adapter for `CipherSuite::X25519Aes256Gcm` (`0x02`)
/// backed by any [`Aes256BlockEngine`].
#[cfg(not(feature = "sw-aes256"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmCipher<A> {
    aes256: A,
}

impl<A> Aes256GcmCipher<A> {
    /// Wraps an [`Aes256BlockEngine`] as an [`AeadCipher`].
    pub const fn new(aes256: A) -> Self {
        Self { aes256 }
    }

    /// Returns a reference to the underlying AES-256 block engine.
    pub const fn aes256_engine(&self) -> &A {
        &self.aes256
    }
}

impl<A: Aes256BlockEngine> AeadCipher for Aes256GcmCipher<A> {
    fn encrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError> {
        aes256_gcm_encrypt_in_place_detached(self.aes256.as_dyn(), key, nonce12, aad, buffer)
    }

    fn decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        aes256_gcm_decrypt_in_place_detached(self.aes256.as_dyn(), key, nonce12, aad, buffer, tag)
    }

    fn decrypt_in_place_truncated_4b(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag4: &[u8; 4],
    ) -> Result<(), CryptoError> {
        aes256_gcm_decrypt_in_place_truncated_4b(
            self.aes256.as_dyn(),
            key,
            nonce12,
            aad,
            buffer,
            tag4,
        )
    }
}

/// Generic `#![no_std]` cryptographic provider routing SHA-256, HKDF-SHA256, and
/// AES-256-GCM through caller-injected hardware (or software) primitive engines.
///
/// Implements [`CryptoHash`], [`CryptoVerifier`], and [`AeadCipher`].
#[cfg(all(feature = "sw-sha256", feature = "sw-aes256"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceleratedCryptoProvider<S = SoftwareSha256Engine, A = SoftwareAes256Engine> {
    sha256: S,
    aes256: A,
    suite: AeadSuite,
}

/// Generic `#![no_std]` cryptographic provider routing SHA-256, HKDF-SHA256, and
/// AES-256-GCM through caller-injected hardware (or software) primitive engines.
///
/// Implements [`CryptoHash`], [`CryptoVerifier`], and [`AeadCipher`].
#[cfg(not(all(feature = "sw-sha256", feature = "sw-aes256")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceleratedCryptoProvider<S, A> {
    sha256: S,
    aes256: A,
    suite: AeadSuite,
}

/// Alias for [`AcceleratedCryptoProvider`].
#[cfg(all(feature = "sw-sha256", feature = "sw-aes256"))]
pub type HardwareCryptoProvider<S = SoftwareSha256Engine, A = SoftwareAes256Engine> =
    AcceleratedCryptoProvider<S, A>;

/// Alias for [`AcceleratedCryptoProvider`].
#[cfg(not(all(feature = "sw-sha256", feature = "sw-aes256")))]
pub type HardwareCryptoProvider<S, A> = AcceleratedCryptoProvider<S, A>;

#[cfg(all(feature = "sw-sha256", feature = "sw-aes256"))]
impl Default for AcceleratedCryptoProvider<SoftwareSha256Engine, SoftwareAes256Engine> {
    fn default() -> Self {
        Self::software_aes256_gcm()
    }
}

#[cfg(all(feature = "sw-sha256", feature = "sw-aes256"))]
impl AcceleratedCryptoProvider<SoftwareSha256Engine, SoftwareAes256Engine> {
    /// Creates a software-backed provider configured for `AES-256-GCM` (`0x02`).
    pub const fn software_aes256_gcm() -> Self {
        Self::new_aes256_gcm(SoftwareSha256Engine, SoftwareAes256Engine)
    }

    /// Creates a software-backed provider configured for `ChaCha20-Poly1305` (`0x01` / `0x10`).
    #[cfg(feature = "sw-chacha")]
    pub const fn software_chacha20_poly1305() -> Self {
        Self::new_chacha20_poly1305(SoftwareSha256Engine, SoftwareAes256Engine)
    }
}

impl<S, A> AcceleratedCryptoProvider<S, A> {
    /// Creates a provider using the injected SHA-256 and AES-256 engines with `AES-256-GCM`
    /// as the default [`AeadCipher`] suite.
    pub const fn new(sha256: S, aes256: A) -> Self {
        Self::with_suite(sha256, aes256, AeadSuite::Aes256Gcm)
    }

    /// Creates a provider with an explicit active [`AeadSuite`].
    pub const fn with_suite(sha256: S, aes256: A, suite: AeadSuite) -> Self {
        Self {
            sha256,
            aes256,
            suite,
        }
    }

    /// Creates a provider configured for `CipherSuite::X25519Aes256Gcm` (`0x02`).
    pub const fn new_aes256_gcm(sha256: S, aes256: A) -> Self {
        Self::with_suite(sha256, aes256, AeadSuite::Aes256Gcm)
    }

    /// Creates a provider configured for `ChaCha20-Poly1305` (`0x01` / `0x10`).
    #[cfg(feature = "sw-chacha")]
    pub const fn new_chacha20_poly1305(sha256: S, aes256: A) -> Self {
        Self::with_suite(sha256, aes256, AeadSuite::ChaCha20Poly1305)
    }

    /// Returns a reference to the injected SHA-256 engine.
    pub const fn sha256_engine(&self) -> &S {
        &self.sha256
    }

    /// Returns a reference to the injected AES-256 block engine.
    pub const fn aes256_engine(&self) -> &A {
        &self.aes256
    }

    /// Returns the active [`AeadSuite`] used by the [`AeadCipher`] implementation.
    pub const fn aead_suite(&self) -> AeadSuite {
        self.suite
    }
}

impl<S: Sha256Engine, A> AcceleratedCryptoProvider<S, A> {
    /// Computes RFC 5869 `HKDF-Extract` using the injected SHA-256 engine.
    pub fn hkdf_sha256_extract(&self, salt: Option<&[u8]>, ikm: &[u8]) -> [u8; 32] {
        hkdf_sha256_extract(self.sha256.as_dyn(), salt, ikm)
    }

    /// Computes RFC 5869 `HKDF-Expand` using the injected SHA-256 engine.
    pub fn hkdf_sha256_expand(
        &self,
        prk: &[u8; 32],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        hkdf_sha256_expand(self.sha256.as_dyn(), prk, info, out)
    }

    /// Computes one-shot RFC 5869 `HKDF-SHA256` using the injected SHA-256 engine.
    pub fn hkdf_sha256(
        &self,
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        hkdf_sha256(self.sha256.as_dyn(), salt, ikm, info, out)
    }
}

impl<S, A: Aes256BlockEngine> AcceleratedCryptoProvider<S, A> {
    /// Encrypts in place using an explicit [`CipherSuite`], failing closed on legacy/unsupported suites.
    pub fn encrypt_for_suite(
        &self,
        suite: CipherSuite,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError> {
        match suite {
            #[cfg(feature = "sw-chacha")]
            CipherSuite::X25519ChaCha20Poly1305 | CipherSuite::HybridX25519MlKem768 => {
                chacha20_poly1305_encrypt_in_place_detached(key, nonce12, aad, buffer)
            }
            #[cfg(not(feature = "sw-chacha"))]
            CipherSuite::X25519ChaCha20Poly1305 | CipherSuite::HybridX25519MlKem768 => {
                let _ = (key, nonce12, aad, buffer);
                Err(CryptoError::UnsupportedSuite)
            }
            CipherSuite::X25519Aes256Gcm => aes256_gcm_encrypt_in_place_detached(
                self.aes256.as_dyn(),
                key,
                nonce12,
                aad,
                buffer,
            ),
            CipherSuite::LegacyPskAesCtrHmac => Err(CryptoError::UnsupportedSuite),
        }
    }

    /// Decrypts in place using an explicit [`CipherSuite`], failing closed on legacy/unsupported suites.
    pub fn decrypt_for_suite(
        &self,
        suite: CipherSuite,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        match suite {
            #[cfg(feature = "sw-chacha")]
            CipherSuite::X25519ChaCha20Poly1305 | CipherSuite::HybridX25519MlKem768 => {
                chacha20_poly1305_decrypt_in_place_detached(key, nonce12, aad, buffer, tag)
            }
            #[cfg(not(feature = "sw-chacha"))]
            CipherSuite::X25519ChaCha20Poly1305 | CipherSuite::HybridX25519MlKem768 => {
                let _ = (key, nonce12, aad, buffer, tag);
                Err(CryptoError::UnsupportedSuite)
            }
            CipherSuite::X25519Aes256Gcm => aes256_gcm_decrypt_in_place_detached(
                self.aes256.as_dyn(),
                key,
                nonce12,
                aad,
                buffer,
                tag,
            ),
            CipherSuite::LegacyPskAesCtrHmac => Err(CryptoError::UnsupportedSuite),
        }
    }

    /// Decrypts in place with a 4-byte truncated tag using an explicit [`CipherSuite`],
    /// failing closed on legacy/unsupported suites.
    pub fn decrypt_truncated_4b_for_suite(
        &self,
        suite: CipherSuite,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag4: &[u8; 4],
    ) -> Result<(), CryptoError> {
        match suite {
            #[cfg(feature = "sw-chacha")]
            CipherSuite::X25519ChaCha20Poly1305 | CipherSuite::HybridX25519MlKem768 => {
                chacha20_poly1305_decrypt_in_place_truncated_4b(key, nonce12, aad, buffer, tag4)
            }
            #[cfg(not(feature = "sw-chacha"))]
            CipherSuite::X25519ChaCha20Poly1305 | CipherSuite::HybridX25519MlKem768 => {
                let _ = (key, nonce12, aad, buffer, tag4);
                Err(CryptoError::UnsupportedSuite)
            }
            CipherSuite::X25519Aes256Gcm => aes256_gcm_decrypt_in_place_truncated_4b(
                self.aes256.as_dyn(),
                key,
                nonce12,
                aad,
                buffer,
                tag4,
            ),
            CipherSuite::LegacyPskAesCtrHmac => Err(CryptoError::UnsupportedSuite),
        }
    }
}

impl<S: Sha256Engine, A> CryptoHash for AcceleratedCryptoProvider<S, A> {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        self.sha256.sha256(data)
    }
}

impl<S, A> CryptoVerifier for AcceleratedCryptoProvider<S, A> {
    fn verify_ed25519(&self, pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        Ed25519Verifier.verify_ed25519(pubkey, message, signature)
    }
}

impl<S, A: Aes256BlockEngine> AeadCipher for AcceleratedCryptoProvider<S, A> {
    fn encrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError> {
        match self.suite {
            #[cfg(feature = "sw-chacha")]
            AeadSuite::ChaCha20Poly1305 => {
                chacha20_poly1305_encrypt_in_place_detached(key, nonce12, aad, buffer)
            }
            AeadSuite::Aes256Gcm => aes256_gcm_encrypt_in_place_detached(
                self.aes256.as_dyn(),
                key,
                nonce12,
                aad,
                buffer,
            ),
        }
    }

    fn decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        match self.suite {
            #[cfg(feature = "sw-chacha")]
            AeadSuite::ChaCha20Poly1305 => {
                chacha20_poly1305_decrypt_in_place_detached(key, nonce12, aad, buffer, tag)
            }
            AeadSuite::Aes256Gcm => aes256_gcm_decrypt_in_place_detached(
                self.aes256.as_dyn(),
                key,
                nonce12,
                aad,
                buffer,
                tag,
            ),
        }
    }

    fn decrypt_in_place_truncated_4b(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag4: &[u8; 4],
    ) -> Result<(), CryptoError> {
        match self.suite {
            #[cfg(feature = "sw-chacha")]
            AeadSuite::ChaCha20Poly1305 => {
                chacha20_poly1305_decrypt_in_place_truncated_4b(key, nonce12, aad, buffer, tag4)
            }
            AeadSuite::Aes256Gcm => aes256_gcm_decrypt_in_place_truncated_4b(
                self.aes256.as_dyn(),
                key,
                nonce12,
                aad,
                buffer,
                tag4,
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Hardware self-test KAT helpers (zero software-cipher dependency, `OD-193`)
// ---------------------------------------------------------------------------

/// Verifies at boot that a [`Sha256Engine`] passes FIPS 180-4 (`"abc"`) and
/// RFC 5869 Appendix A.1 HKDF-SHA256 known-answer vectors without compiling `sha2`.
pub fn verify_sha256_engine_kat(hw: &dyn Sha256Engine) -> bool {
    const EXPECTED_ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    if hw.sha256(b"abc") != EXPECTED_ABC {
        return false;
    }
    // RFC 5869 Appendix A.1 (Basic test case with SHA-256)
    const IKM: [u8; 22] = [0x0bu8; 22];
    const SALT: [u8; 13] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    const INFO: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    const EXPECTED_PRK: [u8; 32] = [
        0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba,
        0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2,
        0xb3, 0xe5,
    ];
    const EXPECTED_OKM: [u8; 42] = [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f,
        0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
    ];
    let prk = hkdf_sha256_extract(hw, Some(&SALT), &IKM);
    if prk != EXPECTED_PRK {
        return false;
    }
    let mut okm = [0u8; 42];
    hkdf_sha256_expand(hw, &prk, &INFO, &mut okm).is_ok() && okm == EXPECTED_OKM
}

/// Verifies at boot that an [`Aes128BlockEngine`] passes FIPS 197 Appendix B
/// without compiling the software `aes` crate.
pub fn verify_aes128_engine_kat(hw: &dyn Aes128BlockEngine) -> bool {
    const KEY: [u8; 16] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    const PT: [u8; 16] = [
        0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07,
        0x34,
    ];
    const EXPECTED_CT: [u8; 16] = [
        0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b,
        0x32,
    ];
    let mut block = PT;
    hw.encrypt_block(&KEY, &mut block);
    block == EXPECTED_CT
}

/// Verifies at boot that an [`Aes256BlockEngine`] passes NIST SP 800-38D AES-256-GCM
/// Test Case 16 (full 16 B tag + 4 B truncated tag) without compiling the software `aes` crate.
pub fn verify_aes256_engine_kat(hw: &dyn Aes256BlockEngine) -> bool {
    const KEY: [u8; 32] = [
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83,
        0x08, 0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30,
        0x83, 0x08,
    ];
    const NONCE: [u8; 12] = [
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
    ];
    const AAD: [u8; 20] = [
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe,
        0xef, 0xab, 0xad, 0xda, 0xd2,
    ];
    const PT: [u8; 60] = [
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26,
        0x9a, 0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31,
        0x8a, 0x72, 0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49,
        0xa6, 0xb5, 0x25, 0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39,
    ];
    const EXPECTED_CT: [u8; 60] = [
        0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42,
        0x7d, 0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9, 0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55,
        0xd1, 0xaa, 0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0, 0x8b, 0x10, 0x56,
        0x82, 0x88, 0x38, 0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a, 0xbc, 0xc9, 0xf6, 0x62,
    ];
    const EXPECTED_TAG: [u8; 16] = [
        0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68, 0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55,
        0x1b,
    ];

    let mut hw_buf = PT;
    let Ok(hw_tag) = aes256_gcm_encrypt_in_place_detached(hw, &KEY, &NONCE, &AAD, &mut hw_buf)
    else {
        return false;
    };
    if hw_buf != EXPECTED_CT || hw_tag != EXPECTED_TAG {
        return false;
    }
    if aes256_gcm_decrypt_in_place_detached(hw, &KEY, &NONCE, &AAD, &mut hw_buf, &hw_tag).is_err()
        || hw_buf != PT
    {
        return false;
    }
    let mut hw_trunc_buf = EXPECTED_CT;
    let tag4 = [hw_tag[0], hw_tag[1], hw_tag[2], hw_tag[3]];
    aes256_gcm_decrypt_in_place_truncated_4b(hw, &KEY, &NONCE, &AAD, &mut hw_trunc_buf, &tag4)
        .is_ok()
        && hw_trunc_buf == PT
}

/// Verifies at boot or in host/integration tests that a [`Sha256Engine`] matches
/// pure-Rust [`SoftwareSha256Engine`] bit-for-bit on FIPS 180-4 and HKDF-SHA256 vectors.
#[cfg(feature = "sw-sha256")]
pub fn verify_sha256_engine_matches_software(hw: &dyn Sha256Engine) -> bool {
    if !verify_sha256_engine_kat(hw) {
        return false;
    }
    let sw = SoftwareSha256Engine;
    if hw.sha256_parts(&[b"mesh", b"-hw-", b"parity"])
        != sw.sha256_parts(&[b"mesh", b"-hw-", b"parity"])
    {
        return false;
    }
    let mut hw_okm = [0u8; 32];
    let mut sw_okm = [0u8; 32];
    if hkdf_sha256(hw, Some(b"salt"), b"ikm-data", b"info-ctx", &mut hw_okm).is_err()
        || hkdf_sha256(&sw, Some(b"salt"), b"ikm-data", b"info-ctx", &mut sw_okm).is_err()
    {
        return false;
    }
    hw_okm == sw_okm
}

/// Verifies at boot or in host/integration tests that an [`Aes256BlockEngine`] matches
/// pure-Rust [`SoftwareAes256Engine`] bit-for-bit on NIST SP 800-38D AES-256-GCM (Test Case 16).
#[cfg(feature = "sw-aes256")]
pub fn verify_aes256_engine_matches_software(hw: &dyn Aes256BlockEngine) -> bool {
    if !verify_aes256_engine_kat(hw) {
        return false;
    }
    let sw = SoftwareAes256Engine;
    let key = [0x42u8; 32];
    let nonce = [0x24u8; 12];
    let aad = b"mesh-sw-parity";
    let mut hw_buf = *b"aes256-gcm-parity-check";
    let mut sw_buf = hw_buf;
    let Ok(hw_tag) = aes256_gcm_encrypt_in_place_detached(hw, &key, &nonce, aad, &mut hw_buf)
    else {
        return false;
    };
    let Ok(sw_tag) = aes256_gcm_encrypt_in_place_detached(&sw, &key, &nonce, aad, &mut sw_buf)
    else {
        return false;
    };
    hw_buf == sw_buf && hw_tag == sw_tag
}
