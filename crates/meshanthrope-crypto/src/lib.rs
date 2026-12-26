#![no_std]
#![forbid(unsafe_code)]

//! `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]` cryptographic provider for Meshanthrope:
//! - Real `Ed25519` (`ed25519-dalek`) implementing `meshanthrope_core::identity::CryptoVerifier`
//! - Real `SHA-256` (`sha2`) implementing `meshanthrope_core::identity::CryptoHash`
//! - Real RFC 8439 `ChaCha20-Poly1305` (`chacha20poly1305`, `chacha20`, `poly1305`) and
//!   NIST SP 800-38D `AES-256-GCM` (`aes-gcm`, `aes`, `ghash`, `ctr`) implementing
//!   `meshanthrope_core::crypto::AeadCipher`
//! - Hardware-accelerator trait boundaries ([`Sha256Engine`], [`Aes256BlockEngine`]) and
//!   [`AcceleratedCryptoProvider`] for `nRF52840` CC310 and `ESP32-S3` SHA/AES peripherals
//! - Real `X25519` (`x25519-dalek`) + FIPS 203 `ML-KEM-768` (`ml-kem`) + `HKDF-SHA256`
//!   producing exact `1,280 B` `KEM_INIT` and `1,184 B` `KEM_RESP` wire payloads.

pub mod hw;

#[cfg(feature = "sw-aes128")]
pub use hw::SoftwareAes128Engine;
pub use hw::{
    aes256_gcm_decrypt_in_place_detached, aes256_gcm_decrypt_in_place_truncated_4b,
    aes256_gcm_encrypt_in_place_detached, hkdf_sha256, hkdf_sha256_expand, hkdf_sha256_extract,
    hmac_sha256_parts, verify_aes128_engine_kat, verify_aes256_engine_kat,
    verify_sha256_engine_kat, AcceleratedCryptoProvider, AeadSuite, Aes128BlockEngine,
    Aes256BlockEngine, Aes256GcmCipher, HardwareCryptoProvider, Sha256Engine,
    HKDF_SHA256_MAX_OUTPUT_LEN, MAX_HMAC_PARTS,
};
#[cfg(feature = "sw-aes256")]
pub use hw::{verify_aes256_engine_matches_software, SoftwareAes256Engine, SoftwareAesEngine};
#[cfg(feature = "sw-sha256")]
pub use hw::{verify_sha256_engine_matches_software, SoftwareSha256Engine};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
#[cfg(all(feature = "sw-sha256", feature = "sw-chacha"))]
use meshanthrope_core::crypto::AeadCipher;
#[cfg(any(feature = "pq-kem", all(feature = "sw-sha256", feature = "sw-chacha")))]
use meshanthrope_core::crypto::CryptoError;
#[cfg(feature = "pq-kem")]
use meshanthrope_core::crypto::{KEM_INIT_BYTES, KEM_RESP_BYTES};
#[cfg(all(feature = "sw-sha256", feature = "sw-chacha"))]
use meshanthrope_core::identity::CryptoHash;
use meshanthrope_core::identity::CryptoVerifier;
#[cfg(feature = "pq-kem")]
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
#[cfg(feature = "pq-kem")]
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
#[cfg(feature = "pq-kem")]
use rand_core::CryptoRngCore;
#[cfg(all(feature = "sw-sha256", feature = "sw-chacha"))]
use sha2::{Digest, Sha256};
#[cfg(feature = "pq-kem")]
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
#[cfg(feature = "pq-kem")]
use zeroize::Zeroize;

/// Production `#![no_std]` RustCrypto provider (`Ed25519`, `SHA-256`, `ChaCha20-Poly1305`).
#[cfg(all(feature = "sw-sha256", feature = "sw-chacha"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RustCryptoProvider;

#[cfg(all(feature = "sw-sha256", feature = "sw-chacha"))]
impl CryptoVerifier for RustCryptoProvider {
    fn verify_ed25519(&self, pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        Ed25519Verifier.verify_ed25519(pubkey, message, signature)
    }
}

#[cfg(all(feature = "sw-sha256", feature = "sw-chacha"))]
impl CryptoHash for RustCryptoProvider {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}

#[cfg(all(feature = "sw-sha256", feature = "sw-chacha"))]
impl AeadCipher for RustCryptoProvider {
    fn encrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError> {
        hw::chacha20_poly1305_encrypt_in_place_detached(key, nonce12, aad, buffer)
    }

    fn decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        hw::chacha20_poly1305_decrypt_in_place_detached(key, nonce12, aad, buffer, tag)
    }

    fn decrypt_in_place_truncated_4b(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag4: &[u8; 4],
    ) -> Result<(), CryptoError> {
        hw::chacha20_poly1305_decrypt_in_place_truncated_4b(key, nonce12, aad, buffer, tag4)
    }
}

/// Production constant-time `Ed25519` verifier implementing `CryptoVerifier`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ed25519Verifier;

impl Ed25519Verifier {
    pub fn sign(signing_key_bytes: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
        let sk = SigningKey::from_bytes(signing_key_bytes);
        let sig: Signature = sk.sign(message);
        (sk.verifying_key().to_bytes(), sig.to_bytes())
    }
}

impl CryptoVerifier for Ed25519Verifier {
    fn verify_ed25519(&self, pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
            return false;
        };
        let sig = Signature::from_bytes(signature);
        vk.verify(message, &sig).is_ok()
    }
}

/// Initiator ephemeral state for a `Hybrid-X25519-MLKEM768` (`CipherSuite 0x10`) epoch handshake.
#[cfg(feature = "pq-kem")]
pub struct HybridKemInitiatorState {
    x25519_secret: X25519Secret,
    x25519_pub: [u8; 32],
    mlkem_dk: DecapsulationKey<MlKem768Params>,
    mlkem_ek_bytes: [u8; 1_184],
}

#[cfg(feature = "pq-kem")]
impl HybridKemInitiatorState {
    /// Generate fresh `X25519` + FIPS 203 `ML-KEM-768` keypairs and serialize the `1,280 B` `KEM_INIT` frame:
    /// `mlkem768_ek (1,184 B) || x25519_pk (32 B) || ed25519_sig (64 B)`.
    pub fn start(
        rng: &mut impl CryptoRngCore,
        ed25519_signing_key: &[u8; 32],
    ) -> (Self, [u8; KEM_INIT_BYTES]) {
        let mut x_seed = [0u8; 32];
        rng.fill_bytes(&mut x_seed);
        let x25519_secret = X25519Secret::from(x_seed);
        let x25519_pub = X25519Public::from(&x25519_secret).to_bytes();

        let (mlkem_dk, mlkem_ek) = MlKem768::generate(rng);
        let ek_enc: Encoded<EncapsulationKey<MlKem768Params>> = mlkem_ek.as_bytes();
        let mut mlkem_ek_bytes = [0u8; 1_184];
        mlkem_ek_bytes.copy_from_slice(ek_enc.as_slice());

        let mut init_buf = [0u8; KEM_INIT_BYTES];
        init_buf[0..1_184].copy_from_slice(&mlkem_ek_bytes);
        init_buf[1_184..1_216].copy_from_slice(&x25519_pub);
        let (_, sig) = Ed25519Verifier::sign(ed25519_signing_key, &init_buf[0..1_216]);
        init_buf[1_216..1_280].copy_from_slice(&sig);

        (
            Self {
                x25519_secret,
                x25519_pub,
                mlkem_dk,
                mlkem_ek_bytes,
            },
            init_buf,
        )
    }

    /// Decapsulate the responder's `1,184 B` `KEM_RESP` frame after verifying the peer's `Ed25519` signature,
    /// returning the derived 256-bit `scope_key`.
    #[cfg(feature = "sw-sha256")]
    pub fn finish(
        self,
        peer_ed25519_pk: &[u8; 32],
        scope_id: u32,
        epoch: u16,
        resp_buf: &[u8; KEM_RESP_BYTES],
    ) -> Result<[u8; 32], CryptoError> {
        self.finish_with_sha256(
            peer_ed25519_pk,
            scope_id,
            epoch,
            resp_buf,
            &SoftwareSha256Engine,
        )
    }

    /// Decapsulate the responder's `1,184 B` `KEM_RESP` frame, routing transcript SHA-256
    /// and `HKDF-SHA256` key derivation through the injected [`Sha256Engine`].
    pub fn finish_with_sha256(
        self,
        peer_ed25519_pk: &[u8; 32],
        scope_id: u32,
        epoch: u16,
        resp_buf: &[u8; KEM_RESP_BYTES],
        sha256: &dyn Sha256Engine,
    ) -> Result<[u8; 32], CryptoError> {
        let mut resp_sig = [0u8; 64];
        resp_sig.copy_from_slice(&resp_buf[1_120..1_184]);
        let mut signed_transcript = [0u8; 1_152];
        signed_transcript[0..32].copy_from_slice(&self.x25519_pub);
        signed_transcript[32..1_152].copy_from_slice(&resp_buf[0..1_120]);
        if !Ed25519Verifier.verify_ed25519(peer_ed25519_pk, &signed_transcript, &resp_sig) {
            return Err(CryptoError::AuthenticationFailed);
        }

        let ct_arr = ml_kem::Ciphertext::<MlKem768>::try_from(&resp_buf[0..1_088])
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let mlkem_ss = self
            .mlkem_dk
            .decapsulate(&ct_arr)
            .map_err(|_| CryptoError::AuthenticationFailed)?;

        let mut peer_x_pk = [0u8; 32];
        peer_x_pk.copy_from_slice(&resp_buf[1_088..1_120]);
        let x_ss = self
            .x25519_secret
            .diffie_hellman(&X25519Public::from(peer_x_pk));

        Ok(derive_hybrid_scope_key_with_sha256(
            sha256,
            mlkem_ss.as_slice(),
            x_ss.as_bytes(),
            scope_id,
            epoch,
            &self.mlkem_ek_bytes,
            &resp_buf[0..1_088],
        ))
    }
}

/// Responder step: verify `1,280 B` `KEM_INIT`, encapsulate against `ML-KEM-768` + `X25519`,
/// returning `(1,184 B KEM_RESP, derived 32 B scope_key)`.
#[cfg(all(feature = "pq-kem", feature = "sw-sha256"))]
pub fn hybrid_kem_respond(
    rng: &mut impl CryptoRngCore,
    responder_ed25519_sk: &[u8; 32],
    initiator_ed25519_pk: &[u8; 32],
    scope_id: u32,
    epoch: u16,
    init_buf: &[u8; KEM_INIT_BYTES],
) -> Result<([u8; KEM_RESP_BYTES], [u8; 32]), CryptoError> {
    hybrid_kem_respond_with_sha256(
        rng,
        responder_ed25519_sk,
        initiator_ed25519_pk,
        scope_id,
        epoch,
        init_buf,
        &SoftwareSha256Engine,
    )
}

/// Responder step routing transcript SHA-256 and `HKDF-SHA256` key derivation through
/// the injected [`Sha256Engine`].
#[cfg(feature = "pq-kem")]
pub fn hybrid_kem_respond_with_sha256(
    rng: &mut impl CryptoRngCore,
    responder_ed25519_sk: &[u8; 32],
    initiator_ed25519_pk: &[u8; 32],
    scope_id: u32,
    epoch: u16,
    init_buf: &[u8; KEM_INIT_BYTES],
    sha256: &dyn Sha256Engine,
) -> Result<([u8; KEM_RESP_BYTES], [u8; 32]), CryptoError> {
    let mut init_sig = [0u8; 64];
    init_sig.copy_from_slice(&init_buf[1_216..1_280]);
    if !Ed25519Verifier.verify_ed25519(initiator_ed25519_pk, &init_buf[0..1_216], &init_sig) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let mut ek_enc = Encoded::<EncapsulationKey<MlKem768Params>>::default();
    ek_enc.copy_from_slice(&init_buf[0..1_184]);
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_enc);
    let (ct, mlkem_ss) = ek
        .encapsulate(rng)
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut x_seed = [0u8; 32];
    rng.fill_bytes(&mut x_seed);
    let x_sk = X25519Secret::from(x_seed);
    let x_pk = X25519Public::from(&x_sk).to_bytes();

    let mut peer_x_pk = [0u8; 32];
    peer_x_pk.copy_from_slice(&init_buf[1_184..1_216]);
    let x_ss = x_sk.diffie_hellman(&X25519Public::from(peer_x_pk));

    let mut resp_buf = [0u8; KEM_RESP_BYTES];
    resp_buf[0..1_088].copy_from_slice(ct.as_slice());
    resp_buf[1_088..1_120].copy_from_slice(&x_pk);

    let mut signed_transcript = [0u8; 1_152];
    signed_transcript[0..32].copy_from_slice(&peer_x_pk);
    signed_transcript[32..1_152].copy_from_slice(&resp_buf[0..1_120]);
    let (_, sig) = Ed25519Verifier::sign(responder_ed25519_sk, &signed_transcript);
    resp_buf[1_120..1_184].copy_from_slice(&sig);

    let key = derive_hybrid_scope_key_with_sha256(
        sha256,
        mlkem_ss.as_slice(),
        x_ss.as_bytes(),
        scope_id,
        epoch,
        &init_buf[0..1_184],
        &resp_buf[0..1_088],
    );
    Ok((resp_buf, key))
}

#[cfg(feature = "pq-kem")]
fn derive_hybrid_scope_key_with_sha256(
    sha256: &dyn Sha256Engine,
    mlkem_ss: &[u8],
    x25519_ss: &[u8; 32],
    scope_id: u32,
    epoch: u16,
    ek_bytes: &[u8],
    ct_bytes: &[u8],
) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(mlkem_ss);
    ikm[32..64].copy_from_slice(x25519_ss);
    let mut info = [0u8; 6 + 32];
    info[0..4].copy_from_slice(&scope_id.to_le_bytes());
    info[4..6].copy_from_slice(&epoch.to_le_bytes());
    let tr = sha256.sha256_parts(&[ek_bytes, ct_bytes]);
    info[6..38].copy_from_slice(&tr);

    let mut out = [0u8; 32];
    let _ = hw::hkdf_sha256(sha256, Some(b"MSH-HYBRID-KEM768-V1"), &ikm, &info, &mut out);
    ikm.zeroize();
    out
}

#[cfg(all(test, feature = "sw-sha256", feature = "sw-chacha", feature = "pq-kem"))]
mod tests {
    use super::*;
    use meshanthrope_core::codec::{FrameHeader, HeaderProfile, MsgType, MAX_INNER_MTU};
    use meshanthrope_core::crypto::{
        open_frame_header, seal_frame_header, CipherSuite, KemHandshakeChunker, KemMessageKind,
        RebootNonceGuard, ReplayWindow,
    };
    use rand_core::{CryptoRng, Error as RandError, RngCore};

    struct TestRng(u64);
    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for TestRng {}

    #[test]
    fn ed25519_and_hybrid_mlkem768_end_to_end_scoped_aead() {
        let mut rng = TestRng(0xDEAD_BEEF);
        let alice_sk = [0x11u8; 32];
        let bob_sk = [0x22u8; 32];
        let (alice_pk, _) = Ed25519Verifier::sign(&alice_sk, b"init");
        let (bob_pk, _) = Ed25519Verifier::sign(&bob_sk, b"resp");

        // 1. Real Hybrid-X25519-MLKEM768 handshake -> 1,280 B KEM_INIT & 1,184 B KEM_RESP
        let (alice_state, init_buf) = HybridKemInitiatorState::start(&mut rng, &alice_sk);
        let (resp_buf, bob_key) =
            hybrid_kem_respond(&mut rng, &bob_sk, &alice_pk, 7, 1, &init_buf).unwrap();
        let alice_key = alice_state.finish(&bob_pk, 7, 1, &resp_buf).unwrap();
        assert_eq!(alice_key, bob_key);

        // Chunk KEM_INIT over <= 237 B frames via meshanthrope-core
        let chunker = KemHandshakeChunker::new(
            KemMessageKind::KemInit,
            HeaderProfile::FullAead,
            42,
            &init_buf,
        )
        .unwrap();
        assert_eq!(chunker.total_chunks(), 7);

        // 2. Real ChaCha20-Poly1305 AEAD encryption + ReplayWindow verification using derived PQ key
        let mut tx_guard = RebootNonceGuard::new(1);
        let mut rx_replay = ReplayWindow::new();
        let hdr = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: 1,
            src_node: 100,
            dst_node: 200,
            epoch: 1,
            flags_suite: CipherSuite::HybridX25519MlKem768 as u8,
            scope_id: Some(7),
        };
        let mut wire = [0u8; MAX_INNER_MTU];
        let nonce = tx_guard.next_wire_nonce().unwrap();
        let wlen = seal_frame_header(
            HeaderProfile::ScopedAead,
            &hdr,
            nonce,
            &alice_key,
            b"post-quantum-meshanthrope",
            &mut wire,
            &RustCryptoProvider,
        )
        .unwrap();

        let mut pt = [0u8; MAX_INNER_MTU];
        let (dec_hdr, dec_nonce, pt_len) = open_frame_header(
            HeaderProfile::ScopedAead,
            &bob_key,
            &wire[..wlen],
            &mut pt,
            &RustCryptoProvider,
        )
        .unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(&pt[..pt_len], b"post-quantum-meshanthrope");
        assert!(rx_replay
            .check_and_accept(HeaderProfile::ScopedAead, dec_nonce)
            .is_ok());
        assert_eq!(
            rx_replay.check_and_accept(HeaderProfile::ScopedAead, dec_nonce),
            Err(CryptoError::ReplayDetected)
        );
    }

    #[test]
    fn sha256_matches_nist_abc_via_rustcrypto() {
        let digest = RustCryptoProvider.sha256(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn rfc8439_chacha20_poly1305_vector_matches_rustcrypto() {
        // RFC 8439 §2.8.2 test vector
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let mut buf = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let tag = RustCryptoProvider
            .encrypt_in_place_detached(&key, &nonce, &aad, &mut buf)
            .unwrap();
        let expected_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];
        assert_eq!(tag, expected_tag);
        assert!(RustCryptoProvider
            .decrypt_in_place_detached(&key, &nonce, &aad, &mut buf, &tag)
            .is_ok());
        assert_eq!(
            &buf,
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        );
    }
}
