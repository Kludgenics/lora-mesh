//! Rodie `OD-193`-style counting-provider routing and Known-Answer Test (KAT) suite
//! for `meshanthrope-crypto` hardware-accelerated primitive providers.
//!
//! Verifies that:
//! 1. Every `CryptoHash::sha256`, `DeviceId::node_uid`, `MmrLog`, `NegentropyStore`,
//!    `HKDF-SHA256`, and `Hybrid-X25519-MLKEM768` transcript derivation routes through
//!    the injected `Sha256Engine` rather than silently falling back to software.
//! 2. Every `AES-256-GCM` (`CipherSuite::X25519Aes256Gcm = 0x02`) encryption and
//!    decryption across all three `HeaderProfile`s (`ScopedAead`, `FullAead`, and
//!    `Baseline` 4-byte truncated tag) routes every AES-256 block encryption through
//!    the injected `Aes256BlockEngine`.
//! 3. Outputs match NIST SP 800-38D (AES-256-GCM), RFC 5869 (HKDF-SHA256), RFC 8439
//!    (ChaCha20-Poly1305), `hkdf::Hkdf::<sha2::Sha256>`, and `RustCryptoProvider`
//!    bit-for-bit.

use core::cell::Cell;

use hkdf::Hkdf;
use meshanthrope_core::codec::{FrameHeader, HeaderProfile, MsgType, MAX_INNER_MTU};
use meshanthrope_core::crypto::{
    open_frame_header, seal_frame_header, AeadCipher, CipherSuite, CryptoError, RebootNonceGuard,
};
use meshanthrope_core::identity::{verify_sender_binding, CryptoHash, CryptoVerifier, DeviceId};
use meshanthrope_core::reconcile::{MmrLog, NegentropyStore, SyncItem};
use meshanthrope_crypto::{
    hybrid_kem_respond, hybrid_kem_respond_with_sha256, verify_aes128_engine_kat,
    verify_aes256_engine_kat, verify_aes256_engine_matches_software, verify_sha256_engine_kat,
    verify_sha256_engine_matches_software, AcceleratedCryptoProvider, AeadSuite, Aes128BlockEngine,
    Aes256BlockEngine, Aes256GcmCipher, Ed25519Verifier, HybridKemInitiatorState,
    RustCryptoProvider, Sha256Engine, SoftwareAes128Engine, SoftwareAes256Engine,
    SoftwareSha256Engine,
};
use rand_core::{CryptoRng, Error as RandError, RngCore};
use sha2::Sha256;

struct CountingSha256 {
    calls: Cell<usize>,
    bytes: Cell<usize>,
}

impl CountingSha256 {
    const fn new() -> Self {
        Self {
            calls: Cell::new(0),
            bytes: Cell::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.get()
    }

    fn bytes(&self) -> usize {
        self.bytes.get()
    }
}

impl Sha256Engine for CountingSha256 {
    fn sha256_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
        self.calls.set(self.calls.get() + 1);
        let n: usize = parts.iter().map(|p| p.len()).sum();
        self.bytes.set(self.bytes.get() + n);
        SoftwareSha256Engine.sha256_parts(parts)
    }
}

struct CountingAes256 {
    blocks: Cell<usize>,
}

impl CountingAes256 {
    const fn new() -> Self {
        Self {
            blocks: Cell::new(0),
        }
    }

    fn blocks(&self) -> usize {
        self.blocks.get()
    }
}

impl Aes256BlockEngine for CountingAes256 {
    fn encrypt_block(&self, key: &[u8; 32], block: &mut [u8; 16]) {
        self.blocks.set(self.blocks.get() + 1);
        SoftwareAes256Engine.encrypt_block(key, block);
    }
}

struct DetRng(u64);

impl RngCore for DetRng {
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

impl CryptoRng for DetRng {}

#[test]
fn sha256_routes_core_hash_mmr_negentropy_and_sender_binding_through_counting_engine() {
    let sha = CountingSha256::new();
    let aes = CountingAes256::new();
    let provider = AcceleratedCryptoProvider::new(&sha, &aes);

    assert_eq!(sha.calls(), 0);
    assert_eq!(aes.blocks(), 0);

    // 1. Direct CryptoHash::sha256 parity with RustCryptoProvider.
    let msg = b"meshanthrope-hw-sha256-routing";
    assert_eq!(provider.sha256(msg), RustCryptoProvider.sha256(msg));
    assert_eq!(sha.calls(), 1);
    assert_eq!(sha.bytes(), msg.len());

    // 2. DeviceId::node_uid + verify_sender_binding route through CountingSha256.
    let dev = DeviceId([0x42u8; 32]);
    let uid_hw = dev.node_uid(&provider);
    let uid_sw = dev.node_uid(&RustCryptoProvider);
    assert_eq!(uid_hw, uid_sw);
    assert_eq!(sha.calls(), 2);
    assert!(verify_sender_binding(uid_hw, &dev, true, &provider).is_ok());
    assert_eq!(sha.calls(), 3);

    // 3. MmrLog & NegentropyStore route every leaf/node/fingerprint hash through CountingSha256.
    let mut mmr_hw = MmrLog::<16>::new(7);
    let mut mmr_sw = MmrLog::<16>::new(7);
    let mut neg_hw = NegentropyStore::<16>::new();
    let mut neg_sw = NegentropyStore::<16>::new();

    for i in 0..4u8 {
        let leaf_hw = provider.sha256(&[i, 0xAA, 0xBB]);
        let leaf_sw = RustCryptoProvider.sha256(&[i, 0xAA, 0xBB]);
        assert_eq!(leaf_hw, leaf_sw);
        let mut id = [0u8; 16];
        id.copy_from_slice(&leaf_hw[..16]);
        let item = SyncItem {
            ts_delta_ms: 1_000 + u32::from(i),
            id,
        };
        mmr_hw.append(item, &provider);
        mmr_sw.append(item, &RustCryptoProvider);
        neg_hw.insert(item);
        neg_sw.insert(item);
    }
    assert_eq!(mmr_hw.state_fp, mmr_sw.state_fp);
    assert_eq!(
        neg_hw.fingerprint_range(0, u32::MAX, &provider),
        neg_sw.fingerprint_range(0, u32::MAX, &RustCryptoProvider)
    );
    assert!(
        sha.calls() > 10,
        "expected MMR + Negentropy to route >10 SHA-256 calls through CountingSha256 (got {})",
        sha.calls()
    );
    assert_eq!(aes.blocks(), 0);
}

#[test]
fn hkdf_sha256_matches_rfc5869_vectors_and_rustcrypto_hkdf_while_routing_through_counting_engine() {
    let sha = CountingSha256::new();
    let aes = CountingAes256::new();
    let provider = AcceleratedCryptoProvider::new(&sha, &aes);

    // RFC 5869 Appendix A.1 (Basic test case with SHA-256)
    let ikm = [0x0bu8; 22];
    let salt: [u8; 13] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let expected_prk: [u8; 32] = [
        0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba,
        0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2,
        0xb3, 0xe5,
    ];
    let expected_okm: [u8; 42] = [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f,
        0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
    ];

    let prk = provider.hkdf_sha256_extract(Some(&salt), &ikm);
    assert_eq!(prk, expected_prk);
    // HMAC-SHA256 with key <= 64B executes 2 SHA-256 compressions (inner + outer).
    assert_eq!(sha.calls(), 2);

    let mut okm = [0u8; 42];
    provider.hkdf_sha256_expand(&prk, &info, &mut okm).unwrap();
    assert_eq!(okm, expected_okm);
    // 42 B requires 2 HMAC-SHA256 blocks = 4 SHA-256 calls -> 6 total.
    assert_eq!(sha.calls(), 6);

    // RFC 5869 Appendix A.2 (Long salt > 64 B exercises key-hashing branch in HMAC).
    let long_salt = [0x60u8; 80];
    let long_ikm = [0x00u8; 80];
    let long_info = [0xb0u8; 80];
    let mut hw_a2 = [0u8; 82];
    provider
        .hkdf_sha256(Some(&long_salt), &long_ikm, &long_info, &mut hw_a2)
        .unwrap();
    let mut ref_a2 = [0u8; 82];
    Hkdf::<Sha256>::new(Some(&long_salt), &long_ikm)
        .expand(&long_info, &mut ref_a2)
        .unwrap();
    assert_eq!(hw_a2, ref_a2);

    // RFC 5869 Appendix A.3 (None salt and empty info).
    let mut hw_a3 = [0u8; 42];
    provider.hkdf_sha256(None, &ikm, &[], &mut hw_a3).unwrap();
    let mut ref_a3 = [0u8; 42];
    Hkdf::<Sha256>::new(None, &ikm)
        .expand(&[], &mut ref_a3)
        .unwrap();
    assert_eq!(hw_a3, ref_a3);
    assert_eq!(aes.blocks(), 0);
}

#[test]
fn hybrid_kem_handshake_routes_transcript_and_hkdf_through_counting_sha256() {
    let sha_resp = CountingSha256::new();
    let sha_init = CountingSha256::new();
    let mut rng_hw = DetRng(0xCAFE_BABE);
    let mut rng_sw = DetRng(0xCAFE_BABE);

    let alice_sk = [0x33u8; 32];
    let bob_sk = [0x44u8; 32];
    let (alice_pk, _) = Ed25519Verifier::sign(&alice_sk, b"alice");
    let (bob_pk, _) = Ed25519Verifier::sign(&bob_sk, b"bob");

    let (alice_hw, init_hw) = HybridKemInitiatorState::start(&mut rng_hw, &alice_sk);
    let (resp_hw, bob_key_hw) =
        hybrid_kem_respond_with_sha256(&mut rng_hw, &bob_sk, &alice_pk, 99, 7, &init_hw, &sha_resp)
            .unwrap();
    let alice_key_hw = alice_hw
        .finish_with_sha256(&bob_pk, 99, 7, &resp_hw, &sha_init)
        .unwrap();

    // Parity against default software path with identical deterministic RNG seed.
    let (alice_sw, init_sw) = HybridKemInitiatorState::start(&mut rng_sw, &alice_sk);
    let (resp_sw, bob_key_sw) =
        hybrid_kem_respond(&mut rng_sw, &bob_sk, &alice_pk, 99, 7, &init_sw).unwrap();
    let alice_key_sw = alice_sw.finish(&bob_pk, 99, 7, &resp_sw).unwrap();

    assert_eq!(alice_key_hw, bob_key_hw);
    assert_eq!(alice_key_hw, alice_key_sw);
    assert_eq!(bob_key_hw, bob_key_sw);

    // Each side executes: 1 transcript SHA-256 + 2 (HKDF-Extract) + 2 (HKDF-Expand) = 5 calls.
    assert_eq!(sha_resp.calls(), 5);
    assert_eq!(sha_init.calls(), 5);
}

#[test]
fn aes256_gcm_nist_sp800_38d_vectors_and_all_header_profiles_route_through_counting_aes() {
    let sha = CountingSha256::new();
    let aes = CountingAes256::new();
    let provider = AcceleratedCryptoProvider::new_aes256_gcm(&sha, &aes);

    // NIST SP 800-38D GCM Test Case 13 (256-bit zero key, zero IV, empty PT & AAD).
    let key13 = [0u8; 32];
    let nonce13 = [0u8; 12];
    let mut empty = [];
    let tag13 = provider
        .encrypt_in_place_detached(&key13, &nonce13, &[], &mut empty)
        .unwrap();
    assert_eq!(
        tag13,
        [
            0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
            0x73, 0x8b,
        ]
    );
    // H = E_K(0^128) + mask = E_K(J0) = 2 AES-256 block encryptions.
    assert_eq!(aes.blocks(), 2);
    assert!(provider
        .decrypt_in_place_detached(&key13, &nonce13, &[], &mut empty, &tag13)
        .is_ok());
    assert_eq!(aes.blocks(), 4);

    // NIST SP 800-38D GCM Test Case 14 (256-bit zero key, zero IV, 16-byte zero PT, empty AAD).
    let mut pt14 = [0u8; 16];
    let tag14 = provider
        .encrypt_in_place_detached(&key13, &nonce13, &[], &mut pt14)
        .unwrap();
    assert_eq!(
        pt14,
        [
            0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
            0x9d, 0x18,
        ]
    );
    assert_eq!(
        tag14,
        [
            0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a,
            0xb9, 0x19,
        ]
    );
    // H + J0 + 1 CTR block = 3 AES-256 block encryptions -> 7 total.
    assert_eq!(aes.blocks(), 7);

    // Exercise seal_frame_header + open_frame_header across all 3 HeaderProfiles via AES-256-GCM.
    let key = [0x5Au8; 32];
    let mut guard = RebootNonceGuard::new(2);
    for profile in [
        HeaderProfile::Baseline,
        HeaderProfile::FullAead,
        HeaderProfile::ScopedAead,
    ] {
        let before = aes.blocks();
        let hdr = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: 0x1020_3040,
            dst_node: 0x5060_7080,
            epoch: 3,
            flags_suite: CipherSuite::X25519Aes256Gcm as u8,
            scope_id: if profile == HeaderProfile::ScopedAead {
                Some(0xDEAD_BEEF)
            } else {
                None
            },
        };
        let payload = b"aes256-gcm-hardware-accelerated-frame";
        let nonce = guard.next_wire_nonce().unwrap();
        let mut wire = [0u8; MAX_INNER_MTU];
        let wlen =
            seal_frame_header(profile, &hdr, nonce, &key, payload, &mut wire, &provider).unwrap();
        let after_seal = aes.blocks();
        assert!(
            after_seal > before,
            "seal_frame_header({profile:?}) must route through CountingAes256"
        );

        // Tamper with ciphertext -> must fail authentication and not panic.
        let mut tampered = wire;
        tampered[wlen - 1] ^= 0x01;
        let mut pt = [0u8; MAX_INNER_MTU];
        assert_eq!(
            open_frame_header(profile, &key, &tampered[..wlen], &mut pt, &provider),
            Err(CryptoError::AuthenticationFailed)
        );

        let after_tamper = aes.blocks();
        assert!(after_tamper > after_seal);

        // Valid open roundtrip through standalone Aes256GcmCipher as well.
        let standalone = Aes256GcmCipher::new(&aes);
        let (dec_hdr, _dec_nonce, pt_len) =
            open_frame_header(profile, &key, &wire[..wlen], &mut pt, &standalone).unwrap();
        assert_eq!(dec_hdr.src_node, hdr.src_node);
        assert_eq!(dec_hdr.dst_node, hdr.dst_node);
        assert_eq!(&pt[..pt_len], payload);
        assert!(aes.blocks() > after_tamper);
    }
    assert_eq!(sha.calls(), 0);
}

#[test]
fn chacha20_parity_with_rustcrypto_provider_and_suite_dispatch_fail_closed() {
    let sha = CountingSha256::new();
    let aes = CountingAes256::new();
    let chacha_provider = AcceleratedCryptoProvider::new_chacha20_poly1305(&sha, &aes);
    assert_eq!(chacha_provider.aead_suite(), AeadSuite::ChaCha20Poly1305);

    let key = [0x77u8; 32];
    let nonce = [0x12u8; 12];
    let aad = b"meshanthrope-25b-aad-data";
    let mut buf_hw = *b"chacha20-poly1305-parity-check-payload";
    let mut buf_sw = buf_hw;

    let tag_hw = chacha_provider
        .encrypt_in_place_detached(&key, &nonce, aad, &mut buf_hw)
        .unwrap();
    let tag_sw = RustCryptoProvider
        .encrypt_in_place_detached(&key, &nonce, aad, &mut buf_sw)
        .unwrap();
    assert_eq!(buf_hw, buf_sw);
    assert_eq!(tag_hw, tag_sw);
    assert_eq!(aes.blocks(), 0, "ChaCha20-Poly1305 must not invoke AES-256");

    // 4-byte truncated tag roundtrip parity
    let tag4 = [tag_hw[0], tag_hw[1], tag_hw[2], tag_hw[3]];
    assert!(chacha_provider
        .decrypt_in_place_truncated_4b(&key, &nonce, aad, &mut buf_hw, &tag4)
        .is_ok());
    assert!(RustCryptoProvider
        .decrypt_in_place_truncated_4b(&key, &nonce, aad, &mut buf_sw, &tag4)
        .is_ok());
    assert_eq!(buf_hw, buf_sw);

    // Suite-aware dispatch routes 0x02 -> CountingAes256, 0x01/0x10 -> ChaCha20, 0x03 -> UnsupportedSuite.
    let mut msg = *b"suite-dispatch-test";
    let tag_gcm = chacha_provider
        .encrypt_for_suite(CipherSuite::X25519Aes256Gcm, &key, &nonce, aad, &mut msg)
        .unwrap();
    assert!(aes.blocks() > 0);
    assert!(chacha_provider
        .decrypt_for_suite(
            CipherSuite::X25519Aes256Gcm,
            &key,
            &nonce,
            aad,
            &mut msg,
            &tag_gcm
        )
        .is_ok());
    assert_eq!(&msg, b"suite-dispatch-test");

    assert_eq!(
        chacha_provider.encrypt_for_suite(
            CipherSuite::LegacyPskAesCtrHmac,
            &key,
            &nonce,
            aad,
            &mut msg
        ),
        Err(CryptoError::UnsupportedSuite)
    );
    assert_eq!(
        chacha_provider.decrypt_for_suite(
            CipherSuite::LegacyPskAesCtrHmac,
            &key,
            &nonce,
            aad,
            &mut msg,
            &tag_gcm
        ),
        Err(CryptoError::UnsupportedSuite)
    );
    assert_eq!(
        chacha_provider.decrypt_truncated_4b_for_suite(
            CipherSuite::LegacyPskAesCtrHmac,
            &key,
            &nonce,
            aad,
            &mut msg,
            &tag4
        ),
        Err(CryptoError::UnsupportedSuite)
    );

    // Ed25519 verifier parity
    let sk = [0x99u8; 32];
    let (pk, sig) = Ed25519Verifier::sign(&sk, b"verify-me");
    assert!(chacha_provider.verify_ed25519(&pk, b"verify-me", &sig));
    assert!(!chacha_provider.verify_ed25519(&pk, b"tampered", &sig));
}

#[test]
fn hardware_self_test_helpers_pass_valid_engines_and_reject_faulted_engines() {
    let sha = CountingSha256::new();
    let aes = CountingAes256::new();
    assert!(verify_sha256_engine_matches_software(&sha));
    assert!(sha.calls() > 0);
    assert!(verify_aes256_engine_matches_software(&aes));
    assert!(aes.blocks() > 0);

    struct FaultedSha256;
    impl Sha256Engine for FaultedSha256 {
        fn sha256_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
            let mut out = SoftwareSha256Engine.sha256_parts(parts);
            out[0] ^= 0xFF;
            out
        }
    }

    struct FaultedAes256;
    impl Aes256BlockEngine for FaultedAes256 {
        fn encrypt_block(&self, key: &[u8; 32], block: &mut [u8; 16]) {
            SoftwareAes256Engine.encrypt_block(key, block);
            block[15] ^= 0x01;
        }
    }

    assert!(!verify_sha256_engine_matches_software(&FaultedSha256));
    assert!(!verify_aes256_engine_matches_software(&FaultedAes256));

    // Zero-SW-dep KAT verifiers (safe in hardware-only builds without sw-* features).
    assert!(verify_sha256_engine_kat(&sha));
    assert!(!verify_sha256_engine_kat(&FaultedSha256));
    assert!(verify_aes256_engine_kat(&aes));
    assert!(!verify_aes256_engine_kat(&FaultedAes256));
    assert!(verify_aes128_engine_kat(&SoftwareAes128Engine));

    struct FaultedAes128;
    impl Aes128BlockEngine for FaultedAes128 {
        fn encrypt_block(&self, key: &[u8; 16], block: &mut [u8; 16]) {
            SoftwareAes128Engine.encrypt_block(key, block);
            block[0] ^= 0x80;
        }
    }
    assert!(!verify_aes128_engine_kat(&FaultedAes128));
}
