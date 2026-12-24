//! Silicon hardware-crypto facade trait (`OD-193`).
//!
//! Family crates (`devices/meshanthrope-nrf`, `devices/meshanthrope-esp32`) implement
//! [`BoardCrypto`] to bind silicon TRNG, SHA-256, AES-128 (`ECB`/BLE/Thread), and optional
//! AES-256 (`ESP32-S3`/`C6`, `nRF54L15`) engines at compile time while excluding `sw-*` crates.
//! Async completion fencing lives in `crate::claim_window`.

use meshanthrope_crypto::{
    verify_aes128_engine_kat, verify_aes256_engine_kat, verify_sha256_engine_kat,
    Aes128BlockEngine, Aes256BlockEngine, Sha256Engine,
};

/// Silicon crypto facade implemented by family crates (`OD-193`).
pub trait BoardCrypto {
    /// Fills `dest` with hardware TRNG entropy.
    fn fill_random(&mut self, dest: &mut [u8]);

    /// Returns the board's SHA-256 engine (hardware on ESP32-S3/C6/nRF54L15).
    fn sha256_engine(&self) -> &dyn Sha256Engine;

    /// Returns the board's AES-128 block engine (`ECB` on nRF52840, HW `AES` on ESP32/nRF54L15).
    fn aes128_engine(&self) -> &dyn Aes128BlockEngine;

    /// Returns the board's AES-256 block engine if present in silicon (`None` on nRF52840).
    fn aes256_engine(&self) -> Option<&dyn Aes256BlockEngine>;

    /// Executes zero-software-dep NIST/FIPS KAT checks on every exposed engine at boot.
    fn run_boot_kats(&self) -> bool {
        if !verify_sha256_engine_kat(self.sha256_engine()) {
            return false;
        }
        if !verify_aes128_engine_kat(self.aes128_engine()) {
            return false;
        }
        if let Some(aes256) = self.aes256_engine() {
            if !verify_aes256_engine_kat(aes256) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ValidSha256;
    impl Sha256Engine for ValidSha256 {
        fn sha256_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
            let mut buf = [0u8; 128];
            let mut len = 0usize;
            for part in parts {
                buf[len..len + part.len()].copy_from_slice(part);
                len += part.len();
            }
            let msg = &buf[..len];
            match msg {
                [0x61, 0x62, 0x63] => [
                    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
                    0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
                    0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
                ],
                [0x36, 0x37, 0x34, 0x35, 0x32, 0x33, 0x30, 0x31, 0x3e, 0x3f, 0x3c, 0x3d, 0x3a, ..]
                    if len == 86 =>
                {
                    [
                        0xf4, 0x2f, 0xe5, 0x4a, 0x0e, 0x06, 0x15, 0xbd, 0xca, 0x1d, 0x45, 0xf8,
                        0xa9, 0xa6, 0x63, 0xb1, 0x33, 0x7f, 0x4a, 0x70, 0x59, 0xf9, 0xed, 0x21,
                        0xd8, 0x76, 0xed, 0x21, 0x2a, 0x89, 0xa6, 0x3b,
                    ]
                }
                [0x5c, 0x5d, 0x5e, 0x5f, 0x58, 0x59, 0x5a, 0x5b, 0x54, 0x55, 0x56, 0x57, 0x50, ..]
                    if len == 96 =>
                {
                    [
                        0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d,
                        0xc4, 0x7b, 0xba, 0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31,
                        0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5,
                    ]
                }
                [0x31, 0x41, 0x3f, 0x00, ..] if len == 75 => [
                    0xe6, 0x95, 0x8a, 0x12, 0x96, 0x4c, 0xac, 0xde, 0x44, 0x8e, 0x18, 0x27, 0x9e,
                    0xad, 0xfc, 0xd9, 0x7b, 0x70, 0x2d, 0x71, 0x6a, 0x71, 0xee, 0xb5, 0x79, 0xaf,
                    0x74, 0xec, 0x84, 0xbc, 0x74, 0x1e,
                ],
                [0x5b, 0x2b, 0x55, 0x6a, ..] if len == 96 && msg[64] == 0xe6 => [
                    0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0,
                    0x36, 0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0,
                    0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
                ],
                [0x31, 0x41, 0x3f, 0x00, ..] if len == 107 => [
                    0x2d, 0xab, 0xe4, 0x6a, 0x9c, 0x54, 0x00, 0x09, 0x20, 0xd3, 0xef, 0x53, 0x9a,
                    0x22, 0xc3, 0x88, 0x30, 0x57, 0x12, 0xc4, 0x27, 0x07, 0x7e, 0x77, 0xa2, 0xe0,
                    0xe2, 0x8e, 0xcb, 0x38, 0x8b, 0x6f,
                ],
                [0x5b, 0x2b, 0x55, 0x6a, ..] if len == 96 && msg[64] == 0x2d => [
                    0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65, 0xb4, 0xb0, 0xa8,
                    0x5a, 0x99, 0x3b, 0x89, 0xb9, 0xb6, 0x56, 0x83, 0xd6, 0x0f, 0x01, 0x06, 0xd2,
                    0x8f, 0xff, 0x03, 0x9d, 0x0b, 0x6f,
                ],
                _ => [0u8; 32],
            }
        }
    }

    struct FaultedSha256;
    impl Sha256Engine for FaultedSha256 {
        fn sha256_parts(&self, _parts: &[&[u8]]) -> [u8; 32] {
            [0xAA; 32]
        }
    }

    struct ValidAes128;
    impl Aes128BlockEngine for ValidAes128 {
        fn encrypt_block(&self, _key: &[u8; 16], block: &mut [u8; 16]) {
            if *block
                == [
                    0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0,
                    0x37, 0x07, 0x34,
                ]
            {
                *block = [
                    0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19,
                    0x6a, 0x0b, 0x32,
                ];
            }
        }
    }

    struct FaultedAes128;
    impl Aes128BlockEngine for FaultedAes128 {
        fn encrypt_block(&self, _key: &[u8; 16], block: &mut [u8; 16]) {
            block[0] ^= 0xFF;
        }
    }

    struct ValidAes256;
    impl Aes256BlockEngine for ValidAes256 {
        fn encrypt_block(&self, _key: &[u8; 32], block: &mut [u8; 16]) {
            *block = match *block {
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] => [
                    0xac, 0xbe, 0xf2, 0x05, 0x79, 0xb4, 0xb8, 0xeb, 0xce, 0x88, 0x9b, 0xac, 0x87,
                    0x32, 0xda, 0xd7,
                ],
                [0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88, 0, 0, 0, 1] => {
                    [
                        0xfd, 0x2c, 0xaa, 0x16, 0xa5, 0x83, 0x2e, 0x76, 0xaa, 0x13, 0x2c, 0x14,
                        0x53, 0xee, 0xda, 0x7e,
                    ]
                }
                [0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88, 0, 0, 0, 2] => {
                    [
                        0x8b, 0x1c, 0xf3, 0xd5, 0x61, 0xd2, 0x7b, 0xe2, 0x51, 0x26, 0x3e, 0x66,
                        0x85, 0x71, 0x64, 0xe7,
                    ]
                }
                [0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88, 0, 0, 0, 3] => {
                    [
                        0xe2, 0x9d, 0x25, 0x8f, 0xaa, 0xd1, 0x37, 0x13, 0x5b, 0xd4, 0x92, 0x80,
                        0xaf, 0x64, 0x5b, 0xd8,
                    ]
                }
                [0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88, 0, 0, 0, 4] => {
                    [
                        0x90, 0x8c, 0x82, 0xdd, 0xcc, 0x65, 0xb2, 0x6e, 0x88, 0x7f, 0x85, 0x34,
                        0x1f, 0x24, 0x3d, 0x1d,
                    ]
                }
                [0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88, 0, 0, 0, 5] => {
                    [
                        0x74, 0x9c, 0xf3, 0x96, 0x39, 0xb7, 0x9c, 0x5d, 0x06, 0xaa, 0x8d, 0x5b,
                        0x93, 0x2f, 0xc7, 0xf8,
                    ]
                }
                other => other,
            };
        }
    }

    struct FaultedAes256;
    impl Aes256BlockEngine for FaultedAes256 {
        fn encrypt_block(&self, _key: &[u8; 32], block: &mut [u8; 16]) {
            block[15] ^= 0x01;
        }
    }

    struct MockBoardCrypto<'a> {
        sha: &'a dyn Sha256Engine,
        aes128: &'a dyn Aes128BlockEngine,
        aes256: Option<&'a dyn Aes256BlockEngine>,
    }

    impl BoardCrypto for MockBoardCrypto<'_> {
        fn fill_random(&mut self, dest: &mut [u8]) {
            dest.fill(0x5A);
        }
        fn sha256_engine(&self) -> &dyn Sha256Engine {
            self.sha
        }
        fn aes128_engine(&self) -> &dyn Aes128BlockEngine {
            self.aes128
        }
        fn aes256_engine(&self) -> Option<&dyn Aes256BlockEngine> {
            self.aes256
        }
    }

    #[test]
    fn board_crypto_run_boot_kats_accepts_valid_and_rejects_faulted_engines() {
        let sha_ok = ValidSha256;
        let aes128_ok = ValidAes128;
        let aes256_ok = ValidAes256;
        let sha_bad = FaultedSha256;
        let aes128_bad = FaultedAes128;
        let aes256_bad = FaultedAes256;

        // nRF52840-style (no HW AES-256).
        let nrf = MockBoardCrypto {
            sha: &sha_ok,
            aes128: &aes128_ok,
            aes256: None,
        };
        assert!(nrf.run_boot_kats());

        // ESP32 / nRF54-style (with HW AES-256).
        let esp = MockBoardCrypto {
            sha: &sha_ok,
            aes128: &aes128_ok,
            aes256: Some(&aes256_ok),
        };
        assert!(esp.run_boot_kats());

        // Faulted SHA-256, AES-128, or AES-256 must fail closed.
        assert!(!MockBoardCrypto {
            sha: &sha_bad,
            aes128: &aes128_ok,
            aes256: Some(&aes256_ok),
        }
        .run_boot_kats());
        assert!(!MockBoardCrypto {
            sha: &sha_ok,
            aes128: &aes128_bad,
            aes256: Some(&aes256_ok),
        }
        .run_boot_kats());
        assert!(!MockBoardCrypto {
            sha: &sha_ok,
            aes128: &aes128_ok,
            aes256: Some(&aes256_bad),
        }
        .run_boot_kats());
    }
}
