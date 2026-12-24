# `meshanthrope-crypto` Architecture & Ownership Registry

Pure `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]` cryptographic provider crate implementing [`meshanthrope-core`](../meshanthrope-core/ARCHITECTURE.md)'s `CryptoHash`, `CryptoVerifier`, and `AeadCipher` traits — including hardware-accelerator trait boundaries (`Sha256Engine`, `Aes256BlockEngine`, `Aes128BlockEngine`) for `ESP32-S3`/`C6` SHA/AES, `nRF52840` `ECB` AES-128, and `nRF54L15` CRACEN peripherals, `OD-193` compile-time `sw-*` feature gates (`sw-sha256`, `sw-aes256`, `sw-aes128`, `sw-chacha`, `pq-kem` — all enabled by default; omitted by hardware-only firmware), zero-software-dep NIST/FIPS KAT verifiers, `CipherSuite::X25519Aes256Gcm` (`0x02`) alongside `CipherSuite::X25519ChaCha20Poly1305` (`0x01`), and the `CipherSuite::HybridX25519MlKem768` (`0x10`) post-quantum epoch key-exchange handshake over established RustCrypto and dalek crates (`ed25519-dalek`, `x25519-dalek`, `ml-kem`, `chacha20poly1305`, `chacha20`, `poly1305`, `aes`, `aes-gcm`, `ghash`, `ctr`, `sha2`, `hkdf`, `subtle`, `zeroize`).

Follows the [repository architecture rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry) and `AGENTS.md` §5.6 (established cryptography only).

**Single source of truth** — Trait contracts (`CryptoHash`, `CryptoVerifier`, `AeadCipher`), `CipherSuite`, `SCOPED_AAD_LEN` (`25 B`), `KEM_INIT_BYTES` (`1,280 B`), and `KEM_RESP_BYTES` (`1,184 B`) are owned by [`meshanthrope-core::crypto`](../meshanthrope-core/src/crypto.rs) and [`meshanthrope-core::identity`](../meshanthrope-core/src/identity.rs). [`src/hw.rs`](src/hw.rs) owns the narrow hardware-accelerator traits (`Sha256Engine`, `Aes256BlockEngine`), software defaults, hardware-routed `AES-256-GCM` (`aes-gcm` + `ghash` + `ctr`), hardware-routed `HMAC-SHA256`/`HKDF-SHA256`, and `AcceleratedCryptoProvider<S, A>`. [`src/lib.rs`](src/lib.rs) owns the backward-compatible `RustCryptoProvider` / `Ed25519Verifier` facades and `Hybrid-X25519-MLKEM768` handshake (`"MSH-HYBRID-KEM768-V1"` transcript derivation).

## Ownership & Responsibility Registry

| Responsibility / Resource | Authoritative Module & Symbol | Owned State | Writers | Callers / Readers / External Effects |
| --- | --- | --- | --- | --- |
| Backward-compatible `#![no_std]` software `CryptoHash`, `CryptoVerifier`, & `AeadCipher` (`ChaCha20-Poly1305`) provider | [`src/lib.rs`](src/lib.rs) (`RustCryptoProvider`, `Ed25519Verifier`) | Stateless zero-sized provider structs | None (pure cryptographic operations over caller-owned buffers and keys) | `mesh-sim` (`AnchorBeaconedSimAgent`), `meshanthrope-core` integration tests (`seal_frame_header` / `open_frame_header`), host tools |
| Narrow MCU hardware-accelerator trait boundaries & feature-gated software defaults (`OD-193`) | [`src/hw.rs`](src/hw.rs) (`Sha256Engine`, `Aes256BlockEngine`, `Aes128BlockEngine`, `SoftwareSha256Engine` [`sw-sha256`], `SoftwareAes256Engine` [`sw-aes256`], `SoftwareAes128Engine` [`sw-aes128`]) | Software engines are zero-sized and excluded completely when `default-features = false` (note: `ed25519-dalek v3` retains `sha2 v0.11` internally for Ed25519 SHA-512, while `aes v0.8` and `sha2 v0.10` are completely omitted); MCU peripheral adapters encapsulate interior-mutability hardware handles | Board/family-level hardware driver impls | `AcceleratedCryptoProvider`, `Aes256GcmCipher`, `hkdf_sha256*`, `HybridKemInitiatorState::finish_with_sha256`, `hybrid_kem_respond_with_sha256`, companion BLE/Thread stacks (`Aes128BlockEngine`) |
| Generic hardware-routed provider & explicit suite dispatcher | [`src/hw.rs`](src/hw.rs) (`AcceleratedCryptoProvider`, `HardwareCryptoProvider`, `Aes256GcmCipher`, `AeadSuite`) | Holds caller-injected `(sha256: S, aes256: A, suite: AeadSuite)` | Constructed via `new` / `with_suite` / `new_aes256_gcm` / `new_chacha20_poly1305` (immutable after construction) | Board firmware, `CryptoHash`/`CryptoVerifier`/`AeadCipher` consumers, `encrypt_for_suite`/`decrypt_for_suite` callers |
| Hardware-routed `AES-256-GCM` (`0x02`) & `Baseline` 4-byte truncated tag authentication | [`src/hw.rs`](src/hw.rs) (`aes256_gcm_encrypt_in_place_detached`, `aes256_gcm_decrypt_in_place_detached`, `aes256_gcm_decrypt_in_place_truncated_4b`, `KeyedAes256BlockCipher`) | Ephemeral stack `KeyedAes256BlockCipher` (zeroized on drop), `GHash` accumulator, `Ctr32BE` counter state | Local stack only | Authenticates full `16 B` tags via `aes-gcm` or `4 B` truncated tags via `ghash` + `subtle::ConstantTimeEq` before decrypting via `ctr::CtrCore`; zeroizes key/mask material |
| Hardware-routed `HMAC-SHA256` / `HKDF-SHA256` & zero-SW-dep boot KAT helpers | [`src/hw.rs`](src/hw.rs) (`hmac_sha256_parts`, `hkdf_sha256_extract`, `hkdf_sha256_expand`, `hkdf_sha256`, `verify_sha256_engine_kat`, `verify_aes128_engine_kat`, `verify_aes256_engine_kat`, `verify_sha256_engine_matches_software`, `verify_aes256_engine_matches_software`) | Ephemeral stack `ipad`/`opad`/`prk` buffers (zeroized before return) | Local stack only | KEM transcript derivation, key derivation, and boot-time FIPS 180-4 / RFC 5869 / FIPS 197 / NIST SP 800-38D KAT verification without compiling `sha2` or `aes` |
| `Baseline` 4-byte truncated Poly1305 tag authentication & ChaCha20 keystream seek | [`src/hw.rs`](src/hw.rs) (`chacha20_poly1305_decrypt_in_place_truncated_4b`) | Ephemeral stack `otk: [u8; 32]` (zeroized after Poly1305 init) and `Poly1305` accumulator | Local stack only | Shared by `RustCryptoProvider` and `AcceleratedCryptoProvider` (`AeadSuite::ChaCha20Poly1305`); constant-time verifies 4 B RFC 8439 tag before seeking ChaCha20 to block counter `1` (`64 B`) |
| `Hybrid-X25519-MLKEM768` (`0x10`) initiator & responder handshake | [`src/lib.rs`](src/lib.rs) (`HybridKemInitiatorState`, `hybrid_kem_respond`, `hybrid_kem_respond_with_sha256`) | `HybridKemInitiatorState` owns ephemeral `X25519Secret`, `x25519_pub`, `DecapsulationKey<MlKem768Params>`, and `mlkem_ek_bytes` (`1,184 B`), consumed by value on `finish` / `finish_with_sha256` | `HybridKemInitiatorState::start` -> consumed once by `finish` / `finish_with_sha256`; `hybrid_kem_respond*` are stateless | Multi-chunk `MsgType::KemHandshake` (`0x0D`) epoch/DM key agreement (`1,280 B` `KEM_INIT` / `1,184 B` `KEM_RESP` -> `32 B` `scope_key`), routing transcript SHA-256 + HKDF through `&dyn Sha256Engine` |

## Architecture Diagram

```mermaid
flowchart LR
    CoreTraits["meshanthrope-core::{identity, crypto} Traits"]
    SwProvider["src/lib.rs :: RustCryptoProvider & Ed25519Verifier"]
    HwProvider["src/hw.rs :: AcceleratedCryptoProvider & Aes256GcmCipher"]
    HwTraits["src/hw.rs :: Sha256Engine & Aes256BlockEngine"]
    Kem["src/lib.rs :: HybridKemInitiatorState & hybrid_kem_respond*"]

    Dalek["ed25519-dalek + x25519-dalek (zeroize)"]
    MlKem["ml-kem (FIPS 203 ML-KEM-768)"]
    ChaCha["chacha20poly1305 + chacha20 + poly1305"]
    AesGcm["aes-gcm + ghash + ctr + aes (AES-256-GCM)"]
    Hash["sha2 (SHA-256) + HKDF-SHA256 over Sha256Engine"]
    McuHw["Board Drivers (nRF52840 CC310 / ESP32-S3 SHA & AES)"]

    SwProvider --> CoreTraits
    HwProvider --> CoreTraits
    Kem --> CoreTraits
    SwProvider --> Dalek
    SwProvider --> ChaCha
    SwProvider --> Hash
    HwProvider --> Dalek
    HwProvider --> ChaCha
    HwProvider --> AesGcm
    HwProvider --> HwTraits
    AesGcm --> HwTraits
    Hash --> HwTraits
    McuHw -.implements.-> HwTraits
    Kem --> Dalek
    Kem --> MlKem
    Kem --> HwTraits
```

## Stateful Flow Lifecycles

### `HybridKemInitiatorState` Linear Handshake (`src/lib.rs`)

| Phase | Operation | State & Security Guarantee |
| --- | --- | --- |
| Initiator Start | `HybridKemInitiatorState::start(rng, ed25519_sk)` | Samples fresh `X25519` + `ML-KEM-768` keypairs, signs `mlkem_ek (1,184 B) \|\| x25519_pk (32 B)` with `Ed25519`, emits `1,280 B` `KEM_INIT` |
| Responder Step | `hybrid_kem_respond` / `hybrid_kem_respond_with_sha256` | Verifies initiator `Ed25519` signature first (fail-closed `AuthenticationFailed` before decapsulation/DH), encapsulates `ML-KEM-768`, signs `init_x25519_pk \|\| mlkem_ct \|\| resp_x25519_pk`, derives `32 B` `scope_key` bound to `(scope_id, epoch, ek_hash, ct_hash)` via the injected `Sha256Engine` |
| Initiator Finish | `state.finish` / `state.finish_with_sha256` | Consumes `self` by value (preventing ephemeral secret reuse; `zeroize` enabled on dalek secrets and intermediate `ikm`), verifies responder `Ed25519` transcript signature, decapsulates `ML-KEM-768` + `X25519`, derives matching `32 B` `scope_key` |

### `AcceleratedCryptoProvider` Routing Lifecycle (`src/hw.rs`)

| Operation | Engine Invoked | Failure / Rollback Behavior |
| --- | --- | --- |
| `CryptoHash::sha256` / `hkdf_sha256*` / KEM transcript | Injected `S: Sha256Engine` (`sha256_parts`) | Pure computation; `hkdf_sha256_expand` rejects `out.len() > 255 * 32` with `CryptoError::AuthenticationFailed` before writing; intermediate `ipad`/`opad`/`prk` zeroized |
| `AeadCipher` (`AeadSuite::Aes256Gcm`) / `encrypt_for_suite(0x02)` | Injected `A: Aes256BlockEngine` via `KeyedAes256BlockCipher` -> `aes-gcm` / `ghash` + `ctr` | Constant-time tag verification before decryption (`decrypt_in_place_truncated_4b` leaves `buffer` untouched on mismatch); `KeyedAes256BlockCipher` zeroizes key copy on drop |
| `encrypt_for_suite` / `decrypt_for_suite` (`CipherSuite::LegacyPskAesCtrHmac = 0x03`) | None | Fail-closed `Err(CryptoError::UnsupportedSuite)` without invoking any cipher |

## Invariants & Verification Evidence

| Invariant | Enforcement Mechanism | Evidence | Gaps & Follow-Ups |
| --- | --- | --- | --- |
| `#![no_std]`, zero heap, `#![forbid(unsafe_code)]`, zero custom crypto math | Crate attributes & audited RustCrypto/dalek dependencies ([`Cargo.toml`](Cargo.toml)) | `cargo test -p meshanthrope-crypto` (RFC 8439 ChaCha20-Poly1305 KAT, NIST SP 800-38D AES-256-GCM Test Cases 13/14/16, RFC 5869 HKDF-SHA256 A.1–A.3, truncated 4 B tag tamper rejection, Ed25519 verify, full `Hybrid-X25519-MLKEM768` roundtrip in [`src/lib.rs`](src/lib.rs) and [`tests/hw_provider_routing.rs`](tests/hw_provider_routing.rs)) | None on primitives |
| Zero silent software fallback when hardware engines are injected | Generic `AcceleratedCryptoProvider<S, A>` + `&dyn Sha256Engine` / `&dyn Aes256BlockEngine` trait routing | Rodie `OD-193`-style counting-provider routing suite in [`tests/hw_provider_routing.rs`](tests/hw_provider_routing.rs) verifying call counts for `CryptoHash`, `MmrLog`, `NegentropyStore`, `HKDF-SHA256`, `HybridKem`, and `AES-256-GCM` across all 3 `HeaderProfile`s + parity self-test helpers | Concrete silicon drivers (`nRF52840` CC310, `ESP32-S3` `esp-hal` SHA/AES) live in future `devices/*` crates |
| Ephemeral initiator secrets cannot be reused across multiple `KEM_RESP` completions | Move semantics (`finish(self, ...)` / `finish_with_sha256(self, ...)` consumes `HybridKemInitiatorState`, non-`Clone`) | Rust type checker + handshake unit tests in [`src/lib.rs`](src/lib.rs) | **Stack footprint note:** `HybridKemInitiatorState::start` and `hybrid_kem_respond*` allocate `1.1–1.3 KiB` transcript arrays + `MlKem768` matrices on the call stack; audit with `tools/check_stack.py` before invoking on `nRF52840` tasks |
| End-to-end live over-the-air usage in `AnchorBeaconedAgent` | `RustCryptoProvider` and `AcceleratedCryptoProvider` both implement `CryptoHash + CryptoVerifier + AeadCipher` | `MmrLog` and `NegentropyStore` use real SHA-256 in `mesh-sim` | **Integration gap:** `AnchorBeaconedAgent` does not yet drive `MsgType::KemHandshake` over `SimEther` ([docs/Deicide.md](../../docs/Deicide.md) Items 3–4) |
