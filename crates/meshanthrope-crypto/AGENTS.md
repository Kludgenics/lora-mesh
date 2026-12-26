# `meshanthrope-crypto` architecture

Follow the [repository architecture and anti-apotheosis rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry). Read [ARCHITECTURE.md](ARCHITECTURE.md) before editing this crate. Do not implement custom cryptographic primitives; adapt audited RustCrypto/dalek crates behind `meshanthrope-core` traits (`#![no_std]`, zero heap, `#![forbid(unsafe_code)]`). Update [ARCHITECTURE.md](ARCHITECTURE.md) in the same change whenever provider traits, cipher suites, handshake formats, or dependencies change.
