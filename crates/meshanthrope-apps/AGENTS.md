# `meshanthrope-apps` architecture

Follow the [repository architecture and anti-apotheosis rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry). Read [ARCHITECTURE.md](ARCHITECTURE.md) before editing this crate. Keep `meshanthrope-apps` strictly `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]`, and schema-separated from `meshanthrope-core`. Update [ARCHITECTURE.md](ARCHITECTURE.md) in the same change whenever modules, wire layouts, record kinds, or ACL/encryption invariants change.
