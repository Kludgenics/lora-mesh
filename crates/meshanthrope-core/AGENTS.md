# `meshanthrope-core` architecture

Follow the [repository architecture and anti-apotheosis rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry). Read [ARCHITECTURE.md](ARCHITECTURE.md) before editing this crate. Keep `meshanthrope-core` `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]`, and integer-only on compliance/scheduling paths. Update [ARCHITECTURE.md](ARCHITECTURE.md) (and any paired crate `ARCHITECTURE.md`) in the same change whenever responsibilities, module boundaries, state transitions, wire layouts, SRAM budgets, or formal proofs change.
