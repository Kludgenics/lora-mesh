# LoRa Mesh Reconciliation (`lora-mesh`)

Standalone `#![no_std]` Rust + formally verified (Alloy 6 + Quint + Kani) 2-tier Anchor-Beaconed Set Reconciliation protocol for ~200-node LoRa meshes, paired with a discrete-event RF simulator and real Meshtastic MQTT trace replay benchmark.

## Authoritative Architecture & Research Spec (Obsidian)

All protocol design, byte budgets, formal proof outlines, RF physics/regulatory derivations (EU868 vs. US915), power budgets, MeshCore/Meshtastic prior art, and simulation methodology live in:

- `/home/matthias/SyncThing/SyncThinged/Personal/LoRa Mesh Reconciliation/00 - LoRa Anchor-Beaconed Mesh (MOC).md`

## Planned Workspace Layout

- `crates/mesh-core/` — Pure `#![no_std]`, `#![forbid(unsafe_code)]` Rust protocol kernel (237 B LoRa MTU codec, `MMR-Cursor` + `Negentropy-LoRa` hybrid reconciliation, `P0 > P1 > P2` DTN priority & airtime token bucket, repeater RAM ring buffer + `P0_PER_PUBKEY_QUOTA` / `RepTier` eviction, EU868/US915 `check_tx_legal` compliance gate, crypto-suite/key-scope guard) + **Kani** bounded proofs.
- `crates/mesh-sim/` — Discrete-event LoRa RF simulator (SX1262 CSS/FSK ToA, half-duplex deafness, ~6 dB co-SF capture, hidden-node collisions, asymmetric links, real MQTT trace replay comparing Managed Flooding vs. MeshCore Source-Routing vs. Anchor-Beaconed Reconciliation) sharing `mesh-core` directly.
- `formal/alloy/` — **Alloy 6** relational specs (topology, loop-freedom, RF↔MQTT split-horizon isolation, opaque-repeater cryptographic isolation, EU868/US915 channel/sub-band policy).
- `formal/quint/` — **Quint** distributed temporal specs (asymmetric-link convergence, no-storm proofs, unkeyed discovery-to-local-timeslot rendezvous + crystal-drift fallback, duty-cycle/dwell compliance) + ITF conformance traces.
- `formal/verify_formal_sync.py` — Cross-tool sync gate enforcing Rust/Kani ↔ Quint/ITF ↔ Alloy 6 parity.
- `tools/mqtt-capture/` — `mqtt.meshtastic.org` (`msh/US/2/e/#`) `ServiceEnvelope` trace logger, deduplicator, and anonymizer exporting JSONL/Parquet for `mesh-sim`.
