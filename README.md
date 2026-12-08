# Meshanthrope (`lora-mesh`)

**Meshanthrope** is a formally verified (Alloy 6.2.0 + Quint/ITF + Kani `#![no_std]` Rust), two-tier Anchor-Beaconed Set Reconciliation protocol and discrete-event RF simulator for ~200-node LoRa meshes, benchmarked head-to-head against Meshtastic Managed Flooding and MeshCore Source-Routing over real `mqtt.meshtastic.org` traces and hardened non-cheating RF physics.

> [!NOTE]
> Following [CONTRIBUTING.md](./CONTRIBUTING.md)'s **Three-Part Feature Rule (Spec/Proof-First)**, every protocol mechanism, power profile, and compliance rule is jointly maintained across (1) canonical GFM specifications in [`docs/`](./docs/README.md), (2) Alloy 6, Quint/ITF, and Kani formal models, and (3) a single-source-of-truth `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Rust kernel (`crates/meshanthrope-core`) shared identically by embedded targets and `crates/mesh-sim`.

---

## Architecture Overview

```mermaid
flowchart TB
    SPEC["1. Canonical Specs (docs/README.md · 01-13)<br/>Pure GFM · Vertical Diagrams · Three-Part Rule"] --> FORMAL
    FORMAL["2. Formal Models & Sync Gate<br/>Alloy 6.2.0 (14+4 UNSAT, 6+3 SAT)<br/>Quint (10 inv_* + 2 prop_* + 121-State ITF)<br/>Kani (19/19 Harnesses)"] --> CORE
    CORE["3a. Shared Core: crates/meshanthrope-core<br/>#![no_std] · #![forbid(unsafe_code)] · 0 Heap<br/>237 B MTU · MMR + Negentropy · Identity/ACL · SleepLock"] --> BRIDGE["Quint-to-Core/Sim Bridge<br/>(MeshNodeModel · 20/20 Actions · 0 Wildcards)"]
    CORE --> SIM["3b. Simulator: crates/mesh-sim<br/>Non-Cheating RF + Optuna Role Profiles<br/>(vs. Managed Flooding & MeshCore)"]
    CORE --> FW["3c. MCU & Concentrator Targets<br/>nRF52840 · ESP32-S3 · SX1262 · LR1121 · SX1302/03"]
```

### Key Architectural Capabilities

- **Two-Tier Anchor-Beaconed Reconciliation + 1-Hop `MicroAnchor` Proxy:** `6–12` always-on cell anchors emit staggered `16–32 B` (`24 B` baseline) passive beacons (`< 0.5%` total airtime at `SF7/250–500` or `SF8/250`); `~190` quiet leaves pull deltas via `31 B` `SYNC_CURSOR_REQ` (`MMR-Cursor`) and `<= 237 B` `NEG_SYNC_FRAME` (`0x61` `Negentropy-LoRa`) + chunked `DATA_BUNDLE`s. Permanently shadowed indoor leaves reconcile via non-beaconing, non-chaining, cryptographically opaque 1-hop `MicroAnchor` proxies.
- **Zero-Heap Shared Core (`crates/meshanthrope-core`, `meshanthrope_core`):** `#![no_std]`, `#![forbid(unsafe_code)]`, zero `alloc`/`std` dependencies, and compile-time `const` SRAM caps (`<= 16 KB` baseline leaf, `<= 28 KB` full leaf, `<= 36 KB` `nRF52840` anchor, `<= 72 KB` `ESP32-S3` anchor).
- **Separated User/Owner & Device Identities + Crypto Agility:** Strict separation of `DeviceId`/`DeviceCert` vs. `OwnerId`/`DeviceOwnerAcl` ($M\text{-of-}N$ shared control, `OwnerControlCmd`, anti-spoofing), `41 B` scoped AEAD (`25 B` cleartext AAD), `RebootNonceGuard`, `Hybrid-X25519-MLKEM768` (`0x10`), and fail-closed downgrade rejection.
- **Unkeyed Joining, Warm/Cold TTLs, Sleep-Locking & ULP Offload:** `90 B` `Ed25519`-signed `SignedDiscoveryAdvert`, `JoinAdmissionTable<64>` with adaptive PoW and `RepTier` eviction, `ColdState` vs. `WarmState` TTL expiration (`restore_after_wake`), `PowerState` hierarchy (`PowerDown..Active`) with leak-free `SleepLockTable` minimum-needed-now gating, deep-sleep amnesia modeling, ULP beacon pre-filtering, and 6 validated board profiles (`XIAO nRF52840`, `XIAO ESP32-S3`, `Heltec V3`, `RAK4631`, `LilyGO T-Beam`, `LilyGO T-Echo`).
- **Fail-Closed EU868 & US915 Compliance:** Integer/centibel `check_tx_legal` enforces `EU868` (`h1.3–h1.7`) duty-cycle/ERP/bandwidth limits and `US915` (`FCC 47 CFR §15.247`) `400 ms` FHSS dwell / `500 kHz` DTS rules with `0` compliance violations.

---

## Canonical Specifications (`docs/`)

Start at [`docs/README.md`](./docs/README.md) for the complete 13-part GitHub-Flavored Markdown specification suite (`docs/01-...md` through `docs/13-...md`), covering framing, reconciliation, P2P/ATAK/ferry flows, RF↔MQTT split-horizon, separated identity/crypto, joining & warm/cold TTLs, power/sleep-locks/boards/ULP, SRAM safety, non-cheating RF physics & EU868/US915 compliance, the 3-tool formal bridge, Optuna benchmarks, Extensions 1–2, `SX1302`/`SX1303` concentrator feasibility, and Meshtastic/MeshCore compatibility adapters.

---

## Workspace Layout

- `crates/meshanthrope-core/` — Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-alloc Rust kernel (`meshanthrope_core`): `codec`, `crypto`, `dtn`, `identity`, `mailbox`, `discovery`, `persistence`, `power`, `boards`, `ulp`, `reconcile`, `regulatory`, `toa`, `sram`, `conformance` (`MeshNodeModel`), `kani_proofs.rs` (19 harnesses), and `tests/quint_itf_conformance.rs`.
- `crates/mesh-sim/` — Discrete-event RF simulator (`radio.rs`, `protocols.rs`, `workload.rs`, `main.rs`, `server.rs`) executing `meshanthrope-core` directly over preamble-aware variable SIR capture, length-dependent BER/PER, crystal/temperature drift, continuous mobility, multi-hop inter-anchor Negentropy, chunked `DATA_BUNDLE`s, 1-hop `MicroAnchor` proxies, and `tests/quint_sim_conformance.rs`.
- `formal/alloy/` — Alloy 6.2.0 specs (`lora_topology_and_bridge.als`, `lora_regulatory_policy.als`).
- `formal/quint/` — Quint distributed temporal spec (`lora_reconcile.qnt`), strict zero-wildcard 121-state trace (`traces/lora_reconcile.itf.json`), and Python trace replay (`test_itf_replay.py`).
- `formal/verify_formal_sync.py` — Cross-tool formal sync gate enforcing Rust/Kani $\leftrightarrow$ Quint/ITF $\leftrightarrow$ Alloy 6.2.0 parity.
- `tools/optuna/` — Optuna role-profile hyperparameter tuner (`tune_meshanthrope.py`) and measured `best_profiles.json` (`AnchorAlwaysOn`, `MicroAnchor`, `LeafHandheldBattery`).
- `tools/mqtt-capture/` — `mqtt.meshtastic.org` (`msh/US/2/e/#`) `ServiceEnvelope` trace capture, multi-gateway deduplicator, and PII/GPS anonymizer exporting JSONL/Parquet workloads.

---

## Measured Verification & Head-to-Head Benchmark Summary

### Formal Verification & Conformance Status

| Verification Layer | Measured Result |
|---|---|
| **Workspace Tests (`cargo test --workspace`)** | **`30` `meshanthrope-core` unit tests + `mesh-sim` unit test + Quint ITF & adversarial regression suites** (`quint_itf_conformance.rs`, `quint_sim_conformance.rs`) |
| **Kani (`cargo kani -p meshanthrope-core`)** | **19/19 harnesses verified** (`0` failures, `0` `#[ignore]`) |
| **Alloy 6.2.0 (`verify_formal_sync.py`)** | `lora_topology_and_bridge.als`: **14 `check` UNSAT + 6 `run` SAT**; `lora_regulatory_policy.als`: **4 `check` UNSAT + 3 `run` SAT** |
| **Quint + Strict ITF Bridge (`lora_reconcile.qnt`)** | **10 `inv_*` invariants in `inv_all`** + **2 `temporal prop_*`**, **20 `ActionEvent` variants**, **8 modeled nodes** (`R1, R2, L1..L4, F1, M1`), **121-state** trace (`11` exact `vars`) replayed with zero wildcards across Python, `meshanthrope-core`, and `mesh-sim` |

### Head-to-Head Simulator Benchmarks (`300 s`, `200 nodes`, `--inject-spammer`, `AwsTerrariumAustin`)

Executed with Optuna-tuned `tools/optuna/best_profiles.json` over the hardened non-cheating RF channel (`radio.rs`):

| Scenario & Protocol | Chan Util | Overall PDR | Rooftop Recon (Min–Max) | Shadowed Indoor | TTC p50 / p95 | Client 95% (CU95) | Leaf `mAh/d` | Beacon % | LegalV |
|---|---|---|---|---|---|---|---|---|---|
| **US915 Synth (`short_fast`) — Flooding** | `2135.41%` | `92.6%` | `93.0% (90–94%)` | `86.6%` | `389 ms` / `189,840 ms` | `145.9 s` | `431.46` | — | `0` |
| **US915 Synth (`short_fast`) — MeshCore** | `114.28%` | `94.8%` | `94.1% (92–96%)` | `7.1%` | `255 ms` / `137,394 ms` | `151.9 s` | `147.21` | — | `0` |
| **US915 Synth (`short_fast`) — Meshanthrope** | **`99.50%`** | **`94.4%`** | **`95.7% (88–99%)`** | **`94.6%`** | `41,325 ms` / **`59,594 ms`** | **`2.8 s`** | **`9.14`** | **`0.435%`** | **`0`** |
| **US915 Real (`sample_us_200n.jsonl`, `short_fast`) — Flooding** | `826.89%` | `96.3%` | `96.3% (96–97%)` | `90.6%` | `290 ms` / `165,570 ms` | — | `257.20` | — | `0` |
| **US915 Real (`sample_us_200n.jsonl`, `short_fast`) — MeshCore** | `44.87%` | `98.8%` | `98.4% (98–99%)` | `5.6%` | `239 ms` / `513 ms` | — | `147.14` | — | `0` |
| **US915 Real (`sample_us_200n.jsonl`, `short_fast`) — Meshanthrope** | `83.32%` | **`97.2%`** | **`97.3% (97–98%)`** | **`97.2%`** | `43,056 ms` / `134,849 ms` | `90.8 s` | **`7.87`** | **`0.442%`** | **`0`** |
| **EU868 Synth (`short_fast`) — Flooding** | `933.90%` | `59.1%` | `57.8% (51–63%)` | `52.2%` | `114,747 ms` / `273,696 ms` | — | `268.46` | — | `0` |
| **EU868 Synth (`short_fast`) — MeshCore** | `85.42%` | `58.2%` | `57.3% (35–71%)` | `47.1%` | `129,120 ms` / `282,358 ms` | — | `147.21` | — | `0` |
| **EU868 Synth (`short_fast`) — Meshanthrope** | **`34.99%`** | **`74.4%`** | **`78.0% (62–88%)`** | **`67.9%`** | **`68,218 ms`** / **`221,839 ms`** | — | **`4.29`** | **`0.333%`** | **`0`** |
| **EU868 `eu_def_fast` (`SF7/125`) — Flooding** | `1558.86%` | `43.1%` | `38.1% (21–49%)` | `36.3%` | — | — | `350.15` | — | — |
| **EU868 `eu_def_fast` (`SF7/125`) — MeshCore** | `142.53%` | `43.3%` | `42.3% (24–57%)` | `31.9%` | — | — | `148.03` | — | — |
| **EU868 `eu_def_fast` (`SF7/125`) — Meshanthrope** | **`54.61%`** | **`45.2%`** | **`48.2% (28–58%)`** | **`37.8%`** | — | — | **`7.42`** | **`0.443%`** *(`< 0.5%`)* | **`0`** |

*(See [`docs/10-prior-art-simulation-and-optuna.md`](./docs/10-prior-art-simulation-and-optuna.md) for the full Optuna parameter table and physical channel breakdown.)*

---

## Verification & Benchmark Commands

```bash
# Rust formatting, strict lints, and workspace unit/integration/conformance tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast

# Pure #![no_std] embedded compile checks (baseline & all extensions)
cargo check -p meshanthrope-core --no-default-features
cargo check -p meshanthrope-core --features "ext1,ext2,ext3"

# Kani bounded model checking (19/19 harnesses)
cargo kani -p meshanthrope-core

# Quint typecheck, bounded verification, simulation, and strict ITF replay
npx --yes @informalsystems/quint typecheck formal/quint/lora_reconcile.qnt
npx --yes @informalsystems/quint verify --max-steps=12 --invariant=inv_all formal/quint/lora_reconcile.qnt
npx --yes @informalsystems/quint run --max-samples=2000 --max-steps=20 --invariant=inv_all formal/quint/lora_reconcile.qnt
python3 -m unittest formal/quint/test_itf_replay.py

# Cross-tool formal sync & live Alloy 6.2.0 SAT/UNSAT verification
python3 formal/verify_formal_sync.py

# Python lint & type checks
uvx ruff check tools/ formal/
uvx ty check tools/ formal/verify_formal_sync.py

# Head-to-head simulator benchmarks (US915 & EU868)
cargo run --release -p mesh-sim -- benchmark --region us915 --phy short_fast --duration-s 300 --inject-spammer --profile-json tools/optuna/best_profiles.json
cargo run --release -p mesh-sim -- benchmark --region eu868 --phy short_fast --duration-s 300 --inject-spammer --profile-json tools/optuna/best_profiles.json
```
