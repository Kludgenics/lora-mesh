# 07 — Zero Dynamic Allocation, Feature-Scoped SRAM Budgets, and Memory Safety

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Power, Sleep Locks, Amnesia, ULP, and Boards](./06-power-sleep-locks-amnesia-ulp-and-boards.md) · Next: [RF Physics & Regulations](./08-rf-physics-and-regulations.md) · Related: [Architecture & Reconciliation](./01-architecture-and-reconciliation.md)

---

## 1. What It Is

`crates/meshanthrope-core` (`meshanthrope_core`) is strictly `#![no_std]` and `#![forbid(unsafe_code)]` with **zero `alloc` and zero `std` dependencies** (even behind optional Cargo features). All protocol buffers, reconciliation windows, mailbox tables, ACLs, and sleep-lock tables are statically sized and verified at compile time against target MCU SRAM ceilings (`crates/meshanthrope-core/src/sram.rs`).

### 1.1 Feature Flags & Core Modules (`crates/meshanthrope-core/Cargo.toml`)

- **Always-on (`--no-default-features`):** `codec`, `crypto`, `dtn`, `mailbox`, `reconcile`, `regulatory`, `toa`, `identity`, `persistence`, `power`, `boards`, `ulp`, `sram`, `conformance` (`MeshNodeModel`).
- **Feature-gated extensions (`default = ["ext1", "ext2", "ext3"]`):**
  - `ext1`: `PhyLease`, FSK 50/300, 2.4 GHz `LR1121`, TPC lease state.
  - `ext2`: DESYNC TDMA state, crystal-drift guard tables, `90 B` `SignedDiscoveryAdvert`, `JoinReq`/`JoinAck`, PoW, `JoinAdmissionTable`.
  - `ext3`: `41 B` Scoped AEAD sealing/opening hooks, `Hybrid-X25519-MLKEM768` (`KemHandshakeChunker`) multi-frame state.

### 1.2 Compile-Time Feature-Scoped SRAM Budgets (`sram.rs`)

Separating Leaf footprints from Anchor footprints (which include `JoinAdmissionTable<P>`), `sram.rs` enforces compile-time `const _: () = assert!(...)` bounds using `core::mem::size_of`:

| Footprint Struct | Parameters (`W` items, `M` mailboxes, `P` pending) | Enabled Features | Hard Compile-Time Cap | Target MCU Total SRAM |
|---|---|---|---|---|
| **`LeafProtocolFootprint<256, 16>`** | `W = 256`, `M = 16` | `--no-default-features` | **`<= 16_384 B` (`16 KB`)** | `nRF52840` (`256 KB` — leaves `> 230 KB` for RTOS/BLE/DMA) |
| **`LeafProtocolFootprint<512, 32>`** | `W = 512`, `M = 32` | `ext1,ext2,ext3` | **`<= 28_672 B` (`28 KB`)** (core `MmrLog<512> + NegentropyStore<512> <= 24_576 B`) | `nRF52840` (`256 KB`) / `RAK4631` / `T-Echo` |
| **`AnchorProtocolFootprint<512, 64, 64>`** | `W = 512`, `M = 64`, `P = 64` | `ext1,ext2,ext3` | **`<= 36_864 B` (`36 KB`)** | `nRF52840` Solar Anchor (`256 KB`) |
| **`AnchorProtocolFootprint<1024, 128, 64>`** | `W = 1024`, `M = 128`, `P = 64` | `ext1,ext2,ext3` | **`<= 73_728 B` (`72 KB`)** | `ESP32-S3` Anchor (`512 KB`) / `Heltec V3` / `T-Beam` |

### 1.3 Panic-Freedom, Bounds Safety, and Arithmetic Overflow Rules

1. **Zero Heap / Zero Panics:** No `Vec`, `String`, `Box`, `.unwrap()`, `.expect()`, or unchecked slice indexing in `crates/meshanthrope-core/src/` (only test/Kani modules may assert). Every runtime parser/encoder returns typed `Result<_, Error>` on truncated inputs or MTU overflow.
2. **Checked & Saturating Arithmetic:** All ToA, duty-cycle, token-bucket, and drift math uses `checked_*` / `saturating_*` integer operations with zero `f32`/`f64` inside compliance or scheduling paths.
3. **Closed Arithmetic Bugs:**
   - `MmrLog::append`: Uses monotonic `u64` write counter (`total_appends % N`), eliminating `head_seq as usize - 1` underflow panic when `head_seq` wraps `u32::MAX -> 0`.
   - `AirtimeBucket::remaining_pct`: Clamped `<= 100` so `tokens_ms > capacity_ms` never truncates or wraps `u8`.
   - `NegentropyStore`: Enforces canonical `(ts_delta_ms, id)` ordering on timestamp ties so `encode_neg_mode1` never produces non-monotonic bounds.

---

## 2. How It Fits Together

```mermaid
flowchart TB
    CARGO["crates/meshanthrope-core<br/>#![no_std] · #![forbid(unsafe_code)] · 0 Heap"]
    CARGO --> BASE["--no-default-features<br/>Leaf <= 16 KB"]
    CARGO --> FULL["--features ext1,ext2,ext3<br/>Leaf <= 28 KB · nRF Anchor <= 36 KB · ESP32 Anchor <= 72 KB"]
    FULL --> CONST["sram.rs const_assert!()<br/>Compile-Time size_of Checks"]
    FULL --> KANI["kani_proofs.rs<br/>Bounded Symbolic Execution (0 Panics / 0 UB)"]
    CONST --> NRF["nRF52840 (256 KB) Targets<br/>XIAO nRF52840 / RAK4631 / T-Echo"]
    CONST --> ESP["ESP32-S3 (512 KB) Targets<br/>XIAO ESP32-S3 / Heltec V3 / T-Beam"]
```

---

## 3. Why It Is There & Why It Is Important

- **Eliminates Long-Uptime Heap Fragmentation & OOM Crashes:** Hilltop repeaters run unattended for months or years. Dynamic `malloc`/`Vec` allocations under varying burst sizes fragment small SRAM heaps and crash nodes when `ML-KEM-768` or `DATA_BUNDLE` bursts coincide.
- **Protects Multi-Tenant `nRF52840` Firmware:** `nRF52840` shares `256 KB` SRAM with BLE SoftDevice, RTOS task stacks, and SPI DMA buffers; keeping the full leaf protocol `<= 28 KB` guarantees predictable coexistence across every feature flag combination.

---

## 4. System Impact

- **Build-Time Guarantee:** Any PR that accidentally bloats `SyncItem`, `MailboxSlot`, `JoinAdmissionTable`, or `SleepLockTable` above its MCU cap fails `cargo check -p meshanthrope-core` immediately at compile time.
- **Runtime Reliability:** Zero panic paths in frame decoding, MMR wraparound, Negentropy splits, chunk reassembly, or regulatory checks across arbitrary untrusted RF inputs.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/07-sram-budgets-and-memory-safety.md` | Zero `alloc`, `LeafProtocolFootprint`, `AnchorProtocolFootprint`, panic/overflow rules |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | Bounded relational cardinalities (`ttl >= 0 and ttl <= 7`, bounded `DeviceOwnerAcl`) |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | Bounded capacities (`sleepLocks`, `knownItems`, `channelDwellMs`), `inv_regulatory_airtime_safe`, `inv_sleep_lock_min_needed_now` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_sram_budgets_and_ulp_wake_boundary`, `proof_mmr_wraparound_and_cursor_order_no_panic`, `proof_frame_codec_237b_roundtrip_no_panic`, `proof_databundle_chunk_reassembly_237b_bounds` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{lib,sram,reconcile,dtn}.rs` | `#![no_std]`, `#![forbid(unsafe_code)]`, `const _: () = assert!(...)` in `sram.rs`, `cargo check -p meshanthrope-core --no-default-features`, `cargo clippy --workspace --all-targets -- -D warnings` |
