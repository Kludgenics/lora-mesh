# 16 — UI as a Syncable Record, Bare-Metal Displays, & Pluggable Codec VM

> **Status:** Architectural Note / Design Spec (Obsidian-native GFM; layers cleanly above `crates/meshanthrope-core`)

## 1. Core Thesis: UI & Codecs as Syncable, Content-Addressed Records

Instead of hardcoding every display layout, external wire-protocol adapter (Meshtastic, MeshCore, ATAK-CoT), or sensor decoder into firmware releases, treat **UI templates and binary codec adapters as immutable, `OwnerId`-signed syncable records** identified by a content-addressed `state_id`:

$$\text{state\_id} = \text{trunc\_sha256}(\text{manifest} \parallel \text{bytecode\_or\_template}) \in \{0,1\}^{64}$$

Because these records are immutable and content-addressed, they distribute and synchronize over the **exact same `MmrLog` / `Negentropy-LoRa` / `DataBundle` DTN fabric** as normal mesh messages (gated by `ScopeTag` and `DeviceOwnerAcl`).

A **Canonical Persistent Store** (bounded ring/NVS on MCUs, SQLite/redb on gateways and Flutter clients) sits cleanly between the raw RF wire and all UI outputs:

```mermaid
flowchart TB
    WIRE["Raw Wire Frames (<= 237 B)<br/>Meshanthrope | Meshtastic | MeshCore | TAKPacketV2"]
    WIRE --> CORE["meshanthrope-core::NodeAgent<br/>#![no_std], #![forbid(unsafe_code)], check_tx_legal"]
    WIRE --> VM["Pluggable Adapter Sandbox<br/>• Tiny #![no_std] eBPF (nRF52840 / ESP32-S3)<br/>• wasmi WASM (ESP32-S3 / Gateway / Flutter)"]

    CORE -->|"NodeOutput::AppDeliver"| STORE["Canonical Persistent Store<br/>(Events, PLI, UI Templates, state_id Cache)"]
    VM -->|"emit_store_row / draw primitives"| STORE

    STORE --> OLED["Local OLED / E-Paper<br/>(embedded-graphics)"]
    STORE --> OD["OpenDisplay BLE E-Paper Tags<br/>(0 uA static hold, 1-2 s wake)"]
    STORE --> FLUTTER["Flutter UI (Mobile / Desktop / Web)<br/>& External ATAK Plugin"]
```

---

## 2. Hardware Concurrency: Bare-Metal Embassy vs. `std` Escape Hatch

Keeping `meshanthrope-core::agent::NodeAgent` `#![no_std]` and allocation-free is a **one-way ratchet** in our favor: `#![no_std]` runs everywhere (bare-metal, RTOS, Linux, WASM), whereas `std`-coupled logic cannot move back down to `nRF52840`.

### Single-Core `nRF52840` (`256 KB` SRAM, 1× Cortex-M4F)
- **Embassy `InterruptExecutor` (High Priority):** Services SX1262 `DIO1` interrupts, `NodeAgent::step`, and beacon-slot / `LinkAck` timers — preempting UI and BLE tasks so sub-ms RF windows never jitter.
- **Embassy Main Executor (Low Priority):** Drives `embedded-graphics` rendering, `trouble-host` BLE for OpenDisplay, GPS, and NVS persistence.
- **DMA Parallelism:** SPI transfers (SX1262 + local display) and BLE radio operations execute in hardware while the CPU rests in `WFE`.

### Dual-Core `ESP32-S3` (`512 KB` SRAM + PSRAM, 2× Xtensa LX7 + ULP RISC-V)
- **Core 0:** Dedicated strictly to SX1262 LoRa radio + `NodeAgent::step` + `check_tx_legal`.
- **Core 1:** OpenDisplay BLE pushes, local display composition, WiFi/MQTT backhaul, and `Hybrid-X25519-MLKEM768` / `Ed25519` crypto.
- **ULP RISC-V Coprocessor:** Runs `evaluate_ulp_beacon_check` while both LX7 cores stay in `DeepSleep`.
- **Lock-Free Isolation:** Cores communicate via bounded `embassy_sync::channel` queues carrying `NodeInput` / `NodeOutput` values — zero shared mutable radio state.

### OpenDisplay BLE E-Paper Fit
- **Zero-power hold:** Bistable e-paper draws `0 µA` between updates.
- **Event-driven wake:** Stay completely off BLE until `NodeOutput::AppDeliver` (or a periodic summary timer), wake `trouble-host` BLE for `~1–2 s`, push a compact 1-bit/2-bit RLE bitmap (`4.7 KB` for a `296×128` 1-bit frame), and return to sleep.
- **`std` / FreeRTOS Escape Hatch:** If a specific display-heavy ESP32-S3 node ever needs LVGL, TrueType fonts, or heavy WiFi + BLE concurrency, it can build on `esp-idf-svc` (`std` + FreeRTOS + PSRAM) while linking the **exact same `meshanthrope-core::NodeAgent`** unchanged.

---

## 3. Pluggable Adapter VM: Tiny `#![no_std]` eBPF vs. `wasmi` (WASM)

| Target Platform | SRAM Budget | Recommended Adapter VM | Best Suited Workload |
|---|---|---|---|
| **`nRF52840`** (`256 KB`) | `~1–2 KB` for VM (`512 B` stack + `88 B` regs + in-place `<= 237 B` slice) | **Tiny `#![no_std]` eBPF (`rbpf`-style interpreter, zero JIT/heap)** | Binary packet classifiers, QoS (`P0/P1/P2`), sensor decoders, OpenDisplay/OLED template helpers |
| **`ESP32-S3` / Linux / Flutter** | `>= 64 KB` per linear page (`wasmi` / `wasmtime`) | **`wasmi` (WASM)** + eBPF | Nested Meshtastic protobuf decoding, XML ATAK-CoT, MeshCore translation, rich UI view-models |

> [!NOTE]
> Static `#![no_std]` Rust in `crates/meshanthrope-core` continues to own core protocol framing (`BeaconFrame`, `SyncCursorReq`, `DataBundle`, `Negentropy`, compact `TAKPacketV2`) for zero VM overhead and full Kani proof coverage. Do **not** run `wasmi` on `nRF52840` (a single WASM 64 KB memory page consumes 25% of total chip SRAM).

---

## 4. 5-Layer Safety Sandwich for `#![no_std]` eBPF

With runtime region bounds and instruction fuel, a ~300 LOC `#![no_std]` eBPF interpreter achieves full MCU isolation without Linux's kernel verifier:

1. **Signed Admission (`OwnerId` / `DeviceOwnerAcl`):**
   - Only load bytecode signed by an authorized `OwnerId` (`Ed25519` over `(sha256, abi_version, helper_mask, max_fuel, min_epoch)`), reusing `crates/meshanthrope-core::identity.rs`. Reject unsigned, expired, or downgraded records before caching.
2. **Load-Time Sanity + Hard Fuel Cap:**
   - Enforce `len <= 4096 B`, `len % 8 == 0`, strict opcode whitelist (no indirect jumps), and in-bounds branch targets before execution, plus a per-call instruction step counter (`OutOfFuel` abort).
3. **Region-Tagged Virtual Memory (Zero `unsafe`):**
   - Never pass raw MCU pointers in eBPF registers. Map fixed virtual address windows checked via safe Rust slice indexing (`#![forbid(unsafe_code)]`):
     - `0x1000_0000` -> `&mut [u8; 512]` VM stack
     - `0x2000_0000` -> `&[u8]` read-only packet slice (`<= 237 B`)
     - `0x3000_0000` -> `&mut [u8]` output scratch buffer
4. **Capability-Scoped Host Helpers (Radio Isolation):**
   - Helpers (`draw_text`, `draw_icon`, `emit_store_row`, `read_varint`, `input_bits`, `copy_rle`) are gated by the signed `helper_mask`.
   - **Never** expose `RadioTx`, cryptographic keys, flash erase, or `check_tx_legal` bypasses — plugins only emit classifications, store records, or display buffers; `NodeAgent` retains sole authority over RF transmission.
5. **Fail-Closed Fallback + Kani Verification:**
   - Any `VmFault` (`OutOfFuel`, `OutOfBounds`, `DivByZero`, `BadOpcode`) aborts only that plugin call and falls back cleanly to built-in Rust handlers (zero panics/reboots).
   - Kani proves the interpreter itself panic-free, fuel-bounded, and memory-isolated across symbolic bytecode.

---

## 5. Ideas Adapted from SigComp UDVM (RFC 3320 / RFC 4077)

| RFC 3320 / 4077 Concept | Adaptation for Meshanthrope |
|---|---|
| **Content-addressed state (`state_id`) + compartment quota** | Cache UI templates / codec programs / dictionaries by 8 B `state_id` hash in NVS/flash under a strict per-compartment byte cap (`SMS`) with `RepTier`/LRU eviction. |
| **`cycles_per_bit` resource model** | Prevent tiny-packet CPU/battery DoS by bounding fuel proportionally: `fuel = min(max_fuel, input_bytes * cycles_per_byte)`. |
| **Single flat bounded scratch buffer** | Execute decompression/decoding inside one preallocated static slice (`[u8; 2048..4096]`), eliminating heap fragmentation. |
| **`INPUT-BITS` / `INPUT-HUFFMAN` / RLE primitives** | Expose compact bit-reader & RLE expansion host helpers so 2–4 KB eBPF plugins achieve high compression on `237 B` LoRa payloads (PLI telemetry, 1-bit OpenDisplay bitmaps) without burning VM cycles. |
| **Missing-state NACK (`STATE_NOT_FOUND`, RFC 4077)** | When a cold-booted or newly joined node lacks `state_id` / `dict_id`, reply with a compact `STATE_NOT_FOUND` pull request (or 1-RTT Filtered `Iblt20` fetch) while stashing the frame, and ship a compiled-in `.rodata` `dict_id = 0` baseline. |
| **Channel-Synced Custom DEFLATE Tables (`RecordKind::CompressionDict`)** | Replace heavy on-device `zstd` (`32+ KiB` RAM) with Rodie's `#![no_std]` `OD-103` DEFLATE inflater using swappable `160 B` packed 4-bit canonical Huffman tables (`1` LoRa record, `0 B` per-packet tree header) + zero-window-RAM `preset_dict: &[u8]` flash back-references (`ScopedAead`-encrypted per `scope_id`, `dict_id == 0` non-circularity + Kraft `validate_tree_lengths` gate, internal `APPROTECT` flash or encrypted-at-rest QSPI for private TAK channels). |

### SigComp Traps Explicitly Avoided
- **No unauthenticated in-band bytecode uploads:** Every cached bytecode/template requires `OwnerId` `Ed25519` authorization.
- **No custom ISA:** Use standard eBPF bytecode (compilable with standard Rust/C/LLVM toolchains) paired with SigComp's resource/state discipline rather than building a bespoke UDVM instruction set.

---

## 6. 1D Scalar Plots (B-Spline + NVFP4) vs. 2D Vector Maps & Polygons (MDL-DP + SPIHT)

Meshanthrope separates **1D scalar time-series charts** from **2D vector map tiles, trails, switchbacks, and ATAK polygons/routes** so each domain uses the right geometric prior:

1. **2D Vector Maps, Trails, Switchbacks & ATAK Polygons/Routes (`Packet 0x01 / 0x02 / 0x03`):**
   - Encoded on a `256×256` `Q8` integer grid via **Wiener-Fold / Brownian-Bridge Minimum Description Length (MDL) Dynamic Programming + Multi-Pass SPIHT Bitplane BFS**:
     - **Stage 1 (`Packet 0x02` Tier-0 Base Skeleton, `5..14 B` self-delimiting per feature):** Global Viterbi DP over 14 four-knot Catalan binary trees (`topo_id = 0..15`) using `1B` division-free `Q11 E3M4` smooth normal midpoints (`01`) and `2B` full-tile toroidal `Q1 E2M5` (`±126`-cell reach) smooth/sharp crease apexes (`10` / `11`).
     - **Stage 2 (`Packet 0x03` Tier-1 Multi-Pass SPIHT Detail Slices):** Exact 2D interval subtree-MDL DP serialized in decreasing significance bitplane passes (`Pass 0` $\lambda_0=32$ structural hairpins/loops $\to$ `Pass 1` $\lambda_1=4$ secondary bends $\to$ `Pass 2` $\lambda_2=0.5$ sub-cell $\to$ `Pass 3` $\lambda_3=0.06$ polish) with 3-line self-synchronizing FIFO pass reseed (zero pass-header bytes), **arbitrary-byte prefix truncation**, and **exact 1D Knapsack Water-Filling (`0x83`)** across features.
     - **Zero-Float `#![no_std]` MCU Reconstruction & Framebuffer-Free SPI Streaming:** $C^0$-partitioned chord-clamped centripetal Hermite splines (`384 B` `FeatureChain<64>`) flattened once into a band-bucketed `Q4` active segment list (`2–6 KB` SRAM) and streamed directly to TFT/OLED/OpenDisplay e-paper via `1..K`-line convex capsule-scanline spans (`DrawTarget::fill_solid`).
2. **1D Scalar Telemetry History Charts (B-Spline + NVFP4 `E2M1`):**
   - For **1D scalar history charts** (battery, RSSI/SNR, pressure, temperature), pairing a coarse **uniform cubic B-spline** (`~16–24 B`, 4–8 control points) with **NVFP4 (`E2M1` + 1B block scale, `9 B` per 16 samples = `0.56 B/sample`)** residuals packs **~350 1D plot samples** (e.g., 24 h @ 5 min) into a single `<= 237 B` LoRa frame via a 16-entry `const E2M1_X2: [i8; 16]` LUT + Q15 fixed-point evaluation (`P1` macro trend + `P2` residual spikes).

---

## 7. Field Use Cases: ATAK, PLT, Hiking, Automagic FSK50/250 File Sync, & PTT Voice

### ATAK & PLT (`TAKPacketV2`)
- **4 Traffic Classes mapped to DTN & `MmrLog`:**
  - `0x01 PLI` (**15 B**; `+8 B` optional proxy `subject_id` for drones/vehicles/K9s): `P2` with **latest-wins coalescing** (never floods stale GPS pings).
  - `0x02 ContactCard` (**~26 B**): callsign, team, role, `atak_uid_hash` synced once in `MmrLog` (vs. Meshtastic repeating it on every `60–90 B` PLI).
  - `0x03 GeoChat` & `0x04 Marker`/Deletes (`P1`): late-joining phones pull the full live map automatically via `SyncCursorReq` / `Negentropy-LoRa`.
  - `0x05 Emergency` (`P0`): bypasses `P2` suppression, immediate `LinkAck` + retries.
  - `0x06 GenericCoT` (`RecordKind::CompressionDict` custom DEFLATE `dict_id`) & `0x07 TrackDelta` / 2D Polygons & Vector Tiles (`Packet 0x02` `5..14 B` Catalan skeletons + `Packet 0x03` multi-pass SPIHT detail slices, or `3–7 B` Snap-to-Feature `[tile_id, feat_id, s_start, s_end]` references over sideloaded `"MHMP"` tiles).
- **Thin Android ATAK Plugin:** Translates XML ↔ `TAKPacketV2` on the phone (so `nRF52840` never parses XML); optional TAK Server border gateway enforces `ScopeTag` split-horizon.

### Hiking & Backcountry UX
- **Offline Phone GIS (0 LoRa airtime):** Local `.mbtiles` topo/sat, `.gpx`/`.kml`/OSM trails, springs, campsites, and `DTED`/`SRTM` elevation + **offline RF viewshed** (showing which ridge has anchor line-of-sight).
- **Cross-App Interop:** Casual hikers on the Flutter UI or an OpenDisplay e-ink pack-strap badge share the exact same `TAKPacketV2`, `ContactCard`, and B-spline/NVFP4 trail records with ATAK users.

### Automagic `FSK50` / `GFSK250` Off-Channel Proximity Sync (`1–50 KB`)
- Negotiated via `41 B` `PHY_LEASE_REQ/ACK` onto a temporary side-channel (**0 ms interference** to the main LoRa cell) when `measured_rx_snr >= +6..+8 dB` (`FSK50`, `-109 dBm`, `300 m–1.5 km` forest / `2–8 km` hilltop / `10–30+ km` ridge LOS) or `>= +14 dB` (`GFSK250`, `5–50 KB` in `0.25–2.3 s`).
- Enables resumable `state_id`-hashed sync of GPX/marker packs, `320×240` AVIF/WebP scout photos (`8–15 KB`), ATAK Data Packages, eBPF UI descriptors, and OpenDisplay packs.

### PTT Voice (Async + Real-Time)
- **Async `MmrLog` Voice Notes (all regions, zero missed calls):** `Codec2 700C` (`440 B` / 5 s, ~0.55 s `ShortFast`), `Codec2 1200` (`750 B` / 5 s), `Opus 6 kbps` (`3.75 KB` / 5 s, ~0.8 s `FSK50`).
- **Live Off-Channel `FSK50` PTT:** `Codec2 3200` or `Opus 8–12 kbps` (`15–40 ms` ToA frames, standalone `ESP32-S3` I2S or BLE phone-tethered) with simultaneous `MmrLog` archival so sleeping/out-of-range squadmates catch up over `ShortFast` LoRa.

---

## 8. Unified Ring-Buffer Sync (`RingLog`), Spatial Tile Rings, Failure Modes, & Dynamic Negotiated Detail (LOD)

### Where It Fits: Two Ring Flavors + Spatial Tiles
Every application state on Meshanthrope collapses onto two flavors of a bounded ring buffer with a monotonic `head_seq`, driven by `MmrLog` + `SyncCursorReq` + `PostBeaconBroadcast`:
- **Append-Only Ring (`head_seq`, FIFO tail eviction):** Chat (`room_id`), async Voice clips (`talkgroup_id`), Alerts/Weather/SOS, B-spline+NVFP4 Telemetry Plot blocks, PLT `TrackDelta` segments, and Admin/`OwnerControlCmd`/`ConfigEpochFsm` logs.
- **Latest-Wins Keyed Ring (in-place key compaction, bumps `head_seq`):** Live `15 B` `PLI` (`DeviceId`), `ContactCard` roster (`DeviceId`), ATAK Map Markers/Tombstones (`marker_uid`), and Syncable UI/eBPF/OpenDisplay records (`state_id`).
- **Spatial Tile Rings (`tile_id = geohash-5` or `H3 res 6–7`, ~5–10 km):** Hilltop anchors advertise `(tile_id, head_seq, state_fp)` only for the `1–4` tiles in their RF footprint (plus an optional `geohash-4` ~50 km regional alert tile). Leaves derive active tiles from GPS for zero-config roaming and LRU cache eviction, mapping straight onto `ScopeTag` (`LocalOnly` / `CellCluster` / `GlobalBackhaul`).

### Where It Works Well
- Strictly $O(1)$ bounded SRAM/flash footprint on `nRF52840`.
- One formally verified sync engine across chat, voice, PLI, maps, plots, and UI descriptors.
- Automatic dead-zone/sleep catch-up (`(last_seq..=head_seq]`), zero stale-PLI storms, and natural spatial locality without global flooding.

### Honest Failure Modes & Mitigations
1. **Cross-Tile Spanning Features** (30 km rivers, fire perimeters, long trails): Store in the parent `geohash-4` regional tile or reference a shared content-addressed `state_id` from intersected tiles (no polygon clipping on `nRF52840` or hilltop LoRa TX).
2. **Tombstone Eviction ("Zombie Resurrection"):** If a marker `DELETE` evicts from the ring before an offline leaf syncs, the leaf may retain/re-present a deleted pin unless tombstones carry monotonic timestamps and outlive the offline catch-up TTL.
3. **Multi-Anchor Partition Merges:** `head_seq` is strictly local per `(anchor_id, ring_id)`; cross-anchor merges MUST go through `Negentropy-LoRa` `(ts, id)` set reconciliation, never raw sequence merging.
4. **Hotspot Density Overflow:** A dense urban/festival `geohash-5` tile can overflow a fixed ring cap -> mitigate with dynamic sub-tile splitting (`geohash-5 -> geohash-6`) or LOD shedding.
5. **Not for Interactive RPC or Multi-MB Blobs:** Use `DirectP2p` for interactive ACKs and WiFi/side-load for `>100 KB` `.mbtiles`/video.

### Dynamic Negotiated Detail (LOD Tiers)
Leaves advertise a 1-byte `lod_tier` / `detail_mask` in `SyncCursorReq` or `PHY_LEASE_REQ` matched to link SNR, region duty cycle, and hardware capability:
- **`L0` (Congested EU868 / Marginal SNR / OpenDisplay E-Ink):** `P0` alerts, `15 B` PLI, `Packet 0x02` (`5..14 B` Catalan map skeletons) + SPIHT `Pass 0` ($\lambda_0 = 32$ switchback hairpins/loops), `24 B` 1D telemetry macro curves, `Codec2 700C`, coarse camp/hazard pins.
- **`L1` (Standard US915 `ShortFast`):** + `Packet 0x01` labels, SPIHT `Pass 1` ($\lambda_1 = 4$ secondary bends via `0x83` 1D Knapsack Water-Filling), GeoChat, full ATAK markers, `P1` updates, `Codec2 1200`.
- **`L2` (Proximity `FSK50`/`GFSK250` lease, `SNR >= +8 dB`):** + SPIHT `Pass 2` & `Pass 3` ($\lambda = 0.5, 0.06$ sub-cell curve polish), 1D NVFP4 residual blocks, `TrackDelta` PLT histories, scout photos, ATAK Data Packages, rich eBPF UI packs.

### Practical Architecture Split: 90% Static v1 Win + Border Gateway Rules + Client Extensible UI

#### 1. v1 LoRa Core (90% Win, Multicast-First, No VM on Hilltop TX)
- **Static `(tile_id, kind_mask, lod_tier)` (~20 LOC `#![no_std]` Rust):** Achieves ~90% of airtime savings cleanly without putting a VM on the hilltop anchor TX path.
- **No per-leaf eBPF filter push-down on hilltop LoRa TX:** Preserves cell-wide `PostBeaconBroadcast` multicast snooping across 50+ leaves instead of fragmenting cells back into N-way unicast polling.
- **Static B-spline + NVFP4 (`E2M1`) codec:** Zero-float Q15 + 16-entry LUT in core Rust.

#### 2. Border Gateway eBPF Rules (TAK Server / MQTT / External -> LoRa)
Runs on Raspberry Pi / ESP32-S3 border gateways **before** injecting external traffic into a local `geohash-5` ring:
- **Spatial `bbox`/tile clipping & decimation:** Clips 30 km fire perimeters/rivers or noisy upstream TAK Server feeds into local `geohash-5` / `geohash-4` tiles before touching LoRa airtime.
- **`ScopeTag` & split-horizon anti-echo enforcement:** Enforces `LocalOnly` / `CellCluster` / `GlobalBackhaul` rules and suppresses RF↔MQTT loops.
- **Automatic `L0`/`L1` downsampling & QoS tagging:** Re-encodes bulky upstream feeds into B-spline+NVFP4 and assigns `P0`/`P1`/`P2` priority before queuing for RF TX.

#### 3. Client-Side Extensible UI (Syncable Descriptor + Read-Only Mapper)
- **Signed Descriptor Record (`state_id`):** Immutable, `OwnerId`-signed UI schema synced over `MmrLog` / `DataBundle` (or `FSK50` burst) into the client's `CanonicalStore`.
- **Fixed Typed Field Primitives & Containers:**
  - *Fields:* `Text`, `NumberWithUnit`, `Timestamp`, `GeoPoint`, `BSplineCurve`, `ChartSeries`, `SeverityBadge`, `ActionTrigger`.
  - *Containers:* **Material Design Card**, **Roster/List** (Meshtastic/MeshCore user lists, hiking squad), **History Chart** (NVFP4 telemetry), **Map Overlay**, and **OpenDisplay 1-bit/2-bit E-Ink Card**.
- **Tiered `TransformBackend` Client Execution Matrix:**
  - **Tier 0 — Pure Declarative SDUI (Default on ALL platforms: iOS, Android, Desktop, Web):** Data-only JSON/CBOR descriptors (field offsets, scales, `expr` predicates, layout trees, B-spline+NVFP4 plots) interpreted in compiled Rust/Dart. Covers ~90% of use cases, works 100% offline, uses zero downloaded bytecode, and is 100% App Store safe.
  - **Tier 1 — Native Phone/Desktop Bytecode (`eBPF` + `WASM` on Android, Desktop, Linux Gateways):** Both the `#![no_std]` `eBPF` VM (for 1:1 parity with MCU wire codecs & OpenDisplay packs) and a sandboxed `wasmi` WebAssembly runtime (for richer phone-side transforms/plugins) run directly inside the Android/Desktop Flutter app via `flutter_rust_bridge` — 100% offline autonomous execution with zero app-store updates or firmware reflashes.
  - **Tier 2 — iOS App Store Compliance (Guideline 2.5.2 / no `MAP_JIT`) & Web/Radio Fallback:**
    - **Never** embed an `eBPF` or `wasmi` bytecode runner for downloaded code inside the iOS App Store Flutter binary (`MAP_JIT` is blocked by iOS, and executing downloaded bytecode triggers **App Store Guideline 2.5.2** rejection).
    - **Offline iOS Fallback (Primary):** Offload `#![no_std]` eBPF execution to the companion pocket radio (`nRF52840`/`ESP32-S3`) or local Border Gateway, which passes normalized canonical records + declarative descriptors over BLE to the pure-SDUI iOS Flutter app.
    - **Web / Safari iOS Fallback (Secondary, when WASM/custom bytecode is needed):** Delegate to the **Flutter Web / PWA** running in **Safari** (or `WKWebView` strictly for standard web content/JS that does not alter the app's primary purpose per Guideline 2.5.2), where WebKit's native JS/WASM engine executes WASM/eBPF-in-WASM legally.
    - **iOS Safari BLE Caveat:** iOS Safari does **not** support Web Bluetooth (`navigator.bluetooth`). Therefore, the Safari/PWA fallback exchanges state either via an **online relay/gateway** OR **offline local HTTP/WebSocket** (served by an `ESP32-S3` companion radio's local Wi-Fi AP or a local loopback relay from the native iOS BLE bridge).
