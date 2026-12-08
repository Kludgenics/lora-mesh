# 10 — Prior Art, Non-Cheating Simulation, and Optuna Role-Profile Tuning

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Formal Verification & Quint Bridge](./09-formal-verification-and-quint-bridge.md) · Next: [Extensions: Pairwise PHY & TDMA](./11-extensions-phy-tdma.md) · Related: [Architecture & Reconciliation](./01-architecture-and-reconciliation.md) · [RF Physics & Regulations](./08-rf-physics-and-regulations.md)

> [!IMPORTANT]
> **Measured M3b/M4 Benchmark Status:** All post-hardening Optuna-tuned head-to-head simulator runs (`300 s`, `200 nodes`, `short_fast` & `eu_def_fast`, `--inject-spammer`, `terrain=AwsTerrariumAustin`) over the hardened non-cheating RF channel (`crates/mesh-sim/src/radio.rs`) with wired `DataBundleChunk` / `InterAnchorNegSync` / `FerryNegSync` / `SleepLock` integration and `< 0.5%` beacon enforcement are finalized in Section 4 below, backed by `tools/optuna/best_profiles.json`.

---

## 1. What It Is

`crates/mesh-sim` is a discrete-event RF simulator executing **(A) Meshtastic Managed Flooding + Next-Hop**, **(B) MeshCore Flood-then-Source-Route + Room Server**, and **(C) Meshanthrope (2-Tier Anchor-Beaconed Set Reconciliation)** over the exact same terrain, trajectories, MQTT-replayed workloads (`tools/mqtt-capture/`), and non-cheating RF physical channel (`radio.rs`), with Meshanthrope directly invoking `crates/meshanthrope-core`.

### 1.1 Prior-Art Architectural Comparison

| Dimension | Meshtastic (`ManagedFlooding`) | MeshCore (`Flood-then-Source-Route`) | Meshanthrope (`AnchorBeaconed`) |
|---|---|---|---|
| **Role Model** | Semi-hierarchical (`CLIENT`, `ROUTER`, `REPEATER`); unmuted clients rebroadcast | Companion (no relay) vs. Repeater vs. Room Server BBS | 6–12 stationary `Anchor` repeaters + ~190 quiet `Leaf` nodes (plus non-beaconing `MicroAnchor` 1-hop proxies for shadowed indoor leaves) |
| **Broadcast / Discovery** | SNR-weighted managed flooding (`hop_limit = 3–7`) | `ROUTE_TYPE_FLOOD` path accumulation (`MAX_PATH_SIZE = 64 B`) | Staggered `24 B` beacons (`< 0.5%` airtime) + `90 B` unkeyed discovery |
| **Unicast / Catch-Up** | 1-byte `next_hop` + optional Store&Forward | `ROUTE_TYPE_DIRECT` source path + Room Server poll | `31 B` `MMR-Cursor` (`1 RTT`) + `Negentropy-LoRa` (`0x61`) + `DATA_BUNDLE` chunks |
| **Identity & Auth** | `NodeNum` + shared AES-CTR (`0 B` MAC on PSK) | `Ed25519` adverts + `X25519` + `2 B` truncated HMAC | Separated `DeviceId`/`DeviceCert` vs. `OwnerId`/`DeviceOwnerAcl` + `41 B` scoped AEAD + `0x10` PQC |
| **Battery (`nRF52840`)** | `~146.4 mAh/day` (always-RX) | `~146.4 mAh/day` (always-RX) | **`~0.22–0.30 mAh/day`** (`Slotted RX` / `WoR CAD`) via `SleepLockTable` |

The simulated MeshCore room poll selects the eligible repeater with the highest measured SNR. If eligible repeaters have equal SNR, it selects the lowest node UID so the poll destination is independent of hash-table iteration order.

### 1.2 MQTT Trace Capture & Anonymization Pipeline (`tools/mqtt-capture/`)

Captures `msh/<Region>/2/e/#` `ServiceEnvelope` protobufs from `mqtt.meshtastic.org`, deduplicates multi-gateway observations over a `15 s` `(from, packet_id)` window, extracts direct-link SNR edges strictly when `hop_start == hop_limit`, hashes node IDs with ephemeral HMAC-SHA256, centers/rotates GPS coordinates into local meters with `50 m` jitter, and strips control-plane `ROUTING_APP`/`TRACEROUTE_APP` so every simulator protocol generates its own authentic control overhead.

### 1.3 Root-Cause Audit of Baseline `87.5%` (`71%–98%`) Rooftop Reconstruction

Auditing `crates/mesh-sim/src/protocols.rs` identified why the initial prototype averaged only `87.5%` (`71%–98%`) rooftop home reconstruction while masking real convergence dynamics:
1. **Skipped Broadcast `AppOrigin` Reception on Leaves:** Leaves ignored direct broadcast origin packets, forcing all catch-up onto `60 s` beacons.
2. **Downlink-Only `leaf_best_anchor`:** Leaves locked onto an anchor by downlink beacon SNR alone, getting stranded on asymmetric "alligator" links where uplink `snr_mat[leaf][rep] < demod_snr`.
3. **Permanent `P2` Drops:** `P2` packets rejected by `AirtimeBucket` (`util >= 40%` or `rem < 30%`) were dropped permanently rather than queued in a bounded DTN queue for deferred drain.
4. **No Multi-Hop Inter-Anchor Negentropy, No Micro-Anchor Proxy, & Fake `TickFrame` Ramps:** Anchors teleported 1-hop copies instead of running multi-hop RF Negentropy, `DataBundle` lacked chunking/retries, permanently shadowed indoor leaves had no non-beaconing 1-hop `MicroAnchor` proxy option, and `TickFrame` used synthetic `(elapsed/25.0)` ramps rather than genuine per-second `node_received` snapshots.

### 1.4 Device-Role Profiles & Optuna Hyperparameter Search (`tools/optuna/tune_meshanthrope.py`)

`mesh-sim benchmark --profile-json <path>` accepts `RoleTuningProfileSet` containing distinct device-role profiles:
- **`AnchorAlwaysOn`** (headless/always-on `ESP32-S3` or solar `nRF52840` anchor/oracle): `beacon_interval_s`, `inter_anchor_sync_interval_s`, `bundle_max_items_per_frame`, `bundle_burst_cap`, `disc_dwell_ms`, `p2_suppress_util_pct` (`<= 40`), `neg_mode1_split_k`.
- **`MicroAnchor` (1-Hop Unicast Proxy Mode):** Stationary rooftop home nodes or headless always-on `ESP32-S3` oracles serving permanently shadowed indoor leaves via targeted 1-hop unicast `SYNC_CURSOR_REQ` / `NEG_SYNC_FRAME` pull (`0` beacons, `0` flood-relaying, `0` micro-anchor chaining, opaque ciphertext storage).
- **`LeafHandheldBattery`** (`nRF52840` / `T-Echo` / `Heltec V3` battery leaf): `wor_cad_interval_ms` / `slotted_rx_stride`, `cursor_backoff_base_ms`, `cursor_backoff_snr_scale_ms`, `anchor_hyst_db`, `uplink_retry_limit`, `p2_defer_backoff_ms`, `direct_p2p_snr_margin_db`.

Optuna (`tools/optuna/tune_meshanthrope.py`) optimizes across both **EU868** and **US915** traces (`sample_us_200n.jsonl` + synthetic 200-node + dead-zone scenarios) to maximize `rooftop_reconstruction_pct` and `delivery_ratio_pct`, minimize `time_to_convergence_p95_ms` and `leaf_mah_per_day`, and enforce hard penalties if `legal_tx_violations > 0` or `beacon_airtime_pct >= 0.5%`, exporting `tools/optuna/best_profiles.json`.

---

## 2. How It Fits Together

```mermaid
flowchart TD
    MQTT["tools/mqtt-capture/<br/>(Sanitized 200-Node Traces)"] --> SIM["crates/mesh-sim<br/>(Non-Cheating RF + meshanthrope-core)"]
    SYN["Synthetic 200-Node &<br/>30-Min Dead-Zone Scenarios"] --> SIM
    OPT["tools/optuna/tune_meshanthrope.py<br/>(AnchorAlwaysOn + LeafHandheldBattery)"] -->|"--profile-json"| SIM
    SIM -->|"Summary JSON: rooftop_reconstruction_pct,<br/>p50/p95 TTC, new_client_catchup_95_ms,<br/>leaf_mah_per_day, rf_compliance_violations"| OPT
    OPT --> BEST["tools/optuna/best_profiles.json"]
```

---

## 3. Why It Is There & Why It Is Important

- **Honest Apples-to-Apples Benchmarking:** Running Managed Flooding, MeshCore, and Meshanthrope over identical MQTT-derived bursts, asymmetric links, length-dependent BER, crystal drift, and half-duplex deafness proves protocol gains are real — not artifacts of teleportation or synthetic `TickFrame` curves.
- **Role-Aware Tuning:** An always-on solar oracle/anchor and a battery-powered handheld leaf have fundamentally different power/airtime tradeoffs; `RoleTuningProfileSet` tunes each role independently within EU868 and US915 laws.

---

## 4. System Impact & Measured Head-to-Head Benchmarks

`ProtocolSummary` records genuine discrete-event metrics directly from per-second `node_received` snapshots (zero synthetic convergence ramps):
- `rooftop_reconstruction_pct`, `rooftop_min_pct`, `rooftop_max_pct`, `shadowed_indoor_reconstruction_pct`
- `time_to_convergence_p50_ms`, `time_to_convergence_p95_ms`, `new_client_catchup_95_ms` (`CU95`)
- `delivery_ratio_pct`, `p0_pdr_pct`, `p1_pdr_pct`, `p2_pdr_pct`
- `beacon_airtime_pct` (`< 0.5%`), `leaf_mah_per_day`, `repeater_mah_per_day`, `rf_compliance_violations` (`0`)

### 4.1 Optuna-Tuned Role Profiles (`tools/optuna/best_profiles.json`)

| Role & Parameter | US915 (`short_fast`) | EU868 (`h1.7` 10% + `h1.5` 1%) | Role Purpose |
|---|---|---|---|
| **`AnchorAlwaysOn.beacon_interval_s`** | `55 s` | `85 s` | Keeps aggregate beacon airtime `< 0.5%` (`0.435%` US915 / `0.333%` EU868 / `0.443%` `eu_def_fast`) |
| **`AnchorAlwaysOn.inter_anchor_sync_interval_s`** | `8 s` | `30 s` | Real multi-hop RF Negentropy replication cadence |
| **`AnchorAlwaysOn.bundle_max_items_per_frame`** | `12` | `14` | Items packed per `<= 237 B` `DATA_BUNDLE` frame |
| **`AnchorAlwaysOn.bundle_burst_cap`** | `48` | `32` | Max chunked burst size (tighter on EU868 10% DC) |
| **`AnchorAlwaysOn.disc_dwell_ms`** | `600 ms` | `1,200 ms` | Unkeyed discovery RX dwell window |
| **`AnchorAlwaysOn.p2_suppress_util_pct`** | `37%` | `37%` | Deferral threshold below `40%` hard storm ceiling |
| **`AnchorAlwaysOn.neg_mode1_split_k`** | `4` | `2` | Range fan-out per `NEG_SYNC_FRAME` split |
| **`MicroAnchor.upstream_sync_interval_s`** | `10 s` | `18 s` | Non-beaconing 1-hop proxy pull from Tier-1 hilltop anchor |
| **`MicroAnchor.pull_backoff_ms`** | `300 ms` | `120 ms` | Jittered unicast proxy pull timing |
| **`MicroAnchor.max_cached_items` / `max_bundle_burst`** | `256` / `24` | `256` / `56` | Bounded opaque ciphertext proxy cache |
| **`LeafHandheldBattery.wor_cad_interval_ms`** | `3,000 ms` | `1,500 ms` | SX1262 WoR CAD wake period (`slotted_rx_stride = 1`) |
| **`LeafHandheldBattery.cursor_backoff_base_ms` / `snr_scale`** | `80 ms` / `20 ms` | `100 ms` / `45 ms` | Contention jitter on beacon state change |
| **`LeafHandheldBattery.anchor_hyst_db`** | `4.5 dB` | `5.0 dB` | Hysteresis preventing anchor ping-pong |
| **`LeafHandheldBattery.uplink_retry_limit`** | `2` | `3` | Triggers `uplink_ok_ewma` alligator-link failover |
| **`LeafHandheldBattery.p2_defer_backoff_ms`** | `2,000 ms` | `2,500 ms` | Deferred `P2` DTN queue drain retry backoff |
| **`LeafHandheldBattery.direct_p2p_snr_margin_db`** | `7.0 dB` | `7.0 dB` | Direct 1-hop P2P margin threshold |

### 4.2 Measured Release Benchmarks (`300 s`, `200 nodes`, `--inject-spammer`, `AwsTerrariumAustin`)

> [!NOTE]
> **Baseline vs. Final Hardened Outcome:** Pre-hardening M0 averaged `87.5%` (`71%–98%`) rooftop reconstruction with teleported anchor sync, single-frame unchunked `DATA_BUNDLE`s, binary SNR reception, and synthetic `TickFrame` ramps. With full non-cheating RF physics (`radio.rs`), wired `DataBundleChunk` / `InterAnchorNegSync` / `FerryNegSync` / `SleepLock` integration, `MicroAnchor` 1-hop proxies, `< 0.5%` beacon enforcement even on `eu_def_fast`, and Optuna tuning, Meshanthrope reaches **`95.7%` (`88%–99%`)** on US915 synthetic (`94.4%` PDR, **`94.6%`** shadowed indoor, **`2.8 s` CU95**), **`97.3%` (`97%–98%`)** on real US915 MQTT traces (`97.2%` PDR, **`97.2%`** shadowed indoor), and **`78.0%` (`62%–88%`)** on constrained EU868 `short_fast` (`+20%` over both prior-art protocols) with **`0` RF compliance violations**.

#### Scenario A: US915 Synthetic (`300 s`, `200 nodes`, `short_fast`, `--inject-spammer`)

| Protocol | Chan Util | Overall PDR | Rooftop Recon (Min–Max) | Shadowed Indoor | TTC p50 / p95 | Client 95% (CU95) | Leaf `mAh/d` | Beacon % / LegalV |
|---|---|---|---|---|---|---|---|---|
| **Managed Flooding** | `2135.41%` | `92.6%` | `93.0% (90–94%)` | `86.6%` | `389 ms` / `189,840 ms` | `145.9 s` | `431.46` | — / `0` |
| **MeshCore (Source-Route)** | `114.28%` | `94.8%` | `94.1% (92–96%)` | `7.1%` | `255 ms` / `137,394 ms` | `151.9 s` | `147.21` | — / `0` |
| **Meshanthrope (Anchor-Beaconed)** | **`99.50%`** | **`94.4%`** | **`95.7% (88–99%)`** | **`94.6%`** | `41,325 ms` / **`59,594 ms`** | **`2.8 s`** | **`9.14`** | `0.435%` / **`0`** |

#### Scenario B: US915 Real Trace (`sample_us_200n.jsonl`, `300 s`, `200 nodes`, `short_fast`, `--inject-spammer`)

| Protocol | Chan Util | Overall PDR | Rooftop Recon (Min–Max) | Shadowed Indoor | TTC p50 / p95 | Client 95% (CU95) | Leaf `mAh/d` | Beacon % / LegalV |
|---|---|---|---|---|---|---|---|---|
| **Managed Flooding** | `826.89%` | `96.3%` | `96.3% (96–97%)` | `90.6%` | `290 ms` / `165,570 ms` | — | `257.20` | — / `0` |
| **MeshCore (Source-Route)** | `44.87%` | `98.8%` | `98.4% (98–99%)` | `5.6%` | `239 ms` / `513 ms` | — | `147.14` | — / `0` |
| **Meshanthrope (Anchor-Beaconed)** | `83.32%` | **`97.2%`** | **`97.3% (97–98%)`** | **`97.2%`** | `43,056 ms` / `134,849 ms` | `90.8 s` | **`7.87`** | `0.442%` / **`0`** |

#### Scenario C: EU868 Synthetic (`h1.7` 10% DC + `h1.5` 1% Discovery, `300 s`, `200 nodes`, `short_fast`, `--inject-spammer`)

| Protocol | Chan Util | Overall PDR | Rooftop Recon (Min–Max) | Shadowed Indoor | TTC p50 / p95 | Leaf `mAh/d` | Beacon % / LegalV |
|---|---|---|---|---|---|---|---|
| **Managed Flooding** | `933.90%` | `59.1%` | `57.8% (51–63%)` | `52.2%` | `114,747 ms` / `273,696 ms` | `268.46` | — / `0` |
| **MeshCore (Source-Route)** | `85.42%` | `58.2%` | `57.3% (35–71%)` | `47.1%` | `129,120 ms` / `282,358 ms` | `147.21` | — / `0` |
| **Meshanthrope (Anchor-Beaconed)** | **`34.99%`** | **`74.4%`** | **`78.0% (62–88%)`** | **`67.9%`** | **`68,218 ms`** / **`221,839 ms`** | **`4.29`** | `0.333%` / **`0`** |

#### Scenario D: EU868 `eu_def_fast` (`SF7 / 125 kHz`, `300 s`, `200 nodes`, `--inject-spammer`)

| Protocol | Chan Util | Overall PDR | Rooftop Recon (Min–Max) | Shadowed Indoor | Leaf `mAh/d` | Beacon % / LegalV |
|---|---|---|---|---|---|---|
| **Managed Flooding** | `1558.86%` | `43.1%` | `38.1% (21–49%)` | `36.3%` | `350.15` | — |
| **MeshCore (Source-Route)** | `142.53%` | `43.3%` | `42.3% (24–57%)` | `31.9%` | `148.03` | — |
| **Meshanthrope (Anchor-Beaconed)** | **`54.61%`** | **`45.2%`** | **`48.2% (28–58%)`** | **`37.8%`** | **`7.42`** | **`0.443% < 0.5%`** / **`0`** |

### 4.3 Key Analytical Takeaways

1. **Shadowed Indoor Rescue (`MicroAnchor`):** MeshCore collapses on permanently shadowed indoor leaves (**`7.1%`** US915 synthetic, **`5.6%`** US915 real trace) because broken ridge links strand endpoints without 1-hop proxy pull. Meshanthrope's non-beaconing, opaque 1-hop `MicroAnchor` delivers **`94.6%`** (US915 synth), **`97.2%`** (US915 real), and **`67.9%`** (EU868 `short_fast`) reconstruction with zero beacon overhead.
2. **EU868 Duty-Cycle Resilience (`short_fast` & `eu_def_fast`):** Under EU868 `h1.7` (`10%`) + `h1.5` (`1%`), Managed Flooding (`933.90%` offered load) and MeshCore (`85.42%`) suffer severe duty-cycle starvation (`59.1%` / `58.2%` PDR), whereas Meshanthrope sustains **`74.4%` PDR**, **`78.0%` rooftop**, **`34.99%`** utilization, **`4.29 mAh/d`** leaf energy, and **`0` RF compliance violations**—while still leading `eu_def_fast` (`SF7/125`) at **`45.2%` PDR**, **`48.2%` rooftop**, **`7.42 mAh/d`**, and **`0.443% < 0.5%`** beacon airtime.
3. **Battery, Tail Convergence & New-Client Catch-Up:** Meshanthrope cuts leaf energy by **`16–62×`** (`7.87–9.14 mAh/d` on US915 vs. `147.14–147.21` MeshCore / `257.20–431.46` Flooding; `4.29 mAh/d` on EU868 `short_fast`), slashes US915 synthetic `TTC p95` to **`59.6 s`** (vs. `137.4 s` MeshCore / `189.8 s` Flooding), and achieves **`2.8 s` CU95** (`52–54×` faster than Flooding/MeshCore on US915 synthetic) while keeping US915 channel utilization below saturation (`99.50%` vs. `2135.41%` Flooding and `114.28%` MeshCore).

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/10-prior-art-simulation-and-optuna.md` | Prior-art table, MQTT pipeline, baseline audit, `RoleTuningProfileSet`, Optuna objective |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als`, `formal/alloy/lora_regulatory_policy.als` | Asymmetric link reachability (`witness_asymmetric_alligator_via_ferry`), `MicroAnchor` proxy (`witness_micro_anchor_shadowed_leaf`, `NoMicroAnchorChaining`, `OpaqueMicroAnchorIsolation`), & legal PHY limits |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `prop_eventual_convergence`, `inv_no_broadcast_storm`, `inv_regulatory_airtime_safe`, `inv_micro_anchor_one_hop_and_no_beacon` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | Exact codec/chunker/bucket/compliance/MicroAnchor proofs (`proof_micro_anchor_one_hop_opaque_no_beacon`) executed inside `mesh-sim` |
| **Part 3 — Rust Core & Sim** | `crates/mesh-sim/src/{main,protocols,radio,workload,server}.rs`, `tools/optuna/{pyproject.toml,tune_meshanthrope.py}` | `--profile-json`, `RoleTuningProfileSet`, genuine `TickFrame` snapshots, `ProtocolSummary` TTC/rooftop metrics |
