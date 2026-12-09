# 21 — HF Profile and Transport Generalization Plan

> **Status:** design and roadmap, not an implementation claim. The interfaces, modem profiles, and scheduling extensions below describe how Meshanthrope's layered composition model ([19](./19-layered-protocol-composition.md)) can support High Frequency (HF, 3–30 MHz) links—specifically unencrypted deployments—while feeding improvements back into the base sub-GHz LoRa protocol.

---

## 1. Thesis: Why Meshanthrope Fits HF

HF (3–30 MHz) digital networking over 2.4–3 kHz SSB voice channels shares the exact failure modes that break flat flooding and source-routing in sub-GHz LoRa, often in sharper form:

- **Extreme Link Asymmetry:** Well-sited 100 W base stations with full-size dipoles or beams routinely coexist with 5–20 W QRP/mobile stations using compromised antennas. Meshanthrope's **Anchor/Leaf split** ([01](./01-architecture-and-reconciliation.md)) maps naturally onto this hardware reality.
- **Flooding & Source-Routing Failure:** Flooding on a narrowband 3 kHz HF channel collapses immediately under long FEC/interleaver frame times and hidden-node collisions. Static source-routing breaks continuously as D/F-layer absorption, day/night Maximum Usable Frequency (MUF) shifts, and multipath fading (QSB) alter reachability. Anchor-beaconed pull lets leaves sync through whichever anchor is currently propagating.
- **Blackout Recovery via Set Reconciliation:** Ionospheric fadeouts and solar disturbances partition HF networks for hours. `MMR-Cursor` (1-RTT catch-up against a single anchor) and `Negentropy` range-splitting (multi-anchor / post-partition convergence) avoid re-transmitting full message logs over 50–1,000 bps links.
- **DTN Priority & Coalescing:** `P0 > P1 > P2` priority scheduling and in-place PLI/status coalescing ([02](./02-p2p-atak-and-ferry.md)) protect scarce HF airtime during degraded propagation.
- **Cleartext-Compatible Authentication (Separated from Encryption):** For amateur radio (e.g., FCC Part 97) or unencrypted utility deployments where *obscuring message meaning* (confidentiality) is prohibited, separating **authentication/integrity** (MACs or signatures) from **encryption** lets nodes transmit 100% readable cleartext payloads while still getting spoof, injection, and replay protection—and omitting payload encryption/PQC handshakes where not permitted.

---

## 2. HF Physical & Operational Constraints vs. Sub-GHz LoRa

| Dimension | Sub-GHz LoRa Baseline | HF (3–30 MHz, 3 kHz SSB) | Architectural Implication |
|---|---|---|---|
| **Channel Bitrate** | ~1–22 kbps (CSS) / 50–300 kbps (`(G)FSK`) | ~15–50 bps (weak-signal FSK/JS8) to ~300–3,000+ bps (adaptive OFDM/QAM) | Strict `P0` small-frame prioritization and `DATA_BUNDLE` chunking remain essential. |
| **TX/RX Turnaround** | Milliseconds | **~0.5–5+ seconds** (PTT/AGC/ALC + FEC interleaver) | Multi-RTT ping-pong handshakes are costly; batching and piggybacking are high-value. |
| **Frequency Stability** | Single regional discovery channel works 24/7 | **Time/distance-varying MUF/LUF** (e.g., 80m/40m NVIS at night vs. 20m/15m daytime skywave) | Discovery requires **ALE-style multi-band slotted rotation** across 3–5 pre-agreed channels. |
| **Collision Domain** | 5–15 km cell; some hidden nodes | **100–3,000+ km footprint**; severe **skip-zone hidden nodes** | Random-access `SYNC_CURSOR_REQ` after beacons causes collisions; **slotted/polled response windows** must be mandatory. |
| **FEC & Framing** | Silicon CSS/FSK handles FEC up to `255 B` FIFO (`237 B` MTU) | External HF data modem (VARA HF, ARDOP, FreeDV data, or custom OFDM/FSK) provides interleaving, FEC, and link ARQ | `meshanthrope-core` sits above the modem's L1/L2 framing while preserving bounded MTU (`<= 237 B` or profile-defined). |
| **Power Profile** | `nRF52840` + `SX1262` (`~0.22 mAh/day` slotted RX) | Transceiver RX draws ~200 mA–1.5 A; TX draws ~2–20 A | Absolute mAh/day is orders of magnitude higher, but slotted RX still yields major portable battery savings over continuous monitoring. |

---

## 3. Integration Plan (Layered Composition Mapping)

Rather than forking `crates/meshanthrope-core`, HF support integrates cleanly into the capability layers defined in [19-layered-protocol-composition.md](./19-layered-protocol-composition.md):

```mermaid
flowchart TB
    L0["Layer 0: Pluggable PHY, ToA & Regulatory Gate<br/>(Semtech CSS/FSK/LR-FHSS | HF 3 kHz Modem + Turnaround + Band & Crypto Legality)"]
    L1["Layer 1–2: Multi-Band Rendezvous & Contention<br/>(Scheduled Band Rotation + Mandatory Slotted/Polled Windows + PHY_LEASE)"]
    L2["Layer 2: Turnaround-Aware Reconciliation & DTN<br/>(1-RTT MMR-Cursor + Batched Negentropy + P0>P1>P2 Coalescing)"]
    L3["Layer 3: Separated Confidentiality & Auth Profiles<br/>(EncryptionMode: Cleartext | Encrypted) × (AuthMode: None | MacOnly | Signed)"]

    L0 --> L1 --> L2 --> L3
```

### 3.1 Layer 0 — Pluggable PHY, ToA, and Regulatory Profiles
- **Generalize `toa.rs` and `regulatory.rs`:** Factor ToA estimation and `check_tx_legal` behind explicit PHY/region profiles so an HF modem profile (bitrate table, **TX/RX turnaround penalty**, and regional HF band/license-class limits) can sit alongside `EU868` and `US915` ([08](./08-rf-physics-and-regulations.md)) without hardcoding Semtech `SF`/`BW` assumptions.
- **Crypto & Auth Legality in `check_tx_legal` (Fail-Closed RF Admission):** Pass both **confidentiality** (`EncryptionMode`: `Cleartext` vs. `Encrypted`) and **authentication** (`AuthMode`: `None`, `MacOnly`, `Signed`) as explicit inputs to Layer 0 `check_tx_legal`. On bands or service profiles where encryption is prohibited by law (such as Amateur Radio HF allocations under FCC Part 97 or equivalent regional rules), `check_tx_legal` **must fail closed and reject `Encrypted` TX**—even if a higher layer misconfigured AEAD—while still permitting `Cleartext` frames protected by `MacOnly` or `Signed` authentication. Conversely, profiles that mandate encrypted or authenticated emissions must reject unencrypted or unauthenticated frames.
- **Operator / License-Class & Locality Scoped `check_tx_legal`:** Bind an explicit `OperatorLicenseProfile` (e.g., `Unlicensed` | `Amateur { home_region, class }` | `Maritime / Commercial` | `MARS / Gov`, plus `control_mode: Attended | Automatic` and expiration) to the active operator (`OwnerId` / session), leveraging Meshanthrope's existing `DeviceId` vs. `OwnerId` separation ([04](./04-identity-ownership-and-crypto.md)), alongside an explicit **`TxJurisdiction`** (physical locality / ITU Region / country or maritime flag). Because HF allocations, power caps, and reciprocal privileges are **observer- and locality-dependent** (e.g., ITU Region 1 vs. Region 2, or country-specific 60m/40m segments), `check_tx_legal` evaluates the intersection of the **transmitter's physical `TxJurisdiction`**, `OperatorLicenseProfile`, hardware/control-mode limits, and crypto legality—failing closed when locality or license is missing/expired (while preserving RX-only / "Decode Anywhere" and unlicensed ISM LoRa operation). Remote Anchors or SDR observers steering a field node via `PHY_LEASE` must respect the field node's advertised `TxJurisdiction`/band mask, and the field node always validates any steered frequency through its own local `check_tx_legal`.
- **Runtime `O(1)` Bitmask & Interval Evaluation (No Runtime SAT Solver):** Keep Alloy 6 and Kani as offline/compile-time verification, while collapsing runtime admission into deterministic `#![no_std]` bitmasks and sorted `const` interval checks:
  - Represent confidentiality/auth policies and band/license/peer capabilities as small bitmasks (`band_mask & license_mask & locality_mask & peer_mask & msg_policy_mask`), failing closed with the exact zeroed-mask reason when `0` and selecting the highest-priority valid bit otherwise.
  - Pre-compute the legal `(band, subchannel, modem_gear)` candidate mask whenever the operator session, `TxJurisdiction`, or `control_mode` changes so the ALE/channel picker only scores already-legal options.
  - Check full occupied emission edges (`tx_lo_hz >= seg_lo_hz && tx_hi_hz <= seg_hi_hz`), not just dial/center frequency, so wide modes (`1,700 Hz` `DATAC1`) cannot clip past sub-band boundaries.
- **Non-Cheating HF Channel in `crates/mesh-sim`:** Add an HF propagation model to `SimEther` covering NVIS (0–400 km) and skywave skip zones, time-varying SNR/QSB fading, asymmetric 100 W vs. 5 W link budgets, and PTT/interleaver turnaround latency.

### 3.2 Layer 1–2 — Multi-Band Rendezvous & Mandatory Slotting
- **ALE-Style Slotted Band Rotation (`discovery.rs`):** Extend discovery from a single static frequency to a deterministic, time-slotted channel schedule (e.g., rotating beacons across 3–5 pre-agreed HF frequencies) so nodes can locate an anchor across diurnal propagation shifts.
- **Mandatory Slotted / Polled Response Windows (`ext2` / DESYNC TDMA):** Promote slotted response windows ([11](./11-extensions-phy-tdma.md)) from an optional extension to a required access rule for HF cells, eliminating skip-zone hidden-node collisions after anchor beacons.
- **Modem Speed Negotiation (`ext1` / `PHY_LEASE`):** Reuse the typed `PhyLeaseToken` capability pattern to step up from a robust low-rate beacon/control modulation to a higher-rate QAM/OFDM modem mode for multi-chunk `DATA_BUNDLE` transfers when link SNR supports it.

### 3.3 Layer 2 — Turnaround-Aware Reconciliation (`reconcile.rs`)
- Add a **high-turnaround reconciliation tuning** that favors 1-RTT `MMR-Cursor` checks, wider `Negentropy` range-splits (fewer round trips), and piggybacked cursor/bundle frames to amortize HF PTT/interleaver overhead.

### 3.4 Layer 3 — Per-Message Confidentiality & Authentication Policy (`crypto.rs`, `identity.rs`)
- **Two Orthogonal Axes:** Decouple **confidentiality** (`EncryptionMode`: `Cleartext | Encrypted`) from **authentication/integrity** (`AuthMode`: `None | MacOnly | Signed`) rather than treating security as a single binary flag:
  - **`Encrypted + Authenticated`:** Standard Meshanthrope AEAD (`0x01`/`0x02`/`0x10`) for ISM/LoRa or any band where confidentiality is legal and supported.
  - **`Cleartext + MacOnly`:** Keeps the payload 100% readable in the clear while authenticating the `25 B` canonical header/AAD ([04](./04-identity-ownership-and-crypto.md)) + cleartext payload with a `16 B` (or bandwidth-profiled truncated) symmetric MAC (`Poly1305` / `HMAC`) and `wire_nonce` replay protection. Ideal for private/utility cleartext nets or shared-key emergency nets.
  - **`Cleartext + Signed`:** Authenticates cleartext payloads with asymmetric signatures (`Ed25519` / future `ML-DSA`) so any listener can publicly verify sender/callsign identity without holding a shared secret—well suited for Amateur Radio Part 97 rules.
  - **`Cleartext + None`:** Pure unauthenticated cleartext for open/minimal beacons or interoperability when neither encryption nor authentication is needed.
- **Per-Task / Per-Message Selectable Policy:** Rather than hardcoding a single global mode, each message or task carries an explicit user/application policy (`SecurityPreference`: `Required | Preferred | Requested | RequiredNot`) for both encryption and authentication:
  - **`Required`:** Must be applied; **fail closed** (block TX) and inform the user if the active band, license profile, or peer capability forbids or lacks it (e.g., `Encryption = Required` on a Part 97 HF channel).
  - **`Preferred`:** Apply when legal and supported by the active link/peer; otherwise fall back to the strongest legal alternative (e.g., `Cleartext + MacOnly` or `Cleartext + Signed`) and **notify the user** of the resolved mode.
  - **`Requested`:** Best-effort / opportunistic when available without blocking or delaying transmission; inform the user of the outcome.
  - **`RequiredNot`:** Must **not** be applied (e.g., an operator explicitly requiring cleartext on a public net); **fail closed** if the active cell/profile mandates encryption or authentication.
- **Defense-in-Depth Non-Downgrade & User Visibility:** Layer 3 policy resolution + Layer 0 `check_tx_legal` work together so silent downgrades and illegal transmissions are impossible, and every fallback or rejection surfaces an explicit status/reason to the user.

### 3.5 Verification Gates
- Keep `crates/meshanthrope-core` `#![no_std]` and `#![forbid(unsafe_code)]`, with zero duplication between MCU/host targets and `crates/mesh-sim`.
- Verify any new HF `ToA`/regulatory bounds—including Kani proofs that `check_tx_legal` fails closed on encrypted TX in crypto-prohibited HF bands/profiles and on out-of-privilege sub-bands/power/unattended-control for `OperatorLicenseProfile`—alongside multi-band/slotted rendezvous liveness in Quint/ITF and non-downgrade / profile isolation in Alloy 6 before enabling HF profiles in `SimEther` benchmarks.

### 3.6 Per-Transport Link MTU & Hop-Aware Re-Chunking
- **Implicit-by-Technology Link MTU:** Treat `237 B` (`MAX_LORA_PAYLOAD_BYTES`) as the **LoRa FIFO link constraint**, not a global DTN ceiling. Each Layer 0 transport profile declares its native MTU:
  - **LoRa (`SX1262` / `LR1121` CSS):** `237 B` (hard FIFO limit).
  - **HF 3 kHz Modem:** Mode-dependent (e.g., `64–128 B` on weak-signal FSK, up to `237–512+ B` on fast adaptive OFDM).
  - **Ethernet / IP / Backhaul (`TCPCLv4` / `BPv7` / `MQTT`):** `1500 B` (standard Ethernet MTU).
- **Hop-Aware `DATA_BUNDLE` Re-Chunking & PMTU:** Ethernet/IP hops exchange full `1,400+ B` `DATA_BUNDLE`s and larger `Negentropy` batches in single frames; egress Anchors/gateways re-chunk records on the fly when crossing narrower LoRa or HF links (with optional end-to-end PMTU probing for direct sessions).
- **Zero-Heap SRAM Isolation:** Parameterize link/scratch buffer sizes by the **build's maximum enabled transport MTU**, so LoRa-only `nRF52840` leaves stay within their `<= 16–28 KB` SRAM budget without paying for `1500 B` Ethernet buffers.

---

## 4. Mutual Benefits to the Base LoRa Protocol

Every generalization required for HF directly strengthens the base sub-GHz LoRa architecture:

| HF-Driven Improvement | Direct Benefit to Base LoRa Protocol |
|---|---|
| **Turnaround-aware reconciliation (fewer RTTs, piggybacking)** | Cuts airtime, half-duplex deafness windows, and leaf wake duration on slow LoRa modes (`SF9–SF12`). |
| **Mandatory slotted/polled response windows** | Solves hidden-node collisions in dense LoRa cells where hilltop anchors see leaves separated by terrain ridges. |
| **Multi-band / scheduled channel rendezvous** | Aligns directly with `US915` multi-channel hopping and `SX1302`/`SX1303` multi-channel concentrator scheduling ([12](./12-lorawan-concentrator-plan.md)). |
| **Decoupled Layer 0 PHY/ToA & Layer 3 Security boundaries (with `check_tx_legal` crypto/auth legality)** | Simplifies adding `LR1121` LR-FHSS, `(G)FSK`, `2.4 GHz`, enforces band-level crypto/auth policy at TX admission, unifies cleartext+MAC handling for LoRa beacons/discovery/public telemetry, and isolates the reconciliation/DTN core for the planned eBPF/VM host ABI ([17](./17-micro-ebpf-vm-spec.md), [19](./19-layered-protocol-composition.md)). |

---

## 5. "Decode Anywhere" Multi-Receiver IQ/SDR Backend DTN

To overcome HF skip zones and QSB fading without requiring a simultaneous two-way link to a single Anchor, Meshanthrope can pair HF broadcasts/transmissions with a **macro-diversity backend DTN** fed by many distributed receivers (volunteer SDRs, WebSDR/KiwiSDR streams, and Anchors):

```mermaid
flowchart LR
    TX["HF Field Node<br/>(5–100 W Broadcast / Slot TX)"] -->|"Skip-Zone / QSB Paths"| RX1["RX-Only SDR / IQ Feed 1"]
    TX -->|"Multi-Band / Multi-Site"| RX2["RX-Only SDR / IQ Feed 2"]
    TX --> RXN["RX-Only SDR / IQ Feed N"]

    RX1 -->|"Candidate Frames or<br/>Time-Aligned IQ / LLRs"| COMB["Backend Combiner &<br/>Auth / Decrypt Gate"]
    RX2 --> COMB
    RXN --> COMB

    COMB -->|"Deduplicate via MMR / Negentropy<br/>(IngressDomain::BackendSdrDecode)"| DTN["Anchor / Backhaul DTN"]
    DTN -->|"Asymmetric ACK / MMR Root<br/>via Any Reachable Band"| TX
```

- **Two Collector Modes:**
  - **Edge-Decode Collectors:** Local SDRs demodulate 3 kHz SSB channels and forward candidate frames with reception metadata (`rx_site_id`, `freq_hz`, `snr_db`, `timestamp_ns`).
  - **Backend IQ / Soft-Bit Combining:** Collectors stream time-aligned narrowband 3 kHz IQ slices (or soft-decision LLRs) to a backend combiner so multi-site soft-combining can recover frames even when no single receiver has a clean decode.
- **Zero-Trust Collectors & Automatic Deduplication:** Collectors never need payload decryption keys (`Encrypted` traffic stays opaque; `Cleartext + Signed` / `Cleartext + MacOnly` traffic is verified at the backend DTN before admission). `N`-receiver copies collapse automatically into **1 canonical record** inside the `MMR` / `Negentropy` store.
- **Asymmetric Return Path & Split-Horizon Safety:** A field station can broadcast once on HF, be decoded by a distant SDR across a skip zone, and receive its `MMR` root confirmation / ACK via whichever local NVIS or LoRa Anchor beacon it can hear. Records ingested from `BackendSdrDecode` carry explicit `IngressDomain` provenance ([03](./03-bridge-scoping-and-evolution.md)) to prevent RF echo loops.

---

## 6. Cognitive ALE Probe, Sub-Channel FDMA, & Batch Channel Digest

Pairing always-on IQ collectors with `codec2` OFDM (`DATAC4` ~250 Hz, `DATAC3` ~500 Hz, `DATAC1` ~1,700 Hz) enables **side-by-side FDMA sub-channelization** and **on-demand Anchor responses**:

- **Side-by-Side 3 kHz Subdivision:** Inside a single 2.4–2.8 kHz SSB passband, Anchors and SDRs can run parallel demodulators across non-overlapping sub-channels (e.g., a 250 Hz `DATAC4` control/beacon lane alongside multiple 500 Hz `DATAC3` leaf lanes or a 1,700 Hz `DATAC1` bulk lane). Leaves transmit on a single sub-channel (avoiding multi-carrier TX PAPR/IMD), while Anchors/SDRs decode all sub-channels simultaneously from one IQ stream.
- **Always-On IQ → On-Demand Anchor TX:** Field nodes emit short ALE-style probes (`{ node_uid, probe_seq, mmr_cursor_hint, supported_modes }`). When the IQ backend detects a probe, it selects the best-propagating Anchor TX, verifies LBT clear-channel status and `check_tx_legal` band-plan rules (e.g., FCC §97.221 automatic-digital sub-bands), and keys the transmitter only on demand.
- **Open-Spectrum Steering (`PHY_LEASE`):** Using live noise/occupancy measurements from the receiving SDRs' IQ waterfalls, the Anchor steers active senders to the quietest open sub-channel and highest sustainable `codec2` gear.
- **Coalesced Batch Channel Digest (`HeardSummary` + `MMR`):** A single Anchor reply broadcasts compact `(node_uid, last_seq_or_hash, best_snr_db)` feedback for **every station decoded on that RF channel** during the recent window alongside the updated `MMR` cursor—acknowledging, reporting SNR for, and steering dozens of stations in one burst.

---

## 7. Border & Backhaul Extensions (BPv7, APRS, & Lazy IMAP)

The same `IngressDomain` / Border Gateway pattern from [03](./03-bridge-scoping-and-evolution.md) and [13](./13-compatibility-and-border-gateways.md) extends cleanly to external DTN and ham/maritime systems:

- **IETF DTN (`BPv7` / `BPSec` / `TCPCLv4`) on Backhaul:** Keep `meshanthrope-core`'s compact binary framing on RF, and use **BPv7 (RFC 9171)** + **TCPCLv4 (RFC 9174)** as an optional Border/Backhaul adapter between Anchors, IQ combiners, and external DTN infrastructure—mapping Meshanthrope's separated `AuthMode` / `EncryptionMode` to **BPSec (RFC 9172)** BIB/BCB blocks and carrying multi-receiver SDR metadata in extension blocks.
- **APRS Border Gateway (iGate):** Translate incoming/outgoing APRS PLI/telemetry/messages (`Cleartext + RequiredNot` encryption policy), coalescing frequent SmartBeaconing fixes in-place before syncing over HF/LoRa.
- **Lazy IMAP / SailMail-Style Email (Index-First, Hydrate-on-Demand):**
  - Instead of pushing full email bodies over HF, a host-side IMAP/SMTP + TLS Border Gateway watches `INBOX`, strips HTML/attachments, and publishes only a compact **`MailIndexRecord` (~60–120 B)** (`{ state_id, uidvalidity, uid, message_id, from, subject, timestamp, plain_size_bytes }`).
  - Field users browse inbox headers synced via normal `MMR-Cursor` / `Negentropy` and emit a `SyncInterest` / `HydrateRequest(state_id)` **only** for messages they choose to read—prompting the backend to fetch, sanitize, `zstd`-compress, and emit `DATA_BUNDLE`s on the fly (achieving ~5–20× airtime savings over bulk pulls).
  - Run the IMAP/TLS + MIME parser as a **host Border Gateway service** (or `wasmi` plugin on non-MCU hosts per [16](./16-ui-displays-and-pluggable-codec-vm.md)), keeping `crates/meshanthrope-ebpf` ([17](./17-micro-ebpf-vm-spec.md)) dedicated to compact, zero-`alloc` packet classification/filtering.
