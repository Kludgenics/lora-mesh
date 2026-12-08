# 05 — Joining, Warm/Cold Persistence, and TTL Expiration

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Identity, Ownership, and Cryptography](./04-identity-ownership-and-crypto.md) · Next: [Power, Sleep Locks, Amnesia, ULP, and Boards](./06-power-sleep-locks-amnesia-ulp-and-boards.md) · Related: [RF Physics & Regulations](./08-rf-physics-and-regulations.md)

---

## 1. What It Is

A roaming hiker, vehicle ferry, or freshly rebooted node must discover local repeaters **without a global pre-shared key**, survive crystal drift, resist Sybil flooding on the unkeyed discovery channel, and maintain explicit **Cold** vs. **Warm** persistent state with bounded **TTL expiration** (`crates/meshanthrope-core/src/discovery.rs` and `persistence.rs`).

### 1.1 Unkeyed Regional Discovery & Admission (`discovery.rs`)

- **`SignedDiscoveryAdvert` (`MsgType = 0x05`, `90 B <= 237 B`):**
  - `26 B` body: `repeater_id (4B) + working_freq_hz (4B) + working_phy (2B) + tdma_phase_ms (4B) + frame_len_ms (2B) + epoch (2B) + pow_bits (1B) + epoch_challenge ([u8; 3]) + cap_bitmap (u32)`.
  - `64 B` full `Ed25519` signature (never truncated to `10 B`).
  - Emitted on dedicated regional discovery channels (`868.100 MHz` EU868 `h1.5` `SF7/125` = `158.98 ms`, or `906.875 MHz` US915 `SF7/250` = `79.49 ms`), followed by a mandatory **`T_disc_dwell = 1,000 ms`** RX window on single-radio repeaters.
- **`JoinReq` (`0x08`) / `JoinAck` (`0x09`) & `JoinAdmissionTable<const MAX_PENDING: usize>` (`MAX_PENDING = 64`):**
  - Adaptive Hashcash PoW: `SHA256(repeater_id || epoch_challenge || src_pubkey || nonce_pow)` with `k >= 8` leading zero bits (`~2 ms` on `nRF52840`), scaling to `k = 16` (`~150 ms`) when `disc_util_pct > 25%`.
  - Per-pubkey admission cap: `1` active session/token per `60 s` per pubkey.
  - Strict `RepTier` eviction order: `Unverified (0) < PowBacked (1) < Allowlisted (2)` (plus `PER_PUBKEY_QUOTA = 4`, `P0_PER_PUBKEY_QUOTA = 2`).
- **`RendezvousState` & Crystal-Drift Guard:**
  - Phases: `UnkeyedDiscovery` $\leftrightarrow$ `LocalWorkingSlot` $\rightarrow$ `SyncLostFallback` $\rightarrow$ `UnkeyedDiscovery`.
  - Pure integer guard equation:
    $$\text{guard\\_ms} = \frac{2 \cdot \text{ppm} \cdot \text{sync\\_elapsed\\_s}}{1000} + 2$$
  - Exceeding `max_guard_ms` (e.g., `62 ms` at `50 ppm / 600 s`) or `missed_beacons >= 3` transitions deterministically to `SyncLostFallback` $\rightarrow$ `UnkeyedDiscovery`.

### 1.2 Cold vs. Warm Persistent State & TTL Validation (`persistence.rs`)

| Storage Tier | Lifetime & Backing | Stored Records & Bounds | Wake / Reset Behavior |
|---|---|---|---|
| **`ColdState`** | Long-lived flash / NVS; survives `PowerDown` & runtime resets | `device_id`, `device_cert`, `owner_acl: DeviceOwnerAcl<8>`, `board_profile: BoardId`, `trust_roots: [[u8; 32]; 4]`, `min_allowed_suite: CipherSuite`, `monotonic_reboot_epoch: u32`, `config_epoch_floor: u16` | Never expires by TTL; `monotonic_reboot_epoch` **increments** on `DeepSleep`/`PowerDown` wake |
| **`WarmState`** | Retained SRAM / RTC / NVS cache with per-record `(issued_at_s: u64, ttl_s: u32)` | `cached_working_cell: Option<WorkingCellLease>` (`ttl_s <= 3600`)<br>`cached_scope_keys: [Option<ScopeKeyLease>; 8]` (`ttl_s <= 86400`)<br>`cached_phy_lease: Option<PhyLeaseEntry>` (`ttl_ms <= 4000`, **always expires across DeepSleep/PowerDown**)<br>`mmr_cursors: [Option<CellCursorEntry>; 12]` (`ttl_s <= 86400`)<br>`mailbox_slots` (`ttl_s <= 259200` = 72 h)<br>`neighbor_snr_cache` (`ttl_s <= 180`, **volatile: lost on DeepSleep**) | Validated by `restore_after_wake(cold, warm, wake_kind, rtc_valid, now_s)` |

> [!IMPORTANT]
> **Fail-Closed TTL Expiry Rule:** Every `WarmState` entry is evaluated by:
> `expired = !rtc_valid || now_s.saturating_sub(entry.issued_at_s) > entry.ttl_s as u64`.
> If `rtc_valid == false` (RTC power loss / cold boot), **all** time-bounded warm leases are immediately invalidated, `LocalWorkingSlot` is cleared, and the node deterministically starts in `UnkeyedDiscovery`.

On cold boot the agent discards in-flight TX, pending and active RX PHY leases, burst and control queues, partial bundle reassembly, and pending application and cursor retries before opening a fresh discovery window. Delivered event IDs and completed reconciliation cursors remain available. The strict `node_agent.qnt` ITF replay checks the transition with outstanding retries and verifies that the cursor and delivered events survive subsequent cold boots.

---

## 2. How It Fits Together

```mermaid
sequenceDiagram
    participant L as Leaf Node (Cold + Warm Store)
    participant A as Anchor Repeater (JoinAdmissionTable 64)

    Note over L: Power-on / Cold Boot (rtc_valid=false) → Warm leases invalidated
    L->>L: restore_after_wake() → phase = UnkeyedDiscovery, bump reboot_epoch
    A-->>L: 90 B SignedDiscoveryAdvert (868.100 MHz / 906.875 MHz)
    Note over A: Holds RX open for T_disc_dwell = 1,000 ms
    L->>L: Verify 64 B Ed25519 sig & compute k-bit PoW
    L->>A: JOIN_REQ (DeviceCert digest + PoW nonce + cap_bitmap)
    A->>A: Check RepTier & 1/60s pubkey quota
    A-->>L: JOIN_ACK (WorkingChannelLease ttl <= 3600s, epoch, tdma_phase)
    L->>L: Persist WorkingCellLease to WarmState → enter LocalWorkingSlot
```

---

## 3. Why It Is There & Why It Is Important

- **Prevents Discovery Channel DoS & Deaf-Repeater Deadlock:** Unkeyed discovery cannot rely on a secret PSK, so `JoinAdmissionTable` + adaptive PoW + `RepTier` eviction stop Sybil attackers from exhausting repeater SRAM while `T_disc_dwell` ensures single-radio repeaters actually hear `JOIN_REQ` replies.
- **Eliminates Stale Leases After Reboots:** Without explicit `ColdState` vs. `WarmState` separation and `(issued_at_s, ttl_s)` enforcement, a node waking after days in a drawer or after an RTC brownout trusts expired `WorkingCellLease` channels, stale `neighbor_snr_cache` entries, or old `PhyLease` channels—stranding itself offline or risking AEAD nonce reuse.

---

## 4. System Impact

- **Discovery Airtime:** `6` cells emitting `90 B` `SignedDiscoveryAdvert` every `360 s` on EU868 `h1.5` (`158.98 ms`) consumes **`0.265%`** of the `1%` sub-band (leaving `h1.7` `10%` untouched).
- **Discovery Join Latency:** `T_TTR <= 1` discovery interval (`~30–60 s` mean for open scopes; `1` RTT `JOIN_REQ`/`JOIN_ACK` inside `1,000 ms` dwell for gated cells).
- **SRAM:** `JoinAdmissionTable<64>` occupies `~4 KB` on anchors and is **excluded** from `LeafProtocolFootprint` via compile-time separation (`sram.rs`).

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/05-joining-warm-cold-persistence-and-ttls.md` | `SignedDiscoveryAdvert`, `JoinAdmissionTable`, `RendezvousState`, `ColdState`, `WarmState`, `restore_after_wake` |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | `check DiscoveryAndWorkingChannelSeparated`, `run witness_sleep_lock_and_discovery_handoff` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `warmCacheValid`, `warmLeaseTtlS`, `rtcValid`; actions `advanceCrystalDrift`, `recoverOnDiscovery`, `expireWarmState`, `wakeFromDeepSleep`; invariants `inv_warm_ttl_bounded`, `inv_deep_sleep_amnesia_safe`, `prop_rendezvous_no_deadlock` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_mailbox_per_pubkey_quota_anti_dos`, `proof_warm_cold_ttl_and_deep_sleep_amnesia_recovery` |
| **Part 3 — Rust Core & Sim** | `crates/meshanthrope-core/src/{discovery,persistence,mailbox,conformance}.rs`, `crates/mesh-sim/src/protocols.rs` | `SignedDiscoveryAdvert`, `JoinAdmissionTable`, `ColdState`, `WarmState`, `restore_after_wake`, `RendezvousState`, `quint_itf_conformance.rs` (`AdvanceCrystalDrift`, `RecoverOnDiscovery`, `WakeFromDeepSleep`) |
