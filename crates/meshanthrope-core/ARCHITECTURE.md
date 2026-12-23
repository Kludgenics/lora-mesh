# `meshanthrope-core` Architecture & Ownership Registry

Pure `#![no_std]`, zero-heap (`no alloc`), `#![forbid(unsafe_code)]`, zero-dependency protocol, reconciliation, identity, power, and regulatory compliance core shared identically between embedded MCU targets (`nRF52840`, `ESP32-S3`) and [`mesh-sim`](../mesh-sim/ARCHITECTURE.md). All physical radio I/O, wall-clock timers, flash drivers, and cryptographic primitive implementations (`CryptoHash`, `CryptoVerifier`, `AeadCipher` in [`meshanthrope-crypto`](../meshanthrope-crypto/ARCHITECTURE.md)) stay strictly outside this crate behind traits and the byte-only `NodeAgent` (`NodeInput` / `NodeOutput` / `OutputSink`) seam.

Follows the [repository architecture rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry) and [docs/Deicide.md](../../docs/Deicide.md).

**Single source of truth** — Wire constants, regulatory bounds, and protocol enums in [`src/`](src/lib.rs) are mechanically synchronized 1-to-1 against `formal/quint/*.qnt`, `formal/quint/traces/*.itf.json`, and `formal/alloy/*.als` by [`formal/verify_formal_sync.py`](../../formal/verify_formal_sync.py).

## Ownership & Responsibility Registry

| Responsibility / Resource | Authoritative Module & Symbol | Owned State | Writers | Callers / Readers / External Effects |
| --- | --- | --- | --- | --- |
| Crate root & `#![no_std]` / `#![forbid(unsafe_code)]` boundary | [`src/lib.rs`](src/lib.rs) | Stateless module root | None | Re-exports core domain modules to [`meshanthrope-crypto`](../meshanthrope-crypto/ARCHITECTURE.md) and [`mesh-sim`](../mesh-sim/ARCHITECTURE.md) |
| `<= 237 B` LoRa wire framing, beacons, `SyncCursorReq`, `AppUplink`, & multi-chunk `DataBundleReassembler` | [`src/codec.rs`](src/codec.rs) (`FrameHeader`, `HeaderProfile`, `MsgType`, `BeaconFrame`, `SyncCursorReq`, `AppUplinkHeader`, `DataBundleHeader`, `ChunkHeader`, `DataBundleReassembler`, `TransportAdapter`, `encode_frame`, `decode_frame`) | `DataBundleReassembler<BUF, MAX_CHUNKS>` owns bounded chunk bitmap, `bundle_id`, and reassembly buffer; encoders/decoders are stateless | `DataBundleReassembler::ingest_body` / `reset` called by `AnchorBeaconedAgent::on_rx_data_bundle` | `agent/{mod,rx,tx,sync,timers}.rs`, `crypto.rs`, `mesh-sim` agents |
| Semtech CSS LoRa & `(G)FSK` integer Time-on-Air math | [`src/toa.rs`](src/toa.rs) (`PhyModulation`, `SpreadingFactor`, `BandwidthKhz`, `CodingRate`, `phy_toa_us`, `phy_toa_ms_ceil`) | Stateless integer/fixed-point pure functions | None | `regulatory.rs`, `agent/{mod,rx,tx,sync,timers}.rs`, `mesh-sim` |
| Fail-closed EU868 (`h1.3`–`h1.7`) & US915 (`§15.247` FHSS / DTS) compliance gate & token buckets | [`src/regulatory.rs`](src/regulatory.rs) (`check_tx_legal`, `validate_rf_compliance`, `AirtimeTokenBucket`, `SimRegime`, `EuSubBand`, `UsMode`, `PhyLeaseState`, `select_tx_channel`, `legal_fhss_channels_for_phy`, `subband_or_ch_for_freq`) | Caller-owned `[AirtimeTokenBucket; 8]` (EU868) and `[AirtimeTokenBucket; 50]` (US915 dwell) + `PhyLeaseState` (`ext1`) | `AirtimeTokenBucket::advance_time_ms` and `check_tx_legal` (mutates `used_airtime_us` on legal admission; rolled back by `tx.rs` on `OutputSink` rejection) | `AnchorBeaconedAgent::transmit_mtu_frame`, `conformance::MeshNodeModel`, and `mesh-sim::SimEther` (`authorize_tx_at_freq`) |
| DTN `P0 > P1 > P2` airtime reserve bucket & priority queue | [`src/dtn.rs`](src/dtn.rs) (`Priority`, `AirtimeBucket`, `DtnPriorityQueue`, `P2_UTIL_SUPPRESS_PCT`, `DC_RESERVE_PCT`) | `AirtimeBucket` (`tokens_ms`, `capacity_ms`); `DtnPriorityQueue<N>` fixed ring of deferred items | `AnchorBeaconedAgent` (`handle_app_tx`, `timers.rs` `DtnDrain`) and `MeshNodeModel` | Enforces 30% `P0` SOS reserve and suppresses `P2` backfill when `util_pct >= 40%` |
| `MmrLog`, `Negentropy-LoRa (0x61)` range splitting & `MicroAnchorProxyPolicy` | [`src/reconcile.rs`](src/reconcile.rs) (`MmrLog`, `NegentropyStore`, `NegentropyStore::oldest_ts_delta_ms`, `select_newest_neg_mismatches`, `should_mark_neg_peer_converged`, `SyncItem`, `NegMode`, `NegRangeFp`, `NodeRoleKind`, `MicroAnchorProxyPolicy`, `encode_neg_mode1_with_skip`, `encode_neg_mode2`) | `MmrLog<W>` (`peaks: [Option<[u8; 32]>; 32]`, ring of `SyncItem`s, `head_seq`); `NegentropyStore<W>` sorted `(ts_delta_ms, id)` set; `MicroAnchorProxyPolicy` upstream binding | `AnchorBeaconedAgent` (`sync.rs`, `rx.rs`) and `MeshNodeModel` | Tier-1 anchors, 1-hop `MicroAnchor` proxies, and `MobileFerry` nodes; enforces 0-beacon, non-chaining 1-hop proxy rules and newest-first live-window Negentropy reconciliation |
| Isolated latest-wins mutable state plane (`POSITION_APP` / `NODEINFO_APP`) & 16-bucket dirty/rotating partial sync | [`src/state_plane.rs`](src/state_plane.rs) (`LatestStateTable`, `LatestStateSlot`, `StateUpsertOutcome`, `state_bucket_for_origin`, `STATE_PLANE_BUCKETS`) | `LatestStateTable<W>` (`slots`, `len`, `dirty_bucket_mask`, order-independent `state_fp`) | `AnchorBeaconedAgent` (`sync.rs`, `mod.rs` `cold_boot`) | Isolates high-frequency replaceable PLI state from `MmrLog<W>` so state churn never evicts immutable messages; drives `FLAG_BUNDLE_STATE_SYNC` dirty-batch + rotating 16-bucket post-beacon broadcasts and mixes `state_fp` into `BeaconFrame.cell_state_fp` |
| Generic schema-blind `RecordIndex`, `RecordEnvelope`, `BodyReq`/`BodyChunk` & true-LRU `ScopedRecordStore` | [`src/records.rs`](src/records.rs) (`RecordIndex`, `RecordIndex::encode_compact`, `decode_compact`, `RecordEnvelope`, `StorePolicy`, `RecordError`, `RecordStoreStats`, `ScopedRecordStore`, `BodyReq`, `BodyChunk`, `INLINE_BODY_MAX_LEN = 160`, `encode_inline_record`, `decode_inline_record`) | `ScopedRecordStore<MAX_RECORDS, ARENA_BYTES>` owns bounded slot table, contiguous copy-forward byte arena, monotonic latest-wins versions, tombstones, true LRU recency (`touch`/`get_lru`), and eviction counters | `ScopedRecordStore::{insert, get_lru, touch, clear}` called by `AnchorBeaconedAgent` (`tx.rs`, `rx.rs`) | Preserves `scope_id`, `kind`, `key`, `version`, `recipient_tag`, and opaque record bodies end-to-end across anchors, ferries, and leaves with `10..=27 B` compact bundle headers and `<= 160 B` inline broadcast bodies; schema codecs live in [`meshanthrope-apps`](../meshanthrope-apps/ARCHITECTURE.md) |
| Repeater anti-DoS mailbox quota & `recipient_hint` Bloom filters | [`src/mailbox.rs`](src/mailbox.rs) (`MailboxSlot`, `RepTier`, `insert_mailbox_generic`, `drain_mailbox_epoch`, `RecipientBloom64`, `RecipientBloom640`) | Caller-owned `[MailboxSlot; N]` and `RecipientBloom64` / `RecipientBloom640` bitsets | `insert_mailbox_generic`, `RecipientBloom64::insert` inside `agent/rx.rs`; `drain_mailbox_epoch` in `agent/sync.rs` (`on_post_beacon_broadcast`) | HilltopAnchor per-epoch uplink admission (`PER_PUBKEY_QUOTA = 4`, `P0_PER_PUBKEY_QUOTA = 2`, lowest-`RepTier` eviction), epoch drain after broadcast, and 32 B extended beacons |
| Separated `DeviceId` / `OwnerId` certificates, $M$-of-$N$ `DeviceOwnerAcl`, & remote owner control | [`src/identity.rs`](src/identity.rs) (`DeviceId`, `OwnerId`, `OwnerRole`, `DeviceCert`, `OwnerDeviceBinding`, `DeviceOwnerAcl`, `OwnerControlCmd`, `ControlAction`, `authorize_owner_command`, `CryptoVerifier`, `CryptoHash`) | `DeviceOwnerAcl` (`owners`, `threshold`, `acl_epoch`, `last_cmd_seq`); `CryptoVerifier` and `CryptoHash` delegate primitive execution to caller | `DeviceOwnerAcl::{add_owner, revoke_owner}`, `authorize_owner_command` | `persistence::ColdState`, `conformance::MeshNodeModel`, `meshanthrope-crypto` (`RustCryptoProvider`) |
| Scoped AEAD (`25 B` AAD), suite downgrade rejection, `RebootNonceGuard`, replay window & `KemHandshakeBuffer` | [`src/crypto.rs`](src/crypto.rs) (`ScopeTag`, `IngressDomain`, `CipherSuite`, `AeadCipher`, `RebootNonceGuard`, `ReplayWindow`, `KemHandshakeBuffer`, `authorize_crypto_envelope`, `validate_suite_negotiation`, `build_scoped_aad`, `seal_frame_header`, `open_frame_header`) | `RebootNonceGuard` (`reboot_epoch`, `msg_counter`), `ReplayWindow` (64-pkt bitmap), `KemHandshakeBuffer` (`ext3`); delegates cipher math to `AeadCipher` | `AnchorBeaconedAgent` (`tx.rs`, `rx.rs`, `cold_boot`) and owning session callers | `AnchorBeaconedAgent` seals/opens `HeaderProfile::ScopedAead` frames (`proto_ver == 2`) using registered `scope_keys`; opaque anchors without keys fail closed |
| Unkeyed regional discovery, Hashcash PoW, `JoinAdmissionTable`, crystal-drift `RendezvousState` & missed-beacon wake owner, & `ConfigEpochFsm` | [`src/discovery.rs`](src/discovery.rs) (`RendezvousPhase`, `RendezvousState`, `LeafBeaconWakeDecision`, `RendezvousState::evaluate_leaf_beacon_wake`, `SignedDiscoveryAdvert`, `JoinReq`, `JoinAck`, `JoinAdmissionTable`, `ConfigEpochFsm`, `verify_join_pow`, `solve_join_pow`, `drift_guard_ms`) | `JoinAdmissionTable<P>` peer admission slots (`admit`, `lookup_tier`); `RendezvousState` (`phase`, `drift_accum_ms`, `missed_beacons`); `ConfigEpochFsm` two-phase epoch state | `AnchorBeaconedAgent` (`rx.rs`, `tx.rs`, `timers.rs`) and `MeshNodeModel` | Governs canonical `JoinReq`/`JoinAck` codecs, Hashcash PoW verification, `SignedDiscoveryAdvert` Ed25519 checks, `RepTier` derivation, sleepy-leaf missed-beacon recovery/failover, and two-phase channel rollout |
| `ColdState` vs. `WarmState` persistence & post-wake TTL validation | [`src/persistence.rs`](src/persistence.rs) (`ColdState`, `WarmState`, `WorkingCellLease`, `TtlLeaseMeta`, `WakeKind`, `restore_after_wake`) | `ColdState` (flash-backed identity/certs/ACL/epochs); `WarmState` (RTC-retained `WorkingCellLease` & session hints) | `restore_after_wake`, `WarmState::reap_expired`, `AnchorBeaconedAgent::cold_boot` | `AnchorBeaconedAgent` (`mod.rs`, `rx.rs`, `tx.rs`) and `MeshNodeModel` |
| MCU `PowerState` hierarchy, `SleepLockTable`, & deep-sleep amnesia | [`src/power.rs`](src/power.rs) (`PowerState`, `SleepLockKind`, `SleepLockTable`, `GpioHoldProfile`, `apply_deep_sleep_amnesia`) | `SleepLockTable<N>` active TTL-bounded sleep locks computing minimum-needed-now `PowerState` | `RadioController` (via `agent/radio_power.rs`) and `MeshNodeModel` | `AnchorBeaconedAgent`, `mesh-sim::NodeRadioState` |
| Hardware board datasheet current & radio profiles | [`src/boards.rs`](src/boards.rs) (`BoardTarget`, `BoardPowerProfile`, `RadioChipKind`) | Stateless `const` hardware electrical/radio tables for 6 boards (XIAO nRF52840/ESP32-S3, Heltec V3, RAK4631, T-Beam, T-Echo) | None | `AnchorAgentConfig`, `identity::DeviceCert`, `mesh-sim::NodeRadioState` battery integration |
| ULP coprocessor passive beacon fingerprint gate | [`src/ulp.rs`](src/ulp.rs) (`RtcBeaconCache`, `UlpWakeDecision`, `evaluate_ulp_beacon_check`) | `RtcBeaconCache` (`cell_id`, `cached_state_fp`, `last_epoch`) | `evaluate_ulp_beacon_check` and `AnchorBeaconedAgent` (`rx.rs`) | Keeps main MCU core in `WarmSleep`/`DeepSleep` when beacon `cell_state_fp`, `epoch`, and `recipient_hint` show zero work |
| Oscillator-aware RC calibration & local-group timeslot wake scheduling | [`src/rtc_margin.rs`](src/rtc_margin.rs) (`RtcMarginEstimator`, `CalibratedGuardState`, `ClockSource`, `LocalGroupSchedule`, `RC_CALIBRATED_FLOOR_PPM`, `RC_STOCK_FALLBACK_PPM`) | `RtcMarginEstimator` (order-statistic histogram + glitch/gap fail-closed state); `LocalGroupSchedule` (group period, offset, phase resync) | `AnchorBeaconedAgent` (`observe_rc_calibration`, `join_local_group_schedule`, `resync_local_group_phase`, `timers.rs` `LocalGroupWake`, `rx.rs`) | Tightens calibrated internal RC guard bands under `1%` (`5,000 ppm` floor vs. `70,000 ppm` uncalibrated fallback) and re-locks peer-to-peer local group wake slots without requiring a hilltop anchor |
| Unified `RadioController` power/mode/sleep-lock FSM | [`src/agent/radio_power.rs`](src/agent/radio_power.rs) (`RadioController`, `RadioPowerState`, `RxKind`, `RxWindow`, `CadWakeToken`, `CompletedTx`, `AuxSleepLockKind`, `PowerEvalContext`) | Private `state: RadioPowerState<TxMeta, RxMeta>` + `SleepLockTable<8>` | Sole writer of `AnchorBeaconedAgent` radio mode transitions (`try_bootstrap_always_on`, `open_rx`, `arm_cad`, `commit_tx_started`, `complete_tx`, `enter_low_power`, `reset_for_cold_boot`) | Composed inside `VolatileRadioState` in [`src/agent/mod.rs`](src/agent/mod.rs); enforces output-acceptance-before-commit |
| `NodeAgent` trait seam, `AnchorBeaconedAgent` composition & lifecycle | [`src/agent/mod.rs`](src/agent/mod.rs) (`NodeAgent`, `NodeInput`, `NodeOutput`, `UplinkDeliveryStatus`, `OutputSink`, `AgentOutputBuf`, `TimerId`, `TxId`, `BurstId`, `AnchorAgentConfig`, `AnchorBeaconedAgent`, `PhyLeaseToken`, `pending_gap_count`) | Top-level agent struct owning config, radio, regulatory buckets, DTN queue, `MmrLog`, `NegentropyStore`, `tracked_anchors`, `neighbors`, `reassemblers`, `mailbox`, `cold`/`warm` (`54` fields; scheduled for sub-owner split per [docs/Deicide.md](../../docs/Deicide.md)) | `new`, `reset_with_config`, `bootstrap`, `cold_boot`, `NodeAgent::step` | [`mesh-sim`](../mesh-sim/ARCHITECTURE.md) (`AnchorBeaconedSimAgent`), `node_agent_itf_conformance`, future MCU firmware; surfaces read-only UI feedback (`HistoryGap`, `RecordBodyMissing`, `UplinkStatus`) |
| Inbound RF frame dispatch, anchor selection, batch cursor & `MicroAnchor` proxy forwarding | [`src/agent/rx.rs`](src/agent/rx.rs) (`PeerTxLease`, `AnchorBeaconedAgent::handle_radio_rx` and `on_rx_*` handlers) | Mutates `AnchorBeaconedAgent` (`tracked_anchors`, `neighbors`, `reassemblers`, `mmr`, `neg`, `mailbox`, `ulp_cache`, `radio`) | `NodeAgent::step(NodeInput::RadioRx)` | Processes `Beacon`, `DiscoveryAdvert`, `JoinReq`, `JoinAck`, `SyncCursorReq`, `DataBundle`, `NegSyncFrame`, `DirectP2p`, `AppUplink` |
| `MmrLog`/`NegentropyStore` item recording, `SyncCursorReq` emission & chunked `ActiveBurst` preparation | [`src/agent/sync.rs`](src/agent/sync.rs) (`record_item_in_mmr`, `send_sync_cursor_req`, `start_bundle_burst`, `pump_burst_frame`, `compute_packed_batch_end_seq`, `coalesce_cursor_seq`, `resolve_cursor_reply_base`, `CoalesceWindow`, `SINGLE_FRAME_BUNDLE_PAYLOAD_MAX`) | Mutates `mmr`, `neg`, `item_meta`, `radio.pending_burst`, `radio.pending_coalesce` | `rx.rs`, `tx.rs`, `timers.rs` | Drives single-frame atomic `DATA_BUNDLE` cursor replies (omitting `ChunkHeader` when `<= 209 B`, per-chunk sparse fallback, max-information-gain broadcast coalesced flush), unlimited-origin `item_meta` latest-wins superseding, and Negentropy pushes |
| `PhyLeaseToken`-gated RF transmission, `check_tx_legal` rollback, control queue & `AppTx` admission | [`src/agent/tx.rs`](src/agent/tx.rs) (`try_transmit_frame`, `send_beacon_frame`, `pump_queues`, `send_join_req`, `handle_app_tx`, `send_link_ack`) | Mutates `eu_buckets`, `us_dwell_buckets`, `fhss_hop_cursor`, `dtn_bucket`, `dtn_queue`, `pending_uplinks`, `deferred_items`, `radio.ctrl`, `radio.ctrl_queue` | `NodeAgent::step(NodeInput::AppTx)` and internal TX callers | Sole path emitting `NodeOutput::RadioTx`; rolls back bucket charge and hop cursor if `OutputSink::push` rejects |
| Protocol timer & `TxDone` / `CadActivity` handlers | [`src/agent/timers.rs`](src/agent/timers.rs) (`handle_timer`, `handle_tx_done`, `handle_cad_activity`, `evaluate_cursor_sync_timeout`, `CursorTimeoutDecision`) | Advances beacon ticks, discovery scans, cursor retries/alligator cooldowns, `BurstPump`, `InterAnchorSync`, `FerrySync`, `DtnDrain`, `SleepLockReap`, `ActiveChatEnd`, `LocalGroupWake` | `NodeAgent::step(NodeInput::{Timer, TxDone, CadActivity})` | Coordinates post-TX `RxPhyLease` arming, `PostBeaconBroadcast`, forward-progress-aware `CursorSyncTimeout`, active-chat continuous `RxListen` hold expiry, local-group timeslot wakes, and low-power sleep re-entry |
| Agent unit tests & shared Kani symbolic fixtures | [`src/agent/tests.rs`](src/agent/tests.rs), [`src/agent/kani_fixtures.rs`](src/agent/kani_fixtures.rs) | Test-only / `cfg(any(kani, test))` symbolic builders | None (test/proof harness support) | Exercised by `cargo test -p meshanthrope-core` and [`src/kani_proofs.rs`](src/kani_proofs.rs) |
| Compile-time MCU SRAM footprint budgets | [`src/sram.rs`](src/sram.rs) (`LeafProtocolFootprint`, `AnchorProtocolFootprint`, `NRF52840_*_CAP_BYTES`, `NRF52840_LEAF_AGENT_RECORD_CAP_BYTES`, `ESP32S3_ANCHOR_CAP_BYTES`) | Stateless `const` `size_of` assertions | Compile-time evaluation | Fails `cargo check` if core structs or `ScopedRecordStore` exceed `16/20/24/28/36/72 KB` ceilings |
| Quint `lora_reconcile.qnt` deterministic conformance model | [`src/conformance.rs`](src/conformance.rs) (`MeshNodeModel`, `MeshClusterModel`, `ConformanceAction`) | `MeshClusterModel` (`8` `MeshNodeModel` instances) | `MeshClusterModel::step(ConformanceAction)` | Replays zero-wildcard Quint ITF traces in `tests/quint_itf_conformance.rs` and `mesh-sim/tests/quint_sim_conformance.rs` |
| Bounded CBMC formal proof suite | [`src/kani_proofs.rs`](src/kani_proofs.rs) | `cfg(kani)` proof harnesses | None | Verified via `cargo kani -p meshanthrope-core --harness-timeout 30s` |

### Shared Policy vs. Role Mechanics

- **Single binary protocol engine across 4 node roles**: `NodeRoleKind` (`HilltopAnchor`, `MicroAnchor`, `MobileFerry`, `BatteryLeaf`) drives role rules inside one `#![no_std]` core (`HilltopAnchor` beacons + Negentropy; `MicroAnchor` 0-beacon, non-chaining 1-hop proxy; `MobileFerry` opportunistic `FerrySync`; `BatteryLeaf` slotted/CAD sleep + `SyncCursorReq`).
- **Typed PHY lease capability**: Non-`base_phy` transmission in [`src/agent/tx.rs`](src/agent/tx.rs) requires an explicit `PhyLeaseToken` (`Discovery` on `discovery_freq_hz`, live `Peer(PeerTxLease)` minted from an addressed `MicroAnchor` pull in [`src/agent/rx.rs`](src/agent/rx.rs), `ScheduledBackbone { phy }` minted only inside an active `HilltopAnchor` fast-backbone window when `enable_fast_backbone` is enabled, `ConcentratorUplink { phy, freq_hz }` negotiated via `FLAG_BEACON_CONCENTRATOR` with SX1302 silicon tiers + closed-loop ADR/TPC `encode_concentrator_adr_tpc`/`decode_concentrator_adr_tpc`, or `ConcentratorRx1 { phy, freq_hz }` minted exclusively by an `is_concentrator` hilltop anchor replying to an off-channel leaf uplink), preventing unilateral PHY switches at compile time.
- **Orthogonal combinatorial sync flags (`AnchorAgentConfig`)**: `enable_inter_anchor_state_sync` (16-bucket `LatestStateTable` inter-anchor broadcasts), `enable_fast_backbone` (synchronized `ShortTurbo`/`FSK_50K` broadcast backbone windows), and `enable_sync_circuit` (interest-bloom priority elevation & off-circuit deprioritization), plus EU868 alternating `h1.6` (`+27 dBm`) discovery fallback and ToA-scaled `uplink_ack` / `PostBeaconSnoop` listen windows.

## Architecture Diagram

```mermaid
flowchart TB
    Host["SimEther / MCU Embassy Firmware"] -->|"NodeInput (Timer, AppTx, RadioRx, TxDone, CadActivity)"| Agent["agent::AnchorBeaconedAgent"]
    Agent -->|"NodeOutput via OutputSink (RadioTx, SetRadioMode, SetTimer, AppDeliver)"| Host

    subgraph AgentCore["AnchorBeaconedAgent Composition (src/agent/)"]
        Rx["rx.rs (Inbound Dispatch & PeerTxLease)"]
        Sync["sync.rs (MMR/Negentropy & ActiveBurst)"]
        Timers["timers.rs (Timers, TxDone, CadActivity)"]
        Tx["tx.rs (PhyLeaseToken & check_tx_legal Gate)"]
        RC["radio_power::RadioController (RadioPowerState + SleepLockTable)"]
    end

    Agent --> Rx
    Agent --> Timers
    Rx --> Sync
    Timers --> Sync
    Sync --> Tx
    Rx --> Tx
    Tx --> RC
    Timers --> RC

    subgraph DomainModules["Domain Primitives (src/)"]
        Codec["codec.rs (<=237B Wire Framing & Chunking)"]
        Reg["regulatory.rs (EU868/US915 check_tx_legal) + toa.rs"]
        Dtn["dtn.rs (P0>P1>P2 AirtimeBucket & Queue)"]
        Rec["reconcile.rs (MmrLog, NegentropyStore, MicroAnchorProxyPolicy) + state_plane.rs (LatestStateTable) + records.rs (ScopedRecordStore)"]
        Disc["discovery.rs + persistence.rs + power.rs + ulp.rs + boards.rs + rtc_margin.rs"]
        Sec["identity.rs + crypto.rs + mailbox.rs"]
        Sram["sram.rs (Const SRAM Assertions)"]
    end

    Rx --> Codec
    Tx --> Codec
    Tx --> Reg
    Tx --> Dtn
    Sync --> Rec
    Rx --> Disc
    Rx --> Sec
    RC --> Disc

    CryptoTrait["External CryptoHash / CryptoVerifier / AeadCipher (meshanthrope-crypto)"] -.-> Sec
    CryptoTrait -.-> Rec
    Quint["conformance.rs (MeshNodeModel / Quint ITF)"] --> DomainModules
```

## Stateful Flow Lifecycles

### `RadioController` & TX/RX Lease State Machine (`src/agent/radio_power.rs`, `src/agent/tx.rs`)

```mermaid
stateDiagram-v2
    [*] --> LowPower : "BatteryLeaf cold/warm boot (DeepSleep / WarmSleep)"
    [*] --> IdleAlwaysOnRx : "Mains infra bootstrap (try_bootstrap_always_on)"

    LowPower --> CadArmed : "arm_cad (acquires CadWorArmed lock)"
    CadArmed --> RxWindowOpen : "CadActivity + CadWakeToken"
    CadArmed --> LowPower : "CadPoll timeout -> enter_low_power"

    LowPower --> RxWindowOpen : "open_rx (BeaconTick / DiscoveryScan / SyncCursorReq)"
    RxWindowOpen --> LowPower : "window expired & no active locks -> enter_low_power"

    LowPower --> Transmitting : "transmit_mtu_frame accepted by check_tx_legal & OutputSink"
    RxWindowOpen --> Transmitting : "transmit_mtu_frame accepted"
    IdleAlwaysOnRx --> Transmitting : "transmit_mtu_frame accepted"

    Transmitting --> RxWindowOpen : "TxDone(matching TxId) with then_listen RxPhyLease or active window"
    Transmitting --> IdleAlwaysOnRx : "TxDone(matching TxId) on Mains node"
    Transmitting --> LowPower : "TxDone(matching TxId) on Battery node with no remaining window"

    Transmitting --> LowPower : "cold_boot() / reset_with_config() clears volatile TX/RX/lease/burst state atomically"
    RxWindowOpen --> LowPower : "cold_boot() / reset_with_config()"
```

### Commit-After-Acceptance & Rollback Rules

| Boundary | Rejection Condition | State Rollback / Preservation Guarantee |
| --- | --- | --- |
| `transmit_mtu_frame` ([`src/agent/tx.rs`](src/agent/tx.rs)) | `check_tx_legal` returns `Err` | `legal_tx_blocked` incremented; `OutputSink` untouched; `RadioController` stays in prior RX/sleep state |
| `transmit_mtu_frame` ([`src/agent/tx.rs`](src/agent/tx.rs)) | `OutputSink::push(NodeOutput::RadioTx)` returns `false` | Charged EU868/US915 `used_airtime_us` and `fhss_hop_cursor` restored to pre-call values; `dtn_bucket` restored in `handle_app_tx`; queued `ctrl_queue` / `ActiveBurst` item retained for retry; `radio_output_rejected` incremented |
| `RadioController` ([`src/agent/radio_power.rs`](src/agent/radio_power.rs)) | `OutputSink::push(NodeOutput::SetRadioMode)` returns `false` | `RadioPowerState` and `SleepLockTable` remain unchanged |
| `cold_boot` / `reset_with_config` ([`src/agent/mod.rs`](src/agent/mod.rs)) | Power-down cold boot or hard reset | Clears `VolatileRadioState` (`ctrl`, `ctrl_queue`, `pending_burst`, `pending_coalesce`, `post_beacon`, `cad_cooldown`), invalidates `WarmState` on cold boot, bumps `monotonic_reboot_epoch`, and re-enters `UnkeyedDiscovery` |

## Invariants & Verification Evidence

| Invariant | Enforcement Mechanism | Evidence | Gaps & Planned Deicide Follow-Ups |
| --- | --- | --- | --- |
| `#![no_std]`, zero heap, `#![forbid(unsafe_code)]`, integer-only compliance/ToA math | Crate attributes, zero production dependencies in [`Cargo.toml`](Cargo.toml) | `cargo clippy --workspace --all-targets -- -D warnings`, [`src/lib.rs`](src/lib.rs) | None |
| `<= 237 B` (`MAX_INNER_MTU`) wire codec bounds, `AppUplink`/`Beacon`/`DataBundle` roundtrips, and chunk reassembly bounds | `MtuFrame` private boundary constructor + checked decoders in [`src/codec.rs`](src/codec.rs) | Kani harnesses `proof_frame_codec_237b_roundtrip_no_panic`, `proof_app_uplink_and_ts_prio_roundtrip`, `proof_beacon_codec_roundtrip_no_panic`, `proof_databundle_chunk_reassembly_237b_bounds` in [`src/kani_proofs.rs`](src/kani_proofs.rs) | `encode_frame` currently writes unkeyed `compute_header_binding_bytes` trailers instead of requiring `crypto.rs` `AeadCipher` sealing ([docs/Deicide.md](../../docs/Deicide.md) Item 4) |
| Fail-closed EU868 (`h1.3`–`h1.7`) & US915 (`400 ms` FHSS / `500 kHz` DTS) `check_tx_legal` + sink-rejection bucket rollback | Fixed-point checks in [`src/regulatory.rs`](src/regulatory.rs) + rollback in [`src/agent/tx.rs`](src/agent/tx.rs) | Kani regulatory & TX rollback proofs in [`src/kani_proofs.rs`](src/kani_proofs.rs), Alloy [`lora_regulatory_policy.als`](../../formal/alloy/lora_regulatory_policy.als), `agent/tests.rs` | None |
| Non-`base_phy` TX requires peer/discovery `PhyLeaseToken`; `RadioController` sleep locks prevent premature sleep; `cold_boot` clears volatile radio/active-chat/local-group state; `RtcMarginEstimator` fails closed to 7% stock RC on glitch; sleepy leaves never silently stall on missed beacons | Private `RadioController` FSM + `PhyLeaseToken` + `CadWakeToken` + `ClockSource` + `RtcMarginEstimator` + `RendezvousState::record_missed_beacon` | Kani radio/lease/cold-boot, `proof_rtc_margin_and_local_group_schedule_bounds`, & `proof_sleepy_leaf_missed_beacon_recovery_no_silent_stall` proofs in [`src/kani_proofs.rs`](src/kani_proofs.rs), `agent::tests::{active_chat_window_holds_rx_listen_and_returns_to_deep_sleep_on_expiry_and_reset, local_group_schedule_wakes_with_calibrated_rc_under_one_percent_and_resyncs_phase, sleepy_leaf_missed_beacon_triggers_proactive_cursor_sync_and_bounded_failover}`, Quint [`node_agent.qnt`](../../formal/quint/node_agent.qnt) + [`tests/node_agent_itf_conformance.rs`](tests/node_agent_itf_conformance.rs) | `AnchorBeaconedAgent` still holds 54+ fields in one struct across `agent/*.rs` ([docs/Deicide.md](../../docs/Deicide.md) Item 1) |
| `MMR-Cursor`, `Negentropy-LoRa (0x61)`, `LatestStateTable` & `ScopedRecordStore` (`RecordIndex`, compact bundle codec, `BODY_REQ`/`BODY_CHUNK`, true LRU, latest-wins & tombstones) | [`src/reconcile.rs`](src/reconcile.rs) + [`src/state_plane.rs`](src/state_plane.rs) + [`src/records.rs`](src/records.rs) + contiguous `pending_batches` cursor in [`src/agent/rx.rs`](src/agent/rx.rs) | Kani proofs (`proof_record_index_codec_roundtrip_and_bounds`, `proof_scoped_record_store_latest_wins_monotonic`, `proof_scoped_record_store_arena_compaction_and_eviction`, `proof_compact_record_index_roundtrip_and_lru`, `proof_latest_state_table_monotonic_dirty_and_clear`) in [`src/kani_proofs.rs`](src/kani_proofs.rs), [`tests/wire_sync_flaw_witnesses.rs`](tests/wire_sync_flaw_witnesses.rs), Alloy [`lora_topology_and_bridge.als`](../../formal/alloy/lora_topology_and_bridge.als), Quint [`lora_reconcile.qnt`](../../formal/quint/lora_reconcile.qnt) & [`scoped_records.qnt`](../../formal/quint/scoped_records.qnt) | Multi-node `lora_reconcile.qnt` still replays `MeshNodeModel` rather than `AnchorBeaconedAgent` sub-owners ([docs/Deicide.md](../../docs/Deicide.md) Item 2); inter-anchor 16-bucket `LatestStateTable` reconciliation pending follow-up |
| Separated `DeviceId`/`OwnerId`, $M$-of-$N$ `DeviceOwnerAcl`, live `ScopedAead` sealing/opening, `SignedDiscoveryAdvert` Ed25519 + `JoinReq` PoW verification, & `JoinAdmissionTable` `RepTier` derivation | [`src/identity.rs`](src/identity.rs), [`src/crypto.rs`](src/crypto.rs), [`src/discovery.rs`](src/discovery.rs), [`src/mailbox.rs`](src/mailbox.rs), [`src/agent/rx.rs`](src/agent/rx.rs) | Kani identity/crypto/mailbox proofs in [`src/kani_proofs.rs`](src/kani_proofs.rs), `agent::tests::scoped_aead_opaque_anchor_and_join_pow_admission`, Alloy `DeviceIdDistinctFromOwnerId` & `OpaqueRepeaterIsolation` | `MsgType::{OwnerControl, KemHandshake, ConfigEpoch, MailboxIndex}` wire dispatch remains for a follow-up slice |
| Compile-time MCU SRAM caps (`16/24/28/36/72 KB`) | `const` assertions in [`src/sram.rs`](src/sram.rs) | `cargo test -p meshanthrope-core sram` + `proof_sram_budgets_and_ulp_wake_boundary` | `sram.rs` asserts proxy structs and `AnchorBeaconedAgent<16, _>`, whereas `mesh-sim` instantiates `AnchorBeaconedAgent<512, _>` for both leaves and anchors ([docs/Deicide.md](../../docs/Deicide.md) Item 11) |
