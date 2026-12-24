# `mesh-sim-scoring` Architecture & Ownership Registry

Dependency-minimal, `#![forbid(unsafe_code)]` simulator scoring kernel extracted from [`mesh-sim`](../mesh-sim/ARCHITECTURE.md) (`MA-41`) so bounded `< 30 s` (`~1 s`) Kani CBMC harnesses prove the exact production recipient-eligibility, duplicate-receipt idempotence, `f64` percentage bounds, monotonic `RecordIndex.version` freshness precedence, and right-censored `AoI95` censoring rules without compiling heavy Parquet/HTTP simulator dependencies.

Follows the [repository architecture rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry) and [docs/Deicide.md](../../docs/Deicide.md).

**Single source of truth** — Record kind tags (`KIND_POSITION = 4`) and latest-wins record policy flags (`RECORD_FLAG_LATEST_WINS = 0x40`) originate from [`meshanthrope-apps`](../meshanthrope-apps/ARCHITECTURE.md) and [`meshanthrope-core`](../meshanthrope-core/ARCHITECTURE.md). All recipient-eligibility, version-precedence, `f64` ratio calculation, and right-censored `AoI95` rank rules live once in [`src/lib.rs`](src/lib.rs) and are delegated to directly by [`mesh-sim/src/scoped_scoring.rs`](../mesh-sim/src/scoped_scoring.rs).

## Ownership & Responsibility Registry

| Responsibility / Resource | Authoritative Module & Symbol | Owned State | Writers | Callers / Readers / External Effects |
| --- | --- | --- | --- | --- |
| Authoritative recipient eligibility, event score classification, `f64` ratio calculation, version-precedence freshness, & right-censored `AoI95` rank | [`src/lib.rs`](src/lib.rs) (`RecipientCheckInput`, `RecipientDisposition`, `classify_recipient`, `EventClassInput`, `EventScoreClass`, `classify_event`, `VersionStamp`, `is_version_newer_or_equal`, `is_same_effective_version`, `FreshnessOutcome`, `evaluate_pair_freshness`, `aoi_p95_rank_index`, `ratio_pct`, `bit_has`) | Stateless pure transition & evaluation kernel (zero mutable state) | None | Delegated to by [`mesh-sim/src/scoped_scoring.rs`](../mesh-sim/src/scoped_scoring.rs) and verified directly by [`src/proofs.rs`](src/proofs.rs) |
| Bounded `< 30 s` Kani CBMC proof harnesses & `kani::cover!` non-vacuity checks | [`src/proofs.rs`](src/proofs.rs) (`proof_recipient_eligibility_partition_and_exclusions`, `proof_delivery_idempotence_bounds_and_f64_ratios`, `proof_freshness_version_precedence_and_conservation`, `proof_aoi_p95_right_censoring_and_no_overflow`, `proof_position_sample_cutoff_and_missing_version`, `proof_recipient_freshness_isolation`, `proof_wire_key_version_semantics`, `proof_three_update_fold_equivalence`, `proof_version_total_preorder_and_mixed_key_isolation`, `proof_inductive_position_sample_and_delivery_counts_step`, `proof_injective_identity_mapper_collision_freedom_and_conservation`, `proof_cohort_allocation_conservation_and_preset_counts`, `proof_generator_flag_conflicts_and_mtu_fit`) | Compile-time `#[cfg(kani)]` verification module | None | Enforced by [`formal/verify_formal_sync.py`](../../formal/verify_formal_sync.py) (`SIM_SCORING_KANI` floor `= 13`) and `cargo kani -p mesh-sim-scoring` |
| Cohort population allocation, CLI generator flag validation, & cross-adapter wire-fit preflight (`MA-42`) | [`src/cohorts.rs`](src/cohorts.rs) (`CohortAllocationInput`, `CohortCounts`, `CohortAllocationError`, `allocate_cohort_counts`, `BenchmarkGeneratorFlags`, `GeneratorMode`, `GeneratorFlagError`, `validate_benchmark_generator_flags`, `RecordWireFitInput`, `WireFitError`, `validate_encoded_record_fit`) | Stateless pure validation & allocation kernel (zero mutable state) | None | Delegated to by [`mesh-sim/src/cohorts.rs`](../mesh-sim/ARCHITECTURE.md) and [`mesh-sim/src/main.rs`](../mesh-sim/src/main.rs); verified by `proof_cohort_allocation_conservation_and_preset_counts` and `proof_generator_flag_conflicts_and_mtu_fit` |
| Pair counting and per-receiver position samples | [`src/lib.rs`](src/lib.rs) (`DeliveryCounts`, `PositionUpdate`, `PositionSample`, `receipt_visible`) | Fresh saturating counters per report and two version maxima per eligible receiver/key/tick (`RecipientDisposition` is `#[repr(u8)]` `1 B`) | `observe` / `observe_update` on each owner | Simulator supplies unique pairs and discards scratch after scoring. No persistence, async completions or output backpressure. |
| Injective trace-replay identity mapper, exclusion accounting, payload-length validator, & audience attribution (`MA-47`) | [`src/replay.rs`](src/replay.rs) (`InjectiveNodeMap`, `map_raw_node_injective`, `lookup_destination_injective`, `validate_replay_payload_len`, `is_control_plane_portnum`, `ReplayAudienceAttribution`, `ReplayExclusionCounts`, `PayloadLenBucket`, `BROADCAST_NODE_ID`) | Private `bindings: Vec<Option<u32>>` + `bound_len` inside `InjectiveNodeMap`; stateless slice-based transition owners verified directly by Kani | `map_raw_node_injective` / `InjectiveNodeMap::map_origin` / `ReplayExclusionCounts::record` | Delegated to by [`mesh-sim/src/trace_replay.rs`](../mesh-sim/ARCHITECTURE.md) and verified by `proof_injective_identity_mapper_collision_freedom_and_conservation` |

## Architecture Diagram

```mermaid
flowchart LR
    Core["meshanthrope-core (RECORD_FLAG_LATEST_WINS, MAX_LORA_PAYLOAD_BYTES)"] --> Scoring["mesh-sim-scoring::src/lib.rs (Eligibility, Freshness, AoI95, f64 Ratios)"]
    Core --> Replay["mesh-sim-scoring::src/replay.rs (InjectiveNodeMap, Exclusions, Attribution)"]
    Apps["meshanthrope-apps (KIND_POSITION)"] --> Scoring
    Scoring --> Proofs["src/proofs.rs (13 Kani CBMC Harnesses + kani::cover!)"]
    Replay --> Proofs
    Cohorts["mesh-sim-scoring::src/cohorts.rs (Allocation, Flag Validation, Wire-Fit Preflight)"] --> Proofs
    Cohorts --> SimCohorts["mesh-sim::cohorts & main.rs"]
    Scoring --> Sim["mesh-sim::scoped_scoring (AudienceMetadata & ScopedAudienceIndex)"]
    Replay --> SimReplay["mesh-sim::trace_replay (Canonical JSONL / Snappy Parquet Loader)"]
```

## Stateful Flow Lifecycles

### Event & Recipient Scoring Decision Table (`src/lib.rs`)

| Stage | Condition | Output / Guarantee |
| --- | --- | --- |
| Horizon & Adversary Gate | `tx_time_ms >= horizon_ms \|\| origin_is_adversary` | `EventScoreClass::Excluded` and `RecipientDisposition::Excluded` (`0` denominator, `0` numerator, excluded from freshness). |
| Event Schema Gate | Explicit wire `record_kind == Some(k)` vs. legacy unindexed `None` | When `record_kind` is `Some(k)`, wire schema is authoritative (`k == KIND_POSITION` -> `LatestWinsPosition`; `(record_flags & RECORD_FLAG_LATEST_WINS) != 0` -> `LatestWinsNonPosition`; else `ImmutableMessage`), ignoring stale fallback flags. Fallback `portnum` / `is_pli` flags apply only when `record_kind` is `None`. |
| Recipient Gate | `candidate_idx == origin_idx \|\| !candidate_is_app_leaf` | `RecipientDisposition::Excluded` (excludes sender, repeaters, spammers, and `WorkloadPassive` relays). |
| Audience Match | Directed `Some(dest)` (`candidate_idx == dest`) or Broadcast (`candidate_is_subscribed`) | Partitioned strictly by creation time: `candidate_join_time_ms <= tx_time_ms` -> `Eligible` (including sleeping nodes); `> tx_time_ms` -> `PreJoinBacklog`. |
| Latest-Wins Freshness | `FreshnessKey(origin, scope, kind, key)` at `tick_ms < horizon_ms` (or final snapshot `duration_ms`) | Total preorder `(record_version.is_some(), record_version.unwrap_or(0), tx_time_ms, ev_order)` eliminates mixed keyed/unkeyed intransitivity. Missing state emits `FreshnessOutcome::Missing` (tallied into both `missing` and `stale`). |
| Right-Censored `AoI95` & `f64` Ratios | `aoi_p95_rank_index(total, resolved)` & `ratio_pct(num, den)` | `ratio_pct` returns `None` when `den == 0` and finite `f64` in `[0.0, 100.0]` when `den > 0`. `aoi_p95_rank_index` uses the overflow-free identity `ceil(0.95 * N) = N - N / 20` and returns `None` whenever `total == 0` or unresolved/missing observations censor the 95th percentile (`rank >= resolved`). |

## Invariants & Verification Evidence

| Invariant | Enforcement Mechanism | Evidence | Gaps & Follow-Ups |
| --- | --- | --- | --- |
| Disjoint creation-time eligibility vs. pre-join backlog; authoritative wire `record_kind` precedence over fallback flags; exclusion of sender, repeaters, spammers, `WorkloadPassive` relays, outsiders, and post-horizon events | Pure `classify_recipient` & `classify_event` in `src/lib.rs` | Kani `proof_recipient_eligibility_partition_and_exclusions` (8 `kani::cover!` witnesses) + `mesh-sim` `tests/scoped_scoring_acceptance.rs` | Per-cohort radio energy & irrelevant-RX byte attribution deferred to `MA-43` |
| Duplicate receipt idempotence, `deliveries <= eligible`, and NaN-free `[0.0, 100.0]` `f64` percentage bounds | Bitset intersection + saturating `DeliveryCounts::observe` + clamped `f64` `ratio_pct` (`None` on `den == 0`) | Kani `proof_delivery_idempotence_bounds_and_f64_ratios` & `proof_inductive_position_sample_and_delivery_counts_step` + `HashSet` oracle in `tests/scoped_scoring_acceptance.rs` | Deadline-window chat censoring (`5/15/30 s`) deferred to `MA-43` |
| Total preorder transitivity on `VersionStamp` (`Some(v)` > `None`), out-of-order `RecordIndex.version` safety, `hits + stale == total` conservation, and `u128` overflow-free right-censored `AoI95` | `is_version_newer_or_equal`, `evaluate_pair_freshness`, `aoi_p95_rank_index` | Kani `proof_freshness_version_precedence_and_conservation`, `proof_version_total_preorder_and_mixed_key_isolation`, & `proof_aoi_p95_right_censoring_and_no_overflow` | Multi-step offline catch-up session horizons deferred to `MA-46` |
| Eligibility of observations and exclusive cutoff | `receipt_visible` checks generation ≤ receipt ≤ tick and receipt < end. `PositionSample::observe_update` rejects non-eligible dispositions and mismatched logical keys before mutating either maximum. | `proof_position_sample_cutoff_and_missing_version` covers timestamp boundaries, unversioned update order and bitset row isolation. | Kani checks scalar rules, bounded 3-update permutations, and inductive arbitrary-length step preservation. Integration tests cover the simulator's map traversal, metadata and pair selection. |
| Directed, outsider, adversarial and pre-join receipts leave both maxima unchanged | `classify_recipient` and `PositionSample::observe_update` | `proof_recipient_freshness_isolation` | Symbolic prior unkeyed maxima, fixed origin, receiver and generation time. Simulator tests cover map routing. |
| Only keyed records carry versions. Key zero (`Some(0)`) differs from absent key (`None`) | `PositionUpdate::new` reads `RecordIndex::has_key` once for both fields | `proof_wire_key_version_semantics` & `proof_version_total_preorder_and_mixed_key_isolation` | Symbolic wire flags, key and versions, two generation times plus mixed `Some(0)` / `None` / `Some(k)` logical-key isolation. |
| Duplicate, reordered, and arbitrary-length updates preserve structural invariants (`received <= required`) and yield the same freshness and age as independent maximum ranks | `PositionSample::observe_update`, `outcome`, and `DeliveryCounts::observe` | `proof_three_update_fold_equivalence` + inductive `proof_inductive_position_sample_and_delivery_counts_step` | `proof_three_update_fold_equivalence` checks 3 stable identities across all 6 permutations; `proof_inductive_position_sample_and_delivery_counts_step` proves single-step invariant preservation from any valid reachable state for arbitrary `N`. |

The inductive step checks both maxima against independent full-width ranks and all six counter transitions against conditional increments, including saturation at u64::MAX. The base case checks zero counters and the empty sample with its chosen key. These checks assume one call per deduplicated delivery pair and a correctly routed position stream. Tick ordering and deduplication remain simulator responsibilities.

### Injective Trace-Replay Mapping (`src/replay.rs`, `MA-47`)

| Invariant | Enforcement Mechanism | Evidence | Gaps & Follow-Ups |
| --- | --- | --- | --- |
| Distinct raw node IDs (including pairs congruent mod `available_leaves`) never share a leaf slot; broadcast sentinel `0xFFFF_FFFF` never binds to a leaf; re-mapping is idempotent; capacity overflow fails closed without mutating existing bindings; `0` and `> max_payload_bytes` are rejected without clamping; `mapped + exclusions.total() == total` | `map_raw_node_injective`, `lookup_destination_injective`, `validate_replay_payload_len`, `ReplayExclusionCounts` in `src/replay.rs` | Kani `proof_injective_identity_mapper_collision_freedom_and_conservation` (`CAP = 4`, covers all 7 exclusion reasons & modulo collision pairs) + `mesh-sim` `tests/trace_replay_acceptance.rs` | Multi-pass destination discovery, JSONL/Snappy-Parquet parsing, and channel-label scope assignment remain integration-tested in `mesh-sim` (`--trace-replay` CLI flag wiring queued next) |

### Cohort allocation, CLI flag conflict, and wire-fit proofs (`MA-42`)

| Invariant | Enforcement Mechanism | Evidence | Gaps & Follow-Ups |
| --- | --- | --- | --- |
| Exact 200-node preset (`8` anchors, `104` civic incl. `1` new client, `56` tactical `[14, 14, 14, 14]`, `32` quiet sensors), `u16` total conservation, largest-remainder `13:7:4 / 24` scaling, balanced squads, and optional spammer civic-leaf replacement | Pure `allocate_cohort_counts` in [`src/cohorts.rs`](src/cohorts.rs) | Kani `proof_cohort_allocation_conservation_and_preset_counts` (6 `kani::cover!` witnesses) | Terrain placement, RNG streams, and codec body generation are integration-tested in `mesh-sim/tests/cohorts_acceptance.rs` |
| Exhaustive 4-flag CLI conflict rejection and overflow-free single-frame wire-fit preflight (`<= 237 B` MTU, `<= 512 B` record, `<= 160 B` inline, Flooding `210 B`, MeshCore `209 B`, Anchor uplink `208 B` / `207 B` inline record) | Pure `validate_benchmark_generator_flags` & `validate_encoded_record_fit` in [`src/cohorts.rs`](src/cohorts.rs) | Kani `proof_generator_flag_conflicts_and_mtu_fit` (9 flag covers + 11 wire-fit covers) | Adapter payload constants (`210/209/208`) mirror private constants in `mesh-sim/src/agents/`; parity checked by encoding frames in `cohorts_acceptance.rs` |
