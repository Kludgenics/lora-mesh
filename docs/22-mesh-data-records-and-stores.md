# 22 — Mesh Data Records, Scoped Stores, and Subscriber-Driven Retention

> **Status:** draft design spec; interview decisions recorded in §9, remaining open items in §10. Not implemented. Resolves the two known gaps recorded in [01](./01-architecture-and-reconciliation.md) (app payloads not stored/synced at anchors; addressed messages lose their recipient on the anchor path). 

---

## 1. Goals

Support, over the existing anchor-beaconed reconciliation core:

1. **Roster** — a list of nodes/individuals in the local area.
2. **Device info and position** — per-node info card and location (latest or track).
3. **Group chat** — shared, channel-scoped conversation.
4. **Individual chat** — private, addressed conversation.
5. **Bulletin boards** — longer-lived, scoped posts.

Constraints: `#![no_std]`, zero heap, bounded SRAM (doc [07](./07-sram-budgets-and-memory-safety.md)); per-PHY frame limits (`phy_max_frame_bytes`); fail-closed regulatory and per-message confidentiality/auth policy (doc [21](./21-hf-profile-and-transport-generalization.md) §3.4); opaque relays never hold payload keys (doc [04](./04-identity-ownership-and-crypto.md)).

Non-goals for this spec: UI, bridge mapping to Meshtastic/MeshCore schemas (doc [13](./13-compatibility-and-border-gateways.md)), PKI changes.

## 2. Layering: core primitives vs. extensions

`crates/meshanthrope-core` provides **generic primitives only** and never interprets record bodies or kind semantics. Every record kind in §3 (roster, position/track, chat, DM, bulletins, map features) is an **extension outside the core Rust**, built on these primitives as compiled-in modules or, later, VM modules (doc [19](./19-layered-protocol-composition.md), doc [17](./17-micro-ebpf-vm-spec.md)).

| Core primitive (`meshanthrope-core`) | What it guarantees | Extension supplies |
|---|---|---|
| Record envelope + index entry codec | Bounded, versioned wire format for index entries (§2.1); opaque `kind` id; `scope_id`; optional `key`/`version`/`recipient_tag`; flags | Kind id registration, body schema/codec |
| Store policies: **append** and **supersede-by-key** | Version monotonicity, stale-version rejection, tombstones as a generic record form | Which policy each kind uses; key derivation |
| Block arena, **slot table**, **ring log** with copy-forward | No heap, no fragmentation, bounded copy-forward work, index consistency, eviction counters | Slot body caps, ring sizing per kind (via host config) |
| Per-scope reconciliation views (`MmrLog` for append, Negentropy for both) | Scope isolation; only followed scopes are reconciled | Which scopes a node follows |
| Body fetch: `BODY_REQ` / `BODY_CHUNK`, segmentation | Chunks sized by `tx_mtu(phy)`; body bound to index (hash/id); legal-TX gate | When to fetch; rendering |
| Interest leases + retention scoring hook | Lease bookkeeping, TTL, pin budgets, score-ordered eviction, hot LRU band | Default lease sets; operator policy mapping subscriber → priority (host-owned) |
| Opaque `recipient_tag` field + per-tag mailbox accounting | Matching leases to tags; per-tag quotas | Tag computation (public rotating / pairwise / cleartext per policy) |
| `agent_stats!` counters | Every eviction/reject/oversize is counted | Extension-specific counters in its own namespace |

Consequences: the core can be verified (Kani/Quint/Alloy) once for the primitives; extensions cannot bypass the store, scheduler, MTU sizing or regulatory gate; new kinds need no core changes beyond a kind id.

## 2a. Model: everything is a typed, scoped record

All app data becomes **records** in a scoped store. A record has an **index entry** (small, always reconciled) and an optional **body** (fetched on demand or pushed when small).

### 2.1 Index entry (reconciled)

| Field | Size | Notes |
|---|---|---|
| `record_id` | 16 B | `H(origin_uid ‖ kind ‖ scope_id ‖ key ‖ version)`; the Negentropy item id. |
| `origin_uid` | 4 B | Author node. |
| `ts_delta_ms` | 4 B | Epoch-relative; existing canonical `(ts, id)` order. |
| `kind` | 1 B | §3. |
| `scope_id` | 4 B | Channel / group / board / cell; partitions reconciliation (doc 03 §1.1). |
| `key` | 0–4 B | Present for latest-wins kinds (supersede key). |
| `version` | 0–2 B | Monotonic per `(origin, kind, scope, key)`; stale versions are rejected. |
| `recipient_tag` | 0–4 B | Present only for addressed records; form per decision Q3 (§9). |
| `flags` | 1 B | Priority, `EncryptionMode`, `AuthMode`, has-body, body-size class. |
| `body_len` | 1–2 B | 0 if no body. |

Index entries replace today's 13 B metadata items. Size is ~32–40 B worst case; kinds without key/recipient are ~30 B.

### 2.2 Body

- Stored opaquely at anchors. For `Encrypted` records the anchor holds ciphertext only.
- Moved by a body fetch (`BODY_REQ(record_id[, chunk])` → `BODY_CHUNK`) sized by `tx_mtu(phy)`, with segmentation for bodies larger than one frame.
- Body integrity is bound to the index: `record_id` (or a body hash in the index) authenticates the fetched body.

### 2.3 Recipient (fixes the addressed-message gap)

- Every record has an optional **intended recipient**. Absent → shared within `scope_id`; present → private to that recipient.
- The originating uplink carries the recipient (`AppUplink` grows a recipient field), and the stored index entry keeps a `recipient_tag` so anchors can run per-recipient mailbox accounting and leaves can find their DMs without fetching bodies.

## 3. Extension record kinds (outside the core)

These are defined by extensions on top of §2 primitives; listed here to validate that the primitives suffice.

| Kind | Semantics | Store class | Notes |
|---|---|---|---|
| `NodeInfo` | Latest-wins per origin | Ring (variable size) | Device/owner card, variable length; superseded versions are dropped (not copied forward); TTL-aged; feeds the roster. |
| `Position` | Latest-wins per origin (default) | Slot table | Small fixed body (lat/lon/alt/time/accuracy). Coarse geo-cell in index enables local-area filtering. |
| `TrackDelta` | Append within a track | Ring | Optional: B-spline + E2M1 residual blocks (doc [16](./16-ui-displays-and-pluggable-codec-vm.md) §6). |
| `ChannelMsg` | Append-only per scope | Ring per scope | Group chat. |
| `DirectMsg` | Append-only, addressed | Mailbox ring per recipient | Encrypted to recipient; retained until ack and/or TTL (§9). |
| `BulletinPost` | Append (+ optional edit/delete) per board | Ring per board | Long retention; signed; board ACL via owner model (doc 04). |
| `MapFeature` | Bulletin-style post per board/layer | Ring per board | Shared map lines/polygons/routes (trails, hazards, perimeters) as B-spline + E2M1 residual geometry (doc 16 §6): base layer (control points) as a small body, residual blocks as a refinement body. A "bulletin spline residual map". |
| `Tombstone` | Supersedes a prior record | Index-only | Only if edits/deletes are adopted (§9 Q6). |

The roster is an extension-level **view**: NodeInfo (and optionally Position) records in the local cell scope, newest version per origin, not expired.

## 4. Stores and memory layout (no heap, no fragmentation)

Two store classes cover all kinds. Both use fixed-size **blocks** (e.g., 32 B) from statically sized arenas, so variable-length bodies never fragment memory.

### 4.1 Slot table (latest-wins kinds)

- Fixed array of slots keyed by `(origin, kind[, key])`, each with a **fixed maximum body size** per kind. Used for `Position` (small fixed body). NodeInfo is variable-size and lives in a ring (decision Q7).
- An update overwrites the slot in place; the index entry's `version` increments and the old `record_id` is removed from the Negentropy store. No fragmentation by construction.
- Eviction: TTL first, then lowest subscriber-derived priority (§5), then oldest.

### 4.2 Ring log (append kinds and variable-size latest-wins)

- A log-structured ring of blocks per **store class** (or per scope, §9 Q1). Records append at the head as one or more contiguous blocks (wrap → pad to start). Eviction advances the tail.
- **Preservation without fragmentation:** when the tail reaches a record that must be kept (§5), it is **copied forward** to the head (second-chance / log cleaning) rather than skipped, so free space stays contiguous. Copy-forward work per append is bounded (amortized, with a hard cap; if exceeded, the lowest-priority pinned record is evicted and counted).
- **Latest-wins in a ring (NodeInfo, versioned bulletins/map features):** a new version appends; the superseded record is marked dead and is reclaimed, not copied forward, when the tail reaches it.
- Indexing: a small fixed hash/array index maps `record_id` → `(block offset, len)`; updated on append, copy-forward and eviction.
- Every eviction removes the entry from `MmrLog`/`NegentropyStore` views for that scope and increments a counter (no silent loss; doc AGENTS §5.2 spirit).

### 4.3 Reconciliation implications

- Per-scope Negentropy views (doc 03 §1.1). A node reconciles only scopes it follows.
- Superseded or evicted entries leave the set. A peer still holding an old version re-offers it; receivers compare `(origin, kind, scope, key, version)` from the index and discard stale versions without fetching bodies.
- `MmrLog` cursors (append-only) apply naturally to ring kinds. Latest-wins kinds rely on Negentropy (and, optionally, a per-scope "version vector" summary) rather than MMR cursors — open question whether MMR covers them at all.

## 5. Subscriber-driven retention (per-subscriber priority)

Retention is decided by **who wants the data**, not a global class rank.

- Subscribers declare **interest leases**: `{scope_id or recipient_tag, kinds, ttl}`; the anchor assigns each lease a priority from **operator policy** (role, `RepTier`, ownership), never from the subscriber (compact declarative descriptors, not bytecode; see the filter discussion and doc 17 for eBPF as local-only predicate).
- Each stored record's **retention score** = max over active, unexpired leases that match it of the subscriber's priority, adjusted by record priority (P0/P1/P2) and age. Records matching no lease fall to the lowest band and are evicted first.
- **Delivery-aware retention for DMs:** a `DirectMsg` stays pinned until the recipient acks it (or its TTL expires — §9 Q9).
- Per-subscriber fairness: a single subscriber cannot pin unbounded data; each lease has a pin budget (bytes/records) — sizing is part of the quota question (§9 Q1–Q2).
- The same scores drive **announcement suppression** (no subscribers → no proactive announcement of that scope). Bodies are always pulled on demand (decision Q10).
- A bounded **hot LRU band** (decision Q1) keeps recently fetched records even without matching leases.

## 6. Wire changes (summary)

- `AppUplink` → carries `kind`, `scope_id`, optional recipient, optional `key/version`, then body (or body-in-chunks). Version bump; no backward compatibility retained.
- Burst/bundle item packing → index entries (§2.1) instead of 13 B metadata items.
- New `BODY_REQ` / `BODY_CHUNK` messages (or `DATA_BUNDLE` subtype), sized by `tx_mtu`.
- Interest lease declare/refresh message (or beacon extension for cell-level demand summary).

## 7. Simulator and metrics

- Delivery metrics count **body delivery to intended recipients/subscribers**, not `event_id` propagation. Report index-only vs. body delivery separately.
- Workload generator emits kinds (roster/positions/chat/DM/bulletin) with sizes and scopes; Flooding and MeshCore baselines carry equivalent payloads so comparisons are like-for-like.
- `agent_stats!` counters: evictions by kind/reason, copy-forward work, pin-budget exhaustion, stale-version rejects, body fetch failures, `app_payload_exceeds_mtu`.

## 8. Verification

Kani: index/body codec bounds, slot overwrite/version monotonicity, ring append/copy-forward/eviction invariants (no overlap, bounded work, index consistency). Quint: subscriber-driven retention and DM delivery liveness under eviction; supersede convergence. Alloy: scope/recipient isolation (private records never reconciled into non-matching scopes; opaque anchors never hold keys). SRAM budgets in doc 07 per role.

## 9. Decisions (interview 2026-12-09)

| # | Decision |
|---|---|
| Q1 Quotas | **Class caps + subscriber counts.** Each class has a cap; within it, records with more/higher-priority subscribers are kept. Reserve a "hot" LRU band for recently accessed/unsubscribed data so popular items survive without leases. Exact cap sizes remain tunable per anchor profile. |
| Q2 Priority source | **Anchor operator policy.** The operator's policy maps each subscriber (by role, `RepTier`, ownership) to a preservation priority; retention is still computed per subscriber from that mapping (§5). Subscribers cannot self-assign priority. |
| Q3 Recipient tag | **D: per-record policy** — public rotating tag `Trunc32(H(recipient_pubkey ‖ epoch))` by default; pairwise secret tag when the record is `Encrypted`; cleartext recipient id when crypto is `RequiredNot`. Options analysis in §10. |
| Q4 scope_id | **Both:** public named scopes are registered; private scopes are `H(channel key)`. |
| Q5 Visibility | **Per-record policy;** default shared within the local cell; user can opt out. |
| Q6/Q13 Edits | **Versioned per post/feature key (latest-wins) + tombstones** for bulletins and map features. |
| Q7 NodeInfo | **Variable size, ring-stored** (latest-wins in ring, §4.2). |
| Q8 Position | **Latest-wins + optional TrackDelta** (spline residual) when subscribed. |
| Q9 DM retention | **Until recipient ack, bounded by TTL.** |
| Q10 Bodies | **Always pull on demand (index-first).** Proactive push is out. |
| Q11 Rings | **Shared ring per kind** with per-scope accounting. |
| Q12 MMR | **Negentropy-only for latest-wins kinds;** `MmrLog` for append kinds. |

## 10. Remaining open questions

### Q3 — Recipient tag form (decided: D; analysis kept for reference)

The anchor must match DMs to a recipient's interest lease and do per-recipient mailbox accounting without learning more than necessary. Options:

| Option | How | Privacy on air | Leaf cost | Fits no-crypto (Part 97)? |
|---|---|---|---|---|
| A. Cleartext id | `recipient_tag = recipient node_uid` | None: anyone sees who messages whom | None | Yes |
| B. Public rotating tag | `tag = Trunc32(H(recipient_pubkey ‖ epoch))` | Weak: unlinkable only to observers who don't know the recipient's key | One hash per epoch | Yes (no secrecy) |
| C. Pairwise secret tag | `tag = Trunc32(H(ECDH(sender, recipient) ‖ epoch))` | Strong: only the pair can link messages | One hash per contact per epoch to scan | No (needs key agreement) |
| D. Per-record policy | B by default, C when the record is `Encrypted`, A when policy is `RequiredNot` crypto | Matches the per-message policy model (doc 21 §3.4) | As above | Yes |

In every option the recipient's lease declares its current tag(s), so the anchor can match DMs without knowing the recipient's identity beyond the tag. **Decided: D.**

### Other open items
- Q1 cap sizes and the hot-LRU band size per anchor profile (needs SRAM budgeting, doc 07, and sim data).
- Copy-forward work cap per append and the behavior when exceeded.
- Interest-lease wire format and refresh cadence; whether cell-level demand rides in beacons.
- **Chat latency:** index-first pull on beacon cycles (60–120 s) makes chat feel slow compared with Meshtastic flooding. Consider a bounded push/wake path for small bodies to awake subscribers (revisits Q10).
- **No infrastructure:** without anchors only 1-hop `DirectP2p` works; addressed by anchor election ([23](./23-anchor-election.md)).
