# `meshanthrope-apps` Architecture & Ownership Registry

Pure `#![no_std]`, zero-heap, `#![forbid(unsafe_code)]` application extensions crate built on top of [`meshanthrope-core`](../meshanthrope-core/ARCHITECTURE.md)'s schema-blind record, identity, and AEAD primitives (`docs/19-layered-protocol-composition.md`, `docs/22-mesh-data-records-and-stores.md`).

Follows the [repository architecture rule](../../AGENTS.md#6-anti-apotheosis-covenant--self-maintaining-architecturemd-registry).

**Single source of truth** — Wire MTU ceiling (`MAX_LORA_PAYLOAD_BYTES = 237 B`), hardware/power/role enums (`BoardTarget`, `PowerState`, `NodeRoleKind`), cryptographic traits (`CryptoHash`, `CryptoVerifier`, `AeadCipher`), and owner-control ACL verification (`OwnerDeviceBinding`, `DeviceOwnerAcl`, `OwnerControlCmd`, `authorize_owner_command`) are owned by [`meshanthrope-core`](../meshanthrope-core/ARCHITECTURE.md). This crate owns solely the 5 application schemas, bounded extension views/tables, and deterministic codecs (`KIND_NODE_INFO = 1` through `KIND_TELEMETRY_RESP = 8`).

## Ownership & Responsibility Registry

| Responsibility / Resource | Authoritative Module & Symbol | Owned State | Writers | Callers / Readers / External Effects |
| --- | --- | --- | --- | --- |
| Shared kind IDs (`1..=8`), `BoundedBytes<N>`, `AppError`, wire enum decoders, and `RecordIndex` builders | [`src/lib.rs`](src/lib.rs) (`KIND_*`, `BoundedBytes`, `AppError`, `DEFAULT_PEER_TABLE_CAP`, `RecordIndexSpec`, `build_record_index`, `node_info_record_index`, `position_record_index`, `chat_msg_record_index`, `bulletin_post_record_index`, `telemetry_record_index`) | `BoundedBytes<N>` enforces `len <= N` and zeroed tails by construction; helpers are stateless | None | Re-exported to `mesh-sim` and firmware app hosts to bridge `meshanthrope-apps` codecs with `meshanthrope_core::records::RecordIndex` |
| Compact node identity cards (`KIND_NODE_INFO = 1`, `75–115 B`), `10 B` eager `RosterStub`, and `256`-entry latest-wins peer identity & key SSOT | [`src/roster.rs`](src/roster.rs) (`NodeRosterApp`, `NodeListView`, `NodeInfoCard`, `RosterStub`, `owner_id_digest`) | `entries: [Option<NodeListEntry>; CAP]` (single authoritative store for `ed25519_pk`, `x25519_pk`, `key_epoch`, `key_valid_until_s`, card metadata), `count`, `evictions`, `stale_rejects` | `NodeListView::upsert`, `upsert_verified_keys`, `prune_expired`, `reset` (private array, sole mutation through `NodeRosterApp` / `NodeListView`) | Roster convergence checks, eager `10 B` stub sync vs. lazy `BODY_REQ` full profile/key fetch, DM key derivation, provenance/SNR display |
| Scoped group chat (`KIND_CHAT_MSG = 2`), versioned/tombstoned bulletins (`KIND_BULLETIN_POST = 3`, `BulletinBody`), AEAD sealing, gap detection, and multi-chunk reassembly | [`src/board.rs`](src/board.rs) (`MessageBoardApp`, `ChatMessage`, `ChatSeqGap`, `BulletinPost`, `BulletinBody`, `BoardChunkReassembler`, `seal_board_record`, `open_board_record`, `encode_board_chunk`, `missing_seq_gaps`) | `chat: [Option<ChatMessage>; MAX_CHAT]`, `bulletins: [Option<BulletinPost>; MAX_BULLETINS]` (`BulletinBody::Content(BoundedBytes<512>) \| Tombstone` makes non-empty tombstones unrepresentable), eviction/stale/duplicate/decrypt counters; `BoardChunkReassembler` transfer buffer | `MessageBoardApp::ingest_wire_payload`, `apply_record`, `append_chat`, `upsert_bulletin`, `reset`; `BoardChunkReassembler::push_chunk`, `reset` | Channel-scoped chat & persistent bulletin views (including per-author `missing_seq_gaps` UI feedback); anchors observe only opaque outer ciphertext (`peek_board_header`) |
| `20 B` packed GNSS fixes (`KIND_POSITION = 4`), `8 B` cell-relative `PositionDelta`, and `256`-node latest-wins location table | [`src/location.rs`](src/location.rs) (`LocationApp`, `LocationTable`, `PositionFix`, `PositionDelta`) | `entries: [Option<LocationEntry>; CAP]`, `count`, `evictions`, `stale_rejects` | `LocationTable::upsert`, `prune_expired`, `reset` | Live vehicle & stationary node map freshness queries without anchor flooding |
| Anchor-agnostic `128 B` 16-bucket content-defined partial-sync digest (`origin_uid & 0x0F`) | [`src/state_digest.rs`](src/state_digest.rs) (`StateBucketDigest16`, `bucket_for_origin`, `state_entry_fp`, `STATE_DIGEST_WIRE_LEN`) | Stateless commutative XOR-avalanche bucket digest derived from `NodeListView` + `LocationTable` | None (pure value type; built read-only via `from_tables`) | 1-frame (`128 B <= 237 B`) partial-sync diffing across hilltops, micro-anchors, and leaves independent of `MmrLog` insertion order |
| Signed key announcements (`KIND_KEY_ANNOUNCE = 5`), `OwnerDeviceBinding` (`KIND_OWNER_BINDING = 6`), pairwise DM keys, `docs/22` Q3 Option D rotating `recipient_tag`s, and wrapped `scope_key`s | [`src/keys.rs`](src/keys.rs) (`KeyExchangeApp`, `KeyAnnounceRecord`, `RecipientTagPolicy`, `WrappedScopeKey`, `KeyAgreement`, `derive_pairwise_dm_key`, `derive_hybrid_dm_key`, `seal_pairwise_dm`, `open_pairwise_dm`) | `bindings: [Option<OwnerDeviceBinding>; MAX_BINDINGS]`, verification/stale/eviction counters (zero duplicate peer key array — delegates peer key storage to `NodeListView` SSOT) | `KeyExchangeApp::ingest_key_announce` (writes to `&mut NodeListView`), `ingest_owner_binding`, `reset` | Multi-hop peer key discovery, pairwise AEAD DM exchange, group `scope_key` distribution |
| Strictly on-demand addressed telemetry RPC (`KIND_TELEMETRY_REQ = 7` -> `KIND_TELEMETRY_RESP = 8`) with `DeviceOwnerAcl` gating | [`src/telemetry.rs`](src/telemetry.rs) (`TelemetryRpcApp`, `TelemetryRequest`, `TelemetryResponse`, `PublicVitals`, `OwnerDiagnostics`) | `pending: [Option<PendingTelemetryReq>; MAX_PENDING]`, `next_nonce`, `acl_rejections`, `unsolicited_rejects`, `evicted_pending` | `TelemetryRpcApp::build_request`, `handle_request`, `ingest_response`, `expire_pending`, `reset` | On-demand 1-hop and multi-hop device health queries; fail-closed ACL gate for owner-detailed diagnostics |
| Bounded CBMC bijective wire codec proof suite | [`src/kani_proofs.rs`](src/kani_proofs.rs) (`proof_position_fix_bijective_wire_roundtrip`, `proof_telemetry_vitals_diag_and_rpc_bijective_roundtrip`, `proof_node_info_card_bijective_wire_roundtrip`, `proof_keys_announce_binding_and_wrapped_key_bijective_roundtrip`, `proof_board_inner_and_chunk_header_bijective_canonical`) | `cfg(kani)` proof harnesses (paired with 2 proofs in [`src/state_digest.rs`](src/state_digest.rs)) | None | Enforced in CI, `formal/validate_deep.sh`, and `formal/verify_formal_sync.py` (`APPS_KANI >= 5`, `APPS_STATE_DIGEST_KANI >= 2`) |

## Architecture Diagram

```mermaid
flowchart LR
    Core["meshanthrope-core (Traits, Identity, Crypto, Boards, Power)"]
    Lib["src/lib.rs (KIND_1..8, AppError)"]
    Roster["src/roster.rs (NodeRosterApp / NodeListView)"]
    Board["src/board.rs (MessageBoardApp / BoardChunkReassembler)"]
    Loc["src/location.rs (LocationApp / LocationTable / PositionDelta)"]
    Digest["src/state_digest.rs (StateBucketDigest16 128B Partial Sync)"]
    Keys["src/keys.rs (KeyExchangeApp / DM & WrappedScopeKey)"]
    Telem["src/telemetry.rs (TelemetryRpcApp / ACL Gate)"]
    Host["mesh-sim or MCU App Host (meshanthrope-crypto provider)"]

    Core --> Lib
    Lib --> Roster
    Lib --> Board
    Lib --> Loc
    Roster --> Digest
    Loc --> Digest
    Lib --> Keys
    Lib --> Telem
    Host --> Roster
    Host --> Board
    Host --> Loc
    Host --> Digest
    Host --> Keys
    Host --> Telem
```

## Stateful Flow Lifecycles

### 1. Latest-Wins Tables (`NodeListView`, `LocationTable`, `MessageBoardApp` Bulletins, `KeyExchangeApp`)

| Phase | Trigger | Transition & Guarantee |
| --- | --- | --- |
| Init / Reset | `new()` or `reset()` | All slots set to `None`, counts and diagnostic counters atomically zeroed (`AGENTS.md` §5.4). |
| Verified Ingress | `ingest_*` / `upsert` | Validates schema version, bounds, and cryptographic bindings (`DeviceId::node_uid`, `Ed25519`, `AeadCipher`, `OwnerDeviceBinding`) **before** mutating state. |
| Monotonic Supersede | Higher `version` / `(fix_ts_s, version)` / `key_epoch` | Overwrites existing slot in place; stale/equal versions are rejected with `AppError::StaleVersion` and increment `stale_rejects`. |
| Bounded Eviction | Table full on new key | Deterministically evicts oldest entry (`last_heard_ms`, `fix_ts_s`, `valid_until_s`, or tombstones-first for bulletins) and increments explicit `evictions` counter. |

### 2. Encrypted Board & Multi-Chunk Lifecycle (`src/board.rs`)

| Phase | Trigger | Transition & Guarantee |
| --- | --- | --- |
| Seal | `seal_board_record` | Public boards emit cleartext `[0xB1, 0, scope_id, inner]`; private boards encrypt `inner` with `AeadCipher` binding `(0xB1, 1, scope_id, nonce12)` in AAD so anchors see opaque ciphertext only. |
| Chunking (if `> 237 B`) | `encode_board_chunk` -> `BoardChunkReassembler::push_chunk` | Splits up to `574 B` across `<= 4` frames (`<= 237 B` each). Transfer ID switch resets partial buffers; mismatched `total_chunks` fails closed with `ChunkMismatch`. |
| Open & Converge | `ingest_wire_payload` -> `collect_*_for_scope` | Fails closed on missing/wrong `scope_key`, scope mismatch, or tampered tag (`decrypt_failures += 1`). Canonical insertion sort guarantees identical converged timelines independent of arrival order. |

### 3. On-Demand Telemetry RPC Lifecycle (`src/telemetry.rs`)

| Phase | Trigger | Transition & Guarantee |
| --- | --- | --- |
| Request | `TelemetryRpcApp::build_request` | Allocates monotonic `request_nonce`, registers `PendingTelemetryReq`, emits `14 B` (`PublicVitals`) or `175 B` (`OwnerDetailed` with signed `OwnerControlCmd`). |
| Target Handling | `TelemetryRpcApp::handle_request` | Rejects `target_uid != local_uid`. `PublicVitals` returns `41 B` with `owner_diag: None`. `OwnerDetailed` delegates fail-closed to `authorize_owner_command` (`DeviceOwnerAcl` + Ed25519 + epoch + monotonic `cmd_seq` + TTL) before attaching `26 B` `OwnerDiagnostics`. |
| Response Correlation | `TelemetryRpcApp::ingest_response` | Matches `(request_nonce, responder_uid)` and `requester_uid == local_uid`, consuming the pending slot; unsolicited or spoofed responses increment `unsolicited_rejects` and return `Err(AppError::NonceMismatch)`. |

## Invariants & Verification Evidence

| Invariant | Enforcement Mechanism | Evidence | Gaps & Follow-Ups |
| --- | --- | --- | --- |
| `#![no_std]`, zero heap, `#![forbid(unsafe_code)]`, zero floating-point math | Crate attributes (`src/lib.rs`, `Cargo.toml`) | `cargo test -p meshanthrope-apps` and `cargo clippy -p meshanthrope-apps --all-targets -- -D warnings` | Add `thumbv7em-none-eabihf` stack audit (`tools/check_stack.py`) once wired into firmware |
| Single-frame wire payloads strictly `<= 237 B` (`MAX_LORA_PAYLOAD_BYTES`); multi-chunk board frames `<= 237 B`; bijective exact-length codecs with zero-padded tail & reserved-byte rejection | Explicit length, zero-tail, and reserved-byte checks in every `encode`/`decode` and `encode_board_chunk` | [`tests/apps_suite.rs`](tests/apps_suite.rs), [`tests/codec_bijection.rs`](tests/codec_bijection.rs), and `10` Kani proofs across [`src/kani_proofs.rs`](src/kani_proofs.rs) + [`src/state_digest.rs`](src/state_digest.rs) | None on codec bijection / MTU bounds |
| Opaque anchors never read encrypted board or DM payloads; scope/tag tampering fails closed | `AeadCipher` with AAD binding `(magic, enc_flag, scope_id, nonce12)` or `(ver, sender_uid, recipient_tag, epoch, nonce12)` | Real `RustCryptoProvider` (`ChaCha20-Poly1305`) tamper, wrong-key, wrong-scope, and missing-key tests in `tests/apps_suite.rs` | End-to-end multi-node `SimEther` opacity check owned by Phase C (`mesh-sim`) and Phase D (Alloy) |
| Owner-detailed telemetry requires valid `DeviceOwnerAcl` + `OwnerControlCmd` Ed25519 signature, epoch, monotonic `cmd_seq`, and TTL | `TelemetryRpcApp::handle_request` delegates directly to `meshanthrope_core::identity::authorize_owner_command` | Real `Ed25519Verifier` authorized, unauthorized, revoked, replayed, and wrong-target tests in `tests/apps_suite.rs`, plus zero-wildcard 61-state Quint ITF conformance replay in `tests/scoped_records_itf_conformance.rs` | Multi-owner `M`-of-`N` co-approval telemetry requests not yet exposed on `TelemetryRequest` (single-owner `1`-of-`N` supported) |
| Deterministic converged board/roster/location views under arbitrary arrival order and bounded capacity | Monotonic version/timestamp checks, canonical sorting, explicit eviction counters | Out-of-order convergence, stale-version rejection, tombstone, and eviction tests in `tests/apps_suite.rs` | End-to-end 200-node multi-cell `SimEther` convergence owned by Phase C (`mesh-sim`) |
