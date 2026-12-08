# 14 — Wire Protocol & Set-Reconciliation Mathematical Audit (Proven Counterexamples & Fix Blueprint)

> [!IMPORTANT]
> **Audit Standard:** Every defect cataloged in this document is **mechanically proven** — never merely asserted — across three independent executable layers against the live `crates/meshanthrope-core` implementation:
> 1. **Rust Protocol Witness Suite:** `cargo test -p meshanthrope-core --test wire_sync_flaw_witnesses -- --nocapture` (`7/7` witnesses verified)
> 2. **Quint Formal Counterexample Suite:** `npx @informalsystems/quint test formal/quint/wire_sync_flaw_proofs.qnt` (`7/7` formal tests verified)
> 3. **Kani CBMC Universal Symbolic Proofs:** `cargo kani -p meshanthrope-core --tests` (`3/3` universally quantified `2^32`-domain CBMC theorems verified)

---

## 1. Executive Assessment: What Is Sound vs. What Requires Math Fixes

### 1.1 Verified Sound Foundations (Keep Intact)

- **SX1262 Hardware FIFO & `237 B` Inner MTU Geometry (`codec.rs:12-20`, `kani_proofs.rs:73-122`):** `16 B` external clear `PacketHeader` + `237 B` inner frame = `253 B <= 255 B` Semtech SX1262 FIFO; `Baseline (21 B)`, `FullAead (33 B)`, and `ScopedAead (41 B)` payload ceilings (`216 B`, `204 B`, `196 B`) are exact.
- **Zero-Float Microsecond Semtech CSS & GFSK Time-on-Air (`toa.rs:157-228`):** Quarter-symbol integer preamble math `(4 * N_pre + 17) * T_sym_us / 4` and LDRO threshold `T_sym_us >= 16_380` match Semtech AN1200.13 to the exact microsecond across `SF7..=SF12` and `FSK 50k/300k`.
- **Wraparound-Safe Ring Indexing & Out-of-Order Last-Chunk Stash (`reconcile.rs:168-204`, `codec.rs:568-638`):** Monotonic `u64` `write_idx` avoids `u32` sequence-wrap underflow, and `DataBundleReassembler` safely stashes an out-of-order final chunk at `MAX_BUF - last_chunk_len` without overlapping intermediate chunks `0..total_chunks - 1`.
- **Fail-Closed Regulatory Gate & Airtime Priority Shedding (`regulatory.rs`, `dtn.rs`):** Fixed-point EU868 (`h1.3`–`h1.7`) duty-cycle and US915 (`400 ms` FHSS / `500 kHz` DTS) dwell checks plus `P0 > P1 > P2` token-bucket reserve math pass all 19 Kani harnesses.

### 1.2 Summary Matrix of Proven Wire & Sync Math Flaws

| ID | Subsystem & Location | Proven Mathematical Failure Mode | Severity | Proof Artifacts |
|---|---|---|---|---|
| **F1** | `reconcile.rs:288-309` (`commutative_fingerprint`) | Sums raw unhashed `id` mod $2^{128}$ (omitting `ts_delta_ms` & right-shift avalanche): disjoint sets `{1,4}` vs `{2,3}` collide with $P=1$, returning false `Converged` (`0%` sync); MSB flip changes `1/128` bits. | **Critical** | Rust #1 · Quint #1 · Kani #1 |
| **F2** | `reconcile.rs:570, 671`, `protocols.rs:768` (`reconcile_step`) | Uses `hi_prefix = [0xFF; 4]` instead of `(hi_ts, [0; 4])` for `[lo_ts, hi_ts)`: bleeds into `ts == hi_ts` (`p < 0xFFFFFFFF`) while excluding `p == 0xFFFFFFFF` at `MAX_EPOCH_TS_DELTA_MS`. | **High** | Rust #2 · Quint #2 |
| **F3** | `reconcile.rs:313-468, 608-762` (`Negentropy-LoRa 0x61`) | `NegMode::Skip (0)` rejected by decoder; sub-range `Mode 1` & `Mode 2` omit lower bound `(lo_ts, lo_prefix)` on wire (hidden by `mesh-sim` out-of-band `AirAction.lo_ts`); timestamp-tie `diff_mode2_ids` fails under both `ub` (`0` sent) and `ub+1` (dupes); `>12` atomic ties silently drop items `13..N`; binary `2`-split wastes `79%` of `216 B` frame (`3x` RTT penalty vs `8`-split). | **Critical** | Rust #3 · Quint #3 |
| **F4** | `reconcile.rs:92-259` (`MmrLog`) | (a) Invertible `mmr_hash_leaf` + un-sized/undomained peak bagging yields $O(1)$ closed-form 1-item vs 2-item `state_fp` collision, bypassing ULP beacon wake; (b) `MAX_PEAKS = 32` collapses `state_fp` to empty IV at $2^{32}$ appends; (c) post-reboot `deltas_since(50)` at `head_seq = 10 <= N` returns `Ok(0)` instead of `Err`; (d) silent `out.len()` truncation. | **Critical** | Rust #4 · Quint #4 |
| **F5** | `crypto.rs:206-288` (`compact_wire_nonce_4b`, `compute_aead_tag`) | Folds `(reboot_epoch, msg_counter)` into 32 bits via `epoch ^ (counter * 0x9E3779B9)` while `DeepSleepWake` increments `reboot_epoch` every wake: Fibonacci $F_{25}$ witness `(1, 23)` and `(11894, 75048)` emit identical `FullAead` wire nonce `[9e, ef, fb, 36]` & `25 B` AAD under same key; `compute_aead_tag` is unencrypted non-cryptographic FNV/multiply-rotate. | **Critical** | Rust #5 · Quint #5 · Kani #3 |
| **F6** | `mailbox.rs:148-152, 189-193`, `protocols.rs:2688` (`RecipientBloom64/640`) | Splits unhashed `tag` into `h1 = tag as u32`, `h2 = ((tag >> 32) | 1)`: every `u32` `node_uid as u64` collapses `h2 = 1`, setting 5 (or 7) consecutive bits; 2 entries `(100, 105)` cause `100%` false-positive ULP wakes on UIDs `101..=104` (vs `0.052%` theoretical $n=2$ FPR). | **High** | Rust #6 · Quint #6 · Kani #2 |
| **F7** | `codec.rs:408-413, 538-545, 844-877` (`varint_u32`, `DataBundleReassembler`) | (a) `encode_varint_u32(v >= 2^28)` succeeds (`Ok(5)`) while `decode_varint_u32` fails (`TruncatedInput`), and `decode_varint_u32` accepts 4 non-canonical overlong `0`s; (b) `DataBundleReassembler` keys solely on `u16` `bundle_id`, splicing chunks across distinct `(cell_id, base_seq)` into corrupted payloads; `DataBundleChunker` hardcodes `count = 1`. | **Medium-High** | Rust #7 · Quint #7 · Kani #3 |

---

## 2. Failure Mode Flow & Mathematical Proofs

```mermaid
flowchart TB
    subgraph RECON["Stage 1 & Stage 2 Reconciliation Math Flaws"]
        direction TB
        F1["F1: Unhashed sum(id) mod 2^128<br/>{ev 1, ev 4} == {ev 2, ev 3}<br/>False NegStepAction::Converged"]
        F2["F2: hi_prefix = 0xFFFFFFFF != (hi_ts, 0)<br/>Bleeds into ts == hi_ts & drops 0xFFFFFFFF"]
        F3["F3: Missing Mode 0 Skip(lo_ts, lo_prefix)<br/>Wire loses sub-range lower bound & tie prefix"]
        F4["F4: Invertible MMR + No Length Binding + Reboot Ok(0)<br/>O(1) 64b state_fp collision -> ULP sleeps through SOS"]
    end

    subgraph WIRE["Framing, AEAD Nonce & Bloom Math Flaws"]
        direction TB
        F5["F5: FullAead 4B Nonce Fold<br/>epoch ^ (ctr * 0x9E3779B9) collides across DeepSleep wakes"]
        F6["F6: Unmixed Bloom64/640 Double-Hash<br/>u32 UID -> h2 == 1 -> 5 consecutive bits -> 100% adjacent FP"]
        F7["F7: 28b/32b Varint Asymmetry + Overlong 0s<br/>& Cross-Cell DataBundle u16 bundle_id Splicing"]
    end

    F1 --> LOSS["Silent Permanent Event Loss / Non-Convergence"]
    F2 --> LOSS
    F3 --> LOSS
    F4 --> LOSS
    F5 --> SEC["AEAD Nonce Reuse & Cross-Cell Payload Corruption"]
    F7 --> SEC
    F6 --> BAT["Unnecessary Main-MCU Wakes (Leaf Battery Drain)"]
```

---

### 2.1 Proof F1 — Linear Cancellation & Missing Avalanche in `commutative_fingerprint`

In `crates/meshanthrope-core/src/reconcile.rs:288-309`:

```math
\text{sum}(S) = \sum_{x \in S} \operatorname{u128\_le}(x.\text{id}) \bmod 2^{128}, \qquad \text{mixed\_lo} = \bigl(\text{sum\_lo} \oplus (|S| \cdot C_0)\bigr) \cdot C_1 \bmod 2^{64}
```

1. **Deterministic Disjoint-Set Collision (`0%` Overlap $\to$ `Converged`):** Unlike reference Negentropy (which sums $\operatorname{SHA-256}(\text{id}) \bmod 2^{256}$), `commutative_fingerprint` sums raw unhashed IDs. In `crates/mesh-sim/src/protocols.rs:604-613`, `make_sync_item` sets `id[0..4] = event_id.to_le_bytes()` and `id[4..8] = node_uid.to_le_bytes()`. For **any** `base_ev <= u32::MAX - 3` and **any** `node_uid: u32` (proven universally across all $2^{64}$ pairs by Kani harness `kani_universal_flaw_1_unhashed_fingerprint_cancellation`):
   - Anchor A holds $`A = \{e, e+3\}`$; Anchor B holds $`B = \{e+1, e+2\}`$ ($A \cap B = \emptyset$).
   - $|A| = |B| = 2$ and $(e + 2^{32}u) + (e + 3 + 2^{32}u) = 2e + 3 + 2^{33}u = (e + 1 + 2^{32}u) + (e + 2 + 2^{32}u) \pmod{2^{128}}$.
   - Both stores emit identical 16-byte fingerprints `[f7, 64, 85, 69, 3a, f0, f8, 8b, 00, 00, 00, 00, eb, 11, 31, 13]` (for $e=1, u=\texttt{0x12345678}$) and `reconcile_step` immediately returns `Ok(NegStepAction::Converged)`, stranding all 4 events permanently.
2. **$2$-Adic `T`-Function Non-Avalanche:** Multiplication mod $2^{64}$ propagates carries strictly from LSB toward MSB. Without a SplitMix64 right-shift xorshift (`z ^= z >> 30`), flipping bit 63 of `id[0..8]` changes **exactly `1` bit out of `128`** in the output fingerprint (`hamming_bits == 1`), and `ts_delta_ms` is completely unauthenticated.

**Required Fix:** Hash each `(item.ts_delta_ms, item.id)` through a pure `#![no_std]` zero-dependency cryptographic PRF or 128-bit SipHash-2-4 / SHA-256 truncation *before* modular $2^{128}$ accumulation:

```math
H_{\text{item}}(x) = \operatorname{SHA256\_trunc128}\bigl(\texttt{"MSH-NEG-V1"} \;\|\; x.\text{ts\_delta\_ms\_le4} \;\|\; x.\text{id}_{16}\bigr), \qquad \text{FP}(S) = \sum_{x \in S} H_{\text{item}}(x) \bmod 2^{128}
```

---

### 2.2 Proof F2 — Half-Open Lexicographic Boundary Error (`hi_prefix = [0xFF; 4]`)

In lexicographic `(ts_delta_ms, id_prefix)` space, the half-open timestamp interval $`[t_0, t_1) = \{x \mid t_0 \le x.\text{ts} \lt t_1\}`$ is:

```math
\bigl[(t_0,\, \texttt{0x00000000}),\; (t_1,\, \texttt{0x00000000})\bigr)
```

`reconcile_step` (`reconcile.rs:671`) and `encode_neg_mode1_split` (`protocols.rs:768`) instead pass `hi_prefix = [0xFF, 0xFF, 0xFF, 0xFF]`, causing `bounds_slice_with_prefix` (`reconcile.rs:570`) to evaluate:

```math
x.\text{ts} < t_1 \;\lor\; \bigl(x.\text{ts} = t_1 \;\land\; x.\text{prefix} < \texttt{0xFFFFFFFF}\bigr)
```

- **Witness A (Upper-Boundary Bleed):** Store A has `{(ts=500, id=0x11..)}` and Store B has `{(ts=500, id=0x11..), (ts=1000, id=0x22..)}`. Although `store_a.fingerprint_range(0, 1000) == store_b.fingerprint_range(0, 1000)`, `store_b.reconcile_step(Baseline, 0, 1000, &fp_a, &mut out)` leaks `ts == 1000` into `[0, 1000)` and emits `EmitMode2Ids { count: 2 }` instead of `Converged`.
- **Witness B (`0xFFFFFFFF` Blind Spot):** Conversely, an item `(ts = MAX_EPOCH_TS_DELTA_MS, id = [0xFF; 16])` fails strict `p < [0xFF; 4]`, so `reconcile_step(0, MAX_EPOCH_TS_DELTA_MS, &empty_fp)` returns `Converged` against an empty store!

**Required Fix:** Represent upper bounds using an explicit algebraic `Bound` enum (`Finite { ts: u32, id_prefix: [u8; 4] } | Infinity`, matching Negentropy `0x61` sentinel `ts = Infinity`), so half-open `[lo_ts, hi_ts)` maps cleanly to `[Finite(lo_ts, [0; 4]), Finite(hi_ts, [0; 4]))` and full-epoch reconciliation maps to `[Finite(0, [0; 4]), Infinity)`.

---

### 2.3 Proof F3 — Non-Self-Describing `Negentropy-LoRa (0x61)` Sub-Range Wire Frames & Tie Bugs

1. **`NegMode::Skip (0)` Unimplemented & Sub-Range Lower Bound Lost on Wire:** `decode_neg_mode1` (`reconcile.rs:381-391`) rejects compact `7 B` `Skip` entries with `TruncatedInput` and padded `23 B` `Skip` entries with `InvalidNegMode`, always initializing `acc_ts = 0`. When `reconcile_step_bounded` splits `[1000, 2000)` into `[1000, 1500)` and `[1500, 2000)`, `encode_neg_mode1` encodes `delta_0 = 1500 - 0 = 1500`, erasing `lo_ts = 1000` from the wire frame. (`crates/mesh-sim/src/protocols.rs:303, 3844` masked this only because `AirAction::InterAnchorNegSync` carried `lo_ts: u32` out-of-band in a Rust struct alongside `frame_bytes`!)
2. **Timestamp-Tie `Mode 2` + `diff_mode2_ids` Broken Under Both `ub` and `ub + 1`:** On a prefix-split timestamp tie `[(100, 0x00000000), (100, 0x80000000))`, `Mode 2` (`reconcile.rs:703`) encodes `ub = 100` with zero prefix bounds and zero lower bound:
   - `diff_mode2_ids(100, 100, ...)` evaluates `bounds_slice(100, 100) == empty`, returning `(missing_from_local = 9, needed_by_peer = 0)` — dropping `100%` of local-only items in that range and falsely flagging `8` already-owned items as missing!
   - `diff_mode2_ids(100, 101, ...)` (`protocols.rs:3681` `+1` clamp) sweeps already-converged items in `[0x80000000, 0xFFFFFFFF]` at `ts = 100`, causing `(1, 8)` (`7` spurious duplicate retransmissions).
3. **Atomic `(ts, 4B-prefix)` Tie Silent Drop & `2`-Way vs `8`-Way Split:** At `reconcile.rs:753`, `emit_count = count.min(max_ids)` (`12`) silently drops items `13..count` whenever `> 12` items share `(ts_delta_ms, 4B id_prefix)`. Furthermore, `reconcile_step_bounded` (`L711, L736`) emits only `2` ranges (`45–47 B`) instead of `k = max_mode1_ranges(profile)` (`8` @ `Baseline/FullAead`, `7` @ `ScopedAead`), multiplying multi-round RTT count by $\log_2(8) = 3\times$.

**Required Fix:** Implement unified `Negentropy-LoRa (0x61)` stream encoding supporting `Mode 0 (Skip)`, `Mode 1 (Fingerprint)`, and `Mode 2 (IdList)` in a single self-describing message with leading `Skip(lo_ts, lo_prefix)` on sub-ranges, full 16-byte `id` prefix/cursor pagination when `> 12` items share `(ts, 4B-prefix)`, `diff_mode2_bounded(lo_bound, hi_bound, ...)`, $k$-way (`7/8`-way) splitting in `meshanthrope-core`, and removal of out-of-band `lo_ts` from `mesh-sim`'s `AirAction`.

---

### 2.4 Proof F4 — `MmrLog` $O(1)$ Cross-Length Collision (ULP Bypass), $2^{32}$ Peak Collapse & Post-Reboot `Ok(0)`

1. **$O(1)$ Closed-Form 1-Item vs 2-Item `state_fp` Collision (`reconcile.rs:92-120, 186-195`):**
   - `mmr_hash_leaf` multiplies by odd FNV prime $P = \texttt{0x00000100000001B3}$, which has exact inverse $P^{-1} = \texttt{0x359C449BA5D8F33B} \pmod{2^{64}}$.
   - Peak bagging (`L186-194`) folds active peaks with `mmr_merge_peaks(bagged, peak)` **without binding `total_appends` and without domain-separating leaf hashes (`0x00`) from internal merges (`0x01`)**.
   - Consequently, for any 2-item log `[A, B]` with `peaks[1] = T`, setting `forged_lo = h_pre ^ (T * P^{-1} mod 2^64)` produces a 1-item log `[C]` with identical 64-bit `state_fp = 0x8371c0ee860f8b0a` and identical 16-bit `mmr_tip_trunc`, causing `ulp::evaluate_ulp_beacon_check` to return `UlpWakeDecision::StayInLowPower`!
2. **`MAX_PEAKS = 32` Collapse at $2^{32}$ Appends (`reconcile.rs:174, 187-193`):** `total_appends` is `u64`, yet `while h + 1 < MAX_PEAKS` stops merging at `h = 31` and peak bagging only reads bits `0..31` of `total_appends`. At `total_appends = 2^32` (`head_seq == 0` wraparound), bits `0..31` are all zero, collapsing `state_fp` to the empty-log constant `0xCBF2_9CE4_8422_2325 ^ cell_id`.
3. **Post-Reboot `deltas_since` False `Ok(0)` & Silent Buffer Truncation (`reconcile.rs:233-257`):** When an anchor reboots into `MmrLog<512>` and appends 10 items (`head_seq = 10`, `total_appends = 10 <= len`), line 233 (`if self.total_appends > self.len as u64`) skips eviction checking completely. A leaf querying with pre-reboot `since_seq = 50` gets `rel_since = seq.wrapping_sub(50) > 10` for all 10 items and receives **`Ok(0)` ("0 missing items")** instead of `Err(MmrError::HistoryEvicted)`! Also, `deltas_since` never checks `SyncCursorReq.mmr_tip_trunc` and silently truncates at `count == out.len()` instead of returning `Err(MmrError::BufferTooSmall)`.

**Required Fix:** Increase `MAX_PEAKS` to `64` (`+256 B` SRAM), use domain-separated cryptographic hashing (`0x00` leaf, `0x01` internal node, `0x02 || cell_id || total_appends` peak bagging), validate `(since_seq, mmr_tip_trunc)` against retained history (rejecting `since_seq != head_seq` whenever `since_seq` is outside `[oldest_seq - 1 .. head_seq]`, even when `total_appends <= N`), and return `Err(MmrError::BufferTooSmall)` when `pending > out.len()`.

---

### 2.5 Proof F5 — `FullAead` 4-Byte Wire-Nonce Collision (`compact_wire_nonce_4b`) & Placeholder Tag

In `crates/meshanthrope-core/src/crypto.rs:247-253`:

```math
W(\text{epoch}, c) = \text{epoch} \oplus \bigl(c \cdot \texttt{0x9E3779B9} \bmod 2^{32}\bigr)
```

`persistence::restore_after_wake` increments `reboot_epoch` on every `DeepSleepWake` and resets `msg_counter = 0`. Because $\texttt{0x9E3779B9} = \lfloor 2^{32}/\varphi \rfloor$, Fibonacci differences $|c_2 - c_1| = F_k$ cancel the upper bits of $c \cdot \texttt{0x9E3779B9} \bmod 2^{32}$. Specifically, at $F_{25} = 75{,}025$:

```math
W(1,\, 23) = \texttt{0x36FBEF9E} = W(11{,}894,\, 75{,}048)
```

`seal_frame_header(HeaderProfile::FullAead, ...)` emits identical wire nonces `[9e, ef, fb, 36]` and identical `25 B` `ScopedAad`s for two distinct plaintexts under the same key (catastrophic under ChaCha20-Poly1305 / AES-256-GCM). In addition, `compute_aead_tag` (`crypto.rs:206-242`) is currently an unencrypted non-cryptographic FNV/multiply-rotate checksum rather than real ChaCha20-Poly1305 AEAD.

**Required Fix:** Eliminate XOR-folded `(epoch, counter) -> u32` nonces! Use either:
- `ScopedAead` (`8 B` explicit `(reboot_epoch: u32, msg_counter: u32)` wire nonce — injective across all $2^{64}$ packets), OR
- For `4 B`-nonce profiles (`Baseline` / `FullAead`), a strictly monotonic `u32` packet counter persisted via NVS high-water-mark stride leases (`+256` on cold power loss, retained in RTC/Warm RAM across `DeepSleepWake` without resetting!) combined with `src_node (4 B) || key_epoch (2 B)` in the 96-bit AEAD nonce, backed by pure `#![no_std]` RFC 8439 ChaCha20-Poly1305.

---

### 2.6 Proof F6 — Unmixed `RecipientBloom64` & `RecipientBloom640` Double-Hashing Collapse

In `crates/meshanthrope-core/src/mailbox.rs:148-152` and `189-193`:

```math
h_1 = \text{tag} \bmod 2^{32}, \qquad h_2 = \bigl((\text{tag} \gg 32) \bmod 2^{32}\bigr) \;\lor\; 1
```

When `recipient_tag` is formed from a 32-bit `node_uid as u64` (`protocols.rs:2688, 2990`), `tag >> 32 == 0`, collapsing **`h2 == 1` for every node in the mesh**. Every recipient sets `k = 5` (or `k = 7`) adjacent bits `{uid, uid+1, ..., uid+k-1}`. Inserting just **2** mailbox entries (`uid = 100` and `uid = 105`) sets bits `100..=109`, causing **100% deterministic false-positive `WakeMainCore(MailboxBloomHit)` wakeups** on innocent UIDs `101, 102, 103, 104` (proven for all `uid <= u32::MAX - 5` by Kani harness `kani_universal_flaw_6_bloom64_adjacent_uid_100pct_fp`), vs. the theoretical $n=2, m=64, k=5$ Kirsch-Mitzenmacher FPR of `0.052%` (`1,900x` degradation). Furthermore, in `RecipientBloom640` (`M_BITS = 640 = 128 * 5`), `| 1` only guarantees $\gcd(h_2, 2) = 1$, not $\gcd(h_2, 5) = 1$.

**Required Fix:** Mix `recipient_tag` through a bijective 64-bit SplitMix64 / SipHash finalizer before extracting `(h1, h2)` (`z = splitmix64(tag); h1 = z as u32; h2 = ((z >> 32) as u32) | 1`, and for `M_BITS = 640`, ensure `h2 % 5 != 0` so $\gcd(h_2, 640) = 1$).

---

### 2.7 Proof F7 — `varint_u32` Domain/Canonicality Mismatch & Cross-Cell `DataBundle` Splicing

1. **LEB128 `u32` Asymmetry & Overlong Malleability (`codec.rs:844-877`):** `encode_varint_u32(v)` succeeds for every `v >= 2^28` (writing `5` bytes), whereas `decode_varint_u32` loops `while i < 4` and rejects every `v >= 2^28` with `Err(CodecError::TruncatedInput)` (proven for all $v \in [2^{28}, 2^{32}-1]$ by Kani harness `kani_universal_flaw_5_and_7_nonce_fold_and_varint_domain`). Conversely, `decode_varint_u32` accepts non-canonical overlong encodings (`[0x00]`, `[0x80, 0x00]`, `[0x80, 0x80, 0x00]`, `[0x80, 0x80, 0x80, 0x00]` all decode to `0`), making `decode_neg_mode1` wire frames malleable.
2. **Cross-Cell `DataBundleReassembler` Chunk Splicing & Hardcoded `count = 1` (`codec.rs:408-413, 538-545`):** `DataBundleReassembler` tracks active sessions solely by `(bundle_id: u16, total_chunks: u8)`, ignoring `DataBundleHeader.{cell_id, base_seq}` on subsequent chunks. Chunk 0 from `(cell_id = 1, base_seq = 10, bundle_id = 7)` and Chunk 1 from `(cell_id = 99, base_seq = 5000, bundle_id = 7)` splice without error (`Ok(Some(300))`) into a `300 B` cross-cell Franken-bundle! Also, `DataBundleChunker` hardcodes `DataBundleHeader.count = 1` on every chunk regardless of actual item count, and an interleaved chunk with a different `bundle_id` resets a single-slot reassembler mid-flight.

**Required Fix:** Enforce `v <= MAX_EPOCH_TS_DELTA_MS` (`(1 << 28) - 1`) in `encode_varint_u28` (or support canonical 5-byte `u32` with `5th_byte <= 0x0F`) AND reject non-minimal trailing `0x00` bytes (`i > 1 && last_byte == 0`) in `decode_varint_u32`; bind `(src_node, cell_id, base_seq, count, bundle_id, total_chunks)` in `DataBundleReassembler` (returning `Err(CodecError::ChunkBundleMismatch)` on any header mismatch) and pass genuine `item_count: u8` into `DataBundleChunker`.

---

## 3. Reproducing All Formal & Executable Proofs

```bash
# 1. Run all 7 positive regression & fix-verification proofs against live meshanthrope-core
cargo test -p meshanthrope-core --test wire_sync_flaw_witnesses -- --nocapture

# 2. Run all 7 Quint formal counterexample & positive fix verification suites
npx @informalsystems/quint test formal/quint/wire_sync_flaw_proofs.qnt
npx @informalsystems/quint test formal/quint/wire_sync_fix_proofs.qnt

# 3. Run Kani CBMC universal symbolic fix proofs (`kani_fix_5_*`, `kani_fix_7_*` + all 19 core harnesses)
cargo kani -p meshanthrope-core --tests
```

---

## 4. Applied Remediations & Positive Verification Results (`F1`–`F7` Fixed)

All 7 wire-protocol and reconciliation math defects (`F1`–`F7`) have been fixed across `crates/meshanthrope-core` and `crates/mesh-sim` (`#![no_std]`, zero `alloc`, `#![forbid(unsafe_code)]`, all `sram.rs` compile-time budgets passing):

| Fix | Module & Changes Applied | Positive Proof |
|---|---|---|
| **Fix F1** | `reconcile.rs::commutative_fingerprint` now pre-hashes `("MSH-NEG-V1" \|\| ts_delta_ms \|\| id)` with SHA-256 before modular $2^{128}$ accumulation and finalizes with `MSH-NEG-FIN1` SHA-256. | `proof_fix_1_sha256_prehashed_commutative_fingerprint_and_msb_avalanche` · `fix1_*_Test` |
| **Fix F2** | `reconcile.rs::reconcile_step` and `protocols.rs::encode_neg_mode1_split` use exact half-open `(hi_ts, [0; 4])` instead of `[0xFF; 4]`. | `proof_fix_2_reconcile_step_exact_half_open_no_boundary_bleed` · `fix2_*_Test` |
| **Fix F3** | Added `encode_neg_mode1_with_skip`, `decode_neg_mode1_with_skip` (`NegMode::Skip`), `diff_mode2_bounded`, and `reconcile_step_k_bounded` (`7`-way sub-range splits + non-truncating `ub`); `protocols.rs` decodes `Mode 0 Skip` bounds directly from wire bytes. | `proof_fix_3_self_describing_mode0_skip_kway_split_and_bounded_mode2_tie_diff` · `fix3_*_Test` |
| **Fix F4** | Raised `MAX_PEAKS = 64` in `MmrLog`, replaced FNV with domain-separated `CryptoHash::sha256` (`0x00` leaf / `0x01` merge / `0x02 \|\| cell_id \|\| total_appends` bag, backed by RustCrypto `sha2` via `meshanthrope-crypto::RustCryptoProvider`), enabled post-reboot `deltas_since` validation (`total_appends <= N`), and returned `Err(MmrError::BufferTooSmall)` on buffer overflow. | `proof_fix_4_sha256_mmr_64peaks_post_reboot_escalation_and_buffer_too_small` · `fix4_*_Test` |
| **Fix F5** | Replaced placeholder `compute_aead_tag` with trait-injected `AeadCipher` (`seal_frame_header` / `open_frame_header` backed by audited `#![no_std]` RustCrypto `chacha20poly1305` / `chacha20` / `poly1305` in `meshanthrope-crypto::RustCryptoProvider`) and replaced XOR-golden-ratio `compact_wire_nonce_4b` folding with bijective `(u16 epoch, u16 counter)` failing closed via `NonceExhausted` on overflow. | `proof_fix_5_bijective_compact_nonce_fail_closed_and_scoped_aead_injectivity` · `kani_fix_5_bijective_compact_nonce` · `fix5_*_Test` |
| **Fix F6** | Added bijective 6-round 32-bit Speck-style ARX mixing (`arx_mix64`) in `RecipientBloom64` and `RecipientBloom640` with $\gcd(h_2, 640) = 1$, eliminating adjacent `u32` UID false-positive clustering. | `proof_fix_6_splitmix64_bloom64_and_640_no_adjacent_uid_clustering` · `fix6_*_Test` |
| **Fix F7** | Enforced canonical minimal 4-byte `[0, 2^28 - 1]` domain (`PayloadExceedsMtu` on `>= 2^28`, `NonCanonicalVarint` on overlong zeros) in `varint_u32`; added `with_item_count` to `DataBundleChunker` and bound `(cell_id, base_seq, item_count, bundle_id, total_chunks)` in `DataBundleReassembler`. | `proof_fix_7_canonical_varint_and_databundle_cross_cell_splice_rejected` · `kani_fix_7_canonical_varint_roundtrip` · `fix7_*_Test` |
