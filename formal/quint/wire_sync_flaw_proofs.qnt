// Quint Formal Proofs & Counterexample Witnesses for Meshanthrope Wire-Protocol & Sync Audit
// (`docs/14-wire-protocol-and-sync-math-audit.md`)
//
// Mechanically proves in Quint (`npx @informalsystems/quint test formal/quint/wire_sync_flaw_proofs.qnt`)
// the exact mathematical mechanisms behind the 7 wire-protocol & reconciliation flaws in `meshanthrope-core`:
//   1. Unhashed modular-addition `commutative_fingerprint` linear cancellation on disjoint sets `{1,4}` vs `{2,3}`
//   2. Half-open lexicographic `(ts, prefix)` boundary error (`hi_prefix = 0xFFFFFFFF` vs `(hi_ts, 0)`)
//   3. Missing `Mode 0 (Skip)` lower-bound framing on sub-range Mode-1/Mode-2 wire replies & timestamp-tie diff
//   4. Post-reboot `MmrLog::deltas_since(since_seq > head_seq)` returning `0` deltas when `total_appends <= N`
//   5. `FullAead` 4-byte nonce folding `epoch ^ (counter * 0x9E3779B9)` collision across `DeepSleepWake` epochs
//   6. Unmixed `RecipientBloom64` (`h2 = ((tag >> 32) | 1) == 1`) 100% false-positive clustering on `u32` UIDs
//   7. `DataBundleReassembler` cross-cell chunk splicing when keying solely by 16-bit `bundle_id`
module wire_sync_flaw_proofs {
  type Item = { ts: int, prefix: int, idSumVal: int }
  type Chunk = { cellId: int, baseSeq: int, bundleId: int, idx: int, total: int, tag: int }

  // --- Flaw 1: Unhashed commutative sum fingerprint `(count, sum(id))` ---
  pure def unhashedFp(items: Set[int]): (int, int) =
    (items.size(), items.fold(0, (acc, x) => acc + x))

  run flaw1_disjoint_sets_false_convergence_Test = {
    val anchorA = Set(1, 4)
    val anchorB = Set(2, 3)
    all {
      assert(anchorA.intersect(anchorB) == Set()),
      assert(unhashedFp(anchorA) == unhashedFp(anchorB))
    }
  }

  // --- Flaw 2: Half-open timestamp interval `[lo_ts, hi_ts)` vs buggy `(hi_ts, 0xFFFFFFFF)` ---
  pure val MAX_PREFIX: int = 4294967295 // 0xFFFF_FFFF

  pure def inTrueHalfOpen(it: Item, loTs: int, hiTs: int): bool =
    it.ts >= loTs and it.ts < hiTs

  // Mirrors `reconcile.rs:570` + `reconcile.rs:671` (`hi_prefix = [0xFF; 4]`)
  pure def inBuggyReconcileStep(it: Item, loTs: int, hiTs: int): bool =
    (it.ts >= loTs) and (it.ts < hiTs or (it.ts == hiTs and it.prefix < MAX_PREFIX))

  run flaw2_half_open_hi_prefix_bleed_and_blindspot_Test = {
    val itemAtBoundary = { ts: 1000, prefix: 34, idSumVal: 2 }
    val itemMaxPrefix  = { ts: 268435455, prefix: MAX_PREFIX, idSumVal: 9 }
    all {
      // Bleeds past `[0, 1000)` to include `ts == 1000` when `prefix < 0xFFFFFFFF`
      assert(not(inTrueHalfOpen(itemAtBoundary, 0, 1000))),
      assert(inBuggyReconcileStep(itemAtBoundary, 0, 1000)),
      // Yet excludes `prefix == 0xFFFFFFFF` at `hiTs == MAX_EPOCH_TS_DELTA_MS`
      assert(not(inBuggyReconcileStep(itemMaxPrefix, 0, 268435455)))
    }
  }

  // --- Flaw 3: Missing `Mode 0 Skip(lo_ts)` on sub-range wire reply + Mode-2 tie diff ---
  pure def rangeItems(store: Set[Item], loTs: int, hiTs: int): Set[Item] =
    store.filter(it => it.ts >= loTs and it.ts < hiTs)

  pure def rangePrefixItems(store: Set[Item], ts: int, loP: int, hiP: int): Set[Item] =
    store.filter(it => it.ts == ts and it.prefix >= loP and it.prefix < hiP)

  run flaw3_missing_skip_mode0_and_mode2_tie_diff_Test = {
    val earlyItem  = { ts: 100, prefix: 1, idSumVal: 99 }
    val sharedSub  = { ts: 1200, prefix: 2, idSumVal: 50 }
    val storeA     = Set(sharedSub)
    val storeB     = Set(earlyItem, sharedSub)
    // Sender A fingerprints sub-range `[1000, 1500)`, but wire `encode_neg_mode1` omits `lo_ts = 1000`,
    // forcing wire-only receiver B to evaluate `[0, 1500)` from `acc_ts = 0`:
    val senderSubSet   = rangeItems(storeA, 1000, 1500)
    val wireDecodedSet = rangeItems(storeB, 0, 1500)

    // Timestamp-tie Mode-2 diff bug (`ts = 100`, lower half `[0, 128)` vs upper half `[128, 256)`):
    val loShared = { ts: 100, prefix: 10, idSumVal: 1 }
    val hiShared = { ts: 100, prefix: 200, idSumVal: 2 }
    val bOnlyLo  = { ts: 100, prefix: 20, idSumVal: 3 }
    val tieStoreB = Set(loShared, hiShared, bOnlyLo)
    val peerIdsLo = Set(loShared)
    // `diff_mode2_ids(100, 100)` scans `[100, 100)` = empty!
    val localSliceExact = rangeItems(tieStoreB, 100, 100)
    val neededByPeerExact = localSliceExact.exclude(peerIdsLo)
    // `diff_mode2_ids(100, 101)` scans `[100, 101)` = sweeps `hiShared` outside `[0, 128)`!
    val localSliceClamped = rangeItems(tieStoreB, 100, 101)
    val neededByPeerClamped = localSliceClamped.exclude(peerIdsLo)

    all {
      assert(rangeItems(storeA, 1000, 1500) == rangeItems(storeB, 1000, 1500)),
      assert(senderSubSet != wireDecodedSet),
      assert(neededByPeerExact == Set()), // `bOnlyLo` permanently omitted!
      assert(neededByPeerClamped.contains(hiShared)), // Already-converged upper-half item falsely resent!
      assert(rangePrefixItems(tieStoreB, 100, 0, 128).exclude(peerIdsLo) == Set(bOnlyLo))
    }
  }

  // --- Flaw 4: Post-reboot `MmrLog::deltas_since` false `Ok(0)` when `total_appends <= N` ---
  // Mirrors `reconcile.rs:233-257` on `u32` modular arithmetic (`MOD32 = 2^32`)
  pure val MOD32: int = 4294967296

  pure def wrappingSub32(a: int, b: int): int =
    ((a - b) % MOD32 + MOD32) % MOD32

  pure def buggyMmrDeltasSince(capacityN: int, totalAppends: int, headSeq: int, sinceSeq: int): int = {
    val len = if (totalAppends < capacityN) totalAppends else capacityN
    val oldestSeq = headSeq - len + 1
    val evicted =
      if (totalAppends > len) {
        val span = wrappingSub32(headSeq, oldestSeq)
        val dist = wrappingSub32(headSeq, sinceSeq)
        dist > span and sinceSeq != wrappingSub32(oldestSeq, 1)
      } else {
        false
      }
    if (evicted) {
      -1 // Err(HistoryEvicted)
    } else {
      1.to(len).fold(0, (cnt, offset) => {
        val seq = oldestSeq + offset - 1
        val rel = wrappingSub32(seq, sinceSeq)
        if (rel > 0 and rel <= len) cnt + 1 else cnt
      })
    }
  }

  run flaw4_post_reboot_mmr_returns_zero_deltas_Test = {
    // Anchor rebooted into `MmrLog<512>` and appended 10 SOS items (`headSeq = 10`);
    // leaf queries with pre-reboot cursor `sinceSeq = 50`:
    val res = buggyMmrDeltasSince(512, 10, 10, 50)
    assert(res == 0) // Falsely claims 0 items needed instead of -1 (`Err`)!
  }

  // --- Flaw 5: `compact_wire_nonce_4b` XOR-Golden-Ratio collision across DeepSleep wakes ---
  // Bitwise XOR over 32-bit unsigned ints in pure Quint arithmetic:
  pure val BIT_POSITIONS: List[int] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
  ]

  pure def pow2(k: int): int =
    1.to(k).fold(1, (acc, _) => acc * 2)

  pure def xor32(a: int, b: int): int =
    BIT_POSITIONS.foldl(0, (acc, k) => {
      val p = pow2(k)
      val ba = (a / p) % 2
      val bb = (b / p) % 2
      if (ba != bb) acc + p else acc
    })

  pure def compactWireNonce4b(epoch: int, counter: int): int = {
    val prod = (counter * 2654435769) % MOD32
    xor32(epoch, prod)
  }

  run flaw5_full_aead_nonce_reuse_Test = {
    val w1 = compactWireNonce4b(1, 23)
    val w2 = compactWireNonce4b(11894, 75048)
    all {
      assert((1, 23) != (11894, 75048)),
      assert(w1 == w2)
    }
  }

  // --- Flaw 6: Unmixed `RecipientBloom64` (`h2 = ((tag >> 32) | 1) == 1` for u32 UIDs) ---
  pure def bloom64ProbesForU32Uid(uid: int): Set[int] = {
    val h1 = uid % MOD32
    val h2 = 1 // `(uid >> 32) | 1 == 0 | 1 == 1` for every u32 `node_uid as u64`
    Set(0, 1, 2, 3, 4).map(i => (h1 + i * h2) % 64)
  }

  run flaw6_bloom64_adjacent_uid_100pct_false_positive_Test = {
    val filterBits = bloom64ProbesForU32Uid(100).union(bloom64ProbesForU32Uid(105))
    all {
      assert(bloom64ProbesForU32Uid(101).subseteq(filterBits)),
      assert(bloom64ProbesForU32Uid(102).subseteq(filterBits)),
      assert(bloom64ProbesForU32Uid(103).subseteq(filterBits)),
      assert(bloom64ProbesForU32Uid(104).subseteq(filterBits))
    }
  }

  // --- Flaw 7: `DataBundleReassembler` cross-cell chunk splicing on `bundleId` ---
  pure def buggySameBundleSession(c0: Chunk, c1: Chunk): bool =
    c0.bundleId == c1.bundleId and c0.total == c1.total

  run flaw7_databundle_cross_cell_chunk_splicing_Test = {
    val chunk0Cell1  = { cellId: 1, baseSeq: 10, bundleId: 7, idx: 0, total: 2, tag: 170 }
    val chunk1Cell99 = { cellId: 99, baseSeq: 5000, bundleId: 7, idx: 1, total: 2, tag: 187 }
    all {
      assert(chunk0Cell1.cellId != chunk1Cell99.cellId),
      assert(chunk0Cell1.baseSeq != chunk1Cell99.baseSeq),
      assert(buggySameBundleSession(chunk0Cell1, chunk1Cell99))
    }
  }
}
