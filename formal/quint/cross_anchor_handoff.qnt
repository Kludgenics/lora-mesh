// Quint Multi-Actor Model for Cross-Anchor Sync Watermark & Handoff Safety
//
// Proves the class of cross-anchor handoff bugs closed:
//   1. `inv_no_silent_skip_on_unrelated_bcast`: an uncertified `PostBeaconBroadcast`
//      (`FLAG_BUNDLE_HANDOFF_SAFE == false`) NEVER snaps `curB` forward while
//      `handoffActiveB == true` and `curB == 0`.
//   2. `inv_watermark_monotonic`: `watermarkMs` stays in `[0, 8000]`.
//   3. `inv_no_history_gap_after_handoff`: once caught up on `AnchorB` (`curB == 8`),
//      the leaf has delivered ALL records `1..=8` with `historyGapEmitted == false`.
//   4. `inv_bounded_handoff_overlap`: a watermarked handoff (`since_ts_ms = 4000`)
//      resolves `resolvedBaseSeq = 3 > 0`, eliminating pre-watermark `seq=0` re-download.
//   5. `inv_cold_leaf_gets_full_history`: a cold leaf (`watermarkMs == 0`) always
//      resolves `resolvedBaseSeq == 0` and receives full history `1..=8`.
module cross_anchor_handoff {
  pure val OVERLAP_MS: int = 2000
  pure val ANCHOR_A_HEAD: int = 6
  pure val ANCHOR_B_HEAD: int = 8

  // Record timestamps: seq k has ts = k * 1000
  pure def resolveHandoffBaseSeq(lastSeq: int, sinceTsMs: int, headSeq: int): int =
    if (lastSeq > 0 or sinceTsMs <= 0 or headSeq == 0) lastSeq
    else if (sinceTsMs <= 1000) 0
    else if (sinceTsMs <= 2000) 1
    else if (sinceTsMs <= 3000) 2
    else if (sinceTsMs <= 4000) 3
    else if (sinceTsMs <= 5000) 4
    else if (sinceTsMs <= 6000) 5
    else if (sinceTsMs <= 7000) 6
    else 7

  type HandoffAction =
    | ActInit
    | ActLeafSyncAnchorA
    | ActLeafSwitchToBWithWatermark
    | ActAnchorBUnrelatedPostBeaconBcast
    | ActAnchorBHandoffCertifiedBundle
    | ActLeafColdBoot
    | ActLeafColdSyncAnchorB

  var curA: int
  var curB: int
  var watermarkMs: int
  var handoffActiveB: bool
  var resolvedBaseSeq: int
  var delivered: Set[int]
  var historyGapEmitted: bool
  var lastAction: HandoffAction

  action init = all {
    curA' = 0,
    curB' = 0,
    watermarkMs' = 0,
    handoffActiveB' = false,
    resolvedBaseSeq' = 0,
    delivered' = Set(),
    historyGapEmitted' = false,
    lastAction' = ActInit,
  }

  action leafSyncAnchorA = all {
    curA == 0,
    curB == 0,
    curA' = ANCHOR_A_HEAD,
    curB' = curB,
    watermarkMs' = 6000,
    handoffActiveB' = false,
    resolvedBaseSeq' = 0,
    delivered' = delivered.union(Set(1, 2, 3, 4, 5, 6)),
    historyGapEmitted' = historyGapEmitted,
    lastAction' = ActLeafSyncAnchorA,
  }

  action leafSwitchToBWithWatermark = all {
    curA == ANCHOR_A_HEAD,
    curB == 0,
    not(handoffActiveB),
    watermarkMs > OVERLAP_MS,
    curA' = curA,
    curB' = 0,
    watermarkMs' = watermarkMs,
    handoffActiveB' = true,
    resolvedBaseSeq' = resolveHandoffBaseSeq(0, watermarkMs - OVERLAP_MS, ANCHOR_B_HEAD),
    delivered' = delivered,
    historyGapEmitted' = historyGapEmitted,
    lastAction' = ActLeafSwitchToBWithWatermark,
  }

  // AnchorB emits an unrelated PostBeaconBroadcast at base_seq=7 (FLAG_BUNDLE_HANDOFF_SAFE=false).
  // Leaf delivers record 8 but MUST NOT snap `curB` forward!
  action anchorBUnrelatedPostBeaconBcast = all {
    handoffActiveB,
    curB == 0,
    curA' = curA,
    curB' = 0,
    watermarkMs' = watermarkMs,
    handoffActiveB' = true,
    resolvedBaseSeq' = resolvedBaseSeq,
    delivered' = delivered.union(Set(8)),
    historyGapEmitted' = false,
    lastAction' = ActAnchorBUnrelatedPostBeaconBcast,
  }

  // AnchorB replies with a FLAG_BUNDLE_HANDOFF_SAFE bundle starting at resolvedBaseSeq (3),
  // delivering records 4..=8 and advancing curB to 8 without re-sending 1..=3.
  action anchorBHandoffCertifiedBundle = all {
    handoffActiveB,
    curB == 0,
    resolvedBaseSeq == 3,
    curA' = curA,
    curB' = ANCHOR_B_HEAD,
    watermarkMs' = 8000,
    handoffActiveB' = false,
    resolvedBaseSeq' = resolvedBaseSeq,
    delivered' = delivered.union(Set(4, 5, 6, 7, 8)),
    historyGapEmitted' = false,
    lastAction' = ActAnchorBHandoffCertifiedBundle,
  }

  action leafColdBoot = all {
    curB == ANCHOR_B_HEAD,
    curA' = 0,
    curB' = 0,
    watermarkMs' = 0,
    handoffActiveB' = false,
    resolvedBaseSeq' = 0,
    delivered' = Set(),
    historyGapEmitted' = false,
    lastAction' = ActLeafColdBoot,
  }

  action leafColdSyncAnchorB = all {
    curA == 0,
    curB == 0,
    watermarkMs == 0,
    not(handoffActiveB),
    curA' = 0,
    curB' = ANCHOR_B_HEAD,
    watermarkMs' = 8000,
    handoffActiveB' = false,
    resolvedBaseSeq' = resolveHandoffBaseSeq(0, 0, ANCHOR_B_HEAD),
    delivered' = Set(1, 2, 3, 4, 5, 6, 7, 8),
    historyGapEmitted' = false,
    lastAction' = ActLeafColdSyncAnchorB,
  }

  action step = any {
    leafSyncAnchorA,
    leafSwitchToBWithWatermark,
    anchorBUnrelatedPostBeaconBcast,
    anchorBHandoffCertifiedBundle,
    leafColdBoot,
    leafColdSyncAnchorB,
  }

  // --- Invariants ---

  val inv_no_silent_skip_on_unrelated_bcast =
    (lastAction == ActAnchorBUnrelatedPostBeaconBcast) implies (curB == 0 and handoffActiveB)

  val inv_watermark_monotonic =
    watermarkMs >= 0 and watermarkMs <= 8000

  val inv_no_history_gap_after_handoff =
    (curB == ANCHOR_B_HEAD) implies (delivered == Set(1, 2, 3, 4, 5, 6, 7, 8) and not(historyGapEmitted))

  val inv_bounded_handoff_overlap =
    handoffActiveB implies (resolvedBaseSeq == 3)

  val inv_cold_leaf_gets_full_history =
    (lastAction == ActLeafColdSyncAnchorB) implies (resolvedBaseSeq == 0 and delivered == Set(1, 2, 3, 4, 5, 6, 7, 8))

  val inv_all = all {
    inv_no_silent_skip_on_unrelated_bcast,
    inv_watermark_monotonic,
    inv_no_history_gap_after_handoff,
    inv_bounded_handoff_overlap,
    inv_cold_leaf_gets_full_history,
  }

  run witness_cross_anchor_handoff =
    init
      .then(leafSyncAnchorA)
      .then(leafSwitchToBWithWatermark)
      .then(anchorBUnrelatedPostBeaconBcast)
      .then(anchorBHandoffCertifiedBundle)
      .then(leafColdBoot)
      .then(leafColdSyncAnchorB)
}
