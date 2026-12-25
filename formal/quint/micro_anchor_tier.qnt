// Quint Adversarial Multi-Actor Model for 2-Tier Orthogonal MicroAnchor Distribution
// (`HilltopAnchor` on `TIER_WIDE` <-> single-radio `MicroAnchor` <-> `Leaf1`, `Leaf2`)
//
// Models real single-radio SX1262 half-duplex constraints, nondeterministic RF drops
// on every link, partial check-ins, `MicroAnchor` crash/offline, `MicroAnchorProxyPolicy`
// 1-hop anti-chaining, and ETSI `h1.4` (865-868 MHz, 1% DC, `FSK_50K` 40 ms) budgets:
//
//   1. `inv_zero_targeted_phy_mismatch`: derived from live TX/RX tiers on every frame.
//   2. `inv_micro_never_deaf_at_hilltop_window`: `LocalSlotReap` guarantees an online
//      single-radio `MicroAnchor` is ALWAYS back on `TIER_WIDE` before `EpHilltopWindow`
//      (even when 0 leaves check in or packets drop).
//   3. `inv_no_unsolicited_micro_beacon`: when 0 local leaves check in during a slot,
//      `MicroAnchor` emits 0 frames (`MicroAnchorProxyPolicy::emits_periodic_beacon == false`).
//   4. `inv_single_coalesced_local_burst_and_h14_dc`: `<= 1` coalesced `FSK_50K` burst
//      (`<= 40 ms` << `950 ms` 1% `h1.4` per-epoch budget) heals all checking-in leaves.
//   5. `inv_no_downlink_to_uplink_echo`: hilltop-originated record `1` never enters
//      `pendingWideUplinks` (zero downlink->uplink echo loop).
//   6. `inv_preserve_uplinks_until_hilltop_commit`: accepted local uplinks remain in
//      `pendingWideUplinks` across wide-tier RF drops until `HilltopAnchor` receives them.
//   7. `inv_one_hop_no_micro_chaining`: `MicroAnchor -> MicroAnchor` proxy requests are
//      always rejected (`maxProxyHopsObserved <= 1`).
//   8. `inv_bounded_leaf_fallback`: after `MAX_LOCAL_MISSES` consecutive missed local slots
//      (e.g. `MicroAnchor` offline or RF loss), a leaf drops its local lease and falls back
//      to `TIER_WIDE` so it never bricks on `TIER_LOCAL`.
module micro_anchor_tier {
  pure val TIER_SLEEP: int = -1
  pure val TIER_WIDE: int = 0   // EU868 h1.7 869.525 MHz ShortFast (152 ms) / US915 wide
  pure val TIER_LOCAL: int = 1  // Orthogonal EU868 h1.4 867.5 MHz / US915 FHSS FSK_50K (40 ms)

  pure val TOA_WIDE_FRAME_MS: int = 152
  pure val TOA_LOCAL_BUNDLE_MS: int = 40
  pure val H14_EPOCH_BUDGET_MS: int = 950  // 1.0% of 95,000 ms beacon epoch
  pure val MAX_LOCAL_MISSES: int = 2

  type EpochPhase =
    | EpHilltopWindow
    | EpLocalCheckIn
    | EpLocalReplyAndReap
    | EpWideUplink

  type LeafAttachMode =
    | ModeLocal
    | ModeWideFallback

  type MicroTierAction =
    | ActInit
    | ActHilltopWideDeliver
    | ActHilltopWideDrop
    | ActOpenLocalWindow
    | ActLeaf1CheckInOrUplink
    | ActLeaf1CheckInLost
    | ActLeaf2CheckInOrUplink
    | ActRogueMicroChainRejected
    | ActCloseCheckInWindow
    | ActLocalQuietReap
    | ActMicroCoalescedReplyAll
    | ActMicroCoalescedReplyPartial1
    | ActMicroCoalescedReplyDropped
    | ActWideAggregatedUplinkDeliver
    | ActWideAggregatedUplinkDrop
    | ActSkipWideUplink
    | ActMicroGoOffline
    | ActMicroRecoverOnline

  var epochPhase: EpochPhase
  var microOnline: bool
  var microTier: int
  var localSlotReapArmed: bool

  var hilltopSet: Set[int]
  var microSet: Set[int]
  var acceptedLeafUplinks: Set[int]
  var pendingWideUplinks: Set[int]
  var leaf1Set: Set[int]
  var leaf2Set: Set[int]

  var leaf1Mode: LeafAttachMode
  var leaf1AwakeTier: int
  var leaf1Misses: int
  var leaf1AttemptedSlot: bool
  var leaf2AwakeTier: int
  var leaf2AttemptedSlot: bool

  var microRxAnyCheckIn: bool
  var localBurstsThisEpoch: int
  var wideUplinksThisEpoch: int
  var microLocalTxEpochMs: int

  // Derived safety & policy trap latches (NEVER reset once tripped!)
  var phyMismatchDetected: bool
  var deafAtHilltopWindow: bool
  var maxProxyHopsObserved: int
  var chainingRejectCount: int

  var lastAction: MicroTierAction

  action init = all {
    epochPhase' = EpHilltopWindow,
    microOnline' = true,
    microTier' = TIER_WIDE,
    localSlotReapArmed' = false,
    hilltopSet' = Set(1),
    microSet' = Set(),
    acceptedLeafUplinks' = Set(),
    pendingWideUplinks' = Set(),
    leaf1Set' = Set(),
    leaf2Set' = Set(),
    leaf1Mode' = ModeLocal,
    leaf1AwakeTier' = TIER_SLEEP,
    leaf1Misses' = 0,
    leaf1AttemptedSlot' = false,
    leaf2AwakeTier' = TIER_SLEEP,
    leaf2AttemptedSlot' = false,
    microRxAnyCheckIn' = false,
    localBurstsThisEpoch' = 0,
    wideUplinksThisEpoch' = 0,
    microLocalTxEpochMs' = 0,
    phyMismatchDetected' = false,
    deafAtHilltopWindow' = false,
    maxProxyHopsObserved' = 0,
    chainingRejectCount' = 0,
    lastAction' = ActInit,
  }

  // --- Phase 1: Hilltop Wide-Tier Beacon & Broadcast Window ---
  // Derives `deafAtHilltopWindow` from live `microTier` so any un-reaped local lease fails!
  action hilltopWideDeliver = all {
    epochPhase == EpHilltopWindow,
    val microDeaf = (microOnline and microTier != TIER_WIDE)
    val nextMicroSet =
      if (microOnline and microTier == TIER_WIDE) microSet.union(hilltopSet)
      else microSet
    // A leaf that fell back to TIER_WIDE also recovers directly from Hilltop on TIER_WIDE.
    val nextLeaf1Set =
      if (leaf1Mode == ModeWideFallback) leaf1Set.union(hilltopSet)
      else leaf1Set
    all {
      epochPhase' = EpLocalCheckIn,
      deafAtHilltopWindow' = (deafAtHilltopWindow or microDeaf),
      microSet' = nextMicroSet,
      leaf1Set' = nextLeaf1Set,
      // Note: `pendingWideUplinks` is NOT polluted by hilltop downlink (no echo loop)
      pendingWideUplinks' = pendingWideUplinks.exclude(hilltopSet),
      microOnline' = microOnline,
      microTier' = microTier,
      localSlotReapArmed' = localSlotReapArmed,
      hilltopSet' = hilltopSet,
      acceptedLeafUplinks' = acceptedLeafUplinks,
      leaf2Set' = leaf2Set,
      leaf1Mode' = leaf1Mode,
      leaf1AwakeTier' = TIER_SLEEP,
      leaf1Misses' = leaf1Misses,
      leaf1AttemptedSlot' = false,
      leaf2AwakeTier' = TIER_SLEEP,
      leaf2AttemptedSlot' = false,
      microRxAnyCheckIn' = false,
      localBurstsThisEpoch' = 0,
      wideUplinksThisEpoch' = 0,
      microLocalTxEpochMs' = 0,
      phyMismatchDetected' = phyMismatchDetected,
      maxProxyHopsObserved' = maxProxyHopsObserved,
      chainingRejectCount' = chainingRejectCount,
      lastAction' = ActHilltopWideDeliver,
    }
  }

  action hilltopWideDrop = all {
    epochPhase == EpHilltopWindow,
    val microDeaf = (microOnline and microTier != TIER_WIDE)
    all {
      epochPhase' = EpLocalCheckIn,
      deafAtHilltopWindow' = (deafAtHilltopWindow or microDeaf),
      microOnline' = microOnline,
      microTier' = microTier,
      localSlotReapArmed' = localSlotReapArmed,
      hilltopSet' = hilltopSet,
      microSet' = microSet,
      acceptedLeafUplinks' = acceptedLeafUplinks,
      pendingWideUplinks' = pendingWideUplinks,
      leaf1Set' = leaf1Set,
      leaf2Set' = leaf2Set,
      leaf1Mode' = leaf1Mode,
      leaf1AwakeTier' = TIER_SLEEP,
      leaf1Misses' = leaf1Misses,
      leaf1AttemptedSlot' = false,
      leaf2AwakeTier' = TIER_SLEEP,
      leaf2AttemptedSlot' = false,
      microRxAnyCheckIn' = false,
      localBurstsThisEpoch' = 0,
      wideUplinksThisEpoch' = 0,
      microLocalTxEpochMs' = 0,
      phyMismatchDetected' = phyMismatchDetected,
      maxProxyHopsObserved' = maxProxyHopsObserved,
      chainingRejectCount' = chainingRejectCount,
      lastAction' = ActHilltopWideDrop,
    }
  }

  // --- Phase 2: Inter-Beacon Bounded Local Check-In & Uplink Sub-Window ---
  action openLocalWindow = all {
    epochPhase == EpLocalCheckIn,
    not(localSlotReapArmed),
    microTier == TIER_WIDE or not(microOnline),
    microTier' = if (microOnline) TIER_LOCAL else TIER_SLEEP,
    localSlotReapArmed' = microOnline,
    leaf1AwakeTier' = if (leaf1Mode == ModeLocal) TIER_LOCAL else TIER_SLEEP,
    leaf2AwakeTier' = TIER_LOCAL,
    epochPhase' = EpLocalCheckIn,
    microOnline' = microOnline,
    hilltopSet' = hilltopSet,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    pendingWideUplinks' = pendingWideUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1Misses' = leaf1Misses,
    leaf1AttemptedSlot' = leaf1AttemptedSlot,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    wideUplinksThisEpoch' = wideUplinksThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    chainingRejectCount' = chainingRejectCount,
    lastAction' = ActOpenLocalWindow,
  }

  // Leaf1 checks in and originates local record 2 on TIER_LOCAL (received by online MicroAnchor).
  action leaf1CheckInOrUplink = all {
    epochPhase == EpLocalCheckIn,
    localSlotReapArmed,
    microOnline,
    leaf1Mode == ModeLocal,
    leaf1AwakeTier == TIER_LOCAL,
    not(leaf1AttemptedSlot),
    val mismatch = (microTier != TIER_LOCAL)
    val isNewRec = not(hilltopSet.contains(2)) and not(microSet.contains(2))
    all {
      phyMismatchDetected' = (phyMismatchDetected or mismatch),
      leaf1AttemptedSlot' = true,
      leaf1Set' = leaf1Set.union(Set(2)),
      microRxAnyCheckIn' = not(mismatch),
      microSet' = if (not(mismatch)) microSet.union(Set(2)) else microSet,
      acceptedLeafUplinks' = if (not(mismatch)) acceptedLeafUplinks.union(Set(2)) else acceptedLeafUplinks,
      pendingWideUplinks' =
        if (not(mismatch) and isNewRec) pendingWideUplinks.union(Set(2))
        else pendingWideUplinks,
      maxProxyHopsObserved' = if (maxProxyHopsObserved < 1) 1 else maxProxyHopsObserved,
      epochPhase' = epochPhase,
      microOnline' = microOnline,
      microTier' = microTier,
      localSlotReapArmed' = localSlotReapArmed,
      hilltopSet' = hilltopSet,
      leaf2Set' = leaf2Set,
      leaf1Mode' = leaf1Mode,
      leaf1AwakeTier' = leaf1AwakeTier,
      leaf1Misses' = leaf1Misses,
      leaf2AwakeTier' = leaf2AwakeTier,
      leaf2AttemptedSlot' = leaf2AttemptedSlot,
      localBurstsThisEpoch' = localBurstsThisEpoch,
      wideUplinksThisEpoch' = wideUplinksThisEpoch,
      microLocalTxEpochMs' = microLocalTxEpochMs,
      deafAtHilltopWindow' = deafAtHilltopWindow,
      chainingRejectCount' = chainingRejectCount,
      lastAction' = ActLeaf1CheckInOrUplink,
    }
  }

  // Leaf1 transmits a local check-in, but it drops on RF (or MicroAnchor is offline).
  action leaf1CheckInLost = all {
    epochPhase == EpLocalCheckIn,
    leaf1Mode == ModeLocal,
    (localSlotReapArmed or not(microOnline)),
    not(leaf1AttemptedSlot),
    leaf1AttemptedSlot' = true,
    leaf1AwakeTier' = TIER_LOCAL,
    epochPhase' = epochPhase,
    microOnline' = microOnline,
    microTier' = microTier,
    localSlotReapArmed' = localSlotReapArmed,
    hilltopSet' = hilltopSet,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    pendingWideUplinks' = pendingWideUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1Misses' = leaf1Misses,
    leaf2AwakeTier' = leaf2AwakeTier,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    wideUplinksThisEpoch' = wideUplinksThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    chainingRejectCount' = chainingRejectCount,
    lastAction' = ActLeaf1CheckInLost,
  }

  // Leaf2 checks in and originates local record 3 on TIER_LOCAL.
  action leaf2CheckInOrUplink = all {
    epochPhase == EpLocalCheckIn,
    localSlotReapArmed,
    microOnline,
    leaf2AwakeTier == TIER_LOCAL,
    not(leaf2AttemptedSlot),
    val mismatch = (microTier != TIER_LOCAL)
    val isNewRec = not(hilltopSet.contains(3)) and not(microSet.contains(3))
    all {
      phyMismatchDetected' = (phyMismatchDetected or mismatch),
      leaf2AttemptedSlot' = true,
      leaf2Set' = leaf2Set.union(Set(3)),
      microRxAnyCheckIn' = (microRxAnyCheckIn or not(mismatch)),
      microSet' = if (not(mismatch)) microSet.union(Set(3)) else microSet,
      acceptedLeafUplinks' = if (not(mismatch)) acceptedLeafUplinks.union(Set(3)) else acceptedLeafUplinks,
      pendingWideUplinks' =
        if (not(mismatch) and isNewRec) pendingWideUplinks.union(Set(3))
        else pendingWideUplinks,
      maxProxyHopsObserved' = if (maxProxyHopsObserved < 1) 1 else maxProxyHopsObserved,
      epochPhase' = epochPhase,
      microOnline' = microOnline,
      microTier' = microTier,
      localSlotReapArmed' = localSlotReapArmed,
      hilltopSet' = hilltopSet,
      leaf1Set' = leaf1Set,
      leaf1Mode' = leaf1Mode,
      leaf1AwakeTier' = leaf1AwakeTier,
      leaf1Misses' = leaf1Misses,
      leaf1AttemptedSlot' = leaf1AttemptedSlot,
      leaf2AwakeTier' = leaf2AwakeTier,
      localBurstsThisEpoch' = localBurstsThisEpoch,
      wideUplinksThisEpoch' = wideUplinksThisEpoch,
      microLocalTxEpochMs' = microLocalTxEpochMs,
      deafAtHilltopWindow' = deafAtHilltopWindow,
      chainingRejectCount' = chainingRejectCount,
      lastAction' = ActLeaf2CheckInOrUplink,
    }
  }

  // Another MicroAnchor attempts multi-hop proxy chaining on TIER_LOCAL -> rejected fail-closed!
  action rogueMicroChainRejected = all {
    epochPhase == EpLocalCheckIn,
    localSlotReapArmed,
    chainingRejectCount == 0,
    chainingRejectCount' = 1,
    epochPhase' = epochPhase,
    microOnline' = microOnline,
    microTier' = microTier,
    localSlotReapArmed' = localSlotReapArmed,
    hilltopSet' = hilltopSet,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    pendingWideUplinks' = pendingWideUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1AwakeTier' = leaf1AwakeTier,
    leaf1Misses' = leaf1Misses,
    leaf1AttemptedSlot' = leaf1AttemptedSlot,
    leaf2AwakeTier' = leaf2AwakeTier,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    wideUplinksThisEpoch' = wideUplinksThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    lastAction' = ActRogueMicroChainRejected,
  }

  action closeCheckInWindow = all {
    epochPhase == EpLocalCheckIn,
    (localSlotReapArmed or not(microOnline)),
    epochPhase' = EpLocalReplyAndReap,
    microOnline' = microOnline,
    microTier' = microTier,
    localSlotReapArmed' = localSlotReapArmed,
    hilltopSet' = hilltopSet,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    pendingWideUplinks' = pendingWideUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1AwakeTier' = leaf1AwakeTier,
    leaf1Misses' = leaf1Misses,
    leaf1AttemptedSlot' = leaf1AttemptedSlot,
    leaf2AwakeTier' = leaf2AwakeTier,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    wideUplinksThisEpoch' = wideUplinksThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    chainingRejectCount' = chainingRejectCount,
    lastAction' = ActCloseCheckInWindow,
  }

  // --- Phase 3: Coalesced Local Reply & Mandatory Reap Back to TIER_WIDE ---

  // Quiet slot (0 check-ins received, or MicroAnchor offline): 0 TX, mandatory reap to TIER_WIDE!
  action localQuietReap = all {
    epochPhase == EpLocalReplyAndReap,
    not(microRxAnyCheckIn) or not(microOnline),
    val nextMisses =
      if (leaf1Mode == ModeLocal and leaf1AttemptedSlot)
        if (leaf1Misses + 1 >= MAX_LOCAL_MISSES) MAX_LOCAL_MISSES else leaf1Misses + 1
      else leaf1Misses
    val nextMode =
      if (nextMisses >= MAX_LOCAL_MISSES) ModeWideFallback else leaf1Mode
    all {
      epochPhase' = EpWideUplink,
      microTier' = if (microOnline) TIER_WIDE else TIER_SLEEP,
      localSlotReapArmed' = false,
      leaf1Misses' = nextMisses,
      leaf1Mode' = nextMode,
      leaf1AwakeTier' = TIER_SLEEP,
      leaf2AwakeTier' = TIER_SLEEP,
      localBurstsThisEpoch' = 0,
      microLocalTxEpochMs' = 0,
      microOnline' = microOnline,
      hilltopSet' = hilltopSet,
      microSet' = microSet,
      acceptedLeafUplinks' = acceptedLeafUplinks,
      pendingWideUplinks' = pendingWideUplinks,
      leaf1Set' = leaf1Set,
      leaf2Set' = leaf2Set,
      leaf1AttemptedSlot' = leaf1AttemptedSlot,
      leaf2AttemptedSlot' = leaf2AttemptedSlot,
      microRxAnyCheckIn' = microRxAnyCheckIn,
      wideUplinksThisEpoch' = wideUplinksThisEpoch,
      phyMismatchDetected' = phyMismatchDetected,
      deafAtHilltopWindow' = deafAtHilltopWindow,
      maxProxyHopsObserved' = maxProxyHopsObserved,
      chainingRejectCount' = chainingRejectCount,
      lastAction' = ActLocalQuietReap,
    }
  }

  // Coalesced 1-burst FSK_50K reply received by all awake local leaves, then atomic reap to TIER_WIDE.
  action microCoalescedReplyAll = all {
    epochPhase == EpLocalReplyAndReap,
    microOnline,
    microRxAnyCheckIn,
    val mismatch1 = (leaf1Mode == ModeLocal and leaf1AwakeTier != TIER_LOCAL)
    val mismatch2 = (leaf2AwakeTier != TIER_LOCAL)
    all {
      epochPhase' = EpWideUplink,
      phyMismatchDetected' = (phyMismatchDetected or mismatch1 or mismatch2),
      leaf1Set' = if (leaf1Mode == ModeLocal and not(mismatch1)) leaf1Set.union(microSet) else leaf1Set,
      leaf2Set' = if (not(mismatch2)) leaf2Set.union(microSet) else leaf2Set,
      leaf1Misses' = if (leaf1Mode == ModeLocal) 0 else leaf1Misses,
      leaf1Mode' = leaf1Mode,
      microTier' = TIER_WIDE,
      localSlotReapArmed' = false,
      leaf1AwakeTier' = TIER_SLEEP,
      leaf2AwakeTier' = TIER_SLEEP,
      localBurstsThisEpoch' = 1,
      microLocalTxEpochMs' = TOA_LOCAL_BUNDLE_MS,
      microOnline' = microOnline,
      hilltopSet' = hilltopSet,
      microSet' = microSet,
      acceptedLeafUplinks' = acceptedLeafUplinks,
      pendingWideUplinks' = pendingWideUplinks,
      leaf1AttemptedSlot' = leaf1AttemptedSlot,
      leaf2AttemptedSlot' = leaf2AttemptedSlot,
      microRxAnyCheckIn' = microRxAnyCheckIn,
      wideUplinksThisEpoch' = wideUplinksThisEpoch,
      deafAtHilltopWindow' = deafAtHilltopWindow,
      maxProxyHopsObserved' = maxProxyHopsObserved,
      chainingRejectCount' = chainingRejectCount,
      lastAction' = ActMicroCoalescedReplyAll,
    }
  }

  // Asymmetric RF loss: Leaf1 receives the coalesced burst, Leaf2 misses it (divergent cursors!).
  action microCoalescedReplyPartial1 = all {
    epochPhase == EpLocalReplyAndReap,
    microOnline,
    microRxAnyCheckIn,
    val mismatch1 = (leaf1Mode == ModeLocal and leaf1AwakeTier != TIER_LOCAL)
    all {
      epochPhase' = EpWideUplink,
      phyMismatchDetected' = (phyMismatchDetected or mismatch1),
      leaf1Set' = if (leaf1Mode == ModeLocal and not(mismatch1)) leaf1Set.union(microSet) else leaf1Set,
      leaf2Set' = leaf2Set,
      leaf1Misses' = if (leaf1Mode == ModeLocal) 0 else leaf1Misses,
      leaf1Mode' = leaf1Mode,
      microTier' = TIER_WIDE,
      localSlotReapArmed' = false,
      leaf1AwakeTier' = TIER_SLEEP,
      leaf2AwakeTier' = TIER_SLEEP,
      localBurstsThisEpoch' = 1,
      microLocalTxEpochMs' = TOA_LOCAL_BUNDLE_MS,
      microOnline' = microOnline,
      hilltopSet' = hilltopSet,
      microSet' = microSet,
      acceptedLeafUplinks' = acceptedLeafUplinks,
      pendingWideUplinks' = pendingWideUplinks,
      leaf1AttemptedSlot' = leaf1AttemptedSlot,
      leaf2AttemptedSlot' = leaf2AttemptedSlot,
      microRxAnyCheckIn' = microRxAnyCheckIn,
      wideUplinksThisEpoch' = wideUplinksThisEpoch,
      deafAtHilltopWindow' = deafAtHilltopWindow,
      maxProxyHopsObserved' = maxProxyHopsObserved,
      chainingRejectCount' = chainingRejectCount,
      lastAction' = ActMicroCoalescedReplyPartial1,
    }
  }

  // Coalesced reply dropped for Leaf1 -> increments Leaf1 miss counter (triggers fallback at 2!).
  action microCoalescedReplyDropped = all {
    epochPhase == EpLocalReplyAndReap,
    microOnline,
    microRxAnyCheckIn,
    val nextMisses =
      if (leaf1Mode == ModeLocal and leaf1AttemptedSlot)
        if (leaf1Misses + 1 >= MAX_LOCAL_MISSES) MAX_LOCAL_MISSES else leaf1Misses + 1
      else leaf1Misses
    val nextMode =
      if (nextMisses >= MAX_LOCAL_MISSES) ModeWideFallback else leaf1Mode
    all {
      epochPhase' = EpWideUplink,
      microTier' = TIER_WIDE,
      localSlotReapArmed' = false,
      leaf1Misses' = nextMisses,
      leaf1Mode' = nextMode,
      leaf1AwakeTier' = TIER_SLEEP,
      leaf2AwakeTier' = TIER_SLEEP,
      localBurstsThisEpoch' = 1,
      microLocalTxEpochMs' = TOA_LOCAL_BUNDLE_MS,
      microOnline' = microOnline,
      hilltopSet' = hilltopSet,
      microSet' = microSet,
      acceptedLeafUplinks' = acceptedLeafUplinks,
      pendingWideUplinks' = pendingWideUplinks,
      leaf1Set' = leaf1Set,
      leaf2Set' = leaf2Set,
      leaf1AttemptedSlot' = leaf1AttemptedSlot,
      leaf2AttemptedSlot' = leaf2AttemptedSlot,
      microRxAnyCheckIn' = microRxAnyCheckIn,
      wideUplinksThisEpoch' = wideUplinksThisEpoch,
      phyMismatchDetected' = phyMismatchDetected,
      deafAtHilltopWindow' = deafAtHilltopWindow,
      maxProxyHopsObserved' = maxProxyHopsObserved,
      chainingRejectCount' = chainingRejectCount,
      lastAction' = ActMicroCoalescedReplyDropped,
    }
  }

  // --- Phase 4: Aggregated Rooftop -> Hilltop Wide-Tier Uplink ---

  // MicroAnchor packs all `pendingWideUplinks` into ONE `TIER_WIDE` bundle; clears ONLY on delivery!
  action wideAggregatedUplinkDeliver = all {
    epochPhase == EpWideUplink,
    microOnline,
    microTier == TIER_WIDE,
    pendingWideUplinks != Set(),
    epochPhase' = EpHilltopWindow,
    hilltopSet' = hilltopSet.union(pendingWideUplinks),
    pendingWideUplinks' = Set(),
    wideUplinksThisEpoch' = 1,
    microOnline' = microOnline,
    microTier' = TIER_WIDE,
    localSlotReapArmed' = false,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1AwakeTier' = TIER_SLEEP,
    leaf1Misses' = leaf1Misses,
    leaf1AttemptedSlot' = leaf1AttemptedSlot,
    leaf2AwakeTier' = TIER_SLEEP,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    chainingRejectCount' = chainingRejectCount,
    lastAction' = ActWideAggregatedUplinkDeliver,
  }

  // Wide uplink collides/drops on RF -> `pendingWideUplinks` MUST remain intact for next epoch!
  action wideAggregatedUplinkDrop = all {
    epochPhase == EpWideUplink,
    microOnline,
    microTier == TIER_WIDE,
    pendingWideUplinks != Set(),
    epochPhase' = EpHilltopWindow,
    pendingWideUplinks' = pendingWideUplinks,
    wideUplinksThisEpoch' = 1,
    microOnline' = microOnline,
    microTier' = TIER_WIDE,
    localSlotReapArmed' = false,
    hilltopSet' = hilltopSet,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1AwakeTier' = TIER_SLEEP,
    leaf1Misses' = leaf1Misses,
    leaf1AttemptedSlot' = leaf1AttemptedSlot,
    leaf2AwakeTier' = TIER_SLEEP,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    chainingRejectCount' = chainingRejectCount,
    lastAction' = ActWideAggregatedUplinkDrop,
  }

  action skipWideUplink = all {
    epochPhase == EpWideUplink,
    (pendingWideUplinks == Set() or not(microOnline)),
    epochPhase' = EpHilltopWindow,
    wideUplinksThisEpoch' = 0,
    microOnline' = microOnline,
    microTier' = microTier,
    localSlotReapArmed' = localSlotReapArmed,
    hilltopSet' = hilltopSet,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    pendingWideUplinks' = pendingWideUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1AwakeTier' = TIER_SLEEP,
    leaf1Misses' = leaf1Misses,
    leaf1AttemptedSlot' = leaf1AttemptedSlot,
    leaf2AwakeTier' = TIER_SLEEP,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    chainingRejectCount' = chainingRejectCount,
    lastAction' = ActSkipWideUplink,
  }

  // Adversarial MicroAnchor power-loss / reboot transitions between epochs
  action microGoOffline = all {
    epochPhase == EpHilltopWindow,
    microOnline,
    microOnline' = false,
    microTier' = TIER_SLEEP,
    localSlotReapArmed' = false,
    epochPhase' = epochPhase,
    hilltopSet' = hilltopSet,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    pendingWideUplinks' = pendingWideUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1AwakeTier' = leaf1AwakeTier,
    leaf1Misses' = leaf1Misses,
    leaf1AttemptedSlot' = leaf1AttemptedSlot,
    leaf2AwakeTier' = leaf2AwakeTier,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    wideUplinksThisEpoch' = wideUplinksThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    chainingRejectCount' = chainingRejectCount,
    lastAction' = ActMicroGoOffline,
  }

  action microRecoverOnline = all {
    epochPhase == EpHilltopWindow,
    not(microOnline),
    microOnline' = true,
    microTier' = TIER_WIDE,
    localSlotReapArmed' = false,
    epochPhase' = epochPhase,
    hilltopSet' = hilltopSet,
    microSet' = microSet,
    acceptedLeafUplinks' = acceptedLeafUplinks,
    pendingWideUplinks' = pendingWideUplinks,
    leaf1Set' = leaf1Set,
    leaf2Set' = leaf2Set,
    leaf1Mode' = leaf1Mode,
    leaf1AwakeTier' = leaf1AwakeTier,
    leaf1Misses' = leaf1Misses,
    leaf1AttemptedSlot' = leaf1AttemptedSlot,
    leaf2AwakeTier' = leaf2AwakeTier,
    leaf2AttemptedSlot' = leaf2AttemptedSlot,
    microRxAnyCheckIn' = microRxAnyCheckIn,
    localBurstsThisEpoch' = localBurstsThisEpoch,
    wideUplinksThisEpoch' = wideUplinksThisEpoch,
    microLocalTxEpochMs' = microLocalTxEpochMs,
    phyMismatchDetected' = phyMismatchDetected,
    deafAtHilltopWindow' = deafAtHilltopWindow,
    maxProxyHopsObserved' = maxProxyHopsObserved,
    chainingRejectCount' = chainingRejectCount,
    lastAction' = ActMicroRecoverOnline,
  }

  action step = any {
    hilltopWideDeliver,
    hilltopWideDrop,
    openLocalWindow,
    leaf1CheckInOrUplink,
    leaf1CheckInLost,
    leaf2CheckInOrUplink,
    rogueMicroChainRejected,
    closeCheckInWindow,
    localQuietReap,
    microCoalescedReplyAll,
    microCoalescedReplyPartial1,
    microCoalescedReplyDropped,
    wideAggregatedUplinkDeliver,
    wideAggregatedUplinkDrop,
    skipWideUplink,
    microGoOffline,
    microRecoverOnline,
  }

  // --- Invariants ---

  val inv_zero_targeted_phy_mismatch =
    not(phyMismatchDetected)

  val inv_micro_never_deaf_at_hilltop_window = all {
    not(deafAtHilltopWindow),
    (epochPhase == EpHilltopWindow and microOnline) implies
      (microTier == TIER_WIDE and not(localSlotReapArmed)),
  }

  val inv_no_unsolicited_micro_beacon =
    not(microRxAnyCheckIn) implies (localBurstsThisEpoch == 0 and microLocalTxEpochMs == 0)

  val inv_single_coalesced_local_burst_and_h14_dc = all {
    localBurstsThisEpoch >= 0,
    localBurstsThisEpoch <= 1,
    wideUplinksThisEpoch >= 0,
    wideUplinksThisEpoch <= 1,
    microLocalTxEpochMs >= 0,
    microLocalTxEpochMs <= TOA_LOCAL_BUNDLE_MS,
    microLocalTxEpochMs <= H14_EPOCH_BUDGET_MS,
  }

  val inv_no_downlink_to_uplink_echo =
    not(pendingWideUplinks.contains(1))

  val inv_preserve_uplinks_until_hilltop_commit =
    acceptedLeafUplinks.subseteq(pendingWideUplinks.union(hilltopSet))

  val inv_one_hop_no_micro_chaining =
    maxProxyHopsObserved <= 1 and chainingRejectCount <= 1

  val inv_bounded_leaf_fallback = all {
    leaf1Misses >= 0,
    leaf1Misses <= MAX_LOCAL_MISSES,
    (leaf1Misses == MAX_LOCAL_MISSES) implies (leaf1Mode == ModeWideFallback),
    (leaf1Mode == ModeWideFallback) implies (leaf1AwakeTier != TIER_LOCAL),
  }

  val inv_all = all {
    inv_zero_targeted_phy_mismatch,
    inv_micro_never_deaf_at_hilltop_window,
    inv_no_unsolicited_micro_beacon,
    inv_single_coalesced_local_burst_and_h14_dc,
    inv_no_downlink_to_uplink_echo,
    inv_preserve_uplinks_until_hilltop_commit,
    inv_one_hop_no_micro_chaining,
    inv_bounded_leaf_fallback,
  }

  // Multi-epoch adversarial witness exercising ALL 18 actions:
  //   Epoch 1: Hilltop wide drop -> quiet local slot (0 check-ins -> 0 TX -> clean reap to TIER_WIDE)
  //   Epoch 2: Hilltop wide deliver -> Leaf1 & Leaf2 local uplinks + rogue MicroAnchor chain reject
  //            -> partial local reply (Leaf2 drops) -> wide aggregated uplink drops (preserved!)
  //   Epoch 3: Wide retry delivers {2, 3} to Hilltop -> coalesced local reply heals Leaf2 ({1,2,3})
  //   Epoch 4-5: MicroAnchor goes offline -> Leaf1 misses 2 local slots -> falls back to TIER_WIDE
  //            -> MicroAnchor recovers online & Leaf1 syncs directly on TIER_WIDE!
  run witness_micro_anchor_tier =
    init
      // Epoch 1: hilltop drop + quiet local slot reap (0 TX)
      .then(hilltopWideDrop)
      .then(openLocalWindow)
      .then(closeCheckInWindow)
      .then(localQuietReap)
      .then(skipWideUplink)
      // Epoch 2: hilltop deliver + 2 leaf uplinks + chain reject + partial reply + wide drop
      .then(hilltopWideDeliver)
      .then(openLocalWindow)
      .then(leaf1CheckInOrUplink)
      .then(leaf2CheckInOrUplink)
      .then(rogueMicroChainRejected)
      .then(closeCheckInWindow)
      .then(microCoalescedReplyPartial1)
      .then(wideAggregatedUplinkDrop)
      // Epoch 3: coalesced reply dropped for Leaf1 (miss #1), wide retry delivers {2,3} to Hilltop!
      .then(hilltopWideDeliver)
      .then(openLocalWindow)
      .then(leaf1CheckInOrUplink)
      .then(closeCheckInWindow)
      .then(microCoalescedReplyDropped)
      .then(wideAggregatedUplinkDeliver)
      // Epoch 4: coalesced reply heals BOTH leaves to {1,2,3} (resets Leaf1 misses to 0!)
      .then(hilltopWideDeliver)
      .then(openLocalWindow)
      .then(leaf2CheckInOrUplink)
      .then(closeCheckInWindow)
      .then(microCoalescedReplyAll)
      .then(skipWideUplink)
      // Epoch 5: MicroAnchor goes offline -> Leaf1 misses slot #1
      .then(microGoOffline)
      .then(hilltopWideDeliver)
      .then(openLocalWindow)
      .then(leaf1CheckInLost)
      .then(closeCheckInWindow)
      .then(localQuietReap)
      .then(skipWideUplink)
      // Epoch 6: MicroAnchor still offline -> Leaf1 misses slot #2 -> ModeWideFallback!
      .then(hilltopWideDeliver)
      .then(openLocalWindow)
      .then(leaf1CheckInLost)
      .then(closeCheckInWindow)
      .then(localQuietReap)
      .then(skipWideUplink)
      // Epoch 7: MicroAnchor recovers online
      .then(microRecoverOnline)
}
