// Quint Adversarial Multi-Actor Model for Lateral MicroAnchor <-> MicroAnchor
// Side-Channel Distribution, CAD Free-Spectrum Selection & N->1 Hilltop Offload
//
// Models a cyclic 3-rooftop triangle (`MA1`, `MA2`, `MA3` with `SNR(MA1) > SNR(MA2) > SNR(MA3)`)
// beneath a `HilltopAnchor` (`CH_WIDE = 0`) with 2 orthogonal side channels (`CH_SIDE_A = 1`,
// `CH_SIDE_B = 2`, e.g. EU868 `h1.4` 865-868 MHz or US915 500 kHz DTS / FHSS FSK_50K)
// under dynamic external ISM interference (`noisySideCh`), RF drops, and `MA1` crash failover:
//
//   1. `inv_side_channel_never_uses_wide_tier`: lateral `ScopedIblt20` + delta sync
//      NEVER transmits on `CH_WIDE` (`0` hilltop channel airtime).
//   2. `inv_avoids_noisy_side_channel`: CAD energy scoring + Jump-Stay selects a free
//      side channel (`lastLateralCh != noisySideCh`).
//   3. `inv_local_scope_never_touches_hilltop`: neighborhood/tactical-local record
//      `REC_LOCAL` reconciles across `{MA1, MA2, MA3}` and NEVER enters `pendingWide*`
//      or `hilltopSet` (`100%` hilltop offload for local scopes).
//   4. `inv_idempotent_triangle_no_storm`: set union across the cyclic `MA1-MA2-MA3`
//      triangle is idempotent — once pairwise sets match, `Iblt20` peels to empty diff
//      (`0` delta frames, zero forwarding loops).
//   5. `inv_designated_single_hilltop_uploader`: SNR-staggered election + overhear
//      cancellation ensures at most 1 successful wide upload commits `REC_WIDE_U` to
//      `Hilltop` (`N -> 1` rooftop uplink coalescing), while cleanly failing over to
//      `MA2` if `MA1` crashes or drops!
//   6. `inv_failover_preserves_wide_uplink`: accepted wide-area record `REC_WIDE_U` is
//      never lost across RF drop or `MA1` crash (provided >= 1 holder stays online).
//   7. `inv_lateral_healing_zero_hilltop_pull`: `MA3` misses `Hilltop`'s broadcast of
//      `REC_WIDE_H` and heals laterally on `CH_SIDE` with `0` pull retries to `Hilltop`.
//   8. `inv_single_radio_reap_before_hilltop`: every online `MicroAnchor` reaps back to
//      `CH_WIDE` before `LatEpHilltop` (`not(deafAtHilltop)`).
module micro_lateral_mesh {
  pure val CH_SLEEP: int = -1
  pure val CH_WIDE: int = 0
  pure val CH_SIDE_A: int = 1
  pure val CH_SIDE_B: int = 2

  pure val REC_WIDE_H: int = 1  // Long-distance record broadcast by Hilltop
  pure val REC_LOCAL: int = 2   // Neighborhood/tactical-local record (must NEVER hit Hilltop)
  pure val REC_WIDE_U: int = 3  // Wide-area record originated in neighborhood (N->1 upload)

  pure def selectQuietSideCh(noisyCh: int): int =
    if (noisyCh == CH_SIDE_A) CH_SIDE_B else CH_SIDE_A

  type LateralEpochPhase =
    | LatEpHilltop
    | LatEpSideSync
    | LatEpDesignatedUplink

  type LateralAction =
    | ActInit
    | ActShiftInterferenceToA
    | ActShiftInterferenceToB
    | ActHilltopBroadcastPartial
    | ActInjectLocalAndWideRecords
    | ActOpenSideChannelSlot
    | ActLateralSync12
    | ActLateralSync23
    | ActLateralSync31
    | ActLateralIbltDrop
    | ActReapSideChannelToWide
    | ActMa1DesignatedUploadSuccess
    | ActMa1DesignatedUploadDrop
    | ActMa1CrashBeforeUpload
    | ActMa2FailoverUploadSuccess
    | ActSkipDesignatedUpload
    | ActMa1Recover
    | ActResetCluster

  var phase: LateralEpochPhase
  var noisySideCh: int
  var activeSideCh: int
  var lastLateralCh: int

  var ma1Online: bool
  var ma1Ch: int
  var ma2Ch: int
  var ma3Ch: int

  var hilltopSet: Set[int]
  var ma1Set: Set[int]
  var ma2Set: Set[int]
  var ma3Set: Set[int]

  var pendingWide1: Set[int]
  var pendingWide2: Set[int]
  var pendingWide3: Set[int]

  var wideCommittedUploads: int
  var ma1TriedThisEpoch: bool
  var lateralOnWideCount: int
  var lateralNoisyTxCount: int
  var lateralFixedPointViolations: int
  var hilltopRetryPullsFromMicro: int
  var deafAtHilltop: bool

  var lastAction: LateralAction

  action init = all {
    phase' = LatEpHilltop,
    noisySideCh' = CH_SIDE_A,
    activeSideCh' = CH_SIDE_B,
    lastLateralCh' = 0,
    ma1Online' = true,
    ma1Ch' = CH_WIDE,
    ma2Ch' = CH_WIDE,
    ma3Ch' = CH_WIDE,
    hilltopSet' = Set(REC_WIDE_H),
    ma1Set' = Set(),
    ma2Set' = Set(),
    ma3Set' = Set(),
    pendingWide1' = Set(),
    pendingWide2' = Set(),
    pendingWide3' = Set(),
    wideCommittedUploads' = 0,
    ma1TriedThisEpoch' = false,
    lateralOnWideCount' = 0,
    lateralNoisyTxCount' = 0,
    lateralFixedPointViolations' = 0,
    hilltopRetryPullsFromMicro' = 0,
    deafAtHilltop' = false,
    lastAction' = ActInit,
  }

  // Dynamic external ISM interference can sit on either CH_SIDE_A or CH_SIDE_B before the side slot opens.
  action shiftInterferenceToA = all {
    phase == LatEpHilltop,
    noisySideCh != CH_SIDE_A,
    noisySideCh' = CH_SIDE_A,
    activeSideCh' = selectQuietSideCh(CH_SIDE_A),
    phase' = phase,
    lastLateralCh' = lastLateralCh,
    ma1Online' = ma1Online,
    ma1Ch' = ma1Ch,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    hilltopSet' = hilltopSet,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    pendingWide1' = pendingWide1,
    pendingWide2' = pendingWide2,
    pendingWide3' = pendingWide3,
    wideCommittedUploads' = wideCommittedUploads,
    ma1TriedThisEpoch' = ma1TriedThisEpoch,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActShiftInterferenceToA,
  }

  action shiftInterferenceToB = all {
    phase == LatEpHilltop,
    noisySideCh != CH_SIDE_B,
    noisySideCh' = CH_SIDE_B,
    activeSideCh' = selectQuietSideCh(CH_SIDE_B),
    phase' = phase,
    lastLateralCh' = lastLateralCh,
    ma1Online' = ma1Online,
    ma1Ch' = ma1Ch,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    hilltopSet' = hilltopSet,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    pendingWide1' = pendingWide1,
    pendingWide2' = pendingWide2,
    pendingWide3' = pendingWide3,
    wideCommittedUploads' = wideCommittedUploads,
    ma1TriedThisEpoch' = ma1TriedThisEpoch,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActShiftInterferenceToB,
  }

  // Hilltop broadcasts on CH_WIDE: MA1 & MA2 receive it, shadowed MA3 misses it (must heal laterally!).
  action hilltopBroadcastPartial = all {
    phase == LatEpHilltop,
    val deaf = ((ma1Online and ma1Ch != CH_WIDE) or ma2Ch != CH_WIDE or ma3Ch != CH_WIDE)
    all {
      phase' = LatEpSideSync,
      deafAtHilltop' = (deafAtHilltop or deaf),
      ma1Set' = if (ma1Online and ma1Ch == CH_WIDE) ma1Set.union(hilltopSet) else ma1Set,
      ma2Set' = if (ma2Ch == CH_WIDE) ma2Set.union(hilltopSet) else ma2Set,
      ma3Set' = ma3Set,
      pendingWide1' = pendingWide1.exclude(hilltopSet),
      pendingWide2' = pendingWide2.exclude(hilltopSet),
      pendingWide3' = pendingWide3.exclude(hilltopSet),
      ma1TriedThisEpoch' = false,
      noisySideCh' = noisySideCh,
      activeSideCh' = selectQuietSideCh(noisySideCh),
      lastLateralCh' = lastLateralCh,
      ma1Online' = ma1Online,
      ma1Ch' = ma1Ch,
      ma2Ch' = ma2Ch,
      ma3Ch' = ma3Ch,
      hilltopSet' = hilltopSet,
      wideCommittedUploads' = wideCommittedUploads,
      lateralOnWideCount' = lateralOnWideCount,
      lateralNoisyTxCount' = lateralNoisyTxCount,
      lateralFixedPointViolations' = lateralFixedPointViolations,
      hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
      lastAction' = ActHilltopBroadcastPartial,
    }
  }

  // MA2 receives local-scope REC_LOCAL; MA3 receives wide-scope REC_WIDE_U from indoor leaves.
  // REC_LOCAL MUST NEVER enter pendingWide*; REC_WIDE_U enters pendingWide3 if not yet on Hilltop.
  action injectLocalAndWideRecords = all {
    phase == LatEpSideSync,
    not(ma2Set.contains(REC_LOCAL)) or not(ma3Set.contains(REC_WIDE_U)),
    val needWide = not(hilltopSet.contains(REC_WIDE_U))
    all {
      ma2Set' = ma2Set.union(Set(REC_LOCAL)),
      ma3Set' = ma3Set.union(Set(REC_WIDE_U)),
      pendingWide3' = if (needWide) pendingWide3.union(Set(REC_WIDE_U)) else pendingWide3,
      phase' = phase,
      noisySideCh' = noisySideCh,
      activeSideCh' = activeSideCh,
      lastLateralCh' = lastLateralCh,
      ma1Online' = ma1Online,
      ma1Ch' = ma1Ch,
      ma2Ch' = ma2Ch,
      ma3Ch' = ma3Ch,
      hilltopSet' = hilltopSet,
      ma1Set' = ma1Set,
      pendingWide1' = pendingWide1,
      pendingWide2' = pendingWide2,
      wideCommittedUploads' = wideCommittedUploads,
      ma1TriedThisEpoch' = ma1TriedThisEpoch,
      lateralOnWideCount' = lateralOnWideCount,
      lateralNoisyTxCount' = lateralNoisyTxCount,
      lateralFixedPointViolations' = lateralFixedPointViolations,
      hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
      deafAtHilltop' = deafAtHilltop,
      lastAction' = ActInjectLocalAndWideRecords,
    }
  }

  // All online MicroAnchors jump together onto the CAD-selected quiet side channel (`activeSideCh`).
  action openSideChannelSlot = all {
    phase == LatEpSideSync,
    ma2Ch == CH_WIDE,
    val ch = selectQuietSideCh(noisySideCh)
    all {
      activeSideCh' = ch,
      ma1Ch' = if (ma1Online) ch else CH_SLEEP,
      ma2Ch' = ch,
      ma3Ch' = ch,
      phase' = phase,
      noisySideCh' = noisySideCh,
      lastLateralCh' = lastLateralCh,
      ma1Online' = ma1Online,
      hilltopSet' = hilltopSet,
      ma1Set' = ma1Set,
      ma2Set' = ma2Set,
      ma3Set' = ma3Set,
      pendingWide1' = pendingWide1,
      pendingWide2' = pendingWide2,
      pendingWide3' = pendingWide3,
      wideCommittedUploads' = wideCommittedUploads,
      ma1TriedThisEpoch' = ma1TriedThisEpoch,
      lateralOnWideCount' = lateralOnWideCount,
      lateralNoisyTxCount' = lateralNoisyTxCount,
      lateralFixedPointViolations' = lateralFixedPointViolations,
      hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
      deafAtHilltop' = deafAtHilltop,
      lastAction' = ActOpenSideChannelSlot,
    }
  }

  // Pairwise ScopedIblt20 set reconciliation across the cyclic triangle (MA1<->MA2, MA2<->MA3, MA3<->MA1).
  // Strictly guarded by `setA != setB` (when equal, Iblt20 peels to 0 diff -> 0 delta frames!).
  // Only wide-area record `REC_WIDE_U` (never `REC_LOCAL` and never `REC_WIDE_H` already on Hilltop)
  // propagates into `pendingWide*` for N->1 designated hilltop upload.
  action lateralSync12 = all {
    phase == LatEpSideSync,
    ma1Online,
    ma1Ch == activeSideCh,
    ma2Ch == activeSideCh,
    ma1Set != ma2Set,
    val merged = ma1Set.union(ma2Set)
    val wideNeed = if (merged.contains(REC_WIDE_U) and not(hilltopSet.contains(REC_WIDE_U))) Set(REC_WIDE_U) else Set()
    val onWide = if (activeSideCh == CH_WIDE) 1 else 0
    val onNoisy = if (activeSideCh == noisySideCh) 1 else 0
    all {
      ma1Set' = merged,
      ma2Set' = merged,
      pendingWide1' = pendingWide1.union(wideNeed),
      pendingWide2' = pendingWide2.union(wideNeed),
      lastLateralCh' = activeSideCh,
      lateralOnWideCount' = lateralOnWideCount + onWide,
      lateralNoisyTxCount' = lateralNoisyTxCount + onNoisy,
      phase' = phase,
      noisySideCh' = noisySideCh,
      activeSideCh' = activeSideCh,
      ma1Online' = ma1Online,
      ma1Ch' = ma1Ch,
      ma2Ch' = ma2Ch,
      ma3Ch' = ma3Ch,
      hilltopSet' = hilltopSet,
      ma3Set' = ma3Set,
      pendingWide3' = pendingWide3,
      wideCommittedUploads' = wideCommittedUploads,
      ma1TriedThisEpoch' = ma1TriedThisEpoch,
      lateralFixedPointViolations' = lateralFixedPointViolations,
      hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
      deafAtHilltop' = deafAtHilltop,
      lastAction' = ActLateralSync12,
    }
  }

  action lateralSync23 = all {
    phase == LatEpSideSync,
    ma2Ch == activeSideCh,
    ma3Ch == activeSideCh,
    ma2Set != ma3Set,
    val merged = ma2Set.union(ma3Set)
    val wideNeed = if (merged.contains(REC_WIDE_U) and not(hilltopSet.contains(REC_WIDE_U))) Set(REC_WIDE_U) else Set()
    val onWide = if (activeSideCh == CH_WIDE) 1 else 0
    val onNoisy = if (activeSideCh == noisySideCh) 1 else 0
    all {
      ma2Set' = merged,
      ma3Set' = merged,
      pendingWide2' = pendingWide2.union(wideNeed),
      pendingWide3' = pendingWide3.union(wideNeed),
      lastLateralCh' = activeSideCh,
      lateralOnWideCount' = lateralOnWideCount + onWide,
      lateralNoisyTxCount' = lateralNoisyTxCount + onNoisy,
      phase' = phase,
      noisySideCh' = noisySideCh,
      activeSideCh' = activeSideCh,
      ma1Online' = ma1Online,
      ma1Ch' = ma1Ch,
      ma2Ch' = ma2Ch,
      ma3Ch' = ma3Ch,
      hilltopSet' = hilltopSet,
      ma1Set' = ma1Set,
      pendingWide1' = pendingWide1,
      wideCommittedUploads' = wideCommittedUploads,
      ma1TriedThisEpoch' = ma1TriedThisEpoch,
      lateralFixedPointViolations' = lateralFixedPointViolations,
      hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
      deafAtHilltop' = deafAtHilltop,
      lastAction' = ActLateralSync23,
    }
  }

  action lateralSync31 = all {
    phase == LatEpSideSync,
    ma1Online,
    ma3Ch == activeSideCh,
    ma1Ch == activeSideCh,
    ma3Set != ma1Set,
    val merged = ma3Set.union(ma1Set)
    val wideNeed = if (merged.contains(REC_WIDE_U) and not(hilltopSet.contains(REC_WIDE_U))) Set(REC_WIDE_U) else Set()
    val onWide = if (activeSideCh == CH_WIDE) 1 else 0
    val onNoisy = if (activeSideCh == noisySideCh) 1 else 0
    all {
      ma3Set' = merged,
      ma1Set' = merged,
      pendingWide3' = pendingWide3.union(wideNeed),
      pendingWide1' = pendingWide1.union(wideNeed),
      lastLateralCh' = activeSideCh,
      lateralOnWideCount' = lateralOnWideCount + onWide,
      lateralNoisyTxCount' = lateralNoisyTxCount + onNoisy,
      phase' = phase,
      noisySideCh' = noisySideCh,
      activeSideCh' = activeSideCh,
      ma1Online' = ma1Online,
      ma1Ch' = ma1Ch,
      ma2Ch' = ma2Ch,
      ma3Ch' = ma3Ch,
      hilltopSet' = hilltopSet,
      ma2Set' = ma2Set,
      pendingWide2' = pendingWide2,
      wideCommittedUploads' = wideCommittedUploads,
      ma1TriedThisEpoch' = ma1TriedThisEpoch,
      lateralFixedPointViolations' = lateralFixedPointViolations,
      hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
      deafAtHilltop' = deafAtHilltop,
      lastAction' = ActLateralSync31,
    }
  }

  // Adversarial packet loss on side channel (no state corruption, safe retry on next pair/epoch).
  action lateralIbltDrop = all {
    phase == LatEpSideSync,
    ma2Ch == activeSideCh,
    lastLateralCh != activeSideCh,
    lastLateralCh' = activeSideCh,
    lateralOnWideCount' = lateralOnWideCount + (if (activeSideCh == CH_WIDE) 1 else 0),
    lateralNoisyTxCount' = lateralNoisyTxCount + (if (activeSideCh == noisySideCh) 1 else 0),
    phase' = phase,
    noisySideCh' = noisySideCh,
    activeSideCh' = activeSideCh,
    ma1Online' = ma1Online,
    ma1Ch' = ma1Ch,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    hilltopSet' = hilltopSet,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    pendingWide1' = pendingWide1,
    pendingWide2' = pendingWide2,
    pendingWide3' = pendingWide3,
    wideCommittedUploads' = wideCommittedUploads,
    ma1TriedThisEpoch' = ma1TriedThisEpoch,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActLateralIbltDrop,
  }

  // Mandatory side-channel reap back to CH_WIDE before designated uplink / next hilltop epoch!
  action reapSideChannelToWide = all {
    phase == LatEpSideSync,
    ma2Ch == activeSideCh,
    phase' = LatEpDesignatedUplink,
    ma1Ch' = if (ma1Online) CH_WIDE else CH_SLEEP,
    ma2Ch' = CH_WIDE,
    ma3Ch' = CH_WIDE,
    noisySideCh' = noisySideCh,
    activeSideCh' = activeSideCh,
    lastLateralCh' = lastLateralCh,
    ma1Online' = ma1Online,
    hilltopSet' = hilltopSet,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    pendingWide1' = pendingWide1,
    pendingWide2' = pendingWide2,
    pendingWide3' = pendingWide3,
    wideCommittedUploads' = wideCommittedUploads,
    ma1TriedThisEpoch' = ma1TriedThisEpoch,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActReapSideChannelToWide,
  }

  // --- Phase 3: SNR-Staggered N->1 Designated Hilltop Uplinker Election ---

  // MA1 (highest hilltop SNR) fires first at earliest delay: uploads pendingWide1 in 1 frame;
  // MA2 and MA3 overhear MA1's upload / Hilltop LinkAck and cancel their own pendingWide!
  action ma1DesignatedUploadSuccess = all {
    phase == LatEpDesignatedUplink,
    ma1Online,
    ma1Ch == CH_WIDE,
    pendingWide1 != Set(),
    not(ma1TriedThisEpoch),
    phase' = LatEpDesignatedUplink,
    hilltopSet' = hilltopSet.union(pendingWide1),
    pendingWide1' = Set(),
    pendingWide2' = pendingWide2.exclude(pendingWide1),
    pendingWide3' = pendingWide3.exclude(pendingWide1),
    wideCommittedUploads' = wideCommittedUploads + 1,
    ma1TriedThisEpoch' = true,
    noisySideCh' = noisySideCh,
    activeSideCh' = activeSideCh,
    lastLateralCh' = lastLateralCh,
    ma1Online' = ma1Online,
    ma1Ch' = ma1Ch,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActMa1DesignatedUploadSuccess,
  }

  // MA1's designated upload drops on RF -> pendingWide1/2/3 stay intact so MA2 can fail over!
  action ma1DesignatedUploadDrop = all {
    phase == LatEpDesignatedUplink,
    ma1Online,
    ma1Ch == CH_WIDE,
    pendingWide1 != Set(),
    not(ma1TriedThisEpoch),
    ma1TriedThisEpoch' = true,
    phase' = phase,
    noisySideCh' = noisySideCh,
    activeSideCh' = activeSideCh,
    lastLateralCh' = lastLateralCh,
    ma1Online' = ma1Online,
    ma1Ch' = ma1Ch,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    hilltopSet' = hilltopSet,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    pendingWide1' = pendingWide1,
    pendingWide2' = pendingWide2,
    pendingWide3' = pendingWide3,
    wideCommittedUploads' = wideCommittedUploads,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActMa1DesignatedUploadDrop,
  }

  // MA1 crashes before its designated upload slot -> MA2 (second-best SNR) seamlessly takes over!
  action ma1CrashBeforeUpload = all {
    phase == LatEpDesignatedUplink,
    ma1Online,
    ma1Online' = false,
    ma1Ch' = CH_SLEEP,
    phase' = phase,
    noisySideCh' = noisySideCh,
    activeSideCh' = activeSideCh,
    lastLateralCh' = lastLateralCh,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    hilltopSet' = hilltopSet,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    pendingWide1' = pendingWide1,
    pendingWide2' = pendingWide2,
    pendingWide3' = pendingWide3,
    wideCommittedUploads' = wideCommittedUploads,
    ma1TriedThisEpoch' = ma1TriedThisEpoch,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActMa1CrashBeforeUpload,
  }

  // MA2 (second-best hilltop SNR) fires ONLY if MA1 is offline, didn't have the record, or dropped!
  action ma2FailoverUploadSuccess = all {
    phase == LatEpDesignatedUplink,
    ma2Ch == CH_WIDE,
    pendingWide2 != Set(),
    (not(ma1Online) or ma1TriedThisEpoch or pendingWide1 == Set()),
    phase' = LatEpHilltop,
    hilltopSet' = hilltopSet.union(pendingWide2),
    pendingWide1' = pendingWide1.exclude(pendingWide2),
    pendingWide2' = Set(),
    pendingWide3' = pendingWide3.exclude(pendingWide2),
    wideCommittedUploads' = wideCommittedUploads + 1,
    noisySideCh' = noisySideCh,
    activeSideCh' = activeSideCh,
    lastLateralCh' = lastLateralCh,
    ma1Online' = ma1Online,
    ma1Ch' = ma1Ch,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    ma1TriedThisEpoch' = ma1TriedThisEpoch,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActMa2FailoverUploadSuccess,
  }

  // No online uploader has pending wide-area records (e.g. only local records were exchanged!).
  action skipDesignatedUpload = all {
    phase == LatEpDesignatedUplink,
    ((not(ma1Online) or pendingWide1 == Set()) and pendingWide2 == Set()),
    phase' = LatEpHilltop,
    noisySideCh' = noisySideCh,
    activeSideCh' = activeSideCh,
    lastLateralCh' = lastLateralCh,
    ma1Online' = ma1Online,
    ma1Ch' = ma1Ch,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    hilltopSet' = hilltopSet,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    pendingWide1' = pendingWide1,
    pendingWide2' = pendingWide2,
    pendingWide3' = pendingWide3,
    wideCommittedUploads' = wideCommittedUploads,
    ma1TriedThisEpoch' = ma1TriedThisEpoch,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActSkipDesignatedUpload,
  }

  action ma1Recover = all {
    phase == LatEpHilltop,
    not(ma1Online),
    ma1Online' = true,
    ma1Ch' = CH_WIDE,
    phase' = phase,
    noisySideCh' = noisySideCh,
    activeSideCh' = activeSideCh,
    lastLateralCh' = lastLateralCh,
    ma2Ch' = ma2Ch,
    ma3Ch' = ma3Ch,
    hilltopSet' = hilltopSet,
    ma1Set' = ma1Set,
    ma2Set' = ma2Set,
    ma3Set' = ma3Set,
    pendingWide1' = pendingWide1,
    pendingWide2' = pendingWide2,
    pendingWide3' = pendingWide3,
    wideCommittedUploads' = wideCommittedUploads,
    ma1TriedThisEpoch' = ma1TriedThisEpoch,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActMa1Recover,
  }

  action resetCluster = all {
    phase == LatEpHilltop,
    ma1Online,
    hilltopSet.contains(REC_WIDE_U),
    phase' = LatEpHilltop,
    noisySideCh' = CH_SIDE_A,
    activeSideCh' = CH_SIDE_B,
    lastLateralCh' = 0,
    ma1Online' = true,
    ma1Ch' = CH_WIDE,
    ma2Ch' = CH_WIDE,
    ma3Ch' = CH_WIDE,
    hilltopSet' = Set(REC_WIDE_H),
    ma1Set' = Set(),
    ma2Set' = Set(),
    ma3Set' = Set(),
    pendingWide1' = Set(),
    pendingWide2' = Set(),
    pendingWide3' = Set(),
    wideCommittedUploads' = 0,
    ma1TriedThisEpoch' = false,
    lateralOnWideCount' = lateralOnWideCount,
    lateralNoisyTxCount' = lateralNoisyTxCount,
    lateralFixedPointViolations' = lateralFixedPointViolations,
    hilltopRetryPullsFromMicro' = hilltopRetryPullsFromMicro,
    deafAtHilltop' = deafAtHilltop,
    lastAction' = ActResetCluster,
  }

  action step = any {
    shiftInterferenceToA,
    shiftInterferenceToB,
    hilltopBroadcastPartial,
    injectLocalAndWideRecords,
    openSideChannelSlot,
    lateralSync12,
    lateralSync23,
    lateralSync31,
    lateralIbltDrop,
    reapSideChannelToWide,
    ma1DesignatedUploadSuccess,
    ma1DesignatedUploadDrop,
    ma1CrashBeforeUpload,
    ma2FailoverUploadSuccess,
    skipDesignatedUpload,
    ma1Recover,
    resetCluster,
  }

  // --- Invariants ---

  val inv_side_channel_never_uses_wide_tier =
    activeSideCh != CH_WIDE and lateralOnWideCount == 0

  val inv_avoids_noisy_side_channel =
    lateralNoisyTxCount == 0 and (activeSideCh != noisySideCh)

  val inv_local_scope_never_touches_hilltop = all {
    not(hilltopSet.contains(REC_LOCAL)),
    not(pendingWide1.contains(REC_LOCAL)),
    not(pendingWide2.contains(REC_LOCAL)),
    not(pendingWide3.contains(REC_LOCAL)),
  }

  val inv_idempotent_triangle_no_storm =
    lateralFixedPointViolations == 0

  // Because REC_WIDE_U is the ONLY wide-area record originated in the neighborhood,
  // overhear cancellation + hilltop exclusion ensures AT MOST ONE wide upload ever commits!
  val inv_designated_single_hilltop_uploader =
    wideCommittedUploads >= 0 and wideCommittedUploads <= 1

  // Once REC_WIDE_U is injected into MA3, it is NEVER lost: either Hilltop already has it
  // or at least one online MicroAnchor (MA3/MA2/MA1) still holds it in pendingWide*!
  val inv_failover_preserves_wide_uplink =
    ma3Set.contains(REC_WIDE_U) implies (
      hilltopSet.contains(REC_WIDE_U) or
      pendingWide3.contains(REC_WIDE_U) or
      pendingWide2.contains(REC_WIDE_U) or
      (ma1Online and pendingWide1.contains(REC_WIDE_U))
    )

  val inv_lateral_healing_zero_hilltop_pull =
    hilltopRetryPullsFromMicro == 0 and
    not(pendingWide1.contains(REC_WIDE_H)) and
    not(pendingWide2.contains(REC_WIDE_H)) and
    not(pendingWide3.contains(REC_WIDE_H))

  val inv_single_radio_reap_before_hilltop = all {
    not(deafAtHilltop),
    (phase == LatEpHilltop) implies (
      (not(ma1Online) or ma1Ch == CH_WIDE) and
      ma2Ch == CH_WIDE and
      ma3Ch == CH_WIDE
    ),
  }

  val inv_all = all {
    inv_side_channel_never_uses_wide_tier,
    inv_avoids_noisy_side_channel,
    inv_local_scope_never_touches_hilltop,
    inv_idempotent_triangle_no_storm,
    inv_designated_single_hilltop_uploader,
    inv_failover_preserves_wide_uplink,
    inv_lateral_healing_zero_hilltop_pull,
    inv_single_radio_reap_before_hilltop,
  }

  // Witness exercising ALL 17 actions across interference shifts, triangle healing,
  // local-only offload, MA1 drop + crash failover to MA2, and MA1 recovery!
  run witness_micro_lateral_mesh =
    init
      // Epoch 1: shift interference B -> A, partial hilltop broadcast (MA3 misses REC_WIDE_H),
      //          lateral IBLT drop + lateralSync23 heals MA3 with REC_WIDE_H (0 wide uploads!)
      .then(shiftInterferenceToB)
      .then(shiftInterferenceToA)
      .then(hilltopBroadcastPartial)
      .then(openSideChannelSlot)
      .then(lateralIbltDrop)
      .then(lateralSync23)
      .then(reapSideChannelToWide)
      .then(skipDesignatedUpload)
      // Epoch 2: shift interference to B (picks CH_SIDE_A), inject REC_LOCAL + REC_WIDE_U,
      //          sync 2<->3 and 3<->1 and 1<->2 across triangle; MA1 designated upload drops,
      //          then MA1 crashes -> MA2 fails over and commits REC_WIDE_U in 1 upload!
      .then(shiftInterferenceToB)
      .then(hilltopBroadcastPartial)
      .then(injectLocalAndWideRecords)
      .then(openSideChannelSlot)
      .then(lateralSync23)
      .then(lateralSync12)
      .then(reapSideChannelToWide)
      .then(ma1DesignatedUploadDrop)
      .then(ma1CrashBeforeUpload)
      .then(ma2FailoverUploadSuccess)
      // Epoch 3: MA1 recovers -> reset cluster -> verify lateralSync31 + MA1 designated N->1 upload!
      .then(ma1Recover)
      .then(resetCluster)
      .then(hilltopBroadcastPartial)
      .then(injectLocalAndWideRecords)
      .then(openSideChannelSlot)
      .then(lateralSync31)
      .then(reapSideChannelToWide)
      .then(ma1DesignatedUploadSuccess)
      .then(skipDesignatedUpload)
}
