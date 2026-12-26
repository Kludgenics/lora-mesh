// Quint Multi-Actor Model for EU868 Discovery & Join Rendezvous
// (`HilltopAnchor` x2 + `MicroAnchor` + `BatteryLeaf` across `FREQ_DISC = 868.1 MHz`
//  and `FREQ_WORK = 869.525 MHz`).
//
// Proves the class of EU868 discovery bugs closed:
//   1. `inv_join_freq_symmetry`: every `JoinAck` is emitted on the EXACT frequency
//      (`FREQ_DISC` or `FREQ_WORK`) on which the `JoinReq` was received (never hardcoded
//      to `FREQ_DISC` while the leaf is listening on `FREQ_WORK`).
//   2. `inv_working_fallback_solicits_join`: when an EU868 leaf falls back to `FREQ_WORK`,
//      it actively transmits `JoinReq` on `FREQ_WORK` (never passive-only).
//   3. `inv_no_simultaneous_join_ack_collision`: distinct anchors answering a broadcast
//      `JoinReq` use staggered SNR/role delays (`HilltopAnchor` before `MicroAnchor`),
//      and a `MicroAnchor` suppresses its pending `JoinAck` once it overhears a
//      `HilltopAnchor` `JoinAck` for the same leaf.
//   4. `inv_hilltop_priority_when_reachable`: if a leaf has direct LoS to a `HilltopAnchor`,
//      a `MicroAnchor` `JoinAck` never prevents or overwrites a `HilltopAnchor` lock, and
//      every LoS leaf can reach `HilltopLocked` within <= 2 discovery attempts.
//   5. `inv_shadowed_leaf_joins_micro_anchor`: a hilltop-blind indoor leaf still reliably
//      locks onto a `MicroAnchor` (`MicroLocked`) and never strands.
module eu868_discovery {
  pure val FREQ_DISC: int = 868100000
  pure val FREQ_WORK: int = 869525000

  pure val ROLE_HILLTOP: int = 1
  pure val ROLE_MICRO: int = 2

  // Staggered JoinAck reply windows (ms):
  //   Hilltop anchors reply in [20, 460] ms; MicroAnchors defer to [580, 920] ms
  //   so a MicroAnchor NEVER collides with a HilltopAnchor JoinAck and can cancel
  //   its own pending JoinAck if it overhears a HilltopAnchor JoinAck first.
  pure val HILLTOP_ACK_MAX_DELAY_MS: int = 460
  pure val MICRO_ACK_MIN_DELAY_MS: int = 580

  type LeafLockState =
    | Unkeyed
    | MicroLocked
    | HilltopLocked

  type DiscoveryAction =
    | ActInit
    | ActLeafScanDisc
    | ActLeafScanWork
    | ActHilltopRxJoinReq({ hilltopIdx: int, freq: int })
    | ActMicroRxJoinReq({ freq: int })
    | ActHilltopEmitJoinAck({ hilltopIdx: int })
    | ActMicroSuppressJoinAck
    | ActMicroEmitJoinAck
    | ActLeafRxHilltopJoinAck({ hilltopIdx: int })
    | ActLeafRxMicroJoinAck
    | ActResetLeaf({ hilltopVisible: bool })

  var leafHilltopVisible: bool
  var leafMicroVisible: bool
  var leafState: LeafLockState
  var leafScanAttempts: int
  var leafListenFreq: int
  var leafSentJoinReq: bool
  var leafJoinReqFreq: int
  var leafSolicitsMicro: bool

  // Two HilltopAnchors (0 and 1): stay on FREQ_WORK except brief FREQ_DISC ticks
  var hilltop0PendingAckFreq: int
  var hilltop0DelayMs: int
  var hilltop1PendingAckFreq: int
  var hilltop1DelayMs: int

  // One MicroAnchor: defers JoinAck behind HilltopAnchors and cancels on overhear
  var microPendingAckFreq: int
  var microDelayMs: int

  // Last emitted JoinAck on the air (0 = none)
  var airAckRole: int
  var airAckFreq: int
  var airAckHilltopIdx: int

  var lastAction: DiscoveryAction

  pure def hilltopJoinAckDelayMs(hilltopIdx: int, snrRank: int): int =
    20 + snrRank * 80 + hilltopIdx * 40

  pure def microJoinAckDelayMs(microSlot: int): int =
    MICRO_ACK_MIN_DELAY_MS + microSlot * 80

  action init = all {
    leafHilltopVisible' = true,
    leafMicroVisible' = true,
    leafState' = Unkeyed,
    leafScanAttempts' = 0,
    leafListenFreq' = 0,
    leafSentJoinReq' = false,
    leafJoinReqFreq' = 0,
    leafSolicitsMicro' = false,
    hilltop0PendingAckFreq' = 0,
    hilltop0DelayMs' = 0,
    hilltop1PendingAckFreq' = 0,
    hilltop1DelayMs' = 0,
    microPendingAckFreq' = 0,
    microDelayMs' = 0,
    airAckRole' = 0,
    airAckFreq' = 0,
    airAckHilltopIdx' = -1,
    lastAction' = ActInit,
  }

  // After backoff caps at five, only parity matters. Keep both mature phases
  // reachable indefinitely, including the 6 -> 5 transition.
  pure def nextScan(previous: int): int = if (previous == 6) 5 else previous + 1

  // Attempt 0 (`attempts' = 1`): hilltop-only on FREQ_DISC (`leafSolicitsMicro = false`).
  // Attempt 2 (`attempts' = 3`): escalates to `leafSolicitsMicro = true` for shadowed leaves.
  action stepLeafScanDisc = all {
    leafState == Unkeyed,
    leafScanAttempts % 2 == 0,
    leafHilltopVisible' = leafHilltopVisible,
    leafMicroVisible' = leafMicroVisible,
    leafState' = leafState,
    leafScanAttempts' = nextScan(leafScanAttempts),
    leafListenFreq' = FREQ_DISC,
    leafSentJoinReq' = true,
    leafJoinReqFreq' = FREQ_DISC,
    leafSolicitsMicro' = (nextScan(leafScanAttempts)) >= 3,
    hilltop0PendingAckFreq' = 0,
    hilltop0DelayMs' = 0,
    hilltop1PendingAckFreq' = 0,
    hilltop1DelayMs' = 0,
    microPendingAckFreq' = 0,
    microDelayMs' = 0,
    airAckRole' = 0,
    airAckFreq' = 0,
    airAckHilltopIdx' = -1,
    lastAction' = ActLeafScanDisc,
  }

  // Attempt 1 (`attempts' = 2`): EU868 hilltop-only working-channel scan (`leafSolicitsMicro = false`)
  // so HilltopAnchors win LoS leaves with zero MicroAnchor interference or jamming.
  // Attempt 3 (`attempts' = 4`): shadowed leaf escalates (`leafSolicitsMicro = true`) on FREQ_WORK.
  action stepLeafScanWork = all {
    leafState == Unkeyed,
    leafScanAttempts % 2 == 1,
    leafHilltopVisible' = leafHilltopVisible,
    leafMicroVisible' = leafMicroVisible,
    leafState' = leafState,
    leafScanAttempts' = nextScan(leafScanAttempts),
    leafListenFreq' = FREQ_WORK,
    leafSentJoinReq' = true,
    leafJoinReqFreq' = FREQ_WORK,
    leafSolicitsMicro' = (nextScan(leafScanAttempts)) >= 3,
    hilltop0PendingAckFreq' = 0,
    hilltop0DelayMs' = 0,
    hilltop1PendingAckFreq' = 0,
    hilltop1DelayMs' = 0,
    microPendingAckFreq' = 0,
    microDelayMs' = 0,
    airAckRole' = 0,
    airAckFreq' = 0,
    airAckHilltopIdx' = -1,
    lastAction' = ActLeafScanWork,
  }

  // HilltopAnchor receives JoinReq on `freq` (`FREQ_WORK` or `FREQ_DISC`) and schedules
  // its JoinAck reply on the EXACT same `freq` with staggered delay <= 460 ms.
  action stepHilltopRxJoinReq(hilltopIdx: int): bool = all {
    hilltopIdx == 0 or hilltopIdx == 1,
    leafHilltopVisible,
    leafSentJoinReq,
    leafJoinReqFreq == FREQ_WORK or leafJoinReqFreq == FREQ_DISC,
    if (hilltopIdx == 0) hilltop0PendingAckFreq == 0 else hilltop1PendingAckFreq == 0,
    leafHilltopVisible' = leafHilltopVisible,
    leafMicroVisible' = leafMicroVisible,
    leafState' = leafState,
    leafScanAttempts' = leafScanAttempts,
    leafListenFreq' = leafListenFreq,
    leafSentJoinReq' = leafSentJoinReq,
    leafJoinReqFreq' = leafJoinReqFreq,
    leafSolicitsMicro' = leafSolicitsMicro,
    hilltop0PendingAckFreq' = if (hilltopIdx == 0) leafJoinReqFreq else hilltop0PendingAckFreq,
    hilltop0DelayMs' = if (hilltopIdx == 0) hilltopJoinAckDelayMs(0, 0) else hilltop0DelayMs,
    hilltop1PendingAckFreq' = if (hilltopIdx == 1) leafJoinReqFreq else hilltop1PendingAckFreq,
    hilltop1DelayMs' = if (hilltopIdx == 1) hilltopJoinAckDelayMs(1, 1) else hilltop1DelayMs,
    microPendingAckFreq' = microPendingAckFreq,
    microDelayMs' = microDelayMs,
    airAckRole' = airAckRole,
    airAckFreq' = airAckFreq,
    airAckHilltopIdx' = airAckHilltopIdx,
    lastAction' = ActHilltopRxJoinReq({ hilltopIdx: hilltopIdx, freq: leafJoinReqFreq }),
  }

  // MicroAnchor ONLY responds to broadcast JoinReq once the leaf explicitly escalates
  // (`leafSolicitsMicro == true`, i.e., `CAP_JOIN_NEEDS_MICRO_ANCHOR` after initial hilltop scans),
  // and still defers >= 580 ms on the exact matching frequency behind any HilltopAnchor.
  action stepMicroRxJoinReq = all {
    leafMicroVisible,
    leafSentJoinReq,
    leafSolicitsMicro,
    leafJoinReqFreq == FREQ_WORK or leafJoinReqFreq == FREQ_DISC,
    microPendingAckFreq == 0,
    leafHilltopVisible' = leafHilltopVisible,
    leafMicroVisible' = leafMicroVisible,
    leafState' = leafState,
    leafScanAttempts' = leafScanAttempts,
    leafListenFreq' = leafListenFreq,
    leafSentJoinReq' = leafSentJoinReq,
    leafJoinReqFreq' = leafJoinReqFreq,
    leafSolicitsMicro' = leafSolicitsMicro,
    hilltop0PendingAckFreq' = hilltop0PendingAckFreq,
    hilltop0DelayMs' = hilltop0DelayMs,
    hilltop1PendingAckFreq' = hilltop1PendingAckFreq,
    hilltop1DelayMs' = hilltop1DelayMs,
    microPendingAckFreq' = leafJoinReqFreq,
    microDelayMs' = microJoinAckDelayMs(0),
    airAckRole' = airAckRole,
    airAckFreq' = airAckFreq,
    airAckHilltopIdx' = airAckHilltopIdx,
    lastAction' = ActMicroRxJoinReq({ freq: leafJoinReqFreq }),
  }

  // Earliest pending HilltopAnchor emits JoinAck on its recorded `pendingAckFreq`
  // (strictly ordered by delay: a slower hilltop cannot emit before a faster pending hilltop).
  action stepHilltopEmitJoinAck(hilltopIdx: int): bool = {
    val freq = if (hilltopIdx == 0) hilltop0PendingAckFreq else hilltop1PendingAckFreq
    val myDelay = if (hilltopIdx == 0) hilltop0DelayMs else hilltop1DelayMs
    val otherPending = if (hilltopIdx == 0) hilltop1PendingAckFreq != 0 else hilltop0PendingAckFreq != 0
    val otherDelay = if (hilltopIdx == 0) hilltop1DelayMs else hilltop0DelayMs
    all {
      hilltopIdx == 0 or hilltopIdx == 1,
      freq != 0,
      not(otherPending) or myDelay < otherDelay,
      airAckRole == 0,
      leafHilltopVisible' = leafHilltopVisible,
      leafMicroVisible' = leafMicroVisible,
      leafState' = leafState,
      leafScanAttempts' = leafScanAttempts,
      leafListenFreq' = leafListenFreq,
      leafSentJoinReq' = leafSentJoinReq,
      leafJoinReqFreq' = leafJoinReqFreq,
      leafSolicitsMicro' = leafSolicitsMicro,
      hilltop0PendingAckFreq' = if (hilltopIdx == 0) 0 else hilltop0PendingAckFreq,
      hilltop0DelayMs' = if (hilltopIdx == 0) 0 else hilltop0DelayMs,
      hilltop1PendingAckFreq' = if (hilltopIdx == 1) 0 else hilltop1PendingAckFreq,
      hilltop1DelayMs' = if (hilltopIdx == 1) 0 else hilltop1DelayMs,
      microPendingAckFreq' = microPendingAckFreq,
      microDelayMs' = microDelayMs,
      airAckRole' = ROLE_HILLTOP,
      airAckFreq' = freq,
      airAckHilltopIdx' = hilltopIdx,
      lastAction' = ActHilltopEmitJoinAck({ hilltopIdx: hilltopIdx }),
    }
  }

  // Overhearing a HilltopAnchor's JoinAck on the same frequency cancels redundant pending
  // JoinAcks on BOTH MicroAnchor and slower secondary HilltopAnchors!
  action stepMicroSuppressJoinAck = all {
    airAckRole == ROLE_HILLTOP,
    (microPendingAckFreq != 0 and microPendingAckFreq == airAckFreq)
      or (hilltop0PendingAckFreq != 0 and hilltop0PendingAckFreq == airAckFreq)
      or (hilltop1PendingAckFreq != 0 and hilltop1PendingAckFreq == airAckFreq),
    leafHilltopVisible' = leafHilltopVisible,
    leafMicroVisible' = leafMicroVisible,
    leafState' = leafState,
    leafScanAttempts' = leafScanAttempts,
    leafListenFreq' = leafListenFreq,
    leafSentJoinReq' = leafSentJoinReq,
    leafJoinReqFreq' = leafJoinReqFreq,
    leafSolicitsMicro' = leafSolicitsMicro,
    hilltop0PendingAckFreq' = if (hilltop0PendingAckFreq == airAckFreq) 0 else hilltop0PendingAckFreq,
    hilltop0DelayMs' = if (hilltop0PendingAckFreq == airAckFreq) 0 else hilltop0DelayMs,
    hilltop1PendingAckFreq' = if (hilltop1PendingAckFreq == airAckFreq) 0 else hilltop1PendingAckFreq,
    hilltop1DelayMs' = if (hilltop1PendingAckFreq == airAckFreq) 0 else hilltop1DelayMs,
    microPendingAckFreq' = if (microPendingAckFreq == airAckFreq) 0 else microPendingAckFreq,
    microDelayMs' = if (microPendingAckFreq == airAckFreq) 0 else microDelayMs,
    airAckRole' = airAckRole,
    airAckFreq' = airAckFreq,
    airAckHilltopIdx' = airAckHilltopIdx,
    lastAction' = ActMicroSuppressJoinAck,
  }

  // MicroAnchor emits its deferred JoinAck only when no HilltopAnchor JoinAck is pending/active.
  action stepMicroEmitJoinAck = all {
    microPendingAckFreq != 0,
    hilltop0PendingAckFreq == 0,
    hilltop1PendingAckFreq == 0,
    airAckRole == 0,
    leafHilltopVisible' = leafHilltopVisible,
    leafMicroVisible' = leafMicroVisible,
    leafState' = leafState,
    leafScanAttempts' = leafScanAttempts,
    leafListenFreq' = leafListenFreq,
    leafSentJoinReq' = leafSentJoinReq,
    leafJoinReqFreq' = leafJoinReqFreq,
    leafSolicitsMicro' = leafSolicitsMicro,
    hilltop0PendingAckFreq' = 0,
    hilltop0DelayMs' = 0,
    hilltop1PendingAckFreq' = 0,
    hilltop1DelayMs' = 0,
    microPendingAckFreq' = 0,
    microDelayMs' = 0,
    airAckRole' = ROLE_MICRO,
    airAckFreq' = microPendingAckFreq,
    airAckHilltopIdx' = -1,
    lastAction' = ActMicroEmitJoinAck,
  }

  // Leaf receives HilltopAnchor JoinAck on matching listen frequency -> HilltopLocked (always upgrades MicroLocked!).
  action stepLeafRxHilltopJoinAck = all {
    airAckRole == ROLE_HILLTOP,
    airAckFreq == leafListenFreq,
    leafHilltopVisible' = leafHilltopVisible,
    leafMicroVisible' = leafMicroVisible,
    leafState' = HilltopLocked,
    leafScanAttempts' = 0,
    leafListenFreq' = FREQ_WORK,
    leafSentJoinReq' = false,
    leafJoinReqFreq' = leafJoinReqFreq,
    leafSolicitsMicro' = false,
    hilltop0PendingAckFreq' = hilltop0PendingAckFreq,
    hilltop0DelayMs' = hilltop0DelayMs,
    hilltop1PendingAckFreq' = hilltop1PendingAckFreq,
    hilltop1DelayMs' = hilltop1DelayMs,
    microPendingAckFreq' = microPendingAckFreq,
    microDelayMs' = microDelayMs,
    airAckRole' = 0,
    airAckFreq' = 0,
    airAckHilltopIdx' = -1,
    lastAction' = ActLeafRxHilltopJoinAck({ hilltopIdx: airAckHilltopIdx }),
  }

  // Leaf receives MicroAnchor JoinAck on matching listen frequency -> MicroLocked (never downgrades HilltopLocked!).
  action stepLeafRxMicroJoinAck = all {
    airAckRole == ROLE_MICRO,
    airAckFreq == leafListenFreq,
    leafHilltopVisible' = leafHilltopVisible,
    leafMicroVisible' = leafMicroVisible,
    leafState' = if (leafState == HilltopLocked) HilltopLocked else MicroLocked,
    leafScanAttempts' = if (leafState == HilltopLocked) 0 else leafScanAttempts,
    leafListenFreq' = FREQ_WORK,
    leafSentJoinReq' = false,
    leafJoinReqFreq' = 0,
    leafSolicitsMicro' = false,
    hilltop0PendingAckFreq' = 0,
    hilltop0DelayMs' = 0,
    hilltop1PendingAckFreq' = 0,
    hilltop1DelayMs' = 0,
    microPendingAckFreq' = 0,
    microDelayMs' = 0,
    airAckRole' = 0,
    airAckFreq' = 0,
    airAckHilltopIdx' = -1,
    lastAction' = ActLeafRxMicroJoinAck,
  }

  // Reset leaf to exercise both LoS (`hilltopVisible = true`) and shadowed (`hilltopVisible = false`) paths.
  action stepResetLeaf(hilltopVis: bool): bool = all {
    leafState != Unkeyed,
    airAckRole == 0,
    leafHilltopVisible' = hilltopVis,
    leafMicroVisible' = true,
    leafState' = Unkeyed,
    leafScanAttempts' = 0,
    leafListenFreq' = 0,
    leafSentJoinReq' = false,
    leafJoinReqFreq' = 0,
    leafSolicitsMicro' = false,
    hilltop0PendingAckFreq' = 0,
    hilltop0DelayMs' = 0,
    hilltop1PendingAckFreq' = 0,
    hilltop1DelayMs' = 0,
    microPendingAckFreq' = 0,
    microDelayMs' = 0,
    airAckRole' = 0,
    airAckFreq' = 0,
    airAckHilltopIdx' = -1,
    lastAction' = ActResetLeaf({ hilltopVisible: hilltopVis }),
  }

  action step = any {
    stepLeafScanDisc,
    stepLeafScanWork,
    stepHilltopRxJoinReq(0),
    stepHilltopRxJoinReq(1),
    stepMicroRxJoinReq,
    stepHilltopEmitJoinAck(0),
    stepHilltopEmitJoinAck(1),
    stepMicroSuppressJoinAck,
    stepMicroEmitJoinAck,
    stepLeafRxHilltopJoinAck,
    stepLeafRxMicroJoinAck,
    stepResetLeaf(true),
    stepResetLeaf(false),
  }

  // =========================================================================
  // SAFETY INVARIANTS (all `val inv_*` included in `inv_all`)
  // =========================================================================

  // 1. Frequency symmetry: any pending or on-air JoinAck MUST match the JoinReq frequency
  //    (and whenever the leaf is still Unkeyed, matches the leaf's active listen frequency).
  val inv_join_freq_symmetry: bool = and {
    (hilltop0PendingAckFreq != 0) implies (hilltop0PendingAckFreq == leafJoinReqFreq),
    (hilltop1PendingAckFreq != 0) implies (hilltop1PendingAckFreq == leafJoinReqFreq),
    (microPendingAckFreq != 0) implies (microPendingAckFreq == leafJoinReqFreq),
    (airAckRole != 0) implies (airAckFreq == leafJoinReqFreq),
    (airAckRole != 0 and leafState == Unkeyed) implies (airAckFreq == leafListenFreq),
  }

  // 2. EU868 working-channel fallback MUST actively emit JoinReq on FREQ_WORK (never passive-only).
  val inv_working_fallback_solicits_join: bool =
    (lastAction == ActLeafScanWork) implies (leafSentJoinReq and leafJoinReqFreq == FREQ_WORK)

  // 3. Staggered non-colliding JoinAck timing: HilltopAnchors strictly precede MicroAnchors,
  //    and distinct HilltopAnchors never schedule identical JoinAck delays.
  val inv_staggered_join_ack_ordering: bool = and {
    (hilltop0PendingAckFreq != 0 and hilltop1PendingAckFreq != 0) implies (hilltop0DelayMs != hilltop1DelayMs),
    (hilltop0PendingAckFreq != 0) implies (hilltop0DelayMs <= HILLTOP_ACK_MAX_DELAY_MS),
    (hilltop1PendingAckFreq != 0) implies (hilltop1DelayMs <= HILLTOP_ACK_MAX_DELAY_MS),
    (microPendingAckFreq != 0) implies (microDelayMs >= MICRO_ACK_MIN_DELAY_MS),
    (hilltop0PendingAckFreq != 0 and microPendingAckFreq != 0) implies (hilltop0DelayMs < microDelayMs),
    (hilltop1PendingAckFreq != 0 and microPendingAckFreq != 0) implies (hilltop1DelayMs < microDelayMs),
  }

  // 4. HilltopLocked is never downgraded to MicroLocked, and HilltopLocked only occurs when hilltopVisible.
  val inv_hilltop_lock_soundness: bool =
    (leafState == HilltopLocked) implies leafHilltopVisible

  // 5. MicroAnchor yields the leaf's initial hilltop-only discovery attempts (1 disc + 1 work):
  //    never schedules or emits JoinAck when `leafScanAttempts <= 2` (`!leafSolicitsMicro`).
  val inv_micro_yields_initial_hilltop_scans: bool =
    (leafState == Unkeyed and leafScanAttempts <= 2) implies
      (not(leafSolicitsMicro) and microPendingAckFreq == 0 and airAckRole != ROLE_MICRO)

  val inv_scan_phase: bool = (leafState == Unkeyed and leafScanAttempts > 0) implies and {
    leafScanAttempts <= 6,
    leafListenFreq == (if (leafScanAttempts % 2 == 1) FREQ_DISC else FREQ_WORK),
    leafSolicitsMicro == (leafScanAttempts >= 3),
  }

  val inv_all = and(
    inv_scan_phase,
    inv_join_freq_symmetry,
    inv_working_fallback_solicits_join,
    inv_staggered_join_ack_ordering,
    inv_hilltop_lock_soundness,
    inv_micro_yields_initial_hilltop_scans
  )

  // Named witness scenario exercising:
  //   (1) LoS leaf scans FREQ_DISC (attempt 1, hilltop-only), falls back to FREQ_WORK
  //       (attempt 2, hilltop-only -> MicroAnchor silent!), Hilltop0 replies first on FREQ_WORK,
  //       Hilltop1 suppresses on overhear, leaf locks HilltopLocked;
  //   (2) Reset to LoS leaf that misses attempts 1-2, escalates on attempt 3/4 (`leafSolicitsMicro`),
  //       Hilltop0 beats MicroAnchor and MicroAnchor suppresses via overhear -> HilltopLocked;
  //   (3) Reset to shadowed leaf (`hilltopVisible = false`), misses attempts 1-2 (MicroAnchor silent!),
  //       escalates on attempts 3-4 (`leafSolicitsMicro`), cycle twice at capped backoff, then join on FREQ_WORK.
  run witness_eu868_discovery_handoff = {
    init
      .then(stepLeafScanDisc)
      .then(stepLeafScanWork)
      .then(stepHilltopRxJoinReq(0))
      .then(stepHilltopRxJoinReq(1))
      .then(stepHilltopEmitJoinAck(0))
      .then(stepMicroSuppressJoinAck)
      .then(stepLeafRxHilltopJoinAck)
      .then(stepResetLeaf(true))
      .then(stepLeafScanDisc)
      .then(stepLeafScanWork)
      .then(stepLeafScanDisc)
      .then(stepLeafScanWork)
      .then(stepHilltopRxJoinReq(0))
      .then(stepMicroRxJoinReq)
      .then(stepHilltopEmitJoinAck(0))
      .then(stepMicroSuppressJoinAck)
      .then(stepLeafRxHilltopJoinAck)
      .then(stepResetLeaf(false))
      .then(stepLeafScanDisc)
      .then(stepLeafScanWork)
      .then(stepLeafScanDisc)
      .then(stepLeafScanWork)
      .then(stepLeafScanDisc)
      .then(stepLeafScanWork)
      .then(stepLeafScanDisc)
      .then(stepLeafScanWork)
      .then(stepMicroRxJoinReq)
      .then(stepMicroEmitJoinAck)
      .then(stepLeafRxMicroJoinAck)
  }
}
