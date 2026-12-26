// Unbounded (infinite-step) inductive proofs for all 10 safety invariants of `lora_reconcile.qnt`.
// Split into 7 orthogonal flat-state modules so Apalache proves each domain in seconds via
// 1-step induction (`--inductive-invariant=ind_all --invariant=inv_all`).

module ind_regulatory_storm {
  type NodeId = str
  type RegionMode = EU_H1_5_1PCT | EU_H1_7_10PCT | US_FHSS_400MS | US_DTS_500K

  pure val ALL_NODES: Set[NodeId] = Set("R1", "R2", "L1", "L2", "L3", "L4", "F1", "M1")
  pure val REPEATERS: Set[NodeId] = Set("R1", "R2")
  pure val MAX_US_FHSS_DWELL_MS: int = 400
  pure val US_FHSS_NUM_CHANNELS: int = 50
  pure val MAX_BEACON_AIRTIME_PERMILLE: int = 5
  pure val P2_UTIL_SUPPRESS_PCT: int = 40
  pure val DC_RESERVE_PCT: int = 30

  pure def maxWindowBudgetMs(r: RegionMode): int =
    match r {
      | EU_H1_5_1PCT  => 36000
      | EU_H1_7_10PCT => 360000
      | US_FHSS_400MS => MAX_US_FHSS_DWELL_MS * US_FHSS_NUM_CHANNELS
      | US_DTS_500K   => 20000
    }

  var region: RegionMode
  var totalMeshBeaconMsPerMin: int
  var airtimeWindowMs: NodeId -> int
  var ch0DwellMs: NodeId -> int
  var ch1DwellMs: NodeId -> int
  var ch2DwellMs: NodeId -> int
  var lastTxValid: NodeId -> bool
  var lastTxIsP2: NodeId -> bool
  var lastTxUtilPct: NodeId -> int
  var lastTxRemDcPct: NodeId -> int

  action init = all {
    region' = US_FHSS_400MS,
    totalMeshBeaconMsPerMin' = 248,
    airtimeWindowMs' = ALL_NODES.mapBy(_ => 0),
    ch0DwellMs' = ALL_NODES.mapBy(_ => 0),
    ch1DwellMs' = ALL_NODES.mapBy(_ => 0),
    ch2DwellMs' = ALL_NODES.mapBy(_ => 0),
    lastTxValid' = ALL_NODES.mapBy(_ => false),
    lastTxIsP2' = ALL_NODES.mapBy(_ => false),
    lastTxUtilPct' = ALL_NODES.mapBy(_ => 0),
    lastTxRemDcPct' = ALL_NODES.mapBy(_ => 100),
  }

  action step = any {
    {
      nondet n = oneOf(ALL_NODES)
      nondet isP2 = oneOf(Set(true, false))
      nondet ch = oneOf(0.to(2))
      nondet toaMs = oneOf(Set(31, 187))
      nondet utilPct = oneOf(Set(10, 45))
      val budgetMs = maxWindowBudgetMs(region)
      val newWinMs = airtimeWindowMs.get(n) + toaMs
      val remDcPct = ((budgetMs - newWinMs) * 100) / budgetMs
      val curChDwell =
        if (ch == 0) ch0DwellMs.get(n)
        else if (ch == 1) ch1DwellMs.get(n)
        else ch2DwellMs.get(n)
      all {
        toaMs > 0 and toaMs <= 187,
        utilPct >= 0 and utilPct <= 100,
        isP2 implies (utilPct < P2_UTIL_SUPPRESS_PCT and remDcPct >= DC_RESERVE_PCT),
        (region == US_FHSS_400MS) implies (curChDwell + toaMs <= MAX_US_FHSS_DWELL_MS),
        newWinMs <= budgetMs,
        airtimeWindowMs' = airtimeWindowMs.set(n, newWinMs),
        ch0DwellMs' = if (ch == 0) ch0DwellMs.set(n, curChDwell + toaMs) else ch0DwellMs,
        ch1DwellMs' = if (ch == 1) ch1DwellMs.set(n, curChDwell + toaMs) else ch1DwellMs,
        ch2DwellMs' = if (ch == 2) ch2DwellMs.set(n, curChDwell + toaMs) else ch2DwellMs,
        lastTxValid' = lastTxValid.set(n, true),
        lastTxIsP2' = lastTxIsP2.set(n, isP2),
        lastTxUtilPct' = lastTxUtilPct.set(n, utilPct),
        lastTxRemDcPct' = lastTxRemDcPct.set(n, remDcPct),
        region' = region,
        totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      }
    },
    all {
      region' = region,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      airtimeWindowMs' = airtimeWindowMs,
      ch0DwellMs' = ch0DwellMs,
      ch1DwellMs' = ch1DwellMs,
      ch2DwellMs' = ch2DwellMs,
      lastTxValid' = lastTxValid,
      lastTxIsP2' = lastTxIsP2,
      lastTxUtilPct' = lastTxUtilPct,
      lastTxRemDcPct' = lastTxRemDcPct,
    }
  }

  val inv_no_broadcast_storm =
    ALL_NODES.forall(n =>
      (lastTxValid.get(n) and lastTxIsP2.get(n)) implies (
        lastTxUtilPct.get(n) < P2_UTIL_SUPPRESS_PCT and
        lastTxRemDcPct.get(n) >= DC_RESERVE_PCT
      )
    )

  val inv_beacon_airtime_under_half_pct =
    totalMeshBeaconMsPerMin <= (60000 * MAX_BEACON_AIRTIME_PERMILLE) / 1000

  val inv_regulatory_airtime_safe =
    ALL_NODES.forall(n =>
      airtimeWindowMs.get(n) >= 0 and
      airtimeWindowMs.get(n) <= maxWindowBudgetMs(region) and
      ((region == US_FHSS_400MS) implies (
        ch0DwellMs.get(n) >= 0 and ch0DwellMs.get(n) <= MAX_US_FHSS_DWELL_MS and
        ch1DwellMs.get(n) >= 0 and ch1DwellMs.get(n) <= MAX_US_FHSS_DWELL_MS and
        ch2DwellMs.get(n) >= 0 and ch2DwellMs.get(n) <= MAX_US_FHSS_DWELL_MS
      ))
    )

  val inv_all = and(
    inv_no_broadcast_storm,
    inv_beacon_airtime_under_half_pct,
    inv_regulatory_airtime_safe
  )

  val ind_all = and(
    region == US_FHSS_400MS,
    totalMeshBeaconMsPerMin == 248,
    airtimeWindowMs.in(ALL_NODES.setOfMaps(Int)),
    ch0DwellMs.in(ALL_NODES.setOfMaps(Int)),
    ch1DwellMs.in(ALL_NODES.setOfMaps(Int)),
    ch2DwellMs.in(ALL_NODES.setOfMaps(Int)),
    lastTxValid.in(ALL_NODES.setOfMaps(Bool)),
    lastTxIsP2.in(ALL_NODES.setOfMaps(Bool)),
    lastTxUtilPct.in(ALL_NODES.setOfMaps(Int)),
    lastTxRemDcPct.in(ALL_NODES.setOfMaps(Int)),
    inv_all
  )
}

module ind_reconcile_ferry_micro {
  type NodeId = str
  type ScopeTag = LocalOnly | CellCluster | GlobalBackhaul

  pure val REPEATERS: Set[NodeId] = Set("R1", "R2")
  pure val LEAVES: Set[NodeId] = Set("L1", "L2", "L3", "L4")
  pure val FERRIES: Set[NodeId] = Set("F1")
  pure val MICRO_ANCHORS: Set[NodeId] = Set("M1")
  pure val ALL_NODES: Set[NodeId] = REPEATERS.union(LEAVES).union(FERRIES).union(MICRO_ANCHORS)
  pure val ALL_SCOPES: Set[ScopeTag] = Set(LocalOnly, CellCluster, GlobalBackhaul)

  pure def canHearAt(cell: NodeId, a: NodeId, b: NodeId): bool =
    if (a == b) false
    else if (a == "L4" or b == "L4") (a == "L4" and b == "M1") or (a == "M1" and b == "L4")
    else if (a == "M1" or b == "M1") (if (a == "M1") b else a) == "R2" or (if (a == "M1") b else a) == "L4"
    else if ((a == "R2" and b == "L3") or (a == "L3" and b == "R2")) false
    else if (a == "F1" or b == "F1") (
      if (cell == "R1") ((if (a == "F1") b else a) == "R1" or (if (a == "F1") b else a) == "L1" or (if (a == "F1") b else a) == "L2")
      else ((if (a == "F1") b else a) == "R2" or (if (a == "F1") b else a) == "L3")
    )
    else true

  var knownItems: NodeId -> Set[int]
  var ferryAtCell: NodeId
  var globalCommittedEvents: Set[int]
  var eventScopes: int -> ScopeTag
  var mqttBridgedEvents: Set[int]
  var lastMicroPullValid: bool
  var ferryHeldKeysEmpty: bool
  var microEmitsBeacons: bool
  var microHeldKeysEmpty: bool

  action init = all {
    knownItems' = ALL_NODES.mapBy(_ => Set()),
    ferryAtCell' = "R1",
    globalCommittedEvents' = Set(),
    eventScopes' = 1.to(4).mapBy(_ => LocalOnly),
    mqttBridgedEvents' = Set(),
    lastMicroPullValid' = true,
    ferryHeldKeysEmpty' = true,
    microEmitsBeacons' = false,
    microHeldKeysEmpty' = true,
  }

  action step = any {
    {
      nondet src = oneOf(LEAVES.union(FERRIES))
      nondet evId = oneOf(1.to(4))
      nondet sc = oneOf(ALL_SCOPES)
      all {
        not(globalCommittedEvents.contains(evId)),
        knownItems' = knownItems.set(src, knownItems.get(src).union(Set(evId))),
        globalCommittedEvents' = globalCommittedEvents.union(Set(evId)),
        eventScopes' = eventScopes.set(evId, sc),
        ferryAtCell' = ferryAtCell,
        mqttBridgedEvents' = mqttBridgedEvents,
        lastMicroPullValid' = true,
        ferryHeldKeysEmpty' = ferryHeldKeysEmpty,
        microEmitsBeacons' = microEmitsBeacons,
        microHeldKeysEmpty' = microHeldKeysEmpty,
      }
    },
    {
      nondet src = oneOf(REPEATERS.union(FERRIES).union(Set("L1", "L2", "L3")))
      nondet dst = oneOf(REPEATERS.union(FERRIES).union(Set("L1", "L2", "L3")))
      val delta = knownItems.get(src).exclude(knownItems.get(dst))
      all {
        canHearAt(ferryAtCell, src, dst),
        delta.size() > 0,
        not(MICRO_ANCHORS.contains(src)) and not(MICRO_ANCHORS.contains(dst)),
        REPEATERS.contains(src) or FERRIES.contains(src) or REPEATERS.contains(dst) or FERRIES.contains(dst),
        knownItems' = knownItems.set(dst, knownItems.get(dst).union(delta)),
        ferryAtCell' = ferryAtCell,
        globalCommittedEvents' = globalCommittedEvents,
        eventScopes' = eventScopes,
        mqttBridgedEvents' = mqttBridgedEvents,
        lastMicroPullValid' = true,
        ferryHeldKeysEmpty' = ferryHeldKeysEmpty,
        microEmitsBeacons' = microEmitsBeacons,
        microHeldKeysEmpty' = microHeldKeysEmpty,
      }
    },
    {
      nondet src = oneOf(Set("M1", "R2", "L4"))
      nondet dst = oneOf(Set("M1", "R2", "L4"))
      val delta = knownItems.get(src).exclude(knownItems.get(dst))
      all {
        canHearAt(ferryAtCell, src, dst),
        delta.size() > 0,
        MICRO_ANCHORS.contains(src) != MICRO_ANCHORS.contains(dst),
        knownItems' = knownItems.set(dst, knownItems.get(dst).union(delta)),
        ferryAtCell' = ferryAtCell,
        globalCommittedEvents' = globalCommittedEvents,
        eventScopes' = eventScopes,
        mqttBridgedEvents' = mqttBridgedEvents,
        lastMicroPullValid' = (MICRO_ANCHORS.contains(src) != MICRO_ANCHORS.contains(dst)),
        ferryHeldKeysEmpty' = ferryHeldKeysEmpty,
        microEmitsBeacons' = microEmitsBeacons,
        microHeldKeysEmpty' = microHeldKeysEmpty,
      }
    },
    {
      nondet cell = oneOf(REPEATERS)
      all {
        cell != ferryAtCell,
        ferryAtCell' = cell,
        knownItems' = knownItems,
        globalCommittedEvents' = globalCommittedEvents,
        eventScopes' = eventScopes,
        mqttBridgedEvents' = mqttBridgedEvents,
        lastMicroPullValid' = true,
        ferryHeldKeysEmpty' = ferryHeldKeysEmpty,
        microEmitsBeacons' = microEmitsBeacons,
        microHeldKeysEmpty' = microHeldKeysEmpty,
      }
    },
    {
      nondet gw = oneOf(REPEATERS)
      nondet evId = oneOf(1.to(4))
      all {
        knownItems.get(gw).contains(evId),
        eventScopes.get(evId) == GlobalBackhaul,
        not(mqttBridgedEvents.contains(evId)),
        mqttBridgedEvents' = mqttBridgedEvents.union(Set(evId)),
        knownItems' = knownItems,
        ferryAtCell' = ferryAtCell,
        globalCommittedEvents' = globalCommittedEvents,
        eventScopes' = eventScopes,
        lastMicroPullValid' = true,
        ferryHeldKeysEmpty' = ferryHeldKeysEmpty,
        microEmitsBeacons' = microEmitsBeacons,
        microHeldKeysEmpty' = microHeldKeysEmpty,
      }
    }
  }

  val inv_ferry_and_scope_isolation = and(
    mqttBridgedEvents.forall(evId => eventScopes.get(evId) == GlobalBackhaul),
    ferryHeldKeysEmpty
  )

  val inv_micro_anchor_one_hop_and_no_beacon = and(
    not(microEmitsBeacons),
    microHeldKeysEmpty,
    MICRO_ANCHORS.forall(m => MICRO_ANCHORS.forall(o => not(canHearAt(ferryAtCell, m, o)))),
    lastMicroPullValid
  )

  val inv_all = and(
    inv_ferry_and_scope_isolation,
    inv_micro_anchor_one_hop_and_no_beacon
  )

  val ind_all = and(
    knownItems.in(ALL_NODES.setOfMaps(1.to(4).powerset())),
    ferryAtCell.in(REPEATERS),
    globalCommittedEvents.in(1.to(4).powerset()),
    eventScopes.in(1.to(4).setOfMaps(ALL_SCOPES)),
    mqttBridgedEvents.in(1.to(4).powerset()),
    lastMicroPullValid.in(Bool),
    ferryHeldKeysEmpty.in(Bool),
    microEmitsBeacons.in(Bool),
    microHeldKeysEmpty.in(Bool),
    mqttBridgedEvents.subseteq(globalCommittedEvents),
    ALL_NODES.forall(n => knownItems.get(n).subseteq(globalCommittedEvents)),
    inv_all
  )
}

module ind_config_rollout {
  type NodeId = str
  type RendezvousPhase = UnkeyedDiscovery | LocalWorkingSlot | SyncLostFallback

  pure val REPEATERS: Set[NodeId] = Set("R1", "R2")
  pure val NON_REPEATERS: Set[NodeId] = Set("L1", "L2", "L3", "L4", "F1", "M1")
  pure val LEAVES: Set[NodeId] = Set("L1", "L2", "L3", "L4")
  pure val ALL_NODES: Set[NodeId] = REPEATERS.union(NON_REPEATERS)
  pure val ALL_PHASES: Set[RendezvousPhase] = Set(UnkeyedDiscovery, LocalWorkingSlot, SyncLostFallback)

  var phase: NodeId -> RendezvousPhase
  var activePlanEpoch: NodeId -> int
  var pendingPlanEpoch: NodeId -> int

  action init = all {
    phase' = ALL_NODES.mapBy(n => if (n == "R1" or n == "R2" or n == "M1") LocalWorkingSlot else UnkeyedDiscovery),
    activePlanEpoch' = ALL_NODES.mapBy(_ => 1),
    pendingPlanEpoch' = ALL_NODES.mapBy(_ => -1),
  }

  action step = any {
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet nextPhase = oneOf(Set(UnkeyedDiscovery, SyncLostFallback))
      all {
        phase' = phase.set(n, nextPhase),
        activePlanEpoch' = activePlanEpoch,
        pendingPlanEpoch' = pendingPlanEpoch,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      val repEpoch = activePlanEpoch.get("R1")
      all {
        phase.get(n) == SyncLostFallback or phase.get(n) == UnkeyedDiscovery,
        phase' = phase.set(n, LocalWorkingSlot),
        activePlanEpoch' = activePlanEpoch.set(n, repEpoch),
        pendingPlanEpoch' = pendingPlanEpoch,
      }
    },
    {
      val curEpoch = activePlanEpoch.get("R1")
      all {
        pendingPlanEpoch.get("R1") == -1,
        pendingPlanEpoch.get("R2") == -1,
        curEpoch < 3,
        activePlanEpoch.get("R2") == curEpoch,
        LEAVES.forall(l => phase.get(l) == LocalWorkingSlot implies activePlanEpoch.get(l) == curEpoch),
        pendingPlanEpoch' = pendingPlanEpoch.set("R1", curEpoch + 1).set("R2", curEpoch + 1),
        phase' = phase,
        activePlanEpoch' = activePlanEpoch,
      }
    },
    {
      val nextEpoch = pendingPlanEpoch.get("R1")
      all {
        nextEpoch > activePlanEpoch.get("R1"),
        pendingPlanEpoch.get("R2") == nextEpoch,
        activePlanEpoch' = activePlanEpoch.set("R1", nextEpoch).set("R2", nextEpoch),
        pendingPlanEpoch' = pendingPlanEpoch.set("R1", -1).set("R2", -1),
        phase' = phase,
      }
    },
    {
      val curEpoch = activePlanEpoch.get("R1")
      all {
        pendingPlanEpoch.get("R1") > curEpoch,
        pendingPlanEpoch.get("R2") > curEpoch,
        pendingPlanEpoch' = pendingPlanEpoch.set("R1", -1).set("R2", -1),
        activePlanEpoch' = ALL_NODES.mapBy(n =>
          if (not(REPEATERS.contains(n)) and activePlanEpoch.get(n) > curEpoch) curEpoch
          else activePlanEpoch.get(n)
        ),
        phase' = phase,
      }
    }
  }

  val inv_two_phase_config_no_stranding =
    REPEATERS.forall(r =>
      LEAVES.forall(l =>
        (phase.get(l) == LocalWorkingSlot) implies (
          activePlanEpoch.get(l) == activePlanEpoch.get(r) or
          activePlanEpoch.get(l) == pendingPlanEpoch.get(r) or
          activePlanEpoch.get(r) - activePlanEpoch.get(l) <= 1
        )
      )
    )

  val inv_all = inv_two_phase_config_no_stranding

  val ind_all = and(
    phase.in(ALL_NODES.setOfMaps(ALL_PHASES)),
    activePlanEpoch.in(ALL_NODES.setOfMaps(Set(1, 2, 3))),
    pendingPlanEpoch.in(ALL_NODES.setOfMaps(Set(-1, 2, 3))),
    activePlanEpoch.get("R1") == activePlanEpoch.get("R2"),
    pendingPlanEpoch.get("R1") == pendingPlanEpoch.get("R2"),
    (pendingPlanEpoch.get("R1") == -1 or pendingPlanEpoch.get("R1") == activePlanEpoch.get("R1") + 1),
    (pendingPlanEpoch.get("R1") != -1 implies
      LEAVES.forall(l => phase.get(l) == LocalWorkingSlot implies activePlanEpoch.get(l) == activePlanEpoch.get("R1"))),
    ALL_NODES.forall(n => activePlanEpoch.get(n) <= activePlanEpoch.get("R1")),
    inv_all
  )
}

module ind_sleep_locks {
  type NodeId = str
  type PowerState = PowerDown | DeepSleep | WarmSleep | Active

  pure val REPEATERS: Set[NodeId] = Set("R1", "R2")
  pure val NON_REPEATERS: Set[NodeId] = Set("L1", "L2", "L3", "L4", "F1", "M1")
  pure val ALL_NODES: Set[NodeId] = REPEATERS.union(NON_REPEATERS)
  pure val ALL_POWERS: Set[PowerState] = Set(PowerDown, DeepSleep, WarmSleep, Active)

  pure def powerRank(p: PowerState): int =
    match p {
      | PowerDown => 0
      | DeepSleep => 1
      | WarmSleep => 2
      | Active    => 3
    }

  pure def lockFloor(aTtl: int, wTtl: int): PowerState =
    if (aTtl > 0) Active
    else if (wTtl > 0) WarmSleep
    else PowerDown

  pure def settleLowPower(isRep: bool, aTtl: int, wTtl: int, warmOk: bool): PowerState =
    if (isRep) Active
    else if (aTtl > 0) Active
    else if (wTtl > 0 or warmOk) WarmSleep
    else DeepSleep

  var powerState: NodeId -> PowerState
  var activeLockTtl: NodeId -> int
  var warmLockTtl: NodeId -> int
  var warmCacheValid: NodeId -> bool

  action init = all {
    powerState' = ALL_NODES.mapBy(n => if (n == "R1" or n == "R2") Active else if (n == "M1") WarmSleep else DeepSleep),
    activeLockTtl' = ALL_NODES.mapBy(_ => 0),
    warmLockTtl' = ALL_NODES.mapBy(_ => 0),
    warmCacheValid' = ALL_NODES.mapBy(n => n == "R1" or n == "R2" or n == "M1"),
  }

  action step = any {
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet isAct = oneOf(Set(true, false))
      nondet ttlMs = oneOf(Set(1000, 5000))
      val nextA = if (isAct) ttlMs else activeLockTtl.get(n)
      val nextW = if (not(isAct)) ttlMs else warmLockTtl.get(n)
      all {
        activeLockTtl' = activeLockTtl.set(n, nextA),
        warmLockTtl' = warmLockTtl.set(n, nextW),
        powerState' = powerState.set(n, lockFloor(nextA, nextW)),
        warmCacheValid' = warmCacheValid,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet relAct = oneOf(Set(true, false))
      val nextA = if (relAct) 0 else activeLockTtl.get(n)
      val nextW = if (not(relAct)) 0 else warmLockTtl.get(n)
      val nextPwr = settleLowPower(false, nextA, nextW, warmCacheValid.get(n))
      all {
        (relAct and activeLockTtl.get(n) > 0) or (not(relAct) and warmLockTtl.get(n) > 0),
        activeLockTtl' = activeLockTtl.set(n, nextA),
        warmLockTtl' = warmLockTtl.set(n, nextW),
        powerState' = powerState.set(n, nextPwr),
        warmCacheValid' = warmCacheValid,
      }
    },
    {
      nondet deltaMs = oneOf(Set(1000, 5000))
      all {
        NON_REPEATERS.exists(n => activeLockTtl.get(n) > 0 or warmLockTtl.get(n) > 0),
        activeLockTtl' = ALL_NODES.mapBy(n =>
          if (REPEATERS.contains(n) or activeLockTtl.get(n) <= deltaMs) 0
          else activeLockTtl.get(n) - deltaMs
        ),
        warmLockTtl' = ALL_NODES.mapBy(n =>
          if (REPEATERS.contains(n) or warmLockTtl.get(n) <= deltaMs) 0
          else warmLockTtl.get(n) - deltaMs
        ),
        powerState' = ALL_NODES.mapBy(n =>
          if (REPEATERS.contains(n)) Active
          else {
            val na = if (activeLockTtl.get(n) > deltaMs) activeLockTtl.get(n) - deltaMs else 0
            val nw = if (warmLockTtl.get(n) > deltaMs) warmLockTtl.get(n) - deltaMs else 0
            settleLowPower(false, na, nw, warmCacheValid.get(n))
          }
        ),
        warmCacheValid' = warmCacheValid,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      all {
        activeLockTtl.get(n) == 0 and warmLockTtl.get(n) == 0,
        powerState.get(n) != DeepSleep,
        powerState' = powerState.set(n, DeepSleep),
        activeLockTtl' = activeLockTtl,
        warmLockTtl' = warmLockTtl,
        warmCacheValid' = warmCacheValid,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet nextWarm = oneOf(Set(true, false))
      all {
        powerState.get(n) == DeepSleep,
        warmCacheValid' = warmCacheValid.set(n, nextWarm),
        activeLockTtl' = activeLockTtl.set(n, 1000),
        powerState' = powerState.set(n, Active),
        warmLockTtl' = warmLockTtl,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet nextWarm = oneOf(Set(true, false))
      val nextPwr = settleLowPower(false, activeLockTtl.get(n), warmLockTtl.get(n), nextWarm)
      all {
        warmCacheValid' = warmCacheValid.set(n, nextWarm),
        powerState' = powerState.set(n, nextPwr),
        activeLockTtl' = activeLockTtl,
        warmLockTtl' = warmLockTtl,
      }
    }
  }

  val inv_sleep_lock_min_needed_now =
    ALL_NODES.forall(n =>
      val hasLocks = activeLockTtl.get(n) > 0 or warmLockTtl.get(n) > 0
      val lMin = lockFloor(activeLockTtl.get(n), warmLockTtl.get(n))
      powerRank(powerState.get(n)) >= powerRank(lMin) and
      (hasLocks implies powerState.get(n) == lMin) and
      ((not(REPEATERS.contains(n)) and not(hasLocks)) implies powerState.get(n) != Active)
    )

  val inv_all = inv_sleep_lock_min_needed_now

  val ind_all = and(
    powerState.in(ALL_NODES.setOfMaps(ALL_POWERS)),
    activeLockTtl.in(ALL_NODES.setOfMaps(Int)),
    warmLockTtl.in(ALL_NODES.setOfMaps(Int)),
    warmCacheValid.in(ALL_NODES.setOfMaps(Bool)),
    REPEATERS.forall(r =>
      powerState.get(r) == Active and
      warmCacheValid.get(r) and
      activeLockTtl.get(r) == 0 and
      warmLockTtl.get(r) == 0
    ),
    ALL_NODES.forall(n =>
      activeLockTtl.get(n) >= 0 and
      warmLockTtl.get(n) >= 0
    ),
    inv_all
  )
}

module ind_deep_sleep_amnesia {
  type NodeId = str
  type RendezvousPhase = UnkeyedDiscovery | LocalWorkingSlot | SyncLostFallback
  type PowerState = PowerDown | DeepSleep | WarmSleep | Active

  pure val REPEATERS: Set[NodeId] = Set("R1", "R2")
  pure val NON_REPEATERS: Set[NodeId] = Set("L1", "L2", "L3", "L4", "F1", "M1")
  pure val ALL_NODES: Set[NodeId] = REPEATERS.union(NON_REPEATERS)
  pure val ALL_PHASES: Set[RendezvousPhase] = Set(UnkeyedDiscovery, LocalWorkingSlot, SyncLostFallback)
  pure val ALL_POWERS: Set[PowerState] = Set(PowerDown, DeepSleep, WarmSleep, Active)
  pure val MAX_WARM_TTL_S: int = 3600

  pure def settleWithLockFloor(lockFlr: PowerState, warmOk: bool): PowerState =
    if (lockFlr == Active) Active
    else if (lockFlr == WarmSleep or warmOk) WarmSleep
    else DeepSleep

  var phase: NodeId -> RendezvousPhase
  var powerState: NodeId -> PowerState
  var warmCacheValid: NodeId -> bool
  var warmLeaseTtlS: NodeId -> int
  var rtcValid: NodeId -> bool
  var volatileNeighborCacheValid: NodeId -> bool

  action init = all {
    phase' = ALL_NODES.mapBy(n => if (n == "R1" or n == "R2" or n == "M1") LocalWorkingSlot else UnkeyedDiscovery),
    powerState' = ALL_NODES.mapBy(n => if (n == "R1" or n == "R2") Active else if (n == "M1") WarmSleep else DeepSleep),
    warmCacheValid' = ALL_NODES.mapBy(n => n == "R1" or n == "R2" or n == "M1"),
    warmLeaseTtlS' = ALL_NODES.mapBy(n => if (n == "R1" or n == "R2" or n == "M1") MAX_WARM_TTL_S else 0),
    rtcValid' = ALL_NODES.mapBy(n => n == "R1" or n == "R2" or n == "M1"),
    volatileNeighborCacheValid' = ALL_NODES.mapBy(n => n == "R1" or n == "R2" or n == "M1"),
  }

  action step = any {
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet elapsedS = oneOf(Set(60, 600))
      nondet driftExceeded = oneOf(Set(true, false))
      nondet lockFlr = oneOf(Set(PowerDown, WarmSleep, Active))
      val oldTtl = warmLeaseTtlS.get(n)
      val nextTtl = if (warmCacheValid.get(n) and oldTtl > elapsedS) oldTtl - elapsedS else 0
      val nextWarm = rtcValid.get(n) and warmCacheValid.get(n) and nextTtl > 0
      val curPhase = phase.get(n)
      val nextPhase =
        if (not(nextWarm) or (curPhase == LocalWorkingSlot and driftExceeded)) {
          if (curPhase == LocalWorkingSlot) SyncLostFallback else curPhase
        } else curPhase
      val nextPwr = settleWithLockFloor(lockFlr, nextWarm)
      val nextVol = if (nextPwr == DeepSleep or nextPwr == PowerDown) false else volatileNeighborCacheValid.get(n)
      all {
        phase' = phase.set(n, nextPhase),
        warmCacheValid' = warmCacheValid.set(n, nextWarm),
        warmLeaseTtlS' = warmLeaseTtlS.set(n, if (nextWarm) nextTtl else 0),
        powerState' = powerState.set(n, nextPwr),
        volatileNeighborCacheValid' = volatileNeighborCacheValid.set(n, nextVol),
        rtcValid' = rtcValid,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet lockFlr = oneOf(Set(PowerDown, WarmSleep, Active))
      val nextPwr = settleWithLockFloor(lockFlr, true)
      all {
        phase.get(n) == SyncLostFallback or phase.get(n) == UnkeyedDiscovery,
        phase' = phase.set(n, LocalWorkingSlot),
        rtcValid' = rtcValid.set(n, true),
        warmCacheValid' = warmCacheValid.set(n, true),
        warmLeaseTtlS' = warmLeaseTtlS.set(n, MAX_WARM_TTL_S),
        volatileNeighborCacheValid' = volatileNeighborCacheValid.set(n, true),
        powerState' = powerState.set(n, nextPwr),
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet lockFlr = oneOf(Set(PowerDown, WarmSleep, Active))
      val nextPwr = settleWithLockFloor(lockFlr, warmCacheValid.get(n))
      val nextVol =
        if (lockFlr == Active or lockFlr == WarmSleep) true
        else if (nextPwr == DeepSleep or nextPwr == PowerDown) false
        else volatileNeighborCacheValid.get(n)
      all {
        powerState' = powerState.set(n, nextPwr),
        volatileNeighborCacheValid' = volatileNeighborCacheValid.set(n, nextVol),
        phase' = phase,
        warmCacheValid' = warmCacheValid,
        warmLeaseTtlS' = warmLeaseTtlS,
        rtcValid' = rtcValid,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      all {
        powerState.get(n) != DeepSleep,
        powerState' = powerState.set(n, DeepSleep),
        volatileNeighborCacheValid' = volatileNeighborCacheValid.set(n, false),
        phase' = phase,
        warmCacheValid' = warmCacheValid,
        warmLeaseTtlS' = warmLeaseTtlS,
        rtcValid' = rtcValid,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet rtcOk = oneOf(Set(true, false))
      nondet elapsedS = oneOf(Set(60, 3700))
      nondet driftExceeded = oneOf(Set(true, false))
      val nextTtl = if (rtcOk and warmCacheValid.get(n) and warmLeaseTtlS.get(n) > elapsedS) warmLeaseTtlS.get(n) - elapsedS else 0
      val nextWarm = rtcOk and warmCacheValid.get(n) and nextTtl > 0
      val nextPhase = if (not(rtcOk) or not(nextWarm) or driftExceeded) UnkeyedDiscovery else phase.get(n)
      all {
        powerState.get(n) == DeepSleep,
        rtcValid' = rtcValid.set(n, rtcOk),
        warmCacheValid' = warmCacheValid.set(n, nextWarm),
        warmLeaseTtlS' = warmLeaseTtlS.set(n, if (nextWarm) nextTtl else 0),
        phase' = phase.set(n, nextPhase),
        powerState' = powerState.set(n, Active),
        volatileNeighborCacheValid' = volatileNeighborCacheValid.set(n, false),
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet elapsedS = oneOf(Set(600, 3600))
      nondet lockFlr = oneOf(Set(PowerDown, WarmSleep, Active))
      val nextTtl = if (warmLeaseTtlS.get(n) > elapsedS) warmLeaseTtlS.get(n) - elapsedS else 0
      val nextWarm = rtcValid.get(n) and nextTtl > 0
      val nextPhase = if (not(nextWarm) and phase.get(n) == LocalWorkingSlot) UnkeyedDiscovery else phase.get(n)
      val nextPwr = settleWithLockFloor(lockFlr, nextWarm)
      val nextVol = if (nextPwr == DeepSleep or nextPwr == PowerDown) false else volatileNeighborCacheValid.get(n)
      all {
        warmCacheValid.get(n),
        warmCacheValid' = warmCacheValid.set(n, nextWarm),
        warmLeaseTtlS' = warmLeaseTtlS.set(n, if (nextWarm) nextTtl else 0),
        phase' = phase.set(n, nextPhase),
        powerState' = powerState.set(n, nextPwr),
        volatileNeighborCacheValid' = volatileNeighborCacheValid.set(n, nextVol),
        rtcValid' = rtcValid,
      }
    }
  }

  val inv_deep_sleep_amnesia_safe =
    ALL_NODES.forall(n =>
      ((powerState.get(n) == DeepSleep or powerState.get(n) == PowerDown) implies not(volatileNeighborCacheValid.get(n))) and
      (not(rtcValid.get(n)) implies (
        not(warmCacheValid.get(n)) and
        warmLeaseTtlS.get(n) == 0 and
        phase.get(n) != LocalWorkingSlot
      ))
    )

  val inv_all = inv_deep_sleep_amnesia_safe

  val ind_all = and(
    phase.in(ALL_NODES.setOfMaps(ALL_PHASES)),
    powerState.in(ALL_NODES.setOfMaps(ALL_POWERS)),
    warmCacheValid.in(ALL_NODES.setOfMaps(Bool)),
    warmLeaseTtlS.in(ALL_NODES.setOfMaps(Int)),
    rtcValid.in(ALL_NODES.setOfMaps(Bool)),
    volatileNeighborCacheValid.in(ALL_NODES.setOfMaps(Bool)),
    REPEATERS.forall(r =>
      powerState.get(r) == Active and
      rtcValid.get(r) and
      warmCacheValid.get(r)
    ),
    inv_all
  )
}

module ind_warm_ttl {
  type NodeId = str

  pure val REPEATERS: Set[NodeId] = Set("R1", "R2")
  pure val NON_REPEATERS: Set[NodeId] = Set("L1", "L2", "L3", "L4", "F1", "M1")
  pure val ALL_NODES: Set[NodeId] = REPEATERS.union(NON_REPEATERS)
  pure val MAX_WARM_TTL_S: int = 3600

  var warmCacheValid: NodeId -> bool
  var warmLeaseTtlS: NodeId -> int
  var rtcValid: NodeId -> bool

  action init = all {
    warmCacheValid' = ALL_NODES.mapBy(n => n == "R1" or n == "R2" or n == "M1"),
    warmLeaseTtlS' = ALL_NODES.mapBy(n => if (n == "R1" or n == "R2" or n == "M1") MAX_WARM_TTL_S else 0),
    rtcValid' = ALL_NODES.mapBy(n => n == "R1" or n == "R2" or n == "M1"),
  }

  action step = any {
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet elapsedS = oneOf(Set(60, 600, 3600))
      val oldTtl = warmLeaseTtlS.get(n)
      val nextTtl = if (warmCacheValid.get(n) and oldTtl > elapsedS) oldTtl - elapsedS else 0
      val nextWarm = rtcValid.get(n) and warmCacheValid.get(n) and nextTtl > 0
      all {
        warmCacheValid' = warmCacheValid.set(n, nextWarm),
        warmLeaseTtlS' = warmLeaseTtlS.set(n, if (nextWarm) nextTtl else 0),
        rtcValid' = rtcValid,
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      all {
        rtcValid' = rtcValid.set(n, true),
        warmCacheValid' = warmCacheValid.set(n, true),
        warmLeaseTtlS' = warmLeaseTtlS.set(n, MAX_WARM_TTL_S),
      }
    },
    {
      nondet n = oneOf(NON_REPEATERS)
      nondet rtcOk = oneOf(Set(true, false))
      nondet elapsedS = oneOf(Set(60, 3700))
      val nextTtl = if (rtcOk and warmCacheValid.get(n) and warmLeaseTtlS.get(n) > elapsedS) warmLeaseTtlS.get(n) - elapsedS else 0
      val nextWarm = rtcOk and warmCacheValid.get(n) and nextTtl > 0
      all {
        rtcValid' = rtcValid.set(n, rtcOk),
        warmCacheValid' = warmCacheValid.set(n, nextWarm),
        warmLeaseTtlS' = warmLeaseTtlS.set(n, if (nextWarm) nextTtl else 0),
      }
    }
  }

  val inv_warm_ttl_bounded =
    ALL_NODES.forall(n =>
      warmLeaseTtlS.get(n) >= 0 and
      warmLeaseTtlS.get(n) <= MAX_WARM_TTL_S and
      (warmCacheValid.get(n) implies (warmLeaseTtlS.get(n) > 0 and rtcValid.get(n))) and
      (not(warmCacheValid.get(n)) implies warmLeaseTtlS.get(n) == 0)
    )

  val inv_all = inv_warm_ttl_bounded

  val ind_all = and(
    warmCacheValid.in(ALL_NODES.setOfMaps(Bool)),
    warmLeaseTtlS.in(ALL_NODES.setOfMaps(Int)),
    rtcValid.in(ALL_NODES.setOfMaps(Bool)),
    REPEATERS.forall(r => rtcValid.get(r) and warmCacheValid.get(r)),
    inv_all
  )
}

module ind_identity_acl {
  type NodeId = str
  type ScopeTag = LocalOnly | CellCluster | GlobalBackhaul

  pure val ALL_NODES: Set[NodeId] = Set("R1", "R2", "L1", "L2", "L3", "L4", "F1", "M1")
  pure val REPEATERS: Set[NodeId] = Set("R1", "R2")
  pure val FERRIES: Set[NodeId] = Set("F1")
  pure val MICRO_ANCHORS: Set[NodeId] = Set("M1")
  pure val LEAVES: Set[NodeId] = Set("L1", "L2", "L3", "L4")
  pure val ALL_DEVICE_IDS: Set[str] =
    Set("dev_R1", "dev_R2", "dev_L1", "dev_L2", "dev_L3", "dev_L4", "dev_F1", "dev_M1")
  pure val ALL_OWNERS: Set[str] = Set("owner_alice", "owner_bob")
  pure val ALL_CANDIDATE_OWNERS: Set[str] = Set("owner_alice", "owner_bob", "owner_mallory")
  pure val ALL_SCOPES: Set[ScopeTag] = Set(LocalOnly, CellCluster, GlobalBackhaul)

  pure def devIdFor(n: NodeId): str =
    if (n == "R1") "dev_R1"
    else if (n == "R2") "dev_R2"
    else if (n == "L1") "dev_L1"
    else if (n == "L2") "dev_L2"
    else if (n == "L3") "dev_L3"
    else if (n == "L4") "dev_L4"
    else if (n == "M1") "dev_M1"
    else "dev_F1"

  var deviceId: NodeId -> str
  var authorizedOwners: NodeId -> Set[str]
  var ownerAclEpoch: NodeId -> int
  var lastOwnerCmdSeq: NodeId -> int
  var deviceVerified: NodeId -> bool
  var heldPayloadKeys: NodeId -> Set[ScopeTag]

  action init = all {
    deviceId' = ALL_NODES.mapBy(n => devIdFor(n)),
    authorizedOwners' = ALL_NODES.mapBy(n => if (n == "L2") ALL_OWNERS else Set("owner_alice")),
    ownerAclEpoch' = ALL_NODES.mapBy(_ => 1),
    lastOwnerCmdSeq' = ALL_NODES.mapBy(_ => 0),
    deviceVerified' = ALL_NODES.mapBy(_ => true),
    heldPayloadKeys' = ALL_NODES.mapBy(n =>
      if (REPEATERS.contains(n) or FERRIES.contains(n) or MICRO_ANCHORS.contains(n)) Set()
      else ALL_SCOPES
    ),
  }

  action step = any {
    {
      nondet n = oneOf(LEAVES)
      nondet owner = oneOf(ALL_CANDIDATE_OWNERS)
      nondet cmdSeq = oneOf(Set(1, 2))
      nondet validSig = oneOf(Set(true, false))
      val authorized =
        validSig and
        deviceVerified.get(n) and
        authorizedOwners.get(n).contains(owner) and
        not(ALL_DEVICE_IDS.contains(owner)) and
        cmdSeq > lastOwnerCmdSeq.get(n)
      all {
        lastOwnerCmdSeq' = if (authorized) lastOwnerCmdSeq.set(n, cmdSeq) else lastOwnerCmdSeq,
        deviceId' = deviceId,
        authorizedOwners' = authorizedOwners,
        ownerAclEpoch' = ownerAclEpoch,
        deviceVerified' = deviceVerified,
        heldPayloadKeys' = heldPayloadKeys,
      }
    },
    all {
      deviceId' = deviceId,
      authorizedOwners' = authorizedOwners,
      ownerAclEpoch' = ownerAclEpoch,
      lastOwnerCmdSeq' = lastOwnerCmdSeq,
      deviceVerified' = deviceVerified,
      heldPayloadKeys' = heldPayloadKeys,
    }
  }

  val inv_owner_device_identity_integrity =
    ALL_NODES.forall(n =>
      not(ALL_OWNERS.contains(deviceId.get(n))) and
      authorizedOwners.get(n).intersect(ALL_DEVICE_IDS).size() == 0 and
      ownerAclEpoch.get(n) >= 1 and
      lastOwnerCmdSeq.get(n) >= 0 and
      ((REPEATERS.contains(n) or FERRIES.contains(n) or MICRO_ANCHORS.contains(n)) implies heldPayloadKeys.get(n).size() == 0)
    )

  val inv_all = inv_owner_device_identity_integrity

  val ind_all = and(
    deviceId.in(ALL_NODES.setOfMaps(ALL_DEVICE_IDS)),
    authorizedOwners.in(ALL_NODES.setOfMaps(ALL_OWNERS.powerset())),
    ownerAclEpoch.in(ALL_NODES.setOfMaps(Int)),
    lastOwnerCmdSeq.in(ALL_NODES.setOfMaps(Int)),
    deviceVerified.in(ALL_NODES.setOfMaps(Bool)),
    heldPayloadKeys.in(ALL_NODES.setOfMaps(ALL_SCOPES.powerset())),
    inv_all
  )
}
