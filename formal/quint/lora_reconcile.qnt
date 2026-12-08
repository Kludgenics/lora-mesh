// Quint Distributed Temporal Specification for Meshanthrope
// (2-Tier Anchor-Beaconed LoRa Mesh Reconciliation, Identity, Power & Sleep-Locking).
// Mirrors `docs/` & `crates/meshanthrope-core` single-source-of-truth constants.
module lora_reconcile {
  type NodeId = str
  type Priority = P0_SOS | P1_DeltaOrCoT | P2_TelemetryOrBackfill
  type RegionMode = EU_H1_5_1PCT | EU_H1_7_10PCT | US_FHSS_400MS | US_DTS_500K
  type RendezvousPhase = UnkeyedDiscovery | LocalWorkingSlot | SyncLostFallback
  type PowerState = PowerDown | DeepSleep | WarmSleep | Active
  type SleepLockKind =
    | RadioTxActive
    | RadioRxWindow
    | DiscoveryDwell
    | CryptoHandshake
    | SramSessionRetention
    | CadWorArmed
    | PeripheralDisplayOrBle
  type ScopeTag = LocalOnly | CellCluster | GlobalBackhaul

  type ActionEvent =
    | ActInit
    | ActOriginateEvent({ src: NodeId, evId: int, scope: ScopeTag, isP0: bool })
    | ActSyncViaNegentropy({ src: NodeId, dst: NodeId })
    | ActMicroAnchorPull({ src: NodeId, dst: NodeId })
    | ActMoveFerry({ targetCell: NodeId })
    | ActTransmitQueuedFrame({ node: NodeId, prio: Priority, ch: int, toaMs: int, utilPct: int })
    | ActAdvanceCrystalDrift({ node: NodeId, elapsedS: int, ppm: int })
    | ActRecoverOnDiscovery({ node: NodeId })
    | ActPrepareConfigEpoch
    | ActCommitConfigEpoch
    | ActRollbackConfigEpoch
    | ActAcquireSleepLock({ node: NodeId, lockKind: SleepLockKind, ttlMs: int })
    | ActReleaseSleepLock({ node: NodeId, lockKind: SleepLockKind })
    | ActAdvanceSleepTimers({ deltaMs: int })
    | ActEnterDeepSleep({ node: NodeId })
    | ActWakeFromDeepSleep({ node: NodeId, rtcValid: bool, elapsedS: int })
    | ActExpireWarmState({ node: NodeId, elapsedS: int })
    | ActExecOwnerControl({ node: NodeId, owner: str, cmdSeq: int, validSig: bool })
    | ActBridgeToMqtt({ gw: NodeId, evId: int })
    | ActStopGenerating
    | ActOverhearBundleSuppress({ leaf: NodeId, anchor: NodeId, overheardSeq: int })
    | ActAlligatorTimeoutFailover({ node: NodeId, failedAnchor: NodeId, backupAnchor: NodeId })
    | ActOneWayRxProgress({ leaf: NodeId, anchor: NodeId, bcastSeq: int })
    | ActPowerDownColdBoot({ node: NodeId })

  type TxRecord = {
    valid: bool,
    prio: Priority,
    utilAtTxPct: int,
    remDcAtTxPct: int
  }

  type NodeState = {
    isRepeater: bool,
    isFerry: bool,
    isMicroAnchor: bool,
    emitsBeacons: bool,
    knownItems: Set[int],
    lastTx: TxRecord,
    phase: RendezvousPhase,
    activePlanEpoch: int,
    pendingPlanEpoch: int,
    driftAccumMs: int,
    airtimeWindowMs: int,
    channelDwellMs: int -> int,
    channelUtilPct: int,
    powerState: PowerState,
    sleepLocks: SleepLockKind -> int,
    warmCacheValid: bool,
    warmLeaseTtlS: int,
    rtcValid: bool,
    rtcArmed: bool,
    volatileNeighborCacheValid: bool,
    rebootEpoch: int,
    uplinkOkPermille: int,
    alligatorCooldown: int,
    activeUpstream: NodeId,
    leafCursor: int,
    suppressedSyncCount: int,
    rxProgressCount: int,
    deviceId: str,
    authorizedOwners: Set[str],
    ownerAclEpoch: int,
    lastOwnerCmdSeq: int,
    deviceVerified: bool,
    heldPayloadKeys: Set[ScopeTag]
  }

  pure val REPEATERS: Set[NodeId]     = Set("R1", "R2")
  pure val LEAVES: Set[NodeId]        = Set("L1", "L2", "L3", "L4")
  pure val FERRIES: Set[NodeId]       = Set("F1")
  pure val MICRO_ANCHORS: Set[NodeId] = Set("M1")
  pure val ALL_NODES: Set[NodeId]     = REPEATERS.union(LEAVES).union(FERRIES).union(MICRO_ANCHORS)

  pure val ALL_DEVICE_IDS: Set[str] =
    Set("dev_R1", "dev_R2", "dev_L1", "dev_L2", "dev_L3", "dev_L4", "dev_F1", "dev_M1")
  pure val ALL_OWNERS: Set[str]     = Set("owner_alice", "owner_bob")
  pure val ALL_CANDIDATE_OWNERS: Set[str] = Set("owner_alice", "owner_bob", "owner_mallory")

  // Single-source-of-truth regulatory & gating constants (synced with Rust core)
  pure val MAX_US_FHSS_DWELL_MS: int = 400
  pure val US_FHSS_NUM_CHANNELS: int = 50
  pure val MAX_BEACON_AIRTIME_PERMILLE: int = 5
  pure val P2_UTIL_SUPPRESS_PCT: int = 40
  pure val DC_RESERVE_PCT: int = 30
  pure val MAX_INNER_MTU: int = 237
  pure val PER_PUBKEY_QUOTA: int = 4
  pure val P0_PER_PUBKEY_QUOTA: int = 2
  pure val MAX_WARM_TTL_S: int = 3600

  var clockS: int
  var region: RegionMode
  var nodes: NodeId -> NodeState
  var canHear: (NodeId, NodeId) -> bool
  var ferryAtCell: NodeId
  var quorumStoppedGenerating: bool
  var globalCommittedEvents: Set[int]
  var eventScopes: int -> ScopeTag
  var mqttBridgedEvents: Set[int]
  var totalMeshBeaconMsPerMin: int
  var lastAction: ActionEvent

  pure def maxWindowBudgetMs(r: RegionMode): int =
    match r {
      | EU_H1_5_1PCT  => 36000
      | EU_H1_7_10PCT => 360000
      | US_FHSS_400MS => MAX_US_FHSS_DWELL_MS * US_FHSS_NUM_CHANNELS
      | US_DTS_500K   => 20000
    }

  pure def powerRank(p: PowerState): int =
    match p {
      | PowerDown => 0
      | DeepSleep => 1
      | WarmSleep => 2
      | Active    => 3
    }

  pure def maxPower(a: PowerState, b: PowerState): PowerState =
    if (powerRank(a) >= powerRank(b)) a else b

  pure def lockMinPower(k: SleepLockKind): PowerState =
    match k {
      | RadioTxActive          => Active
      | RadioRxWindow          => Active
      | DiscoveryDwell         => Active
      | CryptoHandshake        => Active
      | SramSessionRetention   => WarmSleep
      | CadWorArmed            => WarmSleep
      | PeripheralDisplayOrBle => WarmSleep
    }

  pure def locksMinPower(locks: SleepLockKind -> int): PowerState =
    val ks = locks.keys()
    if (ks.contains(RadioTxActive) or ks.contains(RadioRxWindow) or ks.contains(DiscoveryDwell) or ks.contains(CryptoHandshake)) {
      Active
    } else if (ks.contains(SramSessionRetention) or ks.contains(CadWorArmed) or ks.contains(PeripheralDisplayOrBle)) {
      WarmSleep
    } else {
      PowerDown
    }

  pure def settleLowPower(st: NodeState): PowerState =
    if (st.isRepeater) {
      Active
    } else if (st.sleepLocks.keys().size() > 0) {
      locksMinPower(st.sleepLocks)
    } else if (st.warmCacheValid) {
      WarmSleep
    } else if (st.rtcArmed) {
      DeepSleep
    } else {
      PowerDown
    }

  pure def computeCanHear(cell: NodeId): (NodeId, NodeId) -> bool =
    tuples(ALL_NODES, ALL_NODES).mapBy(pair =>
      val a = pair._1
      val b = pair._2
      if (a == b) {
        false
      } else if (a == "L4" or b == "L4") {
        // L4 is permanently shadowed from all Repeaters/Ferries; reachable ONLY 1-hop via M1
        (a == "L4" and b == "M1") or (a == "M1" and b == "L4")
      } else if (a == "M1" or b == "M1") {
        // M1 micro-anchor talks ONLY 1-hop to upstream R2 and shadowed L4 (no chaining)
        val peer = if (a == "M1") b else a
        peer == "R2" or peer == "L4"
      } else if ((a == "R2" and b == "L3") or (a == "L3" and b == "R2")) {
        // L3 sits in a dead zone from R2; reachable via F1 ferrying
        false
      } else if (a == "F1" or b == "F1") {
        val peer = if (a == "F1") b else a
        if (cell == "R1") {
          peer == "R1" or peer == "L1" or peer == "L2"
        } else {
          peer == "R2" or peer == "L3"
        }
      } else {
        true
      }
    )

  pure val CAN_HEAR_R1: (NodeId, NodeId) -> bool = computeCanHear("R1")
  pure val CAN_HEAR_R2: (NodeId, NodeId) -> bool = computeCanHear("R2")

  pure def devIdFor(n: NodeId): str =
    if (n == "R1") "dev_R1"
    else if (n == "R2") "dev_R2"
    else if (n == "L1") "dev_L1"
    else if (n == "L2") "dev_L2"
    else if (n == "L3") "dev_L3"
    else if (n == "L4") "dev_L4"
    else if (n == "M1") "dev_M1"
    else "dev_F1"

  pure def initialNode(n: NodeId): NodeState = {
    val isRep = REPEATERS.contains(n)
    val isFer = FERRIES.contains(n)
    val isMa  = MICRO_ANCHORS.contains(n)
    {
      isRepeater: isRep,
      isFerry: isFer,
      isMicroAnchor: isMa,
      emitsBeacons: isRep,
      knownItems: Set(),
      lastTx: { valid: false, prio: P1_DeltaOrCoT, utilAtTxPct: 0, remDcAtTxPct: 100 },
      phase: if (isRep or isMa) LocalWorkingSlot else UnkeyedDiscovery,
      activePlanEpoch: 1,
      pendingPlanEpoch: -1,
      driftAccumMs: 0,
      airtimeWindowMs: 0,
      channelDwellMs: Map(),
      channelUtilPct: 5,
      powerState: if (isRep) Active else if (isMa) WarmSleep else if (n == "L4") PowerDown else DeepSleep,
      sleepLocks: Map(),
      warmCacheValid: isRep or isMa,
      warmLeaseTtlS: if (isRep or isMa) MAX_WARM_TTL_S else 0,
      rtcValid: isRep or isMa,
      rtcArmed: if (n == "L4") false else true,
      volatileNeighborCacheValid: isRep or isMa,
      rebootEpoch: 1,
      uplinkOkPermille: 750,
      alligatorCooldown: 0,
      activeUpstream: if (isMa) "R2" else "R1",
      leafCursor: 0,
      suppressedSyncCount: 0,
      rxProgressCount: 0,
      deviceId: devIdFor(n),
      authorizedOwners: if (n == "L2") ALL_OWNERS else Set("owner_alice"),
      ownerAclEpoch: 1,
      lastOwnerCmdSeq: 0,
      deviceVerified: true,
      heldPayloadKeys: if (isRep or isFer or isMa) Set() else Set(LocalOnly, CellCluster, GlobalBackhaul)
    }
  }

  action init = all {
    clockS' = 0,
    region' = US_FHSS_400MS,
    nodes' = ALL_NODES.mapBy(n => initialNode(n)),
    canHear' = CAN_HEAR_R1,
    ferryAtCell' = "R1",
    quorumStoppedGenerating' = false,
    globalCommittedEvents' = Set(),
    eventScopes' = Map(),
    mqttBridgedEvents' = Set(),
    // 8 cells * 31 ms (24 B @ ShortFast) / 60 s = 248 ms/min <= 300 ms/min (0.5%)
    totalMeshBeaconMsPerMin' = 248,
    lastAction' = ActInit
  }

  action originateEvent(src: NodeId, evId: int, scope: ScopeTag, isP0: bool): bool = {
    val s = nodes.get(src)
    all {
      not(quorumStoppedGenerating),
      not(s.isRepeater),
      evId >= 1 and evId <= 4,
      not(globalCommittedEvents.contains(evId)),
      nodes' = nodes.set(src, { ...s, knownItems: s.knownItems.union(Set(evId)) }),
      globalCommittedEvents' = globalCommittedEvents.union(Set(evId)),
      eventScopes' = eventScopes.put(evId, scope),
      clockS' = clockS + 1,
      region' = region,
      canHear' = canHear,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActOriginateEvent({ src: src, evId: evId, scope: scope, isP0: isP0 })
    }
  }

  action syncViaNegentropy(src: NodeId, dst: NodeId): bool = {
    val s = nodes.get(src)
    val d = nodes.get(dst)
    val delta = s.knownItems.exclude(d.knownItems)
    all {
      canHear.get((src, dst)),
      delta.size() > 0,
      not(s.isMicroAnchor) and not(d.isMicroAnchor),
      s.isRepeater or s.isFerry or d.isRepeater or d.isFerry,
      s.powerState != DeepSleep and s.powerState != PowerDown,
      d.powerState != DeepSleep and d.powerState != PowerDown,
      nodes' = nodes.set(dst, { ...d, knownItems: d.knownItems.union(delta) }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActSyncViaNegentropy({ src: src, dst: dst })
    }
  }

  action microAnchorPull(src: NodeId, dst: NodeId): bool = {
    val s = nodes.get(src)
    val d = nodes.get(dst)
    val delta = s.knownItems.exclude(d.knownItems)
    all {
      canHear.get((src, dst)),
      delta.size() > 0,
      s.isMicroAnchor != d.isMicroAnchor,
      not(s.isFerry) and not(d.isFerry),
      s.powerState != DeepSleep and s.powerState != PowerDown,
      d.powerState != DeepSleep and d.powerState != PowerDown,
      nodes' = nodes.set(dst, { ...d, knownItems: d.knownItems.union(delta) }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActMicroAnchorPull({ src: src, dst: dst })
    }
  }

  action moveFerry(targetCell: NodeId): bool = {
    val f = nodes.get("F1")
    all {
      REPEATERS.contains(targetCell),
      targetCell != ferryAtCell,
      f.powerState != DeepSleep and f.powerState != PowerDown,
      ferryAtCell' = targetCell,
      canHear' = if (targetCell == "R1") CAN_HEAR_R1 else CAN_HEAR_R2,
      clockS' = clockS + 1,
      nodes' = nodes,
      region' = region,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActMoveFerry({ targetCell: targetCell })
    }
  }

  action transmitQueuedFrame(n: NodeId, prio: Priority, ch: int, toaMs: int, utilPct: int): bool = {
    val st = nodes.get(n)
    val budgetMs = maxWindowBudgetMs(region)
    val newWinMs = st.airtimeWindowMs + toaMs
    val remDcPct = ((budgetMs - newWinMs) * 100) / budgetMs
    val curChDwell = if (st.channelDwellMs.keys().contains(ch)) st.channelDwellMs.get(ch) else 0
    all {
      st.powerState == Active,
      ch >= 0 and ch < US_FHSS_NUM_CHANNELS,
      toaMs > 0 and toaMs <= 187,
      utilPct >= 0 and utilPct <= 100,
      // Storm suppression: P2 MUST be barred when util >= 40% OR remaining DC < 30%
      (prio == P2_TelemetryOrBackfill) implies (
        utilPct < P2_UTIL_SUPPRESS_PCT and remDcPct >= DC_RESERVE_PCT
      ),
      // Per-channel 400 ms US915 FHSS dwell cap
      (region == US_FHSS_400MS) implies (curChDwell + toaMs <= MAX_US_FHSS_DWELL_MS),
      newWinMs <= budgetMs,
      nodes' = nodes.set(n, {
        ...st,
        channelUtilPct: utilPct,
        airtimeWindowMs: newWinMs,
        channelDwellMs: st.channelDwellMs.put(ch, curChDwell + toaMs),
        lastTx: {
          valid: true,
          prio: prio,
          utilAtTxPct: utilPct,
          remDcAtTxPct: remDcPct
        }
      }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActTransmitQueuedFrame({ node: n, prio: prio, ch: ch, toaMs: toaMs, utilPct: utilPct })
    }
  }

  action advanceCrystalDrift(n: NodeId, elapsedS: int, ppm: int): bool = {
    val st = nodes.get(n)
    val addedDriftMs = (2 * ppm * elapsedS) / 1000 + 2
    val newDrift = st.driftAccumMs + addedDriftMs
    val nextTtl = if (st.warmCacheValid and st.warmLeaseTtlS > elapsedS) st.warmLeaseTtlS - elapsedS else 0
    val nextWarm = st.rtcValid and st.warmCacheValid and nextTtl > 0
    val nextPhase =
      if (not(nextWarm) or (st.phase == LocalWorkingSlot and newDrift > 62)) {
        if (st.phase == LocalWorkingSlot) SyncLostFallback else st.phase
      } else {
        st.phase
      }
    val base = {
      ...st,
      phase: nextPhase,
      driftAccumMs: newDrift,
      warmCacheValid: nextWarm,
      warmLeaseTtlS: if (nextWarm) nextTtl else 0
    }
    val nextPwr = settleLowPower(base)
    val nextVol = if (nextPwr == DeepSleep or nextPwr == PowerDown) false else st.volatileNeighborCacheValid
    all {
      not(st.isRepeater),
      elapsedS >= 10 and elapsedS <= 600,
      ppm >= 20 and ppm <= 50,
      nodes' = nodes.set(n, {
        ...base,
        powerState: nextPwr,
        volatileNeighborCacheValid: nextVol
      }),
      clockS' = clockS + elapsedS,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActAdvanceCrystalDrift({ node: n, elapsedS: elapsedS, ppm: ppm })
    }
  }

  action recoverOnDiscovery(n: NodeId): bool = {
    val st = nodes.get(n)
    val repEpoch = nodes.get("R1").activePlanEpoch
    val updated = {
      ...st,
      phase: LocalWorkingSlot,
      driftAccumMs: 0,
      activePlanEpoch: repEpoch,
      rtcValid: true,
      rtcArmed: true,
      warmCacheValid: true,
      warmLeaseTtlS: MAX_WARM_TTL_S,
      volatileNeighborCacheValid: true,
      uplinkOkPermille: 750,
      alligatorCooldown: 0
    }
    all {
      not(st.isRepeater),
      st.phase == SyncLostFallback or st.phase == UnkeyedDiscovery,
      nodes' = nodes.set(n, { ...updated, powerState: settleLowPower(updated) }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActRecoverOnDiscovery({ node: n })
    }
  }

  action prepareConfigEpoch: bool = {
    val curEpoch = nodes.get("R1").activePlanEpoch
    all {
      REPEATERS.forall(r => nodes.get(r).pendingPlanEpoch == -1),
      curEpoch < 3,
      REPEATERS.forall(r => nodes.get(r).activePlanEpoch == curEpoch),
      LEAVES.forall(l => nodes.get(l).phase == LocalWorkingSlot implies nodes.get(l).activePlanEpoch == curEpoch),
      nodes' = nodes
        .set("R1", { ...nodes.get("R1"), pendingPlanEpoch: curEpoch + 1 })
        .set("R2", { ...nodes.get("R2"), pendingPlanEpoch: curEpoch + 1 }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActPrepareConfigEpoch
    }
  }

  action commitConfigEpoch: bool = {
    val nextEpoch = nodes.get("R1").pendingPlanEpoch
    all {
      nextEpoch > nodes.get("R1").activePlanEpoch,
      REPEATERS.forall(r => nodes.get(r).pendingPlanEpoch == nextEpoch),
      nodes' = nodes
        .set("R1", { ...nodes.get("R1"), activePlanEpoch: nextEpoch, pendingPlanEpoch: -1 })
        .set("R2", { ...nodes.get("R2"), activePlanEpoch: nextEpoch, pendingPlanEpoch: -1 }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActCommitConfigEpoch
    }
  }

  action rollbackConfigEpoch: bool = {
    val curEpoch = nodes.get("R1").activePlanEpoch
    all {
      REPEATERS.forall(r => nodes.get(r).pendingPlanEpoch > curEpoch),
      nodes' = ALL_NODES.mapBy(n =>
        if (REPEATERS.contains(n)) {
          { ...nodes.get(n), pendingPlanEpoch: -1 }
        } else if (nodes.get(n).activePlanEpoch > curEpoch) {
          { ...nodes.get(n), activePlanEpoch: curEpoch }
        } else {
          nodes.get(n)
        }
      ),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActRollbackConfigEpoch
    }
  }

  action acquireSleepLock(n: NodeId, lockKind: SleepLockKind, ttlMs: int): bool = {
    val st = nodes.get(n)
    val nextLocks = st.sleepLocks.put(lockKind, ttlMs)
    val updated = {
      ...st,
      sleepLocks: nextLocks,
      powerState: locksMinPower(nextLocks),
      volatileNeighborCacheValid: true
    }
    all {
      not(st.isRepeater),
      ttlMs > 0 and ttlMs <= 15000,
      nodes' = nodes.set(n, updated),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActAcquireSleepLock({ node: n, lockKind: lockKind, ttlMs: ttlMs })
    }
  }

  action releaseSleepLock(n: NodeId, lockKind: SleepLockKind): bool = {
    val st = nodes.get(n)
    val remainingKeys = st.sleepLocks.keys().exclude(Set(lockKind))
    val nextLocks = remainingKeys.mapBy(k => st.sleepLocks.get(k))
    val base = { ...st, sleepLocks: nextLocks }
    val nextPwr = settleLowPower(base)
    val nextVol = if (nextPwr == DeepSleep or nextPwr == PowerDown) false else st.volatileNeighborCacheValid
    all {
      not(st.isRepeater),
      st.sleepLocks.keys().contains(lockKind),
      nodes' = nodes.set(n, { ...base, powerState: nextPwr, volatileNeighborCacheValid: nextVol }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActReleaseSleepLock({ node: n, lockKind: lockKind })
    }
  }

  action advanceSleepTimers(deltaMs: int): bool = {
    all {
      deltaMs > 0 and deltaMs <= 5000,
      LEAVES.union(FERRIES).union(MICRO_ANCHORS).exists(n => nodes.get(n).sleepLocks.keys().size() > 0),
      nodes' = ALL_NODES.mapBy(n =>
        val st = nodes.get(n)
        if (st.isRepeater or st.sleepLocks.keys().size() == 0) {
          st
        } else {
          val liveKeys = st.sleepLocks.keys().filter(k => st.sleepLocks.get(k) > deltaMs)
          val nextLocks = liveKeys.mapBy(k => st.sleepLocks.get(k) - deltaMs)
          val base = { ...st, sleepLocks: nextLocks }
          val nextPwr = settleLowPower(base)
          val nextVol = if (nextPwr == DeepSleep or nextPwr == PowerDown) false else st.volatileNeighborCacheValid
          { ...base, powerState: nextPwr, volatileNeighborCacheValid: nextVol }
        }
      ),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActAdvanceSleepTimers({ deltaMs: deltaMs })
    }
  }

  action enterDeepSleep(n: NodeId): bool = {
    val st = nodes.get(n)
    all {
      not(st.isRepeater),
      st.sleepLocks.keys().size() == 0,
      st.powerState != DeepSleep and st.powerState != PowerDown,
      nodes' = nodes.set(n, {
        ...st,
        powerState: DeepSleep,
        volatileNeighborCacheValid: false
      }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActEnterDeepSleep({ node: n })
    }
  }

  action wakeFromDeepSleep(n: NodeId, rtcOk: bool, elapsedS: int): bool = {
    val st = nodes.get(n)
    val nextTtl = if (rtcOk and st.warmCacheValid and st.warmLeaseTtlS > elapsedS) st.warmLeaseTtlS - elapsedS else 0
    val nextWarm = rtcOk and st.warmCacheValid and nextTtl > 0
    val addedDrift = (2 * 50 * elapsedS) / 1000 + 2
    val nextDrift = st.driftAccumMs + addedDrift
    val driftExceeded = nextDrift > 62
    val nextPhase =
      if (not(rtcOk) or not(nextWarm) or driftExceeded) UnkeyedDiscovery
      else st.phase
    val wakeLock = if (nextPhase == LocalWorkingSlot) RadioRxWindow else DiscoveryDwell
    val nextLocks = st.sleepLocks.put(wakeLock, 1000)
    all {
      not(st.isRepeater),
      st.powerState == DeepSleep,
      elapsedS >= 10 and elapsedS <= 4000,
      nodes' = nodes.set(n, {
        ...st,
        rtcValid: rtcOk,
        rtcArmed: rtcOk,
        warmCacheValid: nextWarm,
        warmLeaseTtlS: if (nextWarm) nextTtl else 0,
        driftAccumMs: nextDrift,
        phase: nextPhase,
        sleepLocks: nextLocks,
        powerState: locksMinPower(nextLocks),
        volatileNeighborCacheValid: false,
        rebootEpoch: st.rebootEpoch + 1
      }),
      clockS' = clockS + elapsedS,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActWakeFromDeepSleep({ node: n, rtcValid: rtcOk, elapsedS: elapsedS })
    }
  }

  action expireWarmState(n: NodeId, elapsedS: int): bool = {
    val st = nodes.get(n)
    val nextTtl = if (st.warmLeaseTtlS > elapsedS) st.warmLeaseTtlS - elapsedS else 0
    val nextWarm = st.rtcValid and nextTtl > 0
    val nextPhase = if (not(nextWarm) and st.phase == LocalWorkingSlot) UnkeyedDiscovery else st.phase
    val base = {
      ...st,
      warmCacheValid: nextWarm,
      warmLeaseTtlS: if (nextWarm) nextTtl else 0,
      phase: nextPhase
    }
    val nextPwr = settleLowPower(base)
    val nextVol = if (nextPwr == DeepSleep or nextPwr == PowerDown) false else st.volatileNeighborCacheValid
    all {
      not(st.isRepeater),
      st.warmCacheValid,
      elapsedS >= 60 and elapsedS <= 3600,
      nodes' = nodes.set(n, { ...base, powerState: nextPwr, volatileNeighborCacheValid: nextVol }),
      clockS' = clockS + elapsedS,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActExpireWarmState({ node: n, elapsedS: elapsedS })
    }
  }

  action execOwnerControl(n: NodeId, owner: str, cmdSeq: int, validSig: bool): bool = {
    val st = nodes.get(n)
    val authorized =
      validSig and
      st.deviceVerified and
      st.authorizedOwners.contains(owner) and
      not(ALL_DEVICE_IDS.contains(owner)) and
      cmdSeq > st.lastOwnerCmdSeq
    val nextSt =
      if (authorized) {
        { ...st, lastOwnerCmdSeq: cmdSeq }
      } else {
        st
      }
    all {
      cmdSeq >= 1 and cmdSeq <= 5,
      nodes' = nodes.set(n, nextSt),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActExecOwnerControl({ node: n, owner: owner, cmdSeq: cmdSeq, validSig: validSig })
    }
  }

  action bridgeToMqtt(gw: NodeId, evId: int): bool = {
    all {
      REPEATERS.contains(gw),
      nodes.get(gw).knownItems.contains(evId),
      eventScopes.keys().contains(evId),
      eventScopes.get(evId) == GlobalBackhaul,
      not(mqttBridgedEvents.contains(evId)),
      mqttBridgedEvents' = mqttBridgedEvents.union(Set(evId)),
      clockS' = clockS + 1,
      nodes' = nodes,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActBridgeToMqtt({ gw: gw, evId: evId })
    }
  }

  action stopGenerating: bool = all {
    not(quorumStoppedGenerating),
    quorumStoppedGenerating' = true,
    clockS' = clockS + 1,
    nodes' = nodes,
    canHear' = canHear,
    region' = region,
    ferryAtCell' = ferryAtCell,
    globalCommittedEvents' = globalCommittedEvents,
    eventScopes' = eventScopes,
    mqttBridgedEvents' = mqttBridgedEvents,
    totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
    lastAction' = ActStopGenerating
  }

  action overhearBundleSuppress(leaf: NodeId, anchor: NodeId, overheardSeq: int): bool = {
    val st = nodes.get(leaf)
    val delta = nodes.get(anchor).knownItems.exclude(st.knownItems)
    all {
      LEAVES.contains(leaf),
      REPEATERS.contains(anchor),
      canHear.get((anchor, leaf)),
      st.phase == LocalWorkingSlot,
      st.powerState != DeepSleep and st.powerState != PowerDown,
      overheardSeq >= 1 and overheardSeq <= 4,
      overheardSeq > st.leafCursor,
      nodes' = nodes.set(leaf, {
        ...st,
        leafCursor: overheardSeq,
        suppressedSyncCount: st.suppressedSyncCount + 1,
        knownItems: st.knownItems.union(delta)
      }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActOverhearBundleSuppress({ leaf: leaf, anchor: anchor, overheardSeq: overheardSeq })
    }
  }

  action alligatorTimeoutFailover(n: NodeId, failedAnchor: NodeId, backupAnchor: NodeId): bool = {
    val st = nodes.get(n)
    val nextEwma = if (st.uplinkOkPermille / 2 < 50) 50 else st.uplinkOkPermille / 2
    val tripped = nextEwma < 350
    val nextCooldown = if (tripped) clockS + 30 else st.alligatorCooldown
    val nextUp = if (tripped) backupAnchor else st.activeUpstream
    all {
      LEAVES.contains(n),
      REPEATERS.contains(failedAnchor),
      REPEATERS.contains(backupAnchor),
      failedAnchor != backupAnchor,
      st.activeUpstream == failedAnchor,
      canHear.get((backupAnchor, n)),
      st.powerState != DeepSleep and st.powerState != PowerDown,
      nodes' = nodes.set(n, {
        ...st,
        uplinkOkPermille: nextEwma,
        alligatorCooldown: nextCooldown,
        activeUpstream: nextUp
      }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActAlligatorTimeoutFailover({ node: n, failedAnchor: failedAnchor, backupAnchor: backupAnchor })
    }
  }

  action oneWayRxProgress(leaf: NodeId, anchor: NodeId, bcastSeq: int): bool = {
    val st = nodes.get(leaf)
    val delta = nodes.get(anchor).knownItems.exclude(st.knownItems)
    all {
      LEAVES.contains(leaf),
      REPEATERS.contains(anchor),
      canHear.get((anchor, leaf)),
      st.powerState != DeepSleep and st.powerState != PowerDown,
      bcastSeq >= 1 and bcastSeq <= 4,
      bcastSeq > st.leafCursor,
      nodes' = nodes.set(leaf, {
        ...st,
        leafCursor: bcastSeq,
        rxProgressCount: st.rxProgressCount + 1,
        knownItems: st.knownItems.union(delta)
      }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActOneWayRxProgress({ leaf: leaf, anchor: anchor, bcastSeq: bcastSeq })
    }
  }

  action wakeFromPowerDown(n: NodeId): bool = {
    val st = nodes.get(n)
    val nextLocks = st.sleepLocks.put(DiscoveryDwell, 1000)
    all {
      not(st.isRepeater),
      st.powerState == PowerDown,
      nodes' = nodes.set(n, {
        ...st,
        powerState: locksMinPower(nextLocks),
        sleepLocks: nextLocks,
        warmCacheValid: false,
        warmLeaseTtlS: 0,
        rtcValid: false,
        rtcArmed: false,
        driftAccumMs: 0,
        phase: UnkeyedDiscovery,
        volatileNeighborCacheValid: false,
        rebootEpoch: st.rebootEpoch + 1
      }),
      clockS' = clockS + 1,
      canHear' = canHear,
      region' = region,
      ferryAtCell' = ferryAtCell,
      quorumStoppedGenerating' = quorumStoppedGenerating,
      globalCommittedEvents' = globalCommittedEvents,
      eventScopes' = eventScopes,
      mqttBridgedEvents' = mqttBridgedEvents,
      totalMeshBeaconMsPerMin' = totalMeshBeaconMsPerMin,
      lastAction' = ActPowerDownColdBoot({ node: n })
    }
  }

  action step = any {
    all {
      nondet src = oneOf(LEAVES.union(FERRIES))
      nondet evId = oneOf(1.to(4))
      nondet sc = oneOf(Set(LocalOnly, CellCluster, GlobalBackhaul))
      nondet isP0 = oneOf(Set(true, false))
      originateEvent(src, evId, sc, isP0),
    },
    all {
      nondet src = oneOf(REPEATERS.union(FERRIES).union(Set("L1", "L2", "L3")))
      nondet dst = oneOf(REPEATERS.union(FERRIES).union(Set("L1", "L2", "L3")))
      syncViaNegentropy(src, dst),
    },
    all {
      nondet src = oneOf(Set("M1", "R2", "L4"))
      nondet dst = oneOf(Set("M1", "R2", "L4"))
      microAnchorPull(src, dst),
    },
    all {
      nondet cell = oneOf(REPEATERS)
      moveFerry(cell),
    },
    all {
      nondet n = oneOf(ALL_NODES)
      nondet prio = oneOf(Set(P0_SOS, P1_DeltaOrCoT, P2_TelemetryOrBackfill))
      nondet ch = oneOf(0.to(2))
      nondet toaMs = oneOf(Set(31, 187))
      nondet utilPct = oneOf(Set(10, 45))
      transmitQueuedFrame(n, prio, ch, toaMs, utilPct),
    },
    all {
      nondet n = oneOf(LEAVES.union(FERRIES).union(MICRO_ANCHORS))
      nondet elapsedS = oneOf(Set(60, 600))
      advanceCrystalDrift(n, elapsedS, 50),
    },
    all {
      nondet n = oneOf(LEAVES.union(FERRIES).union(MICRO_ANCHORS))
      recoverOnDiscovery(n),
    },
    prepareConfigEpoch,
    commitConfigEpoch,
    rollbackConfigEpoch,
    all {
      nondet n = oneOf(LEAVES.union(FERRIES).union(MICRO_ANCHORS))
      nondet lk = oneOf(Set(RadioTxActive, RadioRxWindow, DiscoveryDwell, CryptoHandshake, SramSessionRetention, CadWorArmed, PeripheralDisplayOrBle))
      nondet ttlMs = oneOf(Set(1000, 5000))
      acquireSleepLock(n, lk, ttlMs),
    },
    all {
      nondet n = oneOf(LEAVES.union(FERRIES).union(MICRO_ANCHORS))
      nondet lk = oneOf(Set(RadioTxActive, RadioRxWindow, DiscoveryDwell, CryptoHandshake, SramSessionRetention, CadWorArmed, PeripheralDisplayOrBle))
      releaseSleepLock(n, lk),
    },
    all {
      nondet deltaMs = oneOf(Set(1000, 5000))
      advanceSleepTimers(deltaMs),
    },
    all {
      nondet n = oneOf(LEAVES.union(FERRIES).union(MICRO_ANCHORS))
      enterDeepSleep(n),
    },
    all {
      nondet n = oneOf(LEAVES.union(FERRIES).union(MICRO_ANCHORS))
      nondet rtcOk = oneOf(Set(true, false))
      nondet elapsedS = oneOf(Set(60, 3700))
      wakeFromDeepSleep(n, rtcOk, elapsedS),
    },
    all {
      nondet n = oneOf(LEAVES.union(FERRIES).union(MICRO_ANCHORS))
      nondet elapsedS = oneOf(Set(600, 3600))
      expireWarmState(n, elapsedS),
    },
    all {
      nondet n = oneOf(LEAVES)
      nondet owner = oneOf(ALL_CANDIDATE_OWNERS)
      nondet cmdSeq = oneOf(Set(1, 2))
      nondet validSig = oneOf(Set(true, false))
      execOwnerControl(n, owner, cmdSeq, validSig),
    },
    all {
      nondet gw = oneOf(REPEATERS)
      nondet evId = oneOf(1.to(4))
      bridgeToMqtt(gw, evId),
    },
    stopGenerating,
    all {
      nondet leaf = oneOf(LEAVES)
      nondet anchor = oneOf(REPEATERS)
      nondet overheardSeq = oneOf(1.to(4))
      overhearBundleSuppress(leaf, anchor, overheardSeq),
    },
    all {
      nondet n = oneOf(LEAVES)
      nondet failedAnchor = oneOf(REPEATERS)
      nondet backupAnchor = oneOf(REPEATERS)
      alligatorTimeoutFailover(n, failedAnchor, backupAnchor),
    },
    all {
      nondet leaf = oneOf(LEAVES)
      nondet anchor = oneOf(REPEATERS)
      nondet bcastSeq = oneOf(1.to(4))
      oneWayRxProgress(leaf, anchor, bcastSeq),
    },
    all {
      nondet n = oneOf(LEAVES.union(FERRIES).union(MICRO_ANCHORS))
      wakeFromPowerDown(n),
    },
  }

  // =========================
  // SAFETY INVARIANTS (all `val inv_*` included in `inv_all`)
  // =========================
  val inv_no_broadcast_storm =
    ALL_NODES.forall(n =>
      (nodes.get(n).lastTx.valid and nodes.get(n).lastTx.prio == P2_TelemetryOrBackfill) implies (
        nodes.get(n).lastTx.utilAtTxPct < P2_UTIL_SUPPRESS_PCT and
        nodes.get(n).lastTx.remDcAtTxPct >= DC_RESERVE_PCT
      )
    )

  val inv_beacon_airtime_under_half_pct =
    totalMeshBeaconMsPerMin <= (60000 * MAX_BEACON_AIRTIME_PERMILLE) / 1000

  val inv_two_phase_config_no_stranding =
    REPEATERS.forall(r =>
      LEAVES.forall(l =>
        (nodes.get(l).phase == LocalWorkingSlot) implies
          (nodes.get(l).activePlanEpoch == nodes.get(r).activePlanEpoch or
           nodes.get(l).activePlanEpoch == nodes.get(r).pendingPlanEpoch or
           nodes.get(r).activePlanEpoch - nodes.get(l).activePlanEpoch <= 1)
      )
    )

  val inv_regulatory_airtime_safe =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      st.airtimeWindowMs <= maxWindowBudgetMs(region) and
      ((region == US_FHSS_400MS) implies
        st.channelDwellMs.keys().forall(ch =>
          ch >= 0 and ch < US_FHSS_NUM_CHANNELS and st.channelDwellMs.get(ch) <= MAX_US_FHSS_DWELL_MS
        ))
    )

  val inv_sleep_lock_min_needed_now =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      val lockMin = locksMinPower(st.sleepLocks)
      powerRank(st.powerState) >= powerRank(lockMin) and
      (st.sleepLocks.keys().size() > 0 implies st.powerState == lockMin) and
      ((not(st.isRepeater) and st.sleepLocks.keys().size() == 0) implies st.powerState != Active)
    )

  val inv_deep_sleep_amnesia_safe =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      ((st.powerState == DeepSleep or st.powerState == PowerDown) implies not(st.volatileNeighborCacheValid)) and
      (not(st.rtcValid) implies (
        not(st.warmCacheValid) and
        st.warmLeaseTtlS == 0 and
        st.phase != LocalWorkingSlot
      ))
    )

  val inv_warm_ttl_bounded =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      st.warmLeaseTtlS >= 0 and
      st.warmLeaseTtlS <= MAX_WARM_TTL_S and
      (st.warmCacheValid implies (st.warmLeaseTtlS > 0 and st.rtcValid)) and
      (not(st.warmCacheValid) implies st.warmLeaseTtlS == 0)
    )

  val inv_owner_device_identity_integrity =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      not(ALL_OWNERS.contains(st.deviceId)) and
      st.authorizedOwners.intersect(ALL_DEVICE_IDS).size() == 0 and
      st.ownerAclEpoch >= 1 and
      st.lastOwnerCmdSeq >= 0 and
      ((st.isRepeater or st.isFerry or st.isMicroAnchor) implies st.heldPayloadKeys.size() == 0)
    )

  val inv_ferry_and_scope_isolation =
    mqttBridgedEvents.forall(evId =>
      eventScopes.keys().contains(evId) and eventScopes.get(evId) == GlobalBackhaul
    ) and
    ALL_NODES.forall(n =>
      nodes.get(n).isFerry implies nodes.get(n).heldPayloadKeys.size() == 0
    )

  val inv_micro_anchor_one_hop_and_no_beacon =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      st.isMicroAnchor implies (
        not(st.emitsBeacons) and
        not(st.isRepeater) and
        st.heldPayloadKeys.size() == 0 and
        ALL_NODES.forall(other =>
          nodes.get(other).isMicroAnchor implies not(canHear.get((n, other)))
        )
      )
    ) and
    totalMeshBeaconMsPerMin == 248 and
    (match lastAction {
      | ActMicroAnchorPull(a) =>
          nodes.get(a.src).isMicroAnchor != nodes.get(a.dst).isMicroAnchor
      | _ => true
    })

  val inv_sibling_overhearing_suppression =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      st.leafCursor >= 0 and
      st.suppressedSyncCount >= 0 and
      (st.suppressedSyncCount > 0 implies st.leafCursor > 0)
    ) and
    (match lastAction {
      | ActOverhearBundleSuppress(a) =>
          LEAVES.contains(a.leaf) and
          nodes.get(a.leaf).leafCursor >= a.overheardSeq and
          nodes.get(a.leaf).suppressedSyncCount >= 1
      | _ => true
    })

  val inv_alligator_failover_safe =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      st.uplinkOkPermille >= 50 and
      st.uplinkOkPermille <= 1000 and
      st.alligatorCooldown >= 0 and
      ((st.alligatorCooldown > clockS) implies (st.uplinkOkPermille < 350))
    ) and
    (match lastAction {
      | ActAlligatorTimeoutFailover(a) =>
          nodes.get(a.node).uplinkOkPermille < 750 and
          ((nodes.get(a.node).uplinkOkPermille < 350) implies (
            nodes.get(a.node).alligatorCooldown > clockS and
            nodes.get(a.node).activeUpstream == a.backupAnchor and
            a.backupAnchor != a.failedAnchor
          ))
      | _ => true
    })

  val inv_one_way_rx_progress_safe =
    ALL_NODES.forall(n =>
      val st = nodes.get(n)
      st.rxProgressCount >= 0 and
      (st.rxProgressCount > 0 implies st.leafCursor > 0)
    ) and
    (match lastAction {
      | ActOneWayRxProgress(a) =>
          LEAVES.contains(a.leaf) and
          REPEATERS.contains(a.anchor) and
          canHear.get((a.anchor, a.leaf)) and
          nodes.get(a.leaf).leafCursor >= a.bcastSeq
      | _ => true
    })

  val inv_powerdown_cold_boot_amnesia =
    ALL_NODES.forall(n =>
      nodes.get(n).rebootEpoch >= 1
    ) and
    (match lastAction {
      | ActPowerDownColdBoot(a) =>
          val st = nodes.get(a.node)
          st.powerState == Active and
          st.sleepLocks.keys().contains(DiscoveryDwell) and
          not(st.warmCacheValid) and
          st.warmLeaseTtlS == 0 and
          not(st.rtcValid) and
          st.driftAccumMs == 0 and
          st.phase == UnkeyedDiscovery and
          not(st.volatileNeighborCacheValid) and
          st.rebootEpoch >= 2
      | _ => true
    })

  val inv_all = and(
    inv_no_broadcast_storm,
    inv_beacon_airtime_under_half_pct,
    inv_two_phase_config_no_stranding,
    inv_regulatory_airtime_safe,
    inv_sleep_lock_min_needed_now,
    inv_deep_sleep_amnesia_safe,
    inv_warm_ttl_bounded,
    inv_owner_device_identity_integrity,
    inv_ferry_and_scope_isolation,
    inv_micro_anchor_one_hop_and_no_beacon,
    inv_sibling_overhearing_suppression,
    inv_alligator_failover_safe,
    inv_one_way_rx_progress_safe,
    inv_powerdown_cold_boot_amnesia
  )

  // =========================
  // TEMPORAL LIVENESS PROPERTIES (`prop_*` prefix, distinct from `inv_*`)
  // =========================
  temporal prop_eventual_convergence =
    always(quorumStoppedGenerating implies eventually(
      ALL_NODES.forall(n => nodes.get(n).knownItems == globalCommittedEvents)
    ))

  temporal prop_rendezvous_no_deadlock =
    ALL_NODES.forall(n =>
      always(nodes.get(n).phase == SyncLostFallback implies
        eventually(nodes.get(n).phase == LocalWorkingSlot))
    )
}
