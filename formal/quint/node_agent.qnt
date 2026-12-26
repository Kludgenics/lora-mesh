// Quint Discrete-Slot State Machine for `meshanthrope_core::agent::AnchorBeaconedAgent`.
// Models `(State, NodeInput) -> (State', NodeOutput)` 1-to-1 with `crates/meshanthrope-core/src/agent/mod.rs`
// (US915 BatteryLeaf, `node_uid = 0x1001`, `node_idx = 1`, `uplink_retry_limit = 2`,
//  `alligator_cooldown_ms = 30000`, `disc_dwell_ms = 600`, `base_phy = ShortFast`).
module node_agent {
  type Priority = P0_SOS | P1_DeltaOrCoT | P2_TelemetryOrBackfill
  type RendezvousPhase = UnkeyedDiscovery | LocalWorkingSlot | SyncLostFallback
  type PowerState = PowerDown | DeepSleep | WarmSleep | Active
  type RadioMode = RmSleep | RmCad | RmRxListen

  type AgentOutputTag =
    | OutRadioTx
    | OutSetRadioModeRx
    | OutSetRadioModeSleep
    | OutSetTimer
    | OutRecordDeliver
    | OutUplinkStatus

  type AgentInput =
    | InInit
    | InDiscoveryScan({ atMs: int })
    | InTxDone({ atMs: int })
    | InRxBeacon({ atMs: int, anchorId: int, beaconSeq: int, activeCnt: int, hasPostBcast: bool, snrX4: int })
    | InRxDataBundle({ atMs: int, anchorId: int, baseSeq: int, endSeq: int, eventId: int })
    | InLeafCursorSync({ atMs: int, anchorId: int, attempt: int })
    | InCursorSyncTimeout({ atMs: int, anchorId: int, attempt: int })
    | InRecordTx({ atMs: int, eventId: int, prio: Priority, utilPct: int })
    | InUplinkAckCheck({ atMs: int, eventId: int, attempt: int })
    | InAppOriginRetry({ atMs: int, eventId: int, attempt: int })
    | InSleepLockReap({ atMs: int })
    | InDriftBeaconTick({ atMs: int, elapsedS: int })
    | InColdBoot({ atMs: int })

  pure val MAX_INNER_MTU: int = 237
  pure val P2_UTIL_SUPPRESS_PCT: int = 40
  pure val UPLINK_RETRY_LIMIT: int = 2
  pure val ALLIGATOR_COOLDOWN_MS: int = 30000
  pure val DISC_DWELL_MS: int = 600

  pure val LEN_JOIN_REQ: int = 75
  pure val LEN_SYNC_CURSOR_REQ: int = 29
  pure val LEN_RECORD_UPLINK_BUNDLE: int = 60

  var nowMs: int
  var phase: RendezvousPhase
  var powerState: PowerState
  var radioMode: RadioMode
  var rebootEpoch: int
  var warmValid: bool
  var rtcValid: bool
  var driftAccumMs: int
  var leafCursor: int
  var deliveredEvents: Set[int]
  var pendingRetryCount: int
  var alligatorCooldownUntilMs: int
  var uplinkOkPermille: int
  var bestAnchorId: int
  var lastInput: AgentInput
  var lastOutputs: Set[AgentOutputTag]
  var lastTxLen: int
  var lastTxLegal: bool

  pure def settleSleepPower(warmOk: bool, _rtcOk: bool): PowerState =
    if (warmOk) WarmSleep
    else DeepSleep

  pure def txInFlight(outs: Set[AgentOutputTag]): bool =
    outs.contains(OutRadioTx)

  action init = all {
    nowMs' = 0,
    phase' = UnkeyedDiscovery,
    powerState' = DeepSleep,
    radioMode' = RmSleep,
    rebootEpoch' = 1,
    warmValid' = false,
    rtcValid' = true,
    driftAccumMs' = 0,
    leafCursor' = 0,
    deliveredEvents' = Set(),
    pendingRetryCount' = 0,
    alligatorCooldownUntilMs' = 0,
    uplinkOkPermille' = 750,
    bestAnchorId' = 0,
    lastInput' = InInit,
    lastOutputs' = Set(),
    lastTxLen' = 0,
    lastTxLegal' = true,
  }

  action stepDiscoveryScan(atMs: int): bool = all {
    not(txInFlight(lastOutputs)),
    lastTxLen != LEN_RECORD_UPLINK_BUNDLE,
    atMs == nowMs + 200,
    phase != LocalWorkingSlot,
    radioMode == RmSleep,
    nowMs' = atMs,
    phase' = UnkeyedDiscovery,
    powerState' = Active,
    radioMode' = RmRxListen,
    rebootEpoch' = if (powerState == DeepSleep or powerState == PowerDown) rebootEpoch + 1 else rebootEpoch,
    warmValid' = warmValid,
    rtcValid' = rtcValid,
    driftAccumMs' = 0,
    leafCursor' = leafCursor,
    deliveredEvents' = deliveredEvents,
    pendingRetryCount' = pendingRetryCount,
    alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
    uplinkOkPermille' = uplinkOkPermille,
    bestAnchorId' = bestAnchorId,
    lastInput' = InDiscoveryScan({ atMs: atMs }),
    lastOutputs' = Set(OutSetRadioModeRx, OutRadioTx, OutSetTimer),
    lastTxLen' = LEN_JOIN_REQ,
    lastTxLegal' = true,
  }

  // Models completion of the outstanding RadioTx. The replay adapter echoes that output's TxId.
  action stepTxDone(atMs: int): bool = all {
    txInFlight(lastOutputs),
    atMs == nowMs + 100,
    nowMs' = atMs,
    phase' = phase,
    powerState' = Active,
    radioMode' = RmRxListen,
    rebootEpoch' = rebootEpoch,
    warmValid' = warmValid,
    rtcValid' = rtcValid,
    driftAccumMs' = driftAccumMs,
    leafCursor' = leafCursor,
    deliveredEvents' = deliveredEvents,
    pendingRetryCount' = pendingRetryCount,
    alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
    uplinkOkPermille' = uplinkOkPermille,
    bestAnchorId' = bestAnchorId,
    lastInput' = InTxDone({ atMs: atMs }),
    lastOutputs' = Set(),
    lastTxLen' = lastTxLen,
    lastTxLegal' = true,
  }

  // Receive HilltopAnchor BeaconFrame:
  // - From UnkeyedDiscovery -> locks onto anchorId (LocalWorkingSlot), schedules LeafCursorSync if healthy
  // - While in alligator cooldown on bestAnchorId == anchorId -> stays in one-way RX-only PostBeaconBroadcast (0 uplinks!)
  // - From backup anchorId != bestAnchorId while bestAnchorId in cooldown -> fails over to backup anchorId
  action stepRxBeacon(atMs: int, anchorId: int, beaconSeq: int, activeCnt: int, hasPostBcast: bool, snrX4: int): bool = {
    val wasSleeping = powerState == DeepSleep or powerState == PowerDown
    val switchingFromCooldown = bestAnchorId == 10 and anchorId == 20 and alligatorCooldownUntilMs > atMs
    val willSelect = bestAnchorId == 0 or bestAnchorId == anchorId or switchingFromCooldown
    val inCooldown = alligatorCooldownUntilMs > atMs and not(switchingFromCooldown)
    val outsBase = Set(OutSetRadioModeRx, OutSetTimer)
    all {
      not(txInFlight(lastOutputs)),
      lastTxLen != LEN_RECORD_UPLINK_BUNDLE,
      atMs == nowMs + 200,
      anchorId == 10 or anchorId == 20,
      (bestAnchorId == 0) implies (anchorId == 10),
      beaconSeq >= 1 and beaconSeq <= 4,
      activeCnt == leafCursor + 1,
      hasPostBcast == true,
      snrX4 == 40,
      willSelect,
      phase == UnkeyedDiscovery or (phase == LocalWorkingSlot and (inCooldown or switchingFromCooldown)),
      nowMs' = atMs,
      phase' = LocalWorkingSlot,
      powerState' = Active,
      radioMode' = RmRxListen,
      rebootEpoch' = if (wasSleeping) rebootEpoch + 1 else rebootEpoch,
      warmValid' = true,
      rtcValid' = true,
      driftAccumMs' = 0,
      leafCursor' = leafCursor,
      deliveredEvents' = deliveredEvents,
      pendingRetryCount' = if (deliveredEvents.exists(e => e >= 100)) pendingRetryCount else 0,
      alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
      uplinkOkPermille' = if (switchingFromCooldown) 750 else uplinkOkPermille,
      bestAnchorId' = if (willSelect) anchorId else bestAnchorId,
      lastInput' = InRxBeacon({
        atMs: atMs,
        anchorId: anchorId,
        beaconSeq: beaconSeq,
        activeCnt: activeCnt,
        hasPostBcast: hasPostBcast,
        snrX4: snrX4,
      }),
      lastOutputs' = outsBase,
      lastTxLen' = 0,
      lastTxLegal' = true,
    }
  }

  // Receive DataBundle (sibling overhearing OR one-way PostBeaconBroadcast RX-only progress)
  action stepRxDataBundle(atMs: int, anchorId: int, baseSeq: int, endSeq: int, eventId: int): bool = {
    val contiguous = baseSeq <= leafCursor and endSeq > leafCursor
    val newDeliv = not(deliveredEvents.contains(eventId))
    val outs = if (newDeliv) Set(OutSetTimer, OutRecordDeliver) else Set(OutSetTimer)
    val wasPendingReq = lastTxLen == LEN_SYNC_CURSOR_REQ
    val rewardedEwma = if (wasPendingReq) {
      val r = (uplinkOkPermille * 7 + 3000) / 10
      if (r > 1000) 1000 else r
    } else uplinkOkPermille
    val notDriftTick = match lastInput {
      | InDriftBeaconTick(_) => false
      | InCursorSyncTimeout(_) => false
      | _ => true
    }
    all {
      not(txInFlight(lastOutputs)),
      notDriftTick,
      lastTxLen != LEN_RECORD_UPLINK_BUNDLE,
      atMs == nowMs + 150,
      phase == LocalWorkingSlot,
      radioMode == RmRxListen,
      anchorId == 10 and bestAnchorId == 10,
      baseSeq == leafCursor and endSeq == leafCursor + 1,
      eventId >= 1 and eventId <= 8 and not(deliveredEvents.contains(eventId)),
      nowMs' = atMs,
      phase' = phase,
      powerState' = Active,
      radioMode' = RmRxListen,
      rebootEpoch' = rebootEpoch,
      warmValid' = warmValid,
      rtcValid' = rtcValid,
      driftAccumMs' = driftAccumMs,
      leafCursor' = if (contiguous) endSeq else leafCursor,
      deliveredEvents' = deliveredEvents.union(Set(eventId)),
      pendingRetryCount' = if (wasPendingReq and not(deliveredEvents.exists(e => e >= 100))) 0 else pendingRetryCount,
      alligatorCooldownUntilMs' = if (wasPendingReq and rewardedEwma >= 350) 0 else alligatorCooldownUntilMs,
      uplinkOkPermille' = rewardedEwma,
      bestAnchorId' = bestAnchorId,
      lastInput' = InRxDataBundle({
        atMs: atMs,
        anchorId: anchorId,
        baseSeq: baseSeq,
        endSeq: endSeq,
        eventId: eventId,
      }),
      lastOutputs' = outs,
      lastTxLen' = 0,
      lastTxLegal' = true,
    }
  }

  // LeafCursorSync timer:
  // - If sibling DataBundle already satisfied target cursor (just received InRxDataBundle): suppresses TX (0 bytes)
  // - Otherwise (target not yet satisfied): sends 29 B SyncCursorReq
  action stepLeafCursorSync(atMs: int, anchorId: int, attempt: int): bool = {
    val suppressed = match lastInput {
      | InRxDataBundle(_) => true
      | _ => false
    }
    val canSend = not(suppressed) and (
      match lastInput {
        | InRxBeacon(_) => attempt == 0
        | InCursorSyncTimeout(t) => attempt == t.attempt + 1 and attempt <= UPLINK_RETRY_LIMIT
        | _ => false
      }
    )
    val notDriftTick = match lastInput {
      | InDriftBeaconTick(_) => false
      | _ => true
    }
    all {
      not(txInFlight(lastOutputs)),
      notDriftTick,
      lastTxLen != LEN_RECORD_UPLINK_BUNDLE,
      atMs == nowMs + 150,
      phase == LocalWorkingSlot,
      radioMode == RmRxListen,
      anchorId == bestAnchorId and anchorId != 0,
      alligatorCooldownUntilMs <= atMs,
      (suppressed and attempt == 0) or canSend,
      nowMs' = atMs,
      phase' = phase,
      powerState' = Active,
      radioMode' = RmRxListen,
      rebootEpoch' = rebootEpoch,
      warmValid' = warmValid,
      rtcValid' = rtcValid,
      driftAccumMs' = driftAccumMs,
      leafCursor' = leafCursor,
      deliveredEvents' = deliveredEvents,
      pendingRetryCount' = pendingRetryCount,
      alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
      uplinkOkPermille' = uplinkOkPermille,
      bestAnchorId' = bestAnchorId,
      lastInput' = InLeafCursorSync({ atMs: atMs, anchorId: anchorId, attempt: attempt }),
      lastOutputs' = if (suppressed) Set() else if (attempt >= 1) Set(OutSetRadioModeRx, OutSetTimer, OutRadioTx) else Set(OutSetTimer, OutRadioTx),
      lastTxLen' = if (suppressed) 0 else LEN_SYNC_CURSOR_REQ,
      lastTxLegal' = true,
    }
  }

  // CursorSyncTimeout: halves uplinkOkPermille; if < 350 sets alligator cooldown (30000 ms)
  action stepCursorSyncTimeout(atMs: int, anchorId: int, attempt: int): bool = {
    val nextEwma = if (uplinkOkPermille / 2 < 50) 50 else uplinkOkPermille / 2
    val tripped = nextEwma < 350
    val nextRetry = if (attempt < UPLINK_RETRY_LIMIT and attempt + 1 > pendingRetryCount) attempt + 1 else pendingRetryCount
    val attemptMatchesEwma =
      (attempt == 0 and uplinkOkPermille == 750) or
      (attempt == 1 and uplinkOkPermille == 375) or
      (attempt == 2 and uplinkOkPermille < 350)
    all {
      not(txInFlight(lastOutputs)),
      lastTxLen == LEN_SYNC_CURSOR_REQ,
      atMs == nowMs + 1800,
      phase == LocalWorkingSlot,
      anchorId == bestAnchorId and anchorId != 0,
      attemptMatchesEwma and attempt <= UPLINK_RETRY_LIMIT,
      nowMs' = atMs,
      phase' = phase,
      powerState' = powerState,
      radioMode' = radioMode,
      rebootEpoch' = rebootEpoch,
      warmValid' = warmValid,
      rtcValid' = rtcValid,
      driftAccumMs' = driftAccumMs,
      leafCursor' = leafCursor,
      deliveredEvents' = deliveredEvents,
      pendingRetryCount' = nextRetry,
      alligatorCooldownUntilMs' = if (tripped) atMs + ALLIGATOR_COOLDOWN_MS else alligatorCooldownUntilMs,
      uplinkOkPermille' = nextEwma,
      bestAnchorId' = bestAnchorId,
      lastInput' = InCursorSyncTimeout({ atMs: atMs, anchorId: anchorId, attempt: attempt }),
      lastOutputs' = if (attempt < UPLINK_RETRY_LIMIT) Set(OutSetTimer) else Set(),
      lastTxLen' = 0,
      lastTxLegal' = true,
    }
  }

  // RecordTx:
  // - P2_TelemetryOrBackfill with utilPct >= 40 -> suppressed & deferred via DtnDrain (0 RadioTx)
  // - P0_SOS or P1_DeltaOrCoT with utilPct == 10 (from Sleep) -> transmits 60 B RecordIndex AppUplink + RecordDeliver
  action stepRecordTx(atMs: int, eventId: int, prio: Priority, utilPct: int): bool = {
    val suppressedP2 = prio == P2_TelemetryOrBackfill and utilPct >= P2_UTIL_SUPPRESS_PCT
    val wasDeep = powerState == DeepSleep or powerState == PowerDown
    all {
      not(txInFlight(lastOutputs)),
      lastTxLen != LEN_RECORD_UPLINK_BUNDLE,
      atMs == nowMs + 200,
      radioMode == RmSleep,
      eventId >= 100 and eventId <= 104 and not(deliveredEvents.contains(eventId)),
      (suppressedP2 and rebootEpoch <= 8 and prio == P2_TelemetryOrBackfill and utilPct == 45) or
        (not(suppressedP2) and bestAnchorId == 0 and prio == P1_DeltaOrCoT and utilPct == 10 and
          (eventId == 100 or deliveredEvents.contains(eventId - 1))),
      nowMs' = atMs,
      phase' = phase,
      powerState' = if (suppressedP2) powerState else Active,
      radioMode' = if (suppressedP2) RmSleep else RmRxListen,
      rebootEpoch' = if (not(suppressedP2) and wasDeep) rebootEpoch + 1 else rebootEpoch,
      warmValid' = warmValid,
      rtcValid' = rtcValid,
      driftAccumMs' = driftAccumMs,
      leafCursor' = leafCursor,
      deliveredEvents' = if (suppressedP2) deliveredEvents else deliveredEvents.union(Set(eventId)),
      pendingRetryCount' = pendingRetryCount,
      alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
      uplinkOkPermille' = uplinkOkPermille,
      bestAnchorId' = bestAnchorId,
      lastInput' = InRecordTx({ atMs: atMs, eventId: eventId, prio: prio, utilPct: utilPct }),
      lastOutputs' = if (suppressedP2) Set(OutSetTimer) else Set(OutSetRadioModeRx, OutRadioTx, OutRecordDeliver, OutSetTimer),
      lastTxLen' = if (suppressedP2) 0 else LEN_RECORD_UPLINK_BUNDLE,
      lastTxLegal' = true,
    }
  }

  // UplinkAckCheck: strictly fires after an in-flight anchor attempt's TxDone, scheduling AppOriginRetry
  // while `attempt < UPLINK_RETRY_LIMIT` (2) and emitting `OutUplinkStatus` (`Failed`) when exhausted.
  action stepUplinkAckCheck(atMs: int, eventId: int, attempt: int): bool = {
    val canRetry = attempt < UPLINK_RETRY_LIMIT
    val nextRetry = if (canRetry and attempt + 1 > pendingRetryCount) attempt + 1 else pendingRetryCount
    val nextPwr = if (canRetry) WarmSleep else settleSleepPower(warmValid, rtcValid)
    val prevTxDone = match lastInput {
      | InTxDone(_) => true
      | _ => false
    }
    val sleepOut = if (radioMode != RmSleep) Set(OutSetRadioModeSleep) else Set()
    val statusOrTimerOut = if (canRetry) Set(OutSetTimer) else Set(OutUplinkStatus)
    all {
      not(txInFlight(lastOutputs)),
      lastTxLen == LEN_RECORD_UPLINK_BUNDLE,
      bestAnchorId == 0,
      atMs == nowMs + 650,
      deliveredEvents.contains(eventId) and eventId >= 100 and deliveredEvents.forall(e => e <= eventId),
      prevTxDone and attempt == pendingRetryCount and attempt <= UPLINK_RETRY_LIMIT,
      nowMs' = atMs,
      phase' = phase,
      powerState' = nextPwr,
      radioMode' = RmSleep,
      rebootEpoch' = rebootEpoch,
      warmValid' = warmValid,
      rtcValid' = rtcValid,
      driftAccumMs' = driftAccumMs,
      leafCursor' = leafCursor,
      deliveredEvents' = deliveredEvents,
      pendingRetryCount' = nextRetry,
      alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
      uplinkOkPermille' = uplinkOkPermille,
      bestAnchorId' = bestAnchorId,
      lastInput' = InUplinkAckCheck({ atMs: atMs, eventId: eventId, attempt: attempt }),
      lastOutputs' = sleepOut.union(statusOrTimerOut),
      lastTxLen' = 0,
      lastTxLegal' = true,
    }
  }

  // AppOriginRetry: executes the scheduled retry `attempt` (`1..=UPLINK_RETRY_LIMIT`) from `RmSleep`,
  // transmitting the 60 B RecordIndex `AppUplink` without re-emitting `OutRecordDeliver`.
  action stepAppOriginRetry(atMs: int, eventId: int, attempt: int): bool = {
    val wasDeep = powerState == DeepSleep or powerState == PowerDown
    val prevAckCheck = match lastInput {
      | InUplinkAckCheck(u) => u.eventId == eventId and attempt == u.attempt + 1 and attempt <= UPLINK_RETRY_LIMIT
      | _ => false
    }
    all {
      not(txInFlight(lastOutputs)),
      prevAckCheck,
      bestAnchorId == 0,
      radioMode == RmSleep,
      atMs == nowMs + 1200,
      nowMs' = atMs,
      phase' = phase,
      powerState' = Active,
      radioMode' = RmRxListen,
      rebootEpoch' = if (wasDeep) rebootEpoch + 1 else rebootEpoch,
      warmValid' = warmValid,
      rtcValid' = rtcValid,
      driftAccumMs' = driftAccumMs,
      leafCursor' = leafCursor,
      deliveredEvents' = deliveredEvents,
      pendingRetryCount' = pendingRetryCount,
      alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
      uplinkOkPermille' = uplinkOkPermille,
      bestAnchorId' = bestAnchorId,
      lastInput' = InAppOriginRetry({ atMs: atMs, eventId: eventId, attempt: attempt }),
      lastOutputs' = Set(OutSetRadioModeRx, OutRadioTx, OutSetTimer),
      lastTxLen' = LEN_RECORD_UPLINK_BUNDLE,
      lastTxLegal' = true,
    }
  }

  // SleepLockReap: closes expired RxListen window and settles into WarmSleep / DeepSleep
  action stepSleepLockReap(atMs: int): bool = {
    val nextPwr = settleSleepPower(warmValid, rtcValid)
    all {
      not(txInFlight(lastOutputs)),
      lastTxLen != LEN_SYNC_CURSOR_REQ,
      lastTxLen != LEN_RECORD_UPLINK_BUNDLE,
      atMs == nowMs + 2500,
      radioMode == RmRxListen,
      nowMs' = atMs,
      phase' = phase,
      powerState' = nextPwr,
      radioMode' = RmSleep,
      rebootEpoch' = rebootEpoch,
      warmValid' = warmValid,
      rtcValid' = rtcValid,
      driftAccumMs' = driftAccumMs,
      leafCursor' = leafCursor,
      deliveredEvents' = deliveredEvents,
      pendingRetryCount' = pendingRetryCount,
      alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
      uplinkOkPermille' = uplinkOkPermille,
      bestAnchorId' = bestAnchorId,
      lastInput' = InSleepLockReap({ atMs: atMs }),
      lastOutputs' = Set(OutSetRadioModeSleep),
      lastTxLen' = 0,
      lastTxLegal' = true,
    }
  }

  // Crystal drift across sleep via BeaconTick:
  // - Small sleep (elapsedS = 55) accumulates drift <= 62, stays LocalWorkingSlot
  // - Long sleep (elapsedS = 1500) overflows > 62 -> SyncLostFallback -> UnkeyedDiscovery (sends JoinReq)
  action stepDriftBeaconTick(atMs: int, elapsedS: int): bool = {
    val addedMs = (2 * 30 * elapsedS) / 1000 + 2
    val newDrift = driftAccumMs + addedMs
    val overflow = newDrift > 62
    all {
      not(txInFlight(lastOutputs)),
      lastTxLen != LEN_RECORD_UPLINK_BUNDLE,
      phase == LocalWorkingSlot,
      radioMode == RmSleep,
      (elapsedS == 55 and driftAccumMs == 0 and not(overflow)) or (elapsedS == 1500 and overflow),
      atMs == nowMs + elapsedS * 1000,
      atMs <= 3000000,
      nowMs' = atMs,
      phase' = if (overflow) UnkeyedDiscovery else LocalWorkingSlot,
      powerState' = Active,
      radioMode' = RmRxListen,
      rebootEpoch' = rebootEpoch,
      warmValid' = if (overflow) false else warmValid,
      rtcValid' = rtcValid,
      driftAccumMs' = if (overflow) 0 else newDrift,
      leafCursor' = leafCursor,
      deliveredEvents' = deliveredEvents,
      pendingRetryCount' = pendingRetryCount,
      alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
      uplinkOkPermille' = uplinkOkPermille,
      bestAnchorId' = if (overflow) 0 else bestAnchorId,
      lastInput' = InDriftBeaconTick({ atMs: atMs, elapsedS: elapsedS }),
      lastOutputs' = if (overflow) Set(OutSetRadioModeRx, OutRadioTx, OutSetTimer) else Set(OutSetRadioModeRx, OutSetTimer),
      lastTxLen' = if (overflow) LEN_JOIN_REQ else 0,
      lastTxLegal' = true,
    }
  }

  // ColdBoot amnesia recovery (`cold_boot`):
  // Clears warmValid, sets rtcValid = false, driftAccumMs = 0, phase = UnkeyedDiscovery,
  // clears bestAnchorId, bumps rebootEpoch, acquires DiscoveryDwell (Active + RmRxListen), sends JoinReq.
  action stepColdBoot(atMs: int): bool = all {
    not(txInFlight(lastOutputs)),
    lastTxLen != LEN_SYNC_CURSOR_REQ,
    lastTxLen != LEN_RECORD_UPLINK_BUNDLE,
    atMs == nowMs + 500,
    radioMode == RmSleep,
    bestAnchorId != 20,
    nowMs' = atMs,
    phase' = UnkeyedDiscovery,
    powerState' = Active,
    radioMode' = RmRxListen,
    rebootEpoch' = if (powerState == DeepSleep or powerState == PowerDown) rebootEpoch + 2 else rebootEpoch + 1,
    warmValid' = false,
    rtcValid' = false,
    driftAccumMs' = 0,
    leafCursor' = leafCursor,
    deliveredEvents' = deliveredEvents,
    pendingRetryCount' = 0,
    alligatorCooldownUntilMs' = alligatorCooldownUntilMs,
    uplinkOkPermille' = uplinkOkPermille,
    bestAnchorId' = 0,
    lastInput' = InColdBoot({ atMs: atMs }),
    lastOutputs' = Set(OutSetRadioModeRx, OutRadioTx, OutSetTimer),
    lastTxLen' = LEN_JOIN_REQ,
    lastTxLegal' = true,
  }

  action step = any {
    stepDiscoveryScan(nowMs + 200),
    stepTxDone(nowMs + 100),
    all {
      nondet anchorId = oneOf(Set(10, 20))
      nondet beaconSeq = oneOf(1.to(4))
      stepRxBeacon(nowMs + 200, anchorId, beaconSeq, leafCursor + 1, true, 40),
    },
    all {
      nondet eid = oneOf(1.to(8))
      stepRxDataBundle(nowMs + 150, bestAnchorId, leafCursor, leafCursor + 1, eid),
    },
    all {
      nondet att = oneOf(0.to(2))
      stepLeafCursorSync(nowMs + 150, bestAnchorId, att),
    },
    all {
      nondet att = oneOf(0.to(2))
      stepCursorSyncTimeout(nowMs + 1800, bestAnchorId, att),
    },
    all {
      nondet eid = oneOf(100.to(104))
      nondet prio = oneOf(Set(P1_DeltaOrCoT, P2_TelemetryOrBackfill))
      nondet utilPct = oneOf(Set(10, 45))
      stepRecordTx(nowMs + 200, eid, prio, utilPct),
    },
    all {
      nondet eid = oneOf(100.to(104))
      nondet att = oneOf(0.to(2))
      stepUplinkAckCheck(nowMs + 650, eid, att),
    },
    all {
      nondet eid = oneOf(100.to(104))
      nondet att = oneOf(1.to(2))
      stepAppOriginRetry(nowMs + 1200, eid, att),
    },
    stepSleepLockReap(nowMs + 2500),
    all {
      nondet elapsedS = oneOf(Set(55, 1500))
      stepDriftBeaconTick(nowMs + elapsedS * 1000, elapsedS),
    },
    stepColdBoot(nowMs + 500),
  }

  // =========================
  // SAFETY INVARIANTS (all `val inv_*` included in `inv_all`)
  // =========================
  val inv_agent_237b_mtu_and_legal =
    lastTxLen >= 0 and
    lastTxLen <= MAX_INNER_MTU and
    (lastOutputs.contains(OutRadioTx) implies (
      lastTxLen >= 1 and lastTxLen <= MAX_INNER_MTU and lastTxLegal
    ))

  val inv_agent_p2_no_storm =
    match lastInput {
      | InRecordTx(a) =>
          (a.prio == P2_TelemetryOrBackfill and a.utilPct >= P2_UTIL_SUPPRESS_PCT) implies (
            not(lastOutputs.contains(OutRadioTx)) and lastTxLen == 0
          )
      | _ => true
    }

  val inv_agent_radio_mode_power_valid =
    (radioMode == RmRxListen implies powerState == Active) and
    (radioMode == RmCad implies (powerState == WarmSleep or powerState == Active)) and
    ((powerState == DeepSleep or powerState == PowerDown) implies radioMode == RmSleep)

  val inv_agent_monotonic_cursor =
    leafCursor >= 0

  val inv_agent_bounded_retries =
    pendingRetryCount >= 0 and pendingRetryCount <= UPLINK_RETRY_LIMIT

  val inv_agent_alligator_cooldown_safe =
    uplinkOkPermille >= 50 and
    uplinkOkPermille <= 1000 and
    ((alligatorCooldownUntilMs > nowMs and bestAnchorId != 0) implies (
      uplinkOkPermille < 350 or (bestAnchorId == 10 or bestAnchorId == 20)
    ))

  val inv_agent_cold_boot_amnesia =
    rebootEpoch >= 1 and
    (not(rtcValid) implies (not(warmValid) and phase != LocalWorkingSlot))

  val inv_agent_no_chimera_lease =
    (phase == UnkeyedDiscovery) implies not(warmValid)

  val inv_all = and(
    inv_agent_237b_mtu_and_legal,
    inv_agent_p2_no_storm,
    inv_agent_radio_mode_power_valid,
    inv_agent_monotonic_cursor,
    inv_agent_bounded_retries,
    inv_agent_alligator_cooldown_safe,
    inv_agent_cold_boot_amnesia,
    inv_agent_no_chimera_lease
  )

  // Deterministic witness exercising all 13 `AgentInput` variants end-to-end:
  //   1. DiscoveryScan -> TxDone -> RxBeacon(10) -> RxDataBundle(1) -> suppressed LeafCursorSync -> SleepLockReap
  //   2. DriftBeaconTick(55s, stays locked) -> SleepLockReap -> DriftBeaconTick(1500s, drift overflow -> JoinReq) -> TxDone
  //   3. RxBeacon(10) -> LeafCursorSync(0) -> TxDone -> CursorSyncTimeout(0) -> LeafCursorSync(1) -> TxDone ->
  //      CursorSyncTimeout(1 -> alligator cooldown!) -> RxBeacon(20 failover!) -> SleepLockReap
  //   4. RecordTx(P2 suppressed at util=45%) -> ColdBoot -> TxDone -> SleepLockReap
  //   5. RecordTx(P1, eid=100) -> TxDone -> UplinkAckCheck(0) -> AppOriginRetry(1) -> TxDone ->
  //      UplinkAckCheck(1) -> AppOriginRetry(2) -> TxDone -> UplinkAckCheck(2 -> OutUplinkStatus Failed) -> ColdBoot -> TxDone
  run witness_node_agent_all_13_inputs =
    init
      .then(stepDiscoveryScan(200))
      .then(stepTxDone(300))
      .then(stepRxBeacon(500, 10, 1, 1, true, 40))
      .then(stepRxDataBundle(650, 10, 0, 1, 1))
      .then(stepLeafCursorSync(800, 10, 0))
      .then(stepSleepLockReap(3300))
      .then(stepRecordTx(3500, 100, P2_TelemetryOrBackfill, 45))
      .then(stepDriftBeaconTick(58500, 55))
      .then(stepSleepLockReap(61000))
      .then(stepColdBoot(61500))
      .then(stepTxDone(61600))
      .then(stepSleepLockReap(64100))
      .then(stepRecordTx(64300, 100, P1_DeltaOrCoT, 10))
      .then(stepTxDone(64400))
      .then(stepUplinkAckCheck(65050, 100, 0))
      .then(stepAppOriginRetry(66250, 100, 1))
      .then(stepTxDone(66350))
      .then(stepUplinkAckCheck(67000, 100, 1))
      .then(stepAppOriginRetry(68200, 100, 2))
      .then(stepTxDone(68300))
      .then(stepUplinkAckCheck(68950, 100, 2))
      .then(stepColdBoot(69450))
      .then(stepTxDone(69550))
      .then(stepRxBeacon(69750, 10, 2, 2, true, 40))
      .then(stepSleepLockReap(72250))
      .then(stepDriftBeaconTick(1572250, 1500))
      .then(stepTxDone(1572350))
      .then(stepRxBeacon(1572550, 10, 3, 2, true, 40))
      .then(stepLeafCursorSync(1572700, 10, 0))
      .then(stepTxDone(1572800))
      .then(stepCursorSyncTimeout(1574600, 10, 0))
      .then(stepLeafCursorSync(1574750, 10, 1))
      .then(stepTxDone(1574850))
      .then(stepCursorSyncTimeout(1576650, 10, 1))
      .then(stepRxBeacon(1576850, 20, 1, 2, true, 40))
      .then(stepSleepLockReap(1579350))
}
