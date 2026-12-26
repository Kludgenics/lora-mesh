// Quint Closed-Loop Adaptive TX Power (TPC) & Single-Radio ADR Hysteresis Spec (MA-65)
//
// Authoritative formal specification for `crates/meshanthrope-core/src/agent/link_tpc.rs`
// (`LinkTpcOwner`). Models single-radio closed-loop TPC + ADR hysteresis, TX->ACK causality,
// asymmetric-link protection, SX1302 concentrator isolation, exact `#![no_std]` integer
// EWMA/PER arithmetic (`alpha = 1/2`, truncating toward zero), per-tier demod SNR floors,
// proactive brownout SNR step-up, dynamic regulatory sub-band ceilings, PhyLease power clamps,
// and post-acceptance commit semantics:
//   1. `inv_power_within_legal_bounds`: `currentPowerCb` is always in
//      `[MIN_POWER_CB (200 cb = +2 dBm), min(CONFIGURED_MAX_POWER_CB, regMaxPowerCb)]`.
//   2. `inv_last_tx_power_legal`: every accepted frame's TX power obeys the fail-closed
//      regulatory and configured ceiling recorded at TX commit time (`lastTxCeilingCb`).
//   3. `inv_safety_bypass_always_full_power`: broadcast beacons, discovery adverts, and
//      `P0Sos` frames ALWAYS transmit at `lastTxCeilingCb` (never stepped down).
//   4. `inv_hysteresis_counter_bounded`: `0 <= goodFrames < HYSTERESIS_FRAMES (4)`.
//   5. `inv_misses_restore_full_power`: `>= FAIL_RESTORE_MISSES (2)` consecutive missed
//      ACKs/retries immediately restores full legal power, `ADR_TIER_BASE`, and clears EWMA/lease.
//   6. `inv_deep_sleep_clears_volatile_tpc`: entering `DeepSleep` atomically clears all
//      volatile TPC/ADR state back to full legal power (`AGENTS.md` §5.4).
//   7. `inv_adr_tier_bounds`: `adrTier` is always `ADR_TIER_BASE (0)` or `ADR_TIER_FAST (1)`.
//   8. `inv_step_grid_aligned`: non-lease stepped-down power above `MIN_POWER_CB` stays on
//      the `STEP_CB` (`200 cb = 2 dB`) grid relative to `fullLegalPowerCb(regMaxPowerCb)`.
//   9. `inv_peer_and_reg_valid`: `activePeer`, `regMaxPowerCb`, `activeTxGen`, and `perPermille`
//      stay within their valid domains.
//  10. `inv_concentrator_peer_no_single_radio_stepdown`: when talking to an SX1302
//      concentrator peer (`isConcentratorPeer`), single-radio `LinkTpcOwner` never steps down
//      power, promotes ADR, or activates a single-radio lease override (preventing double-backoff).
//  11. `inv_no_stepdown_without_uplink_margin_or_lease`: power never steps down on an ACK
//      lacking peer-reported uplink SNR (`adr_tpc_byte == 0`), and any non-lease step-down
//      requires `not(isConcentratorPeer)`, `snrEwmaDb >= tierFloor + SNR_MARGIN_DB`,
//      and `perPermille <= MAX_PER_PERMILLE`.
//  12. `inv_low_snr_ack_steps_up_or_full`: proactive brownout protection — a weak-SNR ACK
//      (`snrEwmaDb < SNR_FLOOR_BASE_DB + SNR_STEP_UP_MARGIN_DB = 8 qdb`) demotes to
//      `ADR_TIER_BASE` and steps `currentPowerCb` UP (unless already at `fullLegalPowerCb`),
//      preventing permanent stuck-low brownout under alternating 1-miss / 1-weak-ACK fades.
//  13. `inv_reset_and_switch_restore_full_power`: timeout, peer switch, `DeepSleep`, wake,
//      and `cold_boot`/`reset` atomically restore full legal power and clear volatile state.
//  14. `inv_rejected_or_stale_preserves_state`: rejected TX attempts (`RegulatoryGate` /
//      `OutputSink` backpressure) and stale/wrong-peer/duplicate ACKs mutate ZERO TPC state
//      (verified via injective `preStateDigest`).
module link_tpc_adr {
  // Power constants in centibels (0.01 dB), matching `meshanthrope-core::regulatory`
  // (compact 200 cb = 2 dB ladder exercising floor, sub-band switch, configured cap, and odd PhyLease):
  //   200 cb = +2.0 dBm hardware floor
  //   400 cb = +4.0 dBm low sub-band ceiling (EU868 tight sub-band)
  //   600 cb = +6.0 dBm configured PA capability
  //   800 cb = +8.0 dBm high sub-band ceiling (clamped fail-closed to CONFIGURED_MAX_POWER_CB)
  pure val MIN_POWER_CB: int = 200
  pure val CONFIGURED_MAX_POWER_CB: int = 600
  pure val REG_EU_H14_CB: int = 400
  pure val REG_EU_H17_CB: int = 800
  pure val STEP_CB: int = 200

  // Hysteresis & link-quality thresholds (`docs/11-extensions-phy-tdma.md`):
  //   SNR in quarter-dB (qdb): +6.0 dB step-down margin = 24 qdb above per-tier demod floor;
  //   +2.0 dB proactive brownout step-up threshold = 8 qdb above base demod floor.
  //   PER in permille: <= 20 permille (2.0%) over >= 4 consecutive qualifying ACKs.
  pure val HYSTERESIS_FRAMES: int = 4
  pure val FAIL_RESTORE_MISSES: int = 2
  pure val MAX_PER_PERMILLE: int = 20
  pure val SNR_FLOOR_BASE_DB: int = 0
  pure val SNR_FLOOR_FAST_DB: int = 4
  pure val SNR_MARGIN_DB: int = 6
  pure val SNR_STEP_UP_MARGIN_DB: int = 2
  pure val SNR_FAST_DEMOTE_DB: int = SNR_FLOOR_FAST_DB + (SNR_MARGIN_DB / 2)

  pure val ADR_TIER_BASE: int = 0
  pure val ADR_TIER_FAST: int = 1

  pure val PEER_A: int = 1
  pure val PEER_B: int = 2

  pure val MAX_TX_GEN: int = 2

  pure val SNR_SAMPLES_DB: Set[int] = Set(-2, 7, 12)
  pure val PHY_LEASE_PROPOSALS_CB: Set[int] = Set(0, 300, 1000)

  // Truncating-toward-zero integer division matching Rust `i32 / i32` (`#![no_std]`).
  pure def truncDiv(a: int, b: int): int =
    if (a >= 0) a / b else -((-a) / b)

  pure def fullLegalPowerCb(regMaxCb: int): int =
    if (CONFIGURED_MAX_POWER_CB < regMaxCb) CONFIGURED_MAX_POWER_CB else regMaxCb

  pure def clampPowerCb(pwrCb: int, maxCb: int): int =
    if (pwrCb < MIN_POWER_CB) MIN_POWER_CB
    else if (pwrCb > maxCb) maxCb
    else pwrCb

  pure def tierFloorDb(tier: int): int =
    if (tier == ADR_TIER_FAST) SNR_FLOOR_FAST_DB else SNR_FLOOR_BASE_DB

  // Exact `#![no_std]` integer EWMA updaters (`alpha = 1/2`, truncating toward zero):
  //   - Full quarter-dB SNR precision (`ewmaSnrDb`).
  //   - Full permille PER decay across `MAX_PER_PERMILLE = 20` (capped at 500 on miss,
  //     sub-threshold <= 15 settled to 0): 500 -> 250 -> 125 -> 62 -> 31 (> 20) -> 0 (<= 20).
  pure def ewmaSnrDb(initialized: bool, prev: int, sample: int): int =
    if (not(initialized)) sample else truncDiv(prev + sample, 2)

  pure def ewmaPerPermille(prev: int, sample: int): int =
    val raw = truncDiv(prev + sample, 2)
    if (raw > 500) 500 else if (raw <= 15) 0 else raw

  // Exact snapshot record of all TPC state fields for strict zero-mutation checks
  // on rejected TX attempts and stale/wrong-peer ACKs (0 extra TLC states in valid models).
  type StateSnap = {
    peer: int,
    conc: bool,
    regMax: int,
    pwr: int,
    lease: bool,
    tier: int,
    good: int,
    misses: int,
    ewmaInit: bool,
    snr: int,
    per: int,
    awaiting: bool,
    gen: int,
    lastTxPwr: int,
    lastTxByp: bool,
    lastTxCeil: int,
  }

  pure def mkSnap(
    peer: int,
    conc: bool,
    regMax: int,
    pwr: int,
    lease: bool,
    tier: int,
    good: int,
    misses: int,
    ewmaInit: bool,
    snr: int,
    per: int,
    awaiting: bool,
    gen: int,
    lastTxPwr: int,
    lastTxByp: bool,
    lastTxCeil: int
  ): StateSnap = {
    peer: peer,
    conc: conc,
    regMax: regMax,
    pwr: pwr,
    lease: lease,
    tier: tier,
    good: good,
    misses: misses,
    ewmaInit: ewmaInit,
    snr: snr,
    per: per,
    awaiting: awaiting,
    gen: gen,
    lastTxPwr: lastTxPwr,
    lastTxByp: lastTxByp,
    lastTxCeil: lastTxCeil,
  }

  type TpcAction =
    | ActInit
    | ActEmitUnicastTx
    | ActEmitSafetyBypassTx
    | ActRejectTxAttempt
    | ActObserveUplinkSnrAck
    | ActObserveAckNoUplinkSnr
    | ActIgnoreStaleOrWrongPeerAck
    | ActObserveMissedAck
    | ActUpdateRegCeiling
    | ActApplyPhyLeasePower
    | ActTimeoutRestore
    | ActSwitchPeer
    | ActEnterDeepSleep
    | ActWakeFromDeepSleep
    | ActColdBootReset

  var activePeer: int
  var isConcentratorPeer: bool
  var regMaxPowerCb: int
  var currentPowerCb: int
  var leaseOverrideActive: bool
  var adrTier: int
  var goodFrames: int
  var consecutiveMisses: int
  var ewmaInitialized: bool
  var snrEwmaDb: int
  var perPermille: int
  var awaitingUnicastAck: bool
  var activeTxGen: int
  var inDeepSleep: bool
  var lastTxPowerCb: int
  var lastTxBypassed: bool
  var lastTxCeilingCb: int
  var prePowerCb: int
  var preStateSnap: StateSnap
  var lastAction: TpcAction

  action init = all {
    val fullPwr = fullLegalPowerCb(REG_EU_H14_CB)
    all {
      activePeer' = PEER_A,
      isConcentratorPeer' = false,
      regMaxPowerCb' = REG_EU_H14_CB,
      currentPowerCb' = fullPwr,
      leaseOverrideActive' = false,
      adrTier' = ADR_TIER_BASE,
      goodFrames' = 0,
      consecutiveMisses' = 0,
      ewmaInitialized' = false,
      snrEwmaDb' = SNR_FLOOR_BASE_DB,
      perPermille' = 0,
      awaitingUnicastAck' = false,
      activeTxGen' = 0,
      inDeepSleep' = false,
      lastTxPowerCb' = fullPwr,
      lastTxBypassed' = false,
      lastTxCeilingCb' = fullPwr,
      prePowerCb' = fullPwr,
      preStateSnap' = mkSnap(
        PEER_A, false, REG_EU_H14_CB, fullPwr, false, ADR_TIER_BASE,
        0, 0, false, SNR_FLOOR_BASE_DB, 0, false, 0, fullPwr, false, fullPwr
      ),
      lastAction' = ActInit,
    }
  }

  // Accepted normal unicast TX to `activePeer`: emits at `currentPowerCb`, records
  // `lastTxCeilingCb`, arms `awaitingUnicastAck`, and advances `activeTxGen`.
  action emitUnicastTx = all {
    not(inDeepSleep),
    not(awaitingUnicastAck),
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    val nextGen = (activeTxGen + 1) % MAX_TX_GEN
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = currentPowerCb,
      leaseOverrideActive' = leaseOverrideActive,
      adrTier' = adrTier,
      goodFrames' = goodFrames,
      consecutiveMisses' = consecutiveMisses,
      ewmaInitialized' = ewmaInitialized,
      snrEwmaDb' = snrEwmaDb,
      perPermille' = perPermille,
      awaitingUnicastAck' = true,
      activeTxGen' = nextGen,
      inDeepSleep' = false,
      lastTxPowerCb' = currentPowerCb,
      lastTxBypassed' = false,
      lastTxCeilingCb' = fullPwr,
      prePowerCb' = currentPowerCb,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, currentPowerCb, leaseOverrideActive,
        adrTier, goodFrames, consecutiveMisses, ewmaInitialized, snrEwmaDb, perPermille,
        true, nextGen, currentPowerCb, false, fullPwr
      ),
      lastAction' = ActEmitUnicastTx,
    }
  }

  // Accepted safety-bypass TX (`P0Sos`, broadcast beacon, or discovery advert):
  // ALWAYS transmits at `fullLegalPowerCb(regMaxPowerCb)` and NEVER arms or consumes
  // unicast `awaitingUnicastAck` or alters unicast TPC state.
  action emitSafetyBypassTx = all {
    not(inDeepSleep),
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = currentPowerCb,
      leaseOverrideActive' = leaseOverrideActive,
      adrTier' = adrTier,
      goodFrames' = goodFrames,
      consecutiveMisses' = consecutiveMisses,
      ewmaInitialized' = ewmaInitialized,
      snrEwmaDb' = snrEwmaDb,
      perPermille' = perPermille,
      awaitingUnicastAck' = awaitingUnicastAck,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = fullPwr,
      lastTxBypassed' = true,
      lastTxCeilingCb' = fullPwr,
      prePowerCb' = currentPowerCb,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, currentPowerCb, leaseOverrideActive,
        adrTier, goodFrames, consecutiveMisses, ewmaInitialized, snrEwmaDb, perPermille,
        awaitingUnicastAck, activeTxGen, fullPwr, true, fullPwr
      ),
      lastAction' = ActEmitSafetyBypassTx,
    }
  }

  // Outbound TX rejected by `RegulatoryGate` or `OutputSink` backpressure (`AGENTS.md` §5.5):
  // MUST NOT mutate any TPC state, generation counter, `awaitingUnicastAck`, or last-TX metadata.
  action rejectTxAttempt = all {
    not(inDeepSleep),
    val preDig = mkSnap(
      activePeer, isConcentratorPeer, regMaxPowerCb, currentPowerCb, leaseOverrideActive,
      adrTier, goodFrames, consecutiveMisses, ewmaInitialized, snrEwmaDb, perPermille,
      awaitingUnicastAck, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
    )
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = currentPowerCb,
      leaseOverrideActive' = leaseOverrideActive,
      adrTier' = adrTier,
      goodFrames' = goodFrames,
      consecutiveMisses' = consecutiveMisses,
      ewmaInitialized' = ewmaInitialized,
      snrEwmaDb' = snrEwmaDb,
      perPermille' = perPermille,
      awaitingUnicastAck' = awaitingUnicastAck,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = currentPowerCb,
      preStateSnap' = preDig,
      lastAction' = ActRejectTxAttempt,
    }
  }

  // Receive a matching ACK carrying explicit peer-reported uplink SNR (`adr_tpc_byte != 0`).
  // Consumes `awaitingUnicastAck`, updates exact integer EWMA SNR & PER, applies proactive
  // brownout step-up when `nextSnr < 8 qdb`, and enforces safe ADR-before-TPC hysteresis.
  action observeUplinkSnrAckWith(obsSnrDb: int): bool = all {
    not(inDeepSleep),
    awaitingUnicastAck,
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    val nextSnr = ewmaSnrDb(ewmaInitialized, snrEwmaDb, obsSnrDb)
    val nextPer = ewmaPerPermille(perPermille, 0)
    val perOk = nextPer <= MAX_PER_PERMILLE
    val steppedDown = clampPowerCb(currentPowerCb - STEP_CB, fullPwr)
    val steppedUp = clampPowerCb(currentPowerCb + STEP_CB, fullPwr)
    val nextTuple =
      if (isConcentratorPeer) {
        // SX1302 concentrator peer: single-radio LinkTpcOwner never steps down or promotes.
        { pwr: fullPwr, tier: ADR_TIER_BASE, good: 0, lease: false }
      } else if (nextSnr < SNR_FLOOR_BASE_DB + SNR_STEP_UP_MARGIN_DB) {
        // Proactive brownout protection: weak uplink SNR demotes ADR and steps PA power UP,
        // preventing permanent stuck-low brownout under alternating 1-miss / 1-weak-ACK fades.
        { pwr: steppedUp, tier: ADR_TIER_BASE, good: 0, lease: if (steppedUp == fullPwr) false else leaseOverrideActive }
      } else if (adrTier == ADR_TIER_FAST) {
        if (nextSnr < SNR_FAST_DEMOTE_DB) {
          // Margin dropped on fast PHY: demote back to base PHY, keep current power.
          { pwr: currentPowerCb, tier: ADR_TIER_BASE, good: 0, lease: leaseOverrideActive }
        } else if (perOk and nextSnr >= SNR_FLOOR_FAST_DB + SNR_MARGIN_DB) {
          if (goodFrames + 1 >= HYSTERESIS_FRAMES) {
            { pwr: steppedDown, tier: ADR_TIER_FAST, good: 0, lease: leaseOverrideActive }
          } else {
            { pwr: currentPowerCb, tier: ADR_TIER_FAST, good: goodFrames + 1, lease: leaseOverrideActive }
          }
        } else {
          { pwr: currentPowerCb, tier: ADR_TIER_FAST, good: 0, lease: leaseOverrideActive }
        }
      } else {
        // ADR_TIER_BASE: validate ADR promotion BEFORE cutting PA power.
        if (perOk and nextSnr >= SNR_FLOOR_BASE_DB + SNR_MARGIN_DB) {
          if (goodFrames + 1 >= HYSTERESIS_FRAMES) {
            if (nextSnr >= SNR_FLOOR_FAST_DB + SNR_MARGIN_DB) {
              { pwr: currentPowerCb, tier: ADR_TIER_FAST, good: 0, lease: leaseOverrideActive }
            } else {
              { pwr: steppedDown, tier: ADR_TIER_BASE, good: 0, lease: leaseOverrideActive }
            }
          } else {
            { pwr: currentPowerCb, tier: ADR_TIER_BASE, good: goodFrames + 1, lease: leaseOverrideActive }
          }
        } else {
          { pwr: currentPowerCb, tier: ADR_TIER_BASE, good: 0, lease: leaseOverrideActive }
        }
      }
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = nextTuple.pwr,
      leaseOverrideActive' = nextTuple.lease,
      adrTier' = nextTuple.tier,
      goodFrames' = nextTuple.good,
      consecutiveMisses' = 0,
      ewmaInitialized' = true,
      snrEwmaDb' = nextSnr,
      perPermille' = nextPer,
      awaitingUnicastAck' = false,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = currentPowerCb,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, nextTuple.pwr, nextTuple.lease,
        nextTuple.tier, nextTuple.good, 0, true, nextSnr, nextPer,
        false, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      ),
      lastAction' = ActObserveUplinkSnrAck,
    }
  }

  action observeUplinkSnrAck = {
    nondet obsSnr = oneOf(SNR_SAMPLES_DB)
    observeUplinkSnrAckWith(obsSnr)
  }

  // Receive a matching ACK with `adr_tpc_byte == 0` (no peer-reported uplink SNR):
  // proves link liveness (consumes `awaitingUnicastAck`, clears `consecutiveMisses`,
  // decays PER), resets `goodFrames = 0`, and NEVER steps down TX power or promotes ADR.
  action observeAckNoUplinkSnr = all {
    not(inDeepSleep),
    awaitingUnicastAck,
    val nextPer = ewmaPerPermille(perPermille, 0)
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = currentPowerCb,
      leaseOverrideActive' = leaseOverrideActive,
      adrTier' = adrTier,
      goodFrames' = 0,
      consecutiveMisses' = 0,
      ewmaInitialized' = ewmaInitialized,
      snrEwmaDb' = snrEwmaDb,
      perPermille' = nextPer,
      awaitingUnicastAck' = false,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = currentPowerCb,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, currentPowerCb, leaseOverrideActive,
        adrTier, 0, 0, ewmaInitialized, snrEwmaDb, nextPer,
        false, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      ),
      lastAction' = ActObserveAckNoUplinkSnr,
    }
  }

  // Stale, duplicate, or wrong-peer ACK (arriving when `not(awaitingUnicastAck)`,
  // `ackPeer != activePeer`, or `ackGen != activeTxGen`): MUST preserve all TPC state.
  action ignoreStaleOrWrongPeerAck = all {
    not(inDeepSleep),
    val preDig = mkSnap(
      activePeer, isConcentratorPeer, regMaxPowerCb, currentPowerCb, leaseOverrideActive,
      adrTier, goodFrames, consecutiveMisses, ewmaInitialized, snrEwmaDb, perPermille,
      awaitingUnicastAck, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
    )
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = currentPowerCb,
      leaseOverrideActive' = leaseOverrideActive,
      adrTier' = adrTier,
      goodFrames' = goodFrames,
      consecutiveMisses' = consecutiveMisses,
      ewmaInitialized' = ewmaInitialized,
      snrEwmaDb' = snrEwmaDb,
      perPermille' = perPermille,
      awaitingUnicastAck' = awaitingUnicastAck,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = currentPowerCb,
      preStateSnap' = preDig,
      lastAction' = ActIgnoreStaleOrWrongPeerAck,
    }
  }

  // Missed ACK / retry for the active unicast TX: consumes `awaitingUnicastAck`, resets
  // `goodFrames = 0`, raises PER EWMA (`1000` sample), and on `>= FAIL_RESTORE_MISSES (2)`
  // immediately restores full legal power, `ADR_TIER_BASE`, and clears EWMA/lease state.
  action observeMissedAck = all {
    not(inDeepSleep),
    awaitingUnicastAck,
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    val nextMisses =
      if (consecutiveMisses + 1 >= FAIL_RESTORE_MISSES) FAIL_RESTORE_MISSES
      else consecutiveMisses + 1
    val restore = nextMisses >= FAIL_RESTORE_MISSES
    val nextPwr = if (restore) fullPwr else currentPowerCb
    val nextLease = if (restore) false else leaseOverrideActive
    val nextTier = if (restore) ADR_TIER_BASE else adrTier
    val nextEwmaInit = if (restore) false else ewmaInitialized
    val nextSnr = if (restore) SNR_FLOOR_BASE_DB else snrEwmaDb
    val nextPer = if (restore) 0 else ewmaPerPermille(perPermille, 1000)
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = nextPwr,
      leaseOverrideActive' = nextLease,
      adrTier' = nextTier,
      goodFrames' = 0,
      consecutiveMisses' = nextMisses,
      ewmaInitialized' = nextEwmaInit,
      snrEwmaDb' = nextSnr,
      perPermille' = nextPer,
      awaitingUnicastAck' = false,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = nextPwr,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, nextPwr, nextLease,
        nextTier, 0, nextMisses, nextEwmaInit, nextSnr, nextPer,
        false, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      ),
      lastAction' = ActObserveMissedAck,
    }
  }

  // Dynamic regulatory sub-band ceiling update (e.g. EU868 `h1.4` +14 dBm <-> `h1.7` +27 dBm):
  // immediately clamps `currentPowerCb <= fullLegalPowerCb(newRegMaxCb)`. Preserves
  // `lastTxPowerCb` / `lastTxBypassed` / `lastTxCeilingCb` from the last actual TX.
  action updateRegCeilingTo(newRegMaxCb: int): bool = all {
    not(inDeepSleep),
    not(awaitingUnicastAck),
    newRegMaxCb != regMaxPowerCb,
    val newFull = fullLegalPowerCb(newRegMaxCb)
    val clampedPwr =
      if (isConcentratorPeer or consecutiveMisses >= FAIL_RESTORE_MISSES) newFull
      else clampPowerCb(currentPowerCb, newFull)
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = newRegMaxCb,
      currentPowerCb' = clampedPwr,
      leaseOverrideActive' = leaseOverrideActive,
      adrTier' = adrTier,
      goodFrames' = goodFrames,
      consecutiveMisses' = consecutiveMisses,
      ewmaInitialized' = ewmaInitialized,
      snrEwmaDb' = snrEwmaDb,
      perPermille' = perPermille,
      awaitingUnicastAck' = awaitingUnicastAck,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = clampedPwr,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, newRegMaxCb, clampedPwr, leaseOverrideActive,
        adrTier, goodFrames, consecutiveMisses, ewmaInitialized, snrEwmaDb, perPermille,
        awaitingUnicastAck, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      ),
      lastAction' = ActUpdateRegCeiling,
    }
  }

  action updateRegCeiling = {
    val target = if (regMaxPowerCb == REG_EU_H14_CB) REG_EU_H17_CB else REG_EU_H14_CB
    updateRegCeilingTo(target)
  }

  // Apply peer-negotiated `PhyLeaseBody.tx_pwr_dbm` (testing 0 dBm, +13 dBm odd, +30 dBm):
  // clamps strictly to `[MIN_POWER_CB, fullLegalPowerCb(regMaxPowerCb)]`, sets
  // `leaseOverrideActive = true`, and resets `goodFrames = 0` & `consecutiveMisses = 0`.
  action applyPhyLeasePowerWith(proposedCb: int): bool = all {
    not(inDeepSleep),
    not(awaitingUnicastAck),
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    val nextPwr =
      if (isConcentratorPeer) fullPwr
      else clampPowerCb(proposedCb, fullPwr)
    val nextLease = not(isConcentratorPeer)
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = nextPwr,
      leaseOverrideActive' = nextLease,
      adrTier' = adrTier,
      goodFrames' = 0,
      consecutiveMisses' = 0,
      ewmaInitialized' = ewmaInitialized,
      snrEwmaDb' = snrEwmaDb,
      perPermille' = perPermille,
      awaitingUnicastAck' = awaitingUnicastAck,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = nextPwr,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, nextPwr, nextLease,
        adrTier, 0, 0, ewmaInitialized, snrEwmaDb, perPermille,
        awaitingUnicastAck, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      ),
      lastAction' = ActApplyPhyLeasePower,
    }
  }

  action applyPhyLeasePower = {
    nondet propCb = oneOf(PHY_LEASE_PROPOSALS_CB)
    applyPhyLeasePowerWith(propCb)
  }

  // Link or lease timeout: immediately restore full legal power and clear volatile state.
  action timeoutRestore = all {
    not(inDeepSleep),
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = fullPwr,
      leaseOverrideActive' = false,
      adrTier' = ADR_TIER_BASE,
      goodFrames' = 0,
      consecutiveMisses' = 0,
      ewmaInitialized' = false,
      snrEwmaDb' = SNR_FLOOR_BASE_DB,
      perPermille' = 0,
      awaitingUnicastAck' = false,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = fullPwr,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, fullPwr, false,
        ADR_TIER_BASE, 0, 0, false, SNR_FLOOR_BASE_DB, 0,
        false, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      ),
      lastAction' = ActTimeoutRestore,
    }
  }

  // Switch active peer (`PEER_A <-> PEER_B`, optionally to/from an SX1302 concentrator):
  // atomically clears all volatile TPC/ADR/EWMA/lease state so prior peer margin never leaks.
  action switchPeerTo(nextConc: bool): bool = all {
    not(inDeepSleep),
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    val nextPeer = if (activePeer == PEER_A) PEER_B else PEER_A
    all {
      activePeer' = nextPeer,
      isConcentratorPeer' = nextConc,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = fullPwr,
      leaseOverrideActive' = false,
      adrTier' = ADR_TIER_BASE,
      goodFrames' = 0,
      consecutiveMisses' = 0,
      ewmaInitialized' = false,
      snrEwmaDb' = SNR_FLOOR_BASE_DB,
      perPermille' = 0,
      awaitingUnicastAck' = false,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = fullPwr,
      preStateSnap' = mkSnap(
        nextPeer, nextConc, regMaxPowerCb, fullPwr, false,
        ADR_TIER_BASE, 0, 0, false, SNR_FLOOR_BASE_DB, 0,
        false, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      ),
      lastAction' = ActSwitchPeer,
    }
  }

  action switchPeer = {
    nondet nextConc = oneOf(Set(false, true))
    switchPeerTo(nextConc)
  }

  // Entering `DeepSleep` atomically clears all volatile TPC/ADR/EWMA/lease state (`AGENTS.md` §5.4).
  action enterDeepSleep = all {
    not(inDeepSleep),
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = fullPwr,
      leaseOverrideActive' = false,
      adrTier' = ADR_TIER_BASE,
      goodFrames' = 0,
      consecutiveMisses' = 0,
      ewmaInitialized' = false,
      snrEwmaDb' = SNR_FLOOR_BASE_DB,
      perPermille' = 0,
      awaitingUnicastAck' = false,
      activeTxGen' = activeTxGen,
      inDeepSleep' = true,
      lastTxPowerCb' = fullPwr,
      lastTxBypassed' = false,
      lastTxCeilingCb' = fullPwr,
      prePowerCb' = fullPwr,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, fullPwr, false,
        ADR_TIER_BASE, 0, 0, false, SNR_FLOOR_BASE_DB, 0,
        false, activeTxGen, fullPwr, false, fullPwr
      ),
      lastAction' = ActEnterDeepSleep,
    }
  }

  // Waking from `DeepSleep` resumes at full legal power and base ADR tier.
  action wakeFromDeepSleep = all {
    inDeepSleep,
    val fullPwr = fullLegalPowerCb(regMaxPowerCb)
    all {
      activePeer' = activePeer,
      isConcentratorPeer' = isConcentratorPeer,
      regMaxPowerCb' = regMaxPowerCb,
      currentPowerCb' = fullPwr,
      leaseOverrideActive' = false,
      adrTier' = ADR_TIER_BASE,
      goodFrames' = 0,
      consecutiveMisses' = 0,
      ewmaInitialized' = false,
      snrEwmaDb' = SNR_FLOOR_BASE_DB,
      perPermille' = 0,
      awaitingUnicastAck' = false,
      activeTxGen' = activeTxGen,
      inDeepSleep' = false,
      lastTxPowerCb' = lastTxPowerCb,
      lastTxBypassed' = lastTxBypassed,
      lastTxCeilingCb' = lastTxCeilingCb,
      prePowerCb' = fullPwr,
      preStateSnap' = mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, fullPwr, false,
        ADR_TIER_BASE, 0, 0, false, SNR_FLOOR_BASE_DB, 0,
        false, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      ),
      lastAction' = ActWakeFromDeepSleep,
    }
  }

  // `cold_boot()` / `reset()` atomically clears all volatile TPC/ADR state from any mode.
  action coldBootReset = all {
    val fullPwr = fullLegalPowerCb(REG_EU_H14_CB)
    all {
      activePeer' = PEER_A,
      isConcentratorPeer' = false,
      regMaxPowerCb' = REG_EU_H14_CB,
      currentPowerCb' = fullPwr,
      leaseOverrideActive' = false,
      adrTier' = ADR_TIER_BASE,
      goodFrames' = 0,
      consecutiveMisses' = 0,
      ewmaInitialized' = false,
      snrEwmaDb' = SNR_FLOOR_BASE_DB,
      perPermille' = 0,
      awaitingUnicastAck' = false,
      activeTxGen' = 0,
      inDeepSleep' = false,
      lastTxPowerCb' = fullPwr,
      lastTxBypassed' = false,
      lastTxCeilingCb' = fullPwr,
      prePowerCb' = fullPwr,
      preStateSnap' = mkSnap(
        PEER_A, false, REG_EU_H14_CB, fullPwr, false, ADR_TIER_BASE,
        0, 0, false, SNR_FLOOR_BASE_DB, 0, false, 0, fullPwr, false, fullPwr
      ),
      lastAction' = ActColdBootReset,
    }
  }

  action step = any {
    emitUnicastTx,
    emitSafetyBypassTx,
    rejectTxAttempt,
    observeUplinkSnrAck,
    observeAckNoUplinkSnr,
    ignoreStaleOrWrongPeerAck,
    observeMissedAck,
    updateRegCeiling,
    applyPhyLeasePower,
    timeoutRestore,
    switchPeer,
    enterDeepSleep,
    wakeFromDeepSleep,
    coldBootReset,
  }

  // --- Invariants ---

  val inv_power_within_legal_bounds =
    currentPowerCb >= MIN_POWER_CB and
    currentPowerCb <= CONFIGURED_MAX_POWER_CB and
    currentPowerCb <= regMaxPowerCb and
    currentPowerCb <= fullLegalPowerCb(regMaxPowerCb)

  val inv_last_tx_power_legal =
    lastTxPowerCb >= MIN_POWER_CB and
    lastTxPowerCb <= lastTxCeilingCb and
    lastTxCeilingCb <= CONFIGURED_MAX_POWER_CB

  val inv_safety_bypass_always_full_power =
    lastTxBypassed implies (lastTxPowerCb == lastTxCeilingCb)

  val inv_hysteresis_counter_bounded =
    goodFrames >= 0 and goodFrames < HYSTERESIS_FRAMES

  val inv_misses_restore_full_power =
    consecutiveMisses >= 0 and
    consecutiveMisses <= FAIL_RESTORE_MISSES and
    ((consecutiveMisses >= FAIL_RESTORE_MISSES) implies (
      currentPowerCb == fullLegalPowerCb(regMaxPowerCb) and
      adrTier == ADR_TIER_BASE and
      not(leaseOverrideActive) and
      not(ewmaInitialized)
    ))

  val inv_deep_sleep_clears_volatile_tpc =
    inDeepSleep implies (
      currentPowerCb == fullLegalPowerCb(regMaxPowerCb) and
      adrTier == ADR_TIER_BASE and
      goodFrames == 0 and
      consecutiveMisses == 0 and
      not(ewmaInitialized) and
      not(leaseOverrideActive) and
      not(awaitingUnicastAck)
    )

  val inv_adr_tier_bounds =
    adrTier == ADR_TIER_BASE or adrTier == ADR_TIER_FAST

  val inv_step_grid_aligned =
    (not(leaseOverrideActive) and currentPowerCb > MIN_POWER_CB) implies
      ((fullLegalPowerCb(regMaxPowerCb) - currentPowerCb) % STEP_CB == 0)

  val inv_peer_and_reg_valid =
    (activePeer == PEER_A or activePeer == PEER_B) and
    (regMaxPowerCb == REG_EU_H14_CB or regMaxPowerCb == REG_EU_H17_CB) and
    (lastTxCeilingCb == fullLegalPowerCb(REG_EU_H14_CB) or
     lastTxCeilingCb == fullLegalPowerCb(REG_EU_H17_CB)) and
    activeTxGen >= 0 and activeTxGen < MAX_TX_GEN and
    perPermille >= 0 and perPermille <= 1000

  val inv_concentrator_peer_no_single_radio_stepdown =
    isConcentratorPeer implies (
      currentPowerCb == fullLegalPowerCb(regMaxPowerCb) and
      adrTier == ADR_TIER_BASE and
      goodFrames == 0 and
      not(leaseOverrideActive)
    )

  val inv_no_stepdown_without_uplink_margin_or_lease =
    ((lastAction == ActObserveAckNoUplinkSnr) implies (
      currentPowerCb == prePowerCb and goodFrames == 0
    )) and
    ((lastAction == ActObserveUplinkSnrAck and currentPowerCb < prePowerCb) implies (
      not(isConcentratorPeer) and
      snrEwmaDb >= tierFloorDb(adrTier) + SNR_MARGIN_DB and
      perPermille <= MAX_PER_PERMILLE
    ))

  val inv_low_snr_ack_steps_up_or_full =
    (lastAction == ActObserveUplinkSnrAck and
     not(isConcentratorPeer) and
     snrEwmaDb < SNR_FLOOR_BASE_DB + SNR_STEP_UP_MARGIN_DB) implies (
      adrTier == ADR_TIER_BASE and
      (prePowerCb == fullLegalPowerCb(regMaxPowerCb) or currentPowerCb > prePowerCb)
    )

  val inv_reset_and_switch_restore_full_power =
    (lastAction == ActTimeoutRestore or
     lastAction == ActSwitchPeer or
     lastAction == ActEnterDeepSleep or
     lastAction == ActWakeFromDeepSleep or
     lastAction == ActColdBootReset) implies (
      currentPowerCb == fullLegalPowerCb(regMaxPowerCb) and
      adrTier == ADR_TIER_BASE and
      goodFrames == 0 and
      consecutiveMisses == 0 and
      not(ewmaInitialized) and
      not(leaseOverrideActive) and
      not(awaitingUnicastAck)
    )

  val inv_rejected_or_stale_preserves_state =
    (lastAction == ActRejectTxAttempt or lastAction == ActIgnoreStaleOrWrongPeerAck) implies (
      preStateSnap == mkSnap(
        activePeer, isConcentratorPeer, regMaxPowerCb, currentPowerCb, leaseOverrideActive,
        adrTier, goodFrames, consecutiveMisses, ewmaInitialized, snrEwmaDb, perPermille,
        awaitingUnicastAck, activeTxGen, lastTxPowerCb, lastTxBypassed, lastTxCeilingCb
      )
    )

  val inv_all = all {
    inv_power_within_legal_bounds,
    inv_last_tx_power_legal,
    inv_safety_bypass_always_full_power,
    inv_hysteresis_counter_bounded,
    inv_misses_restore_full_power,
    inv_deep_sleep_clears_volatile_tpc,
    inv_adr_tier_bounds,
    inv_step_grid_aligned,
    inv_peer_and_reg_valid,
    inv_concentrator_peer_no_single_radio_stepdown,
    inv_no_stepdown_without_uplink_margin_or_lease,
    inv_low_snr_ack_steps_up_or_full,
    inv_reset_and_switch_restore_full_power,
    inv_rejected_or_stale_preserves_state,
  }

  // Non-vacuous witness covering ALL 15 TpcAction variants + proactive brownout step-up:
  //   1. Closed-loop TX->ACK (4x @ 28 qdb -> base-tier step-down 1400 -> 1200 cb)
  //   2. Stepped-down unicast TX + P0Sos safety-bypass TX at full legal power (1400 cb)
  //   3. Rejected TX attempt & stale/wrong-peer ACK (strict non-mutation via stateDigest)
  //   4. ACK without peer-reported uplink SNR (`adr_tpc_byte == 0` -> no step-down)
  //   5. 4x @ 48 qdb -> ADR promotion (`ADR_TIER_BASE -> ADR_TIER_FAST`, power held at 1200 cb)
  //   6. Brownout fade (`obsSnr = -8` qdb -> demotes ADR + proactively steps power UP 1200 -> 1400 cb)
  //   7. 4x @ 28 qdb -> step-down 1400 -> 1200 cb, then 2 missed ACKs -> immediate restore 1400 cb
  //   8. Dynamic EU868 sub-band switch (`h1.4` 1400 -> `h1.7` 2700 capped 2200 -> `PhyLease` 1300 -> `h1.4`)
  //   9. Timeout restore, peer switch to SX1302 concentrator (no step-down), DeepSleep & wake, coldBootReset.
  run witness_link_tpc_adr =
    init
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(7))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(7))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(7))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(7))
      .then(emitUnicastTx)
      .then(emitSafetyBypassTx)
      .then(rejectTxAttempt)
      .then(observeAckNoUplinkSnr)
      .then(ignoreStaleOrWrongPeerAck)
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(12))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(12))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(12))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(12))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(-2))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(-2))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(-2))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(7))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(7))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(7))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(7))
      .then(emitUnicastTx)
      .then(observeMissedAck)
      .then(emitUnicastTx)
      .then(observeMissedAck)
      .then(updateRegCeilingTo(REG_EU_H17_CB))
      .then(applyPhyLeasePowerWith(300))
      .then(updateRegCeilingTo(REG_EU_H14_CB))
      .then(timeoutRestore)
      .then(switchPeerTo(true))
      .then(emitUnicastTx)
      .then(observeUplinkSnrAckWith(12))
      .then(enterDeepSleep)
      .then(wakeFromDeepSleep)
      .then(coldBootReset)
}
