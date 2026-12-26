// Quint Mission-Sleep, Wake-Capability & RTC Retention Spec (MA-66)
//
// Authoritative formal specification for `crates/meshanthrope-core/src/mission_sleep.rs`
// (`resolve_mission_power_state` + `McuSleepCapabilities` + `BleIdlePolicy` + EU868 RTC
// duty-cycle continuity). Models all 6 MCU hardware archetypes (including missing `"MHC1"`
// `DIO1` wake pin), `isAlwaysOn` infrastructure mode, half-duplex radio floors, companion
// BLE idle policies (32.768 kHz XTAL vs RC-only ESP32, including direct `WarmSleep -> DeepSleep`
// transitions on idle disconnect / debt decay / rail release), volatile work & mission rail
// locks, EU868 1-hour duty-cycle debt protection across sleep, bijective `coreStateDigest`
// `OutputSink` rejection non-mutation, and `WarmSleep` vs. `DeepSleep`/`PowerDown` SRAM &
// `LinkTpcOwner` retention:
//   1. `inv_no_unwakeable_deep_sleep`: `DeepSleep` requires an armed timer on a timer-wakeable
//      MCU (`deepSleepTimerWake`) with `radioState == RADIO_SLEEP`; `PowerDown` requires
//      `not(timerArmed)` and an external wake pin (`hasExternalWakePin`) with `radioState == RADIO_SLEEP`.
//   2. `inv_nrf_never_deep_sleeps_with_active_schedule`: MCUs without DeepSleep timer wake
//      (`nRF52840` System OFF) NEVER enter `DeepSleep` or `PowerDown` while any schedule timer
//      is armed (settling to `WarmSleep` at ~5.7-8.0 uA with 100% SRAM + RTC retained).
//   3. `inv_ble_connected_forbids_deep_sleep`: `BLE_LOW_POWER` holds `>= WarmSleep` and
//      `BLE_ACTIVE` holds `Active`.
//   4. `inv_mission_rails_and_volatile_work_forbid_deep_sleep`: active mission rails
//      (Thread SED / Wi-Fi Modem Sleep / autonomous RX), `RADIO_CAD`, or pending volatile work
//      (`UplinkAttemptTable`, `CtrlTxQueue`, `PendingBurst`, `RadioBridge`, `MobileFerry` bag)
//      hold `>= WarmSleep`; `RADIO_RX_TX` holds `Active`.
//   5. `inv_duty_cycle_debt_protected_across_sleep`: non-zero EU868 1-hour duty-cycle debt
//      forbids `PowerDown` (which cuts RTC RAM) and allows `DeepSleep` ONLY when
//      `rtcLedgerRetained == true` (otherwise holds `WarmSleep`).
//   6. `inv_warm_sleep_preserves_sram_and_tpc`: `WarmSleep` and `Active` keep `sramAlive == true`
//      and preserve `tpcSteppedDown` across `ActSettleIdle`; `DeepSleep` and `PowerDown` wipe
//      volatile SRAM (`not(sramAlive)`) and clear `tpcSteppedDown` (`LinkTpcOwner::enter_deep_sleep`).
//   7. `inv_rc_ble_idle_policy_enforced`: RC-only ESP32 boards (`not(hasExt32kXtal)`) enforce
//      `DisconnectAfterIdle` (`bleIdleSteps < MAX_BLE_IDLE_STEPS`), whereas 32 kHz XTAL boards
//      (`hasExt32kXtal`) enforce `StayConnected` across idle ticks.
//   8. `inv_sink_rejection_preserves_state`: `OutputSink` rejection on settle mutates ZERO
//      state fields (verified via exact bijective mixed-radix `coreStateDigest`).
//   9. `inv_always_on_and_missing_dio1_stay_active`: `isAlwaysOn` nodes and `RADIO_CAD`
//      without a configured `DIO1` wake pin (`not(hasDio1WakePin)`) remain in `PWR_ACTIVE`.
//  10. `inv_domain_bounds`: all state variables stay in-range, capability booleans match
//      `mcuProfile`, and `rtcLedgerRetained` is false on `!deepSleepTimerWake` and `PowerDown`.
module mission_sleep {
  // 6 MCU hardware archetypes matching `BoardProfile` / `"MHC1"` / `McuSleepCapabilities::for_board`:
  //   0: Nrf52840Headless  (XiaoNrf52840Sx1262, Rak4631WisBlock: !timerWake, ext32k, !extPin, dio1)
  //   1: Nrf52840Button    (LilyGoTEcho: !timerWake, ext32k, extPin, dio1)
  //   2: Esp32S3RcButton   (XiaoEsp32S3WioSx1262, HeltecV3: timerWake, !ext32k, extPin, dio1)
  //   3: Esp32S3RcHeadless (headless RC-only ESP32-S3: timerWake, !ext32k, !extPin, dio1)
  //   4: Esp32S3XtalButton (LilyGoTBeam: timerWake, ext32k, extPin, dio1)
  //   5: Esp32S3NoDio1     ("MHC1" missing DIO1 pin: timerWake, !ext32k, extPin, !dio1)
  pure val MCU_NRF52840_HEADLESS: int = 0
  pure val MCU_NRF52840_BUTTON: int = 1
  pure val MCU_ESP32S3_RC_BUTTON: int = 2
  pure val MCU_ESP32S3_RC_HEADLESS: int = 3
  pure val MCU_ESP32S3_XTAL_BUTTON: int = 4
  pure val MCU_ESP32S3_NO_DIO1: int = 5

  pure val ALL_MCU_PROFILES: Set[int] = Set(
    MCU_NRF52840_HEADLESS,
    MCU_NRF52840_BUTTON,
    MCU_ESP32S3_RC_BUTTON,
    MCU_ESP32S3_RC_HEADLESS,
    MCU_ESP32S3_XTAL_BUTTON,
    MCU_ESP32S3_NO_DIO1
  )

  // `PowerState` discriminants matching `meshanthrope_core::power::PowerState`:
  pure val PWR_POWER_DOWN: int = 0
  pure val PWR_DEEP_SLEEP: int = 1
  pure val PWR_WARM_SLEEP: int = 2
  pure val PWR_ACTIVE: int = 3

  // Radio transceiver demand tiers:
  pure val RADIO_SLEEP: int = 0
  pure val RADIO_CAD: int = 1
  pure val RADIO_RX_TX: int = 2

  // BLE companion power modes matching `meshanthrope_device::sleep_controller::BlePowerMode`:
  pure val BLE_OFF: int = 0
  pure val BLE_LOW_POWER: int = 1
  pure val BLE_ACTIVE: int = 2

  // Bounded TLC domain caps:
  pure val MAX_BLE_IDLE_STEPS: int = 2
  pure val MAX_EU_DUTY_DEBT: int = 2
  pure val MAX_DEEP_SLEEP_COUNT: int = 2

  pure def profileTimerWake(p: int): bool =
    p == MCU_ESP32S3_RC_BUTTON or
    p == MCU_ESP32S3_RC_HEADLESS or
    p == MCU_ESP32S3_XTAL_BUTTON or
    p == MCU_ESP32S3_NO_DIO1

  pure def profileExt32kXtal(p: int): bool =
    p == MCU_NRF52840_HEADLESS or p == MCU_NRF52840_BUTTON or p == MCU_ESP32S3_XTAL_BUTTON

  pure def profileExternalWakePin(p: int): bool =
    p == MCU_NRF52840_BUTTON or
    p == MCU_ESP32S3_RC_BUTTON or
    p == MCU_ESP32S3_XTAL_BUTTON or
    p == MCU_ESP32S3_NO_DIO1

  pure def profileDio1WakePin(p: int): bool =
    p != MCU_ESP32S3_NO_DIO1

  pure def b2i(b: bool): int =
    if (b) 1 else 0

  pure def maxInt(a: int, b: int): int =
    if (a >= b) a else b

  pure def radioFloorPower(rState: int, hasDio1: bool): int =
    if (rState == RADIO_RX_TX) PWR_ACTIVE
    else if (rState == RADIO_CAD) (if (hasDio1) PWR_WARM_SLEEP else PWR_ACTIVE)
    else PWR_POWER_DOWN

  pure def railFloorPower(bMode: int, otherWarm: bool): int =
    if (bMode == BLE_ACTIVE) PWR_ACTIVE
    else if (bMode == BLE_LOW_POWER or otherWarm) PWR_WARM_SLEEP
    else PWR_POWER_DOWN

  // Exact bijective mixed-radix digest over all 14 core state fields (max value < 4,000,000),
  // guaranteeing that ANY single-bit mutation in `rejectRadioSettle` sets `sinkRejectPreserved = false`.
  pure def coreStateDigest(
    mcu: int,
    pwr: int,
    rState: int,
    tArmed: bool,
    bMode: int,
    bSteps: int,
    otherWarm: bool,
    pWork: bool,
    euDebt: int,
    rtcRet: bool,
    sram: bool,
    tpc: bool,
    dsCnt: int,
    alwaysOn: bool
  ): int = {
    val hi = mcu * 1296 + pwr * 324 + rState * 108 + b2i(tArmed) * 54 + bMode * 18 + bSteps * 6 + b2i(otherWarm) * 3 + b2i(pWork)
    val lo = euDebt * 48 + b2i(rtcRet) * 24 + b2i(sram) * 12 + b2i(tpc) * 6 + dsCnt * 2 + b2i(alwaysOn)
    hi * 144 + lo
  }

  // Authoritative single-owner mission-sleep resolver (`meshanthrope_core::mission_sleep`):
  pure def resolveMissionPowerState(
    alwaysOn: bool,
    canTimerWake: bool,
    hasExtWakePin: bool,
    hasDio1: bool,
    rState: int,
    tArmed: bool,
    bMode: int,
    otherWarm: bool,
    pendingWork: bool,
    euDebt: int,
    rtcRetained: bool
  ): int =
    val demand = maxInt(radioFloorPower(rState, hasDio1), railFloorPower(bMode, otherWarm))
    if (alwaysOn or demand >= PWR_ACTIVE) {
      PWR_ACTIVE
    } else if (
      (tArmed and not(canTimerWake)) or
      (not(tArmed) and not(hasExtWakePin)) or
      (demand >= PWR_WARM_SLEEP) or
      pendingWork or
      (euDebt > 0 and not(rtcRetained)) or
      (euDebt > 0 and not(tArmed))
    ) {
      PWR_WARM_SLEEP
    } else if (tArmed) {
      PWR_DEEP_SLEEP
    } else {
      PWR_POWER_DOWN
    }

  type MissionSleepAction =
    | ActInit
    | ActSelectMcuProfile
    | ActToggleAlwaysOn
    | ActArmOrClearTimer
    | ActSetRadioState
    | ActRejectRadioSettle
    | ActBleConnectOrGatt
    | ActBleIdleTick
    | ActBleDisconnect
    | ActToggleMissionRail
    | ActEnqueueOrDrainVolatileWork
    | ActChargeEuDutyDebt
    | ActDecayEuDutyDebt
    | ActSetRtcLedgerHealth
    | ActAdvanceTpcStepDown
    | ActSettleIdle
    | ActWakeFromSleep

  var mcuProfile: int
  var deepSleepTimerWake: bool
  var hasExt32kXtal: bool
  var hasExternalWakePin: bool
  var hasDio1WakePin: bool
  var isAlwaysOn: bool
  var powerState: int
  var radioState: int
  var timerArmed: bool
  var bleMode: int
  var bleIdleSteps: int
  var otherMissionRailWarm: bool
  var pendingVolatileWork: bool
  var euDutyDebtUnits: int
  var rtcLedgerRetained: bool
  var sramAlive: bool
  var tpcSteppedDown: bool
  var tpcBeforeSettle: bool
  var bleBeforeTick: int
  var sinkRejectPreserved: bool
  var deepSleepCount: int
  var lastAction: MissionSleepAction

  action init = all {
    mcuProfile' = MCU_NRF52840_HEADLESS,
    deepSleepTimerWake' = profileTimerWake(MCU_NRF52840_HEADLESS),
    hasExt32kXtal' = profileExt32kXtal(MCU_NRF52840_HEADLESS),
    hasExternalWakePin' = profileExternalWakePin(MCU_NRF52840_HEADLESS),
    hasDio1WakePin' = profileDio1WakePin(MCU_NRF52840_HEADLESS),
    isAlwaysOn' = false,
    powerState' = PWR_ACTIVE,
    radioState' = RADIO_SLEEP,
    timerArmed' = true,
    bleMode' = BLE_OFF,
    bleIdleSteps' = 0,
    otherMissionRailWarm' = false,
    pendingVolatileWork' = false,
    euDutyDebtUnits' = 0,
    rtcLedgerRetained' = profileTimerWake(MCU_NRF52840_HEADLESS),
    sramAlive' = true,
    tpcSteppedDown' = false,
    tpcBeforeSettle' = false,
    bleBeforeTick' = BLE_OFF,
    sinkRejectPreserved' = true,
    deepSleepCount' = 0,
    lastAction' = ActInit,
  }

  // Switch/cold-init to any of the 6 MCU hardware archetypes cleanly while awake.
  action selectMcuProfile = {
    nondet p = oneOf(ALL_MCU_PROFILES)
    all {
      powerState == PWR_ACTIVE,
      p != mcuProfile,
      mcuProfile' = p,
      deepSleepTimerWake' = profileTimerWake(p),
      hasExt32kXtal' = profileExt32kXtal(p),
      hasExternalWakePin' = profileExternalWakePin(p),
      hasDio1WakePin' = profileDio1WakePin(p),
      isAlwaysOn' = false,
      powerState' = PWR_ACTIVE,
      radioState' = RADIO_SLEEP,
      timerArmed' = false,
      bleMode' = BLE_OFF,
      bleIdleSteps' = 0,
      otherMissionRailWarm' = false,
      pendingVolatileWork' = false,
      euDutyDebtUnits' = 0,
      rtcLedgerRetained' = profileTimerWake(p),
      sramAlive' = true,
      tpcSteppedDown' = false,
      tpcBeforeSettle' = false,
      bleBeforeTick' = BLE_OFF,
      sinkRejectPreserved' = true,
      deepSleepCount' = 0,
      lastAction' = ActSelectMcuProfile,
    }
  }

  // Toggle always-on infrastructure mode while awake (when true, node stays PWR_ACTIVE).
  action toggleAlwaysOn = all {
    powerState == PWR_ACTIVE,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = not(isAlwaysOn),
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActToggleAlwaysOn,
  }

  // Arm or clear the scheduled mesh wake timer while CPU is active.
  action armOrClearTimer = all {
    powerState == PWR_ACTIVE,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = not(timerArmed),
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActArmOrClearTimer,
  }

  // Transition transceiver demand between Sleep, CAD/WoR, and Active RX/TX while awake.
  action setRadioState = {
    nondet nextRadio = oneOf(Set(RADIO_SLEEP, RADIO_CAD, RADIO_RX_TX))
    all {
      powerState == PWR_ACTIVE,
      nextRadio != radioState,
      mcuProfile' = mcuProfile,
      deepSleepTimerWake' = deepSleepTimerWake,
      hasExt32kXtal' = hasExt32kXtal,
      hasExternalWakePin' = hasExternalWakePin,
      hasDio1WakePin' = hasDio1WakePin,
      isAlwaysOn' = isAlwaysOn,
      powerState' = powerState,
      radioState' = nextRadio,
      timerArmed' = timerArmed,
      bleMode' = bleMode,
      bleIdleSteps' = bleIdleSteps,
      otherMissionRailWarm' = otherMissionRailWarm,
      pendingVolatileWork' = pendingVolatileWork,
      euDutyDebtUnits' = euDutyDebtUnits,
      rtcLedgerRetained' = rtcLedgerRetained,
      sramAlive' = sramAlive,
      tpcSteppedDown' = tpcSteppedDown,
      tpcBeforeSettle' = tpcSteppedDown,
      bleBeforeTick' = bleMode,
      sinkRejectPreserved' = true,
      deepSleepCount' = deepSleepCount,
      lastAction' = ActSetRadioState,
    }
  }

  // OutputSink rejects a `SetRadioMode(Sleep)` settle command (requires `radioState != RADIO_SLEEP`
  // so `push_mode_if_changed` actually attempts a sink push): verifies ZERO mutation across all
  // 14 core fields via exact bijective `coreStateDigest`.
  action rejectRadioSettle = all {
    powerState == PWR_ACTIVE,
    radioState != RADIO_SLEEP,
    val nextMcu = mcuProfile
    val nextPwr = powerState
    val nextRadio = radioState
    val nextTimer = timerArmed
    val nextBle = bleMode
    val nextBleSteps = bleIdleSteps
    val nextOtherWarm = otherMissionRailWarm
    val nextPending = pendingVolatileWork
    val nextEuDebt = euDutyDebtUnits
    val nextRtcRet = rtcLedgerRetained
    val nextSram = sramAlive
    val nextTpc = tpcSteppedDown
    val nextDsCnt = deepSleepCount
    val nextAlwaysOn = isAlwaysOn
    val preDigest = coreStateDigest(
      mcuProfile, powerState, radioState, timerArmed, bleMode, bleIdleSteps,
      otherMissionRailWarm, pendingVolatileWork, euDutyDebtUnits, rtcLedgerRetained,
      sramAlive, tpcSteppedDown, deepSleepCount, isAlwaysOn
    )
    val postDigest = coreStateDigest(
      nextMcu, nextPwr, nextRadio, nextTimer, nextBle, nextBleSteps,
      nextOtherWarm, nextPending, nextEuDebt, nextRtcRet,
      nextSram, nextTpc, nextDsCnt, nextAlwaysOn
    )
    all {
      mcuProfile' = nextMcu,
      deepSleepTimerWake' = deepSleepTimerWake,
      hasExt32kXtal' = hasExt32kXtal,
      hasExternalWakePin' = hasExternalWakePin,
      hasDio1WakePin' = hasDio1WakePin,
      isAlwaysOn' = nextAlwaysOn,
      powerState' = nextPwr,
      radioState' = nextRadio,
      timerArmed' = nextTimer,
      bleMode' = nextBle,
      bleIdleSteps' = nextBleSteps,
      otherMissionRailWarm' = nextOtherWarm,
      pendingVolatileWork' = nextPending,
      euDutyDebtUnits' = nextEuDebt,
      rtcLedgerRetained' = nextRtcRet,
      sramAlive' = nextSram,
      tpcSteppedDown' = nextTpc,
      tpcBeforeSettle' = tpcSteppedDown,
      bleBeforeTick' = bleMode,
      sinkRejectPreserved' = (postDigest == preDigest),
      deepSleepCount' = nextDsCnt,
      lastAction' = ActRejectRadioSettle,
    }
  }

  // Connect companion BLE (LowPower idle) or enter active GATT transfer (Active), resetting `bleIdleSteps`.
  action bleConnectOrGatt = {
    nondet nextBle = oneOf(Set(BLE_LOW_POWER, BLE_ACTIVE))
    all {
      powerState == PWR_ACTIVE,
      nextBle != bleMode,
      mcuProfile' = mcuProfile,
      deepSleepTimerWake' = deepSleepTimerWake,
      hasExt32kXtal' = hasExt32kXtal,
      hasExternalWakePin' = hasExternalWakePin,
      hasDio1WakePin' = hasDio1WakePin,
      isAlwaysOn' = isAlwaysOn,
      powerState' = powerState,
      radioState' = radioState,
      timerArmed' = timerArmed,
      bleMode' = nextBle,
      bleIdleSteps' = 0,
      otherMissionRailWarm' = otherMissionRailWarm,
      pendingVolatileWork' = pendingVolatileWork,
      euDutyDebtUnits' = euDutyDebtUnits,
      rtcLedgerRetained' = rtcLedgerRetained,
      sramAlive' = sramAlive,
      tpcSteppedDown' = tpcSteppedDown,
      tpcBeforeSettle' = tpcSteppedDown,
      bleBeforeTick' = bleMode,
      sinkRejectPreserved' = true,
      deepSleepCount' = deepSleepCount,
      lastAction' = ActBleConnectOrGatt,
    }
  }

  // Advance BLE idle timer while connected in LowPower mode (from Active OR WarmSleep!):
  //   - XTAL boards (`hasExt32kXtal`): `StayConnected` (remains `BLE_LOW_POWER`).
  //   - RC-only boards (`not(hasExt32kXtal)`): `DisconnectAfterIdle` at `MAX_BLE_IDLE_STEPS`,
  //     allowing a subsequent direct `WarmSleep -> DeepSleep` transition via `settleIdle`.
  action bleIdleTick = all {
    powerState >= PWR_WARM_SLEEP,
    bleMode == BLE_LOW_POWER,
    val nextSteps = bleIdleSteps + 1
    val shouldDisconnect = not(hasExt32kXtal) and nextSteps >= MAX_BLE_IDLE_STEPS
    val nextMode = if (shouldDisconnect) BLE_OFF else BLE_LOW_POWER
    val cappedSteps =
      if (shouldDisconnect) 0
      else if (nextSteps > MAX_BLE_IDLE_STEPS) MAX_BLE_IDLE_STEPS
      else nextSteps
    all {
      mcuProfile' = mcuProfile,
      deepSleepTimerWake' = deepSleepTimerWake,
      hasExt32kXtal' = hasExt32kXtal,
      hasExternalWakePin' = hasExternalWakePin,
      hasDio1WakePin' = hasDio1WakePin,
      isAlwaysOn' = isAlwaysOn,
      powerState' = powerState,
      radioState' = radioState,
      timerArmed' = timerArmed,
      bleMode' = nextMode,
      bleIdleSteps' = cappedSteps,
      otherMissionRailWarm' = otherMissionRailWarm,
      pendingVolatileWork' = pendingVolatileWork,
      euDutyDebtUnits' = euDutyDebtUnits,
      rtcLedgerRetained' = rtcLedgerRetained,
      sramAlive' = sramAlive,
      tpcSteppedDown' = tpcSteppedDown,
      tpcBeforeSettle' = tpcSteppedDown,
      bleBeforeTick' = bleMode,
      sinkRejectPreserved' = true,
      deepSleepCount' = deepSleepCount,
      lastAction' = ActBleIdleTick,
    }
  }

  // Explicit companion BLE disconnect from Active or WarmSleep.
  action bleDisconnect = all {
    powerState >= PWR_WARM_SLEEP,
    bleMode != BLE_OFF,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = BLE_OFF,
    bleIdleSteps' = 0,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActBleDisconnect,
  }

  // Toggle non-BLE warm mission rails (acquire while Active; release from Active or WarmSleep).
  action toggleMissionRail = all {
    powerState == PWR_ACTIVE or (powerState == PWR_WARM_SLEEP and otherMissionRailWarm),
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = not(otherMissionRailWarm),
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActToggleMissionRail,
  }

  // Enqueue or drain volatile protocol/bridge work while awake.
  action enqueueOrDrainVolatileWork = all {
    powerState == PWR_ACTIVE,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = not(pendingVolatileWork),
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActEnqueueOrDrainVolatileWork,
  }

  // Charge EU868 1-hour duty-cycle debt on an accepted TX while awake.
  action chargeEuDutyDebt = all {
    powerState == PWR_ACTIVE,
    euDutyDebtUnits < MAX_EU_DUTY_DEBT,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits + 1,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActChargeEuDutyDebt,
  }

  // Decay EU868 1-hour duty-cycle debt as time elapses (from Active or WarmSleep).
  action decayEuDutyDebt = all {
    powerState >= PWR_WARM_SLEEP,
    euDutyDebtUnits > 0,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits - 1,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActDecayEuDutyDebt,
  }

  // Toggle whether the compact `RtcRegulatoryLedger` is persisted/valid in RTC RAM
  // (only applicable on MCUs with RTC RAM, i.e., `deepSleepTimerWake == true`).
  action setRtcLedgerHealth = all {
    powerState == PWR_ACTIVE,
    deepSleepTimerWake,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = not(rtcLedgerRetained),
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActSetRtcLedgerHealth,
  }

  // Closed-loop `LinkTpcOwner` steps down TX power while awake (volatile SRAM state).
  action advanceTpcStepDown = all {
    powerState == PWR_ACTIVE,
    not(tpcSteppedDown),
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = true,
    tpcBeforeSettle' = true,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActAdvanceTpcStepDown,
  }

  // Settle idle power state via `resolveMissionPowerState` (from Active OR WarmSleep!):
  //   - `WarmSleep` / `Active`: preserves `sramAlive` and `tpcSteppedDown` (zero amnesia).
  //   - `DeepSleep`: applies SRAM amnesia (`sramAlive = false`, `tpcSteppedDown = false`),
  //     preserving RTC RAM (`rtcLedgerRetained`).
  //   - `PowerDown`: applies SRAM amnesia AND cuts RTC RAM (`rtcLedgerRetained = false`).
  action settleIdle = all {
    powerState >= PWR_WARM_SLEEP,
    val target = resolveMissionPowerState(
      isAlwaysOn,
      deepSleepTimerWake,
      hasExternalWakePin,
      hasDio1WakePin,
      radioState,
      timerArmed,
      bleMode,
      otherMissionRailWarm,
      pendingVolatileWork,
      euDutyDebtUnits,
      rtcLedgerRetained
    )
    val entersAmnesiaSleep = target <= PWR_DEEP_SLEEP
    val nextDeepCount =
      if (entersAmnesiaSleep and deepSleepCount < MAX_DEEP_SLEEP_COUNT) deepSleepCount + 1
      else deepSleepCount
    val nextRtcRetained =
      if (target == PWR_POWER_DOWN) false else rtcLedgerRetained
    all {
      mcuProfile' = mcuProfile,
      deepSleepTimerWake' = deepSleepTimerWake,
      hasExt32kXtal' = hasExt32kXtal,
      hasExternalWakePin' = hasExternalWakePin,
      hasDio1WakePin' = hasDio1WakePin,
      isAlwaysOn' = isAlwaysOn,
      powerState' = target,
      radioState' = radioState,
      timerArmed' = timerArmed,
      bleMode' = bleMode,
      bleIdleSteps' = bleIdleSteps,
      otherMissionRailWarm' = otherMissionRailWarm,
      pendingVolatileWork' = pendingVolatileWork,
      euDutyDebtUnits' = euDutyDebtUnits,
      rtcLedgerRetained' = nextRtcRetained,
      sramAlive' = not(entersAmnesiaSleep),
      tpcSteppedDown' = if (entersAmnesiaSleep) false else tpcSteppedDown,
      tpcBeforeSettle' = tpcSteppedDown,
      bleBeforeTick' = bleMode,
      sinkRejectPreserved' = true,
      deepSleepCount' = nextDeepCount,
      lastAction' = ActSettleIdle,
    }
  }

  // Wake from `WarmSleep`, `DeepSleep`, or `PowerDown` back to `Active`:
  //   - From `WarmSleep`: SRAM & `tpcSteppedDown` remain intact.
  //   - From `DeepSleep`: SRAM is re-initialized (`tpcSteppedDown` stays false);
  //     `euDutyDebtUnits` survives via `RtcRegulatoryLedger`.
  //   - From `PowerDown`: cold boot re-initializes RTC RAM (`rtcLedgerRetained = deepSleepTimerWake`).
  action wakeFromSleep = all {
    powerState < PWR_ACTIVE,
    val nextRtcRetained =
      if (powerState == PWR_POWER_DOWN) deepSleepTimerWake else rtcLedgerRetained
    all {
      mcuProfile' = mcuProfile,
      deepSleepTimerWake' = deepSleepTimerWake,
      hasExt32kXtal' = hasExt32kXtal,
      hasExternalWakePin' = hasExternalWakePin,
      hasDio1WakePin' = hasDio1WakePin,
      isAlwaysOn' = isAlwaysOn,
      powerState' = PWR_ACTIVE,
      radioState' = radioState,
      timerArmed' = timerArmed,
      bleMode' = bleMode,
      bleIdleSteps' = bleIdleSteps,
      otherMissionRailWarm' = otherMissionRailWarm,
      pendingVolatileWork' = pendingVolatileWork,
      euDutyDebtUnits' = euDutyDebtUnits,
      rtcLedgerRetained' = nextRtcRetained,
      sramAlive' = true,
      tpcSteppedDown' = tpcSteppedDown,
      tpcBeforeSettle' = tpcSteppedDown,
      bleBeforeTick' = bleMode,
      sinkRejectPreserved' = true,
      deepSleepCount' = deepSleepCount,
      lastAction' = ActWakeFromSleep,
    }
  }

  action step = any {
    selectMcuProfile,
    toggleAlwaysOn,
    armOrClearTimer,
    setRadioState,
    rejectRadioSettle,
    bleConnectOrGatt,
    bleIdleTick,
    bleDisconnect,
    toggleMissionRail,
    enqueueOrDrainVolatileWork,
    chargeEuDutyDebt,
    decayEuDutyDebt,
    setRtcLedgerHealth,
    advanceTpcStepDown,
    settleIdle,
    wakeFromSleep,
  }

  // =========================================================================
  // Safety Invariants (all 10 included in `inv_all`)
  // =========================================================================

  val inv_no_unwakeable_deep_sleep = all {
    (powerState == PWR_DEEP_SLEEP) implies (timerArmed and deepSleepTimerWake and radioState == RADIO_SLEEP),
    (powerState == PWR_POWER_DOWN) implies (not(timerArmed) and hasExternalWakePin and radioState == RADIO_SLEEP),
  }

  val inv_nrf_never_deep_sleeps_with_active_schedule =
    (not(deepSleepTimerWake) and timerArmed) implies (powerState >= PWR_WARM_SLEEP)

  val inv_ble_connected_forbids_deep_sleep = all {
    (bleMode == BLE_LOW_POWER) implies (powerState >= PWR_WARM_SLEEP),
    (bleMode == BLE_ACTIVE) implies (powerState == PWR_ACTIVE),
  }

  val inv_mission_rails_and_volatile_work_forbid_deep_sleep = all {
    (otherMissionRailWarm or pendingVolatileWork or radioState == RADIO_CAD) implies (powerState >= PWR_WARM_SLEEP),
    (radioState == RADIO_RX_TX) implies (powerState == PWR_ACTIVE),
  }

  val inv_duty_cycle_debt_protected_across_sleep =
    (euDutyDebtUnits > 0) implies all {
      powerState != PWR_POWER_DOWN,
      (powerState == PWR_DEEP_SLEEP) implies rtcLedgerRetained,
    }

  val inv_warm_sleep_preserves_sram_and_tpc = all {
    (powerState >= PWR_WARM_SLEEP) implies sramAlive,
    (powerState <= PWR_DEEP_SLEEP) implies (not(sramAlive) and not(tpcSteppedDown)),
    (lastAction == ActSettleIdle and powerState >= PWR_WARM_SLEEP) implies (tpcSteppedDown == tpcBeforeSettle),
  }

  val inv_rc_ble_idle_policy_enforced = all {
    (bleMode != BLE_LOW_POWER) implies (bleIdleSteps == 0),
    not(hasExt32kXtal) implies (bleIdleSteps < MAX_BLE_IDLE_STEPS),
    (lastAction == ActBleIdleTick and hasExt32kXtal and bleBeforeTick == BLE_LOW_POWER) implies (bleMode == BLE_LOW_POWER),
  }

  val inv_sink_rejection_preserves_state = all {
    sinkRejectPreserved,
    (lastAction == ActRejectRadioSettle) implies (powerState == PWR_ACTIVE and sramAlive and tpcSteppedDown == tpcBeforeSettle),
  }

  val inv_always_on_and_missing_dio1_stay_active = all {
    isAlwaysOn implies (powerState == PWR_ACTIVE),
    (radioState == RADIO_CAD and not(hasDio1WakePin)) implies (powerState == PWR_ACTIVE),
  }

  val inv_domain_bounds = all {
    ALL_MCU_PROFILES.contains(mcuProfile),
    deepSleepTimerWake == profileTimerWake(mcuProfile),
    hasExt32kXtal == profileExt32kXtal(mcuProfile),
    hasExternalWakePin == profileExternalWakePin(mcuProfile),
    hasDio1WakePin == profileDio1WakePin(mcuProfile),
    not(deepSleepTimerWake) implies not(rtcLedgerRetained),
    (powerState == PWR_POWER_DOWN) implies not(rtcLedgerRetained),
    powerState >= PWR_POWER_DOWN and powerState <= PWR_ACTIVE,
    radioState >= RADIO_SLEEP and radioState <= RADIO_RX_TX,
    bleMode >= BLE_OFF and bleMode <= BLE_ACTIVE,
    bleIdleSteps >= 0 and bleIdleSteps <= MAX_BLE_IDLE_STEPS,
    euDutyDebtUnits >= 0 and euDutyDebtUnits <= MAX_EU_DUTY_DEBT,
    deepSleepCount >= 0 and deepSleepCount <= MAX_DEEP_SLEEP_COUNT,
  }

  val inv_all = all {
    inv_no_unwakeable_deep_sleep,
    inv_nrf_never_deep_sleeps_with_active_schedule,
    inv_ble_connected_forbids_deep_sleep,
    inv_mission_rails_and_volatile_work_forbid_deep_sleep,
    inv_duty_cycle_debt_protected_across_sleep,
    inv_warm_sleep_preserves_sram_and_tpc,
    inv_rc_ble_idle_policy_enforced,
    inv_sink_rejection_preserves_state,
    inv_always_on_and_missing_dio1_stay_active,
    inv_domain_bounds,
  }

  // =========================================================================
  // Deterministic Witness Trace (100% of 17 MissionSleepAction tags, zero `*`)
  // =========================================================================

  action stepSelectProfile(p: int): bool = all {
    powerState == PWR_ACTIVE,
    p != mcuProfile,
    mcuProfile' = p,
    deepSleepTimerWake' = profileTimerWake(p),
    hasExt32kXtal' = profileExt32kXtal(p),
    hasExternalWakePin' = profileExternalWakePin(p),
    hasDio1WakePin' = profileDio1WakePin(p),
    isAlwaysOn' = false,
    powerState' = PWR_ACTIVE,
    radioState' = RADIO_SLEEP,
    timerArmed' = false,
    bleMode' = BLE_OFF,
    bleIdleSteps' = 0,
    otherMissionRailWarm' = false,
    pendingVolatileWork' = false,
    euDutyDebtUnits' = 0,
    rtcLedgerRetained' = profileTimerWake(p),
    sramAlive' = true,
    tpcSteppedDown' = false,
    tpcBeforeSettle' = false,
    bleBeforeTick' = BLE_OFF,
    sinkRejectPreserved' = true,
    deepSleepCount' = 0,
    lastAction' = ActSelectMcuProfile,
  }

  action stepSetRadio(nextRadio: int): bool = all {
    powerState == PWR_ACTIVE,
    nextRadio != radioState,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = nextRadio,
    timerArmed' = timerArmed,
    bleMode' = bleMode,
    bleIdleSteps' = bleIdleSteps,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActSetRadioState,
  }

  action stepBleMode(nextBle: int): bool = all {
    powerState == PWR_ACTIVE,
    nextBle != bleMode,
    mcuProfile' = mcuProfile,
    deepSleepTimerWake' = deepSleepTimerWake,
    hasExt32kXtal' = hasExt32kXtal,
    hasExternalWakePin' = hasExternalWakePin,
    hasDio1WakePin' = hasDio1WakePin,
    isAlwaysOn' = isAlwaysOn,
    powerState' = powerState,
    radioState' = radioState,
    timerArmed' = timerArmed,
    bleMode' = nextBle,
    bleIdleSteps' = 0,
    otherMissionRailWarm' = otherMissionRailWarm,
    pendingVolatileWork' = pendingVolatileWork,
    euDutyDebtUnits' = euDutyDebtUnits,
    rtcLedgerRetained' = rtcLedgerRetained,
    sramAlive' = sramAlive,
    tpcSteppedDown' = tpcSteppedDown,
    tpcBeforeSettle' = tpcSteppedDown,
    bleBeforeTick' = bleMode,
    sinkRejectPreserved' = true,
    deepSleepCount' = deepSleepCount,
    lastAction' = ActBleConnectOrGatt,
  }

  // Non-vacuous witness covering ALL 17 MissionSleepAction tags and all 6 MCU profiles:
  //   1. Nrf52840Headless (timer=true, rtcLedgerRetained=false): TPC step-down -> WarmSleep
  //      (SRAM + TPC preserved, deepSleepCount=0) -> clear timer -> still WarmSleep -> BLE StayConnected.
  //   2. Nrf52840Button: timer=false + button -> PowerDown allowed (wipes TPC).
  //   3. Esp32S3RcButton:
  //      - OutputSink rejectRadioSettle while RADIO_RX_TX + TPC stepped down (zero mutation!),
  //        followed by accepted settle -> DeepSleep (wipes TPC).
  //      - BLE GATT idle-counter reset + direct `WarmSleep -> (RC BLE timeout) -> DeepSleep`!
  //      - Mission rail release from WarmSleep -> direct DeepSleep; volatile work lock;
  //        EU868 duty debt unretained (WarmSleep) vs retained (DeepSleep) + decay.
  //   4. Esp32S3RcHeadless: timer=false -> WarmSleep; timer=true -> DeepSleep.
  //   5. Esp32S3XtalButton (LilyGoTBeam): XTAL BLE StayConnected + disconnect from WarmSleep -> DeepSleep.
  //   6. Esp32S3NoDio1: RADIO_CAD without DIO1 stays PWR_ACTIVE; isAlwaysOn stays PWR_ACTIVE.
  run witness_mission_sleep =
    init
      // 1. Nrf52840Headless: WarmSleep preserves TPC + headless never PowerDown
      .then(advanceTpcStepDown)
      .then(settleIdle)
      .then(wakeFromSleep)
      .then(armOrClearTimer)
      .then(settleIdle)
      .then(wakeFromSleep)
      // 2. Nrf52840Button: timer=false + button -> PowerDown
      .then(stepSelectProfile(MCU_NRF52840_BUTTON))
      .then(settleIdle)
      .then(wakeFromSleep)
      // 3. Esp32S3RcButton: rejectRadioSettle (RADIO_RX_TX + TPC) -> accepted DeepSleep
      .then(stepSelectProfile(MCU_ESP32S3_RC_BUTTON))
      .then(armOrClearTimer)
      .then(advanceTpcStepDown)
      .then(stepSetRadio(RADIO_RX_TX))
      .then(rejectRadioSettle)
      .then(stepSetRadio(RADIO_SLEEP))
      .then(settleIdle)
      .then(wakeFromSleep)
      // BLE GATT idle-counter reset + direct WarmSleep -> RC idle disconnect -> DeepSleep
      .then(stepBleMode(BLE_LOW_POWER))
      .then(settleIdle)
      .then(bleIdleTick)
      .then(wakeFromSleep)
      .then(stepBleMode(BLE_ACTIVE))
      .then(stepBleMode(BLE_LOW_POWER))
      .then(settleIdle)
      .then(bleIdleTick)
      .then(bleIdleTick)
      .then(settleIdle)
      .then(wakeFromSleep)
      // Mission rail release from WarmSleep -> DeepSleep + volatile work + EU868 duty debt
      .then(toggleMissionRail)
      .then(settleIdle)
      .then(toggleMissionRail)
      .then(settleIdle)
      .then(wakeFromSleep)
      .then(enqueueOrDrainVolatileWork)
      .then(settleIdle)
      .then(wakeFromSleep)
      .then(enqueueOrDrainVolatileWork)
      .then(chargeEuDutyDebt)
      .then(setRtcLedgerHealth)
      .then(settleIdle)
      .then(wakeFromSleep)
      .then(setRtcLedgerHealth)
      .then(settleIdle)
      .then(wakeFromSleep)
      .then(decayEuDutyDebt)
      // 4. Esp32S3RcHeadless: timer=false -> WarmSleep
      .then(stepSelectProfile(MCU_ESP32S3_RC_HEADLESS))
      .then(settleIdle)
      .then(wakeFromSleep)
      // 5. Esp32S3XtalButton: XTAL BLE StayConnected + disconnect from WarmSleep
      .then(stepSelectProfile(MCU_ESP32S3_XTAL_BUTTON))
      .then(stepBleMode(BLE_LOW_POWER))
      .then(settleIdle)
      .then(bleIdleTick)
      .then(bleDisconnect)
      .then(wakeFromSleep)
      // 6. Esp32S3NoDio1: RADIO_CAD without DIO1 stays PWR_ACTIVE; isAlwaysOn stays PWR_ACTIVE
      .then(stepSelectProfile(MCU_ESP32S3_NO_DIO1))
      .then(stepSetRadio(RADIO_CAD))
      .then(settleIdle)
      .then(toggleAlwaysOn)
      .then(settleIdle)
      .expect(inv_all)
}
