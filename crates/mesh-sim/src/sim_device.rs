//! Simulated device wrapper (`SimDevice`) driving `meshanthrope-device` sleep states,
//! `RadioBridge`, `BatterySamplerPolicy`, `RtcMarginEstimator` + `RtcMarginRetention`,
//! clock selection (`Xtal32k` vs. `InternalRc` + RC calibration), `CpuClockProfile`
//! (`LowMhz` vs. `HighMhz`), standalone quiet-interval maintenance wakes, and Rodie-style
//! forced-awake `WakeScheduler` job packing uniformly across all protocols inside `mesh-sim`.

use meshanthrope_core::agent::{NodeOutput, OutputSink, RadioMode, TxId};
use meshanthrope_core::boards::{BoardTarget, McuSleepCapabilities};
use meshanthrope_core::power::PowerState;
use meshanthrope_core::rtc_margin::{
    Confidence, Coverage, RtcMarginEstimator, RtcPolicy, DEFAULT_OBSERVE_MAX_GAP_MS,
};
use meshanthrope_device::battery::BatterySamplerPolicy;
use meshanthrope_device::cadence::BleCompanionController;
use meshanthrope_device::clocks::{
    plan_sleep_clocks, BoardClocks, BoardClocksTargetExt, CpuClockBoardExt, CpuClockProfile,
    SleepClockState, XtalProbeOutcome, RC_CAL_HOOK_ID, RC_CAL_INTERVAL_MS,
    RTC_CLOCK_RETENTION_WORDS,
};
use meshanthrope_device::radio_bridge::{DriverCommand, RadioBridge};
use meshanthrope_device::retention::{RtcMarginRetention, RTC_MARGIN_RETENTION_WORDS};
use meshanthrope_device::sleep_controller::{
    BlePowerMode, BoardPowerPlan, PowerRail, RailDemand, SleepController,
};
use meshanthrope_device::sleep_lock::{ActiveWindowTracker, SleepLock, SleepLockPowerExt};
use meshanthrope_device::wake_hooks::{HookSpec, WakePhase, WakeQueue, WakeScheduler};

const BAT_OCV_HOOK_ID: u8 = 1;
const HOUSEKEEPING_HOOK_ID: u8 = 2;

/// Typical MCU wake burst duration (5 ms) to drain SX1262 SPI FIFO and run protocol step.
const MCU_PACKET_WAKE_BURST_US: u64 = 5_000;
/// Active CPU burst (2.5 ms at `HighMhz`) for local app origin / crypto sealing / UI wake.
const MCU_LOCAL_CRYPTO_BURST_US: u64 = 2_500;
/// Sleep-exit/entry overhead (1 ms) when a quiet node must wake solely for overdue maintenance.
const MCU_STANDALONE_WAKE_OVERHEAD_US: u64 = 1_000;

const BAT_OCV_INTERVAL_MS: u32 = 120_000;
const HOUSEKEEPING_INTERVAL_MS: u32 = 60_000;

/// Deterministic Rodie-calibrated `RC_SLOW` Q19 period offsets around `0x0008_0000` (`524_288`):
/// `p50 ~ 630 ppm` (`~330` counts) with a `p95 ~ 3,145 ppm` (`1,649` counts) thermal/voltage tail
/// (Rodie `OD-139` `2,898`-window TIMG0 measurements).
const RODIE_RC_OFFSETS_Q19: [i32; 10] = [330, -330, 340, -320, 350, -310, 330, -340, 1_649, -330];

/// Hardware-calibrated board quiescent draw in tenths of microamps while BLE is in
/// `BlePowerMode::LowPower` (connected idle, `MA-66`):
/// - `nRF52840` (`has_ext_xtal32k = true`, `StayConnected`): `+30 uA` (`+300` tenths-uA) over
///   `WarmSleep` (`~0.86-0.91 mAh/d`).
/// - `LilyGoTBeam` (`ESP32-S3` + `32.768 kHz` XTAL, `StayConnected`): `850 uA` (`~20.4 mAh/d`).
/// - `XiaoEsp32S3WioSx1262` (`!has_ext_xtal32k`, `RC_SLOW` > 500 ppm BLE SCA forces
///   `LPCLK_SEL_MAIN_XTAL` 40 MHz XTAL ON): `3,700 uA` (`3.7 mA`, `~88.8 mAh/d`).
/// - `HeltecV3` (`!has_ext_xtal32k`, `LPCLK_SEL_MAIN_XTAL` + board regulator): `3,900 uA` (`3.9 mA`, `~93.6 mAh/d`).
pub const fn ble_low_power_idle_tenths_ua(board: BoardTarget) -> u32 {
    let p = board.profile();
    match board {
        BoardTarget::XiaoNrf52840Sx1262
        | BoardTarget::Rak4631WisBlock
        | BoardTarget::LilyGoTEcho => p.warm_sleep_tenths_ua.saturating_add(300),
        BoardTarget::LilyGoTBeam => 8_500,
        BoardTarget::XiaoEsp32S3WioSx1262 => 37_000,
        BoardTarget::HeltecV3 => 39_000,
    }
}

/// Per-node simulated device owning `meshanthrope-device` power, clock, retention, bridge,
/// battery-OCV, BLE companion idle policy, and wake-packing state.
pub struct SimDevice {
    board: BoardTarget,
    sleep_caps: McuSleepCapabilities,
    sleep_ctrl: SleepController,
    ble_ctrl: BleCompanionController,
    ble_last_eval_ms: u64,
    ble_low_power_idle_ms: u64,
    sleep_lock: SleepLock,
    clock_state: SleepClockState,
    rtc_margin: RtcMarginEstimator,
    clock_retention: [u32; RTC_CLOCK_RETENTION_WORDS],
    margin_retention: [u32; RTC_MARGIN_RETENTION_WORDS],
    battery_sampler: BatterySamplerPolicy,
    radio_bridge: RadioBridge<16>,
    wake_sched: WakeScheduler<4>,
    wake_queue: WakeQueue,
    radio_rx_autonomous: bool,
    uses_ext_xtal32k: bool,
    next_timer_ms: Option<u64>,
    last_wake_ms: u64,
    last_rc_period_q19: u32,
    last_pushed_clock_source: meshanthrope_core::rtc_margin::ClockSource,
    mcu_busy_until_us: u64,
    pub mcu_low_mhz_us: u64,
    pub mcu_high_mhz_us: u64,
    pub packed_wake_jobs: u32,
    pub standalone_wakes: u32,
    pub rc_cal_runs: u32,
    pub wake_hook_active_us: u64,
    pub radio_active_window: ActiveWindowTracker,
    radio_in_rx_listen: bool,
    pub last_plan: BoardPowerPlan,
}

impl SimDevice {
    pub fn new(board: BoardTarget, radio_rx_autonomous: bool) -> Self {
        let clocks = BoardClocks::for_board(board);
        let probe = if board.profile().has_ext_xtal32k {
            XtalProbeOutcome::Oscillating
        } else {
            XtalProbeOutcome::Skipped
        };
        let plan = plan_sleep_clocks(clocks, probe);
        let clock_state = SleepClockState::from_plan(plan);
        let rtc_policy = RtcPolicy {
            coverage: Coverage::P99,
            confidence: Confidence::C95,
        };
        let rtc_margin = RtcMarginEstimator::new(rtc_policy);

        let mut clock_retention = [0u32; RTC_CLOCK_RETENTION_WORDS];
        let _ = clock_state.save_to_storage(&mut clock_retention);
        let mut margin_retention = [0u32; RTC_MARGIN_RETENTION_WORDS];
        let _ = RtcMarginRetention::save_to(&mut margin_retention, &rtc_margin);

        let mut wake_sched = WakeScheduler::<4>::new(4_000, 1_000);
        // Register RC calibration Overlap hook ONLY on InternalRc boards (e.g. XIAO ESP32-S3, Heltec V3).
        let _ = clock_state.sync_rc_cal_hook(&mut wake_sched, RC_CAL_INTERVAL_MS, 800);
        let _ = wake_sched.register(HookSpec {
            id: BAT_OCV_HOOK_ID,
            priority: 120,
            phase: WakePhase::PostWake,
            interval_ms: BAT_OCV_INTERVAL_MS,
            budget_us: 400,
            min_radio_headroom_us: 1_000,
            max_overruns: 3,
        });
        let _ = wake_sched.register(HookSpec {
            id: HOUSEKEEPING_HOOK_ID,
            priority: 80,
            phase: WakePhase::PostWake,
            interval_ms: HOUSEKEEPING_INTERVAL_MS,
            budget_us: 300,
            min_radio_headroom_us: 1_000,
            max_overruns: 3,
        });

        let sleep_caps = McuSleepCapabilities::for_board(board);
        let mut sleep_ctrl = SleepController::new(board);
        let ble_ctrl = BleCompanionController::for_board(board, radio_rx_autonomous);
        let sleep_lock = SleepLock::new();
        let initial_plan = {
            let _deep = if radio_rx_autonomous {
                Some(sleep_lock.acquire_no_deep_sleep())
            } else {
                None
            };
            sleep_ctrl.evaluate(&meshanthrope_device::sleep_controller::SleepEvalInput {
                now_ms: 0,
                radio_floor: None,
                sleep_lock_floor: sleep_lock.min_power_state(),
                is_always_on: false,
                radio_rx_autonomous,
                warm_cache_retained: false,
                rtc_armed: true,
            })
        };

        let initial_clock_source =
            meshanthrope_device::clocks::SleepClockCoreExt::to_core_clock_source(
                &clock_state,
                None,
            );
        Self {
            board,
            sleep_caps,
            sleep_ctrl,
            ble_ctrl,
            ble_last_eval_ms: 0,
            ble_low_power_idle_ms: 0,
            sleep_lock,
            clock_state,
            rtc_margin,
            clock_retention,
            margin_retention,
            battery_sampler: BatterySamplerPolicy::new(5_000, 60_000, 2),
            radio_bridge: RadioBridge::new(),
            wake_sched,
            wake_queue: WakeQueue::new(),
            radio_rx_autonomous,
            uses_ext_xtal32k: plan.uses_ext_xtal32k,
            next_timer_ms: None,
            last_wake_ms: 0,
            last_rc_period_q19: 0x0008_0000,
            last_pushed_clock_source: initial_clock_source,
            mcu_busy_until_us: 0,
            mcu_low_mhz_us: 0,
            mcu_high_mhz_us: 0,
            packed_wake_jobs: 0,
            standalone_wakes: 0,
            rc_cal_runs: 0,
            wake_hook_active_us: 0,
            radio_active_window: ActiveWindowTracker::new(),
            radio_in_rx_listen: false,
            last_plan: initial_plan,
        }
    }

    pub const fn uses_ext_xtal32k(&self) -> bool {
        self.uses_ext_xtal32k
    }

    pub const fn sleep_capabilities(&self) -> McuSleepCapabilities {
        self.sleep_caps
    }

    pub const fn ble_mode(&self) -> BlePowerMode {
        self.ble_ctrl.mode()
    }

    pub const fn ble_low_power_idle_ms(&self) -> u64 {
        self.ble_low_power_idle_ms
    }

    pub const fn mcu_wake_burst_us(&self) -> u64 {
        self.mcu_low_mhz_us.saturating_add(self.mcu_high_mhz_us)
    }

    fn sync_ble_rail(&mut self, now_ms: u64) {
        if now_ms > self.ble_last_eval_ms {
            let prev_mode = self.ble_ctrl.mode();
            let next_mode = self.ble_ctrl.evaluate(now_ms);
            if prev_mode == BlePowerMode::LowPower {
                let dt_ms = if next_mode == BlePowerMode::LowPower {
                    now_ms - self.ble_last_eval_ms
                } else if let meshanthrope_device::cadence::BleIdlePolicy::DisconnectAfterIdle {
                    idle_timeout_ms,
                } = self.ble_ctrl.policy()
                {
                    (now_ms - self.ble_last_eval_ms).min(idle_timeout_ms as u64)
                } else {
                    now_ms - self.ble_last_eval_ms
                };
                self.ble_low_power_idle_ms = self.ble_low_power_idle_ms.saturating_add(dt_ms);
            }
            self.ble_last_eval_ms = now_ms;
        }
        self.sleep_ctrl.release_rail(PowerRail::Ble);
        let ble_ttl = PowerRail::Ble.max_ttl_ms();
        match self.ble_ctrl.mode() {
            BlePowerMode::Off => {}
            BlePowerMode::LowPower => {
                let _ = self.sleep_ctrl.acquire_rail(
                    PowerRail::Ble,
                    RailDemand::LowPower,
                    now_ms,
                    ble_ttl,
                );
            }
            BlePowerMode::Active => {
                let _ = self.sleep_ctrl.acquire_rail(
                    PowerRail::Ble,
                    RailDemand::Active,
                    now_ms,
                    ble_ttl,
                );
            }
        }
    }

    pub fn on_ble_connect(&mut self, now_ms: u64) -> BoardPowerPlan {
        self.sync_ble_rail(now_ms);
        self.ble_ctrl.on_connect(now_ms);
        self.sync_ble_rail(now_ms);
        self.evaluate_plan(now_ms, None)
    }

    pub fn on_ble_gatt_activity(&mut self, now_ms: u64) -> BoardPowerPlan {
        self.sync_ble_rail(now_ms);
        self.ble_ctrl.on_gatt_activity(now_ms);
        self.sync_ble_rail(now_ms);
        self.evaluate_plan(now_ms, None)
    }

    pub fn on_ble_gatt_idle(&mut self, now_ms: u64) -> BoardPowerPlan {
        self.sync_ble_rail(now_ms);
        self.ble_ctrl.on_gatt_idle(now_ms);
        self.sync_ble_rail(now_ms);
        self.evaluate_plan(now_ms, None)
    }

    pub fn on_ble_disconnect(&mut self, now_ms: u64) -> BoardPowerPlan {
        self.sync_ble_rail(now_ms);
        self.ble_ctrl.on_disconnect();
        self.sync_ble_rail(now_ms);
        self.evaluate_plan(now_ms, None)
    }

    /// Daily `mAh/day` attributable to BLE `BlePowerMode::LowPower` connected idle using
    /// hardware-calibrated RC-vs-XTAL board draw (`ble_low_power_idle_tenths_ua`).
    pub fn ble_low_power_idle_mah_per_day(&self, sim_duration_ms: u64) -> f64 {
        if self.ble_low_power_idle_ms == 0 {
            return 0.0;
        }
        let dur_s = (sim_duration_ms.max(1) as f64) / 1000.0;
        let scale_to_day = 86_400.0 / dur_s;
        let ble_ma = (ble_low_power_idle_tenths_ua(self.board) as f64) / 10_000.0;
        let ble_h =
            ((self.ble_low_power_idle_ms.min(sim_duration_ms) as f64) / 3_600_000.0) * scale_to_day;
        ble_h * ble_ma
    }

    /// Evaluates the current [`BoardPowerPlan`] using `SleepController::evaluate_with_autonomous_rx`,
    /// enforcing hardware `McuSleepCapabilities` and `BleCompanionController` idle policy.
    pub fn evaluate_plan(
        &mut self,
        now_ms: u64,
        radio_floor: Option<PowerState>,
    ) -> BoardPowerPlan {
        self.sync_ble_rail(now_ms);
        let timer_armed = self.next_timer_ms.is_some();
        let _deep_guard = if self.radio_rx_autonomous {
            Some(self.sleep_lock.acquire_no_deep_sleep())
        } else {
            None
        };
        let plan =
            self.sleep_ctrl
                .evaluate(&meshanthrope_device::sleep_controller::SleepEvalInput {
                    now_ms,
                    radio_floor,
                    sleep_lock_floor: self.sleep_lock.min_power_state(),
                    is_always_on: false,
                    radio_rx_autonomous: self.radio_rx_autonomous,
                    warm_cache_retained: false,
                    rtc_armed: timer_armed,
                });
        self.last_plan = plan;
        plan
    }

    /// Remaining time in microseconds before the next scheduled protocol timer, if any.
    pub fn radio_headroom_us(&self, now_ms: u64) -> Option<u32> {
        self.next_timer_ms.map(|at_ms| {
            let rem_ms = at_ms.saturating_sub(now_ms);
            if rem_ms >= (u32::MAX as u64) / 1_000 {
                u32::MAX
            } else {
                (rem_ms as u32).saturating_mul(1_000)
            }
        })
    }

    /// Mirrors a `NodeOutput` through [`RadioBridge`] (exercising staging, `tx_load_seq`,
    /// and timer tracking) and syncs [`BatterySamplerPolicy`] load state.
    pub fn on_node_output(&mut self, now_ms: u64, output: &NodeOutput) {
        match *output {
            NodeOutput::RecordDeliver { .. }
            | NodeOutput::HistoryGap { .. }
            | NodeOutput::RecordBodyMissing { .. }
            | NodeOutput::UplinkStatus { .. } => return,
            NodeOutput::RadioTx { .. } => {
                self.radio_active_window.on_enter(now_ms);
            }
            NodeOutput::SetRadioMode(mode) => match mode {
                RadioMode::RxListen { .. } => {
                    self.radio_in_rx_listen = true;
                    self.radio_active_window.on_enter(now_ms);
                }
                RadioMode::Sleep | RadioMode::Cad => {
                    self.radio_in_rx_listen = false;
                    if !self.radio_bridge.tx_active() {
                        self.radio_active_window.on_exit(now_ms);
                    }
                }
            },
            NodeOutput::SetTimer { .. } => {}
        }
        let _ = self.radio_bridge.push(*output);
        while let Some(cmd) = self.radio_bridge.pop_command() {
            if let DriverCommand::ArmTimer { at_ms, .. } = cmd {
                if at_ms > now_ms {
                    self.next_timer_ms = match self.next_timer_ms {
                        Some(cur) if cur > now_ms => Some(cur.min(at_ms)),
                        _ => Some(at_ms),
                    };
                }
            }
        }
        self.battery_sampler.sync_load_state(
            self.radio_bridge.tx_active(),
            self.radio_bridge.tx_load_seq(),
            now_ms,
        );
    }

    /// Releases an in-flight `TxId` in [`RadioBridge`] when `SimEther` rejects or finishes TX.
    pub fn on_tx_complete_or_rejected(&mut self, now_ms: u64, tx_id: TxId) {
        let _ = self.radio_bridge.complete_tx(tx_id);
        if !self.radio_bridge.tx_active() && !self.radio_in_rx_listen {
            self.radio_active_window.on_exit(now_ms);
        }
        self.battery_sampler.sync_load_state(
            self.radio_bridge.tx_active(),
            self.radio_bridge.tx_load_seq(),
            now_ms,
        );
    }

    /// Clears expired `next_timer_ms` when a scheduled protocol timer fires at `now_ms`.
    pub fn on_timer_fired(&mut self, now_ms: u64) {
        if let Some(at_ms) = self.next_timer_ms {
            if now_ms >= at_ms {
                self.next_timer_ms = None;
            }
        }
        let headroom = self.radio_headroom_us(now_ms);
        self.on_forced_wake_opt(now_ms, headroom);
    }

    /// Models a local user/application wake (`AppOrigin`): acquires `PowerRail::Crypto`
    /// (and `PowerRail::Display` if present on the board), boosting CPU to `HighMhz`.
    pub fn on_local_app_wake(&mut self, now_ms: u64) {
        self.advance_maintenance_to(now_ms);
        let _ = self
            .sleep_ctrl
            .acquire_rail(PowerRail::Crypto, RailDemand::Active, now_ms, 5);
        if self.sleep_ctrl.supports_rail(PowerRail::Display) {
            let _ =
                self.sleep_ctrl
                    .acquire_rail(PowerRail::Display, RailDemand::Active, now_ms, 10);
        }
        let plan = {
            self.sync_ble_rail(now_ms);
            let timer_armed = self.next_timer_ms.is_some();
            let _light = self.sleep_lock.acquire_no_light_sleep();
            let _deep = if self.radio_rx_autonomous {
                Some(self.sleep_lock.acquire_no_deep_sleep())
            } else {
                None
            };
            self.sleep_ctrl
                .evaluate(&meshanthrope_device::sleep_controller::SleepEvalInput {
                    now_ms,
                    radio_floor: Some(PowerState::Active),
                    sleep_lock_floor: self.sleep_lock.min_power_state(),
                    is_always_on: false,
                    radio_rx_autonomous: self.radio_rx_autonomous,
                    warm_cache_retained: false,
                    rtc_armed: timer_armed,
                })
        };
        self.last_plan = plan;
        self.add_active_span_us(
            now_ms.saturating_mul(1_000),
            MCU_LOCAL_CRYPTO_BURST_US,
            plan.cpu_clock,
        );
        let headroom = self.radio_headroom_us(now_ms);
        self.pack_due_hooks(now_ms, headroom, true);
        self.last_wake_ms = now_ms;
    }

    /// Advances any standalone quiet-interval maintenance wakes that had to fire between
    /// `last_wake_ms` and `now_ms` when no radio/timer wake occurred, driven directly by
    /// `WakeScheduler::next_due_ms` (matching `hypnos::HypnosRunner::sleep_and_service_until`).
    pub fn advance_maintenance_to(&mut self, now_ms: u64) {
        let mut cursor_ms = self.last_wake_ms;
        let first_due_floor_ms = if self.clock_state.needs_rc_calibration() {
            RC_CAL_INTERVAL_MS as u64
        } else {
            BAT_OCV_INTERVAL_MS as u64
        };
        while let Some(raw_due_ms) = self.wake_sched.next_due_ms(cursor_ms) {
            // Before any hook has run once (`raw_due_ms == 0`), wait up to one interval so the
            // first execution packs into an early radio/app wake rather than firing at t = 1 ms.
            let wake_ms = if raw_due_ms == 0 {
                first_due_floor_ms
            } else {
                raw_due_ms.max(cursor_ms.saturating_add(1))
            };
            if wake_ms >= now_ms {
                break;
            }
            self.standalone_wakes = self.standalone_wakes.saturating_add(1);
            let plan = self.evaluate_plan(wake_ms, Some(PowerState::Active));
            self.add_active_span_us(
                wake_ms.saturating_mul(1_000),
                MCU_STANDALONE_WAKE_OVERHEAD_US,
                plan.cpu_clock,
            );
            let headroom = self.radio_headroom_us(wake_ms);
            self.pack_due_hooks(wake_ms, headroom, false);
            self.last_wake_ms = wake_ms;
            cursor_ms = wake_ms;
        }
    }

    /// Flushes any remaining quiet-interval standalone maintenance wakes up to `duration_ms`.
    pub fn finalize(&mut self, duration_ms: u64) {
        self.advance_maintenance_to(duration_ms);
        let _ = self.evaluate_plan(duration_ms, None);
    }

    /// Projects the live `miser::clocks::SleepClockState` + `RtcMarginEstimator` into
    /// `meshanthrope_core::rtc_margin::ClockSource`.
    pub fn core_clock_source(&self) -> meshanthrope_core::rtc_margin::ClockSource {
        let est = self.rtc_margin.estimate();
        let cal_ppm = est.margin_ppm.or(est.fast_ppm);
        meshanthrope_device::clocks::SleepClockCoreExt::to_core_clock_source(
            &self.clock_state,
            cal_ppm,
        )
    }

    /// Returns `Some(new_source)` once whenever `core_clock_source()` changes (e.g.
    /// `UncalibratedRc -> CalibratedRc { margin_ppm }` after periodic `RC_CAL_HOOK_ID` runs).
    pub fn take_clock_source_update(
        &mut self,
    ) -> Option<meshanthrope_core::rtc_margin::ClockSource> {
        let cur = self.core_clock_source();
        if cur != self.last_pushed_clock_source {
            self.last_pushed_clock_source = cur;
            Some(cur)
        } else {
            None
        }
    }

    /// Convenience wrapper with explicit headroom (`u32` microseconds).
    pub fn on_forced_wake(&mut self, now_ms: u64, radio_headroom_us: u32) {
        self.on_forced_wake_opt(now_ms, Some(radio_headroom_us));
    }

    /// Packs due `Overlap` and `PostWake` maintenance hooks into an existing forced-awake
    /// radio/timer slot, charging non-overlapping MCU wake microseconds.
    pub fn on_forced_wake_opt(&mut self, now_ms: u64, radio_headroom_us: Option<u32>) {
        self.advance_maintenance_to(now_ms);
        let plan = self.evaluate_plan(
            now_ms,
            if self.radio_bridge.tx_active() {
                Some(PowerState::Active)
            } else {
                None
            },
        );
        if self.radio_rx_autonomous {
            self.add_active_span_us(
                now_ms.saturating_mul(1_000),
                MCU_PACKET_WAKE_BURST_US,
                plan.cpu_clock,
            );
        }
        self.pack_due_hooks(now_ms, radio_headroom_us, true);
        self.last_wake_ms = now_ms;
    }

    fn add_active_span_us(&mut self, start_us: u64, dur_us: u64, cpu_clock: CpuClockProfile) {
        if dur_us == 0 {
            return;
        }
        let end_us = start_us.saturating_add(dur_us);
        if end_us <= self.mcu_busy_until_us {
            return;
        }
        let eff_start = start_us.max(self.mcu_busy_until_us);
        let added = end_us - eff_start;
        self.mcu_busy_until_us = end_us;
        match cpu_clock {
            CpuClockProfile::LowMhz => {
                self.mcu_low_mhz_us = self.mcu_low_mhz_us.saturating_add(added);
            }
            CpuClockProfile::HighMhz => {
                self.mcu_high_mhz_us = self.mcu_high_mhz_us.saturating_add(added);
            }
        }
    }

    fn pack_due_hooks(
        &mut self,
        now_ms: u64,
        radio_headroom_us: Option<u32>,
        count_as_packed: bool,
    ) {
        let mask = self.wake_queue.take_mask();
        let wake_plan = self.wake_sched.plan_wake(now_ms, mask, radio_headroom_us);
        let mut hook_total_us = 0u64;

        for i in 0..wake_plan.overlap.len() {
            if let Some(id) = wake_plan.overlap.get(i) {
                let elapsed = if id == RC_CAL_HOOK_ID { 750 } else { 300 };
                let _ = self.wake_sched.record_completion(id, now_ms, elapsed);
                if count_as_packed {
                    self.packed_wake_jobs = self.packed_wake_jobs.saturating_add(1);
                }
                self.wake_hook_active_us = self.wake_hook_active_us.saturating_add(elapsed as u64);
                hook_total_us = hook_total_us.saturating_add(elapsed as u64);
                if id == RC_CAL_HOOK_ID {
                    let offset = RODIE_RC_OFFSETS_Q19
                        [(self.rc_cal_runs as usize) % RODIE_RC_OFFSETS_Q19.len()];
                    let next_q19 = 0x0008_0000_i32.saturating_add(offset) as u32;
                    if self.clock_state.record_rc_cal(next_q19) {
                        self.rc_cal_runs = self.rc_cal_runs.saturating_add(1);
                        let _ = self.rtc_margin.observe_at(
                            now_ms as u32,
                            self.last_rc_period_q19,
                            next_q19,
                            DEFAULT_OBSERVE_MAX_GAP_MS,
                        );
                        self.last_rc_period_q19 = next_q19;
                        let _ = self.clock_state.save_to_storage(&mut self.clock_retention);
                        let _ = RtcMarginRetention::save_to(
                            &mut self.margin_retention,
                            &self.rtc_margin,
                        );
                    }
                }
            }
        }

        for i in 0..wake_plan.post_wake.len() {
            if let Some(id) = wake_plan.post_wake.get(i) {
                let elapsed = if id == BAT_OCV_HOOK_ID { 350 } else { 250 };
                if id == BAT_OCV_HOOK_ID && !self.battery_sampler.can_sample(now_ms) {
                    let _ = self
                        .wake_sched
                        .record_completion_with_status(id, now_ms, 50, false);
                    continue;
                }
                if id == BAT_OCV_HOOK_ID {
                    let _ = self.battery_sampler.record_sample(now_ms, 3_850);
                }
                let _ = self.wake_sched.record_completion(id, now_ms, elapsed);
                if count_as_packed {
                    self.packed_wake_jobs = self.packed_wake_jobs.saturating_add(1);
                }
                self.wake_hook_active_us = self.wake_hook_active_us.saturating_add(elapsed as u64);
                hook_total_us = hook_total_us.saturating_add(elapsed as u64);
            }
        }

        if hook_total_us > 0 {
            let start = self.mcu_busy_until_us.max(now_ms.saturating_mul(1_000));
            self.add_active_span_us(start, hook_total_us, self.last_plan.cpu_clock);
        }
    }

    /// Integrates daily `mAh/day` for an always-on autonomous-RX infrastructure node
    /// (`RepeaterHilltop` or `MicroAnchor`, applied uniformly across **all** protocols),
    /// where `SX1262` listens autonomously at `radio_rx_tenths_ma` while the MCU rests in
    /// `WarmSleep` (`mcu_light_sleep_tenths_ua`) and wakes to `LowMhz`/`HighMhz` only for
    /// non-overlapping packet bursts, packed hooks, and standalone maintenance wakes.
    pub fn estimate_autonomous_rx_mah_per_day(
        &self,
        sim_duration_ms: u64,
        total_tx_ms: u64,
    ) -> f64 {
        self.estimate_autonomous_rx_mah_per_day_with_tx_ma_ms(sim_duration_ms, total_tx_ms, 0.0)
    }

    /// Power-level-aware variant of `estimate_autonomous_rx_mah_per_day` accepting cumulative
    /// `total_tx_ma_ms = sum(toa_ms * board_tx_ma_at_power(board, eff_power_dbm))`.
    pub fn estimate_autonomous_rx_mah_per_day_with_tx_ma_ms(
        &self,
        sim_duration_ms: u64,
        total_tx_ms: u64,
        total_tx_ma_ms: f64,
    ) -> f64 {
        let p = self.board.profile();
        let dur_s = (sim_duration_ms.max(1) as f64) / 1000.0;
        let scale_to_day = 86_400.0 / dur_s;

        let tx_ma = (p.active_tx_22dbm_tenths_ma as f64) / 10.0;
        let radio_rx_ma = (p.radio_rx_tenths_ma as f64) / 10.0;
        let mcu_light_ma = (p.mcu_light_sleep_tenths_ua as f64) / 10_000.0;
        let mcu_low_ma = (CpuClockProfile::LowMhz.active_mcu_tenths_ma(self.board) as f64) / 10.0;
        let mcu_high_ma = (CpuClockProfile::HighMhz.active_mcu_tenths_ma(self.board) as f64) / 10.0;

        let tx_h = ((total_tx_ms.min(sim_duration_ms) as f64) / 3_600_000.0) * scale_to_day;
        let tx_mah = if total_tx_ma_ms > 0.0 {
            let clamped_ma_ms = if total_tx_ms > sim_duration_ms && total_tx_ms > 0 {
                total_tx_ma_ms * (sim_duration_ms as f64 / total_tx_ms as f64)
            } else {
                total_tx_ma_ms
            };
            (clamped_ma_ms / 3_600_000.0) * scale_to_day
        } else {
            tx_h * tx_ma
        };
        let rx_h = (24.0 - tx_h).max(0.0);

        let low_h = (((self.mcu_low_mhz_us as f64) / 3_600_000_000.0) * scale_to_day).min(rx_h);
        let rem_rx_h = (rx_h - low_h).max(0.0);
        let high_h =
            (((self.mcu_high_mhz_us as f64) / 3_600_000_000.0) * scale_to_day).min(rem_rx_h);
        let mcu_light_h = (rem_rx_h - high_h).max(0.0);

        tx_mah
            + rx_h * radio_rx_ma
            + mcu_light_h * mcu_light_ma
            + low_h * mcu_low_ma
            + high_h * mcu_high_ma
    }

    /// Extra daily `mAh/day` from packed `WakeScheduler` maintenance hooks, standalone quiet
    /// wakes, and `HighMhz` crypto/UI bursts on a sleepy battery leaf.
    pub fn extra_sleepy_mcu_mah_per_day(&self, sim_duration_ms: u64) -> f64 {
        let dur_s = (sim_duration_ms.max(1) as f64) / 1000.0;
        let scale_to_day = 86_400.0 / dur_s;
        let mcu_low_ma = (CpuClockProfile::LowMhz.active_mcu_tenths_ma(self.board) as f64) / 10.0;
        let mcu_high_ma = (CpuClockProfile::HighMhz.active_mcu_tenths_ma(self.board) as f64) / 10.0;
        let low_h = ((self.mcu_low_mhz_us as f64) / 3_600_000_000.0) * scale_to_day;
        let high_h = ((self.mcu_high_mhz_us as f64) / 3_600_000_000.0) * scale_to_day;
        low_h * mcu_low_ma + high_h * mcu_high_ma
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esp32_s3_autonomous_rx_anchor_drops_to_nrf_territory_and_prevents_radio_holds() {
        let mut dev = SimDevice::new(BoardTarget::XiaoEsp32S3WioSx1262, true);
        assert!(!dev.uses_ext_xtal32k());
        let plan = dev.evaluate_plan(0, None);
        assert_eq!(plan.mcu_state, PowerState::WarmSleep);
        assert!(plan.radio_rx_autonomous);
        assert!(!plan.apply_radio_holds);
        assert_eq!(plan.cpu_clock, CpuClockProfile::LowMhz);

        // Simulate 300s with 100 received packets (forced wakes) and 0% TX:
        for i in 0..100u64 {
            dev.on_forced_wake(i * 3_000, 10_000);
        }
        dev.finalize(300_000);
        assert!(dev.rc_cal_runs >= 4);
        assert!(dev.packed_wake_jobs >= 8);
        assert_eq!(dev.standalone_wakes, 0);

        let mah_day = dev.estimate_autonomous_rx_mah_per_day(300_000, 0);
        assert!(mah_day > 120.0 && mah_day < 155.0, "got {mah_day:.2} mAh/d");
    }

    #[test]
    fn quiet_node_fires_standalone_wakes_and_local_app_boosts_high_mhz() {
        let mut dev = SimDevice::new(BoardTarget::HeltecV3, false);
        assert!(!dev.uses_ext_xtal32k());
        dev.on_local_app_wake(1_000);
        assert!(dev.mcu_high_mhz_us >= MCU_LOCAL_CRYPTO_BURST_US);

        // 250s of radio silence on an InternalRc board must fire standalone 60s RC-cal wakes!
        dev.finalize(251_000);
        assert!(dev.standalone_wakes >= 4);
        assert!(dev.rc_cal_runs >= 4);

        // Overlapping simultaneous packet bursts must not double-count active microseconds.
        let mut nrf = SimDevice::new(BoardTarget::Rak4631WisBlock, true);
        assert!(nrf.uses_ext_xtal32k());
        nrf.on_forced_wake(10_000, 500); // tight 500 us headroom skips hooks cleanly
        let after_first = nrf.mcu_wake_burst_us();
        nrf.on_forced_wake(10_002, 500); // overlaps by 3 ms with first 5 ms burst
        assert_eq!(nrf.mcu_wake_burst_us(), after_first + 2_000);
    }

    #[test]
    fn esp32_s3_rc_only_leaf_calibrates_via_sim_device_and_locks_eu868_beacons() {
        use meshanthrope_core::agent::{
            AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, NodeInput,
        };
        use meshanthrope_core::reconcile::NodeRoleKind;
        use meshanthrope_core::rtc_margin::{ClockSource, RC_STOCK_FALLBACK_PPM};
        use meshanthrope_crypto::RustCryptoProvider;

        let mut dev = SimDevice::new(BoardTarget::XiaoEsp32S3WioSx1262, false);
        assert_eq!(dev.core_clock_source(), ClockSource::UncalibratedRc);
        assert_eq!(dev.take_clock_source_update(), None);

        let mut cfg = AnchorAgentConfig::default_eu868(77, 1, NodeRoleKind::BatteryLeaf);
        cfg.board = BoardTarget::XiaoEsp32S3WioSx1262;
        cfg.clock_source = dev.core_clock_source();
        let mut leaf =
            AnchorBeaconedAgent::<16, _>::new(cfg.into_validated().unwrap(), RustCryptoProvider);
        let mut out = AgentOutputBuf::<16>::new();
        leaf.bootstrap(0, &mut out);
        assert_eq!(leaf.effective_clock_source(), ClockSource::UncalibratedRc);

        // Simulate 5 EU868 85 s beacon intervals (425 s total): SimDevice's 60 s RC_CAL_HOOK_ID
        // standalone wakes prevent DEFAULT_OBSERVE_MAX_GAP_MS (65 s) reset and push CalibratedRc
        // into AnchorBeaconedAgent via NodeInput::ClockSourceUpdated!
        let mut saw_calibrated = false;
        for step_idx in 1..=5u64 {
            let now_ms = step_idx * 85_000;
            dev.on_timer_fired(now_ms);
            if let Some(cs) = dev.take_clock_source_update() {
                out.clear();
                leaf.step(
                    NodeInput::ClockSourceUpdated {
                        now_ms,
                        clock_source: cs,
                    },
                    &mut out,
                );
            }
            if let ClockSource::CalibratedRc { margin_ppm } = leaf.effective_clock_source() {
                assert!(
                    margin_ppm < RC_STOCK_FALLBACK_PPM,
                    "calibrated RC margin must stay below 70,000 ppm stock fallback"
                );
                saw_calibrated = true;
            }
        }
        assert!(
            saw_calibrated,
            "ESP32-S3 RC-only leaf must calibrate and receive ClockSourceUpdated across 85 s EU868 beacons"
        );
        assert!(dev.rc_cal_runs >= 6);
        assert!(dev.standalone_wakes >= 4);
    }

    #[test]
    fn rc_only_battery_leaves_hold_sub_1pct_guard_lock_and_zero_sync_loss_over_two_hours() {
        use meshanthrope_core::agent::{
            AgentOutputBuf, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, NodeInput, TimerId,
        };
        use meshanthrope_core::codec::{BeaconFrame, BEACON_EXT_LEN};
        use meshanthrope_core::discovery::RendezvousPhase;
        use meshanthrope_core::reconcile::NodeRoleKind;
        use meshanthrope_core::rtc_margin::ClockSource;
        use meshanthrope_crypto::RustCryptoProvider;

        for board in [BoardTarget::HeltecV3, BoardTarget::XiaoEsp32S3WioSx1262] {
            let mut dev = SimDevice::new(board, false);
            let mut cfg = AnchorAgentConfig::default_us915(0x5601, 1, NodeRoleKind::BatteryLeaf);
            cfg.board = board;
            cfg.beacon_interval_s = 75;
            cfg.clock_source = dev.core_clock_source();
            let working_freq_hz = cfg.working_freq_hz;
            let base_phy = cfg.base_phy;
            let mut leaf = AnchorBeaconedAgent::<16, _>::new(
                cfg.into_validated().unwrap(),
                RustCryptoProvider,
            );
            let mut out = AgentOutputBuf::<16>::new();
            leaf.bootstrap(0, &mut out);

            let send_bcn = |agent: &mut AnchorBeaconedAgent<16, RustCryptoProvider>,
                            seq: u16,
                            at_ms: u64,
                            buf: &mut AgentOutputBuf<16>| {
                let bcn = BeaconFrame {
                    ver_flags: 0x10,
                    cell_id: 0xA056,
                    beacon_seq: seq,
                    epoch: 1,
                    util_pct: 5,
                    active_cnt: seq,
                    cell_state_fp: 0x5656_1234,
                    mac_trunc: 0xA5A5_5A5A,
                    ext_mailbox_bloom: None,
                };
                let mut raw = [0u8; BEACON_EXT_LEN];
                let n = bcn.encode(&mut raw);
                buf.clear();
                agent.step(
                    NodeInput::RadioRx {
                        now_ms: at_ms,
                        freq_hz: working_freq_hz,
                        phy: base_phy,
                        rssi_dbm: -72,
                        snr_db_x4: 40,
                        bytes: &raw[..n],
                    },
                    buf,
                );
            };

            // Initial hilltop beacon lock at t = 1_000 ms.
            send_bcn(&mut leaf, 1, 1_000, &mut out);
            assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);

            // Simulate 2 hours (96 x 75 s beacons = 7,200 s) with 60 s RC_CAL_HOOK_ID wakes.
            let mut max_calibrated_ppm = 0u32;
            let mut calibrated_epochs = 0u32;
            for step_idx in 1..=96u64 {
                let tick_ms = 1_000 + step_idx * 75_000;
                dev.on_timer_fired(tick_ms);
                if let Some(cs) = dev.take_clock_source_update() {
                    out.clear();
                    leaf.step(
                        NodeInput::ClockSourceUpdated {
                            now_ms: tick_ms,
                            clock_source: cs,
                        },
                        &mut out,
                    );
                }
                out.clear();
                leaf.step(
                    NodeInput::Timer {
                        now_ms: tick_ms,
                        timer_id: TimerId::BeaconTick,
                    },
                    &mut out,
                );
                assert_eq!(
                    leaf.phase(),
                    RendezvousPhase::LocalWorkingSlot,
                    "{board:?} step {step_idx}: false SyncLostFallback on BeaconTick"
                );
                send_bcn(&mut leaf, (step_idx as u16) + 1, tick_ms + 40, &mut out);
                assert_eq!(leaf.phase(), RendezvousPhase::LocalWorkingSlot);
                if step_idx >= 5 {
                    match leaf.effective_clock_source() {
                        ClockSource::CalibratedRc { margin_ppm } => {
                            calibrated_epochs += 1;
                            max_calibrated_ppm = max_calibrated_ppm.max(margin_ppm);
                            assert!(
                                margin_ppm < 10_000,
                                "{board:?} step {step_idx}: expected < 1% (< 10_000 ppm) calibrated guard, got {margin_ppm}"
                            );
                        }
                        other => panic!(
                            "{board:?} step {step_idx}: expected CalibratedRc after warmup, got {other:?}"
                        ),
                    }
                }
            }
            assert_eq!(leaf.telemetry_stats().drift_sync_losses, 0);
            assert_eq!(calibrated_epochs, 92);
            assert!(max_calibrated_ppm > 0 && max_calibrated_ppm < 10_000);
        }
    }
}
