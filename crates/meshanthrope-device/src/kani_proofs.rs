//! Bounded Kani model-checking proofs for `meshanthrope-device` (15 harnesses, `< 30 s` each).
//!
//! Enforced by `formal/verify_formal_sync.py` (`DEVICE_KANI` floor `= 15`).

use meshanthrope_core::agent::{NodeOutput, OutputSink, RadioMode, TimerId, TxId};
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::MAX_INNER_MTU;
use meshanthrope_core::power::{PowerState, SleepLockKind, SleepLockTable};
use meshanthrope_core::toa::PhyModulation;

use crate::battery::BatterySamplerPolicy;
use crate::cadence::{AdaptivePollCadence, ThreadSedCadence, WifiPowerPolicy};
use crate::claim_window::ClaimWindow;
use crate::config::{
    resolve_board_peripherals, validate_mhc1_header, BoardHardwareDefaults, ConfigError,
    PinReservationSet, SleepPinPlan, CONFIG_HEADER_LEN, CONFIG_MAGIC, CONFIG_VERSION,
    MAX_SLEEP_PIN_HOLDS, PIN_UNUSED, TAG_POWER_RAILS, TAG_WIRELESS_CAPS,
};
use crate::dormant::{
    DormantPeripheral, IdleLeakFlags, PeripheralDormancy, RailGateError, RailPowerGate,
};
use crate::lease::{ExclusiveOwner, PortableExclusiveOwner};
use crate::radio_bridge::RadioBridge;
use crate::sleep_controller::{
    BlePowerMode, FlashPowerMode, PowerRail, RailDemand, SleepController, SleepControllerError,
    ThreadPowerMode, WifiPowerMode,
};
use crate::storage::{
    compute_boot_streak_words, plan_slot_commit, select_active_slot, ConfigLoadChoice,
    FailedSectors, PersistentConfigStore, SlotSummary, StorageError, WordProgram,
    BOOT_ENTRY_ERASED, BOOT_ENTRY_HEALTHY, BOOT_ENTRY_STARTED, BOOT_LOOP_DEFAULTS_THRESHOLD,
    BOOT_LOOP_THRESHOLD,
};
use crate::tlv::{TlvError, TlvReader, TlvWriter};
use crate::wake_hooks::{HookOutcome, HookSpec, WakePhase, WakeScheduler};

struct KaniDormancyHook {
    sleeps: u8,
    wakes: u8,
}

impl PeripheralDormancy<bool> for KaniDormancyHook {
    fn sleep(&mut self, awake: &mut bool) {
        self.sleeps = self.sleeps.wrapping_add(1);
        *awake = false;
    }

    fn wake(&mut self, awake: &mut bool) {
        self.wakes = self.wakes.wrapping_add(1);
        *awake = true;
    }
}

/// Proof #1: `ExclusiveOwner` and `PortableExclusiveOwner` enforce mutual exclusion and restore on drop.
#[kani::proof]
fn proof_exclusive_owner_lease_mutual_exclusion_and_drop() {
    let init: u16 = kani::any();
    let updated: u16 = kani::any();
    let owner = ExclusiveOwner::new(init);
    assert!(!owner.is_leased());
    {
        let mut lease = match owner.try_lease() {
            Some(l) => l,
            None => panic!("fresh owner must issue lease"),
        };
        assert!(owner.is_leased());
        assert!(owner.try_lease().is_none());
        *lease = updated;
    }
    assert!(!owner.is_leased());
    let reread = match owner.try_lease() {
        Some(l) => *l,
        None => panic!("dropped lease must restore owner"),
    };
    assert!(reread == updated);

    let mut p_owner = PortableExclusiveOwner::new(init);
    assert!(!p_owner.is_leased());
    {
        let mut pl = match p_owner.try_lease() {
            Some(l) => l,
            None => panic!("fresh portable owner must issue lease"),
        };
        *pl = updated;
    }
    assert!(!p_owner.is_leased());
    let pr = match p_owner.try_lease() {
        Some(l) => *l,
        None => panic!("dropped portable lease must restore owner"),
    };
    assert!(pr == updated);
    kani::cover!(init != updated, "value modified through lease");
}

/// Proof #2: `DormantPeripheral` sleeps on construction, wakes on borrow, and re-sleeps on drop
/// (and wakes before drop when `WAKE_ON_DROP = true`), while `IdleLeakFlags` tracks exact bits.
#[kani::proof]
fn proof_dormant_peripheral_raii_wake_and_sleep_on_drop() {
    let start_state: bool = kani::any();
    let mut dp = DormantPeripheral::<bool, KaniDormancyHook, false>::new(
        start_state,
        KaniDormancyHook {
            sleeps: 0,
            wakes: 0,
        },
    );
    assert!(dp.is_sleeping());
    {
        let active = dp.wake();
        assert!(*active);
    }
    assert!(dp.is_sleeping());
    let (awake, hook) = dp.into_inner();
    assert!(!awake);
    assert!(hook.sleeps == 2 && hook.wakes == 1);

    let dp_wod = DormantPeripheral::<bool, KaniDormancyHook, true>::new(
        start_state,
        KaniDormancyHook {
            sleeps: 0,
            wakes: 0,
        },
    );
    let (awake2, hook2) = dp_wod.into_inner();
    assert!(awake2);
    assert!(hook2.sleeps == 1 && hook2.wakes == 1);

    let bit_sel: u8 = kani::any();
    kani::assume(bit_sel < 14);
    let mut flags = IdleLeakFlags::NONE;
    let mask = 1u16 << bit_sel;
    flags.set(mask);
    assert!(!flags.is_clean());
    assert!(flags.contains(mask));
    flags.clear(mask);
    assert!(flags.is_clean());
    kani::cover!(start_state, "peripheral starts awake");
    kani::cover!(!start_state, "peripheral starts asleep");
}

/// Proof #3: `PinReservationSet` accepts `PIN_UNUSED` unconditionally, enforces bounds,
/// and rejects duplicate non-sentinel GPIO assignments.
#[kani::proof]
fn proof_pin_reservation_set_uniqueness_bounds_and_sentinel() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let c: u8 = kani::any();
    let mut set = PinReservationSet::<2>::new();

    let ra = set.reserve(a);
    assert!(ra.is_ok());
    if a == PIN_UNUSED {
        assert!(set.count() == 0);
    } else {
        assert!(set.count() == 1 && set.contains(a));
    }

    let rb = set.reserve(b);
    if b != PIN_UNUSED && b == a {
        assert!(rb == Err(ConfigError::DuplicatePin(b)));
    } else {
        assert!(rb.is_ok());
    }

    let count_before = set.count();
    let rc = set.reserve(c);
    if c == PIN_UNUSED {
        assert!(rc.is_ok());
    } else if c == a || c == b {
        assert!(rc == Err(ConfigError::DuplicatePin(c)));
    } else if count_before == 2 {
        assert!(rc == Err(ConfigError::ReservationTableFull));
    } else {
        assert!(rc.is_ok());
        assert!(set.count() == count_before + 1 && set.contains(c));
    }
    kani::cover!(
        rb == Err(ConfigError::DuplicatePin(b)),
        "duplicate rejected"
    );
    kani::cover!(
        rc == Err(ConfigError::ReservationTableFull),
        "table full rejected"
    );
}

/// Proof #4a: `"MHC1"` pre-CRC framing gates (`TooShort`, `BadMagic`, `UnsupportedVersion`,
/// `LengthMismatch`) and `TlvReader`/`TlvWriter` slice bounds & roundtrip without bit-blasting
/// the known CRC-16/CCITT-FALSE polynomial (covered by the `0x29B1` KAT & 6-board unit tests).
#[kani::proof]
#[kani::unwind(10)]
fn proof_tlv_framing_and_reader_writer_bounds() {
    // 1. Arbitrary 8-byte buffer passed to TlvReader never panics and obeys length bound.
    let raw: [u8; 8] = kani::any();
    let mut reader = TlvReader::new(&raw);
    let mut steps = 0u8;
    while steps < 4 {
        match reader.next_tlv() {
            Ok(Some((_tag, val))) => assert!(val.len() <= 6),
            Ok(None) | Err(_) => break,
        }
        steps += 1;
    }

    // 2. TlvWriter capacity gate and exact TlvReader roundtrip.
    let tag: u8 = kani::any();
    let val: [u8; 4] = kani::any();
    let len: usize = kani::any();
    let cap: usize = kani::any();
    kani::assume(len <= 4 && cap <= 6);
    let mut out = [0u8; 6];
    let mut writer = TlvWriter::new(&mut out[..cap]);
    let wr = writer.write_tlv(tag, &val[..len]);
    if 2 + len <= cap {
        assert!(wr.is_ok());
        let written = writer.len();
        assert!(written == 2 + len);
        let mut r2 = TlvReader::new(&out[..written]);
        match r2.next_tlv() {
            Ok(Some((rt, rv))) => assert!(rt == tag && rv == &val[..len]),
            _ => panic!("written TLV must decode cleanly"),
        }
    } else {
        assert!(wr == Err(TlvError::BufferTooSmall));
    }

    // 3. O(1) pre-CRC framing gates in validate_mhc1_header + resolve_board_peripherals fallback.
    let short: [u8; 9] = kani::any();
    assert!(validate_mhc1_header(&short) == Err(ConfigError::TooShort));

    let hdr: [u8; 10] = kani::any();
    let res = validate_mhc1_header(&hdr);
    if hdr[0..4] != CONFIG_MAGIC {
        assert!(res == Err(ConfigError::BadMagic));
    } else if hdr[4] != CONFIG_VERSION {
        assert!(res == Err(ConfigError::UnsupportedVersion));
    } else if u16::from_le_bytes([hdr[6], hdr[7]]) != 0 {
        assert!(res == Err(ConfigError::LengthMismatch));
    } else {
        assert!(res == Ok(CONFIG_HEADER_LEN));
    }

    let mut bad_magic = hdr;
    bad_magic[0] = 0;
    let defaults = BoardHardwareDefaults::for_board(BoardTarget::XiaoNrf52840Sx1262);
    assert!(
        resolve_board_peripherals(BoardTarget::XiaoNrf52840Sx1262, &bad_magic)
            == (defaults, Some(ConfigError::BadMagic))
    );
    kani::cover!(wr.is_ok(), "tlv write succeeds");
    kani::cover!(
        wr == Err(TlvError::BufferTooSmall),
        "tlv short buffer rejected"
    );
}

/// Proof #4b: `decode_tlv_payload` accepts valid `TAG_WIRELESS_CAPS` records, enforces
/// `SleepPinPlan` bounds, rejects invalid `TAG_POWER_RAILS` (`divider_den == 0` / bad chemistry),
/// and rejects duplicate non-sentinel pin assignments.
#[kani::proof]
fn proof_tlv_payload_validation_and_duplicate_pin_rejection() {
    let with_display: bool = kani::any();
    let board = if with_display {
        BoardTarget::HeltecV3
    } else {
        BoardTarget::XiaoNrf52840Sx1262
    };
    let defaults = BoardHardwareDefaults::for_board(board);

    // Valid TAG_WIRELESS_CAPS payload matches board defaults and emits bounded SleepPinPlan.
    let valid = [
        TAG_WIRELESS_CAPS,
        4,
        defaults.wireless.caps_bits,
        defaults.wireless.gnss_pwr_pin,
        PIN_UNUSED,
        PIN_UNUSED,
    ];
    let decoded = BoardHardwareDefaults::decode_tlv_payload(&valid, board);
    assert!(decoded == Ok(defaults));
    assert!(SleepPinPlan::from_resolved(&defaults).len() <= MAX_SLEEP_PIN_HOLDS);

    // Invalid TAG_POWER_RAILS (divider_den == 0 or chemistry >= 4) fails closed with InvalidField.
    let bad_chem: u8 = kani::any();
    let bad_den_zero: bool = kani::any();
    let (den_lo, den_hi, chem) = if bad_den_zero {
        (0u8, 0u8, 0u8)
    } else {
        kani::assume(bad_chem >= 4);
        (1u8, 0u8, bad_chem)
    };
    let invalid_pwr = [
        TAG_POWER_RAILS,
        11,
        PIN_UNUSED,
        1,
        PIN_UNUSED,
        PIN_UNUSED,
        2,
        0,
        den_lo,
        den_hi,
        chem,
        PIN_UNUSED,
        1,
    ];
    assert!(
        BoardHardwareDefaults::decode_tlv_payload(&invalid_pwr, board)
            == Err(ConfigError::InvalidField)
    );

    // Duplicate non-sentinel pin fails closed with DuplicatePin.
    let dup_pin: u8 = kani::any();
    kani::assume(dup_pin != PIN_UNUSED);
    let dup = [
        TAG_WIRELESS_CAPS,
        4,
        defaults.wireless.caps_bits,
        defaults.wireless.gnss_pwr_pin,
        dup_pin,
        dup_pin,
    ];
    assert!(
        BoardHardwareDefaults::decode_tlv_payload(&dup, board)
            == Err(ConfigError::DuplicatePin(dup_pin))
    );
    kani::cover!(with_display, "board with display");
    kani::cover!(bad_den_zero, "divider_den zero rejected");
}

/// Proof #5: `BatterySamplerPolicy` enforces active-load + post-TX holdoff across `u16::MAX -> 0`
/// `sync_load_state` wraparound, rotates all 3 ring slots across 5+ samples (killing frozen-index
/// bugs), and matches the exact rounded-EMA oracle.
#[kani::proof]
fn proof_battery_sampler_post_tx_holdoff_and_median_ema_bounds() {
    use crate::battery::{is_battery_safe_for_flash_write, BatteryChemistry};

    let holdoff: u64 = kani::any();
    let interval: u64 = kani::any();
    let shift: u8 = kani::any();
    let seq0: u16 = kani::any();
    kani::assume(holdoff > 0 && holdoff <= 5_000 && interval > 0 && interval <= 5_000);

    let mut pol = BatterySamplerPolicy::new(holdoff, interval, shift);
    assert!(pol.ema_alpha_shift() >= 1 && pol.ema_alpha_shift() <= 4);

    // Active load blocks sampling; load completion across u16::MAX -> 0 wraparound arms holdoff.
    pol.sync_load_state(true, seq0, 1_000);
    assert!(!pol.can_sample(1_000) && pol.record_sample(1_000, 3_800).is_none());
    pol.sync_load_state(false, seq0.wrapping_add(1), 1_200);
    assert!(!pol.can_sample(1_200 + holdoff - 1));

    // 5-sample discharge rotation check: 3 initial `hi` readings followed by 2 `lo` readings.
    let hi: u16 = kani::any();
    let lo: u16 = kani::any();
    kani::assume(lo < hi && hi <= 5_000);
    let mut t = 1_200 + holdoff;
    assert!(pol.record_sample(t, hi) == Some(hi));
    t += interval;
    assert!(pol.record_sample(t, hi) == Some(hi));
    t += interval;
    assert!(pol.record_sample(t, hi) == Some(hi));
    t += interval;
    let e4 = match pol.record_sample(t, lo) {
        Some(v) => v,
        None => panic!("sample 4 must be accepted"),
    };
    assert!(e4 == hi); // single low spike filtered by median(lo, hi, hi) == hi
    t += interval;
    let e5 = match pol.record_sample(t, lo) {
        Some(v) => v,
        None => panic!("sample 5 must be accepted"),
    };
    let alp = pol.ema_alpha_shift() as u32;
    let expected_e5 =
        (((hi as u32) * ((1u32 << alp) - 1) + (lo as u32) + (1u32 << (alp - 1))) >> alp) as u16;
    assert!(e5 == expected_e5 && e5 >= lo && e5 <= hi);
    if hi - lo > (1u16 << (alp - 1)) {
        assert!(e5 < hi);
    }

    let mv: u16 = kani::any();
    assert!(is_battery_safe_for_flash_write(BatteryChemistry::LiIon, mv) == (mv >= 3_300));
    kani::cover!(seq0 == u16::MAX, "u16 load_seq wraparound");
    kani::cover!(hi - lo > 8 && e5 < hi, "ring rotation pulls EMA down");
}

/// Proof #6: `WakeScheduler` unifies `Overlap` and `PostWake` `required_headroom_us` margin,
/// enforces `per_wake_budget_us` even on headroom-exempt (`min_radio_headroom_us == 0`) hooks,
/// attributes `skipped_headroom` vs. `skipped_budget` distinctly, caps multi-wake aging `< 255`,
/// and enforces overrun suspension / `unsuspend`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_wake_scheduler_budget_headroom_and_overrun_suspension() {
    use crate::wake_hooks::{WakeQueue, MAX_AGED_PRIORITY};

    // 1. WakeQueue bounds: id < 32 accepted, id >= 32 rejected, take_mask clears.
    let qid: u8 = kani::any();
    let mut wq = WakeQueue::new();
    assert!(wq.enqueue(qid) == (qid < 32));
    let mask = wq.take_mask();
    assert!(wq.is_empty());
    if qid < 32 {
        assert!(mask == (1u32 << qid));
    } else {
        assert!(mask == 0);
    }

    // 2. Unified Overlap/PostWake headroom margin & exempt per_wake_budget_us bound.
    let safety_margin: u32 = kani::any();
    let wake_budget: u32 = kani::any();
    let budget_us: u32 = kani::any();
    let min_headroom: u32 = kani::any();
    let headroom: u32 = kani::any();
    let is_overlap: bool = kani::any();
    kani::assume(safety_margin <= 5_000 && wake_budget <= 5_000);
    kani::assume(
        budget_us > 0 && budget_us <= 5_000 && min_headroom <= 5_000 && headroom <= 15_000,
    );

    let phase = if is_overlap {
        WakePhase::Overlap
    } else {
        WakePhase::PostWake
    };
    let mut sched = WakeScheduler::<2>::new(wake_budget, safety_margin);
    assert!(sched.register(HookSpec {
        id: 2,
        priority: 254,
        phase,
        interval_ms: 100,
        budget_us,
        min_radio_headroom_us: min_headroom,
        max_overruns: 2,
    }));

    let req = sched.required_headroom_us(2);
    let plan = sched.plan_wake(100, 0, Some(headroom));
    let hr_ok = min_headroom == 0 || headroom >= req;
    let b_ok = is_overlap || wake_budget == 0 || budget_us <= wake_budget;
    let st = match sched.stats(2) {
        Some(s) => s,
        None => panic!("registered hook must have stats"),
    };

    if is_overlap {
        assert!(plan.overlap.contains(2) == hr_ok);
        assert!(st.skipped_headroom == u16::from(!hr_ok) && st.skipped_budget == 0);
    } else if hr_ok && b_ok {
        assert!(plan.post_wake.contains(2) && plan.planned_post_wake_us == budget_us);
    } else {
        assert!(!plan.post_wake.contains(2) && plan.planned_post_wake_us == 0);
        if !hr_ok {
            assert!(st.skipped_headroom == 1 && st.skipped_budget == 0);
        } else {
            assert!(st.skipped_headroom == 0 && st.skipped_budget == 1);
        }
    }

    // 3. Multi-wake aging saturation `< 255` + non-consecutive overrun streak reset.
    let mut age_sched = WakeScheduler::<2>::new(100, 0);
    assert!(age_sched.register(HookSpec {
        id: 1,
        priority: 255,
        phase: WakePhase::PostWake,
        interval_ms: 100,
        budget_us: 100,
        min_radio_headroom_us: 0,
        max_overruns: 0,
    }));
    assert!(age_sched.register(HookSpec {
        id: 2,
        priority: 254,
        phase: WakePhase::PostWake,
        interval_ms: 100,
        budget_us: 100,
        min_radio_headroom_us: 0,
        max_overruns: 2,
    }));
    let p1 = age_sched.plan_wake(100, 0, None);
    assert!(p1.post_wake.as_slice() == [1]);
    let _ = age_sched.record_completion(1, 100, 50);
    let p2 = age_sched.plan_wake(200, 0, None);
    assert!(p2.post_wake.as_slice() == [1]);
    let _ = age_sched.record_completion(1, 200, 50);
    let p3 = age_sched.plan_wake(300, 0, None);
    assert!(p3.post_wake.as_slice() == [1]);
    assert!(MAX_AGED_PRIORITY == 254);

    assert!(age_sched.record_completion(2, 300, 150) == HookOutcome::Overran);
    assert!(age_sched.record_completion(2, 400, 80) == HookOutcome::Completed);
    assert!(age_sched.record_completion(2, 500, 150) == HookOutcome::Overran);
    assert!(age_sched.record_completion(2, 600, 150) == HookOutcome::Suspended);
    assert!(age_sched.unsuspend(2));

    kani::cover!(
        !is_overlap && min_headroom == 0 && !b_ok,
        "exempt hook bounded by wake_budget"
    );
    kani::cover!(is_overlap && !hr_ok, "overlap bounded by safety margin");
}

/// Proof #7: Relocated `SleepController` enforces WiFi, BLE, Thread SED, capability fail-closed
/// gates, Flash DPD protection, bounded-TTL expiry, and `SleepLockTable` parity.
#[kani::proof]
#[kani::unwind(10)]
#[kani::solver(kissat)]
fn proof_sleep_controller_rails_thread_sed_flash_dpd_and_caps() {
    let board_sel: u8 = kani::any();
    let board = match board_sel % 6 {
        0 => BoardTarget::XiaoNrf52840Sx1262,
        1 => BoardTarget::XiaoEsp32S3WioSx1262,
        2 => BoardTarget::HeltecV3,
        3 => BoardTarget::Rak4631WisBlock,
        4 => BoardTarget::LilyGoTBeam,
        _ => BoardTarget::LilyGoTEcho,
    };
    let mut ctrl = SleepController::new(board);
    let now_ms: u64 = kani::any();
    kani::assume(now_ms <= 50_000);
    let wifi_active: bool = kani::any();
    let flash_write: bool = kani::any();
    let ble_low: bool = kani::any();
    let thread_low: bool = kani::any();

    let wifi_demand = if wifi_active {
        RailDemand::Active
    } else {
        RailDemand::LowPower
    };
    let wifi_res = ctrl.acquire_rail(PowerRail::Wifi, wifi_demand, now_ms, 5_000);
    if ctrl.supports_rail(PowerRail::Wifi) {
        assert!(wifi_res.is_ok());
    } else {
        assert!(wifi_res == Err(SleepControllerError::UnsupportedOnBoard));
    }

    let thread_res = ctrl.acquire_rail(PowerRail::Thread, RailDemand::LowPower, now_ms, 4_000);
    if thread_low && ctrl.supports_rail(PowerRail::Thread) {
        assert!(thread_res.is_ok());
    } else if !ctrl.supports_rail(PowerRail::Thread) {
        assert!(thread_res == Err(SleepControllerError::UnsupportedOnBoard));
    }
    if !thread_low {
        ctrl.release_rail(PowerRail::Thread);
    }

    if ble_low {
        assert!(ctrl
            .acquire_rail(PowerRail::Ble, RailDemand::LowPower, now_ms, 2_000)
            .is_ok());
    }
    if flash_write {
        assert!(ctrl
            .acquire_rail(PowerRail::ExtFlash, RailDemand::Active, now_ms, 500)
            .is_ok());
    }

    let plan = ctrl.evaluate(&crate::sleep_controller::SleepEvalInput {
        now_ms,
        radio_floor: None,
        sleep_lock_floor: None,
        is_always_on: false,
        radio_rx_autonomous: false,
        warm_cache_retained: false,
        rtc_armed: true,
    });
    if ctrl.supports_rail(PowerRail::Wifi) {
        if wifi_active {
            assert!(plan.wifi == WifiPowerMode::Active && plan.mcu_state == PowerState::Active);
        } else {
            assert!(plan.wifi == WifiPowerMode::ModemSleep);
            assert!(plan.mcu_state >= PowerState::WarmSleep && !plan.apply_amnesia);
        }
    } else {
        assert!(plan.wifi == WifiPowerMode::Off);
    }
    if thread_low && ctrl.supports_rail(PowerRail::Thread) {
        assert!(plan.thread == ThreadPowerMode::SleepyEndDevice);
        assert!(plan.mcu_state >= PowerState::WarmSleep && !plan.apply_amnesia);
    }
    if ble_low {
        assert!(plan.ble == BlePowerMode::LowPower && plan.mcu_state >= PowerState::WarmSleep);
    }
    if flash_write {
        assert!(plan.flash == FlashPowerMode::Active && plan.mcu_state == PowerState::Active);
    }
    if plan.flash == FlashPowerMode::DeepPowerDown {
        assert!(!flash_write && plan.mcu_state.is_low_power());
    }

    let mut projected = ctrl.project_sleep_locks(now_ms, SleepLockTable::new());
    if ctrl.supports_rail(PowerRail::Wifi)
        || (thread_low && ctrl.supports_rail(PowerRail::Thread))
        || ble_low
        || flash_write
    {
        assert!(projected.has_lock(SleepLockKind::PeripheralDisplayOrBle));
    }
    assert!(projected.evaluate_power_state(now_ms, false, false, true) == plan.mcu_state);

    let settled = ctrl.evaluate(&crate::sleep_controller::SleepEvalInput {
        now_ms: now_ms + 6_000,
        radio_floor: None,
        sleep_lock_floor: None,
        is_always_on: false,
        radio_rx_autonomous: false,
        warm_cache_retained: false,
        rtc_armed: true,
    });
    let can_timer_deep = ctrl.sleep_capabilities().deep_sleep_timer_wake;
    if can_timer_deep {
        assert!(settled.mcu_state == PowerState::DeepSleep && settled.apply_amnesia);
    } else {
        assert!(settled.mcu_state == PowerState::WarmSleep && !settled.apply_amnesia);
    }
    assert!(settled.wifi == WifiPowerMode::Off);
    assert!(settled.ble == BlePowerMode::Off);
    assert!(settled.thread == ThreadPowerMode::Off);
    assert!(settled.flash == FlashPowerMode::DeepPowerDown);
    assert!(settled.apply_gpio_holds);

    // acquire_rail must not downgrade demand or shorten TTL, and reset() clears all leases.
    assert!(ctrl
        .acquire_rail(PowerRail::Ble, RailDemand::Active, now_ms + 6_000, 5_000)
        .is_ok());
    assert!(ctrl
        .acquire_rail(PowerRail::Ble, RailDemand::LowPower, now_ms + 6_100, 1_000)
        .is_ok());
    let still_active = ctrl.evaluate(&crate::sleep_controller::SleepEvalInput {
        now_ms: now_ms + 8_000,
        radio_floor: None,
        sleep_lock_floor: None,
        is_always_on: false,
        radio_rx_autonomous: false,
        warm_cache_retained: false,
        rtc_armed: true,
    });
    assert!(
        still_active.ble == BlePowerMode::Active && still_active.mcu_state == PowerState::Active
    );
    ctrl.reset();
    let after_reset = ctrl.evaluate(&crate::sleep_controller::SleepEvalInput {
        now_ms: now_ms + 8_000,
        radio_floor: None,
        sleep_lock_floor: None,
        is_always_on: false,
        radio_rx_autonomous: false,
        warm_cache_retained: false,
        rtc_armed: true,
    });
    if can_timer_deep {
        assert!(after_reset.mcu_state == PowerState::DeepSleep && after_reset.apply_amnesia);
    } else {
        assert!(after_reset.mcu_state == PowerState::WarmSleep && !after_reset.apply_amnesia);
    }
    assert!(after_reset.ble == BlePowerMode::Off);
    kani::cover!(
        ctrl.supports_rail(PowerRail::Wifi) && wifi_active,
        "wifi active"
    );
    kani::cover!(
        thread_low && ctrl.supports_rail(PowerRail::Thread),
        "thread sed"
    );
    kani::cover!(flash_write, "flash active blocks dpd");
    kani::cover!(
        can_timer_deep && settled.mcu_state == PowerState::DeepSleep,
        "esp32 enters timer deep sleep"
    );
    kani::cover!(
        !can_timer_deep && settled.mcu_state == PowerState::WarmSleep,
        "nrf52840 stays in warm sleep with timer"
    );
}

/// Proof #8: NOR `WordProgram` monotonicity, production `compute_boot_streak_words`,
/// and `ClaimWindow` generation-token fencing.
#[kani::proof]
#[kani::unwind(8)]
fn proof_boot_log_streak_rollover_and_claim_window_token_fencing() {
    // NOR 1->0 bit check on legal and illegal transitions.
    assert!(WordProgram::can_program(
        BOOT_ENTRY_ERASED,
        BOOT_ENTRY_STARTED
    ));
    assert!(WordProgram::can_program(
        BOOT_ENTRY_STARTED,
        BOOT_ENTRY_HEALTHY
    ));
    assert!(!WordProgram::can_program(
        BOOT_ENTRY_HEALTHY,
        BOOT_ENTRY_STARTED
    ));
    assert!(!WordProgram::can_program(
        BOOT_ENTRY_STARTED,
        BOOT_ENTRY_ERASED
    ));

    let mut words = [BOOT_ENTRY_ERASED; 6];
    let mut expected_streak: u16 = 0;
    let mut i = 0usize;
    while i < 6 {
        let state: u8 = kani::any();
        match state % 3 {
            0 => {
                words[i] = BOOT_ENTRY_STARTED;
                expected_streak = expected_streak.saturating_add(1);
            }
            1 => {
                words[i] = BOOT_ENTRY_HEALTHY;
                expected_streak = 0;
            }
            _ => {
                // First erased entry stops scanning.
                break;
            }
        }
        i += 1;
    }
    assert!(compute_boot_streak_words(&words) == expected_streak);

    // Move-only ClaimToken prevents forging raw u32 values or replaying a token twice;
    // verify stale token t1 from a cancelled window is rejected against active token t2.
    let mut win = ClaimWindow::new();
    let t1 = match win.begin() {
        Some(t) => t,
        None => panic!("idle ClaimWindow must issue token"),
    };
    assert!(win.begin().is_none());
    assert!(win.is_current(&t1));
    win.cancel();
    assert!(!win.is_current(&t1));
    let t2 = match win.begin() {
        Some(t) => t,
        None => panic!("cancelled ClaimWindow must reissue token"),
    };
    let t1_raw = t1.raw();
    let t2_raw = t2.raw();
    assert!(t2_raw != t1_raw);
    assert!(!win.complete(t1));
    assert!(win.is_current(&t2));
    assert!(win.complete(t2));
    assert!(!win.is_active());
    kani::cover!(expected_streak >= 3, "boot loop streak reached");
    kani::cover!(t2_raw != t1_raw, "claim token advanced");
}

/// Proof #10: `RadioBridge` commit-after-acceptance, retry preservation, control admission
/// while TX is in flight, `TxId` completion fencing, and atomic `reset()`.
#[kani::proof]
#[kani::unwind(4)]
fn proof_radio_bridge_commit_after_accept_retry_and_tx_id_fencing() {
    let mut bridge = RadioBridge::<2>::new();
    let seq1: u64 = kani::any();
    let seq2: u64 = kani::any();
    let other_seq: u64 = kani::any();
    let len: usize = kani::any();
    let tx_power_cb: i16 = kani::any();
    let fill_count: u8 = kani::any();
    kani::assume(len <= MAX_INNER_MTU);
    kani::assume((200..=3_000).contains(&tx_power_cb));
    kani::assume(fill_count <= 2);
    kani::assume(other_seq != seq1);

    let mut f = 0u8;
    while f < fill_count {
        assert!(bridge.push(NodeOutput::SetRadioMode(RadioMode::Sleep)));
        f += 1;
    }

    let tx1 = NodeOutput::RadioTx {
        tx_id: TxId::from_sequence(seq1),
        freq_hz: 906_875_000,
        phy: PhyModulation::EU_DEF_FAST,
        tx_power_cb,
        bytes: [0u8; MAX_INNER_MTU],
        len,
    };
    let tx2 = NodeOutput::RadioTx {
        tx_id: TxId::from_sequence(seq2),
        freq_hz: 906_875_000,
        phy: PhyModulation::EU_DEF_FAST,
        tx_power_cb,
        bytes: [0u8; MAX_INNER_MTU],
        len,
    };

    let accepted = bridge.push(tx1);
    if fill_count == 2 {
        assert!(!accepted);
        assert!(!bridge.tx_active());
        assert!(bridge.tx_load_seq() == 0);
        assert!(bridge.has_pending_retry());
        assert!(bridge.rejected() == 1);
        // Second TX while retry is staged must be rejected without clobbering seq1.
        assert!(!bridge.push(tx2));
        match bridge.staged_tx() {
            Some(s) => {
                assert!(s.tx_id == TxId::from_sequence(seq1));
                assert!(s.tx_power_cb == tx_power_cb);
            }
            None => panic!("rejected TX must remain staged"),
        }
        assert!(bridge.pop_command().is_some());
        assert!(bridge.retry_pending());
        assert!(bridge.tx_active());
        assert!(bridge.tx_load_seq() == 1);
        assert!(!bridge.has_pending_retry());
    } else {
        assert!(accepted);
        assert!(bridge.tx_active());
        assert!(bridge.tx_load_seq() == 1);
        assert!(!bridge.has_pending_retry());
        // Concurrent TX rejected; control command still admitted whenever queue has space.
        assert!(!bridge.push(tx2));
        if fill_count == 1 {
            // Queue holds [SetMode(Sleep), StartStagedTx(seq1)] -> full until driver pops one.
            assert!(!bridge.push(NodeOutput::SetTimer {
                at_ms: 100,
                timer_id: TimerId::BeaconTick,
            }));
            assert!(bridge.pop_command().is_some());
        }
        assert!(bridge.push(NodeOutput::SetTimer {
            at_ms: 100,
            timer_id: TimerId::BeaconTick,
        }));
    }

    assert!(!bridge.complete_tx(TxId::from_sequence(other_seq)));
    assert!(bridge.tx_active());
    assert!(bridge.complete_tx(TxId::from_sequence(seq1)));
    assert!(!bridge.tx_active());
    assert!(bridge.staged_tx().is_none());

    bridge.reset();
    assert!(bridge.queue_len() == 0);
    assert!(!bridge.tx_active());
    assert!(bridge.tx_load_seq() == 0);
    assert!(!bridge.has_pending_retry());
    assert!(bridge.staged_tx().is_none());
    kani::cover!(fill_count == 2, "full queue retry path");
    kani::cover!(fill_count == 1, "in-flight full queue control path");
    kani::cover!(fill_count == 0, "in-flight open queue control path");
}

/// Proof #11: `select_active_slot` thresholds, equal-`seq` fail-closed rejection,
/// `FailedSectors` reclaim fixed-point stability, and `plan_slot_commit` guards.
#[kani::proof]
fn proof_storage_slot_selection_rollback_reclaim_and_commit_guards() {
    let a_valid: bool = kani::any();
    let b_valid: bool = kani::any();
    let seq_a: u32 = kani::any();
    let seq_b: u32 = kani::any();
    let len_a: usize = kani::any();
    let len_b: usize = kani::any();
    let streak: u16 = kani::any();
    kani::assume(len_a <= 2_048 && len_b <= 2_048);
    // SlotHeader::decode rejects seq == 0.
    kani::assume(!a_valid || seq_a > 0);
    kani::assume(!b_valid || seq_b > 0);

    let slot_a = if a_valid {
        Some(SlotSummary {
            seq: seq_a,
            len: len_a,
        })
    } else {
        None
    };
    let slot_b = if b_valid {
        Some(SlotSummary {
            seq: seq_b,
            len: len_b,
        })
    } else {
        None
    };

    let sel = select_active_slot(slot_a, slot_b, streak);
    if a_valid && b_valid && seq_a == seq_b {
        assert!(sel.choice == ConfigLoadChoice::CompiledDefaults);
        assert!(sel.failed_sectors == FailedSectors::BOTH);
    } else if streak >= BOOT_LOOP_DEFAULTS_THRESHOLD {
        assert!(sel.choice == ConfigLoadChoice::CompiledDefaults);
        assert!(sel.failed_sectors.contains(PersistentConfigStore::SECTOR_A) == a_valid);
        assert!(sel.failed_sectors.contains(PersistentConfigStore::SECTOR_B) == b_valid);
    } else if streak >= BOOT_LOOP_THRESHOLD {
        if a_valid && b_valid {
            if seq_a > seq_b {
                assert!(
                    sel.choice
                        == ConfigLoadChoice::Rollback {
                            sector: PersistentConfigStore::SECTOR_B,
                            seq: seq_b,
                            len: len_b,
                        }
                );
                assert!(sel.failed_sectors == FailedSectors::SLOT_A);
            } else {
                assert!(
                    sel.choice
                        == ConfigLoadChoice::Rollback {
                            sector: PersistentConfigStore::SECTOR_A,
                            seq: seq_a,
                            len: len_a,
                        }
                );
                assert!(sel.failed_sectors == FailedSectors::SLOT_B);
            }
        } else {
            assert!(sel.choice == ConfigLoadChoice::CompiledDefaults);
            assert!(sel.failed_sectors.contains(PersistentConfigStore::SECTOR_A) == a_valid);
            assert!(sel.failed_sectors.contains(PersistentConfigStore::SECTOR_B) == b_valid);
        }
    } else {
        assert!(sel.failed_sectors == FailedSectors::NONE);
        if a_valid && b_valid {
            let expected_sector = if seq_a > seq_b {
                PersistentConfigStore::SECTOR_A
            } else {
                PersistentConfigStore::SECTOR_B
            };
            let expected_seq = if seq_a > seq_b { seq_a } else { seq_b };
            let expected_len = if seq_a > seq_b { len_a } else { len_b };
            assert!(
                sel.choice
                    == ConfigLoadChoice::Primary {
                        sector: expected_sector,
                        seq: expected_seq,
                        len: expected_len,
                    }
            );
        }
    }

    // Inductive fixed point after mark_boot_healthy erases failed_sectors and resets streak = 0.
    let after_a = if sel.failed_sectors.contains(PersistentConfigStore::SECTOR_A) {
        None
    } else {
        slot_a
    };
    let after_b = if sel.failed_sectors.contains(PersistentConfigStore::SECTOR_B) {
        None
    } else {
        slot_b
    };
    let next = select_active_slot(after_a, after_b, 0);
    assert!(next.failed_sectors == FailedSectors::NONE);
    match sel.choice {
        ConfigLoadChoice::CompiledDefaults => {
            assert!(next.choice == ConfigLoadChoice::CompiledDefaults);
        }
        ConfigLoadChoice::Primary { sector, seq, len }
        | ConfigLoadChoice::Rollback { sector, seq, len } => {
            assert!(next.choice == ConfigLoadChoice::Primary { sector, seq, len });
        }
    }

    // Commit gates and non-wrapping sequence allocation.
    let boot_healthy: bool = kani::any();
    let committed_this_boot: bool = kani::any();
    let battery_safe: bool = kani::any();
    let plan = plan_slot_commit(
        slot_a,
        slot_b,
        boot_healthy,
        committed_this_boot,
        battery_safe,
    );
    if !boot_healthy {
        assert!(plan == Err(StorageError::UnconfirmedBoot));
    } else if committed_this_boot {
        assert!(plan == Err(StorageError::AlreadyCommittedThisBoot));
    } else if !battery_safe {
        assert!(plan == Err(StorageError::LowBattery));
    } else if a_valid && b_valid && seq_a == seq_b {
        assert!(plan == Err(StorageError::InvalidHeader));
    } else {
        let max_seq = match (a_valid, b_valid) {
            (true, true) => seq_a.max(seq_b),
            (true, false) => seq_a,
            (false, true) => seq_b,
            (false, false) => 0,
        };
        if max_seq == u32::MAX {
            assert!(plan == Err(StorageError::SequenceExhausted));
        } else {
            match plan {
                Ok((target, next_seq)) => {
                    assert!(next_seq == max_seq + 1);
                    if a_valid && b_valid {
                        let newest = if seq_a > seq_b {
                            PersistentConfigStore::SECTOR_A
                        } else {
                            PersistentConfigStore::SECTOR_B
                        };
                        assert!(target != newest);
                    } else if a_valid {
                        assert!(target == PersistentConfigStore::SECTOR_B);
                    } else {
                        assert!(target == PersistentConfigStore::SECTOR_A);
                    }
                }
                Err(_) => panic!("valid commit plan must succeed"),
            }
        }
    }

    kani::cover!(
        a_valid && b_valid && seq_a == seq_b,
        "equal seq fails closed"
    );
    kani::cover!(
        streak >= BOOT_LOOP_THRESHOLD
            && streak < BOOT_LOOP_DEFAULTS_THRESHOLD
            && a_valid
            && b_valid
            && seq_a != seq_b,
        "rollback path"
    );
    kani::cover!(
        streak >= BOOT_LOOP_DEFAULTS_THRESHOLD && a_valid && b_valid,
        "defaults threshold"
    );
    kani::cover!(
        plan == Err(StorageError::SequenceExhausted),
        "u32 max seq exhausted"
    );
}

/// Proof #12: `WifiPowerPolicy` never escalates without `active_traffic`, `AdaptivePollCadence`
/// stays bounded, `ThreadSedCadence` honors LoRa TX guard, and `RailPowerGate` fails closed.
#[kani::proof]
fn proof_cadence_wifi_non_escalation_and_rail_power_gate_bounds() {
    let idle_t: u64 = kani::any();
    let off_t: u64 = kani::any();
    let dwell: u64 = kani::any();
    let now1: u64 = kani::any();
    let now2: u64 = kani::any();
    let keep_assoc: bool = kani::any();
    kani::assume(idle_t <= 10_000 && off_t <= 20_000 && dwell <= 5_000);
    kani::assume(now1 <= 50_000 && now2 <= 50_000);

    let mut wifi = WifiPowerPolicy::new(idle_t, off_t, dwell);
    assert!(wifi.modem_to_off_ms() >= wifi.idle_to_modem_sleep_ms());
    // Fresh policy with no traffic never wakes to Active.
    let m0 = wifi.evaluate(now1, false, false);
    assert!(m0 == WifiPowerMode::Off);
    let m1 = wifi.evaluate(now2, false, keep_assoc);
    assert!(m1 != WifiPowerMode::Active);
    if !keep_assoc {
        assert!(m1 == WifiPowerMode::Off);
    }

    // Active traffic enters Active; subsequent idle never escalates back up.
    assert!(wifi.evaluate(now1, true, false) == WifiPowerMode::Active);
    let m_after = wifi.evaluate(now2, false, keep_assoc);
    let m_later = wifi.evaluate(now2.saturating_add(dwell).saturating_add(1), false, false);
    assert!(m_later <= m_after);
    wifi.reset();
    assert!(wifi.mode() == WifiPowerMode::Off);
    assert!(wifi.evaluate(now1, false, false) == WifiPowerMode::Off);

    // AdaptivePollCadence bounds [effective_min, effective_max].
    let min_ms: u32 = kani::any();
    let max_ms: u32 = kani::any();
    kani::assume(min_ms <= 50_000 && max_ms <= 100_000);
    let mut poll = AdaptivePollCadence::new(min_ms, max_ms);
    let lo = poll.min_ms();
    let hi = poll.max_ms();
    let p1 = poll.on_idle();
    assert!(p1 >= lo && p1 <= hi);
    let p2 = poll.on_activity();
    assert!(p2 == lo);

    // ThreadSedCadence guard during pending LoRa TX.
    let idle_p: u32 = kani::any();
    let active_p: u32 = kani::any();
    let guard_p: u32 = kani::any();
    let active_sess: bool = kani::any();
    let sed = ThreadSedCadence::new(idle_p, active_p, guard_p);
    assert!(sed.recommended_poll_ms(true, active_sess) >= guard_p);

    // RailPowerGate checked underflow, pin_level parity, and reset.
    let active_high: bool = kani::any();
    let mut gate = RailPowerGate::new(active_high);
    assert!(gate.pin_level() == !active_high);
    assert!(gate.release() == Err(RailGateError::AlreadyReleased));
    match gate.acquire() {
        Ok(lvl) => assert!(lvl == active_high && gate.is_energized()),
        Err(_) => panic!("first acquire must succeed"),
    }
    match gate.acquire() {
        Ok(lvl) => assert!(lvl == active_high && gate.active_users() == 2),
        Err(_) => panic!("second acquire must succeed"),
    }
    match gate.release() {
        Ok(lvl) => assert!(lvl == active_high && gate.is_energized()),
        Err(_) => panic!("release from 2 must succeed"),
    }
    match gate.release() {
        Ok(lvl) => assert!(lvl == !active_high && !gate.is_energized()),
        Err(_) => panic!("release from 1 must succeed"),
    }
    assert!(gate.release() == Err(RailGateError::AlreadyReleased));
    gate.reset();
    assert!(gate.active_users() == 0);
    kani::cover!(m_after == WifiPowerMode::ModemSleep, "wifi modem sleep");
    kani::cover!(m_later == WifiPowerMode::Off, "wifi off");
}

/// Proof #13: Two-level `SleepLock` / `SleepGuard` (`Light` vs `Deep`) multi-nested out-of-order
/// RAII invariants.
#[kani::proof]
fn proof_sleep_lock_nested_light_and_deep_guards() {
    use crate::sleep_lock::{SleepLock, SleepLockPowerExt};
    let lock = SleepLock::new();
    let hold_deep_1: bool = kani::any();
    let hold_deep_2: bool = kani::any();
    let hold_light_1: bool = kani::any();
    let hold_light_2: bool = kani::any();

    {
        let gd1 = if hold_deep_1 {
            Some(lock.acquire_no_deep_sleep())
        } else {
            None
        };
        let gd2 = if hold_deep_2 {
            Some(lock.acquire_no_deep_sleep())
        } else {
            None
        };
        let gl1 = if hold_light_1 {
            Some(lock.acquire_no_light_sleep())
        } else {
            None
        };
        let gl2 = if hold_light_2 {
            Some(lock.acquire_no_light_sleep())
        } else {
            None
        };

        let any_light = hold_light_1 || hold_light_2;
        let any_deep = hold_deep_1 || hold_deep_2;
        assert!(lock.can_light_sleep() == !any_light);
        assert!(lock.can_deep_sleep() == (!any_light && !any_deep));
        if any_light {
            assert!(lock.min_power_state() == Some(PowerState::Active));
        } else if any_deep {
            assert!(lock.min_power_state() == Some(PowerState::WarmSleep));
        } else {
            assert!(lock.min_power_state().is_none());
        }

        // Drop one guard of each kind while the second may still be held.
        drop(gd1);
        drop(gl1);
        assert!(lock.can_light_sleep() == !hold_light_2);
        assert!(lock.can_deep_sleep() == (!hold_light_2 && !hold_deep_2));
        drop(gd2);
        drop(gl2);
    }
    assert!(lock.can_deep_sleep());
    assert!(lock.active_light_guards() == 0 && lock.active_deep_guards() == 0);
    assert!(lock.min_power_state().is_none());
    kani::cover!(
        hold_deep_1 && hold_deep_2 && !hold_light_1 && !hold_light_2,
        "nested deep-only guards allow light sleep"
    );
    kani::cover!(
        hold_light_1 && hold_light_2,
        "nested light guards force Active until all drop"
    );
}

/// Proof #14: `SleepController::evaluate_with_autonomous_rx` across all 6 boards with independent
/// symbolic `radio_floor`, `sleep_lock_floor`, `warm_cache_retained`, `rtc_armed`, `Display`,
/// `Crypto`, `ExtFlash`, and `apply_radio_holds` / `SleepPinPlan::from_resolved_for_mode` safety.
#[kani::proof]
#[kani::unwind(10)]
#[kani::solver(kissat)]
fn proof_sleep_controller_autonomous_rx_allows_warm_sleep_and_forbids_deep_sleep() {
    use crate::clocks::CpuClockProfile;
    use meshanthrope_core::boards::PinFunction;

    let board_sel: u8 = kani::any();
    kani::assume(board_sel < 6);
    let board = match board_sel {
        0 => BoardTarget::XiaoNrf52840Sx1262,
        1 => BoardTarget::XiaoEsp32S3WioSx1262,
        2 => BoardTarget::HeltecV3,
        3 => BoardTarget::Rak4631WisBlock,
        4 => BoardTarget::LilyGoTBeam,
        _ => BoardTarget::LilyGoTEcho,
    };
    let mut ctrl = SleepController::new(board);
    let autonomous_rx: bool = kani::any();
    let active_tx: bool = kani::any();
    let ext_flash: bool = kani::any();
    let crypto_active: bool = kani::any();
    let display_active: bool = kani::any();
    let warm_cache_retained: bool = kani::any();
    let rtc_armed: bool = kani::any();
    let lock_sel: u8 = kani::any();

    if ext_flash {
        assert!(ctrl
            .acquire_rail(PowerRail::ExtFlash, RailDemand::Active, 1_000, 500)
            .is_ok());
    }
    if crypto_active {
        assert!(ctrl
            .acquire_rail(PowerRail::Crypto, RailDemand::Active, 1_000, 500)
            .is_ok());
    }
    let display_on = display_active
        && ctrl
            .acquire_rail(PowerRail::Display, RailDemand::Active, 1_000, 500)
            .is_ok();

    let radio_floor = if active_tx {
        Some(PowerState::Active)
    } else {
        None
    };
    // Independent symbolic sleep_lock_floor (not redundant with autonomous_rx!).
    let sleep_lock_floor = match lock_sel % 3 {
        0 => None,
        1 => Some(PowerState::WarmSleep),
        _ => Some(PowerState::Active),
    };

    let plan = ctrl.evaluate(&crate::sleep_controller::SleepEvalInput {
        now_ms: 1_000,
        radio_floor,
        sleep_lock_floor,
        is_always_on: false,
        radio_rx_autonomous: autonomous_rx,
        warm_cache_retained,
        rtc_armed,
    });
    assert!(plan.radio_rx_autonomous == autonomous_rx);
    assert!(plan.apply_gpio_holds == plan.mcu_state.is_low_power());
    // Critical RF safety invariant: radio switch / TCXO holds MUST NOT assert while SX1262 listens autonomously!
    assert!(plan.apply_radio_holds == (plan.mcu_state.is_low_power() && !autonomous_rx));

    let defaults = BoardHardwareDefaults::for_board(board);
    let pin_plan = SleepPinPlan::from_resolved_for_mode(&defaults, autonomous_rx);
    if autonomous_rx {
        assert!(plan.mcu_state >= PowerState::WarmSleep && !plan.apply_amnesia);
        let w: usize = kani::any();
        if let Some(h) = pin_plan.get(w) {
            assert!(!matches!(
                h.function,
                PinFunction::RfSwitchRxEn | PinFunction::TcxoEnable | PinFunction::RadioReset
            ));
        }
    }
    if ext_flash {
        assert!(plan.flash == FlashPowerMode::Active && plan.mcu_state == PowerState::Active);
    }
    if crypto_active || display_on {
        assert!(plan.cpu_clock == CpuClockProfile::HighMhz && plan.mcu_state == PowerState::Active);
    } else {
        assert!(plan.cpu_clock == CpuClockProfile::LowMhz);
    }
    if autonomous_rx
        && !active_tx
        && !ext_flash
        && !crypto_active
        && !display_on
        && sleep_lock_floor != Some(PowerState::Active)
    {
        assert!(plan.mcu_state == PowerState::WarmSleep && !plan.apply_radio_holds);
    }
    if !autonomous_rx
        && !active_tx
        && !ext_flash
        && !crypto_active
        && !display_on
        && sleep_lock_floor.is_none()
        && !warm_cache_retained
        && !rtc_armed
    {
        if ctrl
            .sleep_capabilities()
            .configured_wake_pins
            .has_external_wake()
        {
            assert!(plan.mcu_state == PowerState::PowerDown && plan.apply_amnesia);
        } else {
            assert!(plan.mcu_state == PowerState::WarmSleep && !plan.apply_amnesia);
        }
    }
    kani::cover!(
        autonomous_rx && plan.mcu_state == PowerState::WarmSleep,
        "autonomous RX settles to WarmSleep without radio holds"
    );
    kani::cover!(
        !crypto_active && display_on && plan.cpu_clock == CpuClockProfile::HighMhz,
        "display boosts CPU clock"
    );
    kani::cover!(
        plan.mcu_state == PowerState::PowerDown,
        "power-down reached when RTC unarmed and external wake pin present"
    );
    kani::cover!(
        !rtc_armed
            && !ctrl
                .sleep_capabilities()
                .configured_wake_pins
                .has_external_wake()
            && plan.mcu_state == PowerState::WarmSleep,
        "headless board without external wake pin refuses PowerDown"
    );
}

/// Proof #15: Real torn-write prefix rejection (`cut in 1..=(N+2)` over an already-valid block),
/// `clocks` probe/plan/RC-cal gating (`period_q19 == 0` rejected), strict `InvalidPayload` flag
/// validation, tag/version mismatch, and 128-bit single-bit-flip rejection.
#[kani::proof]
fn proof_clock_plan_rc_cal_gating_and_rtc_retention_torn_write_rejection() {
    use crate::clocks::{
        clamp_sleep_clock_ppm, plan_sleep_clocks, BoardClocks, LowFreqClockDiscovery,
        SleepClockState, XtalProbeOutcome, MAX_SLEEP_CLOCK_PPM, MIN_SLEEP_CLOCK_PPM,
        RC_CAL_INTERVAL_MS, RTC_CLOCK_RETENTION_WORDS,
    };
    use crate::retention::{RetentionError, RtcBlockTag, RtcRetentionSlot};

    // 1. Real torn-write proof over an already-valid block in RAM: interrupting write_committed
    // at ANY intermediate step `cut in 1..=(N+2)` MUST fail closed with `EmptyOrTorn`!
    const N: usize = 2;
    let old_payload: [u32; N] = [kani::any(), kani::any()];
    let new_payload: [u32; N] = [kani::any(), kani::any()];
    let mut ram = [0u32; N + 2];
    assert!(RtcRetentionSlot::<N>::encode_to_slice(
        RtcBlockTag::CLOCK_PLAN,
        1,
        &old_payload,
        &mut ram,
    ));
    assert!(RtcRetentionSlot::<N>::validate(&ram, RtcBlockTag::CLOCK_PLAN, 1) == Ok(old_payload));

    let cut: usize = (kani::any::<usize>() % (N + 2)) + 1;
    let mut step = 0usize;
    RtcRetentionSlot::<N>::write_committed(
        RtcBlockTag::CLOCK_PLAN,
        1,
        &new_payload,
        |idx, val| {
            if step < cut {
                ram[idx] = val;
            }
            step += 1;
        },
        || {},
    );
    assert!(step == N + 3);
    assert!(
        RtcRetentionSlot::<N>::validate(&ram, RtcBlockTag::CLOCK_PLAN, 1)
            == Err(RetentionError::EmptyOrTorn)
    );

    // 2. PPM clamping + all discovery x probe combinations + zero-period rejection.
    let raw_ppm: u16 = kani::any();
    let clamped = clamp_sleep_clock_ppm(raw_ppm);
    assert!(clamped >= MIN_SLEEP_CLOCK_PPM && clamped <= MAX_SLEEP_CLOCK_PPM);

    let has_xtal: bool = kani::any();
    let probe_sel: u8 = kani::any();
    let probe = match probe_sel % 3 {
        0 => XtalProbeOutcome::Skipped,
        1 => XtalProbeOutcome::Oscillating,
        _ => XtalProbeOutcome::TimedOut,
    };
    let clocks = BoardClocks {
        lfclk: if has_xtal {
            LowFreqClockDiscovery::ProbeExternalXtal32k {
                xtal_accuracy_ppm: raw_ppm,
                rc_accuracy_ppm: MAX_SLEEP_CLOCK_PPM,
            }
        } else {
            LowFreqClockDiscovery::InternalRcOnly {
                accuracy_ppm: raw_ppm,
            }
        },
        hf_xtal_ble_lp_fallback: false,
    };
    let plan = plan_sleep_clocks(clocks, probe);
    assert!(plan.uses_ext_xtal32k == (has_xtal && probe == XtalProbeOutcome::Oscillating));
    assert!(plan.needs_rc_calibration == !plan.uses_ext_xtal32k);

    let mut state = SleepClockState::from_plan(plan);
    let mut sched = WakeScheduler::<2>::new(4_000, 1_000);
    assert!(
        state.sync_rc_cal_hook(&mut sched, RC_CAL_INTERVAL_MS, 800) == plan.needs_rc_calibration
    );

    let period_q19: u32 = kani::any();
    let recorded = state.record_rc_cal(period_q19);
    assert!(recorded == (plan.needs_rc_calibration && period_q19 != 0));

    let mut words = [0u32; RTC_CLOCK_RETENTION_WORDS];
    assert!(state.save_to_storage(&mut words));
    let restored = SleepClockState::load_from_storage(&words);
    match (state, restored) {
        (
            SleepClockState::Xtal32k { accuracy_ppm: a },
            Ok(SleepClockState::Xtal32k { accuracy_ppm: b }),
        ) => {
            assert!(a == b);
        }
        (
            SleepClockState::InternalRc {
                accuracy_ppm: a,
                ble_uses_main_xtal: a_main,
                last_cal_period_q19: pa,
                ..
            },
            Ok(SleepClockState::InternalRc {
                accuracy_ppm: b,
                ble_uses_main_xtal: b_main,
                last_cal_period_q19: pb,
                ..
            }),
        ) => {
            assert!(b == clamp_sleep_clock_ppm(a) && b_main == a_main && pa == pb);
        }
        _ => panic!("persisted clock state must roundtrip"),
    }

    // 3. Tag/version mismatch & strict InvalidPayload clock-flag validation.
    assert!(
        RtcRetentionSlot::<2>::validate(&words, RtcBlockTag::MARGIN_HISTOGRAM, 1)
            == Err(RetentionError::TagOrVersionMismatch)
    );
    let mut bad_words = [0u32; RTC_CLOCK_RETENTION_WORDS];
    assert!(RtcRetentionSlot::<2>::encode_to_slice(
        RtcBlockTag::CLOCK_PLAN,
        1,
        &[(1u32 << 19) | (1u32 << 17) | 30, 99],
        &mut bad_words,
    ));
    assert!(SleepClockState::restore_retention(&bad_words) == Err(RetentionError::InvalidPayload));

    // 4. Every single-bit flip across all 128 bits (4 x u32) is rejected!
    let bit_idx: usize = kani::any();
    kani::assume(bit_idx < 128);
    let mut flipped = words;
    flipped[bit_idx / 32] ^= 1u32 << (bit_idx % 32);
    assert!(RtcRetentionSlot::<2>::validate(&flipped, RtcBlockTag::CLOCK_PLAN, 1).is_err());
    assert!(
        RtcRetentionSlot::<2>::validate(&words[..3], RtcBlockTag::CLOCK_PLAN, 1)
            == Err(RetentionError::EmptyOrTorn)
    );

    kani::cover!(cut == 1, "torn right after header invalidate");
    kani::cover!(cut == N + 2, "torn right before final commit");
    kani::cover!(
        RtcRetentionSlot::<2>::validate(&flipped, RtcBlockTag::CLOCK_PLAN, 1)
            == Err(RetentionError::ChecksumMismatch),
        "single-bit flip caught by checksum"
    );
}

/// Proof #16: `BoardHardwareDefaults::sleep_capabilities()` parity with `McuSleepCapabilities::for_board`,
/// `BleIdlePolicy::default_for_board` + `BleCompanionController` (`StayConnected` vs `DisconnectAfterIdle`
/// with GATT activity reset), `BlePowerMode::LowPower` keeping `CpuClockProfile::LowMhz`, and missing-`DIO1`
/// autonomous RX forcing `PowerState::Active`.
#[kani::proof]
#[kani::unwind(10)]
#[kani::solver(kissat)]
fn proof_ble_companion_controller_idle_policy_and_sleep_capabilities() {
    use crate::cadence::{BleCompanionController, BleIdlePolicy, DEFAULT_RC_BLE_IDLE_TIMEOUT_MS};
    use crate::clocks::CpuClockProfile;
    use crate::config::{McuSleepCapabilities, WakePinMask, WakePinSource};

    let board_sel: u8 = kani::any();
    kani::assume(board_sel < 6);
    let board = match board_sel {
        0 => BoardTarget::XiaoNrf52840Sx1262,
        1 => BoardTarget::XiaoEsp32S3WioSx1262,
        2 => BoardTarget::HeltecV3,
        3 => BoardTarget::Rak4631WisBlock,
        4 => BoardTarget::LilyGoTBeam,
        _ => BoardTarget::LilyGoTEcho,
    };
    let is_mains: bool = kani::any();

    let defaults = BoardHardwareDefaults::for_board(board);
    assert!(defaults.sleep_capabilities() == McuSleepCapabilities::for_board(board));

    let mut ble = BleCompanionController::for_board(board, is_mains);
    ble.on_connect(1_000);
    assert!(ble.mode() == BlePowerMode::LowPower && ble.forbids_deep_sleep());

    // Halfway through idle timeout, GATT activity resets the idle timer.
    let mid_t = 1_000 + (DEFAULT_RC_BLE_IDLE_TIMEOUT_MS as u64 / 2);
    assert!(ble.evaluate(mid_t) == BlePowerMode::LowPower);
    ble.on_gatt_activity(mid_t);
    assert!(ble.mode() == BlePowerMode::Active);
    ble.on_gatt_idle(mid_t + 100);
    assert!(ble.mode() == BlePowerMode::LowPower);

    // Before full timeout after GATT idle, still connected on ALL boards.
    let before_exp = mid_t + 100 + DEFAULT_RC_BLE_IDLE_TIMEOUT_MS as u64 - 1;
    assert!(ble.evaluate(before_exp) == BlePowerMode::LowPower);

    // At/after timeout: RC-only battery ESP32 disconnects to Off; XTAL/mains stays connected.
    let at_exp = mid_t + 100 + DEFAULT_RC_BLE_IDLE_TIMEOUT_MS as u64;
    let final_mode = ble.evaluate(at_exp);
    if !is_mains && !board.profile().has_ext_xtal32k {
        assert!(matches!(
            ble.policy(),
            BleIdlePolicy::DisconnectAfterIdle { .. }
        ));
        assert!(final_mode == BlePowerMode::Off && !ble.forbids_deep_sleep());
    } else {
        assert!(ble.policy() == BleIdlePolicy::StayConnected);
        assert!(final_mode == BlePowerMode::LowPower && ble.forbids_deep_sleep());
    }

    // Connected BLE LowPower in SleepController holds >= WarmSleep AND CpuClockProfile::LowMhz.
    let mut sc = SleepController::new(board);
    assert!(sc
        .acquire_rail(PowerRail::Ble, RailDemand::LowPower, 1_000, 5_000)
        .is_ok());
    let plan = sc.evaluate(&crate::sleep_controller::SleepEvalInput {
        now_ms: 1_000,
        radio_floor: None,
        sleep_lock_floor: None,
        is_always_on: false,
        radio_rx_autonomous: false,
        warm_cache_retained: false,
        rtc_armed: true,
    });
    assert!(plan.ble == BlePowerMode::LowPower);
    assert!(plan.mcu_state >= PowerState::WarmSleep && !plan.apply_amnesia);
    assert!(plan.cpu_clock == CpuClockProfile::LowMhz);

    // Missing DIO1 wake pin in "MHC1" with autonomous RX must stay PowerState::Active.
    let no_dio1_caps = McuSleepCapabilities {
        deep_sleep_timer_wake: true,
        deep_sleep_retains_sram: false,
        has_external_32k_xtal: false,
        configured_wake_pins: WakePinMask::EMPTY.with(WakePinSource::UserButton0),
    };
    let mut sc_no_dio1 = SleepController::with_sleep_capabilities(
        BoardTarget::XiaoEsp32S3WioSx1262,
        sc.capabilities(),
        no_dio1_caps,
    );
    let plan_no_dio1 = sc_no_dio1.evaluate(&crate::sleep_controller::SleepEvalInput {
        now_ms: 1_000,
        radio_floor: None,
        sleep_lock_floor: None,
        is_always_on: false,
        radio_rx_autonomous: true,
        warm_cache_retained: false,
        rtc_armed: true,
    });
    assert!(plan_no_dio1.mcu_state == PowerState::Active && !plan_no_dio1.apply_amnesia);

    kani::cover!(
        final_mode == BlePowerMode::Off,
        "rc-only battery esp32 disconnects after idle"
    );
    kani::cover!(
        final_mode == BlePowerMode::LowPower && !is_mains,
        "xtal battery board stays connected"
    );
    kani::cover!(
        final_mode == BlePowerMode::LowPower && is_mains,
        "mains board stays connected"
    );
}

/// Proof #17: `RtcAllocator` non-overlapping `RtcSlotHandle<T>` carving (`RtcNonceGuardSlot` +
/// `RtcWorkingCellSlot`) and `DeepSleepPermit::try_new` hardware wake-source gating (`HYP-06`).
#[kani::proof]
#[kani::unwind(10)]
#[kani::solver(kissat)]
fn proof_rtc_allocator_storable_handles_and_deep_sleep_permit() {
    use crate::retention::{
        RtcAllocator, RtcNonceGuardSlot, RtcWorkingCellSlot, RTC_RETENTION_MAGIC,
    };
    use crate::sleep_lock::{
        DeepSleepDenyReason, DeepSleepPermit, DeepSleepWakeContext, SleepLock,
    };
    use meshanthrope_core::crypto::RebootNonceGuard;
    use meshanthrope_core::persistence::{TtlLeaseMeta, WorkingCellLease};

    let mut bank = [0u32; 16];
    let mut alloc = RtcAllocator::<RTC_RETENTION_MAGIC>::for_bank(&bank);
    let h_nonce = alloc.carve::<RtcNonceGuardSlot>().unwrap();
    let h_cell = alloc.carve::<RtcWorkingCellSlot>().unwrap();
    assert!(h_nonce.base_word() as usize + h_nonce.word_len() <= h_cell.base_word() as usize);

    let epoch: u32 = kani::any();
    kani::assume(epoch >= 1);
    let msg_counter: u32 = kani::any();
    let nonce = RtcNonceGuardSlot(RebootNonceGuard {
        reboot_epoch: epoch,
        msg_counter,
    });
    let ttl_s: u32 = kani::any();
    kani::assume(ttl_s >= 1);
    let cell = RtcWorkingCellSlot(WorkingCellLease {
        cell_id: kani::any(),
        working_freq_hz: kani::any(),
        epoch: kani::any(),
        meta: TtlLeaseMeta {
            issued_at_s: kani::any(),
            ttl_s,
        },
    });
    assert!(h_nonce.stash(&mut bank, &nonce).is_ok());
    assert!(h_cell.stash(&mut bank, &cell).is_ok());
    assert!(h_nonce.restore(&bank) == Ok(nonce));
    assert!(h_cell.restore(&bank) == Ok(cell));

    // DeepSleepPermit::try_new enforces nRF52840 !timer_wake and headless !external_wake.
    let board_sel: u8 = kani::any();
    kani::assume(board_sel < 6);
    let board = match board_sel {
        0 => BoardTarget::XiaoNrf52840Sx1262,
        1 => BoardTarget::XiaoEsp32S3WioSx1262,
        2 => BoardTarget::HeltecV3,
        3 => BoardTarget::Rak4631WisBlock,
        4 => BoardTarget::LilyGoTBeam,
        _ => BoardTarget::LilyGoTEcho,
    };
    let timer_armed: bool = kani::any();
    let defaults = BoardHardwareDefaults::for_board(board);
    let caps = defaults.sleep_capabilities();
    let pin_plan = defaults.to_miser_sleep_pin_plan();
    let lock = SleepLock::new();
    let ctx = DeepSleepWakeContext::wakeable(
        board.profile().mcu.max_deep_sleep_wake_pin(),
        caps.deep_sleep_timer_wake,
        timer_armed,
        false,
    );
    let permit = DeepSleepPermit::try_new(&lock, &pin_plan, ctx);
    if timer_armed && !caps.deep_sleep_timer_wake {
        assert!(matches!(
            permit,
            Err(DeepSleepDenyReason::TimerWakeUnsupported)
        ));
    } else if !timer_armed && !caps.configured_wake_pins.has_external_wake() {
        assert!(matches!(permit, Err(DeepSleepDenyReason::NoWakeSource)));
    } else {
        assert!(permit.is_ok());
    }

    kani::cover!(
        matches!(permit, Err(DeepSleepDenyReason::TimerWakeUnsupported)),
        "nrf52840 refuses timer-armed deep sleep permit"
    );
    kani::cover!(
        matches!(permit, Err(DeepSleepDenyReason::NoWakeSource)),
        "headless board refuses unwakeable deep sleep permit"
    );
    kani::cover!(permit.is_ok(), "wakeable deep sleep permit minted");
}

/// Proof #18 (`MA-56`): Cross-crate `miser`/`meshanthrope-device` <-> `meshanthrope-core`
/// clock-drift contract:
/// 1. `RC_CAL_INTERVAL_MS (60_000) <= DEFAULT_OBSERVE_MAX_GAP_MS (65_000)` so consecutive
///    RC-calibration observations at any `dt_ms in 1..=RC_CAL_INTERVAL_MS` (including `u32`
///    timestamp wraparound) NEVER trigger `RtcMarginEstimator::observe_at` gap-reset, whereas
///    `dt_ms == DEFAULT_OBSERVE_MAX_GAP_MS + 1` DOES reset `samples` back to `1`.
/// 2. `SleepClockCoreExt::to_core_clock_source` maps `Xtal32k`, calibrated `InternalRc`, and
///    uncalibrated `InternalRc` to their exact `ClockSource` variants with bounded `effective_ppm`.
#[kani::proof]
fn proof_rc_cal_interval_prevents_rtc_margin_gap_reset() {
    use crate::clocks::{
        plan_sleep_clocks, BoardClocks, LowFreqClockDiscovery, SleepClockCoreExt, SleepClockState,
        XtalProbeOutcome, MAX_SLEEP_CLOCK_PPM, RC_CAL_INTERVAL_MS,
    };
    use meshanthrope_core::rtc_margin::{
        ClockSource, Confidence, Coverage, RtcMarginEstimator, RtcPolicy,
        DEFAULT_OBSERVE_MAX_GAP_MS, RC_CALIBRATED_FLOOR_PPM, RC_STOCK_FALLBACK_PPM,
    };

    // Independent pinned-literal contract oracle.
    assert!(RC_CAL_INTERVAL_MS == 60_000);
    assert!(DEFAULT_OBSERVE_MAX_GAP_MS == 65_000);
    assert!(RC_CAL_INTERVAL_MS <= DEFAULT_OBSERVE_MAX_GAP_MS);

    let t0: u32 = kani::any();
    let dt_ms: u32 = kani::any();
    kani::assume(dt_ms >= 1 && dt_ms <= DEFAULT_OBSERVE_MAX_GAP_MS + 1);

    // Fixed Q19 period (0x0008_0000 = 524_288) with a small 630 ppm offset avoids symbolic division
    // while exercising the full `observe_at` gap-reset boundary across arbitrary `t0`/`dt_ms`.
    const P0: u32 = 524_288;
    const P1: u32 = 524_618;
    const P2: u32 = 524_298;

    let mut est = RtcMarginEstimator::new(RtcPolicy {
        coverage: Coverage::P99,
        confidence: Confidence::C95,
    });
    let r1 = est.observe_at(t0, P0, P1, DEFAULT_OBSERVE_MAX_GAP_MS);
    assert!(r1.samples == 1);

    let t1 = t0.wrapping_add(dt_ms);
    let r2 = est.observe_at(t1, P1, P2, DEFAULT_OBSERVE_MAX_GAP_MS);
    if dt_ms <= RC_CAL_INTERVAL_MS {
        // Within the RC_CAL_INTERVAL_MS hook cadence, gap-reset MUST NOT fire.
        assert!(r2.samples == 2);
    } else if dt_ms > DEFAULT_OBSERVE_MAX_GAP_MS {
        // Exceeding DEFAULT_OBSERVE_MAX_GAP_MS MUST reset the estimator (samples restarts at 1).
        assert!(r2.samples == 1);
        assert!(r2.margin_ppm.is_none());
    }

    // Projection contract: Xtal32k vs InternalRc (calibrated vs uncalibrated).
    let has_xtal: bool = kani::any();
    let has_cal: bool = kani::any();
    let margin_ppm: u32 = kani::any();
    kani::assume(margin_ppm >= RC_CALIBRATED_FLOOR_PPM && margin_ppm < 10_000);
    let clocks = BoardClocks {
        lfclk: if has_xtal {
            LowFreqClockDiscovery::ProbeExternalXtal32k {
                xtal_accuracy_ppm: 30,
                rc_accuracy_ppm: MAX_SLEEP_CLOCK_PPM,
            }
        } else {
            LowFreqClockDiscovery::InternalRcOnly {
                accuracy_ppm: MAX_SLEEP_CLOCK_PPM,
            }
        },
        hf_xtal_ble_lp_fallback: false,
    };
    let probe = if has_xtal {
        XtalProbeOutcome::Oscillating
    } else {
        XtalProbeOutcome::Skipped
    };
    let plan = plan_sleep_clocks(clocks, probe);
    let mut state = SleepClockState::from_plan(plan);
    let mut sched = WakeScheduler::<2>::new(4_000, 1_000);
    assert!(state.sync_rc_cal_hook(&mut sched, RC_CAL_INTERVAL_MS, 800) == !has_xtal);
    if !has_xtal && has_cal {
        assert!(state.record_rc_cal(P1));
    }
    let cs = state.to_core_clock_source(if has_cal { Some(margin_ppm) } else { None });
    if has_xtal {
        assert!(cs == ClockSource::Xtal32k { ppm: 30 });
        assert!(cs.effective_ppm() == 30);
    } else if has_cal {
        assert!(cs == ClockSource::CalibratedRc { margin_ppm });
        assert!(cs.effective_ppm() < 10_000);
    } else {
        assert!(cs == ClockSource::UncalibratedRc);
        assert!(cs.effective_ppm() == RC_STOCK_FALLBACK_PPM);
    }

    kani::cover!(dt_ms == RC_CAL_INTERVAL_MS && !has_xtal && has_cal);
    kani::cover!(dt_ms == DEFAULT_OBSERVE_MAX_GAP_MS + 1);
    kani::cover!(has_xtal);
    kani::cover!(!has_xtal && !has_cal);
}
