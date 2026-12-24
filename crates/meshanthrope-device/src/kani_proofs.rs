//! Bounded Kani model-checking proofs for `meshanthrope-device` (12 harnesses, `< 30 s` each).
//!
//! Enforced by `formal/verify_formal_sync.py` (`DEVICE_KANI` floor `= 12`).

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

/// Proof #5: `BatterySamplerPolicy` enforces post-TX holdoff and keeps median/EMA bounded
/// within `[min_sample, max_sample]` without overflow.
#[kani::proof]
fn proof_battery_sampler_post_tx_holdoff_and_median_ema_bounds() {
    let shift: u8 = kani::any();
    kani::assume(shift >= 1 && shift <= 4);
    let s1: u16 = kani::any();
    let s2: u16 = kani::any();
    let s3: u16 = kani::any();
    kani::assume(s1 >= 1_500 && s1 <= 5_000);
    kani::assume(s2 >= 1_500 && s2 <= 5_000);
    kani::assume(s3 >= 1_500 && s3 <= 5_000);

    let mut policy = BatterySamplerPolicy::new(500, 1_000, shift);
    policy.note_tx_end(1_000);
    let dt: u64 = kani::any();
    kani::assume(dt < 500);
    assert!(policy.record_sample(1_000 + dt, s1).is_none());

    let e1 = match policy.record_sample(1_500, s1) {
        Some(v) => v,
        None => panic!("sample at holdoff end must succeed"),
    };
    let e2 = match policy.record_sample(2_500, s2) {
        Some(v) => v,
        None => panic!("second sample must succeed"),
    };
    let e3 = match policy.record_sample(3_500, s3) {
        Some(v) => v,
        None => panic!("third sample must succeed"),
    };

    let lo = s1.min(s2).min(s3);
    let hi = s1.max(s2).max(s3);
    assert!(e1 == s1);
    assert!(e2 >= lo && e2 <= hi);
    assert!(e3 >= lo && e3 <= hi);
    kani::cover!(e2 != e1, "ema smooths change");
}

/// Proof #6: `WakeScheduler` never exceeds `available_us - sleep_headroom_us` and suspends
/// hooks after `max_overruns` consecutive budget overruns.
#[kani::proof]
fn proof_wake_scheduler_budget_headroom_and_overrun_suspension() {
    let headroom: u32 = kani::any();
    let available: u32 = kani::any();
    let b1: u32 = kani::any();
    let b2: u32 = kani::any();
    kani::assume(headroom <= 5_000 && available <= 10_000);
    kani::assume(b1 <= 5_000 && b2 <= 5_000);

    let mut sched = WakeScheduler::<2>::new(headroom);
    assert!(sched.register(HookSpec {
        id: 1,
        phase: WakePhase::PreSleep,
        budget_us: b1,
        max_overruns: 2,
    }));
    assert!(sched.register(HookSpec {
        id: 2,
        phase: WakePhase::PreSleep,
        budget_us: b2,
        max_overruns: 2,
    }));

    let usable = available.saturating_sub(headroom);
    let plan = sched.plan(WakePhase::PreSleep, available);
    assert!(plan.reserved_us <= usable);

    let o1 = sched.complete(1, b1.saturating_add(1));
    assert!(o1 == HookOutcome::Overran);
    let o2 = sched.complete(1, b1.saturating_add(1));
    assert!(o2 == HookOutcome::Suspended);

    let plan_after = sched.plan(WakePhase::PreSleep, available);
    assert!(plan_after.skipped_suspended == 1);
    assert!(plan_after.reserved_us <= usable);
    kani::cover!(plan.skipped_budget > 0, "hook skipped by budget");
    kani::cover!(
        plan_after.skipped_suspended == 1,
        "overrunning hook suspended"
    );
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

    let plan = ctrl.evaluate(now_ms, None, false, false, true);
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

    let settled = ctrl.evaluate(now_ms + 6_000, None, false, false, true);
    assert!(settled.mcu_state == PowerState::DeepSleep);
    assert!(settled.wifi == WifiPowerMode::Off);
    assert!(settled.ble == BlePowerMode::Off);
    assert!(settled.thread == ThreadPowerMode::Off);
    assert!(settled.flash == FlashPowerMode::DeepPowerDown);
    assert!(settled.apply_gpio_holds && settled.apply_amnesia);

    // acquire_rail must not downgrade demand or shorten TTL, and reset() clears all leases.
    assert!(ctrl
        .acquire_rail(PowerRail::Ble, RailDemand::Active, now_ms + 6_000, 5_000)
        .is_ok());
    assert!(ctrl
        .acquire_rail(PowerRail::Ble, RailDemand::LowPower, now_ms + 6_100, 1_000)
        .is_ok());
    let still_active = ctrl.evaluate(now_ms + 8_000, None, false, false, true);
    assert!(
        still_active.ble == BlePowerMode::Active && still_active.mcu_state == PowerState::Active
    );
    ctrl.reset();
    let after_reset = ctrl.evaluate(now_ms + 8_000, None, false, false, true);
    assert!(after_reset.mcu_state == PowerState::DeepSleep && after_reset.ble == BlePowerMode::Off);
    kani::cover!(
        ctrl.supports_rail(PowerRail::Wifi) && wifi_active,
        "wifi active"
    );
    kani::cover!(
        thread_low && ctrl.supports_rail(PowerRail::Thread),
        "thread sed"
    );
    kani::cover!(flash_write, "flash active blocks dpd");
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
    let fill_count: u8 = kani::any();
    kani::assume(len <= MAX_INNER_MTU);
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
        bytes: [0u8; MAX_INNER_MTU],
        len,
    };
    let tx2 = NodeOutput::RadioTx {
        tx_id: TxId::from_sequence(seq2),
        freq_hz: 906_875_000,
        phy: PhyModulation::EU_DEF_FAST,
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
            Some(s) => assert!(s.tx_id == TxId::from_sequence(seq1)),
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
