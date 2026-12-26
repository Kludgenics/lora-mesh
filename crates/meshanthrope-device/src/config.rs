//! Config-driven `"MHC1"` TLV peripheral declarations and GPIO uniqueness enforcement.
//!
//! Adapted from OpenDisplay's config-driven peripheral model (`docs/23` §2).
//! Invalid magic, version, CRC-16/CCITT-FALSE, truncated records, or duplicate non-sentinel
//! pin assignments fail closed and fall back cleanly to [`BoardHardwareDefaults::for_board`].

use meshanthrope_core::boards::{BoardTarget, McuKind, PinFunction, PinHoldLevel, RadioKind};
pub use meshanthrope_core::boards::{McuSleepCapabilities, WakePinMask, WakePinSource};

use crate::battery::BatteryChemistry;
use crate::tlv::{crc16_ccitt_false, TlvError, TlvReader, TlvWriter};

use miser::pins::PinError;
pub use miser::pins::PIN_UNUSED;
pub use miser::sleep_plan::{
    InputPull as MiserInputPull, ResolvedDigitalInput, SleepPinPlan as MiserSleepPinPlan,
    WakePinKind,
};
/// `"MHC1"` magic header bytes for Meshanthrope hardware configuration blobs.
pub const CONFIG_MAGIC: [u8; 4] = *b"MHC1";
/// Current `"MHC1"` TLV schema version.
pub const CONFIG_VERSION: u8 = 1;
/// Fixed header length (`magic[4] + version[1] + flags[1] + payload_len[2]`).
pub const CONFIG_HEADER_LEN: usize = 8;
/// Fixed trailing CRC-16 length.
pub const CONFIG_CRC_LEN: usize = 2;
/// Maximum number of GPIO reservations tracked during validation.
pub const MAX_PIN_RESERVATIONS: usize = 32;
/// Maximum number of sleep pin hold entries emitted by [`SleepPinPlan`].
pub const MAX_SLEEP_PIN_HOLDS: usize = 16;

pub const TAG_BOARD_ID: u8 = 0x01;
pub const TAG_LORA_RADIO: u8 = 0x10;
pub const TAG_DISPLAY: u8 = 0x20;
pub const TAG_POWER_RAILS: u8 = 0x30;
pub const TAG_WIRELESS_CAPS: u8 = 0x40;
pub const TAG_USER_IO: u8 = 0x50;

pub const CAP_WIFI: u8 = 1 << 0;
pub const CAP_BLE: u8 = 1 << 1;
pub const CAP_THREAD: u8 = 1 << 2;
pub const CAP_GNSS: u8 = 1 << 3;
pub const CAP_ULP: u8 = 1 << 4;
pub const CAP_SX1302: u8 = 1 << 5;
pub const ALL_KNOWN_CAPS: u8 = CAP_WIFI | CAP_BLE | CAP_THREAD | CAP_GNSS | CAP_ULP | CAP_SX1302;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    TooShort,
    BadMagic,
    UnsupportedVersion,
    LengthMismatch,
    CrcMismatch,
    BufferTooSmall,
    TruncatedTlv,
    UnknownTag,
    InvalidTagLen,
    InvalidField,
    DuplicatePin(u8),
    ReservationTableFull,
}

impl From<TlvError> for ConfigError {
    fn from(err: TlvError) -> Self {
        match err {
            TlvError::Truncated => Self::TruncatedTlv,
            TlvError::InvalidTagLen => Self::InvalidTagLen,
            TlvError::BufferTooSmall => Self::BufferTooSmall,
        }
    }
}

/// Bounded set enforcing GPIO pin uniqueness while ignoring [`PIN_UNUSED`] in O(1) scalar time
/// (delegating directly to [`miser::pins::PinReservationSet`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinReservationSet<const N: usize>(miser::pins::PinReservationSet<N>);

impl<const N: usize> Default for PinReservationSet<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PinReservationSet<N> {
    pub const fn new() -> Self {
        Self(miser::pins::PinReservationSet::new())
    }

    pub const fn count(&self) -> usize {
        self.0.count()
    }

    pub const fn contains(&self, pin: u8) -> bool {
        self.0.contains(pin)
    }

    /// Reserves `pin`. [`PIN_UNUSED`] is always accepted without consuming a slot.
    pub fn reserve(&mut self, pin: u8) -> Result<(), ConfigError> {
        self.0.reserve(pin).map_err(|e| match e {
            PinError::DuplicatePin(p) => ConfigError::DuplicatePin(p),
            PinError::ReservationTableFull => ConfigError::ReservationTableFull,
        })
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardIdConfig {
    pub board_target: BoardTarget,
    pub mcu_kind: McuKind,
    pub hw_rev: u16,
    pub name_hash: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoraRadioConfig {
    pub radio_kind: RadioKind,
    pub spi_sck: u8,
    pub spi_mosi: u8,
    pub spi_miso: u8,
    pub nss: u8,
    pub busy: u8,
    pub dio1: u8,
    pub reset: u8,
    pub rx_en: u8,
    pub tx_en: u8,
    pub tcxo_en: u8,
    pub tcxo_mv: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayConfig {
    pub display_kind: u8,
    pub pwr_pin: u8,
    pub cs: u8,
    pub dc: u8,
    pub rst: u8,
    pub busy: u8,
    pub backlight_pin: u8,
    pub width: u16,
    pub height: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerRailsConfig {
    pub vext_pin: u8,
    pub vext_active_high: bool,
    pub adc_ctrl_pin: u8,
    pub adc_pin: u8,
    pub divider_num: u16,
    pub divider_den: u16,
    pub chemistry: BatteryChemistry,
    pub flash_cs_pin: u8,
    pub has_flash_dpd: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WirelessCapsConfig {
    pub caps_bits: u8,
    pub gnss_pwr_pin: u8,
    pub gnss_tx: u8,
    pub gnss_rx: u8,
}

impl WirelessCapsConfig {
    pub const fn has_wifi(&self) -> bool {
        (self.caps_bits & CAP_WIFI) != 0
    }
    pub const fn has_ble(&self) -> bool {
        (self.caps_bits & CAP_BLE) != 0
    }
    pub const fn has_thread(&self) -> bool {
        (self.caps_bits & CAP_THREAD) != 0
    }
    pub const fn has_gnss(&self) -> bool {
        (self.caps_bits & CAP_GNSS) != 0
    }
    pub const fn has_ulp(&self) -> bool {
        (self.caps_bits & CAP_ULP) != 0
    }
    pub const fn has_sx1302(&self) -> bool {
        (self.caps_bits & CAP_SX1302) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserIoConfig {
    pub btn0: u8,
    pub btn1: u8,
    pub led_pin: u8,
    pub i2c_sda: u8,
    pub i2c_scl: u8,
    pub sensor_mask: u16,
}

/// Complete resolved peripheral map for a board.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardHardwareDefaults {
    pub board_id: BoardIdConfig,
    pub lora: LoraRadioConfig,
    pub display: Option<DisplayConfig>,
    pub power: PowerRailsConfig,
    pub wireless: WirelessCapsConfig,
    pub user_io: UserIoConfig,
}

pub type ResolvedBoardPeripherals = BoardHardwareDefaults;

const fn find_hold_pin(target: BoardTarget, func: PinFunction) -> u8 {
    let holds = target.profile().gpio_holds;
    let mut i = 0usize;
    while i < holds.len() {
        let matches_fn = matches!(
            (holds[i].function, func),
            (PinFunction::RfSwitchRxEn, PinFunction::RfSwitchRxEn)
                | (PinFunction::RfSwitchTxEn, PinFunction::RfSwitchTxEn)
                | (PinFunction::TcxoEnable, PinFunction::TcxoEnable)
                | (PinFunction::RadioReset, PinFunction::RadioReset)
                | (PinFunction::RadioNss, PinFunction::RadioNss)
                | (PinFunction::Dio1Wake, PinFunction::Dio1Wake)
                | (PinFunction::VextPeripheral, PinFunction::VextPeripheral)
                | (PinFunction::GnssPower, PinFunction::GnssPower)
                | (PinFunction::EinkPower, PinFunction::EinkPower)
                | (PinFunction::Backlight, PinFunction::Backlight)
                | (PinFunction::AdcCtrl, PinFunction::AdcCtrl)
                | (PinFunction::FlashCs, PinFunction::FlashCs)
        );
        if matches_fn {
            return holds[i].pin;
        }
        i += 1;
    }
    PIN_UNUSED
}

const fn mcu_to_u8(mcu: McuKind) -> u8 {
    match mcu {
        McuKind::Nrf52840 => 0,
        McuKind::Esp32S3 => 1,
    }
}

const fn mcu_from_u8(v: u8) -> Option<McuKind> {
    match v {
        0 => Some(McuKind::Nrf52840),
        1 => Some(McuKind::Esp32S3),
        _ => None,
    }
}

const fn radio_to_u8(radio: RadioKind) -> u8 {
    match radio {
        RadioKind::Sx1262 => 0,
        RadioKind::WioSx1262 => 1,
    }
}

const fn radio_from_u8(v: u8) -> Option<RadioKind> {
    match v {
        0 => Some(RadioKind::Sx1262),
        1 => Some(RadioKind::WioSx1262),
        _ => None,
    }
}

const COMPILED_BOARD_DEFAULTS: [BoardHardwareDefaults; 6] = [
    BoardHardwareDefaults::build_for_board(BoardTarget::XiaoNrf52840Sx1262),
    BoardHardwareDefaults::build_for_board(BoardTarget::XiaoEsp32S3WioSx1262),
    BoardHardwareDefaults::build_for_board(BoardTarget::HeltecV3),
    BoardHardwareDefaults::build_for_board(BoardTarget::Rak4631WisBlock),
    BoardHardwareDefaults::build_for_board(BoardTarget::LilyGoTBeam),
    BoardHardwareDefaults::build_for_board(BoardTarget::LilyGoTEcho),
];

impl BoardHardwareDefaults {
    /// Returns the compile-time `.rodata` safe hardware defaults derived from `meshanthrope_core::boards`.
    pub const fn for_board(target: BoardTarget) -> Self {
        COMPILED_BOARD_DEFAULTS[target as usize]
    }

    /// Derives compiled safe hardware defaults directly from `meshanthrope_core::boards`.
    const fn build_for_board(target: BoardTarget) -> Self {
        let p = target.profile();
        let mut caps_bits: u8 = 0;
        if p.has_wifi() {
            caps_bits |= CAP_WIFI;
        }
        if p.has_ble() {
            caps_bits |= CAP_BLE;
        }
        if matches!(p.mcu, McuKind::Nrf52840) {
            // nRF52840 silicon includes native 802.15.4 hardware for Thread SED/FTD.
            caps_bits |= CAP_THREAD;
        }
        if p.has_gnss() {
            caps_bits |= CAP_GNSS;
        }
        if p.has_ulp_coprocessor {
            caps_bits |= CAP_ULP;
        }

        let display = if p.has_display {
            Some(DisplayConfig {
                display_kind: 1,
                pwr_pin: find_hold_pin(target, PinFunction::EinkPower),
                cs: PIN_UNUSED,
                dc: PIN_UNUSED,
                rst: PIN_UNUSED,
                busy: PIN_UNUSED,
                backlight_pin: find_hold_pin(target, PinFunction::Backlight),
                width: 200,
                height: 200,
            })
        } else {
            None
        };

        let vext_active_high = !matches!(target, BoardTarget::HeltecV3);

        Self {
            board_id: BoardIdConfig {
                board_target: target,
                mcu_kind: p.mcu,
                hw_rev: 1,
                name_hash: target as u32,
            },
            lora: LoraRadioConfig {
                radio_kind: p.radio,
                spi_sck: PIN_UNUSED,
                spi_mosi: PIN_UNUSED,
                spi_miso: PIN_UNUSED,
                nss: find_hold_pin(target, PinFunction::RadioNss),
                busy: PIN_UNUSED,
                dio1: find_hold_pin(target, PinFunction::Dio1Wake),
                reset: find_hold_pin(target, PinFunction::RadioReset),
                rx_en: find_hold_pin(target, PinFunction::RfSwitchRxEn),
                tx_en: find_hold_pin(target, PinFunction::RfSwitchTxEn),
                tcxo_en: find_hold_pin(target, PinFunction::TcxoEnable),
                tcxo_mv: 1_800,
            },
            display,
            power: PowerRailsConfig {
                vext_pin: find_hold_pin(target, PinFunction::VextPeripheral),
                vext_active_high,
                adc_ctrl_pin: find_hold_pin(target, PinFunction::AdcCtrl),
                adc_pin: PIN_UNUSED,
                divider_num: 2,
                divider_den: 1,
                chemistry: BatteryChemistry::LiIon,
                flash_cs_pin: find_hold_pin(target, PinFunction::FlashCs),
                has_flash_dpd: p.flash_dpd_supported(),
            },
            wireless: WirelessCapsConfig {
                caps_bits,
                gnss_pwr_pin: find_hold_pin(target, PinFunction::GnssPower),
                gnss_tx: PIN_UNUSED,
                gnss_rx: PIN_UNUSED,
            },
            user_io: UserIoConfig {
                btn0: p.default_user_btn0_pin,
                btn1: PIN_UNUSED,
                led_pin: PIN_UNUSED,
                i2c_sda: PIN_UNUSED,
                i2c_scl: PIN_UNUSED,
                sensor_mask: 0,
            },
        }
    }

    /// Derives [`McuSleepCapabilities`] directly from this resolved `"MHC1"` peripheral config,
    /// failing closed on any GPIO above [`McuKind::max_deep_sleep_wake_pin`] (`21` on ESP32-S3,
    /// `47` on nRF52840).
    pub const fn sleep_capabilities(&self) -> McuSleepCapabilities {
        let max_wake = self.board_id.mcu_kind.max_deep_sleep_wake_pin();
        let mut pins = WakePinMask::EMPTY;
        if self.lora.dio1 != PIN_UNUSED && self.lora.dio1 <= max_wake {
            pins = pins.with(WakePinSource::Dio1Radio);
        }
        if self.user_io.btn0 != PIN_UNUSED && self.user_io.btn0 <= max_wake {
            pins = pins.with(WakePinSource::UserButton0);
        }
        if self.user_io.btn1 != PIN_UNUSED && self.user_io.btn1 <= max_wake {
            pins = pins.with(WakePinSource::UserButton1);
        }
        if self.user_io.sensor_mask != 0 {
            pins = pins.with(WakePinSource::SensorIrq);
        }
        McuSleepCapabilities {
            deep_sleep_timer_wake: matches!(self.board_id.mcu_kind, McuKind::Esp32S3),
            deep_sleep_retains_sram: false,
            has_external_32k_xtal: self.board_id.board_target.profile().has_ext_xtal32k,
            configured_wake_pins: pins,
        }
    }

    /// Projects this board's configured wake pins onto [`MiserSleepPinPlan`] so `miser`'s
    /// [`crate::sleep_lock::DeepSleepPermit::try_new`] can mint hardware-gated deep-sleep permits.
    pub const fn to_miser_sleep_pin_plan(&self) -> MiserSleepPinPlan {
        let mut plan = MiserSleepPinPlan::empty();
        if self.lora.dio1 != PIN_UNUSED {
            plan.wake_inputs[plan.wake_input_count] =
                Some(ResolvedDigitalInput::powered_subsystem(
                    0,
                    self.lora.dio1,
                    MiserInputPull::Down,
                    false,
                    true,
                ));
            plan.wake_input_count += 1;
        }
        if self.user_io.btn0 != PIN_UNUSED {
            plan.wake_inputs[plan.wake_input_count] = Some(ResolvedDigitalInput::unconditional(
                1,
                self.user_io.btn0,
                MiserInputPull::Up,
                true,
                true,
            ));
            plan.wake_input_count += 1;
        }
        if self.user_io.btn1 != PIN_UNUSED {
            plan.wake_inputs[plan.wake_input_count] = Some(ResolvedDigitalInput::unconditional(
                2,
                self.user_io.btn1,
                MiserInputPull::Up,
                true,
                true,
            ));
            plan.wake_input_count += 1;
        }
        plan
    }

    /// Validates all non-sentinel GPIO assignments for uniqueness (loop-free, zero scratch arrays).
    pub fn validate_pins(&self) -> Result<PinReservationSet<MAX_PIN_RESERVATIONS>, ConfigError> {
        let mut set = PinReservationSet::<MAX_PIN_RESERVATIONS>::new();
        set.reserve(self.lora.spi_sck)?;
        set.reserve(self.lora.spi_mosi)?;
        set.reserve(self.lora.spi_miso)?;
        set.reserve(self.lora.nss)?;
        set.reserve(self.lora.busy)?;
        set.reserve(self.lora.dio1)?;
        set.reserve(self.lora.reset)?;
        set.reserve(self.lora.rx_en)?;
        set.reserve(self.lora.tx_en)?;
        set.reserve(self.lora.tcxo_en)?;
        if let Some(d) = self.display {
            set.reserve(d.pwr_pin)?;
            set.reserve(d.cs)?;
            set.reserve(d.dc)?;
            set.reserve(d.rst)?;
            set.reserve(d.busy)?;
            set.reserve(d.backlight_pin)?;
        }
        set.reserve(self.power.vext_pin)?;
        set.reserve(self.power.adc_ctrl_pin)?;
        set.reserve(self.power.adc_pin)?;
        set.reserve(self.power.flash_cs_pin)?;
        set.reserve(self.wireless.gnss_pwr_pin)?;
        set.reserve(self.wireless.gnss_tx)?;
        set.reserve(self.wireless.gnss_rx)?;
        set.reserve(self.user_io.btn0)?;
        set.reserve(self.user_io.btn1)?;
        set.reserve(self.user_io.led_pin)?;
        set.reserve(self.user_io.i2c_sda)?;
        set.reserve(self.user_io.i2c_scl)?;
        Ok(set)
    }

    /// Serializes this configuration into a CRC-protected `"MHC1"` TLV frame.
    pub fn encode_tlv(&self, out: &mut [u8]) -> Result<usize, ConfigError> {
        if out.len() < CONFIG_HEADER_LEN + CONFIG_CRC_LEN {
            return Err(ConfigError::BufferTooSmall);
        }
        let payload_cap = out.len() - CONFIG_HEADER_LEN - CONFIG_CRC_LEN;
        let payload_len = {
            let mut writer =
                TlvWriter::new(&mut out[CONFIG_HEADER_LEN..CONFIG_HEADER_LEN + payload_cap]);

            let name_bytes = self.board_id.name_hash.to_le_bytes();
            let rev_bytes = self.board_id.hw_rev.to_le_bytes();
            writer.write_tlv(
                TAG_BOARD_ID,
                &[
                    self.board_id.board_target as u8,
                    mcu_to_u8(self.board_id.mcu_kind),
                    rev_bytes[0],
                    rev_bytes[1],
                    name_bytes[0],
                    name_bytes[1],
                    name_bytes[2],
                    name_bytes[3],
                ],
            )?;

            let tcxo = self.lora.tcxo_mv.to_le_bytes();
            writer.write_tlv(
                TAG_LORA_RADIO,
                &[
                    radio_to_u8(self.lora.radio_kind),
                    self.lora.spi_sck,
                    self.lora.spi_mosi,
                    self.lora.spi_miso,
                    self.lora.nss,
                    self.lora.busy,
                    self.lora.dio1,
                    self.lora.reset,
                    self.lora.rx_en,
                    self.lora.tx_en,
                    self.lora.tcxo_en,
                    tcxo[0],
                    tcxo[1],
                ],
            )?;

            if let Some(d) = self.display {
                let w = d.width.to_le_bytes();
                let h = d.height.to_le_bytes();
                writer.write_tlv(
                    TAG_DISPLAY,
                    &[
                        d.display_kind,
                        d.pwr_pin,
                        d.cs,
                        d.dc,
                        d.rst,
                        d.busy,
                        d.backlight_pin,
                        w[0],
                        w[1],
                        h[0],
                        h[1],
                    ],
                )?;
            }

            let dn = self.power.divider_num.to_le_bytes();
            let dd = self.power.divider_den.to_le_bytes();
            writer.write_tlv(
                TAG_POWER_RAILS,
                &[
                    self.power.vext_pin,
                    self.power.vext_active_high as u8,
                    self.power.adc_ctrl_pin,
                    self.power.adc_pin,
                    dn[0],
                    dn[1],
                    dd[0],
                    dd[1],
                    self.power.chemistry as u8,
                    self.power.flash_cs_pin,
                    self.power.has_flash_dpd as u8,
                ],
            )?;

            writer.write_tlv(
                TAG_WIRELESS_CAPS,
                &[
                    self.wireless.caps_bits,
                    self.wireless.gnss_pwr_pin,
                    self.wireless.gnss_tx,
                    self.wireless.gnss_rx,
                ],
            )?;

            let sm = self.user_io.sensor_mask.to_le_bytes();
            writer.write_tlv(
                TAG_USER_IO,
                &[
                    self.user_io.btn0,
                    self.user_io.btn1,
                    self.user_io.led_pin,
                    self.user_io.i2c_sda,
                    self.user_io.i2c_scl,
                    sm[0],
                    sm[1],
                ],
            )?;
            writer.len()
        };

        out[0..4].copy_from_slice(&CONFIG_MAGIC);
        out[4] = CONFIG_VERSION;
        out[5] = 0; // flags
        let len_le = (payload_len as u16).to_le_bytes();
        out[6] = len_le[0];
        out[7] = len_le[1];

        let crc_pos = CONFIG_HEADER_LEN + payload_len;
        let crc = crc16_ccitt_false(&out[..crc_pos]);
        let crc_le = crc.to_le_bytes();
        out[crc_pos] = crc_le[0];
        out[crc_pos + 1] = crc_le[1];
        Ok(crc_pos + CONFIG_CRC_LEN)
    }

    /// Parses and validates a `"MHC1"` TLV frame overlaid on `fallback`.
    pub fn decode_tlv(raw: &[u8], fallback: BoardTarget) -> Result<Self, ConfigError> {
        let payload = validate_mhc1_frame(raw)?;
        Self::decode_tlv_payload(payload, fallback)
    }

    /// Applies authenticated `"MHC1"` TLV records onto `BoardHardwareDefaults::for_board(fallback)`
    /// and enforces `PinReservationSet` uniqueness.
    pub fn decode_tlv_payload(payload: &[u8], fallback: BoardTarget) -> Result<Self, ConfigError> {
        let mut cfg = Self::for_board(fallback);
        let mut reader = TlvReader::new(payload);
        while let Some((tag, val)) = reader.next_tlv()? {
            match tag {
                TAG_BOARD_ID => {
                    if val.len() != 8 {
                        return Err(ConfigError::InvalidTagLen);
                    }
                    let board_target =
                        BoardTarget::from_u8(val[0]).ok_or(ConfigError::InvalidField)?;
                    let mcu_kind = mcu_from_u8(val[1]).ok_or(ConfigError::InvalidField)?;
                    if mcu_kind != board_target.profile().mcu {
                        return Err(ConfigError::InvalidField);
                    }
                    cfg.board_id = BoardIdConfig {
                        board_target,
                        mcu_kind,
                        hw_rev: u16::from_le_bytes([val[2], val[3]]),
                        name_hash: u32::from_le_bytes([val[4], val[5], val[6], val[7]]),
                    };
                }
                TAG_LORA_RADIO => {
                    if val.len() != 13 {
                        return Err(ConfigError::InvalidTagLen);
                    }
                    let radio_kind = radio_from_u8(val[0]).ok_or(ConfigError::InvalidField)?;
                    cfg.lora = LoraRadioConfig {
                        radio_kind,
                        spi_sck: val[1],
                        spi_mosi: val[2],
                        spi_miso: val[3],
                        nss: val[4],
                        busy: val[5],
                        dio1: val[6],
                        reset: val[7],
                        rx_en: val[8],
                        tx_en: val[9],
                        tcxo_en: val[10],
                        tcxo_mv: u16::from_le_bytes([val[11], val[12]]),
                    };
                }
                TAG_DISPLAY => {
                    if val.len() != 11 {
                        return Err(ConfigError::InvalidTagLen);
                    }
                    cfg.display = Some(DisplayConfig {
                        display_kind: val[0],
                        pwr_pin: val[1],
                        cs: val[2],
                        dc: val[3],
                        rst: val[4],
                        busy: val[5],
                        backlight_pin: val[6],
                        width: u16::from_le_bytes([val[7], val[8]]),
                        height: u16::from_le_bytes([val[9], val[10]]),
                    });
                }
                TAG_POWER_RAILS => {
                    if val.len() != 11 {
                        return Err(ConfigError::InvalidTagLen);
                    }
                    let divider_num = u16::from_le_bytes([val[4], val[5]]);
                    let divider_den = u16::from_le_bytes([val[6], val[7]]);
                    if divider_num == 0 || divider_den == 0 {
                        return Err(ConfigError::InvalidField);
                    }
                    let chemistry =
                        BatteryChemistry::from_u8(val[8]).ok_or(ConfigError::InvalidField)?;
                    cfg.power = PowerRailsConfig {
                        vext_pin: val[0],
                        vext_active_high: val[1] != 0,
                        adc_ctrl_pin: val[2],
                        adc_pin: val[3],
                        divider_num,
                        divider_den,
                        chemistry,
                        flash_cs_pin: val[9],
                        has_flash_dpd: val[10] != 0,
                    };
                }
                TAG_WIRELESS_CAPS => {
                    if val.len() != 4 {
                        return Err(ConfigError::InvalidTagLen);
                    }
                    if (val[0] & !ALL_KNOWN_CAPS) != 0 {
                        return Err(ConfigError::InvalidField);
                    }
                    cfg.wireless = WirelessCapsConfig {
                        caps_bits: val[0],
                        gnss_pwr_pin: val[1],
                        gnss_tx: val[2],
                        gnss_rx: val[3],
                    };
                }
                TAG_USER_IO => {
                    if val.len() != 7 {
                        return Err(ConfigError::InvalidTagLen);
                    }
                    cfg.user_io = UserIoConfig {
                        btn0: val[0],
                        btn1: val[1],
                        led_pin: val[2],
                        i2c_sda: val[3],
                        i2c_scl: val[4],
                        sensor_mask: u16::from_le_bytes([val[5], val[6]]),
                    };
                }
                _ => return Err(ConfigError::UnknownTag),
            }
        }

        let _ = cfg.validate_pins()?;
        Ok(cfg)
    }
}

/// Validates `"MHC1"` minimum size, magic, schema version, and exact frame length
/// (`8 + payload_len + 2 == raw.len()`), returning `crc_pos` prior to CRC-16 check.
pub fn validate_mhc1_header(raw: &[u8]) -> Result<usize, ConfigError> {
    if raw.len() < CONFIG_HEADER_LEN + CONFIG_CRC_LEN {
        return Err(ConfigError::TooShort);
    }
    if raw[0..4] != CONFIG_MAGIC {
        return Err(ConfigError::BadMagic);
    }
    if raw[4] != CONFIG_VERSION {
        return Err(ConfigError::UnsupportedVersion);
    }
    let payload_len = u16::from_le_bytes([raw[6], raw[7]]) as usize;
    let total_expected = CONFIG_HEADER_LEN + payload_len + CONFIG_CRC_LEN;
    if raw.len() != total_expected {
        return Err(ConfigError::LengthMismatch);
    }
    Ok(CONFIG_HEADER_LEN + payload_len)
}

/// Validates the `"MHC1"` header, exact frame length (rejecting trailing unauthenticated
/// bytes), and CRC-16/CCITT-FALSE trailer, returning the authenticated TLV payload slice.
pub fn validate_mhc1_frame(raw: &[u8]) -> Result<&[u8], ConfigError> {
    let crc_pos = validate_mhc1_header(raw)?;
    let stored_crc = u16::from_le_bytes([raw[crc_pos], raw[crc_pos + 1]]);
    let computed_crc = crc16_ccitt_false(&raw[..crc_pos]);
    if stored_crc != computed_crc {
        return Err(ConfigError::CrcMismatch);
    }
    Ok(&raw[CONFIG_HEADER_LEN..crc_pos])
}

/// Resolves `"MHC1"` TLV bytes into a validated peripheral map, falling back to
/// [`BoardHardwareDefaults::for_board`] on any error and returning the rejection reason.
pub fn resolve_board_peripherals(
    fallback: BoardTarget,
    raw_tlv: &[u8],
) -> (ResolvedBoardPeripherals, Option<ConfigError>) {
    match BoardHardwareDefaults::decode_tlv(raw_tlv, fallback) {
        Ok(cfg) => (cfg, None),
        Err(err) => (BoardHardwareDefaults::for_board(fallback), Some(err)),
    }
}

/// One deterministic sleep-time GPIO hold instruction derived from resolved config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepPinHold {
    pub pin: u8,
    pub function: PinFunction,
    pub level: PinHoldLevel,
}

impl SleepPinHold {
    /// Returns `true` for radio-rail shutdown holds (`RfSwitchRxEn=Low`, `TcxoEnable=Low`, `RadioReset=HiZ`)
    /// that must **not** be asserted while `SX1262` runs autonomous continuous RX in MCU Light Sleep.
    pub const fn is_radio_shutdown_hold(&self) -> bool {
        matches!(
            self.function,
            PinFunction::RfSwitchRxEn | PinFunction::TcxoEnable | PinFunction::RadioReset
        )
    }
}

/// ESD-safe sleep pin plan derived from [`ResolvedBoardPeripherals`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepPinPlan {
    entries: [SleepPinHold; MAX_SLEEP_PIN_HOLDS],
    len: usize,
}

impl SleepPinPlan {
    pub const fn empty() -> Self {
        Self {
            entries: [SleepPinHold {
                pin: PIN_UNUSED,
                function: PinFunction::RadioReset,
                level: PinHoldLevel::HiZ,
            }; MAX_SLEEP_PIN_HOLDS],
            len: 0,
        }
    }

    fn push(&mut self, pin: u8, function: PinFunction, level: PinHoldLevel) {
        if pin == PIN_UNUSED || self.len >= MAX_SLEEP_PIN_HOLDS {
            return;
        }
        self.entries[self.len] = SleepPinHold {
            pin,
            function,
            level,
        };
        self.len += 1;
    }

    pub fn from_resolved(cfg: &ResolvedBoardPeripherals) -> Self {
        Self::from_resolved_for_mode(cfg, false)
    }

    /// Emits sleep pin holds for either full radio sleep (`radio_rx_autonomous == false`) or
    /// autonomous `SX1262` continuous RX during MCU Light Sleep (`radio_rx_autonomous == true`,
    /// preserving `RfSwitchRxEn` and `TcxoEnable` so the radio stays powered and clocked).
    pub fn from_resolved_for_mode(
        cfg: &ResolvedBoardPeripherals,
        radio_rx_autonomous: bool,
    ) -> Self {
        let mut plan = Self::empty();
        if !radio_rx_autonomous {
            plan.push(cfg.lora.rx_en, PinFunction::RfSwitchRxEn, PinHoldLevel::Low);
            plan.push(cfg.lora.tcxo_en, PinFunction::TcxoEnable, PinHoldLevel::Low);
            plan.push(cfg.lora.reset, PinFunction::RadioReset, PinHoldLevel::HiZ);
        }
        plan.push(cfg.lora.tx_en, PinFunction::RfSwitchTxEn, PinHoldLevel::Low);
        plan.push(cfg.lora.nss, PinFunction::RadioNss, PinHoldLevel::High);
        plan.push(
            cfg.lora.dio1,
            PinFunction::Dio1Wake,
            PinHoldLevel::InputPullDown,
        );

        let vext_off = if cfg.power.vext_active_high {
            PinHoldLevel::Low
        } else {
            PinHoldLevel::High
        };
        plan.push(cfg.power.vext_pin, PinFunction::VextPeripheral, vext_off);
        plan.push(
            cfg.power.adc_ctrl_pin,
            PinFunction::AdcCtrl,
            PinHoldLevel::Low,
        );
        plan.push(
            cfg.power.flash_cs_pin,
            PinFunction::FlashCs,
            PinHoldLevel::High,
        );
        plan.push(
            cfg.wireless.gnss_pwr_pin,
            PinFunction::GnssPower,
            PinHoldLevel::Low,
        );
        if let Some(d) = cfg.display {
            plan.push(d.pwr_pin, PinFunction::EinkPower, PinHoldLevel::Low);
            plan.push(d.backlight_pin, PinFunction::Backlight, PinHoldLevel::Low);
        }
        plan
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, idx: usize) -> Option<SleepPinHold> {
        if idx < self.len {
            Some(self.entries[idx])
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_roundtrip_all_boards_and_corrupt_fallback() {
        assert_eq!(crc16_ccitt_false(b"123456789"), 0x29B1);
        let mut buf = [0u8; 160];
        for board in BoardTarget::ALL {
            let defaults = BoardHardwareDefaults::for_board(board);
            assert!(defaults.validate_pins().is_ok());
            let len = defaults.encode_tlv(&mut buf).unwrap();
            let (resolved, err) = resolve_board_peripherals(board, &buf[..len]);
            assert_eq!(err, None);
            assert_eq!(resolved, defaults);
            let plan = SleepPinPlan::from_resolved(&resolved);
            assert!(!plan.is_empty());

            // Corrupt 1 payload byte -> CRC mismatch -> falls back safely to defaults.
            let mut bad = buf;
            bad[CONFIG_HEADER_LEN + 2] ^= 0x01;
            let (fallback, bad_err) = resolve_board_peripherals(board, &bad[..len]);
            assert_eq!(bad_err, Some(ConfigError::CrcMismatch));
            assert_eq!(fallback, defaults);
        }
    }

    #[test]
    fn pin_reservation_set_allows_unused_and_rejects_duplicate() {
        let mut set = PinReservationSet::<4>::new();
        assert!(set.reserve(PIN_UNUSED).is_ok());
        assert!(set.reserve(PIN_UNUSED).is_ok());
        assert_eq!(set.count(), 0);
        assert!(set.reserve(5).is_ok());
        assert_eq!(set.reserve(5), Err(ConfigError::DuplicatePin(5)));
        assert!(set.contains(5));
        set.clear();
        assert_eq!(set.count(), 0);
        assert!(!set.contains(5));
    }

    fn frame_mhc1(payload: &[u8]) -> ([u8; 64], usize) {
        let mut raw = [0u8; 64];
        raw[0..4].copy_from_slice(&CONFIG_MAGIC);
        raw[4] = CONFIG_VERSION;
        raw[5] = 0;
        let len_le = (payload.len() as u16).to_le_bytes();
        raw[6] = len_le[0];
        raw[7] = len_le[1];
        raw[8..8 + payload.len()].copy_from_slice(payload);
        let crc_pos = 8 + payload.len();
        let crc = crc16_ccitt_false(&raw[..crc_pos]).to_le_bytes();
        raw[crc_pos] = crc[0];
        raw[crc_pos + 1] = crc[1];
        (raw, crc_pos + 2)
    }

    #[test]
    fn tlv_negative_paths_reject_and_fall_back_safely() {
        let board = BoardTarget::XiaoNrf52840Sx1262;
        let defaults = BoardHardwareDefaults::for_board(board);

        // Trailing unauthenticated byte -> LengthMismatch.
        let (mut raw, len) = frame_mhc1(&[
            TAG_WIRELESS_CAPS,
            4,
            CAP_BLE,
            PIN_UNUSED,
            PIN_UNUSED,
            PIN_UNUSED,
        ]);
        raw[len] = 0xAA;
        assert_eq!(
            resolve_board_peripherals(board, &raw[..len + 1]),
            (defaults, Some(ConfigError::LengthMismatch))
        );

        // Unsupported version.
        let mut bad_ver = raw;
        bad_ver[4] = CONFIG_VERSION + 1;
        assert_eq!(
            resolve_board_peripherals(board, &bad_ver[..len]),
            (defaults, Some(ConfigError::UnsupportedVersion))
        );

        // Unknown tag.
        let (unk, unk_len) = frame_mhc1(&[0x7E, 0]);
        assert_eq!(
            resolve_board_peripherals(board, &unk[..unk_len]),
            (defaults, Some(ConfigError::UnknownTag))
        );

        // Per-tag InvalidTagLen across all 6 tags.
        for tag in [
            TAG_BOARD_ID,
            TAG_LORA_RADIO,
            TAG_DISPLAY,
            TAG_POWER_RAILS,
            TAG_WIRELESS_CAPS,
            TAG_USER_IO,
        ] {
            let (bad_len, bl) = frame_mhc1(&[tag, 1, 0]);
            assert_eq!(
                resolve_board_peripherals(board, &bad_len[..bl]),
                (defaults, Some(ConfigError::InvalidTagLen))
            );
        }

        // Impossible (board_target, mcu_kind) mismatch (XiaoNrf52840 with Esp32S3 MCU).
        let (bad_mcu, bm) = frame_mhc1(&[TAG_BOARD_ID, 8, board as u8, 1, 1, 0, 0, 0, 0, 0]);
        assert_eq!(
            resolve_board_peripherals(board, &bad_mcu[..bm]),
            (defaults, Some(ConfigError::InvalidField))
        );

        // divider_num == 0 rejected.
        let (bad_div, bd) = frame_mhc1(&[
            TAG_POWER_RAILS,
            11,
            PIN_UNUSED,
            1,
            PIN_UNUSED,
            PIN_UNUSED,
            0,
            0,
            1,
            0,
            0,
            PIN_UNUSED,
            1,
        ]);
        assert_eq!(
            resolve_board_peripherals(board, &bad_div[..bd]),
            (defaults, Some(ConfigError::InvalidField))
        );

        // Unknown reserved caps_bits rejected.
        let (bad_caps, bc) = frame_mhc1(&[
            TAG_WIRELESS_CAPS,
            4,
            1 << 7,
            PIN_UNUSED,
            PIN_UNUSED,
            PIN_UNUSED,
        ]);
        assert_eq!(
            resolve_board_peripherals(board, &bad_caps[..bc]),
            (defaults, Some(ConfigError::InvalidField))
        );

        // Duplicate non-sentinel pin falls back safely via resolve_board_peripherals.
        let (dup, dl) = frame_mhc1(&[TAG_WIRELESS_CAPS, 4, CAP_BLE, PIN_UNUSED, 12, 12]);
        assert_eq!(
            resolve_board_peripherals(board, &dup[..dl]),
            (defaults, Some(ConfigError::DuplicatePin(12)))
        );
    }

    #[test]
    fn board_defaults_sleep_capabilities_match_core_ssot() {
        for board in BoardTarget::ALL {
            let defaults = BoardHardwareDefaults::for_board(board);
            assert!(
                defaults.validate_pins().is_ok(),
                "pin collision on {board:?}"
            );
            assert_eq!(
                defaults.sleep_capabilities(),
                McuSleepCapabilities::for_board(board),
                "sleep_capabilities mismatch on {board:?}"
            );
        }

        // Custom "MHC1" ESP32-S3 button on non-RTC GPIO 35 (> 21) must NOT count as DeepSleep wake.
        let mut s3_non_rtc = BoardHardwareDefaults::for_board(BoardTarget::XiaoEsp32S3WioSx1262);
        s3_non_rtc.user_io.btn0 = 35;
        assert!(!s3_non_rtc
            .sleep_capabilities()
            .configured_wake_pins
            .has_external_wake());
    }
}
