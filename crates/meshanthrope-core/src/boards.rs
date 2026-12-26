//! Validated Hardware Low-Power Board Profiles (Seeed XIAO & Meshtastic/MeshCore Targets).
//!
//! Declares MCU SRAM ceilings, WiFi/BT/USB-UART power gates, and variable-length GPIO hold
//! specifications (`&'static [GpioHold]`) for deep-sleep/warm-sleep quiescent current control.
//!
//! Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.4, `docs/07-sram-budgets-and-memory-safety.md`
//! Formal: `formal/alloy/lora_topology_and_bridge.als` (`SleepLockPreventsLowerPowerState`),
//!         `kani_proofs.rs` (`proof_sram_budgets_and_ulp_wake_boundary`)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BoardTarget {
    XiaoNrf52840Sx1262 = 0,
    XiaoEsp32S3WioSx1262 = 1,
    HeltecV3 = 2,
    Rak4631WisBlock = 3,
    LilyGoTBeam = 4,
    LilyGoTEcho = 5,
}

pub type BoardId = BoardTarget;

impl BoardTarget {
    pub const ALL: [Self; 6] = [
        Self::XiaoNrf52840Sx1262,
        Self::XiaoEsp32S3WioSx1262,
        Self::HeltecV3,
        Self::Rak4631WisBlock,
        Self::LilyGoTBeam,
        Self::LilyGoTEcho,
    ];

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::XiaoNrf52840Sx1262),
            1 => Some(Self::XiaoEsp32S3WioSx1262),
            2 => Some(Self::HeltecV3),
            3 => Some(Self::Rak4631WisBlock),
            4 => Some(Self::LilyGoTBeam),
            5 => Some(Self::LilyGoTEcho),
            _ => None,
        }
    }

    pub const fn profile(self) -> &'static BoardProfile {
        match self {
            Self::XiaoNrf52840Sx1262 => &XIAO_NRF52840_SX1262,
            Self::XiaoEsp32S3WioSx1262 => &XIAO_ESP32_S3_WIO_SX1262,
            Self::HeltecV3 => &HELTEC_V3,
            Self::Rak4631WisBlock => &RAK4631_WISBLOCK,
            Self::LilyGoTBeam => &LILYGO_T_BEAM,
            Self::LilyGoTEcho => &LILYGO_T_ECHO,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum McuKind {
    Nrf52840 = 0,
    Esp32S3 = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RadioKind {
    Sx1262 = 0,
    WioSx1262 = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PinFunction {
    RfSwitchRxEn = 0,
    RfSwitchTxEn = 1,
    TcxoEnable = 2,
    RadioReset = 3,
    RadioNss = 4,
    Dio1Wake = 5,
    VextPeripheral = 6,
    GnssPower = 7,
    EinkPower = 8,
    Backlight = 9,
    AdcCtrl = 10,
    FlashCs = 11,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PinHoldLevel {
    Low = 0,
    High = 1,
    InputPullDown = 2,
    HiZ = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpioHold {
    pub pin: u8,
    pub function: PinFunction,
    pub hold_level: PinHoldLevel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardProfile {
    pub id: BoardTarget,
    pub name: &'static str,
    pub mcu: McuKind,
    pub radio: RadioKind,
    pub sram_total_bytes: usize,
    pub sram_protocol_cap_bytes: usize,
    pub wifi_off_required: bool,
    pub ble_off_required: bool,
    pub usb_uart_power_gate: bool,
    pub gpio_holds: &'static [GpioHold],
    /// Deep sleep quiescent draw in tenths of microamps (10 = 1.0 uA).
    pub deep_sleep_tenths_ua: u32,
    /// Warm sleep quiescent draw in tenths of microamps.
    pub warm_sleep_tenths_ua: u32,
    /// MCU Light Sleep draw (SRAM retained + DIO1 RTC-GPIO wake) in tenths of microamps.
    pub mcu_light_sleep_tenths_ua: u32,
    /// Autonomous LoRa transceiver RX draw in tenths of milliamps (46 = 4.6 mA for SX1262).
    pub radio_rx_tenths_ma: u16,
    /// Active MCU draw at default/low LoRa-wake clock (e.g. 64 MHz nRF / 80 MHz ESP32-S3) in tenths of mA.
    pub mcu_active_low_mhz_tenths_ma: u16,
    /// Active MCU draw at boost clock (e.g. 64 MHz nRF / 240 MHz ESP32-S3) in tenths of mA.
    pub mcu_active_high_mhz_tenths_ma: u16,
    /// Legacy combined active RX draw in tenths of milliamps (46 = 4.6 mA).
    pub active_rx_tenths_ma: u16,
    /// Active +22 dBm TX draw in tenths of milliamps (1180 = 118.0 mA).
    pub active_tx_22dbm_tenths_ma: u16,
    /// True if board populates an external 32.768 kHz crystal (false => internal RC + periodic calibration).
    pub has_ext_xtal32k: bool,
    pub has_ulp_coprocessor: bool,
    pub has_display: bool,
}

impl BoardProfile {
    pub const fn retains_sram_in_deep_sleep(&self) -> bool {
        matches!(self.mcu, McuKind::Nrf52840)
    }

    pub const fn has_wifi(&self) -> bool {
        matches!(self.mcu, McuKind::Esp32S3)
    }

    pub const fn has_ble(&self) -> bool {
        matches!(self.mcu, McuKind::Nrf52840 | McuKind::Esp32S3)
    }

    pub const fn has_gnss(&self) -> bool {
        self.has_hold_for(PinFunction::GnssPower)
    }

    /// All 6 supported nRF52840 and ESP32-S3 targets support either external QSPI
    /// JEDEC `0xB9` Deep Power-Down or `VDD_SPI` flash rail power-down in sleep.
    pub const fn flash_dpd_supported(&self) -> bool {
        matches!(self.mcu, McuKind::Nrf52840 | McuKind::Esp32S3)
    }

    pub const fn has_hold_for(&self, func: PinFunction) -> bool {
        let mut i = 0;
        while i < self.gpio_holds.len() {
            if matches!(
                (&self.gpio_holds[i].function, &func),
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
            ) {
                return true;
            }
            i += 1;
        }
        false
    }
}

static XIAO_NRF52840_HOLDS: [GpioHold; 6] = [
    GpioHold {
        pin: 2,
        function: PinFunction::RfSwitchRxEn,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 3,
        function: PinFunction::RfSwitchTxEn,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 4,
        function: PinFunction::TcxoEnable,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 5,
        function: PinFunction::RadioNss,
        hold_level: PinHoldLevel::High,
    },
    GpioHold {
        pin: 1,
        function: PinFunction::Dio1Wake,
        hold_level: PinHoldLevel::InputPullDown,
    },
    GpioHold {
        pin: 0,
        function: PinFunction::RadioReset,
        hold_level: PinHoldLevel::HiZ,
    },
];

static XIAO_ESP32_S3_HOLDS: [GpioHold; 5] = [
    GpioHold {
        pin: 38,
        function: PinFunction::RfSwitchRxEn,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 39,
        function: PinFunction::TcxoEnable,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 41,
        function: PinFunction::RadioNss,
        hold_level: PinHoldLevel::High,
    },
    GpioHold {
        pin: 1,
        function: PinFunction::Dio1Wake,
        hold_level: PinHoldLevel::InputPullDown,
    },
    GpioHold {
        pin: 42,
        function: PinFunction::RadioReset,
        hold_level: PinHoldLevel::HiZ,
    },
];

static HELTEC_V3_HOLDS: [GpioHold; 5] = [
    GpioHold {
        pin: 36,
        function: PinFunction::VextPeripheral,
        hold_level: PinHoldLevel::High, // Active-low Vext cut off OLED & sensor rail
    },
    GpioHold {
        pin: 37,
        function: PinFunction::AdcCtrl,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 8,
        function: PinFunction::RadioNss,
        hold_level: PinHoldLevel::High,
    },
    GpioHold {
        pin: 14,
        function: PinFunction::Dio1Wake,
        hold_level: PinHoldLevel::InputPullDown,
    },
    GpioHold {
        pin: 12,
        function: PinFunction::RadioReset,
        hold_level: PinHoldLevel::HiZ,
    },
];

static RAK4631_HOLDS: [GpioHold; 5] = [
    GpioHold {
        pin: 34, // WB_IO2 3V3_S rail
        function: PinFunction::VextPeripheral,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 37,
        function: PinFunction::TcxoEnable,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 42,
        function: PinFunction::RadioNss,
        hold_level: PinHoldLevel::High,
    },
    GpioHold {
        pin: 47,
        function: PinFunction::Dio1Wake,
        hold_level: PinHoldLevel::InputPullDown,
    },
    GpioHold {
        pin: 38,
        function: PinFunction::RadioReset,
        hold_level: PinHoldLevel::HiZ,
    },
];

static LILYGO_TBEAM_HOLDS: [GpioHold; 5] = [
    GpioHold {
        pin: 21, // PMU-gated peripheral rail
        function: PinFunction::VextPeripheral,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 42,
        function: PinFunction::GnssPower,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 10,
        function: PinFunction::RadioNss,
        hold_level: PinHoldLevel::High,
    },
    GpioHold {
        pin: 1,
        function: PinFunction::Dio1Wake,
        hold_level: PinHoldLevel::InputPullDown,
    },
    GpioHold {
        pin: 5,
        function: PinFunction::RadioReset,
        hold_level: PinHoldLevel::HiZ,
    },
];

static LILYGO_TECHO_HOLDS: [GpioHold; 6] = [
    GpioHold {
        pin: 43,
        function: PinFunction::EinkPower,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 44,
        function: PinFunction::Backlight,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 45,
        function: PinFunction::GnssPower,
        hold_level: PinHoldLevel::Low,
    },
    GpioHold {
        pin: 24,
        function: PinFunction::RadioNss,
        hold_level: PinHoldLevel::High,
    },
    GpioHold {
        pin: 20,
        function: PinFunction::Dio1Wake,
        hold_level: PinHoldLevel::InputPullDown,
    },
    GpioHold {
        pin: 25,
        function: PinFunction::RadioReset,
        hold_level: PinHoldLevel::HiZ,
    },
];

pub static XIAO_NRF52840_SX1262: BoardProfile = BoardProfile {
    id: BoardTarget::XiaoNrf52840Sx1262,
    name: "Seeed XIAO nRF52840 + Wio-SX1262",
    mcu: McuKind::Nrf52840,
    radio: RadioKind::WioSx1262,
    sram_total_bytes: 262_144,
    sram_protocol_cap_bytes: 28_672,
    wifi_off_required: false,
    ble_off_required: true,
    usb_uart_power_gate: true,
    gpio_holds: &XIAO_NRF52840_HOLDS,
    deep_sleep_tenths_ua: 15, // 1.5 uA
    warm_sleep_tenths_ua: 57, // 5.66 uA rounded
    mcu_light_sleep_tenths_ua: 57,
    radio_rx_tenths_ma: 46,
    mcu_active_low_mhz_tenths_ma: 15,
    mcu_active_high_mhz_tenths_ma: 15,
    active_rx_tenths_ma: 46, // 4.6 mA
    active_tx_22dbm_tenths_ma: 1180,
    has_ext_xtal32k: true,
    has_ulp_coprocessor: false,
    has_display: false,
};

pub static XIAO_ESP32_S3_WIO_SX1262: BoardProfile = BoardProfile {
    id: BoardTarget::XiaoEsp32S3WioSx1262,
    name: "Seeed XIAO ESP32-S3 + Wio-SX1262",
    mcu: McuKind::Esp32S3,
    radio: RadioKind::WioSx1262,
    sram_total_bytes: 524_288,
    sram_protocol_cap_bytes: 73_728,
    wifi_off_required: true,
    ble_off_required: true,
    usb_uart_power_gate: true,
    gpio_holds: &XIAO_ESP32_S3_HOLDS,
    deep_sleep_tenths_ua: 150,          // ~15 uA custom / 45 uA mod
    warm_sleep_tenths_ua: 800,          // light sleep w/ RTC & radio retention
    mcu_light_sleep_tenths_ua: 6000,    // 0.6 mA ESP32-S3 Light Sleep w/ SRAM + DIO1 wake
    radio_rx_tenths_ma: 46,             // 4.6 mA autonomous SX1262 RX
    mcu_active_low_mhz_tenths_ma: 160,  // 16.0 mA @ 80 MHz
    mcu_active_high_mhz_tenths_ma: 304, // 30.4 mA @ 240 MHz
    active_rx_tenths_ma: 350,
    active_tx_22dbm_tenths_ma: 1500,
    has_ext_xtal32k: false,
    has_ulp_coprocessor: true,
    has_display: false,
};

pub static HELTEC_V3: BoardProfile = BoardProfile {
    id: BoardTarget::HeltecV3,
    name: "Heltec WiFi LoRa 32 V3 (ESP32-S3 + SX1262 + OLED)",
    mcu: McuKind::Esp32S3,
    radio: RadioKind::Sx1262,
    sram_total_bytes: 524_288,
    sram_protocol_cap_bytes: 73_728,
    wifi_off_required: true,
    ble_off_required: true,
    usb_uart_power_gate: true,
    gpio_holds: &HELTEC_V3_HOLDS,
    deep_sleep_tenths_ua: 180,
    warm_sleep_tenths_ua: 900,
    mcu_light_sleep_tenths_ua: 6500, // 0.65 mA ESP32-S3 Light Sleep w/ SRAM + DIO1 wake
    radio_rx_tenths_ma: 46,
    mcu_active_low_mhz_tenths_ma: 165,
    mcu_active_high_mhz_tenths_ma: 314,
    active_rx_tenths_ma: 360,
    active_tx_22dbm_tenths_ma: 1520,
    has_ext_xtal32k: false,
    has_ulp_coprocessor: true,
    has_display: true,
};

pub static RAK4631_WISBLOCK: BoardProfile = BoardProfile {
    id: BoardTarget::Rak4631WisBlock,
    name: "RAK4631 WisBlock (nRF52840 + SX1262)",
    mcu: McuKind::Nrf52840,
    radio: RadioKind::Sx1262,
    sram_total_bytes: 262_144,
    sram_protocol_cap_bytes: 28_672,
    wifi_off_required: false,
    ble_off_required: true,
    usb_uart_power_gate: true,
    gpio_holds: &RAK4631_HOLDS,
    deep_sleep_tenths_ua: 20,
    warm_sleep_tenths_ua: 57,
    mcu_light_sleep_tenths_ua: 57,
    radio_rx_tenths_ma: 48,
    mcu_active_low_mhz_tenths_ma: 15,
    mcu_active_high_mhz_tenths_ma: 15,
    active_rx_tenths_ma: 48,
    active_tx_22dbm_tenths_ma: 1180,
    has_ext_xtal32k: true,
    has_ulp_coprocessor: false,
    has_display: false,
};

pub static LILYGO_T_BEAM: BoardProfile = BoardProfile {
    id: BoardTarget::LilyGoTBeam,
    name: "LilyGO T-Beam Supreme (ESP32-S3 + SX1262 + AXP2101 + GNSS)",
    mcu: McuKind::Esp32S3,
    radio: RadioKind::Sx1262,
    sram_total_bytes: 524_288,
    sram_protocol_cap_bytes: 73_728,
    wifi_off_required: true,
    ble_off_required: true,
    usb_uart_power_gate: true,
    gpio_holds: &LILYGO_TBEAM_HOLDS,
    deep_sleep_tenths_ua: 350,
    warm_sleep_tenths_ua: 1200,
    mcu_light_sleep_tenths_ua: 7000, // 0.70 mA ESP32-S3 Light Sleep w/ PMU
    radio_rx_tenths_ma: 46,
    mcu_active_low_mhz_tenths_ma: 170,
    mcu_active_high_mhz_tenths_ma: 334,
    active_rx_tenths_ma: 380,
    active_tx_22dbm_tenths_ma: 1550,
    has_ext_xtal32k: true,
    has_ulp_coprocessor: true,
    has_display: true,
};

pub static LILYGO_T_ECHO: BoardProfile = BoardProfile {
    id: BoardTarget::LilyGoTEcho,
    name: "LilyGO T-Echo (nRF52840 + SX1262 + E-Ink + GNSS)",
    mcu: McuKind::Nrf52840,
    radio: RadioKind::Sx1262,
    sram_total_bytes: 262_144,
    sram_protocol_cap_bytes: 28_672,
    wifi_off_required: false,
    ble_off_required: true,
    usb_uart_power_gate: true,
    gpio_holds: &LILYGO_TECHO_HOLDS,
    deep_sleep_tenths_ua: 30,
    warm_sleep_tenths_ua: 80,
    mcu_light_sleep_tenths_ua: 80,
    radio_rx_tenths_ma: 52,
    mcu_active_low_mhz_tenths_ma: 15,
    mcu_active_high_mhz_tenths_ma: 15,
    active_rx_tenths_ma: 52,
    active_tx_22dbm_tenths_ma: 1200,
    has_ext_xtal32k: true,
    has_ulp_coprocessor: false,
    has_display: true,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_board_profiles_have_valid_gpio_holds_and_caps() {
        for board in BoardTarget::ALL {
            let p = board.profile();
            assert!(!p.gpio_holds.is_empty());
            assert!(p.has_hold_for(PinFunction::Dio1Wake));
            assert!(p.has_hold_for(PinFunction::RadioNss));
            assert!(p.sram_protocol_cap_bytes < p.sram_total_bytes);
            if matches!(p.mcu, McuKind::Esp32S3) {
                assert!(p.wifi_off_required);
                assert!(p.ble_off_required);
                assert!(p.has_ulp_coprocessor);
            } else {
                assert!(p.ble_off_required);
                assert!(!p.has_ulp_coprocessor);
            }
        }
        assert!(HELTEC_V3.has_hold_for(PinFunction::VextPeripheral));
        assert!(LILYGO_T_BEAM.has_hold_for(PinFunction::GnssPower));
        assert!(LILYGO_T_ECHO.has_hold_for(PinFunction::EinkPower));
    }
}
