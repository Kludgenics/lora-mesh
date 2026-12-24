//! Rollback-safe NOR flash configuration store (`"MHCF"`) and boot-loop log (`"MHB1"`).
//!
//! Layout (`STORE_SECTORS = 3`, `SECTOR_SIZE = 4096 B` -> `12 KiB` total):
//! - Sector `0`: Config Slot A (`"MHCF"` 16 B [`SlotHeader`] + payload)
//! - Sector `1`: Config Slot B (`"MHCF"` 16 B [`SlotHeader`] + payload)
//! - Sector `2`: Append-only 4-byte word-stride [`BootLog`] (`"MHB1"` + `1023` entries)
//!
//! NOR program semantics enforce monotonic `1 -> 0` bit transitions (`new & !old == 0`).
//! Boot streak `>= 3` ([`BOOT_LOOP_THRESHOLD`]) rolls back to the older valid slot and marks
//! the crashing slot in [`FailedSectors`] for erase during [`PersistentConfigStore::mark_boot_healthy`];
//! streak `>= 6` ([`BOOT_LOOP_DEFAULTS_THRESHOLD`]) forces compiled defaults and marks every
//! valid slot in [`FailedSectors`]. Sequence numbers never wrap (`u32::MAX` fails closed with
//! [`StorageError::SequenceExhausted`]).

use crate::battery::{is_battery_safe_for_flash_write, BatteryChemistry};
use crate::tlv::crc16_ccitt_false;

pub const SECTOR_SIZE: usize = 4_096;
pub const STORE_SECTORS: usize = 3;
pub const SLOT_HEADER_LEN: usize = 16;
pub const BOOT_LOG_ENTRIES: usize = 1_023;
pub const BOOT_LOOP_THRESHOLD: u16 = 3;
pub const BOOT_LOOP_DEFAULTS_THRESHOLD: u16 = 6;

pub const CONFIG_SLOT_MAGIC: [u8; 4] = *b"MHCF";
pub const BOOT_LOG_MAGIC: [u8; 4] = *b"MHB1";

/// Monotonic `1 -> 0` NOR flash word values for [`BootLog`] entries.
pub const BOOT_ENTRY_ERASED: u32 = 0xFFFF_FFFF;
pub const BOOT_ENTRY_STARTED: u32 = 0xFFFF_FFFE;
pub const BOOT_ENTRY_HEALTHY: u32 = 0xFFFF_FFFC;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageError {
    OutOfBounds,
    Unaligned,
    IllegalBitRise,
    PayloadTooLarge,
    InvalidHeader,
    CrcMismatch,
    LowBattery,
    UnconfirmedBoot,
    AlreadyCommittedThisBoot,
    SequenceExhausted,
    VerifyFailed,
}

/// Validates and applies a single 4-byte NOR flash word program (`1 -> 0` bits only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WordProgram;

impl WordProgram {
    pub const fn can_program(existing: u32, next: u32) -> bool {
        (next & !existing) == 0
    }

    pub fn apply(existing: u32, next: u32) -> Result<u32, StorageError> {
        if !Self::can_program(existing, next) {
            return Err(StorageError::IllegalBitRise);
        }
        Ok(existing & next)
    }
}

/// Minimal NOR flash sector contract implemented by MCU flash drivers and [`InMemoryNorFlash`].
pub trait NorFlashRegion {
    fn sector_count(&self) -> usize;
    fn read(&self, sector: usize, offset: usize, out: &mut [u8]) -> Result<(), StorageError>;
    fn erase_sector(&mut self, sector: usize) -> Result<(), StorageError>;
    fn program_word(&mut self, sector: usize, offset: usize, word: u32)
        -> Result<(), StorageError>;
    fn program_bytes(
        &mut self,
        sector: usize,
        offset: usize,
        data: &[u8],
    ) -> Result<(), StorageError>;
}

/// Host/test NOR flash model enforcing real erase (`0xFF`) and `1 -> 0` program semantics.
pub struct InMemoryNorFlash<const SECTORS: usize> {
    data: [[u8; SECTOR_SIZE]; SECTORS],
}

impl<const SECTORS: usize> Default for InMemoryNorFlash<SECTORS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SECTORS: usize> InMemoryNorFlash<SECTORS> {
    pub const fn new() -> Self {
        Self {
            data: [[0xFFu8; SECTOR_SIZE]; SECTORS],
        }
    }
}

impl<const SECTORS: usize> NorFlashRegion for InMemoryNorFlash<SECTORS> {
    fn sector_count(&self) -> usize {
        SECTORS
    }

    fn read(&self, sector: usize, offset: usize, out: &mut [u8]) -> Result<(), StorageError> {
        if sector >= SECTORS || offset.saturating_add(out.len()) > SECTOR_SIZE {
            return Err(StorageError::OutOfBounds);
        }
        out.copy_from_slice(&self.data[sector][offset..offset + out.len()]);
        Ok(())
    }

    fn erase_sector(&mut self, sector: usize) -> Result<(), StorageError> {
        if sector >= SECTORS {
            return Err(StorageError::OutOfBounds);
        }
        let mut i = 0usize;
        while i < SECTOR_SIZE {
            self.data[sector][i] = 0xFF;
            i += 1;
        }
        Ok(())
    }

    fn program_word(
        &mut self,
        sector: usize,
        offset: usize,
        word: u32,
    ) -> Result<(), StorageError> {
        if sector >= SECTORS || offset.saturating_add(4) > SECTOR_SIZE {
            return Err(StorageError::OutOfBounds);
        }
        if !offset.is_multiple_of(4) {
            return Err(StorageError::Unaligned);
        }
        let cur_bytes = [
            self.data[sector][offset],
            self.data[sector][offset + 1],
            self.data[sector][offset + 2],
            self.data[sector][offset + 3],
        ];
        let existing = u32::from_le_bytes(cur_bytes);
        let merged = WordProgram::apply(existing, word)?;
        let out = merged.to_le_bytes();
        self.data[sector][offset..offset + 4].copy_from_slice(&out);
        Ok(())
    }

    fn program_bytes(
        &mut self,
        sector: usize,
        offset: usize,
        data: &[u8],
    ) -> Result<(), StorageError> {
        if sector >= SECTORS || offset.saturating_add(data.len()) > SECTOR_SIZE {
            return Err(StorageError::OutOfBounds);
        }
        let mut i = 0usize;
        while i < data.len() {
            let existing = self.data[sector][offset + i];
            let next = data[i];
            if (next & !existing) != 0 {
                return Err(StorageError::IllegalBitRise);
            }
            i += 1;
        }
        let mut j = 0usize;
        while j < data.len() {
            self.data[sector][offset + j] &= data[j];
            j += 1;
        }
        Ok(())
    }
}

/// 16-byte `"MHCF"` config slot header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotHeader {
    pub magic: [u8; 4],
    pub seq: u32,
    pub payload_len: u16,
    pub flags: u16,
    pub crc16: u16,
    pub reserved: u16,
}

impl SlotHeader {
    pub const fn encode(&self) -> [u8; SLOT_HEADER_LEN] {
        let s = self.seq.to_le_bytes();
        let pl = self.payload_len.to_le_bytes();
        let fl = self.flags.to_le_bytes();
        let c = self.crc16.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        [
            self.magic[0],
            self.magic[1],
            self.magic[2],
            self.magic[3],
            s[0],
            s[1],
            s[2],
            s[3],
            pl[0],
            pl[1],
            fl[0],
            fl[1],
            c[0],
            c[1],
            r[0],
            r[1],
        ]
    }

    pub fn decode(raw: &[u8; SLOT_HEADER_LEN]) -> Result<Self, StorageError> {
        let magic = [raw[0], raw[1], raw[2], raw[3]];
        if magic != CONFIG_SLOT_MAGIC {
            return Err(StorageError::InvalidHeader);
        }
        let seq = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if seq == 0 {
            return Err(StorageError::InvalidHeader);
        }
        let payload_len = u16::from_le_bytes([raw[8], raw[9]]);
        if payload_len as usize > SECTOR_SIZE - SLOT_HEADER_LEN {
            return Err(StorageError::PayloadTooLarge);
        }
        Ok(Self {
            magic,
            seq,
            payload_len,
            flags: u16::from_le_bytes([raw[10], raw[11]]),
            crc16: u16::from_le_bytes([raw[12], raw[13]]),
            reserved: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// Single authoritative transition step for `"MHB1"` boot-log streak scanning.
///
/// Returns `None` on [`BOOT_ENTRY_ERASED`] (end of written log), `Some(0)` on
/// [`BOOT_ENTRY_HEALTHY`], and `Some(streak.saturating_add(1))` on
/// [`BOOT_ENTRY_STARTED`] or any torn/corrupt non-erased word.
pub const fn step_boot_streak(streak: u16, word: u32) -> Option<u16> {
    if word == BOOT_ENTRY_ERASED {
        None
    } else if word == BOOT_ENTRY_HEALTHY {
        Some(0)
    } else {
        Some(streak.saturating_add(1))
    }
}

/// Computes consecutive trailing unhealthy boot count over a 4-byte word slice.
///
/// Shares [`step_boot_streak`] directly with [`BootLog::open`].
pub fn compute_boot_streak_words(words: &[u32]) -> u16 {
    let mut streak: u16 = 0;
    let mut i = 0usize;
    while i < words.len() {
        match step_boot_streak(streak, words[i]) {
            None => break,
            Some(next) => streak = next,
        }
        i += 1;
    }
    streak
}

/// Append-only `"MHB1"` boot-loop counter occupying one 4 KiB NOR sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootLog {
    sector: usize,
    next_slot: usize,
    streak: u16,
}

impl BootLog {
    /// Initializes or scans an existing boot log sector using [`step_boot_streak`].
    pub fn open<F: NorFlashRegion>(flash: &mut F, sector: usize) -> Result<Self, StorageError> {
        let mut hdr = [0u8; 4];
        flash.read(sector, 0, &mut hdr)?;
        if hdr != BOOT_LOG_MAGIC {
            flash.erase_sector(sector)?;
            flash.program_word(sector, 0, u32::from_le_bytes(BOOT_LOG_MAGIC))?;
            return Ok(Self {
                sector,
                next_slot: 0,
                streak: 0,
            });
        }

        let mut used = 0usize;
        let mut streak: u16 = 0;
        let mut buf = [0u8; 4];
        let mut i = 0usize;
        while i < BOOT_LOG_ENTRIES {
            flash.read(sector, 4 + i * 4, &mut buf)?;
            let w = u32::from_le_bytes(buf);
            match step_boot_streak(streak, w) {
                None => break,
                Some(next) => {
                    streak = next;
                    used = i + 1;
                }
            }
            i += 1;
        }

        Ok(Self {
            sector,
            next_slot: used,
            streak,
        })
    }

    pub const fn next_slot(&self) -> usize {
        self.next_slot
    }

    pub const fn unhealthy_streak(&self) -> u16 {
        self.streak
    }

    /// Returns `true` when there are no trailing unhealthy boot attempts.
    pub const fn is_boot_healthy(&self) -> bool {
        self.streak == 0
    }

    /// Records a new boot attempt, rolling over the sector while preserving `streak`.
    pub fn record_boot_start<F: NorFlashRegion>(
        &mut self,
        flash: &mut F,
    ) -> Result<u16, StorageError> {
        if self.next_slot >= BOOT_LOG_ENTRIES {
            let carry = self.streak.min(BOOT_LOOP_DEFAULTS_THRESHOLD);
            flash.erase_sector(self.sector)?;
            flash.program_word(self.sector, 0, u32::from_le_bytes(BOOT_LOG_MAGIC))?;
            let mut k = 0usize;
            while k < carry as usize {
                flash.program_word(self.sector, 4 + k * 4, BOOT_ENTRY_STARTED)?;
                k += 1;
            }
            self.next_slot = carry as usize;
            self.streak = carry;
        }
        flash.program_word(self.sector, 4 + self.next_slot * 4, BOOT_ENTRY_STARTED)?;
        self.next_slot += 1;
        self.streak = self.streak.saturating_add(1);
        Ok(self.streak)
    }

    /// Marks the most recent started boot attempt healthy (`BOOT_ENTRY_STARTED -> BOOT_ENTRY_HEALTHY`).
    pub fn mark_boot_healthy<F: NorFlashRegion>(
        &mut self,
        flash: &mut F,
    ) -> Result<(), StorageError> {
        if self.next_slot == 0 {
            return Ok(());
        }
        let idx = self.next_slot - 1;
        flash.program_word(self.sector, 4 + idx * 4, BOOT_ENTRY_HEALTHY)?;
        self.streak = 0;
        Ok(())
    }
}

/// Bitmask of config slot sectors skipped during boot-loop recovery and scheduled for erase
/// on [`PersistentConfigStore::mark_boot_healthy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailedSectors(u8);

impl FailedSectors {
    pub const NONE: Self = Self(0);
    pub const SLOT_A: Self = Self(1 << PersistentConfigStore::SECTOR_A);
    pub const SLOT_B: Self = Self(1 << PersistentConfigStore::SECTOR_B);
    pub const BOTH: Self =
        Self((1 << PersistentConfigStore::SECTOR_A) | (1 << PersistentConfigStore::SECTOR_B));

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, sector: usize) -> bool {
        sector < 8 && (self.0 & (1u8 << sector)) != 0
    }

    pub fn clear(&mut self, sector: usize) {
        if sector < 8 {
            self.0 &= !(1u8 << sector);
        }
    }
}

/// Validated metadata summary for one `"MHCF"` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotSummary {
    pub seq: u32,
    pub len: usize,
}

/// Active config selection returned by [`PersistentConfigStore::load_active`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigLoadChoice {
    Primary { sector: usize, seq: u32, len: usize },
    Rollback { sector: usize, seq: u32, len: usize },
    CompiledDefaults,
}

/// Output of the pure production slot-selection policy [`select_active_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotSelection {
    pub choice: ConfigLoadChoice,
    pub failed_sectors: FailedSectors,
}

/// Pure production slot-selection and failed-sector marking policy.
///
/// Shared directly by [`PersistentConfigStore::load_active`] and Kani Proof #11.
pub const fn select_active_slot(
    slot_a: Option<SlotSummary>,
    slot_b: Option<SlotSummary>,
    streak: u16,
) -> SlotSelection {
    // Two valid slots sharing the same sequence indicate cloned or corrupted flash metadata;
    // fail closed to defaults and schedule both slots for reclaim.
    if let (Some(a), Some(b)) = (slot_a, slot_b) {
        if a.seq == b.seq {
            return SlotSelection {
                choice: ConfigLoadChoice::CompiledDefaults,
                failed_sectors: FailedSectors::BOTH,
            };
        }
    }

    if streak >= BOOT_LOOP_DEFAULTS_THRESHOLD {
        let failed_sectors = match (slot_a, slot_b) {
            (Some(_), Some(_)) => FailedSectors::BOTH,
            (Some(_), None) => FailedSectors::SLOT_A,
            (None, Some(_)) => FailedSectors::SLOT_B,
            (None, None) => FailedSectors::NONE,
        };
        return SlotSelection {
            choice: ConfigLoadChoice::CompiledDefaults,
            failed_sectors,
        };
    }

    if streak >= BOOT_LOOP_THRESHOLD {
        return match (slot_a, slot_b) {
            (Some(a), Some(b)) => {
                if a.seq > b.seq {
                    SlotSelection {
                        choice: ConfigLoadChoice::Rollback {
                            sector: PersistentConfigStore::SECTOR_B,
                            seq: b.seq,
                            len: b.len,
                        },
                        failed_sectors: FailedSectors::SLOT_A,
                    }
                } else {
                    SlotSelection {
                        choice: ConfigLoadChoice::Rollback {
                            sector: PersistentConfigStore::SECTOR_A,
                            seq: a.seq,
                            len: a.len,
                        },
                        failed_sectors: FailedSectors::SLOT_B,
                    }
                }
            }
            (Some(_), None) => SlotSelection {
                choice: ConfigLoadChoice::CompiledDefaults,
                failed_sectors: FailedSectors::SLOT_A,
            },
            (None, Some(_)) => SlotSelection {
                choice: ConfigLoadChoice::CompiledDefaults,
                failed_sectors: FailedSectors::SLOT_B,
            },
            (None, None) => SlotSelection {
                choice: ConfigLoadChoice::CompiledDefaults,
                failed_sectors: FailedSectors::NONE,
            },
        };
    }

    let choice = match (slot_a, slot_b) {
        (Some(a), Some(b)) => {
            if a.seq > b.seq {
                ConfigLoadChoice::Primary {
                    sector: PersistentConfigStore::SECTOR_A,
                    seq: a.seq,
                    len: a.len,
                }
            } else {
                ConfigLoadChoice::Primary {
                    sector: PersistentConfigStore::SECTOR_B,
                    seq: b.seq,
                    len: b.len,
                }
            }
        }
        (Some(a), None) => ConfigLoadChoice::Primary {
            sector: PersistentConfigStore::SECTOR_A,
            seq: a.seq,
            len: a.len,
        },
        (None, Some(b)) => ConfigLoadChoice::Primary {
            sector: PersistentConfigStore::SECTOR_B,
            seq: b.seq,
            len: b.len,
        },
        (None, None) => ConfigLoadChoice::CompiledDefaults,
    };
    SlotSelection {
        choice,
        failed_sectors: FailedSectors::NONE,
    }
}

/// Pure production commit-gate, inactive-sector selection, and non-wrapping sequence allocator.
///
/// Shared directly by [`PersistentConfigStore::commit_config`] and Kani Proof #11.
pub const fn plan_slot_commit(
    slot_a: Option<SlotSummary>,
    slot_b: Option<SlotSummary>,
    boot_healthy: bool,
    committed_this_boot: bool,
    battery_safe: bool,
) -> Result<(usize, u32), StorageError> {
    if !boot_healthy {
        return Err(StorageError::UnconfirmedBoot);
    }
    if committed_this_boot {
        return Err(StorageError::AlreadyCommittedThisBoot);
    }
    if !battery_safe {
        return Err(StorageError::LowBattery);
    }
    let (target_sector, max_seq) = match (slot_a, slot_b) {
        (Some(a), Some(b)) => {
            if a.seq == b.seq {
                return Err(StorageError::InvalidHeader);
            } else if a.seq > b.seq {
                (PersistentConfigStore::SECTOR_B, a.seq)
            } else {
                (PersistentConfigStore::SECTOR_A, b.seq)
            }
        }
        (Some(a), None) => (PersistentConfigStore::SECTOR_B, a.seq),
        (None, Some(b)) => (PersistentConfigStore::SECTOR_A, b.seq),
        (None, None) => (PersistentConfigStore::SECTOR_A, 0),
    };
    match max_seq.checked_add(1) {
        Some(next_seq) => Ok((target_sector, next_seq)),
        None => Err(StorageError::SequenceExhausted),
    }
}

/// 3-sector (`A`, `B`, `BootLog`) rollback-safe persistent configuration store.
pub struct PersistentConfigStore {
    slot_a: usize,
    slot_b: usize,
    boot_log: BootLog,
    failed_sectors: FailedSectors,
    committed_this_boot: bool,
}

impl PersistentConfigStore {
    pub const SECTOR_A: usize = 0;
    pub const SECTOR_B: usize = 1;
    pub const SECTOR_BOOT_LOG: usize = 2;

    pub fn open<F: NorFlashRegion>(flash: &mut F) -> Result<Self, StorageError> {
        if flash.sector_count() < STORE_SECTORS {
            return Err(StorageError::OutOfBounds);
        }
        let boot_log = BootLog::open(flash, Self::SECTOR_BOOT_LOG)?;
        Ok(Self {
            slot_a: Self::SECTOR_A,
            slot_b: Self::SECTOR_B,
            boot_log,
            failed_sectors: FailedSectors::NONE,
            committed_this_boot: false,
        })
    }

    pub const fn boot_streak(&self) -> u16 {
        self.boot_log.unhealthy_streak()
    }

    pub const fn failed_sectors(&self) -> FailedSectors {
        self.failed_sectors
    }

    /// Returns `true` only when the boot log is healthy **and** no crashing slots await reclaim.
    pub const fn is_boot_healthy(&self) -> bool {
        self.boot_log.is_boot_healthy() && self.failed_sectors.is_empty()
    }

    pub const fn committed_this_boot(&self) -> bool {
        self.committed_this_boot
    }

    pub fn record_boot_start<F: NorFlashRegion>(
        &mut self,
        flash: &mut F,
    ) -> Result<u16, StorageError> {
        self.boot_log.record_boot_start(flash)
    }

    /// Erases any crashing slots recorded in [`Self::failed_sectors`] **before** clearing the
    /// boot-log streak so subsequent reboots stay on the recovered config.
    pub fn mark_boot_healthy<F: NorFlashRegion>(
        &mut self,
        flash: &mut F,
    ) -> Result<(), StorageError> {
        for bad_sector in [self.slot_a, self.slot_b] {
            if self.failed_sectors.contains(bad_sector) {
                flash.erase_sector(bad_sector)?;
                self.failed_sectors.clear(bad_sector);
            }
        }
        self.boot_log.mark_boot_healthy(flash)
    }

    fn probe_slot<F: NorFlashRegion>(
        &self,
        flash: &F,
        sector: usize,
        scratch: &mut [u8],
    ) -> Option<SlotSummary> {
        let mut hdr_raw = [0u8; SLOT_HEADER_LEN];
        if flash.read(sector, 0, &mut hdr_raw).is_err() {
            return None;
        }
        let hdr = SlotHeader::decode(&hdr_raw).ok()?;
        let len = hdr.payload_len as usize;
        if len > scratch.len() {
            return None;
        }
        if flash
            .read(sector, SLOT_HEADER_LEN, &mut scratch[..len])
            .is_err()
        {
            return None;
        }
        if crc16_ccitt_false(&scratch[..len]) != hdr.crc16 {
            return None;
        }
        Some(SlotSummary { seq: hdr.seq, len })
    }

    /// Selects the active slot (copying its payload into `out`) honoring boot-loop thresholds,
    /// recording any skipped crashing slots in [`Self::failed_sectors`].
    pub fn load_active<F: NorFlashRegion>(
        &mut self,
        flash: &F,
        out: &mut [u8],
    ) -> ConfigLoadChoice {
        let a = self.probe_slot(flash, self.slot_a, out);
        let b = self.probe_slot(flash, self.slot_b, out);
        let selection = select_active_slot(a, b, self.boot_log.unhealthy_streak());
        self.failed_sectors = selection.failed_sectors;

        match selection.choice {
            ConfigLoadChoice::Primary { sector, len, .. }
            | ConfigLoadChoice::Rollback { sector, len, .. } => {
                if flash.read(sector, SLOT_HEADER_LEN, &mut out[..len]).is_ok() {
                    selection.choice
                } else {
                    ConfigLoadChoice::CompiledDefaults
                }
            }
            ConfigLoadChoice::CompiledDefaults => ConfigLoadChoice::CompiledDefaults,
        }
    }

    /// Writes `payload` before the `"MHCF"` header to the inactive sector after checking
    /// boot health, reclaim completion, single-commit-per-boot, battery safety, and sequence
    /// bounds, then verifies read-back CRC and payload bytes.
    pub fn commit_config<F: NorFlashRegion>(
        &mut self,
        flash: &mut F,
        chemistry: BatteryChemistry,
        battery_mv: u16,
        payload: &[u8],
        verify_buf: &mut [u8],
    ) -> Result<(usize, u32), StorageError> {
        let a = self.probe_slot(flash, self.slot_a, verify_buf);
        let b = self.probe_slot(flash, self.slot_b, verify_buf);
        let (target_sector, next_seq) = plan_slot_commit(
            a,
            b,
            self.is_boot_healthy(),
            self.committed_this_boot,
            is_battery_safe_for_flash_write(chemistry, battery_mv),
        )?;
        if payload.len() > SECTOR_SIZE - SLOT_HEADER_LEN || payload.len() > verify_buf.len() {
            return Err(StorageError::PayloadTooLarge);
        }

        let hdr = SlotHeader {
            magic: CONFIG_SLOT_MAGIC,
            seq: next_seq,
            payload_len: payload.len() as u16,
            flags: 0,
            crc16: crc16_ccitt_false(payload),
            reserved: 0,
        };

        flash.erase_sector(target_sector)?;
        // Program payload before header so an interrupted write leaves the header erased.
        flash.program_bytes(target_sector, SLOT_HEADER_LEN, payload)?;
        flash.program_bytes(target_sector, 0, &hdr.encode())?;

        if self.probe_slot(flash, target_sector, verify_buf)
            != Some(SlotSummary {
                seq: next_seq,
                len: payload.len(),
            })
        {
            return Err(StorageError::VerifyFailed);
        }
        if &verify_buf[..payload.len()] != payload {
            return Err(StorageError::VerifyFailed);
        }
        self.committed_this_boot = true;
        Ok((target_sector, next_seq))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CorruptReadBackFlash {
        inner: InMemoryNorFlash<STORE_SECTORS>,
        corrupt_next_payload_read: core::cell::Cell<bool>,
    }

    impl NorFlashRegion for CorruptReadBackFlash {
        fn sector_count(&self) -> usize {
            self.inner.sector_count()
        }

        fn read(&self, sector: usize, offset: usize, out: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read(sector, offset, out)?;
            if self.corrupt_next_payload_read.get() && offset == SLOT_HEADER_LEN && !out.is_empty()
            {
                out[0] ^= 0xFF;
                self.corrupt_next_payload_read.set(false);
            }
            Ok(())
        }

        fn erase_sector(&mut self, sector: usize) -> Result<(), StorageError> {
            self.inner.erase_sector(sector)
        }

        fn program_word(
            &mut self,
            sector: usize,
            offset: usize,
            word: u32,
        ) -> Result<(), StorageError> {
            self.inner.program_word(sector, offset, word)
        }

        fn program_bytes(
            &mut self,
            sector: usize,
            offset: usize,
            data: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.program_bytes(sector, offset, data)
        }
    }

    #[test]
    fn nor_semantics_ab_commit_reclaim_and_boot_loop_rollback() {
        let mut flash = InMemoryNorFlash::<STORE_SECTORS>::new();
        assert!(WordProgram::apply(0xFFFF_FFFE, 0xFFFF_FFFF).is_err());
        assert_eq!(
            WordProgram::apply(BOOT_ENTRY_STARTED, BOOT_ENTRY_HEALTHY),
            Ok(BOOT_ENTRY_HEALTHY)
        );

        let mut store = PersistentConfigStore::open(&mut flash).unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(
            store.load_active(&flash, &mut buf),
            ConfigLoadChoice::CompiledDefaults
        );

        // Orphan payload written without a header (simulating power cut before header write) is ignored.
        flash
            .program_bytes(PersistentConfigStore::SECTOR_A, SLOT_HEADER_LEN, b"orphan")
            .unwrap();
        assert_eq!(
            store.load_active(&flash, &mut buf),
            ConfigLoadChoice::CompiledDefaults
        );

        // Unconfirmed boot blocks config commits until mark_boot_healthy succeeds.
        store.record_boot_start(&mut flash).unwrap();
        assert!(!store.is_boot_healthy());
        assert_eq!(
            store.commit_config(&mut flash, BatteryChemistry::LiIon, 3_900, b"v1", &mut buf),
            Err(StorageError::UnconfirmedBoot)
        );
        store.mark_boot_healthy(&mut flash).unwrap();
        assert!(store.is_boot_healthy());

        // Low battery blocks flash writes without consuming the per-boot commit budget.
        assert_eq!(
            store.commit_config(&mut flash, BatteryChemistry::LiIon, 3_100, b"v1", &mut buf),
            Err(StorageError::LowBattery)
        );
        assert!(!store.committed_this_boot());

        let (s1, seq1) = store
            .commit_config(
                &mut flash,
                BatteryChemistry::LiIon,
                3_900,
                b"cfg-v1",
                &mut buf,
            )
            .unwrap();
        assert_eq!((s1, seq1), (0, 1));
        assert!(store.committed_this_boot());

        // A second commit in the same boot is rejected so the rollback slot cannot be clobbered.
        assert_eq!(
            store.commit_config(
                &mut flash,
                BatteryChemistry::LiIon,
                3_900,
                b"cfg-v2",
                &mut buf
            ),
            Err(StorageError::AlreadyCommittedThisBoot)
        );

        // Simulate a healthy reboot before committing v2.
        let mut store = PersistentConfigStore::open(&mut flash).unwrap();
        assert!(!store.committed_this_boot());
        store.record_boot_start(&mut flash).unwrap();
        store.mark_boot_healthy(&mut flash).unwrap();
        let (s2, seq2) = store
            .commit_config(
                &mut flash,
                BatteryChemistry::LiIon,
                3_900,
                b"cfg-v2",
                &mut buf,
            )
            .unwrap();
        assert_eq!((s2, seq2), (1, 2));

        assert_eq!(
            store.load_active(&flash, &mut buf),
            ConfigLoadChoice::Primary {
                sector: 1,
                seq: 2,
                len: 6
            }
        );
        assert_eq!(&buf[..6], b"cfg-v2");

        // 3 consecutive unhealthy boots -> rollback to v1 and mark Slot B failed.
        for _ in 0..BOOT_LOOP_THRESHOLD {
            store.record_boot_start(&mut flash).unwrap();
        }
        assert_eq!(
            store.load_active(&flash, &mut buf),
            ConfigLoadChoice::Rollback {
                sector: 0,
                seq: 1,
                len: 6
            }
        );
        assert_eq!(&buf[..6], b"cfg-v1");
        assert_eq!(store.failed_sectors(), FailedSectors::SLOT_B);
        assert!(!store.is_boot_healthy());

        // mark_boot_healthy erases crashing Slot B so rebooting stays on v1 instead of resurrecting v2.
        store.mark_boot_healthy(&mut flash).unwrap();
        assert_eq!(store.failed_sectors(), FailedSectors::NONE);
        assert!(store.is_boot_healthy());

        let mut rebooted = PersistentConfigStore::open(&mut flash).unwrap();
        assert_eq!(
            rebooted.load_active(&flash, &mut buf),
            ConfigLoadChoice::Primary {
                sector: 0,
                seq: 1,
                len: 6
            }
        );
        assert_eq!(&buf[..6], b"cfg-v1");

        // 3 unhealthy boots on lone Slot A -> CompiledDefaults + mark Slot A failed.
        for _ in 0..BOOT_LOOP_THRESHOLD {
            rebooted.record_boot_start(&mut flash).unwrap();
        }
        assert_eq!(
            rebooted.load_active(&flash, &mut buf),
            ConfigLoadChoice::CompiledDefaults
        );
        assert_eq!(rebooted.failed_sectors(), FailedSectors::SLOT_A);
        rebooted.mark_boot_healthy(&mut flash).unwrap();
        assert_eq!(rebooted.boot_streak(), 0);
        assert_eq!(
            rebooted.load_active(&flash, &mut buf),
            ConfigLoadChoice::CompiledDefaults
        );

        // Pure policy check for streak >= 6 with both slots valid.
        let sel6 = select_active_slot(
            Some(SlotSummary { seq: 1, len: 6 }),
            Some(SlotSummary { seq: 2, len: 6 }),
            BOOT_LOOP_DEFAULTS_THRESHOLD,
        );
        assert_eq!(sel6.choice, ConfigLoadChoice::CompiledDefaults);
        assert_eq!(sel6.failed_sectors, FailedSectors::BOTH);
    }

    #[test]
    fn torn_boot_log_word_verify_failure_and_seq_exhaustion() {
        // 1. Torn non-standard non-erased word counts as unhealthy in both BootLog::open and compute_boot_streak_words.
        let torn = [BOOT_ENTRY_HEALTHY, 0xFFFF_FFFA, BOOT_ENTRY_ERASED];
        assert_eq!(compute_boot_streak_words(&torn), 1);

        let mut flash = InMemoryNorFlash::<STORE_SECTORS>::new();
        let mut log = BootLog::open(&mut flash, PersistentConfigStore::SECTOR_BOOT_LOG).unwrap();
        log.record_boot_start(&mut flash).unwrap();
        log.mark_boot_healthy(&mut flash).unwrap();
        flash
            .program_word(PersistentConfigStore::SECTOR_BOOT_LOG, 8, 0xFFFF_FFFA)
            .unwrap();
        let reopened = BootLog::open(&mut flash, PersistentConfigStore::SECTOR_BOOT_LOG).unwrap();
        assert_eq!(reopened.unhealthy_streak(), 1);
        assert!(!reopened.is_boot_healthy());

        // 2. VerifyFailed leaves committed_this_boot == false so a subsequent retry succeeds.
        let mut fault_flash = CorruptReadBackFlash {
            inner: InMemoryNorFlash::<STORE_SECTORS>::new(),
            corrupt_next_payload_read: core::cell::Cell::new(false),
        };
        let mut store = PersistentConfigStore::open(&mut fault_flash).unwrap();
        let mut buf = [0u8; 64];
        store.record_boot_start(&mut fault_flash).unwrap();
        store.mark_boot_healthy(&mut fault_flash).unwrap();
        fault_flash.corrupt_next_payload_read.set(true);
        assert_eq!(
            store.commit_config(
                &mut fault_flash,
                BatteryChemistry::LiIon,
                3_900,
                b"retry",
                &mut buf
            ),
            Err(StorageError::VerifyFailed)
        );
        assert!(!store.committed_this_boot());
        let ok = store
            .commit_config(
                &mut fault_flash,
                BatteryChemistry::LiIon,
                3_900,
                b"retry",
                &mut buf,
            )
            .unwrap();
        assert_eq!(ok.1, 2); // Slot A already holds verified-on-disk seq 1, so retry allocates seq 2 in Slot B.
        assert!(store.committed_this_boot());

        // 3. u32::MAX sequence number fails closed with SequenceExhausted.
        let mut max_flash = InMemoryNorFlash::<STORE_SECTORS>::new();
        let payload = b"max";
        let hdr = SlotHeader {
            magic: CONFIG_SLOT_MAGIC,
            seq: u32::MAX,
            payload_len: payload.len() as u16,
            flags: 0,
            crc16: crc16_ccitt_false(payload),
            reserved: 0,
        };
        max_flash
            .program_bytes(PersistentConfigStore::SECTOR_A, SLOT_HEADER_LEN, payload)
            .unwrap();
        max_flash
            .program_bytes(PersistentConfigStore::SECTOR_A, 0, &hdr.encode())
            .unwrap();
        let mut max_store = PersistentConfigStore::open(&mut max_flash).unwrap();
        assert_eq!(
            max_store.commit_config(
                &mut max_flash,
                BatteryChemistry::LiIon,
                3_900,
                b"next",
                &mut buf
            ),
            Err(StorageError::SequenceExhausted)
        );

        // 4. seq == 0 header rejected and equal non-zero seq fails closed.
        let zero_hdr = SlotHeader {
            magic: CONFIG_SLOT_MAGIC,
            seq: 0,
            payload_len: payload.len() as u16,
            flags: 0,
            crc16: crc16_ccitt_false(payload),
            reserved: 0,
        };
        assert_eq!(
            SlotHeader::decode(&zero_hdr.encode()),
            Err(StorageError::InvalidHeader)
        );
        let eq_sel = select_active_slot(
            Some(SlotSummary { seq: 42, len: 8 }),
            Some(SlotSummary { seq: 42, len: 8 }),
            0,
        );
        assert_eq!(eq_sel.choice, ConfigLoadChoice::CompiledDefaults);
        assert_eq!(eq_sel.failed_sectors, FailedSectors::BOTH);
        assert_eq!(
            plan_slot_commit(
                Some(SlotSummary { seq: 42, len: 8 }),
                Some(SlotSummary { seq: 42, len: 8 }),
                true,
                false,
                true,
            ),
            Err(StorageError::InvalidHeader)
        );
    }

    #[test]
    fn boot_log_rolls_over_full_sector_preserving_streak() {
        let mut flash = InMemoryNorFlash::<STORE_SECTORS>::new();
        let mut log = BootLog::open(&mut flash, 2).unwrap();
        for _ in 0..BOOT_LOG_ENTRIES {
            log.record_boot_start(&mut flash).unwrap();
            log.mark_boot_healthy(&mut flash).unwrap();
        }
        // Leave 2 trailing unhealthy boots across rollover boundary.
        let s1 = log.record_boot_start(&mut flash).unwrap();
        assert_eq!(s1, 1);
        assert_eq!(log.next_slot(), 1);
        let s2 = log.record_boot_start(&mut flash).unwrap();
        assert_eq!(s2, 2);
        let reopened = BootLog::open(&mut flash, 2).unwrap();
        assert_eq!(reopened.unhealthy_streak(), 2);
    }
}
