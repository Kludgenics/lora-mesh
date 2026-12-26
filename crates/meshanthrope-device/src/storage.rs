//! Rollback-safe 3-sector `"MHCF"` NOR flash configuration store and `"MHB1"` boot-loop log
//! re-exported from [`miser::storage`].

pub use miser::storage::{
    compute_boot_streak_words, plan_slot_commit, select_active_slot, step_boot_streak, BootLog,
    ConfigLoadChoice, FailedSectors, InMemoryNorFlash, NorFlashRegion, PersistentConfigStore,
    SlotHeader, SlotSelection, SlotSummary, StorageError, WordProgram, BOOT_ENTRY_ERASED,
    BOOT_ENTRY_HEALTHY, BOOT_ENTRY_STARTED, BOOT_LOG_ENTRIES, BOOT_LOG_MAGIC,
    BOOT_LOOP_DEFAULTS_THRESHOLD, BOOT_LOOP_THRESHOLD, CONFIG_SLOT_MAGIC, SECTOR_SIZE,
    SLOT_HEADER_LEN, STORE_SECTORS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::battery::BatteryChemistry;
    use crate::tlv::crc16_ccitt_false;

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
        let mut buf = [0xEEu8; 64];
        assert_eq!(
            store.load_active(&flash, &mut buf),
            ConfigLoadChoice::CompiledDefaults
        );
        assert!(buf.iter().all(|&b| b == 0));

        flash
            .program_bytes(PersistentConfigStore::SECTOR_A, SLOT_HEADER_LEN, b"orphan")
            .unwrap();
        assert_eq!(
            store.load_active(&flash, &mut buf),
            ConfigLoadChoice::CompiledDefaults
        );

        store.record_boot_start(&mut flash).unwrap();
        assert!(!store.is_boot_healthy());
        assert_eq!(
            store.commit_config(&mut flash, BatteryChemistry::LiIon, 3_900, b"v1", &mut buf),
            Err(StorageError::UnconfirmedBoot)
        );
        store.mark_boot_healthy(&mut flash).unwrap();
        assert!(store.is_boot_healthy());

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
        assert_eq!(ok.1, 2);
        assert!(store.committed_this_boot());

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
        let s1 = log.record_boot_start(&mut flash).unwrap();
        assert_eq!(s1, 1);
        assert_eq!(log.next_slot(), 1);
        let s2 = log.record_boot_start(&mut flash).unwrap();
        assert_eq!(s2, 2);
        let reopened = BootLog::open(&mut flash, 2).unwrap();
        assert_eq!(reopened.unhealthy_streak(), 2);
    }
}
