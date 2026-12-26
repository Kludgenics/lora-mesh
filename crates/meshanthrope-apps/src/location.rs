//! `LocationApp` (`KIND_POSITION = 4`, latest-wins per `origin_uid`).
//!
//! Fixed `20 B` packed GNSS fix (`lat_1e7`, `lon_1e7`, `alt_m`, `speed_cm_s`, `heading_deg_x100`,
//! `fix_ts_s`, `flags`) plus a bounded `256`-node `LocationTable` for latest-wins coalescing.

use crate::{AppError, DEFAULT_PEER_TABLE_CAP, KIND_POSITION};

/// Exact wire size of a packed GNSS [`PositionFix`].
pub const POSITION_FIX_WIRE_LEN: usize = 20;
/// Exact wire size of a cell-relative [`PositionDelta`] (`8 B` vs `20 B` absolute fix, ±32.7 km @ ~1 m).
pub const POSITION_DELTA_WIRE_LEN: usize = 8;
/// Integer conversion factor: `1e7` degrees per meter of latitude (`1e7 / 111_320 ≈ 90`).
pub const DEG_1E7_PER_METER: i64 = 90;

/// Compact `8 B` cell-relative mutating position delta (`dx_m`, `dy_m`, `dz_m`, `speed`, `heading`, `flags`).
/// Relative to a cell anchor's `(ref_lat_1e7, ref_lon_1e7, ref_alt_m)`, covers ±32.7 km at ~1 m precision
/// so `20+` moving nodes pack into a single `237 B` LoRa frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionDelta {
    pub dx_m: i16,
    pub dy_m: i16,
    pub dz_m: i8,
    pub speed_dm_s: u8,
    pub heading_2deg: u8,
    pub flags: u8,
}

impl PositionDelta {
    pub const WIRE_LEN: usize = POSITION_DELTA_WIRE_LEN;

    /// Project an absolute `PositionFix` relative to a cell anchor reference point.
    /// Returns `None` if outside the ±32,767 m delta box (caller falls back to `20 B` `PositionFix`).
    pub fn from_fix_relative(
        fix: &PositionFix,
        ref_lat_1e7: i32,
        ref_lon_1e7: i32,
        ref_alt_m: i16,
    ) -> Option<Self> {
        let dy = ((fix.lat_1e7 as i64) - (ref_lat_1e7 as i64)) / DEG_1E7_PER_METER;
        let dx = ((fix.lon_1e7 as i64) - (ref_lon_1e7 as i64)) / DEG_1E7_PER_METER;
        let dz = (fix.alt_m as i32) - (ref_alt_m as i32);
        if dx < i16::MIN as i64
            || dx > i16::MAX as i64
            || dy < i16::MIN as i64
            || dy > i16::MAX as i64
        {
            return None;
        }
        let dz_clamped = if dz < i8::MIN as i32 {
            i8::MIN
        } else if dz > i8::MAX as i32 {
            i8::MAX
        } else {
            dz as i8
        };
        let speed_dm = (fix.speed_cm_s / 10).min(u8::MAX as u16) as u8;
        let hdg_2deg = if fix.heading_deg_x100 == HEADING_UNKNOWN {
            u8::MAX
        } else {
            ((fix.heading_deg_x100 / 200).min(180)) as u8
        };
        Some(Self {
            dx_m: dx as i16,
            dy_m: dy as i16,
            dz_m: dz_clamped,
            speed_dm_s: speed_dm,
            heading_2deg: hdg_2deg,
            flags: (fix.flags & 0xFF) as u8,
        })
    }

    /// Reconstruct an approximate `PositionFix` relative to the same cell anchor reference point.
    pub fn to_fix_relative(
        &self,
        ref_lat_1e7: i32,
        ref_lon_1e7: i32,
        ref_alt_m: i16,
        fix_ts_s: u32,
    ) -> PositionFix {
        let lat = (ref_lat_1e7 as i64)
            .saturating_add((self.dy_m as i64) * DEG_1E7_PER_METER)
            .clamp(LAT_1E7_MIN as i64, LAT_1E7_MAX as i64) as i32;
        let lon = (ref_lon_1e7 as i64)
            .saturating_add((self.dx_m as i64) * DEG_1E7_PER_METER)
            .clamp(LON_1E7_MIN as i64, LON_1E7_MAX as i64) as i32;
        let alt = (ref_alt_m as i32)
            .saturating_add(self.dz_m as i32)
            .clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let hdg = if self.heading_2deg == u8::MAX {
            HEADING_UNKNOWN
        } else {
            (self.heading_2deg as u16).min(180) * 200
        };
        PositionFix {
            lat_1e7: lat,
            lon_1e7: lon,
            alt_m: alt,
            speed_cm_s: (self.speed_dm_s as u16) * 10,
            heading_deg_x100: hdg,
            fix_ts_s,
            flags: self.flags as u16,
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if out.len() < POSITION_DELTA_WIRE_LEN {
            return Err(AppError::BufferTooSmall);
        }
        out[0..2].copy_from_slice(&self.dx_m.to_le_bytes());
        out[2..4].copy_from_slice(&self.dy_m.to_le_bytes());
        out[4] = self.dz_m as u8;
        out[5] = self.speed_dm_s;
        out[6] = self.heading_2deg;
        out[7] = self.flags;
        Ok(POSITION_DELTA_WIRE_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() != POSITION_DELTA_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        Ok(Self {
            dx_m: i16::from_le_bytes([buf[0], buf[1]]),
            dy_m: i16::from_le_bytes([buf[2], buf[3]]),
            dz_m: buf[4] as i8,
            speed_dm_s: buf[5],
            heading_2deg: buf[6],
            flags: buf[7],
        })
    }
}

pub const LAT_1E7_MIN: i32 = -900_000_000;
pub const LAT_1E7_MAX: i32 = 900_000_000;
pub const LON_1E7_MIN: i32 = -1_800_000_000;
pub const LON_1E7_MAX: i32 = 1_800_000_000;
pub const HEADING_DEG_X100_MAX: u16 = 36_000;
pub const HEADING_UNKNOWN: u16 = u16::MAX;

pub const POS_FLAG_3D_FIX: u16 = 0x0001;
pub const POS_FLAG_MOBILE: u16 = 0x0002;
pub const POS_FLAG_COARSE: u16 = 0x0004;
pub const POS_FLAG_HEADING_VALID: u16 = 0x0008;
pub const POS_FLAG_SPEED_VALID: u16 = 0x0010;

/// Fixed `20 B` packed GNSS position fix (`KIND_POSITION = 4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionFix {
    pub lat_1e7: i32,
    pub lon_1e7: i32,
    pub alt_m: i16,
    pub speed_cm_s: u16,
    pub heading_deg_x100: u16,
    pub fix_ts_s: u32,
    pub flags: u16,
}

impl PositionFix {
    pub const KIND: u8 = KIND_POSITION;
    pub const WIRE_LEN: usize = POSITION_FIX_WIRE_LEN;

    pub fn validate(&self) -> Result<(), AppError> {
        if self.lat_1e7 < LAT_1E7_MIN || self.lat_1e7 > LAT_1E7_MAX {
            return Err(AppError::InvalidRequest);
        }
        if self.lon_1e7 < LON_1E7_MIN || self.lon_1e7 > LON_1E7_MAX {
            return Err(AppError::InvalidRequest);
        }
        if self.heading_deg_x100 > HEADING_DEG_X100_MAX && self.heading_deg_x100 != HEADING_UNKNOWN
        {
            return Err(AppError::InvalidRequest);
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        self.validate()?;
        if out.len() < POSITION_FIX_WIRE_LEN {
            return Err(AppError::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&self.lat_1e7.to_le_bytes());
        out[4..8].copy_from_slice(&self.lon_1e7.to_le_bytes());
        out[8..10].copy_from_slice(&self.alt_m.to_le_bytes());
        out[10..12].copy_from_slice(&self.speed_cm_s.to_le_bytes());
        out[12..14].copy_from_slice(&self.heading_deg_x100.to_le_bytes());
        out[14..18].copy_from_slice(&self.fix_ts_s.to_le_bytes());
        out[18..20].copy_from_slice(&self.flags.to_le_bytes());
        Ok(POSITION_FIX_WIRE_LEN)
    }

    pub fn encode_array(&self) -> Result<[u8; POSITION_FIX_WIRE_LEN], AppError> {
        let mut buf = [0u8; POSITION_FIX_WIRE_LEN];
        self.encode(&mut buf)?;
        Ok(buf)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() != POSITION_FIX_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        let fix = Self {
            lat_1e7: i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            lon_1e7: i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            alt_m: i16::from_le_bytes([buf[8], buf[9]]),
            speed_cm_s: u16::from_le_bytes([buf[10], buf[11]]),
            heading_deg_x100: u16::from_le_bytes([buf[12], buf[13]]),
            fix_ts_s: u32::from_le_bytes([buf[14], buf[15], buf[16], buf[17]]),
            flags: u16::from_le_bytes([buf[18], buf[19]]),
        };
        fix.validate()?;
        Ok(fix)
    }
}

/// Stored latest-wins location entry per `origin_uid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocationEntry {
    pub origin_uid: u32,
    pub version: u16,
    pub fix: PositionFix,
    pub received_at_ms: u64,
}

impl LocationEntry {
    /// Age of this fix in seconds relative to `now_s`.
    pub const fn age_s(&self, now_s: u32) -> u32 {
        now_s.saturating_sub(self.fix.fix_ts_s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocationUpdateOutcome {
    Inserted,
    Superseded { old_fix_ts_s: u32 },
    EvictedOldest { evicted_uid: u32 },
}

/// Bounded `256`-node latest-wins GNSS location table (`#![no_std]`, zero heap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocationTable<const CAP: usize = DEFAULT_PEER_TABLE_CAP> {
    entries: [Option<LocationEntry>; CAP],
    count: usize,
    evictions: u32,
    stale_rejects: u32,
}

impl<const CAP: usize> Default for LocationTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> LocationTable<CAP> {
    pub const fn new() -> Self {
        Self {
            entries: [None; CAP],
            count: 0,
            evictions: 0,
            stale_rejects: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub const fn evictions(&self) -> u32 {
        self.evictions
    }

    pub const fn stale_rejects(&self) -> u32 {
        self.stale_rejects
    }

    pub fn reset(&mut self) {
        let mut i = 0;
        while i < CAP {
            self.entries[i] = None;
            i += 1;
        }
        self.count = 0;
        self.evictions = 0;
        self.stale_rejects = 0;
    }

    pub fn get(&self, origin_uid: u32) -> Option<&LocationEntry> {
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = &self.entries[i] {
                if entry.origin_uid == origin_uid {
                    return Some(entry);
                }
            }
            i += 1;
        }
        None
    }

    pub fn iter(&self) -> impl Iterator<Item = &LocationEntry> {
        self.entries.iter().filter_map(|slot| slot.as_ref())
    }

    /// Upsert a `PositionFix` using strict latest-wins ordering by `(fix_ts_s, version)`.
    pub fn upsert(
        &mut self,
        origin_uid: u32,
        version: u16,
        fix: PositionFix,
        received_at_ms: u64,
    ) -> Result<LocationUpdateOutcome, AppError> {
        fix.validate()?;
        if CAP == 0 {
            return Err(AppError::TableFull);
        }

        let mut empty_idx: Option<usize> = None;
        let mut i = 0;
        while i < CAP {
            match &mut self.entries[i] {
                Some(existing) if existing.origin_uid == origin_uid => {
                    let is_newer = fix.fix_ts_s > existing.fix.fix_ts_s
                        || (fix.fix_ts_s == existing.fix.fix_ts_s && version > existing.version);
                    if !is_newer {
                        self.stale_rejects = self.stale_rejects.saturating_add(1);
                        return Err(AppError::StaleVersion);
                    }
                    let old_fix_ts_s = existing.fix.fix_ts_s;
                    *existing = LocationEntry {
                        origin_uid,
                        version,
                        fix,
                        received_at_ms,
                    };
                    return Ok(LocationUpdateOutcome::Superseded { old_fix_ts_s });
                }
                None if empty_idx.is_none() => {
                    empty_idx = Some(i);
                }
                _ => {}
            }
            i += 1;
        }

        if let Some(slot_idx) = empty_idx {
            self.entries[slot_idx] = Some(LocationEntry {
                origin_uid,
                version,
                fix,
                received_at_ms,
            });
            self.count += 1;
            return Ok(LocationUpdateOutcome::Inserted);
        }

        // Deterministic eviction: oldest `fix_ts_s`, tie-break by lowest `origin_uid`.
        let mut victim_idx = 0usize;
        let mut victim_ts = u32::MAX;
        let mut victim_uid = u32::MAX;
        let mut j = 0;
        while j < CAP {
            if let Some(entry) = &self.entries[j] {
                if entry.fix.fix_ts_s < victim_ts
                    || (entry.fix.fix_ts_s == victim_ts && entry.origin_uid < victim_uid)
                {
                    victim_idx = j;
                    victim_ts = entry.fix.fix_ts_s;
                    victim_uid = entry.origin_uid;
                }
            }
            j += 1;
        }
        self.entries[victim_idx] = Some(LocationEntry {
            origin_uid,
            version,
            fix,
            received_at_ms,
        });
        self.evictions = self.evictions.saturating_add(1);
        Ok(LocationUpdateOutcome::EvictedOldest {
            evicted_uid: victim_uid,
        })
    }

    /// Prune entries whose `fix_ts_s` is older than `max_age_s` relative to `now_s`.
    pub fn prune_expired(&mut self, now_s: u32, max_age_s: u32) -> usize {
        let mut pruned = 0usize;
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = &self.entries[i] {
                if entry.age_s(now_s) > max_age_s {
                    self.entries[i] = None;
                    self.count -= 1;
                    pruned += 1;
                }
            }
            i += 1;
        }
        pruned
    }
}

/// Application owner for `KIND_POSITION = 4` GNSS fixes and the bounded `LocationTable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocationApp<const CAP: usize = DEFAULT_PEER_TABLE_CAP> {
    table: LocationTable<CAP>,
}

impl<const CAP: usize> Default for LocationApp<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> LocationApp<CAP> {
    pub const KIND: u8 = KIND_POSITION;

    pub const fn new() -> Self {
        Self {
            table: LocationTable::new(),
        }
    }

    pub const fn table(&self) -> &LocationTable<CAP> {
        &self.table
    }

    pub fn reset(&mut self) {
        self.table.reset();
    }

    pub fn encode_fix(&self, fix: &PositionFix, out: &mut [u8]) -> Result<usize, AppError> {
        fix.encode(out)
    }

    pub fn ingest_payload(
        &mut self,
        origin_uid: u32,
        version: u16,
        payload: &[u8],
        received_at_ms: u64,
    ) -> Result<LocationUpdateOutcome, AppError> {
        let fix = PositionFix::decode(payload)?;
        self.table.upsert(origin_uid, version, fix, received_at_ms)
    }

    pub fn prune_expired(&mut self, now_s: u32, max_age_s: u32) -> usize {
        self.table.prune_expired(now_s, max_age_s)
    }
}
