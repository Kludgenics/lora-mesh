//! Integer form of the pinned firmware's non-wide-LoRa contention formulas.
use crate::Role;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedPhy,
    SnrOutOfRange,
    UtilizationOutOfRange,
    Overflow,
}

pub fn slot_ms(sf: u32, bandwidth_khz: u32) -> Result<u32, Error> {
    if !(5..=12).contains(&sf) || bandwidth_khz == 0 || bandwidth_khz > 1000 {
        return Err(Error::UnsupportedPhy);
    }
    let symbols = 1u32.checked_shl(sf).ok_or(Error::Overflow)?;
    let numerator = 25u32
        .checked_mul(symbols)
        .and_then(|n| {
            76u32
                .checked_mul(bandwidth_khz)
                .and_then(|m| n.checked_add(m))
        })
        .ok_or(Error::Overflow)?;
    Ok(numerator / (10 * bandwidth_khz))
}

pub fn weighted_delay_ms(
    role: Role,
    snr_db_x4: i32,
    random: u32,
    slot_ms: u32,
) -> Result<u32, Error> {
    if !(-80..=40).contains(&snr_db_x4) {
        return Err(Error::SnrOutOfRange);
    }
    let snr_db = snr_db_x4 / 4;
    let cw = (3 + ((snr_db + 20) * 5 / 30)) as u32;
    let slots = if role == Role::Router {
        random % (2 * cw)
    } else {
        16 + random % (1u32 << cw)
    };
    slots.checked_mul(slot_ms).ok_or(Error::Overflow)
}

/// Airtime must match the pinned firmware's packet-time input.
pub fn retry_delay_ms(
    packet_airtime_ms: u32,
    utilization_pct: u32,
    slot_ms: u32,
) -> Result<u32, Error> {
    if utilization_pct > 100 {
        return Err(Error::UtilizationOutOfRange);
    }
    let cw = 3 + utilization_pct * 5 / 100;
    let slots = (1u32 << cw) + 16 + 32;
    packet_airtime_ms
        .checked_mul(2)
        .and_then(|a| slots.checked_mul(slot_ms).and_then(|b| a.checked_add(b)))
        .and_then(|n| n.checked_add(4500))
        .ok_or(Error::Overflow)
}
