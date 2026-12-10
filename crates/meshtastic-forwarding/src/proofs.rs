//! Bounded checks for the wire envelope and packet pool (specification 18).
use super::*;

#[kani::proof]
fn header_roundtrip() {
    let header = Header {
        destination: kani::any(),
        origin: kani::any(),
        id: kani::any(),
        flags: kani::any(),
        channel: kani::any(),
        next_hop: kani::any(),
        relay: kani::any(),
    };
    let mut bytes = [0; HEADER_LEN];
    assert!(header.encode(&mut bytes).is_ok());
    assert_eq!(Header::decode(&bytes), Ok(header));
}

#[kani::proof]
fn stale_pool_handle_is_rejected() {
    let bytes: [u8; HEADER_LEN] = kani::any();
    let Ok(frame) = Frame::new(&bytes) else {
        return;
    };
    let mut pool = PacketPool::<1>::new();
    let Ok(first) = pool.insert(frame) else {
        return;
    };
    assert!(pool.remove(first).is_ok());
    assert!(pool.insert(frame).is_ok());
    assert!(matches!(pool.get(first), Err(Error::InvalidHandle)));
}

#[kani::proof]
fn hop_update_preserves_other_flags() {
    let flags: u8 = kani::any();
    let hop: u8 = kani::any();
    let mut h = Header {
        destination: 0,
        origin: 0,
        id: 0,
        flags,
        channel: 0,
        next_hop: 0,
        relay: 0,
    };
    let result = h.set_hop_limit(hop);
    if hop <= 7 {
        assert!(result.is_ok());
        assert_eq!(h.hop_limit(), hop);
        assert_eq!(h.flags & !7, flags & !7);
    } else {
        assert_eq!(result, Err(Error::InvalidHop));
        assert_eq!(h.flags, flags);
    }
}

#[kani::proof]
fn parser_enforces_frame_bounds() {
    let bytes = [0u8; MAX_FRAME_LEN + 1];
    let len: usize = kani::any();
    kani::assume(len <= MAX_FRAME_LEN + 1);
    let result = Frame::new(&bytes[..len]);
    if len < HEADER_LEN {
        assert!(matches!(result, Err(Error::Truncated)));
    } else if len > MAX_FRAME_LEN {
        assert!(matches!(result, Err(Error::TooLong)));
    } else {
        assert!(result.is_ok());
    }
}

#[kani::proof]
#[kani::solver(kissat)]
fn timing_helpers_fail_closed_on_overflow() {
    let airtime: u32 = kani::any();
    let utilization: u32 = kani::any();
    let slot: u32 = kani::any();
    let result = crate::timing::retry_delay_ms(airtime, utilization, slot);
    if utilization > 100 {
        assert_eq!(result, Err(crate::timing::Error::UtilizationOutOfRange));
    } else if let Ok(delay) = result {
        assert!(delay >= 4500);
        assert!(delay >= airtime);
    }
}
