use meshtastic_forwarding::{
    timing::{retry_delay_ms, slot_ms, weighted_delay_ms, Error},
    Role,
};
#[test]
fn firmware_contention_formulas_use_integer_arithmetic() {
    let slot = slot_ms(7, 250).unwrap();
    assert_eq!(slot, 8);
    assert_eq!(weighted_delay_ms(Role::Router, -80, 15, slot), Ok(24));
    assert_eq!(weighted_delay_ms(Role::Client, -80, 15, slot), Ok(184));
    assert_eq!(weighted_delay_ms(Role::RouterLate, 40, 255, slot), Ok(2168));
    assert_eq!(retry_delay_ms(100, 50, slot), Ok(5340));
}
#[test]
fn rejects_invalid_domains_and_overflow() {
    assert_eq!(slot_ms(13, 250), Err(Error::UnsupportedPhy));
    assert_eq!(
        weighted_delay_ms(Role::Client, 41, 0, 1),
        Err(Error::SnrOutOfRange)
    );
    assert_eq!(retry_delay_ms(1, 101, 1), Err(Error::UtilizationOutOfRange));
    assert_eq!(retry_delay_ms(u32::MAX, 0, 1), Err(Error::Overflow));
}
