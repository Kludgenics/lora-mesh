//! Fixed wire fixture for cursor proofs; checked against the production codec.
use crate::codec::{pack_ver_type, MsgType};

pub(crate) const fn databundle_48(base_seq: u32, end_seq: u32, eid: u32, bid: u16) -> [u8; 48] {
    let mut b = [0u8; 48];
    let src = 0xA000u32.to_le_bytes();
    let base = base_seq.to_le_bytes();
    let end = end_seq.to_le_bytes();
    let event = eid.to_le_bytes();
    let bundle = bid.to_le_bytes();
    b[0] = pack_ver_type(1, true, MsgType::DataBundle as u8);
    let mut i = 0;
    while i < 4 {
        b[1 + i] = src[i];
        i += 1;
    }
    b[5] = 1; // epoch
    b[6] = 1; // flags/suite
    b[15] = 1; // cell ID, little endian
    i = 0;
    while i < 4 {
        b[19 + i] = base[i];
        i += 1;
    }
    b[23] = 0x81; // one item, chunked
    b[24] = bundle[0];
    b[25] = bundle[1];
    b[26] = 0;
    b[27] = 1;
    i = 0;
    while i < 4 {
        b[28 + i] = end[i];
        i += 1;
    }
    b[32] = 1;
    b[33] = 0;
    b[34] = 9; // item count and padding
    i = 0;
    while i < 4 {
        b[35 + i] = event[i];
        b[39 + i] = src[i];
        i += 1;
    }
    b[43] = 100;
    b[47] = 1;

    // Baseline header-binding bytes are the low eight bytes of the codec's
    // deterministic header/payload digest. The regular unit test compares the
    // entire fixture with encode_frame so this constant never silently drifts.
    let mut h = [0u8; 17];
    h[0] = MsgType::DataBundle as u8;
    h[1] = 1;
    i = 0;
    while i < 4 {
        h[2 + i] = src[i];
        h[6 + i] = 0xff;
        i += 1;
    }
    h[10] = 1;
    h[12] = 1;
    let mut state = 0xCBF2_9CE4_8422_2325u64;
    i = 0;
    while i < h.len() {
        state = (state ^ h[i] as u64).wrapping_mul(0x100_0000_01B3);
        i += 1;
    }
    i = 15;
    while i < b.len() {
        state = (state ^ b[i] as u64).wrapping_mul(0x100_0000_01B3);
        i += 1;
    }
    let binding = state.to_le_bytes();
    i = 0;
    while i < 8 {
        b[7 + i] = binding[i];
        i += 1;
    }
    b
}
