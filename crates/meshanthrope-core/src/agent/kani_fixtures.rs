//! Fixed indexed-record wire fixture for cursor proofs; checked against the production codec.
use crate::codec::{pack_ver_type, MsgType};

pub(crate) const fn databundle_72(base_seq: u32, end_seq: u32, eid: u32, bid: u16) -> [u8; 72] {
    let mut b = [0u8; 72];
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
    b[34] = 0xFE; // BUNDLE_PAD_RECORD_V1
    i = 0;
    while i < 4 {
        b[35 + i] = event[i];
        b[40 + i] = event[i]; // unique 16 B record_id prefix
        b[56 + i] = src[i]; // origin_uid = 0xA000
        i += 1;
    }
    b[39] = 1; // entry_kind = 1 (canonical RecordIndex + inline body_len = 0)
    b[60] = 100; // ts_delta_ms = 100
    b[64] = 2; // kind = KIND_CHAT_MSG
    b[65] = 1; // scope_id = 1
    b[69] = 0x20; // RECORD_FLAG_INLINE_BODY
    b[70] = 0; // body_len = 0
    b[71] = 0;

    // Baseline header-binding bytes are the low eight bytes of the codec's
    // deterministic `miser` header/payload digest. The regular unit test compares the
    // entire fixture with encode_frame + RecordIndex::decode so this never drifts.
    let mut payload = [0u8; 57];
    i = 0;
    while i < 57 {
        payload[i] = b[15 + i];
        i += 1;
    }
    let hdr = crate::codec::FrameHeader {
        msg_type: MsgType::DataBundle as u8,
        proto_ver: 1,
        src_node: 0xA000,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 1,
        scope_id: None,
    };
    let binding = crate::codec::compute_header_binding_bytes(
        crate::codec::HeaderProfile::Baseline,
        &hdr,
        &payload,
    );
    i = 0;
    while i < 8 {
        b[7 + i] = binding[i];
        i += 1;
    }
    b
}
