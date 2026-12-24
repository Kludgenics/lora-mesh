//! Bounded `< 5 s` Kani bijective wire codec proofs for `meshanthrope-apps`.
//!
//! Zero `.unwrap()` / `assert_eq!` on symbolic paths, fixed `const` lengths, explicit
//! `while` loops, and `kani::cover!` non-vacuity witnesses (`AGENTS.md` §3, §8.6).

use crate::board::{
    encode_board_chunk, open_board_record, seal_board_record, BoardChunkReassembler,
    BoardInnerHeader, BoardRecord, ChatMessage, BOARD_CHUNK_HEADER_LEN, BOARD_CHUNK_MAGIC,
    BOARD_INNER_HEADER_LEN, BOARD_PUBLIC_OUTER_LEN, MAX_BULLETIN_BODY_LEN, MAX_CHAT_BODY_LEN,
};
use crate::keys::{
    decode_owner_binding, encode_owner_binding, KeyAnnounceRecord, WrappedScopeKey,
    KEY_ANNOUNCE_WIRE_LEN, OWNER_BINDING_WIRE_LEN, WRAPPED_SCOPE_KEY_WIRE_LEN,
};
use crate::location::{
    PositionFix, HEADING_DEG_X100_MAX, HEADING_UNKNOWN, LAT_1E7_MAX, LAT_1E7_MIN, LON_1E7_MAX,
    LON_1E7_MIN, POSITION_FIX_WIRE_LEN,
};
use crate::roster::{NodeInfoCard, MAX_LONG_NAME_LEN, NODE_INFO_MIN_WIRE_LEN};
use crate::telemetry::{
    OwnerDiagnostics, PublicVitals, TelemetryRequest, TelemetryResponse, OWNER_DIAG_WIRE_LEN,
    PUBLIC_VITALS_WIRE_LEN, TELEMETRY_REQ_OWNER_LEN, TELEMETRY_REQ_PUBLIC_LEN,
    TELEMETRY_RESP_OWNER_LEN, TELEMETRY_RESP_PUBLIC_LEN,
};
use crate::{AppError, KIND_BULLETIN_POST, KIND_CHAT_MSG};
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use meshanthrope_core::crypto::{AeadCipher, CryptoError};
use meshanthrope_core::identity::{
    ControlAction, DeviceId, OwnerControlCmd, OwnerDeviceBinding, OwnerId, OwnerRole,
};
use meshanthrope_core::power::PowerState;
use meshanthrope_core::reconcile::NodeRoleKind;

struct UnusedCipher;

impl AeadCipher for UnusedCipher {
    fn encrypt_in_place_detached(
        &self,
        _key: &[u8; 32],
        _nonce12: &[u8; 12],
        _aad: &[u8],
        _buf: &mut [u8],
    ) -> [u8; 16] {
        [0u8; 16]
    }

    fn decrypt_in_place_detached(
        &self,
        _key: &[u8; 32],
        _nonce12: &[u8; 12],
        _aad: &[u8],
        _buf: &mut [u8],
        _tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::AuthenticationFailed)
    }

    fn decrypt_in_place_truncated_4b(
        &self,
        _key: &[u8; 32],
        _nonce12: &[u8; 12],
        _aad: &[u8],
        _buf: &mut [u8],
        _tag4: &[u8; 4],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::AuthenticationFailed)
    }
}

#[kani::proof]
fn proof_position_fix_bijective_wire_roundtrip() {
    let fix = PositionFix {
        lat_1e7: kani::any(),
        lon_1e7: kani::any(),
        alt_m: kani::any(),
        speed_cm_s: kani::any(),
        heading_deg_x100: kani::any(),
        fix_ts_s: kani::any(),
        flags: kani::any(),
    };
    let valid = fix.lat_1e7 >= LAT_1E7_MIN
        && fix.lat_1e7 <= LAT_1E7_MAX
        && fix.lon_1e7 >= LON_1E7_MIN
        && fix.lon_1e7 <= LON_1E7_MAX
        && (fix.heading_deg_x100 <= HEADING_DEG_X100_MAX
            || fix.heading_deg_x100 == HEADING_UNKNOWN);

    let mut wire = [0u8; POSITION_FIX_WIRE_LEN];
    let enc = fix.encode(&mut wire);
    if valid {
        assert!(enc == Ok(POSITION_FIX_WIRE_LEN));
        assert!(POSITION_FIX_WIRE_LEN <= MAX_LORA_PAYLOAD_BYTES);
        let dec = PositionFix::decode(&wire);
        assert!(dec == Ok(fix));
        let mut wire2 = [0u8; POSITION_FIX_WIRE_LEN];
        assert!(fix.encode(&mut wire2) == Ok(POSITION_FIX_WIRE_LEN));
        let w: usize = kani::any();
        kani::assume(w < POSITION_FIX_WIRE_LEN);
        assert!(wire2[w] == wire[w]);
        let mut extra = [0u8; POSITION_FIX_WIRE_LEN + 1];
        let mut i = 0;
        while i < POSITION_FIX_WIRE_LEN {
            extra[i] = wire[i];
            i += 1;
        }
        assert!(PositionFix::decode(&extra) == Err(AppError::TruncatedInput));
    } else {
        assert!(enc == Err(AppError::InvalidRequest));
    }

    kani::cover!(valid && fix.heading_deg_x100 == HEADING_UNKNOWN);
    kani::cover!(valid && fix.lat_1e7 == LAT_1E7_MIN);
    kani::cover!(valid && fix.lon_1e7 == LON_1E7_MAX);
    kani::cover!(!valid);
}

#[kani::proof]
fn proof_telemetry_vitals_and_diag_bijective_roundtrip() {
    let dc: u8 = kani::any();
    let vitals = PublicVitals {
        battery_mv: kani::any(),
        mah_used: kani::any(),
        power_state: PowerState::WarmSleep,
        board: BoardTarget::Rak4631WisBlock,
        uptime_s: kani::any(),
        tx_ms: kani::any(),
        rx_ms: kani::any(),
        best_anchor_cell_id: kani::any(),
        snr_db_x4: kani::any(),
        dc_rem_pct: dc,
    };
    let mut vb = [0u8; PUBLIC_VITALS_WIRE_LEN];
    if dc <= 100 {
        assert!(vitals.encode(&mut vb) == Ok(PUBLIC_VITALS_WIRE_LEN));
        assert!(PublicVitals::decode(&vb) == Ok(vitals));
        let mut v_extra = [0u8; PUBLIC_VITALS_WIRE_LEN + 1];
        let mut i = 0;
        while i < PUBLIC_VITALS_WIRE_LEN {
            v_extra[i] = vb[i];
            i += 1;
        }
        assert!(PublicVitals::decode(&v_extra) == Err(AppError::TruncatedInput));
    } else {
        assert!(vitals.encode(&mut vb) == Err(AppError::InvalidRequest));
    }

    let diag = OwnerDiagnostics {
        acl_epoch: kani::any(),
        legal_tx_violations: kani::any(),
        phy_mismatch_drops: kani::any(),
        queue_drops: kani::any(),
        reboot_count: kani::any(),
        free_slots: kani::any(),
    };
    let mut ob = [0u8; OWNER_DIAG_WIRE_LEN];
    assert!(diag.encode(&mut ob) == Ok(OWNER_DIAG_WIRE_LEN));
    assert!(OwnerDiagnostics::decode(&ob) == Ok(diag));
    let mut o_extra = [0u8; OWNER_DIAG_WIRE_LEN + 1];
    let mut j = 0;
    while j < OWNER_DIAG_WIRE_LEN {
        o_extra[j] = ob[j];
        j += 1;
    }
    assert!(OwnerDiagnostics::decode(&o_extra) == Err(AppError::TruncatedInput));
    kani::cover!(dc == 100);
    kani::cover!(dc == 101);
}

#[kani::proof]
fn proof_telemetry_rpc_req_resp_bijective_roundtrip() {
    let dc: u8 = kani::any();
    kani::assume(dc <= 100);
    let vitals = PublicVitals {
        battery_mv: kani::any(),
        mah_used: kani::any(),
        power_state: PowerState::WarmSleep,
        board: BoardTarget::Rak4631WisBlock,
        uptime_s: kani::any(),
        tx_ms: kani::any(),
        rx_ms: kani::any(),
        best_anchor_cell_id: kani::any(),
        snr_db_x4: kani::any(),
        dc_rem_pct: dc,
    };
    let diag = OwnerDiagnostics {
        acl_epoch: kani::any(),
        legal_tx_violations: kani::any(),
        phy_mismatch_drops: kani::any(),
        queue_drops: kani::any(),
        reboot_count: kani::any(),
        free_slots: kani::any(),
    };
    let with_diag: bool = kani::any();
    let resp = TelemetryResponse {
        request_nonce: kani::any(),
        responder_uid: kani::any(),
        requester_uid: kani::any(),
        vitals,
        owner_diag: if with_diag { Some(diag) } else { None },
    };
    let mut rbuf = [0u8; TELEMETRY_RESP_OWNER_LEN];
    if with_diag {
        assert!(TELEMETRY_RESP_OWNER_LEN <= MAX_LORA_PAYLOAD_BYTES);
        assert!(resp.encode(&mut rbuf) == Ok(TELEMETRY_RESP_OWNER_LEN));
        assert!(TelemetryResponse::decode(&rbuf) == Ok(resp));
    } else {
        assert!(resp.encode(&mut rbuf) == Ok(TELEMETRY_RESP_PUBLIC_LEN));
        assert!(TelemetryResponse::decode(&rbuf[..TELEMETRY_RESP_PUBLIC_LEN]) == Ok(resp));
    }

    let is_owner: bool = kani::any();
    if is_owner {
        let cmd = OwnerControlCmd {
            target_device: DeviceId([0x12; 32]),
            owner_id: OwnerId([0x34; 32]),
            acl_epoch: kani::any(),
            cmd_seq: kani::any(),
            scope_id: kani::any(),
            issued_at_s: kani::any(),
            ttl_s: kani::any(),
            action: ControlAction::StatusPing,
            sig: [0x56; 64],
        };
        let req = TelemetryRequest::owner_detailed(kani::any(), kani::any(), kani::any(), cmd);
        let mut qbuf = [0u8; TELEMETRY_REQ_OWNER_LEN];
        assert!(TELEMETRY_REQ_OWNER_LEN <= MAX_LORA_PAYLOAD_BYTES);
        assert!(req.encode(&mut qbuf) == Ok(TELEMETRY_REQ_OWNER_LEN));
        assert!(TelemetryRequest::decode(&qbuf) == Ok(req));
    } else {
        let req = TelemetryRequest::public(kani::any(), kani::any(), kani::any());
        let mut qbuf = [0u8; TELEMETRY_REQ_PUBLIC_LEN];
        assert!(req.encode(&mut qbuf) == Ok(TELEMETRY_REQ_PUBLIC_LEN));
        assert!(TelemetryRequest::decode(&qbuf) == Ok(req));
    }
    kani::cover!(with_diag && is_owner);
    kani::cover!(!with_diag && !is_owner);
}

#[kani::proof]
fn proof_node_info_card_bijective_wire_roundtrip() {
    let version: u16 = kani::any();
    let has_owner: bool = kani::any();
    let mut long_name = [0u8; MAX_LONG_NAME_LEN];
    let n0: u8 = kani::any();
    let n1: u8 = kani::any();
    let n2: u8 = kani::any();
    let n3: u8 = kani::any();
    let dirty_tail: bool = kani::any();
    long_name[0] = n0;
    long_name[1] = n1;
    long_name[2] = n2;
    long_name[3] = n3;
    if dirty_tail {
        long_name[MAX_LONG_NAME_LEN - 1] = 1;
    }

    let card = NodeInfoCard {
        version,
        short_name: kani::any(),
        long_name,
        long_name_len: 4,
        board: BoardTarget::XiaoNrf52840Sx1262,
        role: NodeRoleKind::BatteryLeaf,
        ed25519_pk: [0x11; 32],
        x25519_pk: [0x22; 32],
        owner_id_digest: if has_owner { Some([0x33; 16]) } else { None },
    };

    const LEN_NO_OWNER: usize = NODE_INFO_MIN_WIRE_LEN + 4;
    const LEN_OWNER: usize = NODE_INFO_MIN_WIRE_LEN + 4 + 16;
    let mut buf = [0u8; LEN_OWNER];
    let res = card.encode(&mut buf);

    if version == 0 || dirty_tail {
        assert!(res == Err(AppError::InvalidRequest));
    } else if has_owner {
        assert!(LEN_OWNER <= MAX_LORA_PAYLOAD_BYTES);
        assert!(res == Ok(LEN_OWNER));
        assert!(NodeInfoCard::decode(&buf) == Ok(card));
    } else {
        assert!(res == Ok(LEN_NO_OWNER));
        assert!(NodeInfoCard::decode(&buf[..LEN_NO_OWNER]) == Ok(card));
        assert!(NodeInfoCard::decode(&buf) == Err(AppError::TruncatedInput));
    }

    kani::cover!(version == 0);
    kani::cover!(version > 0 && dirty_tail);
    kani::cover!(version > 0 && !dirty_tail && has_owner);
    kani::cover!(version > 0 && !dirty_tail && !has_owner);
}

#[kani::proof]
fn proof_keys_announce_binding_and_wrapped_key_bijective_roundtrip() {
    let ann = KeyAnnounceRecord {
        ed25519_pk: [0x11; 32],
        x25519_pk: [0x22; 32],
        key_epoch: kani::any(),
        valid_until_s: kani::any(),
        sig: [0x44; 64],
    };
    let mut abuf = [0u8; KEY_ANNOUNCE_WIRE_LEN];
    assert!(KEY_ANNOUNCE_WIRE_LEN <= MAX_LORA_PAYLOAD_BYTES);
    assert!(ann.encode(&mut abuf) == Ok(KEY_ANNOUNCE_WIRE_LEN));
    assert!(KeyAnnounceRecord::decode(&abuf) == Ok(ann));
    let mut a_extra = [0u8; KEY_ANNOUNCE_WIRE_LEN + 1];
    let mut i = 0;
    while i < KEY_ANNOUNCE_WIRE_LEN {
        a_extra[i] = abuf[i];
        i += 1;
    }
    assert!(KeyAnnounceRecord::decode(&a_extra) == Err(AppError::TruncatedInput));

    let binding = OwnerDeviceBinding {
        owner_id: OwnerId([0x55; 32]),
        device_id: DeviceId([0x66; 32]),
        role: OwnerRole::Operator,
        valid_until_s: kani::any(),
        binding_sig: [0x77; 64],
    };
    let mut bbuf = [0u8; OWNER_BINDING_WIRE_LEN];
    assert!(OWNER_BINDING_WIRE_LEN <= MAX_LORA_PAYLOAD_BYTES);
    assert!(encode_owner_binding(&binding, &mut bbuf) == Ok(OWNER_BINDING_WIRE_LEN));
    assert!(decode_owner_binding(&bbuf) == Ok(binding));

    let wrapped = WrappedScopeKey {
        scope_id: kani::any(),
        key_epoch: kani::any(),
        recipient_tag: kani::any(),
        nonce12: kani::any(),
        ciphertext: [0x88; 32],
        tag: [0x99; 16],
    };
    let mut wbuf = [0u8; WRAPPED_SCOPE_KEY_WIRE_LEN];
    assert!(WRAPPED_SCOPE_KEY_WIRE_LEN <= MAX_LORA_PAYLOAD_BYTES);
    assert!(wrapped.encode(&mut wbuf) == Ok(WRAPPED_SCOPE_KEY_WIRE_LEN));
    assert!(WrappedScopeKey::decode(&wbuf) == Ok(wrapped));

    kani::cover!(ann.key_epoch == 0);
    kani::cover!(wrapped.scope_id > 0 && wrapped.key_epoch > 0);
}

#[kani::proof]
fn proof_board_chat_bijective_canonical() {
    const WLEN: usize = BOARD_PUBLIC_OUTER_LEN + BOARD_INNER_HEADER_LEN + 4;

    let scope_id: u32 = kani::any();
    let origin_uid: u32 = kani::any();
    let msg_seq: u32 = kani::any();
    let ts_ms: u64 = kani::any();
    let text: [u8; 4] = kani::any();

    let Ok(mut msg) = ChatMessage::new(scope_id, origin_uid, msg_seq, ts_ms, &text) else {
        panic!("valid chat");
    };
    let dirty_tail: bool = kani::any();
    msg.body[MAX_CHAT_BODY_LEN - 1] = if dirty_tail { 1 } else { 0 };
    let rec = BoardRecord::Chat(msg);
    let mut wire = [0u8; WLEN];
    let res = seal_board_record(&rec, None, &UnusedCipher, &mut wire);
    if dirty_tail {
        assert!(res == Err(AppError::InvalidRequest));
        kani::cover!(dirty_tail);
        return;
    }
    assert!(res == Ok(WLEN));
    let Ok(BoardRecord::Chat(dec)) = open_board_record(&wire, scope_id, None, &UnusedCipher) else {
        panic!("chat decode");
    };
    assert!(dec.scope_id == scope_id);
    assert!(dec.origin_uid == origin_uid);
    assert!(dec.msg_seq == msg_seq);
    assert!(dec.ts_ms == ts_ms);
    assert!(dec.body_len == 4);
    assert!(dec.body[0] == text[0]);
    assert!(dec.body[1] == text[1]);
    assert!(dec.body[2] == text[2]);
    assert!(dec.body[3] == text[3]);
    let mut tail_or = 0u8;
    let mut i = 4usize;
    while i < MAX_CHAT_BODY_LEN {
        tail_or |= dec.body[i];
        i += 1;
    }
    assert!(tail_or == 0);

    // Reserved inner byte [3] must fail closed.
    let mut bad_inner = wire;
    bad_inner[BOARD_PUBLIC_OUTER_LEN + 3] = 1;
    assert!(
        open_board_record(&bad_inner, scope_id, None, &UnusedCipher)
            == Err(AppError::InvalidMagicOrVersion)
    );
    kani::cover!(!dirty_tail);
}

#[kani::proof]
fn proof_board_inner_header_bijective_canonical() {
    let hdr = BoardInnerHeader {
        kind: kani::any(),
        flags: kani::any(),
        scope_id: kani::any(),
        origin_uid: kani::any(),
        key_or_seq: kani::any(),
        version: kani::any(),
        ts_ms: kani::any(),
        body_len: kani::any(),
    };
    let mut buf = [0u8; BOARD_INNER_HEADER_LEN];
    let enc = hdr.encode(&mut buf);
    let valid_chat = hdr.kind == KIND_CHAT_MSG
        && hdr.flags == 0
        && hdr.version == 1
        && (hdr.body_len as usize) <= MAX_CHAT_BODY_LEN;
    let valid_bulletin = hdr.kind == KIND_BULLETIN_POST
        && (hdr.flags & !0x01) == 0
        && hdr.version != 0
        && ((hdr.flags & 0x01) == 0 || hdr.body_len == 0)
        && (hdr.body_len as usize) <= MAX_BULLETIN_BODY_LEN;

    if valid_chat || valid_bulletin {
        assert!(enc == Ok(BOARD_INNER_HEADER_LEN));
        assert!(buf[3] == 0);
        assert!(BoardInnerHeader::decode(&buf) == Ok(hdr));
        // Reserved byte [3] must fail closed.
        let mut bad = buf;
        bad[3] = 1;
        assert!(BoardInnerHeader::decode(&bad) == Err(AppError::InvalidMagicOrVersion));
    } else {
        assert!(enc.is_err());
    }

    kani::cover!(valid_chat);
    kani::cover!(
        valid_bulletin && (hdr.flags & 0x01) == 0 && hdr.body_len == MAX_BULLETIN_BODY_LEN as u16
    );
    kani::cover!(valid_bulletin && (hdr.flags & 0x01) != 0);
    kani::cover!(!valid_chat && !valid_bulletin);
}

#[kani::proof]
fn proof_board_chunk_framing_bijective_canonical() {
    const PAYLOAD_LEN: usize = 4;
    const CLEN: usize = BOARD_CHUNK_HEADER_LEN + PAYLOAD_LEN;

    let transfer_id: u32 = kani::any();
    let payload: [u8; PAYLOAD_LEN] = kani::any();
    let mut chunk = [0u8; CLEN];
    let Ok((clen, total)) = encode_board_chunk(transfer_id, &payload, 0, &mut chunk) else {
        panic!("encode chunk");
    };
    assert!(total == 1);
    assert!(clen == CLEN);
    assert!(chunk[0] == BOARD_CHUNK_MAGIC);
    assert!(chunk[3] == 0);

    let mut reasm = BoardChunkReassembler::new();
    let mut bad_chunk = chunk;
    bad_chunk[3] = 1;
    assert!(reasm.push_chunk(&bad_chunk) == Err(AppError::InvalidMagicOrVersion));
    assert!(reasm.push_chunk(&chunk) == Ok(Some(PAYLOAD_LEN)));
    let mut out = [0u8; PAYLOAD_LEN];
    assert!(reasm.copy_assembled(&mut out) == Ok(PAYLOAD_LEN));
    assert!(out == payload);
    kani::cover!(transfer_id > 0);
}
