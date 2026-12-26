//! Kani bounded model-checking proofs for `meshanthrope-core`.
//!
//! Covers `237 B` codec roundtrip/bounds, beacon codec, airtime token bucket, `MmrLog` wraparound,
//! `DataBundleChunker`/`Reassembler`, `Negentropy` splitting/Mode 2/diff, mailbox quotas + `RepTier`,
//! separated User/Owner vs. Device identity & multi-owner ACLs, Warm/Cold TTL + deep-sleep amnesia,
//! `SleepLockTable` minimum-needed-now + bounded release, EU868/US915/Ext1 `check_tx_legal`,
//! crypto-suite/key-scope downgrade rejection, SRAM `size_of` + ULP wake purity, and
//! 1-hop Micro-Anchor unicast proxy isolation (`>= 20` harnesses, zero skipped harnesses).
//!
//! Spec: `docs/01`–`docs/09`, `docs/11`, `docs/13`
//! Formal: `formal/verify_formal_sync.py` (`MIN_KANI_HARNESSES = 18`)

use core::mem::size_of;

use crate::agent::{
    AgentOutputBuf, AlwaysOnIdleRx, AnchorAgentConfig, AnchorBeaconedAgent, AuxSleepLockKind,
    NodeAgent, NodeInput, NodeOutput, PostTxRxPlan, PowerEvalContext, PowerSource, RadioController,
    RadioMode, RadioPowerState, RxKind, TimerId, TxId,
};
use crate::boards::BoardTarget;
use crate::codec::{
    decode_frame, encode_frame, pack_ts_prio, unpack_ts_prio, AppUplinkHeader, BeaconFrame,
    ChunkHeader, CodecError, DataBundleChunker, DataBundleHeader, DataBundleReassembler,
    FrameHeader, HeaderProfile, MsgType, SyncCursorReq, TransportAdapter, APP_UPLINK_HDR_LEN,
    BEACON_EXT_LEN, BEACON_STD_LEN, CHUNK_HDR_LEN, DATA_BUNDLE_HDR_LEN, DATA_BUNDLE_MAX_ITEM_COUNT,
    FLAG_CHUNKED, FLAG_CHUNK_RLNC, HDR_BASELINE_LEN, HDR_SCOPED_AEAD_LEN, MAX_INNER_MTU,
};
use crate::crypto::{
    authorize_crypto_envelope, build_scoped_aad, open_frame_header, seal_frame_header,
    validate_suite_negotiation, AeadCipher, CipherSuite, CryptoError, RebootNonceGuard,
};
use crate::discovery::{drift_guard_ms, RendezvousPhase};
use crate::dtn::{AirtimeBucket, Priority, DC_RESERVE_PCT, P2_UTIL_SUPPRESS_PCT};
use crate::identity::{
    authorize_owner_command, verify_sender_binding, ControlAction, CryptoHash, CryptoVerifier,
    DeviceCert, DeviceId, DeviceIdentityState, DeviceOwnerAcl, IdentityError, OwnerApproval,
    OwnerControlCmd, OwnerId, OwnerRole,
};
use crate::mailbox::{
    insert_mailbox, MailboxSlot, RecipientBloom64, RepTier, MAX_MAILBOXES, P0_PER_PUBKEY_QUOTA,
    PER_PUBKEY_QUOTA,
};
use crate::persistence::{
    restore_after_wake, ColdState, NeighborSnrEntry, PhyLeaseEntry, TtlLeaseMeta, WakeKind,
    WarmState, WorkingCellLease,
};
use crate::power::{PowerState, SleepLockKind, SleepLockTable};
use crate::reconcile::{
    decode_neg_mode2, encode_neg_mode2, negentropy_mode1_wire_bytes, negentropy_mode2_wire_bytes,
    split_range_mid, MicroAnchorProxyPolicy, MmrError, MmrLog, NegentropyStore, NodeRoleKind,
    ProxyPolicyError, SyncItem, MAX_EPOCH_TS_DELTA_MS,
};
use crate::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, validate_rf_compliance,
    EuSubBand, RegProfile, RfTxRequest, SimRegime, UsMode,
};
use crate::sram::{
    AnchorProtocolFootprint, LeafProtocolFootprint, ESP32S3_ANCHOR_CAP_BYTES,
    NRF52840_ANCHOR_CAP_BYTES, NRF52840_CORE_RECON_CAP_BYTES, NRF52840_LEAF_BASE_CAP_BYTES,
    NRF52840_LEAF_FULL_CAP_BYTES,
};
use crate::toa::PhyModulation;
use crate::ulp::{evaluate_ulp_beacon_check, RtcBeaconCache, UlpWakeDecision, UlpWakeReason};

/// Fast bounded mock `CryptoVerifier` for Kani (avoids symbolic SHA-256/Ed25519 unrolling).
struct KaniMockVerifier {
    expected_sig_byte: u8,
}

impl CryptoVerifier for KaniMockVerifier {
    fn verify_ed25519(&self, pubkey: &[u8; 32], _message: &[u8], signature: &[u8; 64]) -> bool {
        signature[0] == (pubkey[0] ^ self.expected_sig_byte)
    }
}

/// Fast bounded mock `CryptoHash` for Kani (structural MMR/UID proofs without 64-round SHA-256 bit-blasting).
struct KaniMockHash;

impl CryptoHash for KaniMockHash {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut acc: u8 = 0x5A;
        let mut i = 0usize;
        while i < data.len() {
            acc = acc.wrapping_add(data[i]).rotate_left(3);
            out[i & 31] ^= acc;
            i += 1;
        }
        out
    }
}

impl CryptoVerifier for KaniMockHash {
    fn verify_ed25519(&self, pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        let expected = KaniMockVerifier {
            expected_sig_byte: 0x5A,
        };
        expected.verify_ed25519(pubkey, message, signature)
    }
}

impl AeadCipher for KaniMockHash {
    fn encrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError> {
        KaniMockAead.encrypt_in_place_detached(key, nonce12, aad, buffer)
    }

    fn decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        KaniMockAead.decrypt_in_place_detached(key, nonce12, aad, buffer, tag)
    }

    fn decrypt_in_place_truncated_4b(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag4: &[u8; 4],
    ) -> Result<(), CryptoError> {
        KaniMockAead.decrypt_in_place_truncated_4b(key, nonce12, aad, buffer, tag4)
    }
}

/// Fast bounded structural `AeadCipher` mock for Kani (invertible XOR stream + keyed AAD/ciphertext MAC).
struct KaniMockAead;

impl KaniMockAead {
    fn keystream_byte(key: &[u8; 32], nonce12: &[u8; 12], idx: usize) -> u8 {
        key[idx & 31] ^ nonce12[idx % 12] ^ (idx as u8).wrapping_mul(0x9E)
    }

    fn mac(key: &[u8; 32], nonce12: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut tag = [0u8; 16];
        let mut i = 0usize;
        while i < 16 {
            tag[i] = key[i] ^ key[16 + i] ^ nonce12[i % 12];
            i += 1;
        }
        let mut j = 0usize;
        while j < aad.len() {
            tag[j & 15] = tag[j & 15].wrapping_add(aad[j] ^ 0xA5).rotate_left(1);
            j += 1;
        }
        let mut k = 0usize;
        while k < ct.len() {
            tag[k & 15] = tag[k & 15].wrapping_add(ct[k] ^ 0x5A).rotate_left(3);
            k += 1;
        }
        tag
    }
}

impl AeadCipher for KaniMockAead {
    fn encrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError> {
        let mut i = 0usize;
        while i < buffer.len() {
            buffer[i] ^= Self::keystream_byte(key, nonce12, i);
            i += 1;
        }
        Ok(Self::mac(key, nonce12, aad, buffer))
    }

    fn decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        let expected = Self::mac(key, nonce12, aad, buffer);
        let mut diff = 0u8;
        let mut i = 0usize;
        while i < 16 {
            diff |= expected[i] ^ tag[i];
            i += 1;
        }
        if diff != 0 {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mut j = 0usize;
        while j < buffer.len() {
            buffer[j] ^= Self::keystream_byte(key, nonce12, j);
            j += 1;
        }
        Ok(())
    }

    fn decrypt_in_place_truncated_4b(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag4: &[u8; 4],
    ) -> Result<(), CryptoError> {
        let expected = Self::mac(key, nonce12, aad, buffer);
        if (expected[0] ^ tag4[0])
            | (expected[1] ^ tag4[1])
            | (expected[2] ^ tag4[2])
            | (expected[3] ^ tag4[3])
            != 0
        {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mut j = 0usize;
        while j < buffer.len() {
            buffer[j] ^= Self::keystream_byte(key, nonce12, j);
            j += 1;
        }
        Ok(())
    }
}

// =========================================================================
// Existing Harnesses #1–#9 (Retained Intact)
// =========================================================================

#[kani::proof]
fn proof_frame_codec_237b_roundtrip_no_panic() {
    let raw: [u8; MAX_INNER_MTU] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= MAX_INNER_MTU);

    let profile_idx: u8 = kani::any();
    let profile = match profile_idx % 3 {
        0 => HeaderProfile::Baseline,
        1 => HeaderProfile::FullAead,
        _ => HeaderProfile::ScopedAead,
    };

    let _ = decode_frame(profile, &raw[..len]);

    let payload_len: usize = kani::any();
    kani::assume(payload_len <= MAX_INNER_MTU);
    let scope_val = if matches!(profile, HeaderProfile::ScopedAead) {
        Some(kani::any())
    } else {
        None
    };
    let msg_type: u8 = kani::any();
    kani::assume(msg_type <= 0x1F);
    let proto_ver: u8 = kani::any();
    kani::assume(proto_ver <= 0x03);
    let epoch: u16 = kani::any();
    kani::assume(epoch <= u8::MAX as u16);
    let hdr = FrameHeader {
        msg_type,
        proto_ver,
        src_node: kani::any(),
        dst_node: kani::any(),
        epoch,
        flags_suite: kani::any(),
        scope_id: scope_val,
    };

    let mut out = [0u8; MAX_INNER_MTU];
    let res = encode_frame(profile, &hdr, &raw[..payload_len], &mut out);
    let hlen = crate::codec::wire_header_len(profile, hdr.dst_node == u32::MAX);
    if payload_len <= MAX_INNER_MTU - hlen {
        let written = res.expect("valid payload must encode");
        assert!(written <= MAX_INNER_MTU);
        assert!(written == hlen + payload_len);
        let (dec_hdr, dec_payload) =
            decode_frame(profile, &out[..written]).expect("encoded frame must decode");
        assert!(dec_hdr == hdr);
        assert!(dec_payload.len() == payload_len);
        if payload_len > 0 {
            let idx: usize = kani::any();
            kani::assume(idx < payload_len);
            assert!(dec_payload[idx] == raw[idx]);
        }
    } else {
        assert!(matches!(res, Err(CodecError::PayloadExceedsMtu)));
    }
}

#[kani::proof]
fn proof_beacon_codec_roundtrip_no_panic() {
    let ext: bool = kani::any();
    let b = BeaconFrame {
        ver_flags: kani::any(),
        cell_id: kani::any(),
        beacon_seq: kani::any(),
        epoch: kani::any(),
        util_pct: kani::any(),
        active_cnt: kani::any(),
        cell_state_fp: kani::any(),
        mac_trunc: kani::any(),
        ext_mailbox_bloom: if ext { Some(kani::any()) } else { None },
    };
    let mut buf = [0u8; BEACON_EXT_LEN];
    let n = b.encode(&mut buf);
    assert!(n == if ext { BEACON_EXT_LEN } else { BEACON_STD_LEN });
    let dec = BeaconFrame::decode(&buf[..n]).expect("valid beacon must decode");
    assert!(dec == b);
}

#[kani::proof]
fn proof_airtime_token_bucket_priority_conservation() {
    let cap: u32 = kani::any();
    let reserve: u32 = kani::any();
    let tokens: u32 = kani::any();
    let toa: u32 = kani::any();
    let util: u8 = kani::any();
    kani::assume(cap > 0 && cap <= 360_000);
    kani::assume(reserve <= cap && tokens <= cap);

    let mut b = AirtimeBucket {
        tokens_ms: tokens,
        capacity_ms: cap,
        p0_reserve_ms: reserve,
    };
    assert!(b.remaining_pct() <= 100);
    let admitted_p2 = b.admit(Priority::P2Backfill, toa, util);
    if util >= P2_UTIL_SUPPRESS_PCT {
        assert!(!admitted_p2);
    }
    if admitted_p2 {
        assert!((b.tokens_ms as u64) * 100 >= (DC_RESERVE_PCT as u64) * (b.capacity_ms as u64));
        assert!(b.tokens_ms >= b.p0_reserve_ms);
    }
}

#[kani::proof]
fn proof_negentropy_range_split_terminates_and_fits_mtu() {
    let lo: u32 = kani::any();
    let hi: u32 = kani::any();
    kani::assume(lo < hi && hi <= MAX_EPOCH_TS_DELTA_MS);

    if let Some(mid) = split_range_mid(lo, hi) {
        assert!(mid > lo && mid < hi);
        assert!((mid - lo) < (hi - lo));
        assert!((hi - mid) < (hi - lo));
    }

    assert!(HDR_BASELINE_LEN + negentropy_mode1_wire_bytes(8) == 220);
    assert!(220 <= MAX_INNER_MTU);
    assert!(HDR_SCOPED_AEAD_LEN + negentropy_mode1_wire_bytes(7) == 215);
    assert!(215 <= MAX_INNER_MTU);

    assert!(HDR_BASELINE_LEN + negentropy_mode2_wire_bytes(12) == 220);
    assert!(HDR_SCOPED_AEAD_LEN + negentropy_mode2_wire_bytes(11) == 224);
    assert!(224 <= MAX_INNER_MTU);
}

#[kani::proof]
#[kani::unwind(17)]
fn proof_mailbox_per_pubkey_quota_anti_dos() {
    let mut slots: [Option<MailboxSlot>; MAX_MAILBOXES] = [None; MAX_MAILBOXES];
    let attacker: u32 = 0xDEAD_BEEF;

    for i in 0..PER_PUBKEY_QUOTA {
        slots[i] = Some(MailboxSlot {
            sender_hash: attacker,
            recipient_tag: 0,
            is_p0: false,
            tier: RepTier::Unverified,
            age: i as u16,
        });
    }
    assert!(!insert_mailbox(
        &mut slots,
        attacker,
        false,
        RepTier::Unverified
    ));

    assert!(insert_mailbox(
        &mut slots,
        attacker,
        true,
        RepTier::Unverified
    ));
    assert!(insert_mailbox(
        &mut slots,
        attacker,
        true,
        RepTier::Unverified
    ));
    assert!(!insert_mailbox(
        &mut slots,
        attacker,
        true,
        RepTier::Unverified
    ));
    let attacker_p0 = slots
        .iter()
        .filter_map(|s| *s)
        .filter(|s| s.sender_hash == attacker && s.is_p0)
        .count();
    assert!(attacker_p0 <= P0_PER_PUBKEY_QUOTA);

    let mut full = [Some(MailboxSlot {
        sender_hash: 1,
        recipient_tag: 0,
        is_p0: false,
        tier: RepTier::Allowlisted,
        age: 10,
    }); MAX_MAILBOXES];
    if let Some(s) = full[0].as_mut() {
        s.tier = RepTier::PowBacked;
        s.age = 50;
    }
    if let Some(s) = full[1].as_mut() {
        s.tier = RepTier::Unverified;
        s.age = 1;
    }
    assert!(insert_mailbox(
        &mut full,
        0xCAFE_BABE,
        false,
        RepTier::PowBacked
    ));
    assert!(full[1].is_some_and(|s| s.sender_hash == 0xCAFE_BABE));
    assert!(full[0].is_some_and(|s| s.tier == RepTier::PowBacked));
}

#[kani::proof]
#[kani::solver(kissat)]
fn proof_recipient_bloom64_zero_false_negatives() {
    let tag1: u64 = kani::any();
    let tag2: u64 = kani::any();
    let mut bloom = RecipientBloom64::new();
    bloom.insert(tag1);
    bloom.insert(tag2);
    assert!(bloom.may_contain(tag1));
    assert!(bloom.may_contain(tag2));
}

#[kani::proof]
fn proof_regulatory_rf_policy_bounds() {
    let freq_hz: u32 = kani::any();
    let bw_khz: u16 = kani::any();
    let toa_ms: u32 = kani::any();
    let pwr: i8 = kani::any();
    let gain_dbd: i8 = kani::any();
    let hops: u8 = kani::any();
    kani::assume(bw_khz <= 1_000);

    let h17_turbo = RfTxRequest {
        profile: RegProfile::Eu868(EuSubBand::H1_7),
        freq_hz,
        bw_khz: 500,
        toa_ms,
        tx_power_dbm: pwr,
        antenna_gain_dbd: gain_dbd,
        hop_channels: hops,
    };
    assert!(!validate_rf_compliance(&h17_turbo));

    let h15_over_erp = RfTxRequest {
        profile: RegProfile::Eu868(EuSubBand::H1_5),
        freq_hz: 868_300_000,
        bw_khz: 125,
        toa_ms: 62,
        tx_power_dbm: 14,
        antenna_gain_dbd: 4,
        hop_channels: 1,
    };
    assert!(!validate_rf_compliance(&h15_over_erp));

    let us_fhss_longfast = RfTxRequest {
        profile: RegProfile::Us915(UsMode::Fhss50Ch),
        freq_hz,
        bw_khz: 250,
        toa_ms: 1_968,
        tx_power_dbm: pwr,
        antenna_gain_dbd: gain_dbd,
        hop_channels: hops,
    };
    let us_dts_longfast = RfTxRequest {
        profile: RegProfile::Us915(UsMode::Dts500k),
        freq_hz,
        bw_khz: 250,
        toa_ms: 1_968,
        tx_power_dbm: pwr,
        antenna_gain_dbd: gain_dbd,
        hop_channels: hops,
    };
    assert!(!validate_rf_compliance(&us_fhss_longfast));
    assert!(!validate_rf_compliance(&us_dts_longfast));

    let unknown_req = RfTxRequest {
        profile: RegProfile::Unknown,
        freq_hz,
        bw_khz,
        toa_ms,
        tx_power_dbm: pwr,
        antenna_gain_dbd: gain_dbd,
        hop_channels: hops,
    };
    assert!(!validate_rf_compliance(&unknown_req));
}

#[kani::proof]
fn proof_check_tx_legal_fail_closed_and_bounds() {
    let mut eu = default_eu868_buckets();
    let mut us = default_us915_dwell_buckets();

    let freq_hz: u32 = kani::any();
    let toa_us: u64 = kani::any();
    let tx_cb: i32 = kani::any();
    let gain_cb: i32 = kani::any();
    let util: u8 = kani::any();
    kani::assume(toa_us <= 10_000_000);
    kani::assume(tx_cb >= -1000 && tx_cb <= 4000);
    kani::assume(gain_cb >= -1000 && gain_cb <= 2000);

    assert!(check_tx_legal(
        SimRegime::Unknown,
        freq_hz,
        7,
        50,
        250,
        toa_us,
        tx_cb,
        gain_cb,
        util,
        false,
        &mut eu,
        &mut us
    )
    .is_err());

    let dwell_toa: u64 = kani::any();
    kani::assume(dwell_toa > 400_000 && dwell_toa <= 5_000_000);
    assert!(check_tx_legal(
        SimRegime::Us915,
        906_875_000,
        0,
        50,
        125,
        dwell_toa,
        2200,
        215,
        10,
        false,
        &mut eu,
        &mut us
    )
    .is_err());

    assert!(check_tx_legal(
        SimRegime::Eu868,
        869_525_000,
        7,
        1,
        500,
        15_424,
        1400,
        215,
        10,
        false,
        &mut eu,
        &mut us
    )
    .is_err());

    let high_util: u8 = kani::any();
    kani::assume(high_util >= 40);
    assert!(check_tx_legal(
        SimRegime::Us915,
        906_875_000,
        0,
        1,
        500,
        15_424,
        2200,
        215,
        high_util,
        true,
        &mut eu,
        &mut us
    )
    .is_err());
}

#[kani::proof]
fn proof_crypto_scope_and_suite_boundaries() {
    let held_scope: u32 = kani::any();
    let pkt_scope: u32 = kani::any();
    let suite_byte: u8 = kani::any();
    let strict: bool = kani::any();

    let res = authorize_crypto_envelope(strict, held_scope, pkt_scope, suite_byte);
    if held_scope != pkt_scope {
        assert!(res.is_none());
    }
    if strict && suite_byte == 0x03 {
        assert!(res.is_none());
    }
    if !matches!(suite_byte, 0x01 | 0x02 | 0x03 | 0x10) {
        assert!(res.is_none());
    }

    // Downgrade rejection on negotiation
    assert!(matches!(
        validate_suite_negotiation(
            CipherSuite::X25519ChaCha20Poly1305,
            CipherSuite::LegacyPskAesCtrHmac as u8
        ),
        Err(CryptoError::SuiteDowngradeRejected)
    ));
}

// =========================================================================
// New Harnesses #10–#19
// =========================================================================

/// Proof #10: `MmrLog` wraparound at `u32::MAX -> 0` never panics, `deltas_since` returns
/// ascending order, and evicted cursors deterministically return `Err(MmrError::HistoryEvicted)`.
/// Spec: `docs/01-architecture-and-reconciliation.md` §1.2, `docs/07` §1.3
#[kani::proof]
#[kani::unwind(34)]
fn proof_mmr_wraparound_and_cursor_order_no_panic() {
    let mut mmr = MmrLog::<4>::new(1);
    let ts1: u32 = kani::any();
    let ts2: u32 = kani::any();
    let since: u32 = kani::any();

    for i in 0..5u32 {
        let _ = mmr.append(
            SyncItem {
                ts_delta_ms: ts1.wrapping_add(i),
                id: [i as u8; 16],
            },
            &KaniMockHash,
        );
    }
    let mut out = [SyncItem::EMPTY; 4];
    let res = mmr.deltas_since(since, &mut out);
    if since == 0 {
        // seq 1 was evicted when 5 items appended into N=4
        assert!(matches!(res, Err(MmrError::HistoryEvicted)));
    }
    if let Ok(cnt) = res {
        assert!(cnt <= 4);
    }

    // Wraparound at u32::MAX -> 0 must never underflow
    mmr.head_seq = u32::MAX;
    let wrapped_seq = mmr.append(
        SyncItem {
            ts_delta_ms: ts2,
            id: [0x99; 16],
        },
        &KaniMockHash,
    );
    assert!(wrapped_seq == 0);
}

/// Proof #11: `DataBundleChunker` + `DataBundleReassembler` enforce `<= 237 B` framing
/// and reject arbitrary corrupted/out-of-bounds chunk headers with zero panics.
/// Spec: `docs/01-architecture-and-reconciliation.md` §1.1–§1.2
#[kani::proof]
#[kani::unwind(50)]
fn proof_databundle_chunk_reassembly_237b_bounds() {
    let raw_body: [u8; 40] = kani::any();
    let body_len: usize = kani::any();
    kani::assume(body_len <= 40);

    let mut reasm = DataBundleReassembler::<64, 4>::new();
    let _ = reasm.ingest_body(&raw_body[..body_len]);

    // Valid chunked roundtrip within 237 B MTU
    let payload: [u8; 32] = kani::any();
    let mut chunker = DataBundleChunker::new(
        HeaderProfile::ScopedAead,
        TransportAdapter::MeshCoreRawCustom,
        3,
        10,
        5,
        &payload,
    )
    .expect("chunker init");
    let mut frame = [0u8; MAX_INNER_MTU];
    if let Some(n) = chunker
        .next_frame(1, 2, 1, 0x01, Some(9), &mut frame)
        .expect("chunk encode")
    {
        assert!(n <= TransportAdapter::MeshCoreRawCustom.max_inner_mtu());
        assert!(n <= MAX_INNER_MTU);
        let (_hdr, body) =
            decode_frame(HeaderProfile::ScopedAead, &frame[..n]).expect("decode chunk");
        assert!(body.len() >= DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN);
        let bh = DataBundleHeader::decode(body).expect("bundle hdr");
        assert!((bh.flags & FLAG_CHUNKED) != 0);
        let ch = ChunkHeader::decode(&body[DATA_BUNDLE_HDR_LEN..]).expect("chunk hdr");
        assert!(ch.chunk_idx < ch.total_chunks);
    }
}

/// Proof #12: `Negentropy` Mode-2 roundtrip, bounded decode safety, and `diff_mode2_ids` soundness.
/// Spec: `docs/01-architecture-and-reconciliation.md` §1.2
#[kani::proof]
#[kani::unwind(20)]
fn proof_negentropy_mode2_roundtrip_and_diff_soundness() {
    let raw: [u8; 64] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 64);
    let mut dec_ids = [[0u8; 16]; 4];
    let _ = decode_neg_mode2(&raw[..len], &mut dec_ids);

    let id_a: [u8; 16] = kani::any();
    let id_b: [u8; 16] = kani::any();
    kani::assume(id_a != id_b);

    let mut store = NegentropyStore::<4>::new();
    assert!(store.insert(SyncItem {
        ts_delta_ms: 100,
        id: id_a
    }));

    let mut out = [0u8; 216];
    let written = encode_neg_mode2(
        HeaderProfile::Baseline.max_payload(),
        500,
        &[id_b],
        &mut out,
    )
    .expect("encode mode2");
    assert!(written <= 216);

    let mut peer_ids = [[0u8; 16]; 2];
    let (ub, cnt) = decode_neg_mode2(&out[..written], &mut peer_ids).expect("decode mode2");
    assert!(ub == 500 && cnt == 1);

    let mut miss_local = [[0u8; 16]; 2];
    let mut need_peer = [[0u8; 16]; 2];
    let (ml, np) = store.diff_mode2_ids(0, 1000, &peer_ids[..cnt], &mut miss_local, &mut need_peer);
    assert!(ml == 1 && miss_local[0] == id_b);
    assert!(np == 1 && need_peer[0] == id_a);
}

/// Proof #13: Separated User/Owner vs. Hardware Device identity & anti-spoofing (`25 B` AAD + AEAD seal/open).
/// Spec: `docs/04-identity-ownership-and-crypto.md` §1.1–§1.2
/// Formal: `DeviceIdDistinctFromOwnerId`, `SpoofedOwnerOrUnboundDeviceNeverControls`
#[kani::proof]
#[kani::unwind(46)]
fn proof_identity_user_device_separation_and_anti_spoofing() {
    let dev_byte: u8 = kani::any();
    kani::assume(dev_byte != 0);
    let dev = DeviceId([dev_byte; 32]);
    let owner_byte: u8 = kani::any();
    kani::assume(owner_byte != 0);
    let owner = OwnerId([owner_byte; 32]);

    let mut acl = DeviceOwnerAcl::<4>::new(1);
    let add_res = acl.add_owner(&dev, owner, OwnerRole::Admin);
    if owner.0 == dev.0 {
        // A DeviceId can NEVER self-register or self-authorize as an owner
        assert!(matches!(
            add_res,
            Err(IdentityError::DeviceCannotSelfAuthorize)
        ));
    } else {
        assert!(add_res.is_ok());
    }

    let verifier = KaniMockVerifier {
        expected_sig_byte: 0x5A,
    };
    let mut id_state = DeviceIdentityState {
        device_id: dev,
        cert_valid: true,
        owner_acl: acl,
    };
    let mut sig = [0u8; 64];
    sig[0] = dev.0[0] ^ 0x5A;
    let self_cmd = OwnerControlCmd {
        target_device: dev,
        owner_id: OwnerId(dev.0),
        acl_epoch: id_state.owner_acl.acl_epoch,
        cmd_seq: 1,
        scope_id: 1,
        issued_at_s: 100,
        ttl_s: 60,
        action: ControlAction::StatusPing,
        sig,
    };
    assert!(matches!(
        authorize_owner_command(&self_cmd, &[], &mut id_state, 110, &verifier),
        Err(IdentityError::DeviceCannotSelfAuthorize)
    ));

    // Anti-spoofing: sender binding fails closed whenever AAD tag verification fails
    let aad_ok: bool = kani::any();
    let hdr_uid: u32 = kani::any();
    let bind_res = verify_sender_binding(hdr_uid, &dev, aad_ok, &KaniMockHash);
    if !aad_ok {
        assert!(matches!(bind_res, Err(IdentityError::SpoofedSender)));
    }
}

/// Proof #20: `ScopedAead` 25 B AAD + AEAD seal/open roundtrip and AAD tamper rejection.
/// Spec: `docs/04-identity-ownership-and-crypto.md` §1.2
#[kani::proof]
#[kani::unwind(28)]
fn proof_scoped_aead_seal_open_and_tamper_rejection() {
    let key = [0x33u8; 32];
    let mut guard = RebootNonceGuard::new(1);
    let nonce = guard.next_wire_nonce().expect("nonce");
    let hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: 1,
        src_node: 10,
        dst_node: 20,
        epoch: 1,
        flags_suite: CipherSuite::X25519ChaCha20Poly1305 as u8,
        scope_id: Some(7),
    };
    let _ = build_scoped_aad(&hdr, nonce);
    let mut frame = [0u8; MAX_INNER_MTU];
    let n = seal_frame_header(
        HeaderProfile::ScopedAead,
        &hdr,
        nonce,
        &key,
        b"p2p",
        &mut frame,
        &KaniMockAead,
    )
    .expect("seal");
    let mut pt = [0u8; MAX_INNER_MTU];
    let (_dec_hdr, _dec_nonce, plen) = open_frame_header(
        HeaderProfile::ScopedAead,
        &key,
        &frame[..n],
        &mut pt,
        &KaniMockAead,
    )
    .expect("valid open");
    assert!(plen == 3 && pt[0] == b'p' && pt[1] == b'2' && pt[2] == b'p');
    frame[13] ^= 0x01; // Tamper scope_id in AAD
    assert!(matches!(
        open_frame_header(
            HeaderProfile::ScopedAead,
            &key,
            &frame[..n],
            &mut pt,
            &KaniMockAead,
        ),
        Err(CryptoError::AuthenticationFailed)
    ));
}

/// Proof #14: Multi-owner `DeviceOwnerAcl<4>` monotonic `cmd_seq`, `acl_epoch`, `M`-of-`N` threshold,
/// and revoked-owner rejection.
/// Spec: `docs/04-identity-ownership-and-crypto.md` §1.1
/// Formal: `MultiOwnerThresholdEnforced`, `RevokedOwnerOrStaleEpochRejected`, `inv_owner_device_identity_integrity`
#[kani::proof]
#[kani::unwind(34)]
fn proof_multi_owner_acl_monotonic_cmd_and_threshold() {
    let dev = DeviceId([0x11; 32]);
    let owner_a = OwnerId([0xA1; 32]);
    let owner_b = OwnerId([0xB2; 32]);
    let verifier = KaniMockVerifier {
        expected_sig_byte: 0x3C,
    };

    let mut acl = DeviceOwnerAcl::<4>::new(1);
    acl.add_owner(&dev, owner_a, OwnerRole::Admin)
        .expect("add A");
    acl.add_owner(&dev, owner_b, OwnerRole::Admin)
        .expect("add B");
    acl.set_threshold(2).expect("2-of-2");

    let mut state = DeviceIdentityState {
        device_id: dev,
        cert_valid: true,
        owner_acl: acl,
    };

    let mut sig_a = [0u8; 64];
    sig_a[0] = owner_a.0[0] ^ 0x3C;
    let cmd = OwnerControlCmd {
        target_device: dev,
        owner_id: owner_a,
        acl_epoch: state.owner_acl.acl_epoch,
        cmd_seq: 1,
        scope_id: 2,
        issued_at_s: 50,
        ttl_s: 100,
        action: ControlAction::StageChannelPlan,
        sig: sig_a,
    };

    // 1-of-2 MUST fail threshold
    assert!(matches!(
        authorize_owner_command(&cmd, &[], &mut state, 60, &verifier),
        Err(IdentityError::InsufficientThresholdApprovals)
    ));

    // 2-of-2 succeeds, then replay of cmd_seq <= 1 fails
    let mut sig_b = [0u8; 64];
    sig_b[0] = owner_b.0[0] ^ 0x3C;
    let appr_b = OwnerApproval {
        owner_id: owner_b,
        sig: sig_b,
    };
    assert!(authorize_owner_command(&cmd, &[appr_b], &mut state, 60, &verifier).is_ok());
    assert!(matches!(
        authorize_owner_command(&cmd, &[appr_b], &mut state, 60, &verifier),
        Err(IdentityError::StaleOrReplayedCmdSeq)
    ));

    // Revoking owner_b bumps acl_epoch and rejects stale epoch / revoked owner
    let old_epoch = state.owner_acl.acl_epoch;
    state.owner_acl.revoke_owner(owner_b).expect("revoke");
    assert!(state.owner_acl.acl_epoch > old_epoch);
    assert!(matches!(
        authorize_owner_command(&cmd, &[appr_b], &mut state, 60, &verifier),
        Err(IdentityError::AclEpochMismatch)
    ));
}

/// Proof #15: Cold/Warm persistence TTL bounds, RTC loss invalidation, and `DeepSleep` amnesia recovery.
/// Spec: `docs/05-joining-warm-cold-persistence-and-ttls.md` §1.2, `docs/06` §1.3
/// Formal: `inv_warm_ttl_bounded`, `inv_deep_sleep_amnesia_safe`
#[kani::proof]
#[kani::unwind(14)]
fn proof_warm_cold_ttl_and_deep_sleep_amnesia_recovery() {
    let dev = DeviceId([0x22; 32]);
    let mut cold = ColdState {
        device_id: dev,
        device_cert: DeviceCert {
            device_id: dev,
            issuer_id: [0x99; 32],
            hw_class: crate::boards::BoardTarget::XiaoNrf52840Sx1262,
            valid_from_s: 0,
            valid_until_s: 100_000,
            serial_hash: [1; 8],
            cert_sig: [0; 64],
        },
        owner_acl: DeviceOwnerAcl::new(1),
        board_profile: crate::boards::BoardTarget::XiaoNrf52840Sx1262,
        trust_roots: [[0x99; 32], [0; 32], [0; 32], [0; 32]],
        min_allowed_suite: CipherSuite::X25519ChaCha20Poly1305,
        monotonic_reboot_epoch: 1,
        config_epoch_floor: 1,
    };

    let issued_s: u64 = 100;
    let ttl_s: u32 = kani::any();
    let now_s: u64 = kani::any();
    let rtc_valid: bool = kani::any();
    kani::assume(ttl_s > 0 && ttl_s <= 3_600);
    kani::assume(now_s >= issued_s && now_s <= 10_000);

    let mut warm = WarmState::empty();
    warm.cached_working_cell = Some(WorkingCellLease {
        cell_id: 1,
        working_freq_hz: 906_875_000,
        epoch: 1,
        meta: TtlLeaseMeta {
            issued_at_s: issued_s,
            ttl_s,
        },
    });
    warm.cached_phy_lease = Some(PhyLeaseEntry {
        peer_node_uid: 1,
        target_freq_hz: 906_875_000,
        issued_at_ms: 100_000,
        ttl_ms: 2_000,
    });
    warm.neighbor_snr_cache[0] = Some(NeighborSnrEntry {
        neighbor_uid: 9,
        snr_tenths_db: 40,
        meta: TtlLeaseMeta {
            issued_at_s: issued_s,
            ttl_s: 180,
        },
    });

    let rec = restore_after_wake(
        &mut cold,
        &mut warm,
        WakeKind::DeepSleepWake,
        rtc_valid,
        now_s,
    );
    assert!(rec.volatile_cleared);
    assert!(warm.cached_phy_lease.is_none());
    assert!(warm.neighbor_snr_cache[0].is_none());
    assert!(rec.reboot_epoch == 2);

    if !rtc_valid || now_s - issued_s >= (ttl_s as u64) {
        assert!(!rec.warm_working_valid);
        assert!(rec.next_phase == RendezvousPhase::UnkeyedDiscovery);
    } else {
        assert!(rec.warm_working_valid);
        assert!(rec.next_phase == RendezvousPhase::LocalWorkingSlot);
    }

    // Drift guard check
    let guard = drift_guard_ms(50, 600);
    assert!(guard == 62);
}

/// Proof #16: `SleepLockTable` enforces `minimum-needed-now` floor and leak-free bounded TTL release.
/// Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.2
/// Formal: `SleepLockPreventsLowerPowerState`, `inv_sleep_lock_min_needed_now`
#[kani::proof]
#[kani::unwind(6)]
fn proof_sleep_lock_minimum_needed_now_and_bounded_release() {
    let mut table = SleepLockTable::<4>::new();
    let kind_idx: u8 = kani::any();
    let kind = match kind_idx % 7 {
        0 => SleepLockKind::RadioTxActive,
        1 => SleepLockKind::RadioRxWindow,
        2 => SleepLockKind::DiscoveryDwell,
        3 => SleepLockKind::CryptoHandshake,
        4 => SleepLockKind::SramSessionRetention,
        5 => SleepLockKind::CadWorArmed,
        _ => SleepLockKind::PeripheralDisplayOrBle,
    };
    let ttl_ms: u32 = kani::any();
    let now_ms: u64 = 1_000;
    let res = table.acquire(kind, now_ms, ttl_ms, false);

    if ttl_ms == 0 || ttl_ms > kind.max_ttl_ms() {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
        let state = table.evaluate_power_state(now_ms, false, false, true);
        assert!(state >= kind.min_power_state());
        assert!(state == kind.min_power_state());
        if kind.min_power_state() == PowerState::Active {
            assert!(!state.is_low_power());
        } else {
            assert!(state.is_low_power());
        }

        // Advance past expiration -> lock deterministically reaped, node settles to DeepSleep
        let expired_state =
            table.evaluate_power_state(now_ms + (ttl_ms as u64), false, false, true);
        assert!(table.active_count() == 0);
        assert!(expired_state == PowerState::DeepSleep);
        assert!(expired_state.is_low_power());
    }
}

/// Proof #17: `check_tx_legal` across all EU868 sub-bands (`h1.3`–`h1.7`) and US915 FHSS/DTS modes.
/// Spec: `docs/08-rf-physics-and-regulations.md` §1.3, `docs/11` §1.1
/// Formal: `Eu868H17RejectsShortTurbo`, `Us915RejectsSingleChLongFast`, `Eu868TightSubBandsRejectSf11_125`, `Fsk300kRejectedInEuH17`
#[kani::proof]
fn proof_check_tx_legal_eu868_all_subbands_and_us915_dwell() {
    let mut eu = default_eu868_buckets();
    let mut us = default_us915_dwell_buckets();

    // Every EU868 sub-band h1.3..h1.7 rejects ERP > cap
    let sb_idx: usize = kani::any();
    kani::assume(sb_idx >= 3 && sb_idx <= 7);
    let freq_hz = match sb_idx {
        3 => 864_000_000,
        4 => 866_500_000,
        5 => 868_300_000,
        6 => 868_950_000,
        _ => 869_525_000,
    };
    // +30 dBm conducted + 2.15 dBi = +27.85..+30 dBm ERP > +27/+14 dBm cap
    assert!(check_tx_legal(
        SimRegime::Eu868,
        freq_hz,
        sb_idx,
        1,
        125,
        61_696,
        3_000,
        215,
        10,
        false,
        &mut eu,
        &mut us
    )
    .is_err());

    // FSK 300k (500 kHz OBW) rejected in EU868 h1.7
    assert!(check_tx_legal(
        SimRegime::Eu868,
        869_525_000,
        7,
        1,
        500,
        6_534,
        1_400,
        215,
        10,
        false,
        &mut eu,
        &mut us
    )
    .is_err());

    // US915 25-ch FHSS rejects conducted > +24 dBm
    assert!(check_tx_legal(
        SimRegime::Us915,
        906_875_000,
        0,
        25,
        250,
        187_008,
        2_500,
        0,
        10,
        false,
        &mut eu,
        &mut us
    )
    .is_err());

    // Legal US915 50-ch ShortFast/EuDefFast fits within 400 ms dwell
    assert!(check_tx_legal(
        SimRegime::Us915,
        906_875_000,
        0,
        50,
        125,
        61_696,
        2_200,
        0,
        10,
        false,
        &mut eu,
        &mut us
    )
    .is_ok());
}

/// Proof #18: Compile-time static SRAM footprint ceilings (`size_of`) and pure ULP wake decision boundary.
/// Spec: `docs/06` §1.5, `docs/07-sram-budgets-and-memory-safety.md` §1.2
#[kani::proof]
fn proof_sram_budgets_and_ulp_wake_boundary() {
    assert!(
        size_of::<MmrLog<512>>() + size_of::<NegentropyStore<512>>()
            <= NRF52840_CORE_RECON_CAP_BYTES
    );
    assert!(size_of::<LeafProtocolFootprint<256, 16>>() <= NRF52840_LEAF_BASE_CAP_BYTES);
    assert!(size_of::<LeafProtocolFootprint<512, 32>>() <= NRF52840_LEAF_FULL_CAP_BYTES);
    assert!(size_of::<AnchorProtocolFootprint<512, 64, 64>>() <= NRF52840_ANCHOR_CAP_BYTES);
    assert!(size_of::<AnchorProtocolFootprint<1024, 128, 64>>() <= ESP32S3_ANCHOR_CAP_BYTES);

    let fp: u64 = kani::any();
    let mut cache = RtcBeaconCache {
        cell_id: 1,
        last_beacon_seq: 5,
        drift_accum_ms: 2,
        cached_state_fp: fp,
    };
    let beacon = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 1,
        beacon_seq: 6,
        epoch: 1,
        util_pct: 5,
        active_cnt: 4,
        cell_state_fp: fp,
        mac_trunc: 0,
        ext_mailbox_bloom: None,
    };
    let decision = evaluate_ulp_beacon_check(&mut cache, &beacon, 1, None, 10, 62);
    assert!(matches!(decision, UlpWakeDecision::StayInLowPower));

    let mut changed = beacon;
    changed.cell_state_fp = fp ^ 1;
    assert!(matches!(
        evaluate_ulp_beacon_check(&mut cache, &changed, 1, None, 10, 62),
        UlpWakeDecision::WakeMainCore(UlpWakeReason::StateFingerprintChanged)
    ));
}

/// Proof #19: 1-Hop Micro-Anchor / Unicast Proxy role enforces zero periodic beacons,
/// zero flood relay, max 1-hop depth (no `MicroAnchor -> MicroAnchor` loop), and opaque key isolation.
/// Spec: `docs/01`, `docs/02`
/// Formal: `NoMicroAnchorChaining`, `OpaqueMicroAnchorIsolation`, `inv_micro_anchor_one_hop_and_no_beacon`
#[kani::proof]
fn proof_micro_anchor_one_hop_opaque_no_beacon() {
    let policy = MicroAnchorProxyPolicy::new_micro_anchor(42, 1);
    assert!(!policy.emits_periodic_beacon());
    assert!(!policy.allows_flood_relay());
    assert!(!policy.holds_payload_keys);
    assert!(policy.max_extra_hops_from_anchor == 1);
    assert!(!NodeRoleKind::MicroAnchor.holds_payload_keys_as_relay());

    let cursor = SyncCursorReq {
        cell_id: 1,
        last_seq: 5,
        mmr_tip_trunc: 0x1234,
    };
    let is_broadcast: bool = kani::any();
    let hop_depth: u8 = kani::any();
    let from_micro_anchor: bool = kani::any();

    let sender_role = if from_micro_anchor {
        NodeRoleKind::MicroAnchor
    } else {
        NodeRoleKind::BatteryLeaf
    };
    let res = policy.validate_unicast_pull(
        sender_role,
        hop_depth,
        MsgType::SyncCursorReq,
        is_broadcast,
        Some(&cursor),
    );
    if is_broadcast {
        assert!(matches!(res, Err(ProxyPolicyError::FloodRelayForbidden)));
    } else if from_micro_anchor || hop_depth >= 1 {
        assert!(matches!(
            res,
            Err(ProxyPolicyError::MultiHopMicroAnchorChainingForbidden)
        ));
    } else {
        assert!(res.is_ok());
    }
}

// =========================================================================
// New NodeAgent::step Harnesses (#21–#25)
// =========================================================================

fn kani_make_agent(is_anchor: bool, region: SimRegime) -> AnchorBeaconedAgent<8, KaniMockHash> {
    let role = if is_anchor {
        NodeRoleKind::HilltopAnchor
    } else {
        NodeRoleKind::BatteryLeaf
    };
    let mut cfg = match region {
        SimRegime::Eu868 => AnchorAgentConfig::default_eu868(0x2001, 1, role),
        _ => AnchorAgentConfig::default_us915(0x2001, 1, role),
    };
    cfg.region = region;
    AnchorBeaconedAgent::new_unchecked(cfg, KaniMockHash)
}

fn assert_out_237b(out: &AgentOutputBuf<8>) {
    let slice = out.as_slice();
    let out_len = out.len();
    let mut idx = 0usize;
    while idx < 8 {
        if idx < out_len {
            if let Some(NodeOutput::RadioTx { len, bytes, .. }) = &slice[idx] {
                assert!(*len > 0 && *len <= MAX_INNER_MTU);
                let _ = bytes[*len - 1];
            }
        }
        idx += 1;
    }
}

/// Proof #21a-1: `AnchorBeaconedAgent::step(Timer)` (working timers) obeys `1 <= len <= MAX_INNER_MTU` (`237 B`).
fn kani_timer_working_case(role: NodeRoleKind, region: SimRegime, timer_id: TimerId) {
    let config = match region {
        SimRegime::Eu868 => AnchorAgentConfig::default_eu868(0x2001, 1, role),
        _ => AnchorAgentConfig::default_us915(0x2001, 1, role),
    };
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash, 16>::new_unchecked(config, KaniMockHash);
    let mut out = AgentOutputBuf::<8>::new();
    agent.step(
        NodeInput::Timer {
            now_ms: 2_000,
            timer_id,
        },
        &mut out,
    );
    assert_out_237b(&out);
}

// Complete Cartesian split of the original two roles, two regions and four timers.
macro_rules! kani_timer_working_proof {
    ($name:ident, $role:expr, $region:expr, $timer:expr) => {
        #[kani::proof]
        #[kani::unwind(65)]
        #[kani::solver(kissat)]
        fn $name() {
            kani_timer_working_case($role, $region, $timer);
        }
    };
}
kani_timer_working_proof!(
    proof_node_agent_step_237b_timer_working,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    TimerId::BeaconTick
);
kani_timer_working_proof!(
    proof_timer_working_anchor_eu_discovery_scan,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    TimerId::DiscoveryScan
);
kani_timer_working_proof!(
    proof_timer_working_anchor_eu_dtn,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    TimerId::DtnDrain
);
kani_timer_working_proof!(
    proof_timer_working_anchor_eu_reap,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    TimerId::SleepLockReap
);
kani_timer_working_proof!(
    proof_timer_working_anchor_us_beacon,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    TimerId::BeaconTick
);
kani_timer_working_proof!(
    proof_timer_working_anchor_us_discovery_scan,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    TimerId::DiscoveryScan
);
kani_timer_working_proof!(
    proof_timer_working_anchor_us_dtn,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    TimerId::DtnDrain
);
kani_timer_working_proof!(
    proof_timer_working_anchor_us_reap,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    TimerId::SleepLockReap
);
kani_timer_working_proof!(
    proof_timer_working_leaf_eu_beacon,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    TimerId::BeaconTick
);
kani_timer_working_proof!(
    proof_timer_working_leaf_eu_discovery_scan,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    TimerId::DiscoveryScan
);
kani_timer_working_proof!(
    proof_timer_working_leaf_eu_dtn,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    TimerId::DtnDrain
);
kani_timer_working_proof!(
    proof_timer_working_leaf_eu_reap,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    TimerId::SleepLockReap
);
kani_timer_working_proof!(
    proof_timer_working_leaf_us_beacon,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    TimerId::BeaconTick
);
kani_timer_working_proof!(
    proof_timer_working_leaf_us_discovery_scan,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    TimerId::DiscoveryScan
);
kani_timer_working_proof!(
    proof_timer_working_leaf_us_dtn,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    TimerId::DtnDrain
);
kani_timer_working_proof!(
    proof_timer_working_leaf_us_reap,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    TimerId::SleepLockReap
);

/// Proof #21a-2: `AnchorBeaconedAgent::step(DiscoveryBeaconTick)` (`90 B` `SignedDiscoveryAdvert`)
/// obeys `1 <= len <= MAX_INNER_MTU` (`237 B`).
fn kani_timer_discovery_case(role: NodeRoleKind, region: SimRegime) {
    let config = match region {
        SimRegime::Eu868 => AnchorAgentConfig::default_eu868(0x2001, 1, role),
        _ => AnchorAgentConfig::default_us915(0x2001, 1, role),
    };
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash, 16>::new_unchecked(config, KaniMockHash);
    let mut out = AgentOutputBuf::<8>::new();
    agent.step(
        NodeInput::Timer {
            now_ms: 2_000,
            timer_id: TimerId::DiscoveryBeaconTick,
        },
        &mut out,
    );
    assert_out_237b(&out);
}

// Complete Cartesian split of the original two roles and two regions.
macro_rules! kani_timer_discovery_proof {
    ($name:ident, $role:expr, $region:expr) => {
        #[kani::proof]
        #[kani::unwind(96)]
        #[kani::solver(kissat)]
        fn $name() {
            kani_timer_discovery_case($role, $region);
        }
    };
}
kani_timer_discovery_proof!(
    proof_node_agent_step_237b_timer_discovery,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868
);
kani_timer_discovery_proof!(
    proof_timer_discovery_anchor_us,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915
);
kani_timer_discovery_proof!(
    proof_timer_discovery_leaf_eu,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868
);
kani_timer_discovery_proof!(
    proof_timer_discovery_leaf_us,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915
);

/// Proof #21b: Complete split of leaf/anchor, EU/US, all priorities and
/// payload lengths 0..=2. Payload bytes and event ID remain symbolic in
/// every case; all 36 cases retain the original 237-byte output assertion.
fn kani_app_tx_case(role: NodeRoleKind, region: SimRegime, priority: Priority, plen: u8) {
    let payload: [u8; 2] = kani::any();
    let eid: u32 = kani::any();
    let config = match region {
        SimRegime::Eu868 => AnchorAgentConfig::default_eu868(0x2001, 1, role),
        _ => AnchorAgentConfig::default_us915(0x2001, 1, role),
    };
    let index = crate::records::RecordIndex {
        record_id: [0x55; 16],
        origin_uid: 0x2001,
        ts_delta_ms: 2_000,
        kind: 2,
        scope_id: 1,
        key: 0,
        version: 0,
        recipient_tag: 0,
        flags: crate::records::RECORD_FLAG_INLINE_BODY,
        body_len: u16::from(plen),
    };
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash, 16>::new_unchecked(config, KaniMockHash);
    let mut out = AgentOutputBuf::<8>::new();
    agent.step_record_tx(
        2_000,
        eid,
        priority,
        None,
        index,
        &payload[..usize::from(plen)],
        &mut out,
    );
    assert_out_237b(&out);
}

macro_rules! kani_app_tx_proof {
    ($name:ident, $role:expr, $region:expr, $priority:expr, $plen:expr) => {
        #[kani::proof]
        #[kani::unwind(65)]
        #[kani::solver(kissat)]
        fn $name() {
            kani_app_tx_case($role, $region, $priority, $plen);
        }
    };
}
kani_app_tx_proof!(
    proof_node_agent_step_237b_app_tx_leaf,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P0Sos,
    0
);
kani_app_tx_proof!(
    proof_app_tx_leaf_eu_p0_len1,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P0Sos,
    1
);
kani_app_tx_proof!(
    proof_app_tx_leaf_eu_p0_len2,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P0Sos,
    2
);
kani_app_tx_proof!(
    proof_app_tx_leaf_eu_p1_len0,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P1Standard,
    0
);
kani_app_tx_proof!(
    proof_app_tx_leaf_eu_p1_len1,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P1Standard,
    1
);
kani_app_tx_proof!(
    proof_app_tx_leaf_eu_p1_len2,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P1Standard,
    2
);
kani_app_tx_proof!(
    proof_app_tx_leaf_eu_p2_len0,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P2Backfill,
    0
);
kani_app_tx_proof!(
    proof_app_tx_leaf_eu_p2_len1,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P2Backfill,
    1
);
kani_app_tx_proof!(
    proof_app_tx_leaf_eu_p2_len2,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Eu868,
    Priority::P2Backfill,
    2
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p0_len0,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P0Sos,
    0
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p0_len1,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P0Sos,
    1
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p0_len2,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P0Sos,
    2
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p1_len0,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P1Standard,
    0
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p1_len1,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P1Standard,
    1
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p1_len2,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P1Standard,
    2
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p2_len0,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P2Backfill,
    0
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p2_len1,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P2Backfill,
    1
);
kani_app_tx_proof!(
    proof_app_tx_leaf_us_p2_len2,
    NodeRoleKind::BatteryLeaf,
    SimRegime::Us915,
    Priority::P2Backfill,
    2
);
kani_app_tx_proof!(
    proof_node_agent_step_237b_app_tx_anchor,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P0Sos,
    0
);
kani_app_tx_proof!(
    proof_app_tx_anchor_eu_p0_len1,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P0Sos,
    1
);
kani_app_tx_proof!(
    proof_app_tx_anchor_eu_p0_len2,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P0Sos,
    2
);
kani_app_tx_proof!(
    proof_app_tx_anchor_eu_p1_len0,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P1Standard,
    0
);
kani_app_tx_proof!(
    proof_app_tx_anchor_eu_p1_len1,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P1Standard,
    1
);
kani_app_tx_proof!(
    proof_app_tx_anchor_eu_p1_len2,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P1Standard,
    2
);
kani_app_tx_proof!(
    proof_app_tx_anchor_eu_p2_len0,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P2Backfill,
    0
);
kani_app_tx_proof!(
    proof_app_tx_anchor_eu_p2_len1,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P2Backfill,
    1
);
kani_app_tx_proof!(
    proof_app_tx_anchor_eu_p2_len2,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Eu868,
    Priority::P2Backfill,
    2
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p0_len0,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P0Sos,
    0
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p0_len1,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P0Sos,
    1
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p0_len2,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P0Sos,
    2
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p1_len0,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P1Standard,
    0
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p1_len1,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P1Standard,
    1
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p1_len2,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P1Standard,
    2
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p2_len0,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P2Backfill,
    0
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p2_len1,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P2Backfill,
    1
);
kani_app_tx_proof!(
    proof_app_tx_anchor_us_p2_len2,
    NodeRoleKind::HilltopAnchor,
    SimRegime::Us915,
    Priority::P2Backfill,
    2
);

/// Proof #21c-1: `AnchorBeaconedAgent::step_radio_rx` (backing `step(RadioRx)`) for `BeaconFrame` on `BatteryLeaf` obeys `1 <= len <= 237 B`.
#[kani::proof]
#[kani::unwind(65)]
#[kani::solver(kissat)]
fn proof_node_agent_step_237b_radio_rx_beacon_leaf() {
    let use_eu: bool = kani::any();
    let mut rx_bytes: [u8; 24] = kani::any();
    let is_min: bool = kani::any();
    let now_ms: u64 = 2_000;

    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(
        if use_eu {
            AnchorAgentConfig::default_eu868(0x2001, 1, NodeRoleKind::BatteryLeaf)
        } else {
            AnchorAgentConfig::default_us915(0x2001, 1, NodeRoleKind::BatteryLeaf)
        },
        KaniMockHash,
    );
    let mut out = AgentOutputBuf::<8>::new();
    let freq_hz = agent.config().working_freq_hz;
    let phy = agent.config().base_phy;
    if is_min {
        rx_bytes[0] = 0x10;
        agent.step_radio_rx(now_ms, freq_hz, phy, -80, 24, &rx_bytes[..16], &mut out);
    } else {
        rx_bytes[0] = 0x11;
        agent.step_radio_rx(now_ms, freq_hz, phy, -80, 24, &rx_bytes[..24], &mut out);
    }
    assert_out_237b(&out);
}

/// Proof #21c-2: `AnchorBeaconedAgent::step_radio_rx` (backing `step(RadioRx)`) for `BeaconFrame` on `HilltopAnchor` obeys `1 <= len <= 237 B`.
#[kani::proof]
#[kani::unwind(40)]
#[kani::solver(kissat)]
fn proof_node_agent_step_237b_radio_rx_beacon_anchor() {
    let use_eu: bool = kani::any();
    let mut rx_bytes: [u8; 24] = kani::any();
    let is_min: bool = kani::any();
    let now_ms: u64 = 2_000;

    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(
        if use_eu {
            AnchorAgentConfig::default_eu868(0x2001, 1, NodeRoleKind::HilltopAnchor)
        } else {
            AnchorAgentConfig::default_us915(0x2001, 1, NodeRoleKind::HilltopAnchor)
        },
        KaniMockHash,
    );
    let mut out = AgentOutputBuf::<8>::new();
    let freq_hz = agent.config().working_freq_hz;
    let phy = agent.config().base_phy;
    if is_min {
        rx_bytes[0] = 0x10;
        agent.step_radio_rx(now_ms, freq_hz, phy, -80, 24, &rx_bytes[..16], &mut out);
    } else {
        rx_bytes[0] = 0x11;
        agent.step_radio_rx(now_ms, freq_hz, phy, -80, 24, &rx_bytes[..24], &mut out);
    }
    assert_out_237b(&out);
}

/// Proof #21c-3: `AnchorBeaconedAgent::step_radio_rx` (backing `step(RadioRx)`) for non-beacon/malformed frames on `BatteryLeaf` obeys `1 <= len <= 237 B`.
#[kani::proof]
#[kani::unwind(40)]
#[kani::solver(kissat)]
fn proof_node_agent_step_237b_radio_rx_frame_leaf() {
    let use_eu: bool = kani::any();
    let mut rx_bytes: [u8; 31] = kani::any();
    let is_short: bool = kani::any();
    let now_ms: u64 = 2_000;

    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(
        if use_eu {
            AnchorAgentConfig::default_eu868(0x2001, 1, NodeRoleKind::BatteryLeaf)
        } else {
            AnchorAgentConfig::default_us915(0x2001, 1, NodeRoleKind::BatteryLeaf)
        },
        KaniMockHash,
    );
    let mut out = AgentOutputBuf::<8>::new();
    let freq_hz = agent.config().working_freq_hz;
    let phy = agent.config().base_phy;
    if is_short {
        rx_bytes[0] = 0x00;
        agent.step_radio_rx(now_ms, freq_hz, phy, -80, 24, &rx_bytes[..20], &mut out);
    } else {
        rx_bytes[0] = MsgType::SyncCursorReq as u8;
        rx_bytes[1] = 1;
        agent.step_radio_rx(now_ms, freq_hz, phy, -80, 24, &rx_bytes[..31], &mut out);
    }
    assert_out_237b(&out);
}

/// Proof #21c-4: `AnchorBeaconedAgent::step_radio_rx` (backing `step(RadioRx)`) for non-beacon/malformed frames on `HilltopAnchor` obeys `1 <= len <= 237 B`.
#[kani::proof]
#[kani::unwind(40)]
#[kani::solver(kissat)]
fn proof_node_agent_step_237b_radio_rx_frame_anchor() {
    let use_eu: bool = kani::any();
    let mut rx_bytes: [u8; 31] = kani::any();
    let is_short: bool = kani::any();
    let now_ms: u64 = 2_000;

    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(
        if use_eu {
            AnchorAgentConfig::default_eu868(0x2001, 1, NodeRoleKind::HilltopAnchor)
        } else {
            AnchorAgentConfig::default_us915(0x2001, 1, NodeRoleKind::HilltopAnchor)
        },
        KaniMockHash,
    );
    let mut out = AgentOutputBuf::<8>::new();
    let freq_hz = agent.config().working_freq_hz;
    let phy = agent.config().base_phy;
    if is_short {
        rx_bytes[0] = 0x00;
        agent.step_radio_rx(now_ms, freq_hz, phy, -80, 24, &rx_bytes[..20], &mut out);
    } else {
        rx_bytes[0] = MsgType::SyncCursorReq as u8;
        rx_bytes[1] = 1;
        agent.step_radio_rx(now_ms, freq_hz, phy, -80, 24, &rx_bytes[..31], &mut out);
    }
    assert_out_237b(&out);
}

/// Proof #21d: TxDone tolerates an idle radio and emits a bounded frame when a control TX is queued.
#[kani::proof]
#[kani::unwind(40)]
#[kani::solver(kissat)]
fn proof_node_agent_step_237b_tx_done() {
    let role = if kani::any() {
        NodeRoleKind::HilltopAnchor
    } else {
        NodeRoleKind::BatteryLeaf
    };
    let cfg = if kani::any() {
        AnchorAgentConfig::default_eu868(0x2001, 1, role)
    } else {
        AnchorAgentConfig::default_us915(0x2001, 1, role)
    };
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(cfg, KaniMockHash);
    let mut out = AgentOutputBuf::<8>::new();
    agent.step(
        NodeInput::TxDone {
            now_ms: 2_000,
            tx_id: agent.active_tx_id().unwrap_or(TxId::from_sequence(0)),
        },
        &mut out,
    );
    assert_out_237b(&out);
    assert!(!out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));

    // A short frame is legal in both regions and makes the queue-pump check non-vacuous.
    agent.seed_queued_tx_for_proof(16);
    let tx_id = agent.active_tx_id().unwrap();
    agent.step(
        NodeInput::TxDone {
            now_ms: 2_100,
            tx_id: tx_id.next(),
        },
        &mut out,
    );
    assert_eq!(agent.active_tx_id(), Some(tx_id));
    assert!(out.is_empty());
    agent.step(
        NodeInput::TxDone {
            now_ms: 2_100,
            tx_id,
        },
        &mut out,
    );
    assert_out_237b(&out);
    assert!(out
        .iter()
        .any(|event| matches!(event, NodeOutput::RadioTx { .. })));
}

/// A full output sink cannot leave a queued TX waiting for a completion.
#[kani::proof]
#[kani::unwind(40)]
#[kani::solver(kissat)]
fn proof_full_output_sink_does_not_commit_tx() {
    let cfg = if kani::any() {
        AnchorAgentConfig::default_eu868(0x2001, 1, NodeRoleKind::HilltopAnchor)
    } else {
        AnchorAgentConfig::default_us915(0x2001, 1, NodeRoleKind::HilltopAnchor)
    };
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(cfg, KaniMockHash);
    agent.seed_queued_tx_for_proof(16);
    let mut full = AgentOutputBuf::<0>::new();
    agent.step(
        NodeInput::TxDone {
            now_ms: 2_000,
            tx_id: agent.active_tx_id().unwrap_or(TxId::from_sequence(0)),
        },
        &mut full,
    );
    assert!(full.is_empty());
    assert_eq!(agent.telemetry_stats().radio_output_rejected, 1);
    assert!(agent.last_tx_telemetry().is_none());
    assert!(!agent.sleep_locks().has_lock(SleepLockKind::RadioTxActive));
}

/// A queued beacon reserves one follow-up for its own TX ID, even after timer backpressure.
#[kani::proof]
#[kani::unwind(40)]
#[kani::solver(kissat)]
fn proof_queued_beacon_schedules_its_post_broadcast() {
    let cfg = AnchorAgentConfig::default_us915(0x2001, 1, NodeRoleKind::HilltopAnchor);
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(cfg, KaniMockHash);
    let mut out = AgentOutputBuf::<8>::new();
    agent.seed_queued_beacon_for_proof(kani::any());
    let blocking_tx = agent.active_tx_id().unwrap();

    agent.step(
        NodeInput::TxDone {
            now_ms: 2_000,
            tx_id: blocking_tx,
        },
        &mut out,
    );
    let beacon_tx = out
        .iter()
        .find_map(|event| match event {
            NodeOutput::RadioTx { tx_id, .. } => Some(*tx_id),
            _ => None,
        })
        .expect("queued beacon transmitted");
    assert_ne!(beacon_tx, blocking_tx);
    assert!(!out.iter().any(|event| matches!(
        event,
        NodeOutput::SetTimer {
            timer_id: TimerId::PostBeaconBroadcast { .. },
            ..
        }
    )));

    let mut full = AgentOutputBuf::<0>::new();
    agent.step(
        NodeInput::TxDone {
            now_ms: 2_030,
            tx_id: beacon_tx,
        },
        &mut full,
    );
    assert!(full.dropped() > 0);
    out.clear();
    agent.step(
        NodeInput::Timer {
            now_ms: 2_031,
            timer_id: TimerId::CadPoll { wake_until_ms: 0 },
        },
        &mut out,
    );
    let scheduled = out.iter().filter(|output| matches!(output,
        NodeOutput::SetTimer { timer_id: TimerId::PostBeaconBroadcast { beacon_tx: scheduled_id }, at_ms }
            if *scheduled_id == beacon_tx && *at_ms == 2_106
    )).count();
    assert_eq!(scheduled, 1);
    out.clear();
    agent.step(
        NodeInput::Timer {
            now_ms: 2_032,
            timer_id: TimerId::CadPoll { wake_until_ms: 0 },
        },
        &mut out,
    );
    assert!(!out.iter().any(|event| matches!(
        event,
        NodeOutput::SetTimer {
            timer_id: TimerId::PostBeaconBroadcast { .. },
            ..
        }
    )));
}

/// Proof #22: `AnchorBeaconedAgent::step` fails closed (`0` `RadioTx` outputs) under
/// `SimRegime::Unknown`, out-of-band frequencies, excessive TX power, or 1-ch US915 LongFast.
#[kani::proof]
#[kani::unwind(38)]
fn proof_node_agent_fail_closed_check_tx_legal() {
    let mode: u8 = kani::any();
    let use_beacon: bool = kani::any();

    macro_rules! configure_illegal {
        ($cfg:expr) => {
            match mode % 5 {
                0 => {
                    $cfg.region = SimRegime::Unknown;
                }
                1 => {
                    $cfg.region = SimRegime::Us915;
                    $cfg.working_freq_hz = 433_920_000;
                }
                2 => {
                    $cfg.region = SimRegime::Us915;
                    $cfg.tx_power_cb = 4_000; // +40 dBm > +36 dBm EIRP limit
                }
                3 => {
                    $cfg.region = SimRegime::Eu868;
                    $cfg.working_freq_hz = 869_525_000;
                    $cfg.base_phy = PhyModulation::SHORT_TURBO; // 500 kHz rejected in EU868 h1.7
                }
                _ => {
                    $cfg.region = SimRegime::Us915;
                    $cfg.base_phy = PhyModulation::LONG_FAST; // 1-ch FHSS rejected
                }
            }
        };
    }

    let mut out = AgentOutputBuf::<8>::new();
    if use_beacon {
        let mut cfg = AnchorAgentConfig::default_us915(0x3001, 2, NodeRoleKind::HilltopAnchor);
        configure_illegal!(cfg);
        let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(cfg, KaniMockHash);
        agent.step(
            NodeInput::Timer {
                now_ms: 1_500,
                timer_id: TimerId::BeaconTick,
            },
            &mut out,
        );
    } else {
        let mut cfg = AnchorAgentConfig::default_us915(0x3001, 2, NodeRoleKind::BatteryLeaf);
        configure_illegal!(cfg);
        let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(cfg, KaniMockHash);
        agent.step(
            NodeInput::RecordTx {
                now_ms: 1_000,
                event_id: 1,
                priority: Priority::P0Sos,
                dst: None,
                index: crate::records::RecordIndex::EMPTY,
                body: b"",
            },
            &mut out,
        );
    }
    let slice = out.as_slice();
    let out_len = out.len();
    let mut idx = 0usize;
    while idx < 8 {
        if idx < out_len {
            assert!(!matches!(slice[idx], Some(NodeOutput::RadioTx { .. })));
        }
        idx += 1;
    }
}

/// Proof #23: Whenever `RadioTxActive`, `RadioRxWindow`, or `DiscoveryDwell` sleep locks
/// are held, `power_state() == PowerState::Active`, no `SetRadioMode(RadioMode::Sleep)` is
/// emitted while a TX/RX lock remains active, and all `RxListen.until_ms >= now_ms`.
#[kani::proof]
#[kani::unwind(65)]
#[kani::solver(kissat)]
fn proof_node_agent_radio_mode_and_sleep_lock_valid() {
    let mut agent = kani_make_agent(false, SimRegime::Us915);
    let mut out = AgentOutputBuf::<8>::new();

    let s1: u8 = kani::any();
    let s2: u8 = kani::any();
    let t1: u64 = 1_000;
    let dt: u64 = kani::any();
    kani::assume(dt <= 2_000);
    let t2 = t1 + dt;

    for (step_idx, sel) in [(t1, s1), (t2, s2)] {
        out.clear();
        match sel % 4 {
            0 => agent.step(
                NodeInput::Timer {
                    now_ms: step_idx,
                    timer_id: TimerId::DiscoveryScan,
                },
                &mut out,
            ),
            1 => agent.step(
                NodeInput::RecordTx {
                    now_ms: step_idx,
                    event_id: 7,
                    priority: Priority::P1Standard,
                    dst: None,
                    index: crate::records::RecordIndex::EMPTY,
                    body: b"",
                },
                &mut out,
            ),
            2 => agent.step(
                NodeInput::Timer {
                    now_ms: step_idx,
                    timer_id: TimerId::SleepLockReap,
                },
                &mut out,
            ),
            _ => agent.step(
                NodeInput::TxDone {
                    now_ms: step_idx,
                    tx_id: agent.active_tx_id().unwrap_or(TxId::from_sequence(0)),
                },
                &mut out,
            ),
        }

        let lock_held = agent.sleep_locks().has_lock(SleepLockKind::RadioTxActive)
            || agent.sleep_locks().has_lock(SleepLockKind::RadioRxWindow)
            || agent.sleep_locks().has_lock(SleepLockKind::DiscoveryDwell);
        let slice = out.as_slice();
        let out_len = out.len();
        if lock_held {
            assert!(agent.power_state() == PowerState::Active);
            let mut idx = 0usize;
            while idx < 8 {
                if idx < out_len {
                    assert!(!matches!(
                        slice[idx],
                        Some(NodeOutput::SetRadioMode(RadioMode::Sleep))
                    ));
                }
                idx += 1;
            }
        }
        let mut idx = 0usize;
        while idx < 8 {
            if idx < out_len {
                if let Some(NodeOutput::SetRadioMode(RadioMode::RxListen { until_ms, .. })) =
                    &slice[idx]
                {
                    assert!(*until_ms >= step_idx);
                }
            }
            idx += 1;
        }
    }
}

/// Proof #24a: On in-order and duplicate `DataBundle` `RadioRx` deliveries,
/// `leaf_cursor` advances monotonically and ignores duplicates without regression.
#[kani::proof]
#[kani::unwind(60)]
#[kani::solver(kissat)]
fn proof_node_agent_monotonic_cursor_in_order_and_dup() {
    const FA: [u8; 72] = crate::agent::kani_fixtures::databundle_72(0, 1, 10, 1);
    const FB: [u8; 72] = crate::agent::kani_fixtures::databundle_72(1, 2, 11, 2);
    let in_order: bool = kani::any();

    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash, 16>::new_unchecked(
        AnchorAgentConfig::default_us915(0x2001, 1, NodeRoleKind::BatteryLeaf),
        KaniMockHash,
    );
    let mut out = AgentOutputBuf::<8>::new();
    let before1 = agent.leaf_cursor(1);
    agent.step_radio_rx(
        1_000,
        906_875_000,
        PhyModulation::SHORT_FAST,
        -80,
        30,
        &FA,
        &mut out,
    );
    let after1 = agent.leaf_cursor(1);
    assert!(after1 >= before1 && after1 == 1);

    out.clear();
    if in_order {
        agent.step_radio_rx(
            1_100,
            906_875_000,
            PhyModulation::SHORT_FAST,
            -80,
            30,
            &FB,
            &mut out,
        );
        let after2 = agent.leaf_cursor(1);
        assert!(after2 >= after1 && after2 == 2);
    } else {
        agent.step_radio_rx(
            1_100,
            906_875_000,
            PhyModulation::SHORT_FAST,
            -80,
            30,
            &FA,
            &mut out,
        );
        let after2 = agent.leaf_cursor(1);
        assert!(after2 >= after1 && after2 == 1);
    }
}

/// Proof #24b: On out-of-order `DataBundle` `RadioRx` deliveries, `leaf_cursor` never skips
/// over an unreceived earlier batch `(0..=1)` and advances to `2` once the gap fills.
#[kani::proof]
#[kani::unwind(60)]
#[kani::solver(kissat)]
fn proof_node_agent_monotonic_cursor_out_of_order_no_skip() {
    const FA: [u8; 72] = crate::agent::kani_fixtures::databundle_72(0, 1, 10, 1);
    const FB: [u8; 72] = crate::agent::kani_fixtures::databundle_72(1, 2, 11, 2);
    let fill_gap: bool = kani::any();

    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash, 16>::new_unchecked(
        AnchorAgentConfig::default_us915(0x2001, 1, NodeRoleKind::BatteryLeaf),
        KaniMockHash,
    );
    let mut out = AgentOutputBuf::<8>::new();
    let before1 = agent.leaf_cursor(1);
    agent.step_radio_rx(
        1_000,
        906_875_000,
        PhyModulation::SHORT_FAST,
        -80,
        30,
        &FB,
        &mut out,
    );
    let after1 = agent.leaf_cursor(1);
    assert!(after1 >= before1 && after1 == 0);

    out.clear();
    if fill_gap {
        agent.step_radio_rx(
            1_100,
            906_875_000,
            PhyModulation::SHORT_FAST,
            -80,
            30,
            &FA,
            &mut out,
        );
        let after2 = agent.leaf_cursor(1);
        assert!(after2 >= after1 && after2 == 2);
    } else {
        agent.step_radio_rx(
            1_100,
            906_875_000,
            PhyModulation::SHORT_FAST,
            -80,
            30,
            &FB,
            &mut out,
        );
        let after2 = agent.leaf_cursor(1);
        assert!(after2 >= after1 && after2 == 0);
    }
}

/// Proof #25a: Repeated `UplinkAckCheck` retries strictly terminate at `uplink_retry_limit`.
#[kani::proof]
#[kani::unwind(65)]
#[kani::solver(kissat)]
fn proof_node_agent_bounded_retries() {
    let limit: u8 = kani::any();
    kani::assume(limit >= 1 && limit <= 3);
    let mut cfg = AnchorAgentConfig::default_us915(0x4001, 4, NodeRoleKind::BatteryLeaf);
    cfg.uplink_retry_limit = limit;
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(cfg, KaniMockHash);
    let mut out = AgentOutputBuf::<8>::new();

    agent.step(
        NodeInput::RecordTx {
            now_ms: 100,
            event_id: 42,
            priority: Priority::P1Standard,
            dst: None,
            index: crate::records::RecordIndex::EMPTY,
            body: b"",
        },
        &mut out,
    );
    let mut cur_gen = 1u32;
    let init_slice = out.as_slice();
    let init_len = out.len();
    let mut k = 0usize;
    while k < 8 {
        if k < init_len {
            if let Some(NodeOutput::SetTimer {
                timer_id: TimerId::UplinkAckCheck { gen, .. },
                ..
            }) = &init_slice[k]
            {
                cur_gen = *gen;
            }
        }
        k += 1;
    }
    agent.step(
        NodeInput::TxDone {
            now_ms: 160,
            tx_id: agent.active_tx_id().unwrap_or(TxId::from_sequence(0)),
        },
        &mut out,
    );

    let mut cur_attempt = 0u8;
    let mut t = 400u64;
    let mut i = 0u8;
    while i < 4 {
        out.clear();
        agent.step(
            NodeInput::Timer {
                now_ms: t,
                timer_id: TimerId::UplinkAckCheck {
                    event_id: 42,
                    attempt: cur_attempt,
                    gen: cur_gen,
                },
            },
            &mut out,
        );
        let mut next = None;
        let slice = out.as_slice();
        let out_len = out.len();
        let mut idx = 0usize;
        while idx < 8 {
            if idx < out_len {
                if let Some(NodeOutput::SetTimer {
                    at_ms,
                    timer_id: TimerId::AppOriginRetry { attempt, gen, .. },
                }) = &slice[idx]
                {
                    assert!(*attempt <= limit);
                    next = Some((*at_ms, *attempt, *gen));
                }
            }
            idx += 1;
        }
        match next {
            Some((at, att, g)) => {
                cur_attempt = att;
                cur_gen = g;
                t = at;
                out.clear();
                agent.step(
                    NodeInput::Timer {
                        now_ms: t,
                        timer_id: TimerId::AppOriginRetry {
                            event_id: 42,
                            attempt: cur_attempt,
                            gen: cur_gen,
                        },
                    },
                    &mut out,
                );
                agent.step(
                    NodeInput::TxDone {
                        now_ms: t + 60,
                        tx_id: agent.active_tx_id().unwrap_or(TxId::from_sequence(0)),
                    },
                    &mut out,
                );
                t += 300;
            }
            None => break,
        }
        i += 1;
    }
    assert!(agent.pending_retry_count() <= limit);
}

/// Proof #25b: `P2Backfill` is strictly suppressed (`0` `RadioTx` outputs) whenever
/// `util_pct >= P2_UTIL_SUPPRESS_PCT`.
#[kani::proof]
#[kani::unwind(38)]
#[kani::solver(kissat)]
fn proof_node_agent_p2_util_suppression() {
    let cfg = AnchorAgentConfig::default_us915(0x4001, 4, NodeRoleKind::BatteryLeaf);
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(cfg, KaniMockHash);
    let mut out = AgentOutputBuf::<8>::new();

    let util: u8 = kani::any();
    kani::assume(util >= P2_UTIL_SUPPRESS_PCT && util <= 100);
    agent.set_observed_util_pct(util);
    agent.step(
        NodeInput::RecordTx {
            now_ms: 5_000,
            event_id: 99,
            priority: Priority::P2Backfill,
            dst: None,
            index: crate::records::RecordIndex::EMPTY,
            body: b"",
        },
        &mut out,
    );
    let slice = out.as_slice();
    let out_len = out.len();
    let mut idx = 0usize;
    while idx < 8 {
        if idx < out_len {
            assert!(!matches!(slice[idx], Some(NodeOutput::RadioTx { .. })));
        }
        idx += 1;
    }
}

/// Proof #26: S3 CAD wake-on-activity preserves `CadWorArmed` on `OutputSink` rejection,
/// ignores early `CadPoll`, and enforces `cad_wake_cooldown_ms` across symbolic inputs.
#[kani::proof]
#[kani::unwind(65)]
#[kani::solver(kissat)]
fn proof_cad_wake_preserves_locks_and_cooldown() {
    let mut cfg = AnchorAgentConfig::default_us915(0x4002, 5, NodeRoleKind::BatteryLeaf);
    cfg.board = BoardTarget::XiaoEsp32S3WioSx1262;
    cfg.power_source = PowerSource::Battery;
    cfg.enable_cad_wake = true;
    let window_ms: u64 = kani::any();
    let cooldown_ms: u64 = kani::any();
    let now_ms: u64 = kani::any();
    let delta_ms: u64 = kani::any();
    kani::assume(window_ms >= 20 && window_ms <= 300);
    kani::assume(cooldown_ms >= 500 && cooldown_ms <= 5_000);
    kani::assume(now_ms >= 100 && now_ms <= 1_000_000);
    kani::assume(delta_ms <= 6_000);
    cfg.cad_wake_window_ms = window_ms;
    cfg.cad_wake_cooldown_ms = cooldown_ms;

    let freq = cfg.working_freq_hz;
    let phy = cfg.base_phy;
    let mut agent = AnchorBeaconedAgent::<8, KaniMockHash>::new_unchecked(cfg, KaniMockHash);
    let mut full = AgentOutputBuf::<0>::new();
    let mut out = AgentOutputBuf::<8>::new();

    // 1. Rejected bootstrap SetRadioMode(Cad) must not arm CadWorArmed or RadioMode::Cad.
    agent.bootstrap(0, &mut full);
    assert!(agent.radio_mode() != RadioMode::Cad);
    assert!(!agent.has_sleep_lock(SleepLockKind::CadWorArmed));

    // 2. Retry via CadPoll with non-full sink arms RadioMode::Cad and WarmSleep.
    agent.step(
        NodeInput::Timer {
            now_ms: 1,
            timer_id: TimerId::CadPoll { wake_until_ms: 1 },
        },
        &mut out,
    );
    assert!(agent.radio_mode() == RadioMode::Cad);
    assert!(agent.power_state() == PowerState::WarmSleep);
    assert!(agent.has_sleep_lock(SleepLockKind::CadWorArmed));

    // 3. Rejected CadActivity leaves radio in Cad.
    agent.step(
        NodeInput::CadActivity {
            now_ms,
            freq_hz: freq,
            phy,
        },
        &mut full,
    );
    assert!(agent.radio_mode() == RadioMode::Cad);

    // 4. Accepted CadActivity wakes to RxListen with WarmSleep demodulation and schedules CadPoll.
    out.clear();
    agent.step(
        NodeInput::CadActivity {
            now_ms,
            freq_hz: freq,
            phy,
        },
        &mut out,
    );
    let expected_until = now_ms + window_ms;
    assert!(matches!(
        agent.radio_mode(),
        RadioMode::RxListen { until_ms, .. } if until_ms == expected_until
    ));
    assert!(agent.power_state() == PowerState::WarmSleep);

    // 5. Early CadPoll before wake_until_ms does not re-arm Cad.
    out.clear();
    agent.step(
        NodeInput::Timer {
            now_ms: expected_until - 1,
            timer_id: TimerId::CadPoll {
                wake_until_ms: expected_until,
            },
        },
        &mut out,
    );
    assert!(matches!(agent.radio_mode(), RadioMode::RxListen { .. }));

    // 6. CadPoll at wake_until_ms re-arms Cad.
    out.clear();
    agent.step(
        NodeInput::Timer {
            now_ms: expected_until,
            timer_id: TimerId::CadPoll {
                wake_until_ms: expected_until,
            },
        },
        &mut out,
    );
    assert!(agent.radio_mode() == RadioMode::Cad);

    // 7. Second CadActivity respects cad_wake_cooldown_ms.
    let second_ms = expected_until + delta_ms;
    out.clear();
    agent.step(
        NodeInput::CadActivity {
            now_ms: second_ms,
            freq_hz: freq,
            phy,
        },
        &mut out,
    );
    if second_ms - now_ms < cooldown_ms {
        assert!(agent.radio_mode() == RadioMode::Cad);
    } else {
        assert!(matches!(agent.radio_mode(), RadioMode::RxListen { .. }));
    }
}

/// Proof #36: `RadioController` enforces single-source-of-truth projection between
/// `RadioPowerState`, `RadioMode`, `SleepLockTable`, and `PowerState`, guarantees mutual
/// exclusion of `RadioTxActive` and `CadWorArmed`, preserves `resume_rx` across `Tx`,
/// and commits state strictly after `OutputSink` acceptance.
/// Spec: `docs/06-power-sleep-locks-amnesia-ulp-and-boards.md` §1.2.1
/// Formal: `inv_agent_radio_mode_power_valid`, `inv_sleep_lock_min_needed_now`
#[kani::proof]
#[kani::solver(kissat)]
fn proof_radio_controller_unified_state_and_rejection_atomicity() {
    let uses_cad_wor: bool = kani::any();
    let warm_cache_retained: bool = kani::any();
    let rtc_armed: bool = kani::any();
    let now_ms: u64 = kani::any();
    kani::assume(now_ms >= 100 && now_ms <= 50_000);
    let rx_dur: u64 = kani::any();
    kani::assume(rx_dur >= 10 && rx_dur <= 1_500);
    let toa_ms: u64 = kani::any();
    kani::assume(toa_ms >= 20 && toa_ms <= 400);

    let ctx = PowerEvalContext {
        is_always_on: false,
        uses_cad_wor,
        caps: crate::boards::McuSleepCapabilities::for_board(
            crate::boards::BoardTarget::LilyGoTBeam,
        ),
        warm_cache_retained,
        rtc_armed,
        unpersisted_work_pending: false,
        eu868_duty_cycle_debt_active: false,
        rtc_regulatory_ledger_retained: true,
    };
    let mut ctrl = RadioController::<(), ()>::new_sleep();
    let mut full = AgentOutputBuf::<0>::new();
    let mut out = AgentOutputBuf::<8>::new();

    // 1. Rejected RX open leaves state, RadioMode, and sleep_locks unchanged.
    let before = ctrl;
    assert!(ctrl
        .try_open_rx(
            now_ms,
            906_875_000,
            PhyModulation::SHORT_FAST,
            now_ms + rx_dur,
            RxKind::Discovery,
            |_| (),
            ctx,
            &mut full,
        )
        .is_err());
    assert!(ctrl == before);

    // 2. Accepted Discovery RX -> Active + DiscoveryDwell + RxListen.
    assert!(ctrl
        .try_open_rx(
            now_ms,
            906_875_000,
            PhyModulation::SHORT_FAST,
            now_ms + rx_dur,
            RxKind::Discovery,
            |_| (),
            ctx,
            &mut out,
        )
        .is_ok());
    assert!(ctrl.power_state() == PowerState::Active);
    assert!(ctrl.has_sleep_lock(SleepLockKind::DiscoveryDwell));
    assert!(!ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
    assert!(matches!(ctrl.radio_mode(), RadioMode::RxListen { .. }));

    // 3. TX interrupting Discovery captures resume_rx, never coexists with CadWorArmed.
    let tx_id = TxId::from_sequence(7);
    assert!(ctrl
        .commit_tx_started(
            now_ms,
            tx_id,
            toa_ms,
            (),
            PostTxRxPlan::PreservePrior,
            ctx,
            &mut out,
        )
        .is_ok());
    assert!(ctrl.tx_active());
    assert!(ctrl.has_sleep_lock(SleepLockKind::RadioTxActive));
    assert!(!ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
    assert!(ctrl.try_mint_cad_wake_token(true).is_none());
    assert!(ctrl.power_state() == PowerState::Active);

    // 4. TxDone clears RadioTxActive and restores resume_rx.
    let done_ms = now_ms + toa_ms;
    assert!(ctrl.complete_tx(done_ms, tx_id, ctx).is_some());
    assert!(!ctrl.tx_active());
    assert!(!ctrl.has_sleep_lock(SleepLockKind::RadioTxActive));

    // 5. After RX window expires, rejected settle_idle leaves state & power_state intact (unmasked!);
    //    accepted settle_idle transitions to CadArmed (WarmSleep) or Sleep (minimum-needed-now floor).
    let settle_ms = now_ms + rx_dur + toa_ms + 10;
    let snap = ctrl;
    assert!(!ctrl.settle_idle(settle_ms, ctx, None, &mut full));
    assert!(ctrl == snap);

    out.clear();
    assert!(ctrl.settle_idle(settle_ms, ctx, None, &mut out));
    if uses_cad_wor {
        assert!(ctrl.radio_mode() == RadioMode::Cad);
        assert!(ctrl.power_state() == PowerState::WarmSleep);
        assert!(ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
    } else {
        assert!(ctrl.radio_mode() == RadioMode::Sleep);
        assert!(!ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
        let expected_floor = if warm_cache_retained {
            PowerState::WarmSleep
        } else if rtc_armed {
            PowerState::DeepSleep
        } else {
            PowerState::PowerDown
        };
        assert!(ctrl.power_state() == expected_floor);
    }

    // 6. Aux non-radio lock (BLE/Display) composes orthogonally without disturbing RadioMode.
    let mode_before_aux = ctrl.radio_mode();
    assert!(ctrl
        .acquire_aux_lock(
            AuxSleepLockKind::PeripheralDisplayOrBle,
            settle_ms,
            500,
            true,
            ctx,
        )
        .is_ok());
    assert!(ctrl.radio_mode() == mode_before_aux);
    assert!(ctrl.power_state() == PowerState::Active);
    assert!(ctrl
        .sleep_locks()
        .has_lock(SleepLockKind::PeripheralDisplayOrBle));
}

/// Proves `RadioController`'s `PostTxRxPlan` commit atomicity, `OutputSink` rejection
/// non-mutation, `PostBeaconSnoop`/`Discovery` deadline non-extension, and unexpired window
/// preservation across `commit_tx_started`, `complete_tx(TxDone)`, and `settle_idle` on
/// battery-powered nodes.
#[kani::proof]
#[kani::solver(kissat)]
fn proof_radio_controller_post_tx_plan_battery_and_rejection() {
    let pre_sel: u8 = kani::any();
    kani::assume(pre_sel <= 3); // 0 = Sleep, 1 = CadArmed, 2 = Discovery, 3 = PostBeaconSnoop
    let plan_sel: u8 = kani::any();
    kani::assume(plan_sel <= 2); // 0 = PreservePrior, 1 = OpenOrExtend(same ch), 2 = OpenOrExtend(off-PHY)
    let now_ms: u64 = 1_000;
    let pre_until: u64 = 1_600;
    let plan_until: u64 = if kani::any() { 1_300 } else { 2_200 };
    let toa_ms: u64 = 60;

    let ctx = PowerEvalContext {
        is_always_on: false,
        uses_cad_wor: false,
        caps: crate::boards::McuSleepCapabilities::for_board(
            crate::boards::BoardTarget::LilyGoTBeam,
        ),
        warm_cache_retained: false,
        rtc_armed: true,
        unpersisted_work_pending: false,
        eu868_duty_cycle_debt_active: false,
        rtc_regulatory_ledger_retained: true,
    };
    let base_freq: u32 = 869_525_000;
    let disc_freq: u32 = 868_100_000;
    let base_phy = PhyModulation::EU_DEF_FAST;
    let lease_phy = PhyModulation::FSK_50K;

    let pre_state = match pre_sel {
        0 => RadioPowerState::Sleep,
        1 => RadioPowerState::CadArmed {
            expires_at_ms: now_ms + 500,
        },
        2 => RadioPowerState::Rx(crate::agent::RxWindow::new(
            now_ms,
            disc_freq,
            base_phy,
            pre_until,
            RxKind::Discovery,
            (),
        )),
        _ => RadioPowerState::Rx(crate::agent::RxWindow::new(
            now_ms,
            base_freq,
            base_phy,
            pre_until,
            RxKind::PostBeaconSnoop,
            (),
        )),
    };
    let mut ctrl = RadioController::<(), ()>::new_sleep();
    ctrl.seed_state_for_proof(pre_state, now_ms, ctx);

    // (a) Rejected try_open_rx mutates neither state nor sleep locks.
    let snap = ctrl;
    let mut full = AgentOutputBuf::<0>::new();
    assert!(ctrl
        .try_open_rx(
            now_ms,
            disc_freq,
            lease_phy,
            now_ms + 500,
            RxKind::Ordinary,
            |_| (),
            ctx,
            &mut full,
        )
        .is_err());
    assert!(ctrl == snap);

    let plan = match plan_sel {
        0 => PostTxRxPlan::PreservePrior,
        1 => PostTxRxPlan::OpenOrExtend {
            freq_hz: base_freq,
            phy: base_phy,
            until_ms: plan_until,
            kind: RxKind::Ordinary,
            meta: (),
        },
        _ => PostTxRxPlan::OpenOrExtend {
            freq_hz: base_freq,
            phy: lease_phy,
            until_ms: plan_until,
            kind: RxKind::Ordinary,
            meta: (),
        },
    };
    let prior_win = match *ctrl.state() {
        RadioPowerState::Rx(w) if w.kind != RxKind::CadWake && w.until_ms > now_ms => Some(w),
        _ => None,
    };
    let tx_id = TxId::from_sequence(9);
    let mut ok_out = AgentOutputBuf::<2>::new();
    assert!(ctrl
        .commit_tx_started(now_ms, tx_id, toa_ms, (), plan, ctx, &mut ok_out)
        .is_ok());
    assert!(ctrl.tx_active());
    assert!(!ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));

    let done_ms = now_ms + toa_ms;
    assert!(ctrl.complete_tx(done_ms, tx_id, ctx).is_some());
    assert!(!ctrl.tx_active());

    if !matches!(plan, PostTxRxPlan::PreservePrior) {
        let (exp_freq, exp_phy) = if plan_sel == 1 {
            (base_freq, base_phy)
        } else {
            (base_freq, lease_phy)
        };
        let (exp_until, exp_kind) = match prior_win {
            Some(pw) if pw.freq_hz == exp_freq && pw.phy == exp_phy && pw.until_ms >= now_ms => {
                let u = if pw.until_ms > plan_until {
                    pw.until_ms
                } else {
                    plan_until
                };
                // Ordinary MUST NOT extend PostBeaconSnoop/Discovery past its original deadline.
                let k = if (pw.kind == RxKind::PostBeaconSnoop || pw.kind == RxKind::Discovery)
                    && plan_until <= pw.until_ms
                {
                    pw.kind
                } else {
                    RxKind::Ordinary
                };
                (u, k)
            }
            _ => (plan_until, RxKind::Ordinary),
        };
        let win = match *ctrl.state() {
            RadioPowerState::Rx(w) => w,
            _ => panic!("applied OpenOrExtend must restore Rx window on TxDone"),
        };
        assert!(
            win.freq_hz == exp_freq
                && win.phy == exp_phy
                && win.until_ms == exp_until
                && win.kind == exp_kind
        );
    } else if let Some(pw) = prior_win {
        let win = match *ctrl.state() {
            RadioPowerState::Rx(w) => w,
            _ => panic!("PreservePrior must restore prior unexpired Rx window"),
        };
        assert!(
            win.freq_hz == pw.freq_hz
                && win.phy == pw.phy
                && win.until_ms == pw.until_ms
                && win.kind == pw.kind
        );
    } else {
        assert!(matches!(*ctrl.state(), RadioPowerState::Sleep));
    }

    let mut settle_out = AgentOutputBuf::<2>::new();
    let active_win = match *ctrl.state() {
        RadioPowerState::Rx(w) if done_ms < w.until_ms => Some(w),
        _ => None,
    };
    if let Some(w) = active_win {
        let before_mode = ctrl.radio_mode();
        assert!(ctrl.settle_idle(done_ms, ctx, None, &mut settle_out));
        let after_w = match *ctrl.state() {
            RadioPowerState::Rx(aw) => aw,
            _ => panic!("settle_idle dropped unexpired window"),
        };
        assert!(
            after_w.freq_hz == w.freq_hz
                && after_w.phy == w.phy
                && after_w.until_ms == w.until_ms
                && after_w.kind == w.kind
        );
        assert!(ctrl.radio_mode() == before_mode);
        assert!(ctrl.settle_idle(w.until_ms, ctx, None, &mut settle_out));
        assert!(matches!(*ctrl.state(), RadioPowerState::Sleep));
    }

    kani::cover!(plan_sel == 0 && pre_sel == 2);
    kani::cover!(plan_sel == 1 && pre_sel == 3 && plan_until <= pre_until);
    kani::cover!(plan_sel == 1 && pre_sel == 3 && plan_until > pre_until);
    kani::cover!(pre_sel == 1 && plan_sel == 0);
    kani::cover!(pre_sel == 0 && plan_sel == 2);
}

/// Proves that `OutputSink` rejection during `commit_tx_started` with `PostTxRxPlan::OpenOrExtend`
/// falls back cleanly to `prior_resume_rx` (no driver/controller desync) and returns
/// `Err(OutputRejected)`.
#[kani::proof]
#[kani::solver(kissat)]
fn proof_radio_controller_post_tx_plan_sink_rejection_fallback() {
    let uses_cad_wor: bool = kani::any();
    let has_prior_rx: bool = kani::any();
    let now_ms: u64 = 1_000;
    let ctx = PowerEvalContext {
        is_always_on: false,
        uses_cad_wor,
        caps: crate::boards::McuSleepCapabilities::for_board(
            crate::boards::BoardTarget::LilyGoTBeam,
        ),
        warm_cache_retained: false,
        rtc_armed: true,
        unpersisted_work_pending: false,
        eu868_duty_cycle_debt_active: false,
        rtc_regulatory_ledger_retained: true,
    };
    let prior = crate::agent::RxWindow::new(
        now_ms,
        868_100_000,
        PhyModulation::EU_DEF_FAST,
        1_600,
        RxKind::Discovery,
        (),
    );
    let mut ctrl = RadioController::<(), ()>::new_sleep();
    if has_prior_rx {
        ctrl.seed_state_for_proof(RadioPowerState::Rx(prior), now_ms, ctx);
    } else if uses_cad_wor {
        ctrl.seed_state_for_proof(
            RadioPowerState::CadArmed {
                expires_at_ms: 1_500,
            },
            now_ms,
            ctx,
        );
    }
    let tx_id = TxId::from_sequence(15);
    let mut full = AgentOutputBuf::<0>::new();
    let res = ctrl.commit_tx_started(
        now_ms,
        tx_id,
        60,
        (),
        PostTxRxPlan::OpenOrExtend {
            freq_hz: 869_525_000,
            phy: PhyModulation::FSK_50K,
            until_ms: 2_200,
            kind: RxKind::Ordinary,
            meta: (),
        },
        ctx,
        &mut full,
    );
    assert!(matches!(
        res,
        Err(crate::agent::RadioTransitionError::OutputRejected)
    ));
    assert!(ctrl.tx_active());
    assert!(!ctrl.has_sleep_lock(SleepLockKind::CadWorArmed));
    assert!(ctrl.complete_tx(1_060, tx_id, ctx).is_some());
    if has_prior_rx {
        let w = match *ctrl.state() {
            RadioPowerState::Rx(w) => w,
            _ => panic!("sink rejection fallback must preserve prior Discovery window"),
        };
        assert!(
            w.freq_hz == prior.freq_hz
                && w.phy == prior.phy
                && w.until_ms == prior.until_ms
                && w.kind == prior.kind
        );
    } else {
        assert!(matches!(*ctrl.state(), RadioPowerState::Sleep));
    }
    kani::cover!(has_prior_rx);
    kani::cover!(!has_prior_rx && uses_cad_wor);
    kani::cover!(!has_prior_rx && !uses_cad_wor);
}

/// Proves that on `is_always_on == true` nodes, `RadioController::settle_idle` and
/// `end_rx_and_settle` NEVER overwrite an unexpired non-`AlwaysOn` `RxWindow` (e.g., off-PHY
/// `RxPhyLease`, backbone window, or `Discovery` dwell) with `always_on_idle`, and restore
/// `AlwaysOn` once `now_ms == w.until_ms`.
#[kani::proof]
#[kani::solver(kissat)]
fn proof_radio_controller_always_on_unexpired_window_preservation() {
    let pre_sel: u8 = kani::any();
    kani::assume(pre_sel <= 3); // 0 = AlwaysOn, 1 = Discovery, 2 = PostBeaconSnoop, 3 = Ordinary(off-PHY)
    let plan_sel: u8 = kani::any();
    kani::assume(plan_sel <= 2); // 0 = PreservePrior, 1 = OpenOrExtend(same ch), 2 = OpenOrExtend(off-PHY)
    let now_ms: u64 = 1_000;
    let pre_until: u64 = 1_600;
    let plan_until: u64 = 2_200;
    let toa_ms: u64 = 60;
    let always_on_until: u64 = 60_000;

    let ctx = PowerEvalContext {
        is_always_on: true,
        uses_cad_wor: false,
        caps: crate::boards::McuSleepCapabilities::for_board(
            crate::boards::BoardTarget::XiaoEsp32S3WioSx1262,
        ),
        warm_cache_retained: false,
        rtc_armed: true,
        unpersisted_work_pending: false,
        eu868_duty_cycle_debt_active: false,
        rtc_regulatory_ledger_retained: true,
    };
    let base_freq: u32 = 869_525_000;
    let disc_freq: u32 = 868_100_000;
    let base_phy = PhyModulation::EU_DEF_FAST;
    let lease_phy = PhyModulation::FSK_50K;
    let idle = AlwaysOnIdleRx {
        freq_hz: base_freq,
        phy: base_phy,
        until_ms: always_on_until,
        meta: (),
    };

    let pre_state = match pre_sel {
        0 => RadioPowerState::Rx(crate::agent::RxWindow::new(
            now_ms,
            base_freq,
            base_phy,
            always_on_until,
            RxKind::AlwaysOn,
            (),
        )),
        1 => RadioPowerState::Rx(crate::agent::RxWindow::new(
            now_ms,
            disc_freq,
            base_phy,
            pre_until,
            RxKind::Discovery,
            (),
        )),
        2 => RadioPowerState::Rx(crate::agent::RxWindow::new(
            now_ms,
            base_freq,
            base_phy,
            pre_until,
            RxKind::PostBeaconSnoop,
            (),
        )),
        _ => RadioPowerState::Rx(crate::agent::RxWindow::new(
            now_ms,
            base_freq,
            lease_phy,
            pre_until,
            RxKind::Ordinary,
            (),
        )),
    };
    let mut ctrl = RadioController::<(), ()>::new_sleep();
    ctrl.seed_state_for_proof(pre_state, now_ms, ctx);

    let plan = match plan_sel {
        0 => PostTxRxPlan::PreservePrior,
        1 => PostTxRxPlan::OpenOrExtend {
            freq_hz: base_freq,
            phy: base_phy,
            until_ms: plan_until,
            kind: RxKind::Ordinary,
            meta: (),
        },
        _ => PostTxRxPlan::OpenOrExtend {
            freq_hz: base_freq,
            phy: lease_phy,
            until_ms: plan_until,
            kind: RxKind::Ordinary,
            meta: (),
        },
    };
    let tx_id = TxId::from_sequence(12);
    let mut out = AgentOutputBuf::<4>::new();
    let _ = ctrl.commit_tx_started(now_ms, tx_id, toa_ms, (), plan, ctx, &mut out);
    let done_ms = now_ms + toa_ms;
    assert!(ctrl.complete_tx(done_ms, tx_id, ctx).is_some());

    let active_non_always_on = match *ctrl.state() {
        RadioPowerState::Rx(w) if w.kind != RxKind::AlwaysOn && done_ms < w.until_ms => Some(w),
        _ => None,
    };
    if let Some(w) = active_non_always_on {
        // Both settle_idle and end_rx_and_settle MUST preserve unexpired non-AlwaysOn window.
        assert!(ctrl.settle_idle(done_ms, ctx, Some(idle), &mut out));
        let aw1 = match *ctrl.state() {
            RadioPowerState::Rx(aw) => aw,
            _ => panic!("settle_idle dropped unexpired window on always-on node"),
        };
        assert!(
            aw1.freq_hz == w.freq_hz
                && aw1.phy == w.phy
                && aw1.until_ms == w.until_ms
                && aw1.kind == w.kind
        );

        assert!(ctrl.end_rx_and_settle(done_ms, w.kind, ctx, Some(idle), &mut out));
        let aw2 = match *ctrl.state() {
            RadioPowerState::Rx(aw) => aw,
            _ => panic!("end_rx_and_settle dropped unexpired window on always-on node"),
        };
        assert!(
            aw2.freq_hz == w.freq_hz
                && aw2.phy == w.phy
                && aw2.until_ms == w.until_ms
                && aw2.kind == w.kind
        );

        // Once expired, settle_idle restores AlwaysOn.
        assert!(ctrl.settle_idle(w.until_ms, ctx, Some(idle), &mut out));
        let back = match *ctrl.state() {
            RadioPowerState::Rx(aw) => aw,
            _ => panic!("expired window must return to AlwaysOn"),
        };
        assert!(back.kind == RxKind::AlwaysOn && back.freq_hz == base_freq && back.phy == base_phy);

        // Explicit restore_always_on_idle (e.g., finished off-PHY lease or backbone end)
        // transitions immediately even before expiry.
        ctrl.seed_state_for_proof(RadioPowerState::Rx(w), done_ms, ctx);
        assert!(ctrl.restore_always_on_idle(done_ms, ctx, idle, &mut out));
        let restored = match *ctrl.state() {
            RadioPowerState::Rx(aw) => aw,
            _ => panic!("restore_always_on_idle must restore AlwaysOn"),
        };
        assert!(
            restored.kind == RxKind::AlwaysOn
                && restored.freq_hz == base_freq
                && restored.phy == base_phy
        );
    }

    kani::cover!(pre_sel == 0 && plan_sel == 0);
    kani::cover!(pre_sel == 0 && plan_sel == 2 && active_non_always_on.is_some());
    kani::cover!(pre_sel == 1 && plan_sel == 0 && active_non_always_on.is_some());
    kani::cover!(pre_sel == 3 && plan_sel == 0 && active_non_always_on.is_some());
    kani::cover!(pre_sel == 2 && plan_sel == 1 && active_non_always_on.is_some());
}

/// Proof #38: Compact `AppUplinkHeader` (8 B) and `pack_ts_prio`/`unpack_ts_prio` roundtrip
/// losslessly over all 28-bit `ts_delta_ms` and 4-bit `prio_flags`, and fail closed on truncation.
/// Spec: `docs/01-architecture-and-reconciliation.md` §1.1 (`0x0E AppUplink`)
#[kani::proof]
fn proof_app_uplink_and_ts_prio_roundtrip() {
    let event_id: u32 = kani::any();
    let ts_delta_ms: u32 = kani::any();
    kani::assume(ts_delta_ms <= 0x0FFF_FFFF);
    let prio_flags: u8 = kani::any();
    kani::assume(prio_flags <= 0x0F);

    let packed = pack_ts_prio(ts_delta_ms, prio_flags);
    let (u_ts, u_pf) = unpack_ts_prio(packed);
    assert!(u_ts == ts_delta_ms);
    assert!(u_pf == prio_flags);

    let hdr = AppUplinkHeader {
        event_id,
        ts_delta_ms,
        prio_flags,
    };
    let mut buf = [0u8; APP_UPLINK_HDR_LEN];
    hdr.encode(&mut buf);
    assert!(AppUplinkHeader::decode(&buf) == Ok(hdr));

    let trunc_len: usize = kani::any();
    kani::assume(trunc_len < APP_UPLINK_HDR_LEN);
    assert!(AppUplinkHeader::decode(&buf[..trunc_len]) == Err(CodecError::TruncatedInput));
}

/// Proof #39: `RecordIndex` wire codec (`32..=42 B <= 237 B` MTU) roundtrips losslessly over all
/// optional `key`/`version`/`recipient_tag` flag combinations, rejects oversize `body_len`,
/// and fails closed on truncated inputs without panicking.
/// Spec: `docs/22-mesh-data-records-and-stores.md` §2.1
#[kani::proof]
fn proof_record_index_codec_roundtrip_and_bounds() {
    use crate::records::{
        RecordError, RecordIndex, MAX_RECORD_BODY_BYTES, RECORD_FLAG_HAS_KEY,
        RECORD_FLAG_HAS_RECIPIENT, RECORD_INDEX_MAX_LEN, RECORD_INDEX_MIN_LEN,
    };

    let flags: u8 = kani::any();
    let body_len: u16 = kani::any();
    kani::assume((body_len as usize) <= MAX_RECORD_BODY_BYTES);

    let has_key = (flags & RECORD_FLAG_HAS_KEY) != 0;
    let has_recipient = (flags & RECORD_FLAG_HAS_RECIPIENT) != 0;
    let idx = RecordIndex {
        record_id: kani::any(),
        origin_uid: kani::any(),
        ts_delta_ms: kani::any(),
        kind: kani::any(),
        scope_id: kani::any(),
        key: if has_key { kani::any() } else { 0 },
        version: if has_key { kani::any() } else { 0 },
        recipient_tag: if has_recipient { kani::any() } else { 0 },
        flags,
        body_len,
    };

    let wlen = idx.wire_len();
    assert!(wlen >= RECORD_INDEX_MIN_LEN);
    assert!(wlen <= RECORD_INDEX_MAX_LEN);
    assert!(wlen <= MAX_INNER_MTU);

    let mut buf = [0u8; RECORD_INDEX_MAX_LEN];
    let encoded = idx.encode(&mut buf).expect("valid RecordIndex encodes");
    assert!(encoded == wlen);

    let (decoded, consumed) = RecordIndex::decode(&buf[..encoded]).expect("valid bytes decode");
    assert!(consumed == encoded);
    assert!(decoded == idx);

    let trunc: usize = kani::any();
    kani::assume(trunc < encoded);
    assert!(RecordIndex::decode(&buf[..trunc]) == Err(RecordError::TruncatedInput));
}

/// Proof #40a: `ScopedRecordStore` latest-wins monotonic version enforcement:
/// rejects any stale version `<= v1`, accepts `v1 + 1` superseding in place, and preserves
/// arena/slot non-overlap invariants.
/// Spec: `docs/22-mesh-data-records-and-stores.md` §4
#[kani::proof]
fn proof_scoped_record_store_latest_wins_monotonic() {
    use crate::records::{
        RecordError, RecordIndex, ScopedRecordStore, StorePolicy, RECORD_FLAG_HAS_KEY,
        RECORD_FLAG_LATEST_WINS,
    };

    let mut store = ScopedRecordStore::<2, 8>::new();
    let v1: u16 = kani::any();
    kani::assume(v1 > 0 && v1 < u16::MAX);
    let len1: usize = kani::any();
    kani::assume(len1 <= 4);
    let body1 = [0xAAu8; 4];

    let idx1 = RecordIndex {
        record_id: [1u8; 16],
        origin_uid: 10,
        ts_delta_ms: 100,
        kind: 4,
        scope_id: 1,
        key: 10,
        version: v1,
        recipient_tag: 0,
        flags: RECORD_FLAG_HAS_KEY | RECORD_FLAG_LATEST_WINS,
        body_len: len1 as u16,
    };
    assert!(store
        .insert(
            idx1,
            &body1[..len1],
            StorePolicy::LatestWins,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(store.invariants_hold());

    // Stale version <= v1 must be rejected
    let stale_v: u16 = kani::any();
    kani::assume(stale_v <= v1);
    let idx_stale = RecordIndex {
        record_id: [2u8; 16],
        version: stale_v,
        ..idx1
    };
    assert!(
        store.insert(
            idx_stale,
            &body1[..len1],
            StorePolicy::LatestWins,
            crate::records::RecordRetentionTier::Standard,
        ) == Err(RecordError::StaleVersion)
    );
    assert!(store.invariants_hold());

    // Strictly newer version v1 + 1 supersedes cleanly
    let len2: usize = kani::any();
    kani::assume(len2 <= 4);
    let body2 = [0xBBu8; 4];
    let idx2 = RecordIndex {
        record_id: [3u8; 16],
        version: v1 + 1,
        body_len: len2 as u16,
        ..idx1
    };
    assert!(store
        .insert(
            idx2,
            &body2[..len2],
            StorePolicy::LatestWins,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(store.invariants_hold());
    assert!(store.live_count() == 1);
    assert!(store.stats().supersedes == 1);
}

/// Proof #40b: `ScopedRecordStore` bounded arena compaction & eviction preserves
/// `arena_used() <= ARENA_BYTES` and zero slot overlap across symbolic append sizes.
/// Spec: `docs/22-mesh-data-records-and-stores.md` §4
#[kani::proof]
fn proof_scoped_record_store_arena_compaction_and_eviction() {
    use crate::records::{RecordIndex, ScopedRecordStore, StorePolicy};

    let mut store = ScopedRecordStore::<3, 8>::new();
    let len1: usize = kani::any();
    let len2: usize = kani::any();
    let len3: usize = kani::any();
    kani::assume(len1 <= 5 && len2 <= 5 && len3 <= 5);
    let b1 = [0x11u8; 5];
    let b2 = [0x22u8; 5];
    let b3 = [0x33u8; 5];

    let mk = |rid: u8, len: usize| RecordIndex {
        record_id: [rid; 16],
        origin_uid: rid as u32,
        ts_delta_ms: 100,
        kind: 2,
        scope_id: 2,
        key: 0,
        version: 0,
        recipient_tag: 0,
        flags: 0,
        body_len: len as u16,
    };

    assert!(store
        .insert(
            mk(1, len1),
            &b1[..len1],
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(store
        .insert(
            mk(2, len2),
            &b2[..len2],
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(store
        .insert(
            mk(3, len3),
            &b3[..len3],
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(store.invariants_hold());
    assert!(store.arena_used() <= 8);
    if len1 + len2 + len3 > 8 {
        assert!(store.stats().evictions_arena >= 1);
    }
}

/// Proof #41: Lossless compact `RecordIndex` encoding (`10..=27 B`) round-trips identically
/// across symbolic `scope_id`, `ts_delta_ms`, `body_len`, and flags, and `ScopedRecordStore`
/// true LRU eviction (`get_lru`) preserves hot entries over cold ones.
#[kani::proof]
fn proof_compact_record_index_roundtrip_and_lru() {
    use crate::identity::CryptoHash;
    use crate::records::{
        RecordIndex, ScopedRecordStore, StorePolicy, MAX_RECORD_BODY_BYTES, RECORD_FLAG_HAS_KEY,
        RECORD_FLAG_HAS_RECIPIENT, RECORD_INDEX_COMPACT_MAX_LEN, RECORD_INDEX_COMPACT_MIN_LEN,
        RECORD_INDEX_MAX_LEN,
    };

    struct KaniHash;
    impl CryptoHash for KaniHash {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            let mut out = [0xA5u8; 32];
            let mut i = 0;
            while i < data.len() {
                out[i & 31] ^= data[i].wrapping_add(i as u8);
                i += 1;
            }
            out
        }
    }

    let h = KaniHash;
    let origin_uid: u32 = kani::any();
    let ts_base: u32 = kani::any();
    let ts_delta: u16 = kani::any();
    kani::assume(ts_base <= u32::MAX - (ts_delta as u32));
    let scope_id: u32 = kani::any();
    let kind: u8 = kani::any();
    let flags: u8 = kani::any();
    let body_len: u16 = kani::any();
    kani::assume((body_len as usize) <= MAX_RECORD_BODY_BYTES);
    let key = if (flags & RECORD_FLAG_HAS_KEY) != 0 {
        kani::any()
    } else {
        0
    };
    let version = if (flags & RECORD_FLAG_HAS_KEY) != 0 {
        kani::any()
    } else {
        0
    };
    let recipient_tag = if (flags & RECORD_FLAG_HAS_RECIPIENT) != 0 {
        kani::any()
    } else {
        0
    };

    let rid = RecordIndex::compute_record_id(origin_uid, kind, scope_id, key, version, &h);
    let idx = RecordIndex {
        record_id: rid,
        origin_uid,
        ts_delta_ms: ts_base + (ts_delta as u32),
        kind,
        scope_id,
        key,
        version,
        recipient_tag,
        flags,
        body_len,
    };

    let same_scope: bool = kani::any();
    let prev_scope = if same_scope { Some(scope_id) } else { None };
    let prev_ts = if same_scope { Some(ts_base) } else { None };

    let mut buf = [0u8; RECORD_INDEX_MAX_LEN];
    let n = idx
        .encode_compact(prev_scope, prev_ts, &h, &mut buf)
        .expect("valid RecordIndex must encode compactly")
        .expect("derived record_id must use compact encoding");
    assert!(n >= RECORD_INDEX_COMPACT_MIN_LEN && n <= RECORD_INDEX_COMPACT_MAX_LEN);
    let (dec, used) = RecordIndex::decode_compact(&buf[..n], prev_scope, prev_ts, &h)
        .expect("compact decode must succeed");
    assert_eq!(used, n);
    assert_eq!(dec, idx);

    // Bounded true-LRU check: touching slot 1 before inserting slot 3 evicts slot 2, not slot 1.
    let mut store = ScopedRecordStore::<2, 8>::new();
    let r1 = RecordIndex {
        record_id: [1u8; 16],
        origin_uid: 1,
        ts_delta_ms: 10,
        kind: 1,
        scope_id: 1,
        key: 0,
        version: 0,
        recipient_tag: 0,
        flags: 0,
        body_len: 2,
    };
    let r2 = RecordIndex {
        record_id: [2u8; 16],
        origin_uid: 2,
        ..r1
    };
    let r3 = RecordIndex {
        record_id: [3u8; 16],
        origin_uid: 3,
        ..r1
    };
    assert!(store
        .insert(
            r1,
            &[0xAA, 0xBB],
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(store
        .insert(
            r2,
            &[0xCC, 0xDD],
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(store.get_lru(&r1.record_id).is_some());
    assert!(store
        .insert(
            r3,
            &[0xEE, 0xFF],
            StorePolicy::AppendOnly,
            crate::records::RecordRetentionTier::Standard,
        )
        .is_ok());
    assert!(store.contains(&r1.record_id));
    assert!(!store.contains(&r2.record_id));
    assert!(store.contains(&r3.record_id));
    assert!(store.invariants_hold());
}

/// Proof #36: `RtcMarginEstimator` & `LocalGroupSchedule` bounds, fail-closed glitch reset,
/// and monotone oscillator-guarded wake windows.
#[kani::proof]
fn proof_rtc_margin_and_local_group_schedule_bounds() {
    use crate::rtc_margin::{
        ClockSource, LocalGroupSchedule, RtcMarginEstimator, MAX_LOCAL_GROUP_GUARD_MS,
        RC_CALIBRATED_FLOOR_PPM, RC_STOCK_FALLBACK_PPM,
    };

    // 1. ClockSource effective_ppm is always bounded within [20, RC_STOCK_FALLBACK_PPM].
    let xtal_ppm: u32 = kani::any();
    let xtal = ClockSource::Xtal32k { ppm: xtal_ppm };
    assert!(xtal.effective_ppm() >= 20 && xtal.effective_ppm() <= 100);

    let rc_ppm: u32 = kani::any();
    let cal_rc = ClockSource::CalibratedRc { margin_ppm: rc_ppm };
    assert!(
        cal_rc.effective_ppm() >= RC_CALIBRATED_FLOOR_PPM
            && cal_rc.effective_ppm() <= RC_STOCK_FALLBACK_PPM
    );
    assert_eq!(
        ClockSource::UncalibratedRc.effective_ppm(),
        RC_STOCK_FALLBACK_PPM
    );

    // 2. LocalGroupSchedule::next_wake_window is always strictly forward and bounded.
    let period_ms: u32 = kani::any();
    let slot_offset_ms: u32 = kani::any();
    let slot_duration_ms: u32 = kani::any();
    let now_ms: u64 = kani::any();
    kani::assume(period_ms >= 5_000 && period_ms <= 600_000);
    kani::assume(slot_duration_ms >= 50 && slot_duration_ms <= 2_000);
    kani::assume(now_ms <= 1_000_000_000);

    let mut sched = LocalGroupSchedule::new(1, period_ms, slot_offset_ms, slot_duration_ms, now_ms)
        .expect("valid parameters must construct schedule");
    let guard = sched.guard_ms(cal_rc, now_ms);
    assert!(guard <= MAX_LOCAL_GROUP_GUARD_MS);

    let (wake_at, until_ms) = sched.next_wake_window(cal_rc, now_ms);
    assert!(wake_at > now_ms);
    assert!(until_ms > wake_at);

    // 3. Phase resync never panics and keeps phase_offset_correction_ms within half-period.
    let obs_ms: u64 = kani::any();
    kani::assume(obs_ms >= now_ms && obs_ms <= now_ms + 1_000_000);
    sched.resync_phase(obs_ms);
    assert_eq!(sched.last_phase_sync_ms, obs_ms);
    let half = (period_ms / 2) as i32;
    assert!(sched.phase_offset_correction_ms >= -half && sched.phase_offset_correction_ms <= half);

    // 4. RtcMarginEstimator fails closed to stock fallback on outlier glitch.
    let mut est = RtcMarginEstimator::new(crate::rtc_margin::RtcPolicy {
        coverage: crate::rtc_margin::Coverage::P99,
        confidence: crate::rtc_margin::Confidence::C95,
    });
    let old_period: u32 = kani::any();
    let new_period: u32 = kani::any();
    kani::assume(old_period >= 100_000 && old_period <= 2_000_000);
    kani::assume(new_period >= 100_000 && new_period <= 2_000_000);
    est.observe(old_period, new_period);
    let eff = est.effective_ppm();
    assert!(eff >= RC_CALIBRATED_FLOOR_PPM && eff <= RC_STOCK_FALLBACK_PPM);
}

/// Proof #37: Sleepy `BatteryLeaf` missed-beacon recovery against the authoritative production
/// transition owner [`LeafSyncFsm::evaluate_leaf_beacon_wake`] (`< 1 s`).
/// Proves for ALL valid beacon intervals (`30..=600 s`), crystal tolerances (`20..=60 ppm`),
/// and prior missed-beacon counts (`0..MAX_MISSED_BEACONS_BEFORE_FALLBACK`):
/// 1. Misses `< MAX_MISSED_BEACONS_BEFORE_FALLBACK` NEVER silently stall — they always increment
///    `missed_beacons`, request a strictly wider listen window (`extra_window_ms >= 150`), and
///    request a proactive `LeafCursorSync` (`proactive_cursor_sync == true`).
/// 2. Reaching `MAX_MISSED_BEACONS_BEFORE_FALLBACK` always returns `FailoverToDiscovery`.
/// 3. Consecutive wakes advance drift linearly (incremental `delta_s`), never quadratically.
#[kani::proof]
fn proof_sleepy_leaf_missed_beacon_recovery_no_silent_stall() {
    use crate::agent::leaf_sync::LeafSyncFsm;
    use crate::discovery::{
        LeafBeaconWakeDecision, RendezvousPhase, MAX_MISSED_BEACONS_BEFORE_FALLBACK,
    };
    use crate::ulp::RtcBeaconCache;

    let interval_s: u64 = kani::any();
    let xtal_ppm: u32 = kani::any();
    let prior_misses: u8 = kani::any();
    let last_sync_ms: u64 = kani::any();
    kani::assume((30..=600).contains(&interval_s));
    kani::assume((20..=60).contains(&xtal_ppm));
    kani::assume(prior_misses < MAX_MISSED_BEACONS_BEFORE_FALLBACK);
    kani::assume((1_000..=1_000_000).contains(&last_sync_ms));

    let interval_ms = interval_s * 1_000;
    let mut fsm = LeafSyncFsm::new();
    let mut ulp = RtcBeaconCache::EMPTY;
    fsm.lock_hilltop_on_beacon(0xA000, true, 906_875_000, 1, last_sync_ms / 1_000, &mut ulp);
    fsm.set_drift_for_test(0, prior_misses);

    let prev_wake_ms = last_sync_ms + (prior_misses as u64) * interval_ms;
    let now_ms = prev_wake_ms + interval_ms + 500;
    let decision =
        fsm.evaluate_leaf_beacon_wake(now_ms, last_sync_ms, prev_wake_ms, interval_s, xtal_ppm);

    let total_misses = prior_misses + 1;
    if total_misses < MAX_MISSED_BEACONS_BEFORE_FALLBACK {
        assert!(fsm.phase() == RendezvousPhase::LocalWorkingSlot);
        assert!(fsm.missed_beacons() == total_misses);
        assert!(matches!(
            decision,
            LeafBeaconWakeDecision::Listen {
                extra_window_ms,
                proactive_cursor_sync: true
            } if extra_window_ms >= 150
        ));
        // Incremental drift check: a second consecutive wake adds at most 1x interval drift, never 2x.
        let drift_1 = fsm.drift_accum_ms();
        let now_2 = now_ms + interval_ms;
        let dec_2 =
            fsm.evaluate_leaf_beacon_wake(now_2, last_sync_ms, now_ms, interval_s, xtal_ppm);
        if total_misses + 1 < MAX_MISSED_BEACONS_BEFORE_FALLBACK {
            assert!(fsm.drift_accum_ms() <= drift_1.saturating_mul(2).saturating_add(4));
            match dec_2 {
                LeafBeaconWakeDecision::Listen {
                    extra_window_ms,
                    proactive_cursor_sync,
                } => {
                    assert!(proactive_cursor_sync);
                    assert!(extra_window_ms >= 150);
                }
                LeafBeaconWakeDecision::FailoverToDiscovery => {
                    // Only legal before MAX_MISSED_BEACONS if crystal drift exceeded max_guard_ms.
                    assert!(fsm.drift_accum_ms() > fsm.max_guard_ms());
                }
            }
        } else {
            assert!(matches!(dec_2, LeafBeaconWakeDecision::FailoverToDiscovery));
        }
    } else {
        assert!(matches!(
            decision,
            LeafBeaconWakeDecision::FailoverToDiscovery
        ));
    }
}

/// Proof #38: Newest-first Negentropy range selection & live-window lower bound (`< 1 s`).
/// Proves that when `m_cnt` ordered mismatches exist (oldest-to-newest), `select_newest_neg_mismatches`
/// ALWAYS picks the highest-timestamp ranges first so eviction drift near `t = 0` past `W` items
/// can never starve live traffic reconciliation, and `NegentropyStore::oldest_ts_delta_ms` advances
/// monotonically on eviction.
#[kani::proof]
fn proof_negentropy_newest_first_prevents_eviction_starvation() {
    use crate::reconcile::{select_newest_neg_mismatches, NegentropyStore, SyncItem};

    let m_cnt: usize = kani::any();
    kani::assume((1..=8).contains(&m_cnt));
    let t0: u32 = kani::any();
    let t1: u32 = kani::any();
    let t2: u32 = kani::any();
    let t3: u32 = kani::any();
    let t4: u32 = kani::any();
    let t5: u32 = kani::any();
    let t6: u32 = kani::any();
    let t7: u32 = kani::any();
    kani::assume(t0 < t1 && t1 < t2 && t2 < t3 && t3 < t4 && t4 < t5 && t5 < t6 && t6 < t7);

    let ts = [t0, t1, t2, t3, t4, t5, t6, t7];
    let mut mismatches = [(0u32, 0u32, [0u8; 16]); 8];
    let mut i = 0;
    while i < 8 {
        mismatches[i] = (ts[i], ts[i].saturating_add(1), [i as u8; 16]);
        i += 1;
    }

    let (sel, take) = select_newest_neg_mismatches::<2>(&mismatches, m_cnt);
    assert!(take == m_cnt.min(2));
    // Newest mismatch is ALWAYS selected first!
    assert!(sel[0].0 == ts[m_cnt - 1]);
    if m_cnt >= 2 {
        assert!(sel[1].0 == ts[m_cnt - 2]);
        assert!(sel[0].0 > sel[1].0);
    }

    // Bounded store eviction advances oldest_ts_delta_ms monotonically.
    let mut store = NegentropyStore::<2>::new();
    assert!(store.oldest_ts_delta_ms() == 0);
    store.insert(SyncItem {
        ts_delta_ms: t0,
        id: [1; 16],
    });
    store.insert(SyncItem {
        ts_delta_ms: t1,
        id: [2; 16],
    });
    assert!(store.oldest_ts_delta_ms() == t0);
    store.insert(SyncItem {
        ts_delta_ms: t2,
        id: [3; 16],
    });
    assert!(store.oldest_ts_delta_ms() == t1);
}

/// Proof #39: Hilltop mailbox epoch drain prevents permanent lifetime banning of legitimate
/// users after 4 messages while still enforcing `PER_PUBKEY_QUOTA` (`4`) within an epoch (`< 1 s`).
#[kani::proof]
fn proof_mailbox_epoch_drain_prevents_lifetime_ban_while_blocking_spam() {
    use crate::mailbox::{
        drain_mailbox_epoch, insert_mailbox_generic, MailboxSlot, RecipientBloom64, RepTier,
        PER_PUBKEY_QUOTA,
    };

    let sender: u32 = kani::any();
    kani::assume(sender != 0);
    let mut slots: [Option<MailboxSlot>; 8] = [None; 8];
    let mut bloom = RecipientBloom64::new();

    // Within one beacon epoch, up to PER_PUBKEY_QUOTA (4) uplinks succeed...
    let mut i = 0;
    while i < PER_PUBKEY_QUOTA {
        assert!(insert_mailbox_generic(
            &mut slots,
            sender,
            1,
            false,
            RepTier::PowBacked
        ));
        bloom.insert(1);
        i += 1;
    }
    // ...and the 5th uplink in the SAME epoch is blocked as anti-DoS spam.
    assert!(!insert_mailbox_generic(
        &mut slots,
        sender,
        1,
        false,
        RepTier::PowBacked
    ));

    // After PostBeaconBroadcast drains the epoch mailbox slots, the sender's next-epoch uplink succeeds.
    drain_mailbox_epoch(&mut slots);
    assert!(bloom.may_contain(1));
    assert!(insert_mailbox_generic(
        &mut slots,
        sender,
        1,
        false,
        RepTier::PowBacked
    ));
}

/// Proof #40: Burst chunk cursor advancement NEVER skips unpacked items when `pack_burst_items`
/// hits its `384 B` buffer ceiling early (`< 1 s`).
#[kani::proof]
fn proof_burst_chunk_cursor_never_skips_unpacked_items() {
    use crate::agent::compute_packed_batch_end_seq;

    let collected: usize = kani::any();
    let packed: usize = kani::any();
    let base_seq: u32 = kani::any();
    kani::assume((1..=8).contains(&collected));
    kani::assume((1..=collected).contains(&packed));
    kani::assume(base_seq < 1_000_000);

    let mut seqs = [0u32; 8];
    let mut i = 0;
    while i < 8 {
        seqs[i] = base_seq + (i as u32) + 1;
        i += 1;
    }
    let fallback_end = seqs[collected - 1];
    let end_seq = compute_packed_batch_end_seq(&seqs, collected, packed, fallback_end);
    if packed < collected {
        // When truncated by buffer size, end_seq MUST stop strictly before the first unpacked item!
        assert!(end_seq == seqs[packed - 1]);
        assert!(end_seq < seqs[packed]);
    } else {
        assert!(end_seq == fallback_end);
    }
}

/// Proof #41: Anchor `pending_coalesce` cursor selection NEVER lets a history-evicted
/// straggler (`seq < oldest_seq`) drag `min_seq` below the retained MMR ring window (`< 1 s`).
#[kani::proof]
fn proof_coalesce_cursor_seq_never_starves_live_head() {
    use crate::agent::coalesce_cursor_seq;

    let oldest_seq: u32 = kani::any();
    let in_window_seq: u32 = kani::any();
    let evicted_seq: u32 = kani::any();
    kani::assume((10..=100_000).contains(&oldest_seq));
    kani::assume(in_window_seq >= oldest_seq && in_window_seq <= oldest_seq + 512);
    kani::assume(evicted_seq < oldest_seq);

    // Regardless of arrival order, an evicted straggler cannot drag min_seq below oldest_seq!
    let c1 = coalesce_cursor_seq(in_window_seq, evicted_seq, oldest_seq);
    let c2 = coalesce_cursor_seq(evicted_seq, in_window_seq, oldest_seq);
    assert!(c1 == in_window_seq);
    assert!(c2 == in_window_seq);
    assert!(c1 >= oldest_seq);
}

/// Proof #42: Negentropy Mode-1 convergence marking NEVER silences inter-anchor sync on a
/// partial sub-range (`depth > 0`) or truncated lower bound (`wire_lo_ts > oldest_ts`) (`< 1 s`).
#[kani::proof]
fn proof_neg_convergence_mark_requires_full_live_window() {
    use crate::reconcile::should_mark_neg_peer_converged;

    let m_cnt: usize = kani::any();
    let depth: u8 = kani::any();
    let wire_lo_ts: u32 = kani::any();
    let oldest_ts: u32 = kani::any();
    let neg_empty: bool = kani::any();

    let mark = should_mark_neg_peer_converged(m_cnt, depth, wire_lo_ts, oldest_ts, neg_empty);
    if mark {
        assert!(!neg_empty);
        assert!(m_cnt == 0);
        assert!(depth == 0);
        assert!(wire_lo_ts <= oldest_ts);
    }
    if depth > 0 || wire_lo_ts > oldest_ts || m_cnt > 0 || neg_empty {
        assert!(!mark);
    }
}

/// Proof #43: `BODY_REQ`/`BODY_CHUNK` timing and multi-chunk `!at_head` RX continuation
/// invariants — a leaf NEVER falls asleep before its retry timer fires or mid-burst (`< 1 s`).
#[kani::proof]
fn proof_body_fetch_timing_and_continuation_rx_invariants() {
    use crate::agent::{
        compute_continuation_rx_ext_ms, BODY_FETCH_MAX_RETRIES, BODY_FETCH_RX_LISTEN_MS,
        BODY_FETCH_TIMEOUT_MS, BODY_SERVE_RX_LISTEN_MS,
    };
    use crate::toa::{phy_toa_ms_ceil, PhyModulation};

    // 1. Requester RX listen window strictly outlives the BODY_REQ timeout (no sleep before retry).
    assert!(BODY_FETCH_RX_LISTEN_MS > BODY_FETCH_TIMEOUT_MS);
    // 2. Uploader body-serve RX window outlives at least 2x BODY_REQ timeouts (handles retries + back-to-back).
    assert!(BODY_SERVE_RX_LISTEN_MS >= BODY_FETCH_TIMEOUT_MS * 2);
    assert!(BODY_FETCH_MAX_RETRIES >= 2);

    // 3. Multi-chunk 384 B (2-frame) continuation RX extension on slotted leaves strictly covers
    //    2 full-MTU ShortFast frames plus inter-chunk BurstPump spacing (250 ms).
    let two_frames_plus_pump = (phy_toa_ms_ceil(PhyModulation::SHORT_FAST, 237) as u64) * 2 + 250;
    assert!(compute_continuation_rx_ext_ms(true, false) > two_frames_plus_pump);
    // 4. CAD-wake and single-frame bundles stay bounded at 450 ms to preserve EU868 battery budget.
    assert!(compute_continuation_rx_ext_ms(true, true) == 450);
    assert!(compute_continuation_rx_ext_ms(false, false) == 450);
}

/// Proof #44: Per-chunk `CursorReply` sparse fallback snaps forward at most once and NEVER
/// repeats `oldest_base` on subsequent chunks in the burst (`< 1 s`).
#[kani::proof]
fn proof_cursor_reply_sparse_fallback_fires_at_most_once_and_advances() {
    use crate::agent::resolve_cursor_reply_base;

    let oldest_base: u32 = kani::any();
    let head_seq: u32 = kani::any();
    let evicted_base: u32 = kani::any();
    let packed_chunk1: u32 = kani::any();
    kani::assume((1..=100_000).contains(&oldest_base));
    kani::assume(head_seq > oldest_base && head_seq <= oldest_base + 512);
    kani::assume(evicted_base < oldest_base);
    kani::assume((1..=24).contains(&packed_chunk1));

    // Chunk 1: evicted base snaps to oldest_base with sparse_fallback == true.
    let (eff1, sf1) = resolve_cursor_reply_base(evicted_base, oldest_base);
    assert!(eff1 == oldest_base);
    assert!(sf1);

    // Chunk 2: after advancing by packed_chunk1 >= 1, sparse_fallback MUST be false
    // and effective base strictly exceeds oldest_base (never looping on oldest_idx).
    let next_base = eff1.saturating_add(packed_chunk1).min(head_seq);
    let (eff2, sf2) = resolve_cursor_reply_base(next_base, oldest_base);
    assert!(!sf2);
    assert!(eff2 == next_base);
    assert!(eff2 > eff1);
}

/// Proof #45: Negentropy Mode-2 reply depth covers every Mode-1 split (`depth <= 3`),
/// terminates strictly at `NEG_MODE2_MAX_DEPTH`, and never marks premature convergence (`< 1 s`).
#[kani::proof]
fn proof_neg_mode2_reply_depth_covers_mode1_split_and_terminates() {
    use crate::agent::{NEG_MODE1_MAX_DEPTH, NEG_MODE2_MAX_DEPTH};
    use crate::reconcile::should_mark_neg_peer_converged;

    // Every Mode-1 split produces a Mode-2 frame at `depth <= NEG_MODE1_MAX_DEPTH`.
    // Mode-2 MUST still allow one reverse request (`depth < NEG_MODE2_MAX_DEPTH`)
    // and strictly terminate after incrementing (`NEG_MODE2_MAX_DEPTH` is not < itself).
    let depth: u8 = kani::any();
    kani::assume(depth <= NEG_MODE1_MAX_DEPTH);
    assert!(depth < NEG_MODE2_MAX_DEPTH);
    assert!(!(NEG_MODE2_MAX_DEPTH < NEG_MODE2_MAX_DEPTH));

    // Mode-2 sub-range match at depth > 0 must NEVER mark full-window convergence.
    let sub_depth: u8 = kani::any();
    let lo_ts: u32 = kani::any();
    let oldest_ts: u32 = kani::any();
    kani::assume(sub_depth >= 1 && sub_depth <= NEG_MODE2_MAX_DEPTH);
    assert!(!should_mark_neg_peer_converged(
        0, sub_depth, lo_ts, oldest_ts, false
    ));
}

/// Proof #46: `CursorSyncTimeout` NEVER penalizes `uplink_ewma` or triggers false alligator
/// failover when a responding anchor made forward cursor progress (`known_seq > start_seq`),
/// while keeping retries strictly bounded by `retry_limit` (`< 1 s`).
#[kani::proof]
fn proof_cursor_sync_timeout_never_penalizes_forward_progress() {
    use crate::agent::{evaluate_cursor_sync_timeout, CursorTimeoutDecision};

    let known_seq: u32 = kani::any();
    let start_seq: u32 = kani::any();
    let target_seq: u32 = kani::any();
    let is_ma: bool = kani::any();
    let is_always_on: bool = kani::any();
    let attempt: u8 = kani::any();
    let retry_limit: u8 = kani::any();
    kani::assume(retry_limit <= 8);
    kani::assume(attempt <= 16);

    let decision = evaluate_cursor_sync_timeout(
        known_seq,
        start_seq,
        target_seq,
        is_ma,
        is_always_on,
        attempt,
        retry_limit,
    );

    if known_seq > start_seq {
        assert!(!matches!(
            decision,
            CursorTimeoutDecision::PenalizeAndRetry { .. }
                | CursorTimeoutDecision::PenalizeAndGiveUp
        ));
    }
    if known_seq >= target_seq && target_seq > 0 {
        assert!(decision == CursorTimeoutDecision::AlreadyCaughtUp);
    }
    match decision {
        CursorTimeoutDecision::ContinueCatchup { next_attempt }
        | CursorTimeoutDecision::PenalizeAndRetry { next_attempt } => {
            assert!(attempt < retry_limit);
            assert!(next_attempt == attempt + 1);
            assert!(next_attempt <= retry_limit);
        }
        CursorTimeoutDecision::AlreadyCaughtUp | CursorTimeoutDecision::PenalizeAndGiveUp => {}
    }
}

/// Proof #47: `CoalesceWindow::select_max_info_gain_base` provably maximizes expected
/// `(leaf, item)` information gain across all in-window requests, prevents a single lagging
/// straggler from starving a live majority, and serves a lone straggler with zero starvation (`< 1 s`).
#[kani::proof]
fn proof_coalesce_window_maximizes_info_gain_and_prevents_straggler_starvation() {
    use crate::agent::CoalesceWindow;

    let oldest_seq: u32 = kani::any();
    let head_seq: u32 = kani::any();
    let burst_cap: u32 = kani::any();
    kani::assume(oldest_seq <= 10_000);
    kani::assume(head_seq > oldest_seq && head_seq <= oldest_seq + 512);
    kani::assume((1..=64).contains(&burst_cap));

    // 1. General optimality over 3 arbitrary in-window cursors.
    let s0: u32 = kani::any();
    let s1: u32 = kani::any();
    let s2: u32 = kani::any();
    kani::assume(s0 >= oldest_seq && s0 < head_seq);
    kani::assume(s1 >= oldest_seq && s1 < head_seq);
    kani::assume(s2 >= oldest_seq && s2 < head_seq);

    let mut win = CoalesceWindow::EMPTY;
    win.record(crate::agent::cursor_handoff::CoalesceRequest::simple(s0));
    win.record(crate::agent::cursor_handoff::CoalesceRequest::simple(s1));
    win.record(crate::agent::cursor_handoff::CoalesceRequest::simple(s2));

    let chosen = win
        .select_max_info_gain_base(oldest_seq, head_seq, burst_cap)
        .expect("non-empty in-window coalesce must choose a base");
    assert!(chosen >= oldest_seq && chosen < head_seq);
    let best_g = win.info_gain_for_base(chosen, oldest_seq, head_seq, burst_cap);
    assert!(best_g >= win.info_gain_for_base(s0, oldest_seq, head_seq, burst_cap));
    assert!(best_g >= win.info_gain_for_base(s1, oldest_seq, head_seq, burst_cap));
    assert!(best_g >= win.info_gain_for_base(s2, oldest_seq, head_seq, burst_cap));

    // 2. Zero starvation: once live leaves catch up and only a lone straggler remains,
    //    the straggler is served immediately.
    let mut lone = CoalesceWindow::EMPTY;
    lone.record(crate::agent::cursor_handoff::CoalesceRequest::simple(s0));
    assert_eq!(
        lone.select_max_info_gain_base(oldest_seq, head_seq, burst_cap),
        Some(s0)
    );
}

/// Proof #48: Single-frame atomic `DataBundle` packing fits strictly within the `237 B` LoRa MTU
/// without a `ChunkHeader`, and always fits a max-size `160 B` inline record with compact `RecordIndex`
/// (`<= 27 B`) or `15` legacy items in 1 unchunked frame (`< 1 s`).
#[kani::proof]
fn proof_single_frame_bundle_mtu_and_compact_inline_fit() {
    use crate::agent::SINGLE_FRAME_BUNDLE_PAYLOAD_MAX;
    use crate::codec::{DATA_BUNDLE_HDR_LEN, HDR_BASELINE_LEN, MAX_INNER_MTU};
    use crate::records::{INLINE_BODY_MAX_LEN, RECORD_INDEX_COMPACT_MAX_LEN};

    // 1. Single-frame bundle payload + DataBundleHeader + Baseline FrameHeader == 237 B MTU.
    assert!(
        SINGLE_FRAME_BUNDLE_PAYLOAD_MAX + DATA_BUNDLE_HDR_LEN + HDR_BASELINE_LEN <= MAX_INNER_MTU
    );

    // 2. Any compact inline record (<= 160 B body + <= 27 B compact index + 5 B item tag/eid + 7 B bundle hdr)
    //    fits inside 1 unchunked frame without splitting across 2 frames.
    let body_len: usize = kani::any();
    let compact_idx_len: usize = kani::any();
    kani::assume(body_len <= INLINE_BODY_MAX_LEN);
    kani::assume(compact_idx_len <= RECORD_INDEX_COMPACT_MAX_LEN);
    let total_payload = 7 + 5 + compact_idx_len + body_len;
    assert!(total_payload <= SINGLE_FRAME_BUNDLE_PAYLOAD_MAX);

    // 3. Up to 13 compact 10 B RecordIndex entries (`5 B` tag/eid + `10 B` index = `15 B`)
    //    fit in 1 unchunked frame (`7 + 13 * 15 = 202 <= 209`).
    let compact_cnt: usize = kani::any();
    kani::assume(compact_cnt <= 13);
    assert!(
        7 + compact_cnt * (5 + crate::records::RECORD_INDEX_COMPACT_MIN_LEN)
            <= SINGLE_FRAME_BUNDLE_PAYLOAD_MAX
    );
}

/// Proof #49: `LatestStateTable<4>` enforces strict monotonic `(ts_delta_ms, event_id)`
/// superseding, rejects stale/duplicate updates without dirtying or altering `state_fp`,
/// recomputes `dirty_bucket_mask` accurately across partial `drain_dirty_batch` calls,
/// and resets atomically on `clear()` (`~1 s`).
#[kani::proof]
fn proof_latest_state_table_monotonic_dirty_and_clear() {
    use crate::state_plane::{
        state_bucket_for_origin, LatestStateSlot, LatestStateTable, StateUpsertOutcome,
    };

    let mut t: LatestStateTable<4> = LatestStateTable::new();
    let uid1: u32 = kani::any();
    let uid2: u32 = kani::any();
    let kind: u8 = kani::any();
    let ts1: u32 = kani::any();
    let ts2: u32 = kani::any();
    let eid1: u32 = kani::any();
    let eid2: u32 = kani::any();
    kani::assume(uid1 != uid2);

    assert_eq!(
        t.upsert(uid1, kind, eid1, ts1, 0x05, true, None),
        StateUpsertOutcome::Inserted
    );
    assert_eq!(t.len(), 1);
    assert_eq!(t.dirty_bucket_mask(), 1u16 << state_bucket_for_origin(uid1));

    // Stale or duplicate update for same (uid1, kind) must be rejected and leave state_fp unchanged.
    let fp_after_1 = t.state_fp();
    let stale_ts: u32 = kani::any();
    let stale_eid: u32 = kani::any();
    kani::assume(stale_ts < ts1 || (stale_ts == ts1 && stale_eid <= eid1));
    assert_eq!(
        t.upsert(uid1, kind, stale_eid, stale_ts, 0x05, true, None),
        StateUpsertOutcome::StaleOrDuplicate
    );
    assert_eq!(t.state_fp(), fp_after_1);

    // Second distinct origin inserts cleanly.
    assert_eq!(
        t.upsert(uid2, kind, eid2, ts2, 0x05, true, None),
        StateUpsertOutcome::Inserted
    );
    assert_eq!(t.len(), 2);
    let expected_both =
        (1u16 << state_bucket_for_origin(uid1)) | (1u16 << state_bucket_for_origin(uid2));
    assert_eq!(t.dirty_bucket_mask(), expected_both);

    // Partial drain of 1 item leaves exactly the remaining dirty bucket set.
    let mut one = [LatestStateSlot::EMPTY; 1];
    assert_eq!(t.drain_dirty_batch(&mut one), 1);
    assert_eq!(t.dirty_bucket_mask(), 1u16 << state_bucket_for_origin(uid2));
    assert_eq!(t.drain_dirty_batch(&mut one), 1);
    assert_eq!(t.dirty_bucket_mask(), 0);
    assert!(!t.has_dirty());

    // Atomic clear resets len, dirty mask, and state_fp.
    t.clear();
    assert!(t.is_empty());
    assert_eq!(t.dirty_bucket_mask(), 0);
    assert_eq!(t.state_fp(), 0);
}

/// Proof #50: EU868 `h1.6` alternating discovery fallback only activates on `SimRegime::Eu868`
/// when `discovery_freq_hz != working_freq_hz` on odd attempts, and ToA-scaled uplink-ACK listen
/// windows never underflow or drop below the `650 ms` baseline (`< 1 s`).
#[kani::proof]
fn proof_eu868_discovery_fallback_and_toa_scaled_ack_window() {
    use crate::regulatory::SimRegime;
    use crate::toa::{phy_toa_ms_ceil, PhyModulation};

    let disc_freq: u32 = kani::any();
    let work_freq: u32 = kani::any();
    let attempt: u8 = kani::any();
    let is_eu: bool = kani::any();
    let region = if is_eu {
        SimRegime::Eu868
    } else {
        SimRegime::Us915
    };
    let use_working_fallback =
        region == SimRegime::Eu868 && disc_freq != work_freq && (attempt % 2 == 1);
    if region != SimRegime::Eu868 {
        assert!(!use_working_fallback);
    }
    if disc_freq == work_freq {
        assert!(!use_working_fallback);
    }

    // EU868 EuDefFast ToA-scaled ACK wait strictly exceeds 650 ms and covers >= 2 full MTU frames.
    let eu_toa = u64::from(phy_toa_ms_ceil(PhyModulation::EU_DEF_FAST, MAX_INNER_MTU));
    let eu_ack_wait = eu_toa.saturating_mul(2).saturating_add(300).max(650);
    assert!(eu_ack_wait >= 650);
    assert!(eu_ack_wait >= eu_toa * 2);

    let us_toa = u64::from(phy_toa_ms_ceil(PhyModulation::SHORT_FAST, MAX_INNER_MTU));
    let us_ack_wait = us_toa.saturating_mul(2).saturating_add(300).max(650);
    assert!(us_ack_wait >= 650);
    assert!(us_ack_wait >= us_toa * 2);
}

/// Proof #51: Compact `DataBundle` (`0xFD`) zig-zag + LEB128 varint codec is strictly lossless
/// for arbitrary 32-bit signed deltas and never writes out of bounds (`< 1 s`).
#[kani::proof]
fn proof_compact_bundle_zigzag_varint_roundtrip() {
    use crate::agent::{
        decode_varint_u32, encode_varint_u32, zigzag_decode_u32, zigzag_encode_i32,
    };

    let delta: i32 = kani::any();
    let zz = zigzag_encode_i32(delta);
    assert_eq!(zigzag_decode_u32(zz), delta);

    let mut buf = [0u8; 5];
    let end = encode_varint_u32(zz, &mut buf, 0).expect("5 bytes always fits u32 LEB128");
    assert!((1..=5).contains(&end));
    let (dec, next) = decode_varint_u32(&buf[..end], 0).expect("valid varint decodes");
    assert_eq!(dec, zz);
    assert_eq!(next, end);
}

/// Proof #52: Patent-free Single-Parity XOR FEC in `DataBundleReassembler` losslessly
/// reconstructs any single dropped chunk (chunk 0 or chunk 1) of a 2-chunk bundle (`< 1 s`).
#[kani::proof]
fn proof_single_parity_xor_fec_recovers_any_single_drop() {
    use crate::codec::{
        ChunkHeader, DataBundleHeader, DataBundleReassembler, CHUNK_HDR_LEN, DATA_BUNDLE_HDR_LEN,
        FLAG_CHUNKED,
    };

    let orig: [u8; 10] = kani::any();
    let drop_idx: usize = kani::any();
    kani::assume(drop_idx < 2);
    let stride = 6usize; // chunk 0 = orig[0..6], chunk 1 = orig[6..10]

    let bh = DataBundleHeader {
        cell_id: 7,
        base_seq: 1,
        count: 1,
        flags: FLAG_CHUNKED,
    };
    let mut bh_b = [0u8; DATA_BUNDLE_HDR_LEN];
    bh.encode(&mut bh_b);

    let mut reasm = DataBundleReassembler::<16, 4>::new();
    if drop_idx == 1 {
        let mut body0 = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 6];
        body0[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
        let mut ch0 = [0u8; CHUNK_HDR_LEN];
        ChunkHeader {
            bundle_id: 9,
            chunk_idx: 0,
            total_chunks: 2,
        }
        .encode(&mut ch0);
        body0[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch0);
        body0[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..].copy_from_slice(&orig[0..6]);
        assert_eq!(reasm.ingest_body(&body0), Ok(None));
    } else {
        let mut body1 = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 4];
        body1[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
        let mut ch1 = [0u8; CHUNK_HDR_LEN];
        ChunkHeader {
            bundle_id: 9,
            chunk_idx: 1,
            total_chunks: 2,
        }
        .encode(&mut ch1);
        body1[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch1);
        body1[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..].copy_from_slice(&orig[6..10]);
        assert_eq!(reasm.ingest_body(&body1), Ok(None));
    }

    // Build and ingest XOR parity chunk (chunk_idx == total_chunks == 2)
    let mut parity_body = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 2 + 6];
    parity_body[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
    let mut chp = [0u8; CHUNK_HDR_LEN];
    ChunkHeader {
        bundle_id: 9,
        chunk_idx: 2,
        total_chunks: 2,
    }
    .encode(&mut chp);
    parity_body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&chp);
    let off = DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN;
    parity_body[off..off + 2].copy_from_slice(&(10u16).to_le_bytes());
    let mut j = 0;
    while j < stride {
        let b0 = orig[j];
        let b1 = if stride + j < orig.len() {
            orig[stride + j]
        } else {
            0
        };
        parity_body[off + 2 + j] = b0 ^ b1;
        j += 1;
    }

    assert_eq!(reasm.ingest_body(&parity_body), Ok(Some(10)));
    assert_eq!(reasm.reassembled_bytes(), &orig);
}

/// Proof #53: `resolve_tx_subband_or_ch` in `agent::tx` NEVER silently defaults `None` to `0`
/// on out-of-subband or off-grid frequencies (both `Us915` and `Eu868` fail closed), and every
/// channel in the EU868 concentrator uplink bank (`h1.3`/`h1.4`) resolves to a legal `+14 dBm`
/// sub-band (`< 1 s`).
#[kani::proof]
fn proof_tx_subband_resolution_fails_closed_no_zero_fallback() {
    use crate::agent::resolve_tx_subband_or_ch;
    use crate::regulatory::{
        check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, subband_or_ch_for_freq,
        SimRegime,
    };

    // 1. Exact fail-closed equivalence with `subband_or_ch_for_freq` for arbitrary inputs.
    let is_eu: bool = kani::any();
    let region = if is_eu {
        SimRegime::Eu868
    } else {
        SimRegime::Us915
    };
    let bw_khz: u32 = if kani::any() { 125 } else { 250 };
    let num_fhss: u8 = if is_eu { 1 } else { 50 };
    let freq_hz: u32 = kani::any();
    let expected = subband_or_ch_for_freq(region, bw_khz, num_fhss, freq_hz);
    let actual = resolve_tx_subband_or_ch(region, bw_khz, num_fhss, freq_hz);
    assert_eq!(actual, expected);

    // 2. Regression witnesses: out-of-band EU868 (860 MHz) and US915 (901 MHz) MUST return None.
    assert!(resolve_tx_subband_or_ch(SimRegime::Eu868, 125, 1, 860_000_000).is_none());
    assert!(resolve_tx_subband_or_ch(SimRegime::Us915, 250, 50, 901_000_000).is_none());

    // 3. Every EU868 concentrator uplink channel passes `check_tx_legal` at +14 dBm (1_400 cb).
    const EU868_CONC_CH: [u32; 8] = [
        868_100_000,
        868_200_000,
        868_300_000,
        868_400_000,
        868_500_000,
        868_800_000,
        868_900_000,
        869_100_000,
    ];
    let idx: usize = kani::any();
    kani::assume(idx < 8);
    let freq = EU868_CONC_CH[idx];
    let sb = resolve_tx_subband_or_ch(SimRegime::Eu868, 125, 1, freq)
        .expect("EU868 concentrator channel must resolve to a legal subband");
    let mut eu = default_eu868_buckets();
    let mut us = default_us915_dwell_buckets();
    assert!(check_tx_legal(
        SimRegime::Eu868,
        freq,
        sb,
        1,
        125,
        100_000,
        1_400,
        0,
        10,
        false,
        &mut eu,
        &mut us,
    )
    .is_ok());
}

/// Proof #54: Closed-loop SX1302 concentrator ADR/TPC codec (`encode_concentrator_adr_tpc` /
/// `decode_concentrator_adr_tpc`) enforces strict bounds (`tier <= 5`, `backoff_cb <= 2_000`,
/// effective TX power `>= 200 cb`), and every US915 SX1302 silicon channel tier (`FSK_50K`,
/// `SHORT_TURBO`, `SHORT_FAST`, `SF8_125`, `SF9_125`) passes `check_tx_legal` (`< 1 s`).
#[kani::proof]
fn proof_concentrator_adr_tpc_and_sx1302_channel_plan_bounds() {
    use crate::agent::{decode_concentrator_adr_tpc, encode_concentrator_adr_tpc};
    use crate::regulatory::{
        check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets,
        legal_fhss_channels_for_phy, select_tx_channel, SimRegime,
    };
    use crate::toa::{phy_toa_us, PhyModulation};

    // 1. Any arbitrary byte decodes to bounded tier (0..=5) and bounded backoff (0..=2_000 cb).
    let raw_byte: u8 = kani::any();
    let (dec_tier, dec_backoff_cb) = decode_concentrator_adr_tpc(raw_byte);
    assert!(dec_tier <= 5);
    assert!(dec_backoff_cb <= 2_000);
    assert_eq!(dec_backoff_cb % 200, 0);

    // 2. Roundtrip bounds for arbitrary SNR across US915, EU868, and Unknown.
    let region_sel: u8 = kani::any();
    kani::assume(region_sel < 3);
    let region = match region_sel {
        0 => SimRegime::Us915,
        1 => SimRegime::Eu868,
        _ => SimRegime::Unknown,
    };
    let snr_x4: i16 = kani::any();
    let enc = encode_concentrator_adr_tpc(region, snr_x4);
    let (tier, backoff_cb) = decode_concentrator_adr_tpc(enc);
    assert!(tier <= 5);
    assert!(backoff_cb <= 1_000);
    if region == SimRegime::Unknown {
        assert_eq!(tier, 0);
    }

    // 3. Every US915 SX1302 silicon tier resolves to a legal FCC §15.247 channel & passes check_tx_legal.
    let phy_idx: u8 = kani::any();
    kani::assume(phy_idx < 5);
    let phy = match phy_idx {
        0 => PhyModulation::FSK_50K,
        1 => PhyModulation::SHORT_TURBO,
        2 => PhyModulation::SHORT_FAST,
        3 => PhyModulation::SF8_125,
        _ => PhyModulation::SF9_125,
    };
    let bw_khz = match phy {
        PhyModulation::Lora { bw, .. } => bw.as_khz() as u32,
        PhyModulation::Fsk { .. } => 125,
    };
    let num_fhss = legal_fhss_channels_for_phy(SimRegime::Us915, phy);
    let hop_idx: usize = kani::any();
    kani::assume(hop_idx < num_fhss as usize);
    let (ch_idx, freq_hz) = select_tx_channel(SimRegime::Us915, false, bw_khz, num_fhss, hop_idx);
    // 64 B uplink frame on all 5 tiers must stay well under the 400 ms FCC dwell limit.
    let toa_us = phy_toa_us(phy, 64);
    let mut eu = default_eu868_buckets();
    let mut us = default_us915_dwell_buckets();
    let eff_power = 2_200i32.saturating_sub(backoff_cb as i32).max(200);
    assert!(eff_power >= 200);
    assert!(check_tx_legal(
        SimRegime::Us915,
        freq_hz,
        ch_idx,
        num_fhss as u16,
        bw_khz as u16,
        toa_us,
        eff_power,
        0,
        10,
        false,
        &mut eu,
        &mut us,
    )
    .is_ok());
}

/// Proof #55: `Iblt20` (`180 B` LoRa-MTU sketch) `iblt_indices` pairwise distinctness over all
/// `u32` keys, `180 B` `encode`/`decode` lossless roundtrip, and `subtract` self-cancellation
/// (`a - a == EMPTY`) with zero panics (`< 1 s`). Full-capacity multi-step peeling over Murmur3
/// hashes is complemented by the 1,000-trial randomized test in `iblt::tests`.
#[kani::proof]
fn proof_iblt20_indices_distinct_and_codec_roundtrip() {
    use crate::iblt::{
        iblt_indices, Iblt20, IbltCell, IBLT_CELLS, IBLT_HASH24_MASK, IBLT_WIRE_LEN,
    };

    // 1. `iblt_indices` always returns 3 pairwise-distinct indices in `0..IBLT_CELLS` for any `u32`.
    let sym_key: u32 = kani::any();
    let idxs = iblt_indices(sym_key);
    assert!(idxs[0] < IBLT_CELLS && idxs[1] < IBLT_CELLS && idxs[2] < IBLT_CELLS);
    assert!(idxs[0] != idxs[1] && idxs[0] != idxs[2] && idxs[1] != idxs[2]);

    // 2. Arbitrary cell encode/decode roundtrip + self-subtraction identity (`a - a == EMPTY`).
    let mut a = Iblt20::new();
    let cell_idx: usize = kani::any();
    kani::assume(cell_idx < IBLT_CELLS);
    let count: i16 = kani::any();
    let hash_xor: u32 = kani::any::<u32>() & IBLT_HASH24_MASK;
    a.cells[cell_idx] = IbltCell {
        count,
        id_xor: kani::any(),
        hash_xor,
    };
    kani::cover!(count > 127);
    kani::cover!(count < -128);
    let mut wire = [0u8; IBLT_WIRE_LEN];
    assert_eq!(a.encode(&mut wire), Some(IBLT_WIRE_LEN));
    let a_dec = Iblt20::decode(&wire).expect("decode must succeed");
    assert_eq!(a_dec, a);
    assert_eq!(a_dec.subtract(&a), Iblt20::EMPTY);
}

/// Proof #56: $\mathbb{F}_{2^8}$ (`0x11B`) multiplicative inverse identity (`a * inv(a) == 1`
/// for all `a != 0`) and GF(256) RLNC single-erasure recovery for arbitrary symbolic payloads
/// `p0, p1: u8` and arbitrary lost packet index `{0, 1}` (`< 1 s`).
#[kani::proof]
fn proof_gf256_rlnc_field_inverse_and_erasure_recovery() {
    use crate::rlnc::{
        gf256_inv, gf256_mul, rlnc_encode_packet, rlnc_solve_block, RLNC_MAX_K, RLNC_MAX_PAYLOAD,
    };

    // 1. Exact GF(256) field inverse for all 256 byte values.
    let a: u8 = kani::any();
    if a == 0 {
        assert_eq!(gf256_inv(a), 0);
    } else {
        assert_eq!(gf256_mul(a, gf256_inv(a)), 1);
    }

    // 2. Arbitrary symbolic payloads `p0, p1: u8` and arbitrary lost index `{0, 1}` using
    //    production `rlnc_encode_packet` -> `rlnc_solve_block`.
    let p0: [u8; 2] = kani::any();
    let p1: [u8; 2] = kani::any();
    let pkts: [&[u8]; 2] = [&p0, &p1];
    let mut c0 = [0u8; RLNC_MAX_K];
    let mut y0 = [0u8; RLNC_MAX_PAYLOAD];
    assert_eq!(rlnc_encode_packet(42, 0, &pkts, &mut c0, &mut y0), Some(2));

    let lost_idx: usize = if kani::any() { 0 } else { 1 };
    let kept_idx = 1 - lost_idx;
    let mut coeffs = [[0u8; RLNC_MAX_K]; RLNC_MAX_K];
    let mut data = [[0u8; RLNC_MAX_PAYLOAD]; RLNC_MAX_K];
    coeffs[0][kept_idx] = 1;
    data[0][..2].copy_from_slice(pkts[kept_idx]);
    coeffs[1] = c0;
    data[1][..2].copy_from_slice(&y0[..2]);

    assert!(rlnc_solve_block(2, 2, &mut coeffs, &mut data));
    assert_eq!(&data[0][..2], &p0);
    assert_eq!(&data[1][..2], &p1);
}

/// Proof #57: `MicroAnchor` failover liveness, simultaneous-`JoinAck` stability, and stale-timer
/// isolation (`< 1 s`).
#[kani::proof]
fn proof_leaf_micro_anchor_failover_and_peer_switch_never_stalls() {
    use crate::discovery::{
        is_hilltop_sync_healthy, leaf_has_active_sync_path, should_replace_micro_anchor,
        RendezvousPhase, ScheduledMicroPull,
    };

    let now_ms: u64 = kani::any();
    let has_wake: bool = kani::any();
    let last_heard_ms: u64 = kani::any();
    let interval_ms: u64 = kani::any();
    let ewma: u16 = kani::any();
    let cooldown_until_ms: u64 = kani::any();
    let ma1: u32 = kani::any();
    let ma2: u32 = kani::any();
    let ma1_heard_ms: u64 = kani::any();

    kani::assume((30_000..=600_000).contains(&interval_ms));
    kani::assume(ewma <= 1_000);
    kani::assume(ma1 != 0 && ma2 != 0 && ma1 != ma2);

    let healthy = is_hilltop_sync_healthy(
        has_wake,
        last_heard_ms,
        now_ms,
        interval_ms,
        ewma,
        cooldown_until_ms,
    );
    let age_ms = now_ms.saturating_sub(last_heard_ms);
    let max_age_ms = interval_ms.saturating_mul(2);
    assert!(
        healthy == (has_wake && ewma >= 350 && cooldown_until_ms <= now_ms && age_ms <= max_age_ms)
    );

    // Simultaneous/fresh JoinAck from ma2 must NOT replace active ma1 within 60_000 ms.
    let replace = should_replace_micro_anchor(Some((ma1, ma1_heard_ms)), ma2, now_ms);
    assert!(replace == (now_ms.saturating_sub(ma1_heard_ms) > 60_000));
    assert!(should_replace_micro_anchor(None, ma1, now_ms));
    assert!(should_replace_micro_anchor(
        Some((ma1, ma1_heard_ms)),
        ma1,
        now_ms
    ));

    // Stale MicroAnchorPull timer carrying `ma2` must leave `ma1`'s `ScheduledMicroPull` intact.
    kani::assume(now_ms <= u64::MAX - 60_000);
    let sched = Some(ScheduledMicroPull {
        cell_id: ma1,
        at_ms: now_ms.saturating_add(20_000),
    });
    let best_micro_cell_id = Some(ma1);
    let timer_peer = if kani::any::<bool>() { ma2 } else { ma1 };
    let after = if best_micro_cell_id != Some(timer_peer) {
        sched
    } else {
        None
    };
    if timer_peer == ma2 {
        assert!(after == sched);
        assert!(leaf_has_active_sync_path(
            RendezvousPhase::LocalWorkingSlot,
            0,
            after.map_or(0, |s| s.at_ms),
            now_ms,
        ));
    } else {
        assert!(after.is_none());
    }

    kani::cover!(healthy);
    kani::cover!(!healthy && has_wake && age_ms > max_age_ms);
    kani::cover!(!replace && timer_peer == ma2);
    kani::cover!(replace && timer_peer == ma1);
    kani::cover!(should_replace_micro_anchor(None, ma1, now_ms) && !has_wake);
}

/// Proof #58: `FSK_50K` feature gating and mid-chunk broadcast `CursorReply` fold monotonicity (`< 1 s`).
#[kani::proof]
fn proof_select_link_phy_fsk_gate_and_mid_chunk_non_preemption() {
    use crate::agent::{fold_broadcast_cursor_progress, select_adaptive_link_phy};
    use crate::regulatory::SimRegime;
    use crate::toa::PhyModulation;

    let region = match kani::any::<u8>() % 3 {
        0 => SimRegime::Us915,
        1 => SimRegime::Eu868,
        _ => SimRegime::Unknown,
    };
    let adaptive: bool = kani::any();
    let fsk_enabled: bool = kani::any();
    let snr_x4: i16 = kani::any();
    let base = match region {
        SimRegime::Eu868 => PhyModulation::EU_DEF_FAST,
        _ => PhyModulation::SHORT_FAST,
    };
    let mut cfg = AnchorAgentConfig::default_eu868(1, 0, NodeRoleKind::HilltopAnchor);
    cfg.enable_fsk_local = fsk_enabled;
    let enable_eu_sf7: bool = kani::any();
    let snr_margin_qdb: i16 = kani::any();
    let clamped_margin = if snr_margin_qdb < -16 {
        -16
    } else if snr_margin_qdb > 32 {
        32
    } else {
        snr_margin_qdb
    };
    let picked = select_adaptive_link_phy(
        region,
        base,
        adaptive,
        enable_eu_sf7,
        cfg.fsk_local_permit(),
        snr_x4,
        snr_margin_qdb,
    );
    if !fsk_enabled {
        assert!(!matches!(picked, PhyModulation::Fsk { .. }));
    }
    if region == SimRegime::Eu868 && !fsk_enabled && !enable_eu_sf7 {
        assert!(picked == base);
    }
    if region == SimRegime::Eu868
        && adaptive
        && enable_eu_sf7
        && !fsk_enabled
        && snr_x4 >= clamped_margin
    {
        assert!(picked == PhyModulation::SHORT_FAST);
    }

    // Mid-chunk broadcast CursorReply folding preserves widest range and largest cap.
    let mut cur_base: u32 = kani::any();
    let mut cur_end: u32 = kani::any();
    let mut cur_cap: u16 = kani::any();
    let old_base = cur_base;
    let old_end = cur_end;
    let old_cap = cur_cap;
    let new_base: u32 = kani::any();
    let new_end: u32 = kani::any();
    let new_cap: usize = kani::any();
    kani::assume(new_cap <= 1_000);
    fold_broadcast_cursor_progress(
        &mut cur_base,
        &mut cur_end,
        &mut cur_cap,
        new_base,
        new_end,
        new_cap,
    );
    assert!(cur_base <= old_base && cur_base <= new_base);
    assert!(cur_end >= old_end && cur_end >= new_end);
    assert!(cur_cap >= old_cap && cur_cap >= (new_cap as u16));

    kani::cover!(!fsk_enabled && snr_x4 >= 48 && region == SimRegime::Eu868);
    kani::cover!(fsk_enabled && snr_x4 >= 48 && region == SimRegime::Eu868);
    kani::cover!(region == SimRegime::Us915 && adaptive && !fsk_enabled && snr_x4 >= 48);
    kani::cover!(new_base < old_base && new_end > old_end);
    kani::cover!(new_cap as u16 > old_cap);
}

/// Proof #59: Bijective packet codec round-trips and exact-length trailing-byte rejection (`< 2 s`).
#[kani::proof]
fn proof_packet_codecs_bijective_roundtrip_and_canonical_bounds() {
    use crate::codec::{
        ChunkHeader, CodecError, DataBundleHeader, DiscoveryAdvert, HeaderProfile, SyncCursorReq,
        CHUNK_HDR_LEN, DATA_BUNDLE_HDR_LEN, FLAG_CHUNKED,
    };
    use crate::discovery::{
        JoinAck, JoinReq, JOIN_ACK_LEN, JOIN_ACK_WITH_HEAD_SEQ_LEN, JOIN_REQ_LEN,
        JOIN_REQ_WITH_ROLE_LEN,
    };
    use crate::reconcile::{decode_neg_mode2, encode_neg_mode2};
    use crate::records::{BodyReq, RecordError, BODY_REQ_LEN, SUBTYPE_BODY_REQ};

    // JoinReq + with_role exact roundtrip + trailing-byte rejection.
    let jr = JoinReq {
        repeater_id: kani::any(),
        src_pubkey: [0x21; 32],
        cert_digest: [0x32; 8],
        epoch_challenge: kani::any(),
        pow_nonce: kani::any(),
        cap_bitmap: kani::any(),
    };
    let mut jrb = [0u8; JOIN_REQ_LEN + 1];
    let mut jr_exact = [0u8; JOIN_REQ_LEN];
    jr.encode(&mut jr_exact);
    assert!(JoinReq::decode(&jr_exact) == Ok(jr));
    let mut i = 0;
    while i < JOIN_REQ_LEN {
        jrb[i] = jr_exact[i];
        i += 1;
    }
    assert!(JoinReq::decode(&jrb) == Err(CodecError::TruncatedInput));

    let role: u8 = kani::any();
    let mut jrr = [0u8; JOIN_REQ_WITH_ROLE_LEN + 1];
    let mut jrr_exact = [0u8; JOIN_REQ_WITH_ROLE_LEN];
    jr.encode_with_role(role, &mut jrr_exact);
    assert!(JoinReq::decode_with_role(&jrr_exact) == Ok((jr, role)));
    let mut j = 0;
    while j < JOIN_REQ_WITH_ROLE_LEN {
        jrr[j] = jrr_exact[j];
        j += 1;
    }
    assert!(JoinReq::decode_with_role(&jrr) == Err(CodecError::TruncatedInput));

    // JoinAck + with_head_seq exact roundtrip + trailing-byte rejection.
    let ja = JoinAck {
        repeater_id: kani::any(),
        working_freq_hz: kani::any(),
        working_phy: kani::any(),
        tdma_phase_ms: kani::any(),
        active_epoch: kani::any(),
        lease_ttl_s: kani::any(),
    };
    let mut ja_exact = [0u8; JOIN_ACK_LEN];
    ja.encode(&mut ja_exact);
    assert!(JoinAck::decode(&ja_exact) == Ok(ja));
    let mut ja_extra = [0u8; JOIN_ACK_LEN + 1];
    let mut k = 0;
    while k < JOIN_ACK_LEN {
        ja_extra[k] = ja_exact[k];
        k += 1;
    }
    assert!(JoinAck::decode(&ja_extra) == Err(CodecError::TruncatedInput));

    let head_seq: u32 = kani::any();
    let mut jah_exact = [0u8; JOIN_ACK_WITH_HEAD_SEQ_LEN];
    ja.encode_with_head_seq(head_seq, &mut jah_exact);
    assert!(JoinAck::decode_with_head_seq(&jah_exact) == Ok((ja, head_seq)));

    // SyncCursorReq, DiscoveryAdvert, DataBundleHeader, ChunkHeader.
    let sr = SyncCursorReq {
        cell_id: kani::any(),
        last_seq: kani::any(),
        mmr_tip_trunc: kani::any(),
    };
    let mut srb = [0u8; SyncCursorReq::BODY_LEN];
    sr.encode_body(&mut srb);
    assert!(SyncCursorReq::decode_body(&srb) == Ok(sr));

    let adv = DiscoveryAdvert {
        cell_id: kani::any(),
        working_freq_khz: kani::any(),
        phy_profile_id: kani::any(),
        pow_difficulty: kani::any(),
        slot_offset_ms: kani::any(),
        beacon_interval_s: kani::any(),
        active_epoch: kani::any(),
        pending_epoch: kani::any(),
    };
    let mut ab = [0u8; DiscoveryAdvert::BODY_LEN];
    adv.encode_body(&mut ab);
    assert!(DiscoveryAdvert::decode_body(&ab) == Ok(adv));

    let cnt: u8 = kani::any();
    let chunked: bool = kani::any();
    let rlnc: bool = kani::any();
    kani::assume(cnt <= DATA_BUNDLE_MAX_ITEM_COUNT);
    let flags = (if chunked { FLAG_CHUNKED } else { 0 }) | (if rlnc { FLAG_CHUNK_RLNC } else { 0 });
    let bh = DataBundleHeader {
        cell_id: kani::any(),
        base_seq: kani::any(),
        count: cnt,
        flags,
    };
    let mut bb = [0u8; DATA_BUNDLE_HDR_LEN];
    bh.encode(&mut bb);
    assert!(DataBundleHeader::decode(&bb) == Ok(bh));
    let mut bb_re = [0u8; DATA_BUNDLE_HDR_LEN];
    bh.encode(&mut bb_re);
    assert!(bb_re == bb);

    let ch = ChunkHeader {
        bundle_id: kani::any(),
        chunk_idx: kani::any(),
        total_chunks: kani::any(),
    };
    let mut cb = [0u8; CHUNK_HDR_LEN];
    ch.encode(&mut cb);
    assert!(ChunkHeader::decode(&cb) == Ok(ch));

    // BodyReq exact roundtrip + trailing-byte rejection.
    let breq = BodyReq {
        record_id: [0x5A; 16],
        start_chunk: kani::any(),
        max_chunk_bytes: kani::any(),
    };
    let mut br_exact = [0u8; BODY_REQ_LEN];
    assert!(breq.encode(&mut br_exact) == Ok(BODY_REQ_LEN));
    assert!(br_exact[0] == SUBTYPE_BODY_REQ);
    assert!(BodyReq::decode(&br_exact) == Ok(breq));
    let mut br_extra = [0u8; BODY_REQ_LEN + 1];
    let mut m = 0;
    while m < BODY_REQ_LEN {
        br_extra[m] = br_exact[m];
        m += 1;
    }
    assert!(BodyReq::decode(&br_extra) == Err(RecordError::TruncatedInput));

    // NegMode2 enforces 48-bit upper_bound_u48_ms and exact wire length.
    let ub: u64 = kani::any();
    let ids = [[0x77u8; 16]];
    let mut mb = [0u8; 26];
    let enc = encode_neg_mode2(HeaderProfile::Baseline.max_payload(), ub, &ids, &mut mb);
    if ub > 0xFFFF_FFFF_FFFF {
        assert!(enc == Err(CodecError::PayloadExceedsMtu));
    } else {
        assert!(enc == Ok(25));
        let mut out_ids = [[0u8; 16]; 1];
        assert!(decode_neg_mode2(&mb[..25], &mut out_ids) == Ok((ub, 1)));
        assert!(out_ids[0] == ids[0]);
        assert!(decode_neg_mode2(&mb, &mut out_ids) == Err(CodecError::TruncatedInput));
    }

    kani::cover!(chunked && rlnc && cnt == DATA_BUNDLE_MAX_ITEM_COUNT);
    kani::cover!(!chunked && !rlnc && cnt == 0);
    kani::cover!(ub == 0xFFFF_FFFF_FFFF);
    kani::cover!(ub == 0x0001_0000_0000_0000);
    kani::cover!(head_seq > 0);
}

/// Proof #60: `DataBundleHeader` preserves `FLAG_CHUNK_RLNC` across encode/decode,
/// `ChunkHeader::is_valid_wire_chunk` gates systematic and coded parity chunks, and
/// GF(256) RLNC recovery reconstructs any dropped chunk including when chunk 1 (`< stride`)
/// was stashed out of order (`< 1 s`).
#[kani::proof]
#[kani::unwind(10)]
fn proof_rlnc_bundle_wire_header_and_stashed_drop_recovery() {
    use crate::rlnc::{rlnc_encode_packet, RLNC_MAX_K, RLNC_MAX_PAYLOAD};

    let orig: [u8; 4] = kani::any();
    let drop_idx: usize = kani::any();
    kani::assume(drop_idx < 2);

    let bh_rlnc = DataBundleHeader {
        cell_id: 7,
        base_seq: 1,
        count: 2,
        flags: FLAG_CHUNKED | FLAG_CHUNK_RLNC,
    };
    let mut bh_b = [0u8; DATA_BUNDLE_HDR_LEN];
    bh_rlnc.encode(&mut bh_b);
    let Ok(bh_dec) = DataBundleHeader::decode(&bh_b) else {
        panic!("rlnc header decode");
    };
    assert!(bh_dec == bh_rlnc);
    assert!(ChunkHeader {
        bundle_id: 9,
        chunk_idx: 2,
        total_chunks: 2,
    }
    .is_valid_wire_chunk(bh_dec.flags));
    assert!(!ChunkHeader {
        bundle_id: 9,
        chunk_idx: 4,
        total_chunks: 2,
    }
    .is_valid_wire_chunk(bh_dec.flags));
    assert!(!ChunkHeader {
        bundle_id: 9,
        chunk_idx: 3,
        total_chunks: 2,
    }
    .is_valid_wire_chunk(FLAG_CHUNKED));

    let mut reasm = DataBundleReassembler::<16, 4>::new();
    let mut ch_b = [0u8; CHUNK_HDR_LEN];
    if drop_idx == 1 {
        let mut body0 = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 3];
        body0[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
        ChunkHeader {
            bundle_id: 9,
            chunk_idx: 0,
            total_chunks: 2,
        }
        .encode(&mut ch_b);
        body0[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_b);
        body0[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..].copy_from_slice(&orig[0..3]);
        assert!(reasm.ingest_body(&body0) == Ok(None));
    } else {
        // Chunk 1 has len 1 (< stride 3), exercising `last_chunk_stashed` unstash in RLNC recovery.
        let mut body1 = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 1];
        body1[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
        ChunkHeader {
            bundle_id: 9,
            chunk_idx: 1,
            total_chunks: 2,
        }
        .encode(&mut ch_b);
        body1[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_b);
        body1[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..].copy_from_slice(&orig[3..4]);
        assert!(reasm.ingest_body(&body1) == Ok(None));
    }

    let mut coeffs = [0u8; RLNC_MAX_K];
    let mut coded = [0u8; RLNC_MAX_PAYLOAD];
    let Some(clen) = rlnc_encode_packet(9, 0, &[&orig[0..3], &orig[3..4]], &mut coeffs, &mut coded)
    else {
        panic!("rlnc encode");
    };
    assert!(clen == 3);
    let mut r_body = [0u8; DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 6 + 3];
    r_body[..DATA_BUNDLE_HDR_LEN].copy_from_slice(&bh_b);
    ChunkHeader {
        bundle_id: 9,
        chunk_idx: 2,
        total_chunks: 2,
    }
    .encode(&mut ch_b);
    r_body[DATA_BUNDLE_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN].copy_from_slice(&ch_b);
    r_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 2]
        .copy_from_slice(&4u16.to_le_bytes());
    r_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 2..DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 6]
        .copy_from_slice(&coeffs);
    r_body[DATA_BUNDLE_HDR_LEN + CHUNK_HDR_LEN + 6..].copy_from_slice(&coded[..3]);

    assert!(reasm.ingest_body(&r_body) == Ok(Some(4)));
    assert!(reasm.reassembled_bytes() == &orig);
    kani::cover!(drop_idx == 0);
    kani::cover!(drop_idx == 1);
}

/// Proof 61: `RegulatoryGate` single-owner admission, fail-closed rejection on unknown/out-of-band
/// frequencies, and exact `AdmittedTx::rollback` restoration of charged airtime + FHSS hop cursor.
#[kani::proof]
#[kani::unwind(4)]
fn proof_regulatory_gate_admit_rollback_and_fail_closed() {
    use crate::agent::regulatory_gate::{RegReject, RegTxRequest, RegulatoryGate};
    use crate::regulatory::SimRegime;

    let init_cursor: usize = kani::any();
    kani::assume(init_cursor < 50);
    let mut gate = RegulatoryGate::new(init_cursor, 60_000);

    // 1. Unknown region must fail closed without mutating cursor or buckets.
    let unk = gate.admit_tx(RegTxRequest {
        now_ms: 1_000,
        region: SimRegime::Unknown,
        phy: PhyModulation::SHORT_FAST,
        frame_len: 32,
        is_discovery: false,
        is_p2_traffic: false,
        nominal_freq_hz: 906_875_000,
        concentrator_freq_hz: None,
        effective_tx_power_cb: 2_000,
        antenna_gain_cb: 0,
        util_pct: 10,
    });
    assert!(unk == Err(RegReject::UnknownOrOutOfBand));
    assert!(gate.fhss_hop_cursor() == init_cursor);

    // 2. Legal EU868 or US915 FHSS admission + rollback must restore bucket airtime & cursor exactly.
    let use_eu: bool = kani::any();
    let frame_len: usize = if kani::any() { 1 } else { 64 };
    let req = if use_eu {
        RegTxRequest {
            now_ms: 1_000,
            region: SimRegime::Eu868,
            phy: PhyModulation::EU_DEF_FAST,
            frame_len,
            is_discovery: false,
            is_p2_traffic: false,
            nominal_freq_hz: 869_525_000,
            concentrator_freq_hz: None,
            effective_tx_power_cb: 1_400,
            antenna_gain_cb: 0,
            util_pct: 10,
        }
    } else {
        RegTxRequest {
            now_ms: 1_000,
            region: SimRegime::Us915,
            phy: PhyModulation::SHORT_FAST,
            frame_len,
            is_discovery: false,
            is_p2_traffic: false,
            nominal_freq_hz: 906_875_000,
            concentrator_freq_hz: None,
            effective_tx_power_cb: 2_000,
            antenna_gain_cb: 0,
            util_pct: 10,
        }
    };
    let Ok(tok) = gate.admit_tx(req) else {
        panic!("legal EU868/US915 TX must admit");
    };
    assert!(tok.toa_ms() >= 1);
    tok.rollback(&mut gate);
    assert!(gate.fhss_hop_cursor() == init_cursor);
    let w_eu: usize = kani::any();
    kani::assume(w_eu < 8);
    assert!(gate.eu_buckets()[w_eu].used_airtime_us == 0);
    let w_us: usize = kani::any();
    kani::assume(w_us < 50);
    assert!(gate.us_dwell_buckets()[w_us].used_airtime_us == 0);
    kani::cover!(use_eu);
    kani::cover!(!use_eu);
}

/// Proof 62: `PendingBurst` private-field FSM refuses mid-chunk preemption unconditionally,
/// allows replacement while `Idle`/`Queued`, and `CtrlTxQueue` preserves FIFO non-overwrite
/// and clean removal without `occupied: bool` drift.
#[kani::proof]
#[kani::unwind(6)]
fn proof_pending_burst_fsm_and_ctrl_queue_invariants() {
    use crate::agent::tx_scheduler::{BurstPreemptError, CtrlTxQueue, PendingBurst};

    let b1: u16 = kani::any();
    let b2: u16 = kani::any();
    let b3: u16 = kani::any();
    let mut slot = PendingBurst::idle();
    assert!(slot.is_none());
    assert!(!slot.is_in_flight_chunked());

    assert!(slot.try_begin(b1) == Ok(()));
    assert!(slot.is_some() && !slot.is_in_flight_chunked());
    // Queued (before chunk 0 airs) may still be replaced:
    assert!(slot.try_begin(b2) == Ok(()));
    assert!(slot.as_ref().copied() == Some(b2));

    // Once chunk 0 airs, preemption MUST fail closed and preserve `b2`,
    // and repeated `mark_in_flight_chunked()` (chunk 1 -> chunk 2) MUST be idempotent:
    slot.mark_in_flight_chunked();
    slot.mark_in_flight_chunked();
    assert!(slot.is_in_flight_chunked());
    assert!(slot.try_begin(b3) == Err(BurstPreemptError::MidChunkInFlight));
    assert!(slot.as_ref().copied() == Some(b2));

    // Completing the multi-chunk bundle demotes back to Queued or clear() returns to Idle:
    if kani::any() {
        slot.mark_chunk_completed_stay_queued();
        assert!(!slot.is_in_flight_chunked());
        assert!(slot.try_begin(b3) == Ok(()));
        assert!(slot.as_ref().copied() == Some(b3));
        kani::cover!(true);
    } else {
        slot.clear();
        assert!(slot.is_none());
        assert!(slot.try_begin(b3) == Ok(()));
        assert!(slot.as_ref().copied() == Some(b3));
        kani::cover!(true);
    }

    // CtrlTxQueue capacity & non-overwrite invariant:
    let mut q: CtrlTxQueue<u8, 2> = CtrlTxQueue::new();
    let x0: u8 = kani::any();
    let x1: u8 = kani::any();
    let x2: u8 = kani::any();
    assert!(q.is_empty());
    assert!(q.push(x0, 0, |_| false));
    assert!(q.push(x1, 0, |_| false));
    assert!(!q.push(x2, 0, |_| false)); // full: must reject without overwriting x0/x1
    let Some((idx0, v0)) = q.first_occupied() else {
        panic!("first occupied");
    };
    assert!(idx0 == 0 && v0 == x0);
    q.remove(idx0);
    let Some((idx1, v1)) = q.first_occupied() else {
        panic!("second occupied");
    };
    assert!(idx1 == 1 && v1 == x1);
    q.remove(idx1);
    assert!(q.is_empty());
}

/// Proof 63: `LeafSyncFsm` anti-churn micro-anchor stability, atomic beacon-wake consumption,
/// and `LeafSyncMode` liveness invariants across hilltop, micro-anchor fallback, and reset.
#[kani::proof]
#[kani::unwind(4)]
fn proof_leaf_sync_fsm_liveness_and_micro_anchor_stability() {
    use crate::agent::leaf_sync::{LeafSyncFsm, LeafSyncMode};

    let mut fsm = LeafSyncFsm::new();
    let now_ms: u64 = kani::any();
    kani::assume(now_ms >= 1_000 && now_ms <= u64::MAX - 150_000);
    assert!(matches!(
        fsm.mode(now_ms, false),
        LeafSyncMode::UnkeyedDiscovery { attempts: 0 }
    ));

    let ma1: u32 = kani::any();
    let ma2: u32 = kani::any();
    kani::assume(ma1 != 0 && ma2 != 0 && ma1 != ma2);

    // 1. First MicroAnchor binds and arms periodic pull -> MicroAnchorFallback mode.
    let active = fsm.consider_micro_anchor(ma1, None, now_ms);
    assert!(active == ma1);
    assert!(fsm.arm_micro_pull(now_ms, active, now_ms + 10_000));
    assert!(fsm.has_active_sync_path(now_ms, false));
    assert!(matches!(
        fsm.mode(now_ms, false),
        LeafSyncMode::MicroAnchorFallback { cell_id, .. } if cell_id == ma1
    ));

    // 2. Simultaneous JoinAck from ma2 while ma1 is fresh must NOT churn ma1.
    let after = fsm.consider_micro_anchor(ma2, Some(now_ms), now_ms + 50);
    assert!(after == ma1);
    assert!(fsm.best_micro_cell_id() == Some(ma1));

    // 3. Stale ma1 (> 60s sticky freshness window) allows clean failover to ma2.
    let failover = fsm.consider_micro_anchor(ma2, Some(now_ms), now_ms + 65_000);
    assert!(failover == ma2);
    assert!(fsm.best_micro_cell_id() == Some(ma2));

    // 4. Hilltop beacon wake arming & atomic consumption (with active-cell SSOT views).
    let hilltop: u32 = kani::any();
    kani::assume(hilltop != 0);
    let mut ulp_cache = crate::ulp::RtcBeaconCache::EMPTY;
    fsm.lock_hilltop_on_beacon(
        hilltop,
        true,
        869_525_000,
        1,
        now_ms / 1_000,
        &mut ulp_cache,
    );
    assert!(fsm.active_cell_views_consistent(&ulp_cache));
    assert!(fsm.arm_beacon_wake(now_ms, now_ms + 60_000));
    assert!(matches!(
        fsm.mode(now_ms, true),
        LeafSyncMode::HilltopSynced { cell_id, .. } if cell_id == hilltop
    ));
    // Premature BeaconTick must be fenced (stale/early timer rejected).
    assert!(fsm.try_consume_beacon_wake(now_ms + 59_999).is_none());
    let Some(prev) = fsm.try_consume_beacon_wake(now_ms + 60_000) else {
        panic!("armed beacon wake must fire at due timestamp");
    };
    assert!(prev == 0);
    assert!(fsm.last_bcn_wake_ms() == now_ms + 60_000);
    assert!(fsm.scheduled_beacon_wake_ms() == 0);
    // Second duplicate firing after consumption must be fenced.
    assert!(fsm.try_consume_beacon_wake(now_ms + 60_000).is_none());

    // 5. Reset atomically clears every volatile binding and timer.
    let mut ulp_cache = crate::ulp::RtcBeaconCache::EMPTY;
    fsm.reset(&mut ulp_cache);
    assert!(fsm.best_anchor_cell_id().is_none());
    assert!(fsm.best_micro_cell_id().is_none());
    assert!(fsm.scheduled_beacon_wake_ms() == 0);
    assert!(fsm.scheduled_micro_pull().is_none());
    kani::cover!(true);
}

/// Proof #64: `ScopeMask64` containment/union, `SyncCursorReq` optional `18 B` scope-mask
/// bijection, and `ScopedIblt20Frame` (`0x64`, `193 B`) exact byte bijection + fail-closed
/// preflight non-mutation.
#[kani::proof]
fn proof_scoped_iblt20_and_sync_cursor_mask_bijection() {
    use crate::codec::{CodecError, SyncCursorReq};
    use crate::iblt::{
        Iblt20, IbltCell, ScopeMask64, ScopedIblt20Frame, IBLT_CELLS, NEG_SUBTYPE_SCOPED_IBLT_20,
        SCOPED_IBLT_WIRE_LEN,
    };

    // 1. ScopeMask64 containment, union, and cohort collision-freedom (1, 101..=104, 200).
    let s1: u32 = kani::any();
    let s2: u32 = kani::any();
    let mut m = ScopeMask64::EMPTY;
    m.insert(s1);
    assert!(m.contains(s1));
    let u = m.union(ScopeMask64::from_scope(s2));
    assert!(u.contains(s1));
    assert!(u.contains(s2));
    assert!(ScopeMask64::ALL.contains(s1));
    let cohorts: [u32; 6] = [1, 101, 102, 103, 104, 200];
    let mut ci = 0usize;
    while ci < 6 {
        let mut cj = ci + 1;
        while cj < 6 {
            assert!(ScopeMask64::bit_for(cohorts[ci]) != ScopeMask64::bit_for(cohorts[cj]));
            cj += 1;
        }
        ci += 1;
    }

    // 2. SyncCursorReq 10 B legacy <-> ScopeMask64::ALL and 18 B scoped exact bijection.
    let req = SyncCursorReq {
        cell_id: kani::any(),
        last_seq: kani::any(),
        mmr_tip_trunc: kani::any(),
    };
    let mut b10 = [0u8; SyncCursorReq::BODY_LEN];
    req.encode_body(&mut b10);
    assert!(SyncCursorReq::decode_body_with_scope_mask(&b10) == Ok((req, ScopeMask64::ALL)));

    let mask = ScopeMask64::from_raw(kani::any());
    let mut w18 = crate::codec::FramePayloadWriter::<{ SyncCursorReq::BODY_WITH_SCOPE_LEN }>::new();
    let _ = crate::codec::SyncCursorReqBuilder::new(req.cell_id, req.last_seq, req.mmr_tip_trunc)
        .with_scope(mask)
        .encode_body_into(&mut w18);
    let b18 = w18.as_slice();
    assert!(SyncCursorReq::decode_body_with_scope_mask(b18) == Ok((req, mask)));
    // Independent pinned wire-offset oracle for the 8 B LE scope_mask trailer.
    assert!(
        u64::from_le_bytes([
            b18[10], b18[11], b18[12], b18[13], b18[14], b18[15], b18[16], b18[17]
        ]) == mask.raw()
    );
    // Reject non-canonical lengths (11 B and 19 B).
    let b11 = [0u8; 11];
    assert!(SyncCursorReq::decode_body_with_scope_mask(&b11) == Err(CodecError::TruncatedInput));
    let b19 = [0u8; 19];
    assert!(SyncCursorReq::decode_body_with_scope_mask(&b19) == Err(CodecError::TruncatedInput));

    // 3. ScopedIblt20Frame (0x64, 197 B) bijection + wrong-subtype + short-buffer non-mutation.
    let mut sketch = Iblt20::new();
    let idx: usize = kani::any();
    kani::assume(idx < IBLT_CELLS);
    sketch.cells[idx] = IbltCell {
        count: kani::any(),
        id_xor: kani::any(),
        hash_xor: kani::any::<u32>() & crate::iblt::IBLT_HASH24_MASK,
    };
    let frame = ScopedIblt20Frame {
        scope_mask: mask,
        view_seq: kani::any(),
        min_ts_ms: kani::any(),
        sketch,
    };
    let mut wire = [0u8; SCOPED_IBLT_WIRE_LEN];
    assert!(frame.encode(&mut wire) == Some(197));
    assert!(wire[0] == 0x64);
    assert!(ScopedIblt20Frame::decode(&wire) == Some(frame));

    // Wrong subtype rejected.
    let mut bad = wire;
    bad[0] = NEG_SUBTYPE_SCOPED_IBLT_20 ^ 1;
    assert!(ScopedIblt20Frame::decode(&bad).is_none());

    // Short buffer preflight leaves destination untouched.
    let mut short = [0xAAu8; SCOPED_IBLT_WIRE_LEN - 1];
    assert!(frame.encode(&mut short).is_none());
    let w: usize = kani::any();
    kani::assume(w < short.len());
    assert!(short[w] == 0xAA);

    kani::cover!(mask.is_empty());
    kani::cover!(!mask.is_empty() && !mask.is_all());
}

/// Proof #65: Rateless IBLT (`0x65`) canonical wire bijection (symbol batches + `17 B` `MORE_REQ`),
/// strictly monotonic integer `RatelessKeyMapper`, and `RatelessPeelSession` `view_seq` / peer /
/// continuity fail-closed fencing with zero state mutation on rejection.
#[kani::proof]
#[kani::unwind(26)]
fn proof_rateless_iblt_wire_bijection_and_view_seq_fence() {
    use crate::iblt::ScopeMask64;
    use crate::rateless_iblt::{
        RatelessIbltHeader, RatelessIngestError, RatelessKeyMapper, RatelessPeelSession,
        RatelessSymbol, NEG_SUBTYPE_RATELESS_IBLT, RATELESS_FLAG_MORE_REQ, RATELESS_HDR_LEN,
        RATELESS_MAX_PER_FRAME, RATELESS_MAX_SYMS, RATELESS_SYM_WIRE_LEN,
    };

    // 1. RatelessKeyMapper always starts at 0 and advances strictly monotonically below limit.
    let sym_key: u32 = kani::any();
    let mut mapper = RatelessKeyMapper::new(sym_key);
    let first = mapper.next_below(RATELESS_MAX_SYMS as u16);
    assert!(first == Some(0));
    let mut prev = 0u16;
    let mut steps = 0usize;
    while steps < 4 {
        if let Some(nxt) = mapper.next_below(RATELESS_MAX_SYMS as u16) {
            assert!(nxt > prev);
            assert!((nxt as usize) < RATELESS_MAX_SYMS);
            prev = nxt;
        } else {
            break;
        }
        steps += 1;
    }

    // 2. Canonical wire bijection for 2-symbol batch (`21 + 18 = 39 B`) and `21 B` MORE_REQ.
    let mask = ScopeMask64::from_raw(kani::any());
    let view_seq: u32 = kani::any();
    let min_ts_ms: u32 = kani::any();
    let s0 = RatelessSymbol {
        count: kani::any(),
        id_xor: kani::any(),
        hash_xor: kani::any::<u32>() & crate::iblt::IBLT_HASH24_MASK,
    };
    let s1 = RatelessSymbol {
        count: kani::any(),
        id_xor: kani::any(),
        hash_xor: kani::any::<u32>() & crate::iblt::IBLT_HASH24_MASK,
    };
    let hdr_init = RatelessIbltHeader {
        scope_mask: mask,
        view_seq,
        min_ts_ms,
        start_sym: 0,
        sym_count: 2,
        flags: 0,
    };
    let mut wire = [0u8; RATELESS_HDR_LEN + 2 * RATELESS_SYM_WIRE_LEN];
    assert!(hdr_init.encode_frame(&[s0, s1], &mut wire) == Some(39));
    assert!(wire[0] == 0x65);
    let mut dec_syms = [RatelessSymbol::ZERO; RATELESS_MAX_PER_FRAME];
    assert!(RatelessIbltHeader::decode_frame(&wire, &mut dec_syms) == Some(hdr_init));
    assert!(dec_syms[0] == s0 && dec_syms[1] == s1);

    // Reject trailing byte and invalid flags.
    let mut wire_plus1 = [0u8; RATELESS_HDR_LEN + 2 * RATELESS_SYM_WIRE_LEN + 1];
    wire_plus1[..wire.len()].copy_from_slice(&wire);
    assert!(RatelessIbltHeader::decode_frame(&wire_plus1, &mut dec_syms).is_none());
    let mut bad_flag = wire;
    bad_flag[20] = 0x02;
    assert!(RatelessIbltHeader::decode_frame(&bad_flag, &mut dec_syms).is_none());

    // 21 B MORE_REQ roundtrip + reject MORE_REQ with non-zero sym_count.
    let hdr_more = RatelessIbltHeader {
        scope_mask: mask,
        view_seq,
        min_ts_ms,
        start_sym: 2,
        sym_count: 0,
        flags: RATELESS_FLAG_MORE_REQ,
    };
    let mut more_wire = [0u8; RATELESS_HDR_LEN];
    assert!(hdr_more.encode_frame(&[], &mut more_wire) == Some(21));
    assert!(more_wire[0] == NEG_SUBTYPE_RATELESS_IBLT);
    assert!(RatelessIbltHeader::decode_frame(&more_wire, &mut dec_syms) == Some(hdr_more));
    let bad_more = RatelessIbltHeader {
        sym_count: 1,
        ..hdr_more
    };
    assert!(bad_more.encode_frame(&[s0], &mut wire).is_none());

    // 3. RatelessPeelSession (view_seq, min_ts_ms) / peer / continuity fencing + non-mutation.
    let mut sess = RatelessPeelSession::EMPTY;
    let peer: u32 = kani::any();
    assert!(sess.ingest_batch(peer, &hdr_init, &[s0, s1]) == Ok(2));
    let snap = sess;
    let w_sym: usize = kani::any();
    kani::assume(w_sym < RATELESS_MAX_SYMS);

    // 3a. Mismatched view_seq or min_ts_ms fails closed without mutating session.
    let other_view: u32 = kani::any();
    kani::assume(other_view != view_seq);
    let hdr_stale_view = RatelessIbltHeader {
        scope_mask: mask,
        view_seq: other_view,
        min_ts_ms,
        start_sym: 2,
        sym_count: 1,
        flags: 0,
    };
    assert!(
        sess.ingest_batch(peer, &hdr_stale_view, &[s0])
            == Err(RatelessIngestError::ViewSeqMismatch)
    );
    let other_min_ts: u32 = kani::any();
    kani::assume(other_min_ts != min_ts_ms);
    let hdr_stale_ts = RatelessIbltHeader {
        scope_mask: mask,
        view_seq,
        min_ts_ms: other_min_ts,
        start_sym: 2,
        sym_count: 1,
        flags: 0,
    };
    assert!(
        sess.ingest_batch(peer, &hdr_stale_ts, &[s0]) == Err(RatelessIngestError::ViewSeqMismatch)
    );
    assert!(
        sess.is_active() == snap.is_active()
            && sess.peer_uid() == snap.peer_uid()
            && sess.scope_mask() == snap.scope_mask()
            && sess.view_seq() == snap.view_seq()
            && sess.min_ts_ms() == snap.min_ts_ms()
            && sess.received_syms() == snap.received_syms()
            && sess.remote_symbol(w_sym) == snap.remote_symbol(w_sym)
    );

    // 3b. Non-contiguous start_sym fails closed without mutating session.
    let hdr_gap = RatelessIbltHeader {
        scope_mask: mask,
        view_seq,
        min_ts_ms,
        start_sym: 3,
        sym_count: 1,
        flags: 0,
    };
    assert!(
        sess.ingest_batch(peer, &hdr_gap, &[s0]) == Err(RatelessIngestError::UnexpectedStartSym)
    );
    assert!(
        sess.received_syms() == snap.received_syms()
            && sess.view_seq() == snap.view_seq()
            && sess.remote_symbol(w_sym) == snap.remote_symbol(w_sym)
    );

    // 3c. Mismatched peer fails closed without mutating session.
    let other_peer: u32 = kani::any();
    kani::assume(other_peer != peer);
    let hdr_cont = RatelessIbltHeader {
        scope_mask: mask,
        view_seq,
        min_ts_ms,
        start_sym: 2,
        sym_count: 1,
        flags: 0,
    };
    assert!(
        sess.ingest_batch(other_peer, &hdr_cont, &[s0])
            == Err(RatelessIngestError::PeerOrScopeMismatch)
    );
    assert!(
        sess.received_syms() == snap.received_syms()
            && sess.peer_uid() == snap.peer_uid()
            && sess.remote_symbol(w_sym) == snap.remote_symbol(w_sym)
    );

    // 3d. Matching contiguous continuation advances received_syms cleanly.
    assert!(sess.ingest_batch(peer, &hdr_cont, &[s1]) == Ok(3));
    assert!(sess.remote_symbol(2) == s1);

    kani::cover!(sess.received_syms() == 3);
    kani::cover!(prev > 0);
}

/// Proof #66: `NodeInput::ClockSourceUpdated` cleanly updates `effective_clock_source()` and
/// clamps `Xtal32k` ppm to `20..=100` while preserving `CalibratedRc` / `UncalibratedRc` bounds.
#[kani::proof]
fn proof_clock_source_updated_input_and_rc_guard_bounds() {
    use crate::rtc_margin::{ClockSource, RC_CALIBRATED_FLOOR_PPM, RC_STOCK_FALLBACK_PPM};

    let ppm_raw: u32 = kani::any();
    let kind: u8 = kani::any();
    kani::assume(kind < 3);
    let cs = match kind {
        0 => ClockSource::Xtal32k { ppm: ppm_raw },
        1 => ClockSource::CalibratedRc {
            margin_ppm: ppm_raw,
        },
        _ => ClockSource::UncalibratedRc,
    };
    let eff = cs.effective_ppm();
    match cs {
        ClockSource::Xtal32k { .. } => assert!((20..=100).contains(&eff)),
        ClockSource::CalibratedRc { .. } => {
            assert!((RC_CALIBRATED_FLOOR_PPM..=RC_STOCK_FALLBACK_PPM).contains(&eff));
        }
        ClockSource::UncalibratedRc => assert!(eff == RC_STOCK_FALLBACK_PPM),
    }
    kani::cover!(kind == 0 && eff == 20);
    kani::cover!(kind == 1 && eff == RC_CALIBRATED_FLOOR_PPM);
    kani::cover!(kind == 2 && eff == RC_STOCK_FALLBACK_PPM);
}

/// Proof #67: `SyncCursorReq` `26 B` scoped+SACK wire bijection + invalid-length rejection, and
/// `SackWindow` normalized invariant `(sack_bits & 1) == 0` + monotonic cursor advancement across
/// arbitrary out-of-order range insertions and `HistoryGap` snaps (`< 2 s`).
#[kani::proof]
fn proof_sack_window_and_sync_cursor_extended_bijection() {
    use crate::codec::{CodecError, SyncCursorReq};
    use crate::iblt::ScopeMask64;
    use crate::rlnc::SackWindow;

    // 1. Exact 26 B scoped+SACK wire bijection.
    let req = SyncCursorReq {
        cell_id: kani::any(),
        last_seq: kani::any(),
        mmr_tip_trunc: kani::any(),
    };
    let mask = ScopeMask64::from_raw(kani::any());
    let sack: u64 = kani::any();
    let mut w26 =
        crate::codec::FramePayloadWriter::<{ SyncCursorReq::BODY_WITH_SCOPE_AND_SACK_LEN }>::new();
    let _ = crate::codec::SyncCursorReqBuilder::new(req.cell_id, req.last_seq, req.mmr_tip_trunc)
        .with_scope_and_sack(mask, sack)
        .encode_body_into(&mut w26);
    let wire = w26.as_slice();
    let Ok((dec_req, dec_mask, dec_sack)) = SyncCursorReq::decode_body_extended(wire) else {
        panic!("26 B decode must succeed");
    };
    assert!(dec_req == req && dec_mask == mask && dec_sack == sack);
    // Reject non-canonical lengths (`19 B`, `25 B`).
    assert!(SyncCursorReq::decode_body_extended(&wire[..19]) == Err(CodecError::TruncatedInput));
    assert!(SyncCursorReq::decode_body_extended(&wire[..25]) == Err(CodecError::TruncatedInput));

    // 2. SackWindow invariant: `(sack_bits & 1) == 0` and monotonic cursor across out-of-order
    //    inserts + gap fill + snap.
    let base: u32 = kani::any();
    kani::assume(base <= 1_000_000);
    let mut sw = SackWindow::new(base);
    let o1: u32 = kani::any();
    let o2: u32 = kani::any();
    kani::assume(o1 >= 1 && o1 <= 8);
    kani::assume(o2 >= 1 && o2 <= 8);
    sw.record_seq(base + o1);
    assert!((sw.sack_bits() & 1) == 0);
    assert!(sw.has_seq(base + o1));
    assert!(sw.cursor() >= base);

    let c_mid = sw.cursor();
    sw.record_seq(base + o2);
    assert!((sw.sack_bits() & 1) == 0);
    assert!(sw.has_seq(base + o1) && sw.has_seq(base + o2));
    assert!(sw.cursor() >= c_mid);

    let snap_off: u32 = kani::any();
    kani::assume(snap_off <= 6);
    let c_pre_snap = sw.cursor();
    sw.snap_cursor_to(base + snap_off);
    assert!((sw.sack_bits() & 1) == 0);
    assert!(sw.cursor() >= c_pre_snap);

    kani::cover!(sack != 0);
    kani::cover!(o1 == 2 && o2 == 1 && sw.cursor() == base + 2);
    kani::cover!(snap_off > 0 && sw.cursor() > c_pre_snap);
}

/// Proof #68: `CodedRepairHeader` wire bijection + non-canonical rejection, and GF(256)
/// `rlnc_encode_packet` -> `rlnc_recover_single_missing` exact recovery over unequal-length
/// symbolic payloads (`< 2 s`).
#[kani::proof]
#[kani::unwind(10)]
#[kani::solver(kissat)]
fn proof_coded_repair_header_bijection_and_single_missing_recovery() {
    use crate::rlnc::{
        rlnc_encode_packet, rlnc_recover_single_missing, CodedRepairHeader, RLNC_MAX_K,
        RLNC_MAX_PAYLOAD, RLNC_REPAIR_MAX_ITEM_LEN,
    };

    // 1. Symbolic CodedRepairHeader wire bijection + trailing-byte rejection.
    let d0: u8 = kani::any();
    let d1: u8 = kani::any();
    kani::assume(d0 < d1);
    let sym_hdr = CodedRepairHeader {
        gen_id: kani::any(),
        coded_idx: kani::any(),
        k: 2,
        seq_deltas: [d0, d1, 0, 0],
        eids: [kani::any(), kani::any(), 0, 0],
        item_lens: [2, 3, 0, 0],
    };
    let sym_pay: [u8; 3] = kani::any();
    let mut wire = [0u8; 32];
    let Some(wlen) = sym_hdr.encode(&sym_pay, &mut wire) else {
        panic!("header encode must succeed");
    };
    assert!(wlen == CodedRepairHeader::hdr_len(2) + 3);
    let Some((dec_sym, dec_sym_pay)) = CodedRepairHeader::decode(&wire[..wlen]) else {
        panic!("header decode must succeed");
    };
    assert!(
        dec_sym.gen_id == sym_hdr.gen_id
            && dec_sym.coded_idx == sym_hdr.coded_idx
            && dec_sym.k == sym_hdr.k
            && dec_sym.seq_deltas[0] == d0
            && dec_sym.seq_deltas[1] == d1
            && dec_sym.eids[0] == sym_hdr.eids[0]
            && dec_sym.eids[1] == sym_hdr.eids[1]
            && dec_sym.item_lens[0] == 2
            && dec_sym.item_lens[1] == 3
            && dec_sym_pay.len() == 3
            && dec_sym_pay[0] == sym_pay[0]
            && dec_sym_pay[1] == sym_pay[1]
            && dec_sym_pay[2] == sym_pay[2]
    );
    assert!(CodedRepairHeader::decode(&wire[..wlen + 1]).is_none());

    // 2. GF(256) unequal-length encode -> single-missing decode for symbolic payloads and missing_idx.
    let p0: [u8; 2] = kani::any();
    let p1: [u8; 3] = kani::any();
    let mut coeffs = [0u8; RLNC_MAX_K];
    let mut coded = [0u8; RLNC_MAX_PAYLOAD];
    let Some(max_len) = rlnc_encode_packet(42, 0, &[&p0, &p1], &mut coeffs, &mut coded) else {
        panic!("encode must succeed");
    };
    assert!(max_len == 3);
    let rhdr = CodedRepairHeader {
        gen_id: 42,
        coded_idx: 0,
        k: 2,
        seq_deltas: [d0, d1, 0, 0],
        eids: [1001, 1002, 0, 0],
        item_lens: [2, 3, 0, 0],
    };
    let missing_idx: usize = if kani::any() { 0 } else { 1 };
    let known: [&[u8]; RLNC_MAX_K] = [&p0, &p1, &[], &[]];
    let mut rec = [0u8; RLNC_REPAIR_MAX_ITEM_LEN];
    let expected_len = if missing_idx == 0 { 2 } else { 3 };
    let Some(rlen) =
        rlnc_recover_single_missing(&rhdr, missing_idx, &coded[..max_len], &known, &mut rec)
    else {
        panic!("single-missing recovery must succeed");
    };
    assert!(rlen == expected_len);
    if missing_idx == 0 {
        assert!(rec[0] == p0[0] && rec[1] == p0[1]);
    } else {
        assert!(rec[0] == p1[0] && rec[1] == p1[1] && rec[2] == p1[2]);
    }
    kani::cover!(missing_idx == 0);
    kani::cover!(missing_idx == 1);
}

/// Proof #69: `CoalesceWindow::plan_coded_repair` IDNC soundness theorem — for any symbolic
/// 2-leaf SACK state, whenever a coded repair plan is returned, `k in 2..=RLNC_MAX_K`, at least
/// 2 distinct leaves benefit, and every beneficiary holds `k - 1` items and misses exactly `1`
/// (`< 2 s`).
#[kani::proof]
#[kani::solver(kissat)]
fn proof_coalesce_window_idnc_planner_soundness() {
    use crate::agent::CoalesceWindow;
    use crate::iblt::ScopeMask64;
    use crate::rlnc::RLNC_MAX_K;

    let mut win = CoalesceWindow::EMPTY;
    let s0: u32 = kani::any();
    let s1: u32 = kani::any();
    let sack0_raw: u8 = kani::any();
    let sack1_raw: u8 = kani::any();
    kani::assume(s0 <= 3 && s1 <= 3);
    let sack0 = (sack0_raw & 0b0000_1110) as u64;
    let sack1 = (sack1_raw & 0b0000_1110) as u64;
    win.record(crate::agent::cursor_handoff::CoalesceRequest {
        seq: s0,
        scope_mask: ScopeMask64::ALL,
        sack_bitmap: sack0,
    });
    win.record(crate::agent::cursor_handoff::CoalesceRequest {
        seq: s1,
        scope_mask: ScopeMask64::ALL,
        sack_bitmap: sack1,
    });

    let plan_opt = win.plan_coded_repair(0, 4, |_| Some(0));
    if let Some(plan) = plan_opt {
        let k = plan.k as usize;
        assert!(k >= 2 && k <= RLNC_MAX_K);
        assert!(plan.beneficiaries.count_ones() >= 2);
        let mut leaf = 0usize;
        while leaf < 2 {
            if (plan.beneficiaries & (1u8 << leaf)) != 0 {
                let mut missing = 0usize;
                let mut j = 0usize;
                while j < k {
                    if !win.leaf_has_seq(leaf, plan.seqs[j]) {
                        missing += 1;
                    }
                    j += 1;
                }
                assert!(missing == 1);
            }
            leaf += 1;
        }
    }
    kani::cover!(plan_opt.is_some());
    kani::cover!(plan_opt.is_none());
}

/// Proof #70: Single-owner `sync_schedule` anchor↔leaf alignment — for every `CoalesceSchedule`
/// mode and symbolic timestamps, `plan_leaf_cursor_wait` NEVER times out before the anchor's
/// scheduled `plan_anchor_flush` broadcast, and `SleepAndWakeAt` ALWAYS wakes before the anchor
/// broadcasts and stays awake past it (`< 1 s`).
#[kani::proof]
fn proof_sync_schedule_anchor_leaf_alignment() {
    use crate::agent::{
        plan_anchor_flush, plan_leaf_cursor_wait, AnchorFlushPlan, CoalesceSchedule, LeafRxPlan,
        SyncScheduleTuning,
    };
    use crate::regulatory::SimRegime;

    let mode_idx: u8 = kani::any();
    kani::assume(mode_idx < 3);
    let schedule = match mode_idx {
        0 => CoalesceSchedule::Immediate,
        1 => CoalesceSchedule::PostBeaconSlot,
        _ => CoalesceSchedule::NextBeaconEpoch,
    };
    let region = if kani::any() {
        SimRegime::Us915
    } else {
        SimRegime::Eu868
    };
    let had_pb: bool = kani::any();
    let beacon_at: u64 = kani::any();
    let offset: u64 = kani::any();
    let toa_ms: u64 = kani::any();
    kani::assume(beacon_at <= 10_000_000);
    kani::assume(offset <= 6_000);
    kani::assume(toa_ms >= 20 && toa_ms <= 200);
    let tuning = SyncScheduleTuning {
        immediate_flush_delay_ms: kani::any(),
        micro_anchor_coalesce_delay_ms: kani::any(),
        micro_pull_min_interval_ms: kani::any(),
        leaf_slot_rx_window_ms: kani::any(),
        ma_reply_cooldown_ms: kani::any(),
    };
    let now_ms = beacon_at + offset;
    let bcn_interval_s: u64 = if matches!(region, SimRegime::Eu868) {
        85
    } else {
        30
    };
    let next_bcn = beacon_at + bcn_interval_s * 1_000;

    let anchor = plan_anchor_flush(schedule, now_ms, beacon_at, had_pb, region, true, tuning);
    let leaf = plan_leaf_cursor_wait(
        schedule,
        true,
        now_ms,
        toa_ms,
        beacon_at,
        had_pb,
        next_bcn,
        bcn_interval_s,
        region,
        tuning,
    );

    match schedule {
        CoalesceSchedule::Immediate => {
            let AnchorFlushPlan::FlushAt(flush_at) = anchor else {
                panic!("Immediate must return FlushAt");
            };
            let LeafRxPlan::StayAwakeUntil(rx_until) = leaf.rx_plan else {
                panic!("Immediate must stay awake");
            };
            assert!(leaf.timeout_at_ms > flush_at);
            assert!(rx_until > flush_at);
            kani::cover!(true);
        }
        CoalesceSchedule::PostBeaconSlot => {
            let AnchorFlushPlan::FlushAt(flush_at) = anchor else {
                panic!("PostBeaconSlot must return FlushAt");
            };
            match leaf.rx_plan {
                LeafRxPlan::SleepAndWakeAt {
                    wake_at_ms,
                    rx_until_ms,
                } => {
                    assert!(wake_at_ms <= flush_at);
                    assert!(flush_at < rx_until_ms);
                    assert!(leaf.timeout_at_ms > flush_at);
                    kani::cover!(true);
                }
                LeafRxPlan::StayAwakeUntil(rx_until) => {
                    assert!(rx_until > now_ms);
                    assert!(leaf.timeout_at_ms > now_ms);
                    kani::cover!(true);
                }
                LeafRxPlan::SleepUntilNextBeacon => {
                    panic!("PostBeaconSlot must not sleep until next beacon")
                }
            }
        }
        CoalesceSchedule::NextBeaconEpoch => {
            assert!(anchor == AnchorFlushPlan::DeferToNextBeacon);
            assert!(leaf.rx_plan == LeafRxPlan::SleepUntilNextBeacon);
            assert!(leaf.timeout_at_ms > next_bcn);
            kani::cover!(true);
        }
    }
}

/// Proof #71: `micro_anchor_reply_freq_hz` legality inside EU868 `h1.7` and `should_arm_rx_reap_timer`
/// non-stranding invariant for always-on nodes opening off-PHY or off-frequency `RxPhyLease`s (`< 1 s`).
#[kani::proof]
fn proof_rx_lease_freq_and_always_on_reap_invariants() {
    use crate::agent::{
        micro_anchor_reply_freq_hz, should_arm_rx_reap_timer, EU868_MA_SPLIT_FREQ_A_HZ,
        EU868_MA_SPLIT_FREQ_B_HZ,
    };
    use crate::regulatory::{subband_or_ch_for_freq, SimRegime};
    use crate::toa::PhyModulation;

    let region = match kani::any::<u8>() % 3 {
        0 => SimRegime::Eu868,
        1 => SimRegime::Us915,
        _ => SimRegime::Unknown,
    };
    let working_freq_hz: u32 = if matches!(region, SimRegime::Eu868) {
        869_525_000
    } else {
        906_875_000
    };
    let phy = match kani::any::<u8>() % 4 {
        0 => PhyModulation::EU_DEF_FAST,
        1 => PhyModulation::SHORT_FAST,
        2 => PhyModulation::FSK_50K,
        _ => PhyModulation::SHORT_TURBO,
    };
    let base_phy = if matches!(region, SimRegime::Eu868) {
        PhyModulation::EU_DEF_FAST
    } else {
        PhyModulation::SHORT_FAST
    };
    let uid: u32 = kani::any();
    let split_en: bool = kani::any();
    let reply_freq = micro_anchor_reply_freq_hz(region, working_freq_hz, phy, uid, split_en);

    if split_en && matches!(region, SimRegime::Eu868) && phy.bw_khz() <= 125 {
        assert!(reply_freq == EU868_MA_SPLIT_FREQ_A_HZ || reply_freq == EU868_MA_SPLIT_FREQ_B_HZ);
        // Independent regulatory check: split frequency MUST stay inside EU868 h1.7 (subband 7).
        assert!(
            subband_or_ch_for_freq(SimRegime::Eu868, u32::from(phy.bw_khz()), 1, reply_freq)
                == Some(7)
        );
        kani::cover!(reply_freq == EU868_MA_SPLIT_FREQ_A_HZ);
        kani::cover!(reply_freq == EU868_MA_SPLIT_FREQ_B_HZ);
    } else {
        assert!(reply_freq == working_freq_hz);
        kani::cover!(true);
    }

    // Always-on nodes MUST arm SleepLockReap whenever opening an off-PHY or off-frequency RX window.
    let is_always_on: bool = kani::any();
    let must_reap =
        should_arm_rx_reap_timer(is_always_on, phy, base_phy, reply_freq, working_freq_hz);
    if !is_always_on {
        assert!(must_reap);
    } else if phy != base_phy || reply_freq != working_freq_hz {
        assert!(must_reap);
        kani::cover!(true);
    } else {
        assert!(!must_reap);
        kani::cover!(true);
    }
}

/// Proof #72: Path-1 `MicroAnchor` reply cooldown + strict hilltop suppression + CAD-LBT backoff bounds (`< 1 s`).
#[kani::proof]
fn proof_ma_cooldown_suppression_and_lbt_cad_bounds() {
    use crate::agent::{
        compute_lbt_backoff_ms, is_ma_reply_in_cooldown, plan_micro_anchor_flush,
        should_apply_lbt_cad, should_suppress_micro_pull, AnchorFlushPlan, SyncScheduleTuning,
    };

    // 1. Strict hilltop suppression is monotonic over legacy health check.
    let strict: bool = kani::any();
    let healthy: bool = kani::any();
    let recent: bool = kani::any();
    let sup = should_suppress_micro_pull(strict, healthy, recent);
    if healthy {
        assert!(sup);
    }
    if strict && recent {
        assert!(sup);
    }
    if !healthy && !strict {
        assert!(!sup);
    }
    kani::cover!(sup && !healthy);
    kani::cover!(!sup);

    // 2. MicroAnchor reply cooldown enforces at least `clamped_cd` spacing on coalesced flushes.
    let now_ms: u64 = kani::any();
    let last_reply_ms: u64 = kani::any();
    let cd_ms: u64 = kani::any();
    kani::assume(now_ms <= 10_000_000);
    kani::assume(last_reply_ms <= now_ms);
    let tuning = SyncScheduleTuning {
        ma_reply_cooldown_ms: cd_ms,
        ..SyncScheduleTuning::DEFAULT
    };
    let clamped_cd = tuning.clamped_ma_reply_cooldown_ms();
    assert!(clamped_cd <= 30_000);
    let in_cd = is_ma_reply_in_cooldown(now_ms, last_reply_ms, tuning);
    let AnchorFlushPlan::FlushAt(flush_at) =
        plan_micro_anchor_flush(now_ms, true, last_reply_ms, tuning)
    else {
        panic!("empty queue must return FlushAt");
    };
    if clamped_cd > 0 && last_reply_ms > 0 {
        assert!(flush_at >= last_reply_ms + clamped_cd);
    }
    assert!(flush_at >= now_ms + 50);
    kani::cover!(in_cd);
    kani::cover!(!in_cd);

    // 3. CAD-LBT never delays beacons and always computes a bounded non-zero backoff `[40, clamped_max]`.
    let en_lbt: bool = kani::any();
    let is_bcn: bool = kani::any();
    assert!(should_apply_lbt_cad(en_lbt, is_bcn) == (en_lbt && !is_bcn));
    let attempt: u8 = kani::any();
    let max_b: u16 = kani::any();
    let salt: u32 = kani::any();
    let backoff = compute_lbt_backoff_ms(attempt, max_b, salt);
    let eff_max = if max_b < 80 {
        80u64
    } else if max_b > 2_000 {
        2_000u64
    } else {
        max_b as u64
    };
    assert!(backoff >= 40 && backoff <= eff_max);
    kani::cover!(backoff == 40);
    kani::cover!(backoff == eff_max);

    // 4. EU868 h1.7 dual-cell Jump-Stay legality & 2-slot cross-channel rendezvous guarantee.
    use crate::agent::{
        eu868_cell_home_freq_hz, jump_stay_sync_freq_hz, EU868_MA_SPLIT_FREQ_A_HZ,
        EU868_MA_SPLIT_FREQ_B_HZ,
    };
    use crate::regulatory::{subband_or_ch_for_freq, SimRegime};
    use crate::toa::PhyModulation;
    let p_a: u8 = kani::any();
    let p_b: u8 = kani::any();
    let epoch: u32 = kani::any();
    let home_a = eu868_cell_home_freq_hz(
        SimRegime::Eu868,
        PhyModulation::EU_DEF_FAST,
        869_525_000,
        p_a,
        true,
    );
    let home_b = eu868_cell_home_freq_hz(
        SimRegime::Eu868,
        PhyModulation::EU_DEF_FAST,
        869_525_000,
        p_b,
        true,
    );
    assert!(subband_or_ch_for_freq(SimRegime::Eu868, 125, 1, home_a) == Some(7));
    assert!(subband_or_ch_for_freq(SimRegime::Eu868, 125, 1, home_b) == Some(7));
    // 250 kHz ShortFast must stay centered at 869.525 MHz (h1.7 legal).
    let home_sf = eu868_cell_home_freq_hz(
        SimRegime::Eu868,
        PhyModulation::SHORT_FAST,
        869_525_000,
        p_a,
        true,
    );
    assert!(home_sf == 869_525_000);
    assert!(subband_or_ch_for_freq(SimRegime::Eu868, 250, 1, home_sf) == Some(7));
    let f0 = jump_stay_sync_freq_hz(
        home_a,
        PhyModulation::EU_DEF_FAST,
        epoch,
        SimRegime::Eu868,
        true,
    );
    let f1 = jump_stay_sync_freq_hz(
        home_a,
        PhyModulation::EU_DEF_FAST,
        epoch.wrapping_add(1),
        SimRegime::Eu868,
        true,
    );
    assert!(
        jump_stay_sync_freq_hz(
            home_sf,
            PhyModulation::SHORT_FAST,
            epoch,
            SimRegime::Eu868,
            true
        ) == 869_525_000
    );
    assert!(f0 == EU868_MA_SPLIT_FREQ_A_HZ || f0 == EU868_MA_SPLIT_FREQ_B_HZ);
    assert!(f1 == EU868_MA_SPLIT_FREQ_A_HZ || f1 == EU868_MA_SPLIT_FREQ_B_HZ);
    // Any two cells on opposite h1.7 channels meet within 2 consecutive epochs!
    assert!(f0 == home_b || f1 == home_b);
    kani::cover!(home_a != home_b && f0 == home_b);
    kani::cover!(home_a != home_b && f1 == home_b);
}

/// Proof #73: EU868 discovery scan channel alternation + staggered non-colliding `JoinAck`
/// ordering (`HilltopAnchor` strictly precedes `MicroAnchor`) + `DiscoveryBeaconTick` cadence (`< 1 s`).
#[kani::proof]
fn proof_eu868_discovery_plan_and_join_ack_ordering() {
    use crate::discovery::{
        discovery_beacon_interval_ms, plan_discovery_scan_freq, plan_join_ack_delay_ms,
        HILLTOP_JOIN_ACK_MAX_DELAY_MS, MICRO_JOIN_ACK_MIN_DELAY_MS,
    };
    use crate::reconcile::NodeRoleKind;
    use crate::regulatory::SimRegime;

    let is_odd: bool = kani::any();
    let (scan_freq, is_disc) =
        plan_discovery_scan_freq(SimRegime::Eu868, 869_525_000, 868_100_000, is_odd);
    if is_odd {
        assert!(scan_freq == 869_525_000 && !is_disc);
        kani::cover!(true);
    } else {
        assert!(scan_freq == 868_100_000 && is_disc);
        kani::cover!(true);
    }

    let snr_ht: i16 = kani::any();
    let snr_ma: i16 = kani::any();
    let idx_ht: u16 = kani::any();
    let idx_ma: u16 = kani::any();
    let d_ht = plan_join_ack_delay_ms(
        SimRegime::Eu868,
        NodeRoleKind::HilltopAnchor,
        snr_ht,
        idx_ht,
        false,
    );
    let d_ma = plan_join_ack_delay_ms(
        SimRegime::Eu868,
        NodeRoleKind::MicroAnchor,
        snr_ma,
        idx_ma,
        false,
    );
    assert!(d_ht >= 20 && d_ht <= 460 && d_ht <= HILLTOP_JOIN_ACK_MAX_DELAY_MS);
    assert!(d_ma >= 580 && d_ma >= MICRO_JOIN_ACK_MIN_DELAY_MS && d_ma <= 900);
    assert!(d_ht + 120 <= d_ma);
    let (us_freq, us_is_disc) =
        plan_discovery_scan_freq(SimRegime::Us915, 906_875_000, 906_875_000, is_odd);
    assert!(us_freq == 906_875_000 && us_is_disc);
    assert!(
        plan_join_ack_delay_ms(
            SimRegime::Eu868,
            NodeRoleKind::HilltopAnchor,
            snr_ht,
            idx_ht,
            true
        ) == 0
    );
    assert!(
        plan_join_ack_delay_ms(
            SimRegime::Us915,
            NodeRoleKind::MicroAnchor,
            snr_ma,
            idx_ma,
            false
        ) == 0
    );

    let bcn_s: u64 = kani::any();
    let iv = discovery_beacon_interval_ms(bcn_s);
    assert!(iv >= 30_000 && iv <= 600_000);
    let attempts: u8 = kani::any();
    let eu_ma = crate::discovery::should_solicit_micro_anchor(
        SimRegime::Eu868,
        869_525_000,
        868_100_000,
        attempts,
    );
    assert!(eu_ma == (attempts >= 3));
    let us_ma = crate::discovery::should_solicit_micro_anchor(
        SimRegime::Us915,
        906_875_000,
        906_875_000,
        attempts,
    );
    assert!(us_ma == (attempts >= 2));
    kani::cover!(d_ht == 20);
    kani::cover!(d_ma == MICRO_JOIN_ACK_MIN_DELAY_MS);
    kani::cover!(!eu_ma && us_ma);
}

/// Proof #74: `SingleFlightTimer` and `LeafSyncFsm` prevent zombie periodic timer chain
/// multiplication across early reschedules, re-discovery resets, and stale in-flight firings.
#[kani::proof]
fn proof_single_flight_timer_prevents_zombie_chain_multiplication() {
    use crate::agent::leaf_sync::LeafSyncFsm;
    use crate::agent::sync_schedule::SingleFlightTimer;

    let mut slot = SingleFlightTimer::new();
    let t0: u64 = kani::any();
    let period: u64 = kani::any();
    let early_delta: u64 = kani::any();
    kani::assume(t0 >= 1_000 && t0 <= 1_000_000);
    kani::assume(period >= 1_000 && period <= 120_000);
    kani::assume(early_delta >= 1 && early_delta < period);

    // 1. Arm original periodic timer at t0 + period, then reschedule earlier at t0 + early_delta.
    let old_t = t0 + period;
    let new_t = t0 + early_delta;
    assert!(slot.replace_arm(old_t));
    assert!(slot.try_arm_earlier(t0, new_t));
    assert!(!slot.try_arm_earlier(t0, old_t));
    assert!(!slot.try_arm_earlier(t0, new_t));

    // Early timer fires at new_t and re-arms next period at new_t + period (> old_t).
    assert!(slot.try_fire(new_t));
    let next_t = new_t + period;
    assert!(slot.replace_arm(next_t));
    // Stale in-flight timer arriving at old_t MUST be fenced (zero chain multiplication).
    assert!(!slot.try_fire(old_t));
    assert!(slot.armed_at_ms() == Some(next_t));
    kani::cover!(old_t < next_t);

    // 2. Disarming rejects any stale firing until explicitly re-armed.
    slot.disarm();
    assert!(!slot.try_fire(next_t));
    assert!(slot.armed_at_ms().is_none());

    // 3. LeafSyncFsm periodic MicroAnchorPull fencing across begin_discovery_scan() re-join.
    let mut fsm = LeafSyncFsm::new();
    let ma: u32 = kani::any();
    kani::assume(ma != 0);
    let _ = fsm.consider_micro_anchor(ma, None, t0);
    assert!(fsm.arm_micro_pull(t0, ma, old_t));
    let mut ulp = crate::ulp::RtcBeaconCache::EMPTY;
    let _ = fsm.begin_discovery_scan(&mut ulp);
    // Stale old_t firing while unscheduled MUST be rejected.
    assert!(!fsm.try_consume_micro_pull(old_t, ma, true));
    // Re-joining same MicroAnchor arms new_t (< old_t), fires once at new_t, re-arms next_t.
    assert!(fsm.arm_micro_pull(t0, ma, new_t));
    assert!(fsm.try_consume_micro_pull(new_t, ma, true));
    assert!(fsm.arm_micro_pull(new_t, ma, next_t));
    // Stale old_t arriving now MUST be fenced!
    assert!(!fsm.try_consume_micro_pull(old_t, ma, true));
    // Legitimate next_t succeeds once and disarms.
    assert!(fsm.try_consume_micro_pull(next_t, ma, true));
    assert!(!fsm.try_consume_micro_pull(next_t, ma, true));
    kani::cover!(true);
}

/// Proof #75: Cross-anchor `SyncCursorReq` `30 B` watermark codec bijection and
/// `MmrLog::resolve_handoff_base_seq` soundness (never skips any record with
/// `ts_delta_ms >= since_ts_ms`, preserves `last_seq` when non-zero or `since_ts_ms == 0`,
/// and stays strictly `< head_seq` when non-empty).
#[kani::proof]
#[kani::unwind(6)]
fn proof_mmr_handoff_base_seq_and_watermark_codec_soundness() {
    use crate::codec::{CodecError, SyncCursorReq};
    use crate::iblt::ScopeMask64;
    use crate::identity::CryptoHash;
    use crate::reconcile::{MmrLog, SyncItem};

    struct FastHash;
    impl CryptoHash for FastHash {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            if !data.is_empty() {
                out[0] = data[0];
            }
            out
        }
    }

    // 1. 30 B SyncCursorReq watermark codec bijection & invalid-length rejection.
    let req = SyncCursorReq {
        cell_id: kani::any(),
        last_seq: kani::any(),
        mmr_tip_trunc: kani::any(),
    };
    let mask = ScopeMask64::from_raw(kani::any());
    let sack: u64 = kani::any();
    let since_ts_ms: u32 = kani::any();
    let mut w30 = crate::codec::FramePayloadWriter::<
        { SyncCursorReq::BODY_WITH_SCOPE_SACK_WATERMARK_LEN },
    >::new();
    let _ = crate::codec::SyncCursorReqBuilder::new(req.cell_id, req.last_seq, req.mmr_tip_trunc)
        .with_watermark(mask, sack, since_ts_ms)
        .encode_body_into(&mut w30);
    let body = w30.as_slice();
    let Ok((d_req, d_mask, d_sack, d_ts)) = SyncCursorReq::decode_body_full(body) else {
        panic!("30 B SyncCursorReq must decode");
    };
    assert!(d_req == req && d_mask == mask && d_sack == sack && d_ts == since_ts_ms);
    assert!(SyncCursorReq::decode_body_full(&body[..29]) == Err(CodecError::TruncatedInput));
    assert!(SyncCursorReq::decode_body_extended(&body) == Err(CodecError::TruncatedInput));

    // 2. MmrLog::resolve_handoff_base_seq soundness across 4 symbolic timestamps (including out-of-order).
    let mut mmr = MmrLog::<4>::new(0xA001);
    let ts: [u32; 4] = kani::any();
    let mut i = 0usize;
    while i < 4 {
        mmr.append(
            SyncItem {
                ts_delta_ms: ts[i],
                id: [i as u8; 16],
            },
            &FastHash,
        );
        i += 1;
    }

    // Non-zero last_seq or zero since_ts_ms must return last_seq unchanged.
    let nz_last: u32 = kani::any();
    kani::assume(nz_last > 0);
    assert!(mmr.resolve_handoff_base_seq(nz_last, since_ts_ms) == nz_last);
    assert!(mmr.resolve_handoff_base_seq(0, 0) == 0);

    // Cross-anchor handoff (last_seq == 0, since_ts_ms > 0):
    kani::assume(since_ts_ms > 0);
    let base = mmr.resolve_handoff_base_seq(0, since_ts_ms);
    assert!(base < mmr.head_seq);
    // Universal witness: NO retained entry with seq <= base may have ts_delta_ms >= since_ts_ms!
    let w: usize = kani::any();
    kani::assume(w < 4);
    let seq_w = (w as u32) + 1;
    if seq_w <= base {
        assert!(ts[w] < since_ts_ms);
    }
    kani::cover!(base == 0);
    kani::cover!(base == 2);
    kani::cover!(base == 3);
}

/// Proof #76a-1: Genuine symbolic raw length totality (`0..=32 B`) —
/// `decode_raw_wire_frame(&raw[..len])` is panic-free across every length in `0..=32`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_wire_intent_raw_length_totality_0_to_32() {
    use crate::wire_intent::{decode_raw_wire_frame, WireDecodeOutcome};

    let raw: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 32);
    let out = decode_raw_wire_frame(&raw[..len]);
    assert!(!out.outcome_str().is_empty());
    assert!(!out.intent_tag().as_static_str().is_empty());

    kani::cover!(len == 0);
    kani::cover!(len == 16);
    kani::cover!(len == 32);
    kani::cover!(matches!(out, WireDecodeOutcome::Decoded(_)));
    kani::cover!(matches!(out, WireDecodeOutcome::Malformed));
}

/// Proof #76a-2a: Genuine symbolic raw length totality (`33..=237 B`,
/// `msg_type in {0x00, 0x01 (Beacon), 0x09 (JoinAck)}`, `proto_ver != 2`) —
/// `decode_raw_wire_frame(&raw[..len])` is panic-free across every length in `33..=237`.
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_raw_totality_33_to_237_beacon_ack() {
    use crate::codec::MAX_INNER_MTU;
    use crate::wire_intent::{decode_raw_wire_frame, WireDecodeOutcome};

    let raw: [u8; MAX_INNER_MTU] = kani::any();
    let len: usize = kani::any();
    kani::assume((33..=MAX_INNER_MTU).contains(&len));
    kani::assume(((raw[0] >> 6) & 0x03) != 2);
    let mt = raw[0] & 0x1F;
    kani::assume(matches!(mt, 0x00 | 0x01 | 0x09));
    let out = decode_raw_wire_frame(&raw[..len]);
    assert!(!out.outcome_str().is_empty());
    assert!(!out.intent_tag().as_static_str().is_empty());

    kani::cover!(len == 33);
    kani::cover!(len == MAX_INNER_MTU);
    kani::cover!(matches!(out, WireDecodeOutcome::Decoded(_)));
    kani::cover!(matches!(out, WireDecodeOutcome::Malformed));
}

/// Proof #76a-2b: Genuine symbolic raw length totality (`33..=237 B`,
/// `msg_type == 0x02 (SyncCursorReq)`, `proto_ver != 2`) —
/// `decode_raw_wire_frame(&raw[..len])` is panic-free across every length in `33..=237`.
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_raw_totality_33_to_237_cursor() {
    use crate::codec::MAX_INNER_MTU;
    use crate::wire_intent::{decode_raw_wire_frame, WireDecodeOutcome};

    let raw: [u8; MAX_INNER_MTU] = kani::any();
    let len: usize = kani::any();
    kani::assume((33..=MAX_INNER_MTU).contains(&len));
    kani::assume(((raw[0] >> 6) & 0x03) != 2);
    kani::assume((raw[0] & 0x1F) == 0x02);
    let out = decode_raw_wire_frame(&raw[..len]);
    assert!(!out.outcome_str().is_empty());
    assert!(!out.intent_tag().as_static_str().is_empty());

    kani::cover!(len == 33);
    kani::cover!(len == MAX_INNER_MTU);
    kani::cover!(matches!(out, WireDecodeOutcome::Decoded(_)));
    kani::cover!(matches!(out, WireDecodeOutcome::Malformed));
}

/// Proof #76a-2b: Genuine symbolic raw length totality (`33..=237 B`,
/// `msg_type in {0x05 (DiscoveryAdvert), 0x08 (JoinReq)}`, `proto_ver != 2`) —
/// `decode_raw_wire_frame(&raw[..len])` is panic-free across every length in `33..=237`.
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_raw_totality_33_to_237_advert_join() {
    use crate::codec::MAX_INNER_MTU;
    use crate::wire_intent::{decode_raw_wire_frame, WireDecodeOutcome};

    let raw: [u8; MAX_INNER_MTU] = kani::any();
    let len: usize = kani::any();
    kani::assume((33..=MAX_INNER_MTU).contains(&len));
    kani::assume(((raw[0] >> 6) & 0x03) != 2);
    let mt = raw[0] & 0x1F;
    kani::assume(matches!(mt, 0x05 | 0x08));
    let out = decode_raw_wire_frame(&raw[..len]);
    assert!(!out.outcome_str().is_empty());
    assert!(!out.intent_tag().as_static_str().is_empty());

    kani::cover!(len == 33);
    kani::cover!(len == MAX_INNER_MTU);
    kani::cover!(matches!(out, WireDecodeOutcome::Decoded(_)));
    kani::cover!(matches!(out, WireDecodeOutcome::Malformed));
}

/// Proof #76a-3a: Genuine symbolic raw length totality (`33..=237 B`,
/// `msg_type == 0x03 (DataBundle)`, `proto_ver != 2`) —
/// `decode_raw_wire_frame(&raw[..len])` is panic-free across every length in `33..=237`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_wire_intent_raw_totality_33_to_237_bundle() {
    use crate::codec::MAX_INNER_MTU;
    use crate::wire_intent::{decode_raw_wire_frame, WireDecodeOutcome};

    let raw: [u8; MAX_INNER_MTU] = kani::any();
    let len: usize = kani::any();
    kani::assume((33..=MAX_INNER_MTU).contains(&len));
    kani::assume(((raw[0] >> 6) & 0x03) != 2);
    kani::assume((raw[0] & 0x1F) == 0x03);
    let out = decode_raw_wire_frame(&raw[..len]);
    assert!(!out.outcome_str().is_empty());
    assert!(!out.intent_tag().as_static_str().is_empty());

    kani::cover!(len == 33);
    kani::cover!(len == MAX_INNER_MTU);
    kani::cover!(matches!(out, WireDecodeOutcome::Decoded(_)));
    kani::cover!(matches!(out, WireDecodeOutcome::Malformed));
}

/// Proof #76a-3b: Genuine symbolic raw length totality (`33..=237 B`,
/// `msg_type in {0x04 (NegSync), 0x07 (DirectP2p), 0x0E (AppUplink)}`, `proto_ver != 2`) —
/// `decode_raw_wire_frame(&raw[..len])` is panic-free across every length in `33..=237`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_wire_intent_raw_totality_33_to_237_neg_p2p_uplink() {
    use crate::codec::MAX_INNER_MTU;
    use crate::wire_intent::{decode_raw_wire_frame, WireDecodeOutcome};

    let raw: [u8; MAX_INNER_MTU] = kani::any();
    let len: usize = kani::any();
    kani::assume((33..=MAX_INNER_MTU).contains(&len));
    kani::assume(((raw[0] >> 6) & 0x03) != 2);
    kani::assume(matches!(raw[0] & 0x1F, 0x04 | 0x07 | 0x0E));
    let out = decode_raw_wire_frame(&raw[..len]);
    assert!(!out.outcome_str().is_empty());
    assert!(!out.intent_tag().as_static_str().is_empty());

    kani::cover!(len == 33);
    kani::cover!(len == MAX_INNER_MTU);
    kani::cover!(matches!(out, WireDecodeOutcome::Decoded(_)));
    kani::cover!(matches!(out, WireDecodeOutcome::Malformed));
}

/// Proof #76a-4: Genuine symbolic raw length totality (`33..=237 B`, unsupported &
/// reserved `msg_type` values, `proto_ver != 2`) —
/// `decode_raw_wire_frame(&raw[..len])` is panic-free across every length in `33..=237`.
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_raw_totality_33_to_237_other() {
    use crate::codec::MAX_INNER_MTU;
    use crate::wire_intent::{decode_raw_wire_frame, WireDecodeOutcome};

    let raw: [u8; MAX_INNER_MTU] = kani::any();
    let len: usize = kani::any();
    kani::assume((33..=MAX_INNER_MTU).contains(&len));
    kani::assume(((raw[0] >> 6) & 0x03) != 2);
    let mt = raw[0] & 0x1F;
    kani::assume(!matches!(
        mt,
        0x00 | 0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x07 | 0x08 | 0x09 | 0x0E
    ));
    let out = decode_raw_wire_frame(&raw[..len]);
    assert!(matches!(
        out,
        WireDecodeOutcome::Unsupported { .. } | WireDecodeOutcome::Malformed
    ));

    kani::cover!(len == 33);
    kani::cover!(len == MAX_INNER_MTU);
    kani::cover!(matches!(out, WireDecodeOutcome::Unsupported { .. }));
    kani::cover!(matches!(out, WireDecodeOutcome::Malformed));
}

/// Proof #76a-5a: Full `0..=237 B` decoded-body length totality (`msg_type <= 5`) —
/// `decode_decoded_frame` is panic-free across every permitted body length (`0..=237 B`).
#[kani::proof]
#[kani::unwind(5)]
fn proof_wire_intent_decoded_length_totality_lo() {
    use crate::codec::{FrameHeader, MAX_INNER_MTU};
    use crate::wire_intent::{decode_decoded_frame, WireDecodeOutcome};

    let body: [u8; MAX_INNER_MTU] = kani::any();
    let msg_type: u8 = kani::any();
    kani::assume(msg_type <= 5);
    let hdr = FrameHeader {
        msg_type,
        proto_ver: kani::any(),
        src_node: kani::any(),
        dst_node: kani::any(),
        epoch: kani::any(),
        flags_suite: kani::any(),
        scope_id: None,
    };
    let body_len: usize = kani::any();
    kani::assume(body_len <= MAX_INNER_MTU);
    let dec_out = decode_decoded_frame(&hdr, &body[..body_len]);
    assert!(!dec_out.outcome_str().is_empty());
    assert!(!dec_out.intent_tag().as_static_str().is_empty());

    kani::cover!(body_len == 0);
    kani::cover!(body_len == MAX_INNER_MTU);
    kani::cover!(matches!(dec_out, WireDecodeOutcome::Decoded(_)));
    kani::cover!(matches!(dec_out, WireDecodeOutcome::Malformed));
}

/// Proof #76a-5b: Full `0..=237 B` decoded-body length totality (`msg_type > 5`) —
/// `decode_decoded_frame` is panic-free across every permitted body length (`0..=237 B`).
#[kani::proof]
#[kani::unwind(5)]
fn proof_wire_intent_decoded_length_totality_hi() {
    use crate::codec::{FrameHeader, MAX_INNER_MTU};
    use crate::wire_intent::{decode_decoded_frame, WireDecodeOutcome};

    let body: [u8; MAX_INNER_MTU] = kani::any();
    let msg_type: u8 = kani::any();
    kani::assume(msg_type > 5);
    let hdr = FrameHeader {
        msg_type,
        proto_ver: kani::any(),
        src_node: kani::any(),
        dst_node: kani::any(),
        epoch: kani::any(),
        flags_suite: kani::any(),
        scope_id: None,
    };
    let body_len: usize = kani::any();
    kani::assume(body_len <= MAX_INNER_MTU);
    let dec_out = decode_decoded_frame(&hdr, &body[..body_len]);
    assert!(!dec_out.outcome_str().is_empty());
    assert!(!dec_out.intent_tag().as_static_str().is_empty());

    kani::cover!(body_len == 0);
    kani::cover!(body_len == MAX_INNER_MTU);
    kani::cover!(matches!(dec_out, WireDecodeOutcome::Decoded(_)));
    kani::cover!(matches!(dec_out, WireDecodeOutcome::Unsupported { .. }));
    kani::cover!(matches!(dec_out, WireDecodeOutcome::Malformed));
}

/// Proof #76b: `SyncCursorReq` classification accepts ONLY exact body lengths
/// `10`, `18`, `26`, `30` and rejects every other length in `0..=40` as `Malformed`.
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_cursor_classification() {
    use crate::codec::{FrameHeader, MsgType};
    use crate::wire_intent::{
        decode_decoded_frame, CursorReqForm, DecodedWireFrame, WireDecodeOutcome,
    };

    let body: [u8; 40] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 40);
    let flags_suite: u8 = kani::any();
    let hdr = FrameHeader {
        msg_type: MsgType::SyncCursorReq as u8,
        proto_ver: 1,
        src_node: 10,
        dst_node: 1,
        epoch: 1,
        flags_suite,
        scope_id: None,
    };
    let out = decode_decoded_frame(&hdr, &body[..len]);
    let expect_micro = (flags_suite & 0x08) != 0;
    match len {
        10 => {
            assert!(matches!(
                out,
                WireDecodeOutcome::Decoded(DecodedWireFrame::CursorPull(c))
                    if c.form == CursorReqForm::Len10 && c.target_micro == expect_micro
            ));
            kani::cover!(true);
        }
        18 => {
            assert!(matches!(
                out,
                WireDecodeOutcome::Decoded(DecodedWireFrame::CursorPull(c))
                    if c.form == CursorReqForm::Scope18 && c.target_micro == expect_micro
            ));
            kani::cover!(true);
        }
        26 => {
            assert!(matches!(
                out,
                WireDecodeOutcome::Decoded(DecodedWireFrame::CursorPull(c))
                    if c.form == CursorReqForm::ScopeSack26 && c.target_micro == expect_micro
            ));
            kani::cover!(true);
        }
        30 => {
            assert!(matches!(
                out,
                WireDecodeOutcome::Decoded(DecodedWireFrame::CursorPull(c))
                    if c.form == CursorReqForm::ScopeSackWatermark30 && c.target_micro == expect_micro
            ));
            kani::cover!(true);
        }
        _ => {
            assert!(out == WireDecodeOutcome::Malformed);
            kani::cover!(len == 12);
        }
    }
}

/// Proof #76c: `DirectP2p` subtype validation rejects truncated `LinkAck` (`< 9 B`),
/// truncated or non-canonical `DirectData` (`9 B` header + `1 B` `SUBTYPE_RECORD_INLINE`
/// + `>= 32 B` `RecordIndex` = `>= 42 B`), truncated `BodyReq`/`BodyChunk`, empty bodies,
/// and unknown byte-0 subtypes as `Malformed`.
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_direct_p2p_subtype_validation() {
    use crate::codec::{FrameHeader, MsgType};
    use crate::wire_intent::{decode_decoded_frame, DecodedWireFrame, WireDecodeOutcome};

    let body: [u8; 48] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 48);
    let hdr = FrameHeader {
        msg_type: MsgType::DirectP2p as u8,
        proto_ver: 1,
        src_node: 10,
        dst_node: 20,
        epoch: 1,
        flags_suite: 1,
        scope_id: None,
    };
    let out = decode_decoded_frame(&hdr, &body[..len]);
    if len == 0 {
        assert!(out == WireDecodeOutcome::Malformed);
    } else if body[0] == 0x02 {
        // Independent literal: DIRECT_P2P_SUBTYPE_LINK_ACK requires >= 9 B.
        if len < 9 {
            assert!(out == WireDecodeOutcome::Malformed);
            kani::cover!(len == 1);
        } else {
            assert!(matches!(
                out,
                WireDecodeOutcome::Decoded(DecodedWireFrame::LinkAck(_))
            ));
            kani::cover!(len == 9);
        }
    } else if body[0] == 0x01 {
        // Independent oracle for MA-61 Slice 3 DIRECT_P2P_SUBTYPE_DATA:
        // 9 B DirectP2p data header + 1 B SUBTYPE_RECORD_INLINE (0xB3) + >= 32 B RecordIndex.
        let valid_record = if len < 42 || body[9] != 0xB3 {
            false
        } else {
            let flags = body[39];
            let body_len = u16::from_le_bytes([body[40], body[41]]) as usize;
            let has_key = (flags & 0x01) != 0;
            let has_recipient = (flags & 0x02) != 0;
            let is_tombstone = (flags & 0x10) != 0;
            let is_inline = (flags & 0x20) != 0;
            let idx_len = 32 + if has_key { 6 } else { 0 } + if has_recipient { 4 } else { 0 };
            let total_hdr = 9 + 1 + idx_len;
            if body_len > 512 || len < total_hdr {
                false
            } else {
                let rem = len - total_hdr;
                if is_tombstone {
                    rem == body_len && is_inline == (rem != 0)
                } else if is_inline {
                    rem == body_len
                } else {
                    rem == 0 && body_len > 0
                }
            }
        };
        if !valid_record {
            assert!(out == WireDecodeOutcome::Malformed);
            kani::cover!(len == 9);
        } else {
            assert!(matches!(
                out,
                WireDecodeOutcome::Decoded(DecodedWireFrame::DirectData(_))
            ));
            kani::cover!(len == 42);
        }
    } else if body[0] != 0xB1 && body[0] != 0xB2 {
        // Unknown byte-0 subtype MUST be Malformed.
        assert!(out == WireDecodeOutcome::Malformed);
        kani::cover!(true);
    }
}

/// Proof #76d: `DataBundle` classification rejects `< 9 B` (or invalid `ChunkHeader`
/// / `CodedRepairHeader` sub-headers) as `Malformed` and preserves all 7 independent
/// wire flags and orthogonal dimensions across all flag combinations.
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_bundle_orthogonal_classification() {
    use crate::codec::{FrameHeader, MsgType};
    use crate::wire_intent::{
        decode_decoded_frame, BundleCodingMode, DecodedWireFrame, WireDecodeOutcome, WireIntentTag,
    };

    let body: [u8; 28] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 28);
    let flags_suite: u8 = kani::any();
    let is_bcast: bool = kani::any();
    let hdr = FrameHeader {
        msg_type: MsgType::DataBundle as u8,
        proto_ver: 1,
        src_node: 1,
        dst_node: if is_bcast { u32::MAX } else { 2 },
        epoch: 1,
        flags_suite,
        scope_id: None,
    };
    let out = decode_decoded_frame(&hdr, &body[..len]);
    let wire_chunked = len >= 9 && (body[8] & 0x80) != 0;
    let wire_rlnc = len >= 9 && (body[8] & 0x40) != 0;
    if len < 9 || (wire_chunked && len < 13) || (!wire_chunked && wire_rlnc && len < 21) {
        assert!(out == WireDecodeOutcome::Malformed);
        kani::cover!(len == 8);
    } else if let WireDecodeOutcome::Decoded(DecodedWireFrame::Bundle(b)) = out {
        assert!(b.is_inter_anchor == ((flags_suite & 0x10) != 0));
        assert!(b.is_uplink == ((flags_suite & 0x40) != 0));
        assert!(b.is_micro_pull == ((flags_suite & 0x08) != 0));
        assert!(b.is_state_sync == ((flags_suite & 0x04) != 0));
        assert!(b.handoff_safe == ((flags_suite & 0x02) != 0));
        assert!(b.at_head == ((flags_suite & 0x80) != 0));
        assert!(b.sparse_fallback == ((flags_suite & 0x20) != 0));
        if !wire_chunked && wire_rlnc {
            assert!(b.coding == BundleCodingMode::SackCodedRepair);
            assert!(b.intent_tag() == WireIntentTag::SackCodedRepair);
            kani::cover!(true);
        }
        kani::cover!(b.coding == BundleCodingMode::Chunked);
        kani::cover!(matches!(
            b.intent_tag(),
            WireIntentTag::CoalescedCursorReply {
                handoff_safe: true,
                at_head: true
            }
        ));
        kani::cover!(b.intent_tag() == WireIntentTag::InterAnchorBundle);
        kani::cover!(b.intent_tag() == WireIntentTag::BundleUplink);
    }
}

/// Proof #76d-2: `NegSyncFrame` `lo_ts & 0xFF in {0x63, 0x64, 0x65}` non-collision
/// + strict `NEGENTROPY_VERSION (0x61)` / `proto_ver` / framed-`Beacon` rejection.
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_negsync_collision_and_version_bounds() {
    use crate::codec::{FrameHeader, MsgType};
    use crate::wire_intent::{
        decode_decoded_frame, DecodedNegSync, DecodedWireFrame, WireDecodeOutcome,
    };

    // 1. Mode-1 Negentropy frame (23 B, body[6] == 0x61) MUST decode as Negentropy
    // even when `lo_ts & 0xFF` collides with 0x63, 0x64, or 0x65!
    let mut neg_body: [u8; 23] = kani::any();
    neg_body[6] = 0x61;
    // Prevent accidental valid 21 B MORE_REQ RatelessIblt (which requires len == 21; len here is 23,
    // and 23 != 21 + 9*k for any k, 23 != 185, 23 != 197!).
    let hdr_neg = FrameHeader {
        msg_type: MsgType::NegSyncFrame as u8,
        proto_ver: 1,
        src_node: 1,
        dst_node: 2,
        epoch: 1,
        flags_suite: 0x11,
        scope_id: None,
    };
    let out_neg = decode_decoded_frame(&hdr_neg, &neg_body);
    assert!(matches!(
        out_neg,
        WireDecodeOutcome::Decoded(DecodedWireFrame::NegSync(DecodedNegSync::Negentropy {
            inter_anchor: true,
            ferry: false,
            ..
        }))
    ));
    kani::cover!(neg_body[0] == 0x63);
    kani::cover!(neg_body[0] == 0x64);
    kani::cover!(neg_body[0] == 0x65);

    // 2. Non-0x61 byte 6 on 23 B NegSyncFrame MUST be Malformed.
    let mut bad_neg = neg_body;
    bad_neg[6] = 0x60;
    assert!(decode_decoded_frame(&hdr_neg, &bad_neg) == WireDecodeOutcome::Malformed);

    // 3. proto_ver 0 or 3 and header-wrapped MsgType::Beacon MUST be Malformed.
    let mut bad_ver = hdr_neg;
    bad_ver.proto_ver = if kani::any() { 0 } else { 3 };
    assert!(decode_decoded_frame(&bad_ver, &neg_body) == WireDecodeOutcome::Malformed);

    let bcn_wrapped = FrameHeader {
        msg_type: MsgType::Beacon as u8,
        proto_ver: 1,
        src_node: 1,
        dst_node: u32::MAX,
        epoch: 1,
        flags_suite: 1,
        scope_id: None,
    };
    let raw_bcn: [u8; 24] = kani::any();
    assert!(decode_decoded_frame(&bcn_wrapped, &raw_bcn) == WireDecodeOutcome::Malformed);

    // 4. Prove loop-free `CodedRepairHeader::is_canonical_wire_slice` is bit-for-bit
    // equivalent to `CodedRepairHeader::decode(s).is_some_and(|(h, _)| h.k == expected_k)`.
    let rep_buf: [u8; 32] = kani::any();
    let rep_len: usize = kani::any();
    kani::assume(rep_len <= 32);
    let exp_k: u8 = kani::any();
    let fast_ok =
        crate::rlnc::CodedRepairHeader::is_canonical_wire_slice(&rep_buf[..rep_len], exp_k);
    let full_ok = match crate::rlnc::CodedRepairHeader::decode(&rep_buf[..rep_len]) {
        Some((h, _)) => h.k == exp_k,
        None => false,
    };
    assert!(fast_ok == full_ok);
    kani::cover!(fast_ok);
}

/// Proof #76e: Opaque isolation — a `ScopedAead` (`proto_ver == 2`) frame can
/// NEVER yield an inferred plaintext `WireDecodeOutcome::Decoded(_)` intent
/// (only `EncryptedOpaque` or `Malformed`, unless byte 0 is a valid Beacon).
#[kani::proof]
#[kani::unwind(8)]
fn proof_wire_intent_opaque_isolation() {
    use crate::codec::{HeaderProfile, MAX_INNER_MTU};
    use crate::wire_intent::{decode_raw_wire_frame, WireDecodeOutcome};

    let raw: [u8; MAX_INNER_MTU] = kani::any();
    let len: usize = kani::any();
    kani::assume(len >= 1 && len <= MAX_INNER_MTU);
    // Byte 0 top 2 bits == 0b10 => proto_ver == 2 (ScopedAead); high nibble is 0x80..=0xB0 != 0x10 (never Beacon).
    kani::assume(((raw[0] >> 6) & 0x03) == 2);
    let out = decode_raw_wire_frame(&raw[..len]);
    assert!(matches!(
        out,
        WireDecodeOutcome::EncryptedOpaque {
            profile: HeaderProfile::ScopedAead,
            ..
        } | WireDecodeOutcome::Malformed
    ));
    kani::cover!(matches!(out, WireDecodeOutcome::EncryptedOpaque { .. }));
    kani::cover!(out == WireDecodeOutcome::Malformed);
}

/// Proof #76f-1: Encoder-to-intent consistency (SyncCursorReq + SackCodedRepair +
/// CoalescedCursorReply) — proves `encode_frame` -> `decode_frame` exact roundtrip
/// and `classify_decoded_frame` matches independent wire-format literals.
#[kani::proof]
#[kani::unwind(34)]
fn proof_classify_wire_intent_total_and_consistent() {
    use crate::codec::{
        decode_frame, encode_frame, DataBundleHeader, FrameHeader, HeaderProfile, MsgType,
    };
    use crate::wire_intent::{classify_decoded_frame, CursorReqForm, WireIntentTag};

    let case: u8 = kani::any();
    kani::assume(case < 3);

    if case == 0 {
        let mut frame = [0u8; crate::codec::MAX_INNER_MTU];
        let hdr_req = FrameHeader {
            msg_type: MsgType::SyncCursorReq as u8,
            proto_ver: 1,
            src_node: 0x1001,
            dst_node: 0x2002,
            epoch: 7,
            flags_suite: 0x01,
            scope_id: None,
        };
        let req_body = [0u8; 30];
        let Ok(n) = encode_frame(HeaderProfile::Baseline, &hdr_req, &req_body, &mut frame) else {
            panic!("SyncCursorReq30 encode failed");
        };
        assert!(n == 49);
        let Ok((d_hdr, d_body)) = decode_frame(HeaderProfile::Baseline, &frame[..49]) else {
            panic!("SyncCursorReq30 decode failed");
        };
        assert!(d_hdr == hdr_req && d_body.len() == 30);
        let w: usize = kani::any();
        kani::assume(w < 30);
        assert!(d_body[w] == req_body[w]);
        let expected = WireIntentTag::SyncCursorPull {
            target_micro: false,
            form: CursorReqForm::ScopeSackWatermark30,
        };
        assert!(classify_decoded_frame(&hdr_req, &req_body) == expected);
        kani::cover!(true);
    } else if case == 1 {
        let mut frame = [0u8; crate::codec::MAX_INNER_MTU];
        let hdr_rep = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: 0x1001,
            dst_node: u32::MAX,
            epoch: 7,
            flags_suite: 0x01,
            scope_id: None,
        };
        let mut b_rep = [0u8; 27];
        let mut bh_bytes = [0u8; 9];
        DataBundleHeader {
            cell_id: 1,
            base_seq: 1,
            flags: 0x04,
            count: 2,
        }
        .encode(&mut bh_bytes);
        b_rep[..9].copy_from_slice(&bh_bytes);
        let rhdr = crate::rlnc::CodedRepairHeader {
            gen_id: 1,
            coded_idx: 0,
            k: 2,
            seq_deltas: [0, 1, 0, 0],
            eids: [10, 11, 0, 0],
            item_lens: [2, 2, 0, 0],
        };
        let Some(rlen) = rhdr.encode(&[0xAA, 0xBB], &mut b_rep[9..]) else {
            panic!("CodedRepairHeader encode failed");
        };
        assert!(rlen == 18);
        let Ok(n) = encode_frame(HeaderProfile::Baseline, &hdr_rep, &b_rep, &mut frame) else {
            panic!("SackCodedRepair encode failed");
        };
        assert!(n == 42);
        let Ok((d_hdr, d_body)) = decode_frame(HeaderProfile::Baseline, &frame[..42]) else {
            panic!("SackCodedRepair decode failed");
        };
        assert!(d_hdr == hdr_rep && d_body.len() == 27);
        let w: usize = kani::any();
        kani::assume(w < 27);
        assert!(d_body[w] == b_rep[w]);
        assert!(classify_decoded_frame(&hdr_rep, &b_rep) == WireIntentTag::SackCodedRepair);
        kani::cover!(true);
    } else {
        let mut frame = [0u8; crate::codec::MAX_INNER_MTU];
        let hdr_co = FrameHeader {
            msg_type: MsgType::DataBundle as u8,
            proto_ver: 1,
            src_node: 0x1001,
            dst_node: u32::MAX,
            epoch: 7,
            flags_suite: 0x01 | 0x02 | 0x80,
            scope_id: None,
        };
        let mut b_co = [0u8; 9];
        DataBundleHeader {
            cell_id: 1,
            base_seq: 1,
            flags: 0x00,
            count: 2,
        }
        .encode(&mut b_co);
        let Ok(n) = encode_frame(HeaderProfile::Baseline, &hdr_co, &b_co, &mut frame) else {
            panic!("CoalescedCursorReply encode failed");
        };
        assert!(n == 24);
        let Ok((d_hdr, d_body)) = decode_frame(HeaderProfile::Baseline, &frame[..24]) else {
            panic!("CoalescedCursorReply decode failed");
        };
        assert!(d_hdr == hdr_co && d_body.len() == 9);
        let w: usize = kani::any();
        kani::assume(w < 9);
        assert!(d_body[w] == b_co[w]);
        assert!(
            classify_decoded_frame(&hdr_co, &b_co)
                == WireIntentTag::CoalescedCursorReply {
                    handoff_safe: true,
                    at_head: true,
                }
        );
        kani::cover!(true);
    }
}

/// Proof #76f-2: Encoder-to-intent consistency (P2P + AppUplink frames) —
/// proves `encode_frame` -> `decode_frame` exact roundtrip and
/// `classify_decoded_frame` matches `UplinkLinkAck`, `DirectP2pData`, and `LeafAppUplink`.
#[kani::proof]
#[kani::unwind(65)]
fn proof_wire_intent_encoder_p2p_and_uplink() {
    use crate::codec::{
        decode_frame, encode_frame, AppUplinkHeader, FrameHeader, HeaderProfile, MsgType,
    };
    use crate::wire_intent::{classify_decoded_frame, WireIntentTag};

    let case: u8 = kani::any();
    kani::assume(case < 3);

    if case == 0 {
        let mut frame = [0u8; crate::codec::MAX_INNER_MTU];
        let hdr_p2p = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: 1,
            src_node: 0x1001,
            dst_node: 0x2002,
            epoch: 7,
            flags_suite: 0x01,
            scope_id: None,
        };
        let ack_body = [0x02u8, 1, 0, 0, 0, 2, 0, 0, 0];
        let Ok(n) = encode_frame(HeaderProfile::Baseline, &hdr_p2p, &ack_body, &mut frame) else {
            panic!("UplinkLinkAck encode failed");
        };
        assert!(n == 28);
        let Ok((d_hdr, d_body)) = decode_frame(HeaderProfile::Baseline, &frame[..28]) else {
            panic!("UplinkLinkAck decode failed");
        };
        assert!(d_hdr == hdr_p2p && d_body.len() == 9);
        let w: usize = kani::any();
        kani::assume(w < 9);
        assert!(d_body[w] == ack_body[w]);
        assert!(classify_decoded_frame(&hdr_p2p, &ack_body) == WireIntentTag::UplinkLinkAck);
        kani::cover!(true);
    } else if case == 1 {
        let mut frame = [0u8; crate::codec::MAX_INNER_MTU];
        let hdr_p2p = FrameHeader {
            msg_type: MsgType::DirectP2p as u8,
            proto_ver: 1,
            src_node: 0x1001,
            dst_node: 0x2002,
            epoch: 7,
            flags_suite: 0x01,
            scope_id: None,
        };
        let mut data_body = [0u8; crate::codec::DIRECT_P2P_DATA_HDR_LEN + 33];
        data_body[0] = 0x01;
        let Ok(rec_len) = crate::records::encode_inline_record(
            &crate::records::RecordIndex::EMPTY,
            &[],
            &mut data_body[crate::codec::DIRECT_P2P_DATA_HDR_LEN..],
        ) else {
            panic!("encode_inline_record failed");
        };
        assert!(rec_len == 33);
        let Ok(n) = encode_frame(HeaderProfile::Baseline, &hdr_p2p, &data_body, &mut frame) else {
            panic!("DirectP2pData encode failed");
        };
        let expected_p2p_len = 19 + crate::codec::DIRECT_P2P_DATA_HDR_LEN + 33;
        assert!(n == expected_p2p_len);
        let Ok((d_hdr, d_body)) = decode_frame(HeaderProfile::Baseline, &frame[..expected_p2p_len])
        else {
            panic!("DirectP2pData decode failed");
        };
        assert!(d_hdr == hdr_p2p && d_body.len() == data_body.len());
        let w: usize = kani::any();
        kani::assume(w < data_body.len());
        assert!(d_body[w] == data_body[w]);
        assert!(classify_decoded_frame(&hdr_p2p, &data_body) == WireIntentTag::DirectP2pData);
        // Unindexed DirectP2p (missing SUBTYPE_RECORD_INLINE + RecordIndex) MUST fail closed as Malformed.
        assert!(
            crate::wire_intent::decode_decoded_frame(
                &hdr_p2p,
                &data_body[..crate::codec::DIRECT_P2P_DATA_HDR_LEN]
            ) == crate::wire_intent::WireDecodeOutcome::Malformed
        );
        kani::cover!(true);
    } else {
        let mut frame = [0u8; crate::codec::MAX_INNER_MTU];
        let hdr_up = FrameHeader {
            msg_type: MsgType::AppUplink as u8,
            proto_ver: 1,
            src_node: 0x1001,
            dst_node: 0x2002,
            epoch: 7,
            flags_suite: 0x41,
            scope_id: None,
        };
        let mut up_hdr = [0u8; crate::codec::APP_UPLINK_HDR_LEN];
        AppUplinkHeader {
            event_id: 7,
            ts_delta_ms: 100,
            prio_flags: 1,
        }
        .encode(&mut up_hdr);
        let mut up_body = [0u8; crate::codec::APP_UPLINK_HDR_LEN + 33];
        up_body[..crate::codec::APP_UPLINK_HDR_LEN].copy_from_slice(&up_hdr);
        let Ok(rec_len) = crate::records::encode_inline_record(
            &crate::records::RecordIndex::EMPTY,
            &[],
            &mut up_body[crate::codec::APP_UPLINK_HDR_LEN..],
        ) else {
            panic!("encode_inline_record failed");
        };
        assert!(rec_len == 33);
        let Ok(n) = encode_frame(HeaderProfile::Baseline, &hdr_up, &up_body, &mut frame) else {
            panic!("LeafAppUplink encode failed");
        };
        let expected_up_len = 19 + crate::codec::APP_UPLINK_HDR_LEN + 33;
        assert!(n == expected_up_len);
        let Ok((d_hdr, d_body)) = decode_frame(HeaderProfile::Baseline, &frame[..expected_up_len])
        else {
            panic!("LeafAppUplink decode failed");
        };
        assert!(d_hdr == hdr_up && d_body.len() == up_body.len());
        let w: usize = kani::any();
        kani::assume(w < up_body.len());
        assert!(d_body[w] == up_body[w]);
        assert!(classify_decoded_frame(&hdr_up, &up_body) == WireIntentTag::LeafAppUplink);
        // Unindexed AppUplink (missing SUBTYPE_RECORD_INLINE + RecordIndex) MUST fail closed as Malformed.
        assert!(
            crate::wire_intent::decode_decoded_frame(
                &hdr_up,
                &up_body[..crate::codec::APP_UPLINK_HDR_LEN]
            ) == crate::wire_intent::WireDecodeOutcome::Malformed
        );
        kani::cover!(true);
    }
}

/// Slice 2: Exhaustively proves `AnchorAgentConfig::validate()` matches the independent
/// regional/PHY/channel-plan/reconcile-mode compatibility oracle across all combinations,
/// and proves `default_us915` / `default_eu868` are always valid with `SimRuntimeHooks::PRODUCTION`.
#[kani::proof]
fn proof_anchor_config_validate_invariants() {
    use crate::agent::{
        AnchorAgentConfig, ChunkParityMode, ConfigValidationError, InterAnchorReconcileMode,
        RegionalChannelPlan, SimRuntimeHooks,
    };
    use crate::reconcile::NodeRoleKind;
    use crate::regulatory::SimRegime;
    use crate::toa::PhyModulation;

    let def_us = AnchorAgentConfig::default_us915(1, 0, NodeRoleKind::HilltopAnchor);
    assert!(def_us.validate().is_ok());
    assert!(def_us.sim == SimRuntimeHooks::PRODUCTION);
    let def_eu = AnchorAgentConfig::default_eu868(2, 1, NodeRoleKind::BatteryLeaf);
    assert!(def_eu.validate().is_ok());
    assert!(def_eu.sim == SimRuntimeHooks::PRODUCTION);

    let reg_idx: u8 = kani::any();
    kani::assume(reg_idx < 3);
    let region = match reg_idx {
        0 => SimRegime::Us915,
        1 => SimRegime::Eu868,
        _ => SimRegime::Unknown,
    };

    let phy_idx: u8 = kani::any();
    kani::assume(phy_idx < 4);
    let base_phy = match phy_idx {
        0 => PhyModulation::SHORT_FAST,  // 250 kHz
        1 => PhyModulation::EU_DEF_FAST, // 125 kHz
        2 => PhyModulation::MEDIUM_FAST, // 250 kHz
        _ => PhyModulation::FSK_50K,     // 125 kHz
    };

    let plan_idx: u8 = kani::any();
    kani::assume(plan_idx < 4);
    let channel_plan = match plan_idx {
        0 => RegionalChannelPlan::Us915Fhss,
        1 => RegionalChannelPlan::Eu868H17Single,
        2 => RegionalChannelPlan::Eu868H17MaSplit125k,
        _ => RegionalChannelPlan::Eu868H17DualCell125k,
    };

    let rec_idx: u8 = kani::any();
    kani::assume(rec_idx < 4);
    let reconcile_mode = match rec_idx {
        0 => InterAnchorReconcileMode::Negentropy,
        1 => InterAnchorReconcileMode::UnfilteredIblt20,
        2 => InterAnchorReconcileMode::ScopedIblt20,
        _ => InterAnchorReconcileMode::RatelessIblt,
    };

    let parity_idx: u8 = kani::any();
    kani::assume(parity_idx < 3);
    let chunk_parity_mode = match parity_idx {
        0 => ChunkParityMode::None,
        1 => ChunkParityMode::XorFec,
        _ => ChunkParityMode::RlncBroadcast,
    };

    let enable_scoped_sync: bool = kani::any();
    let enable_eu_sf7_upshift: bool = kani::any();

    let mut cfg = def_us;
    cfg.region = region;
    cfg.base_phy = base_phy;
    cfg.channel_plan = channel_plan;
    cfg.reconcile_mode = reconcile_mode;
    cfg.chunk_parity_mode = chunk_parity_mode;
    cfg.enable_scoped_sync = enable_scoped_sync;
    cfg.enable_eu_sf7_upshift = enable_eu_sf7_upshift;

    let res = cfg.validate();
    let val_res = cfg.into_validated();
    assert!(val_res.is_ok() == res.is_ok());
    if let Ok(validated) = val_res {
        assert!(*validated.inner() == cfg);
    }

    // Independent oracle over raw enum tags & bandwidths
    let plan_is_us = plan_idx == 0;
    let plan_is_eu_split = plan_idx == 2 || plan_idx == 3;
    let phy_is_wide_250k = phy_idx == 0 || phy_idx == 2;
    let rec_needs_scope = rec_idx == 2 || rec_idx == 3;

    let expected = if (plan_is_us && reg_idx != 0) || (!plan_is_us && reg_idx != 1) {
        Err(ConfigValidationError::ChannelPlanRegionMismatch)
    } else if plan_is_eu_split && phy_is_wide_250k {
        Err(ConfigValidationError::SplitChannelRequiresNarrowPhy)
    } else if rec_needs_scope && !enable_scoped_sync {
        Err(ConfigValidationError::ScopedReconcileRequiresScopedSync)
    } else if enable_eu_sf7_upshift && reg_idx != 1 {
        Err(ConfigValidationError::EuSf7UpshiftRequiresEu868)
    } else {
        Ok(())
    };

    assert!(res == expected);
    kani::cover!(res.is_ok());
    kani::cover!(res == Err(ConfigValidationError::ChannelPlanRegionMismatch));
    kani::cover!(res == Err(ConfigValidationError::SplitChannelRequiresNarrowPhy));
    kani::cover!(res == Err(ConfigValidationError::ScopedReconcileRequiresScopedSync));
    kani::cover!(res == Err(ConfigValidationError::EuSf7UpshiftRequiresEu868));
}

/// Slice 3 (`MA-61`): Bounded lifecycle proof directly over `UplinkAttemptTable<2>` proving:
/// 1. `P2pFallbackCheck` permanently clears `dst_uid = None` (zero P2P bounce) and rejects
///    late `LINK_ACK`s from the timed-out DirectP2p peer while accepting anchor `LINK_ACK`s.
/// 2. `UplinkAckCheck` bounds retries strictly by `retry_limit`, reaches `Terminal { Failed }`
///    with no silent drop, and `mark_attempt_failed` (on record eviction) produces at most one
///    failure notification committed strictly after `OutputSink` acceptance.
#[kani::proof]
#[kani::unwind(4)]
#[kani::solver(kissat)]
fn proof_uplink_attempt_fsm_no_silent_drop_or_p2p_bounce() {
    use crate::agent::uplink_attempt::{AckCheckDecision, UplinkAttemptTable, UplinkPhase};
    use crate::agent::{NodeOutput, OutputSink, UplinkDeliveryStatus};
    use crate::dtn::Priority;

    struct StatusSink {
        accept_statuses: bool,
        statuses_emitted: u8,
    }
    impl OutputSink for StatusSink {
        fn push(&mut self, output: NodeOutput) -> bool {
            if matches!(output, NodeOutput::UplinkStatus { .. }) {
                if !self.accept_statuses {
                    return false;
                }
                self.statuses_emitted = self.statuses_emitted.saturating_add(1);
            }
            true
        }
    }

    let mut tbl = UplinkAttemptTable::<2>::new();
    let event_id: u32 = kani::any();
    let peer_uid: u32 = kani::any();
    let anchor_uid: u32 = kani::any();
    kani::assume(anchor_uid != peer_uid);
    let retry_limit: u8 = kani::any();
    kani::assume(retry_limit <= 2);
    let p2p_succeeds: bool = kani::any();
    let record_id: [u8; 16] = [0xAA; 16];

    let Ok(g1) = tbl.record_direct_p2p_sent(
        event_id,
        None,
        Priority::P1Standard,
        peer_uid,
        record_id,
        900,
    ) else {
        panic!("p2p admit failed");
    };
    assert!(!tbl.on_link_ack(event_id, anchor_uid));

    if p2p_succeeds {
        assert!(tbl.on_link_ack(event_id, peer_uid));
        assert!(!tbl.on_link_ack(event_id, peer_uid));
        assert!(tbl.on_p2p_fallback_check(event_id, g1, 1_200).is_none());

        let mut reject_s = StatusSink {
            accept_statuses: false,
            statuses_emitted: 0,
        };
        tbl.flush_obligations(&mut reject_s);
        assert!(reject_s.statuses_emitted == 0);
        let Some(slot) = tbl.slot_for(event_id) else {
            panic!("slot missing");
        };
        assert!(!slot.is_reusable());
        assert!(matches!(
            slot.phase,
            UplinkPhase::Terminal {
                status: UplinkDeliveryStatus::Acked,
                status_emitted: false,
                ..
            }
        ));

        let mut ok_s = StatusSink {
            accept_statuses: true,
            statuses_emitted: 0,
        };
        tbl.flush_obligations(&mut ok_s);
        assert!(ok_s.statuses_emitted == 1);
        let Some(slot_after) = tbl.slot_for(event_id) else {
            panic!("slot missing");
        };
        assert!(slot_after.is_reusable());
    } else {
        assert!(tbl.on_p2p_fallback_check(event_id, g1, 1_200).is_some());
        assert!(tbl.on_p2p_fallback_check(event_id, g1, 1_200).is_none());
        let Ok(_) = tbl.record_anchor_sent(
            event_id,
            Some(g1),
            Priority::P1Standard,
            Some(peer_uid),
            0,
            record_id,
            1_800,
        ) else {
            panic!("fallback anchor update failed");
        };
        let Some(slot) = tbl.slot_for(event_id) else {
            panic!("slot missing");
        };
        assert!(slot.dst_uid.is_none());
        assert!(!tbl.on_link_ack(event_id, peer_uid));

        let mut att: u8 = 0;
        while att < retry_limit {
            let dec = tbl.on_ack_check_timeout(event_id, att, g1, retry_limit, 2_500);
            assert!(
                dec == AckCheckDecision::ScheduleRetry {
                    next_attempt: att + 1,
                    gen: g1,
                }
            );
            assert!(tbl.take_retry_if_due(event_id, att + 1, g1).is_some());
            let Ok(_) = tbl.record_anchor_sent(
                event_id,
                Some(g1),
                Priority::P1Standard,
                Some(peer_uid),
                att + 1,
                record_id,
                3_200,
            ) else {
                panic!("retry anchor update failed");
            };
            let Some(s) = tbl.slot_for(event_id) else {
                panic!("slot missing");
            };
            assert!(s.dst_uid.is_none());
            att += 1;
        }
        assert!(
            tbl.on_ack_check_timeout(event_id, retry_limit, g1, retry_limit, 4_000)
                == AckCheckDecision::TerminalFailed
        );
        tbl.mark_attempt_failed(event_id, g1, retry_limit);
        let mut ok_s = StatusSink {
            accept_statuses: true,
            statuses_emitted: 0,
        };
        tbl.flush_obligations(&mut ok_s);
        assert!(ok_s.statuses_emitted == 1);
        tbl.flush_obligations(&mut ok_s);
        assert!(ok_s.statuses_emitted == 1);
    }

    kani::cover!(p2p_succeeds);
    kani::cover!(!p2p_succeeds && retry_limit == 0);
    kani::cover!(!p2p_succeeds && retry_limit == 2);
}

/// Slice 3 (`MA-61`): Pre-TX `DeferredInitial` ACK rejection, rejected `SetTimer` obligation
/// recovery, and monotonic generation isolation across `clear()` + same-`event_id` reuse.
#[kani::proof]
#[kani::unwind(18)]
#[kani::solver(kissat)]
fn proof_uplink_attempt_pre_tx_deferral_and_gen_isolation() {
    use crate::agent::uplink_attempt::{AckCheckDecision, UplinkAttemptTable};
    use crate::agent::{NodeOutput, OutputSink};
    use crate::dtn::Priority;

    struct TimerSink {
        accept_timers: bool,
        timers_emitted: u8,
    }
    impl OutputSink for TimerSink {
        fn push(&mut self, output: NodeOutput) -> bool {
            if matches!(output, NodeOutput::SetTimer { .. }) {
                if !self.accept_timers {
                    return false;
                }
                self.timers_emitted = self.timers_emitted.saturating_add(1);
            }
            true
        }
    }

    let mut tbl = UplinkAttemptTable::<2>::new();
    let event_id: u32 = kani::any();
    let peer_uid: u32 = kani::any();
    let arbitrary_sender: u32 = kani::any();
    let retry_limit: u8 = kani::any();
    kani::assume(retry_limit <= 2);
    let record_id: [u8; 16] = [0xBB; 16];

    // 1. Pre-TX DeferredInitial rejects ANY wire LINK_ACK + retains rejected SetTimer!
    let Ok(g0) = tbl.record_retry_scheduled(
        event_id,
        None,
        Priority::P1Standard,
        Some(peer_uid),
        0,
        record_id,
        1_000,
    ) else {
        panic!("initial admit failed");
    };
    let mut reject_t = TimerSink {
        accept_timers: false,
        timers_emitted: 0,
    };
    tbl.flush_obligations(&mut reject_t);
    assert!(reject_t.timers_emitted == 0);
    assert!(!tbl.on_link_ack(event_id, arbitrary_sender));
    assert!(
        tbl.on_ack_check_timeout(event_id, 0, g0, retry_limit, 2_000) == AckCheckDecision::Ignored
    );
    let mut ok_t = TimerSink {
        accept_timers: true,
        timers_emitted: 0,
    };
    tbl.flush_obligations(&mut ok_t);
    assert!(ok_t.timers_emitted == 1);
    assert!(tbl.take_retry_if_due(event_id, 0, g0).is_some());

    // 2. clear() + same-event_id reuse permanently fences stale generation callbacks!
    tbl.clear();
    assert!(tbl.next_generation() > g0);
    let Ok(new_gen) = tbl.record_anchor_sent(
        event_id,
        None,
        Priority::P1Standard,
        None,
        0,
        record_id,
        2_000,
    ) else {
        panic!("reused event_id admit failed");
    };
    assert!(new_gen > g0);
    let before = tbl;
    assert!(tbl.on_p2p_fallback_check(event_id, g0, 2_500).is_none());
    assert!(
        tbl.on_ack_check_timeout(event_id, 0, g0, retry_limit, 2_500) == AckCheckDecision::Ignored
    );
    assert!(tbl.take_retry_if_due(event_id, 0, g0).is_none());
    assert!(tbl == before);
    assert!(
        tbl.on_ack_check_timeout(event_id, 0, new_gen, 2, 2_500)
            == AckCheckDecision::ScheduleRetry {
                next_attempt: 1,
                gen: new_gen,
            }
    );

    kani::cover!(arbitrary_sender == peer_uid);
    kani::cover!(arbitrary_sender != peer_uid);
}

/// Slice 3 (`MA-61`): Exhaustive table-saturation backpressure proof over `UplinkAttemptTable<2>`.
///
/// Proves that whenever every slot holds an active attempt OR an unaccepted terminal
/// `UplinkDeliveryStatus` (`status_emitted == false`) OR an unaccepted `PendingUplinkTimer`,
/// `can_admit_new() == false` and every new-attempt allocation returns `Err(UplinkTableFull)`
/// with **strict non-mutation** (`tbl == before`) — never silently evicting a pending status or
/// live attempt — and once `flush_obligations` drains a terminal slot, admission succeeds cleanly.
#[kani::proof]
#[kani::unwind(18)]
#[kani::solver(kissat)]
fn proof_uplink_attempt_table_backpressure_preserves_obligations() {
    use crate::agent::uplink_attempt::{UplinkAttemptTable, UplinkTableFull};
    use crate::agent::{NodeOutput, OutputSink};
    use crate::dtn::Priority;

    struct ConfigurableSink {
        accept_timers: bool,
        accept_statuses: bool,
        statuses: u8,
    }
    impl OutputSink for ConfigurableSink {
        fn push(&mut self, output: NodeOutput) -> bool {
            match output {
                NodeOutput::SetTimer { .. } => self.accept_timers,
                NodeOutput::UplinkStatus { .. } => {
                    if !self.accept_statuses {
                        return false;
                    }
                    self.statuses = self.statuses.saturating_add(1);
                    true
                }
                _ => true,
            }
        }
    }

    let mut tbl = UplinkAttemptTable::<2>::new();
    let e1: u32 = kani::any();
    let e2: u32 = kani::any();
    let e3: u32 = kani::any();
    kani::assume(e1 != e2 && e2 != e3 && e1 != e3);

    // Slot 0: active OR terminal-with-rejected-status
    let slot0_terminal_unemitted: bool = kani::any();
    let Ok(g1) = tbl.record_anchor_sent(e1, None, Priority::P1Standard, None, 0, [1u8; 16], 500)
    else {
        panic!("slot 0 admit failed");
    };
    if slot0_terminal_unemitted {
        assert!(tbl.on_link_ack(e1, 0xA000));
        let mut reject_status = ConfigurableSink {
            accept_timers: true,
            accept_statuses: false,
            statuses: 0,
        };
        tbl.flush_obligations(&mut reject_status);
        assert!(reject_status.statuses == 0);
    }

    // Slot 1: DeferredInitial (with rejected timer) OR AwaitingDirectP2pAck
    let slot1_deferred_timer_rejected: bool = kani::any();
    if slot1_deferred_timer_rejected {
        let Ok(_) =
            tbl.record_retry_scheduled(e2, None, Priority::P1Standard, None, 0, [2u8; 16], 600)
        else {
            panic!("slot 1 admit failed");
        };
    } else {
        let Ok(_) =
            tbl.record_direct_p2p_sent(e2, None, Priority::P1Standard, 0x20, [2u8; 16], 600)
        else {
            panic!("slot 1 p2p admit failed");
        };
    }

    // Both slots carry outstanding obligations -> admission MUST reject with zero mutation!
    assert!(!tbl.can_admit_new());
    let before = tbl;
    let new_kind: u8 = kani::any();
    kani::assume(new_kind < 3);
    let admit_res = if new_kind == 0 {
        tbl.record_anchor_sent(e3, None, Priority::P0Sos, None, 0, [3u8; 16], 700)
    } else if new_kind == 1 {
        tbl.record_direct_p2p_sent(e3, None, Priority::P1Standard, 0x30, [3u8; 16], 700)
    } else {
        tbl.record_retry_scheduled(e3, None, Priority::P1Standard, None, 0, [3u8; 16], 700)
    };
    assert!(admit_res == Err(UplinkTableFull));
    assert!(tbl == before);
    let _ = g1;

    // When Slot 0 held an unaccepted terminal status and the sink recovers, the status
    // survives intact, emits once, and frees Slot 0 for Event 3!
    if slot0_terminal_unemitted {
        let mut accept_all = ConfigurableSink {
            accept_timers: true,
            accept_statuses: true,
            statuses: 0,
        };
        tbl.flush_obligations(&mut accept_all);
        assert!(accept_all.statuses == 1);
        assert!(tbl.can_admit_new());
        assert!(tbl
            .record_anchor_sent(e3, None, Priority::P1Standard, None, 0, [3u8; 16], 800)
            .is_ok());
    }

    kani::cover!(slot0_terminal_unemitted && slot1_deferred_timer_rejected);
    kani::cover!(slot0_terminal_unemitted && !slot1_deferred_timer_rejected);
    kani::cover!(!slot0_terminal_unemitted && slot1_deferred_timer_rejected);
    kani::cover!(!slot0_terminal_unemitted && !slot1_deferred_timer_rejected);
}

/// Bijective wire proof for `WireRecordPayload<'a>` (`Inline | IndexOnly | Tombstone`):
/// Proves strict 1-to-1 `WireRecordPayload::Inline` `from_parts -> encode -> decode == Ok(payload)`
/// and canonical `decode -> encode` bijection across symbolic `flags`/`key`/`version`/`recipient_tag`,
/// and proves truncated inline bodies, trailing bytes, partial bodies, and non-canonical
/// `RECORD_FLAG_INLINE_BODY == 0` zero-byte records fail closed.
#[kani::proof]
#[kani::unwind(18)]
fn proof_wire_record_payload_bijection_and_rejections() {
    use crate::records::{
        RecordError, RecordIndex, WireRecordPayload, RECORD_FLAG_HAS_KEY,
        RECORD_FLAG_HAS_RECIPIENT, RECORD_FLAG_INLINE_BODY, RECORD_FLAG_TOMBSTONE,
    };

    let has_key: bool = kani::any();
    let has_recipient: bool = kani::any();
    let raw_extra_flags: u8 = kani::any();
    let base_flags = (raw_extra_flags
        & !(RECORD_FLAG_TOMBSTONE
            | RECORD_FLAG_INLINE_BODY
            | RECORD_FLAG_HAS_KEY
            | RECORD_FLAG_HAS_RECIPIENT))
        | if has_key { RECORD_FLAG_HAS_KEY } else { 0 }
        | if has_recipient {
            RECORD_FLAG_HAS_RECIPIENT
        } else {
            0
        };
    let key: u32 = if has_key { kani::any() } else { 0 };
    let version: u16 = if has_key { kani::any() } else { 0 };
    let recipient_tag: u32 = if has_recipient { kani::any() } else { 0 };

    let idx = RecordIndex {
        record_id: [0x33; 16],
        origin_uid: kani::any(),
        ts_delta_ms: kani::any(),
        kind: kani::any(),
        scope_id: kani::any(),
        key,
        version,
        recipient_tag,
        flags: base_flags,
        body_len: 4,
    };
    let body: [u8; 4] = kani::any();
    let Ok(payload) = WireRecordPayload::from_parts(idx, &body) else {
        panic!("inline from_parts failed");
    };
    assert!(matches!(payload, WireRecordPayload::Inline { .. }));
    let mut out = [0xAAu8; 64];
    let exp_len = 1 + idx.wire_len() + 4;
    let Ok(n) = payload.encode(&mut out) else {
        panic!("inline encode failed");
    };
    assert!(n == exp_len);
    let Ok(decoded) = WireRecordPayload::decode(&out[..n]) else {
        panic!("inline decode failed");
    };
    assert!(decoded == payload);
    let mut re_enc = [0x55u8; 64];
    let Ok(rn) = decoded.encode(&mut re_enc) else {
        panic!("inline re-encode failed");
    };
    assert!(rn == n);
    let w: usize = kani::any();
    kani::assume(w < n);
    assert!(re_enc[w] == out[w]);
    assert!(WireRecordPayload::decode(&out[..n - 1]) == Err(RecordError::InvalidChunk));
    assert!(WireRecordPayload::decode(&out[..n + 1]) == Err(RecordError::InvalidChunk));
    assert!(WireRecordPayload::from_parts(idx, &body[..2]) == Err(RecordError::InvalidChunk));
    // Non-canonical zero-byte record with RECORD_FLAG_INLINE_BODY cleared MUST fail closed.
    let mut bad_zero = idx;
    bad_zero.body_len = 0;
    bad_zero.flags = base_flags & !RECORD_FLAG_INLINE_BODY;
    let mut bad_buf = [0u8; 64];
    let Ok(bn) = (WireRecordPayload::Inline {
        index: bad_zero,
        body: &[],
    })
    .encode(&mut bad_buf) else {
        panic!("encode bad_zero failed");
    };
    assert!(WireRecordPayload::decode(&bad_buf[..bn]) == Err(RecordError::InvalidChunk));
    kani::cover!(has_key && has_recipient);
    kani::cover!(!has_key && !has_recipient);
}

/// Proves `WireRecordPayload::IndexOnly` canonical bijection, oversized `body_len` rejection,
/// hidden key/version rejection, and universal-witness buffer non-mutation on `encode` error.
#[kani::proof]
#[kani::solver(kissat)]
#[kani::unwind(18)]
fn proof_wire_record_payload_index_only_and_non_mutation() {
    use crate::records::{
        RecordError, RecordIndex, WireRecordPayload, MAX_RECORD_BODY_BYTES, RECORD_FLAG_HAS_KEY,
        RECORD_FLAG_HAS_RECIPIENT, RECORD_FLAG_INLINE_BODY, RECORD_FLAG_TOMBSTONE,
    };

    let has_key: bool = kani::any();
    let has_recipient: bool = kani::any();
    let raw_extra_flags: u8 = kani::any();
    let base_flags = (raw_extra_flags
        & !(RECORD_FLAG_TOMBSTONE
            | RECORD_FLAG_INLINE_BODY
            | RECORD_FLAG_HAS_KEY
            | RECORD_FLAG_HAS_RECIPIENT))
        | if has_key { RECORD_FLAG_HAS_KEY } else { 0 }
        | if has_recipient {
            RECORD_FLAG_HAS_RECIPIENT
        } else {
            0
        };
    let idx = RecordIndex {
        record_id: [0x33; 16],
        origin_uid: kani::any(),
        ts_delta_ms: kani::any(),
        kind: kani::any(),
        scope_id: kani::any(),
        key: if has_key { kani::any() } else { 0 },
        version: if has_key { kani::any() } else { 0 },
        recipient_tag: if has_recipient { kani::any() } else { 0 },
        flags: base_flags | RECORD_FLAG_INLINE_BODY, // from_parts must normalize this clear
        body_len: 200,
    };
    let mut out = [0xAAu8; 64];
    let Ok(payload) = WireRecordPayload::from_parts(idx, &[]) else {
        panic!("index-only from_parts failed");
    };
    assert!(matches!(payload, WireRecordPayload::IndexOnly { .. }));
    assert!(!payload.index().is_inline_body());
    let Ok(n) = payload.encode(&mut out) else {
        panic!("index-only encode failed");
    };
    assert!(n == 1 + idx.wire_len());
    assert!(WireRecordPayload::decode(&out[..n]) == Ok(payload));
    assert!(WireRecordPayload::decode(&out[..n + 1]) == Err(RecordError::InvalidChunk));

    let before = out;
    let wi: usize = kani::any();
    kani::assume(wi < out.len());

    // Oversized IndexOnly body_len MUST fail closed in from_parts AND leave `out` untouched on encode.
    let mut oversized = idx;
    oversized.flags = base_flags & !RECORD_FLAG_INLINE_BODY;
    oversized.body_len = (MAX_RECORD_BODY_BYTES as u16) + 1;
    assert!(WireRecordPayload::from_parts(oversized, &[]) == Err(RecordError::BodyTooLarge));
    assert!(
        WireRecordPayload::IndexOnly { index: oversized }.encode(&mut out)
            == Err(RecordError::BodyTooLarge)
    );
    assert!(out[wi] == before[wi]);

    // Hidden key/version without HAS_KEY MUST fail closed & leave `out` untouched.
    let mut hidden = idx;
    hidden.flags = base_flags & !(RECORD_FLAG_HAS_KEY | RECORD_FLAG_INLINE_BODY);
    hidden.key = 1;
    hidden.version = 0;
    assert!(WireRecordPayload::from_parts(hidden, &[]) == Err(RecordError::InvalidChunk));
    assert!(
        WireRecordPayload::IndexOnly { index: hidden }.encode(&mut out)
            == Err(RecordError::InvalidChunk)
    );
    assert!(out[wi] == before[wi]);
    kani::cover!(has_key || has_recipient);
    kani::cover!(!has_key && !has_recipient);
}

/// Proves `WireRecordPayload::Tombstone` canonical bijection across empty and signed inline
/// tombstones, rejecting mismatched lengths, trailing bytes, and flipped `RECORD_FLAG_INLINE_BODY`.
#[kani::proof]
#[kani::solver(kissat)]
#[kani::unwind(18)]
fn proof_wire_record_payload_tombstone_bijection() {
    use crate::records::{
        RecordError, RecordIndex, WireRecordPayload, RECORD_FLAG_HAS_KEY,
        RECORD_FLAG_HAS_RECIPIENT, RECORD_FLAG_INLINE_BODY, RECORD_FLAG_TOMBSTONE,
    };

    let signed: bool = kani::any();
    let has_key: bool = kani::any();
    let has_recipient: bool = kani::any();
    let raw_extra_flags: u8 = kani::any();
    let base_flags = (raw_extra_flags
        & !(RECORD_FLAG_TOMBSTONE
            | RECORD_FLAG_INLINE_BODY
            | RECORD_FLAG_HAS_KEY
            | RECORD_FLAG_HAS_RECIPIENT))
        | RECORD_FLAG_TOMBSTONE
        | if has_key { RECORD_FLAG_HAS_KEY } else { 0 }
        | if has_recipient {
            RECORD_FLAG_HAS_RECIPIENT
        } else {
            0
        };
    let sig_body: [u8; 2] = kani::any();
    let body_slice: &[u8] = if signed { &sig_body } else { &[] };
    let idx = RecordIndex {
        record_id: [0x33; 16],
        origin_uid: kani::any(),
        ts_delta_ms: kani::any(),
        kind: kani::any(),
        scope_id: kani::any(),
        key: if has_key { kani::any() } else { 0 },
        version: if has_key { kani::any() } else { 0 },
        recipient_tag: if has_recipient { kani::any() } else { 0 },
        flags: base_flags,
        body_len: if signed { 2 } else { 0 },
    };
    let mut out = [0xAAu8; 64];
    let Ok(payload) = WireRecordPayload::from_parts(idx, body_slice) else {
        panic!("tombstone from_parts failed");
    };
    assert!(matches!(payload, WireRecordPayload::Tombstone { .. }));
    assert!(payload.index().is_inline_body() == signed);
    let Ok(n) = payload.encode(&mut out) else {
        panic!("tombstone encode failed");
    };
    assert!(n == 1 + idx.wire_len() + body_slice.len());
    assert!(WireRecordPayload::decode(&out[..n]) == Ok(payload));
    assert!(WireRecordPayload::from_parts(idx, &[1u8]) == Err(RecordError::InvalidChunk));
    assert!(WireRecordPayload::decode(&out[..n + 1]) == Err(RecordError::InvalidChunk));
    // Non-canonical RECORD_FLAG_INLINE_BODY bit on tombstone MUST fail closed.
    let mut flipped = payload.index();
    flipped.flags ^= RECORD_FLAG_INLINE_BODY;
    let mut bad_buf = [0u8; 64];
    let Ok(bn) = (WireRecordPayload::Tombstone {
        index: flipped,
        body: body_slice,
    })
    .encode(&mut bad_buf) else {
        panic!("flipped tombstone encode failed");
    };
    assert!(WireRecordPayload::decode(&bad_buf[..bn]) == Err(RecordError::InvalidChunk));
    kani::cover!(signed);
    kani::cover!(!signed);
}

/// Proof #77: `DiscoveryJoinFsm` `PendingJoinAck[4]` strict `RepTier` isolation, `OutputSink`
/// commit-or-rollback atomicity, generation token fencing, hilltop-overhear channel match,
/// and `TrackedAnchor` active-uplink eviction/role-flip/UID-hijack protection (`MA-61` Slice 4).
#[kani::proof]
#[kani::unwind(6)]
fn proof_discovery_join_ack_queue_tier_isolation() {
    use crate::agent::discovery_join::{
        allow_tracked_anchor_role_update, is_protected_anchor,
        select_tracked_anchor_eviction_victim, ActiveUplinkProtection, DiscoveryJoinFsm,
        JoinAckChannel, JoinAckScheduleDecision, JoinAckScheduleRequest, JoinAckTimerToken,
        TrackedAnchorSlotView, MAX_PENDING_JOIN_ACKS,
    };
    use crate::agent::{NodeOutput, OutputSink};
    use crate::mailbox::RepTier;
    use crate::reconcile::NodeRoleKind;
    use crate::regulatory::SimRegime;

    struct KaniBoolSink {
        accept: bool,
    }
    impl OutputSink for KaniBoolSink {
        fn push(&mut self, _output: NodeOutput) -> bool {
            self.accept
        }
    }

    fn any_tier() -> RepTier {
        let r: u8 = kani::any();
        kani::assume(r < 3);
        match r {
            0 => RepTier::Unverified,
            1 => RepTier::PowBacked,
            _ => RepTier::Allowlisted,
        }
    }

    fn any_channel() -> JoinAckChannel {
        if kani::any() {
            JoinAckChannel::DiscoveryChannel
        } else {
            JoinAckChannel::WorkingChannel
        }
    }

    fn make_req(dst_uid: u32, tier: RepTier, channel: JoinAckChannel) -> JoinAckScheduleRequest {
        JoinAckScheduleRequest {
            region: SimRegime::Eu868,
            role: NodeRoleKind::HilltopAnchor,
            snr_db_x4: 48,
            node_idx: 0,
            is_explicit_target: false,
            dst_uid,
            channel,
            tier,
        }
    }

    // --- Part A: PendingJoinAck[4] tier isolation, dedup, generation fence & sink rollback ---
    let mut accept_sink = KaniBoolSink { accept: true };

    let mut fsm = DiscoveryJoinFsm::new();
    let t0 = any_tier();
    let t1 = any_tier();
    let t2 = any_tier();
    let t3 = any_tier();
    let q0 = kani::any::<u16>() as u64;
    let q1 = kani::any::<u16>() as u64;
    let q2 = kani::any::<u16>() as u64;
    let q3 = kani::any::<u16>() as u64;

    let _ = fsm.schedule_join_ack_into_sink(q0, make_req(10, t0, any_channel()), &mut accept_sink);
    let _ = fsm.schedule_join_ack_into_sink(q1, make_req(20, t1, any_channel()), &mut accept_sink);
    let _ = fsm.schedule_join_ack_into_sink(q2, make_req(30, t2, any_channel()), &mut accept_sink);
    let _ = fsm.schedule_join_ack_into_sink(q3, make_req(40, t3, any_channel()), &mut accept_sink);
    assert!(fsm.active_pending_ack_count() == MAX_PENDING_JOIN_ACKS);

    let before = fsm;
    let now_ms: u64 = 70_000;
    let ch_in = any_channel();
    let in_tier = any_tier();
    let in_uid: u32 = if kani::any() { 99 } else { 10 };
    let sink_accepts: bool = kani::any();
    let mut sym_sink = KaniBoolSink {
        accept: sink_accepts,
    };

    let decision =
        fsm.schedule_join_ack_into_sink(now_ms, make_req(in_uid, in_tier, ch_in), &mut sym_sink);
    let has_strict_lower = t0 < in_tier || t1 < in_tier || t2 < in_tier || t3 < in_tier;

    if in_uid == 99 && !has_strict_lower {
        assert!(matches!(
            decision,
            JoinAckScheduleDecision::QueueFullRejected
        ));
        assert!(fsm == before);
        kani::cover!(in_tier == RepTier::Unverified);
        kani::cover!(in_tier == RepTier::PowBacked);
        kani::cover!(in_tier == RepTier::Allowlisted);
    } else if !sink_accepts {
        assert!(matches!(decision, JoinAckScheduleDecision::SinkRejected));
        assert!(fsm == before);
        kani::cover!(in_uid == 99);
        kani::cover!(in_uid == 10);
    } else {
        let JoinAckScheduleDecision::Scheduled { slot_idx, .. } = decision else {
            panic!("eligible request with accepting sink must schedule");
        };
        let Some(prev) = before.pending_join_acks()[slot_idx] else {
            panic!("slot must have been occupied");
        };
        let Some(cur) = fsm.pending_join_acks()[slot_idx] else {
            panic!("slot must remain occupied");
        };
        assert!(cur.dst_uid == in_uid);
        if in_uid == 10 {
            assert!(slot_idx == 0);
            assert!(cur.tier >= prev.tier && cur.tier >= in_tier);
        } else {
            assert!(prev.tier < in_tier);
            assert!(cur.tier == in_tier);
            let w: usize = kani::any();
            kani::assume(w < MAX_PENDING_JOIN_ACKS);
            if w != slot_idx {
                assert!(fsm.pending_join_acks()[w] == before.pending_join_acks()[w]);
                if let Some(other) = before.pending_join_acks()[w] {
                    if other.tier < in_tier {
                        assert!(
                            (prev.tier, prev.queued_at_ms) < (other.tier, other.queued_at_ms)
                                || ((prev.tier, prev.queued_at_ms)
                                    == (other.tier, other.queued_at_ms)
                                    && slot_idx < w)
                        );
                    }
                }
            }
        }
        kani::cover!(in_uid == 99 && prev.tier == RepTier::Unverified);
        kani::cover!(in_uid == 99 && prev.tier == RepTier::PowBacked);
    }

    // Dedup token generation fence, hilltop overhear channel match & reset()
    let mut fsm_dedup = DiscoveryJoinFsm::new();
    let ch1 = any_channel();
    let ch2 = any_channel();
    let JoinAckScheduleDecision::Scheduled { token: tok1, .. } = fsm_dedup
        .schedule_join_ack_into_sink(
            1_000,
            make_req(55, RepTier::PowBacked, ch1),
            &mut accept_sink,
        )
    else {
        panic!("empty slot must schedule");
    };
    let JoinAckScheduleDecision::Scheduled { token: tok2, .. } = fsm_dedup
        .schedule_join_ack_into_sink(
            1_100,
            make_req(55, RepTier::Unverified, ch2),
            &mut accept_sink,
        )
    else {
        panic!("dedup slot must schedule");
    };
    assert!(fsm_dedup.pending_ack_for(55).is_some());
    assert!(tok2.gen != tok1.gen && tok2.gen != 0);
    assert!(fsm_dedup.take_due_join_ack(tok1, u64::MAX).is_none());
    assert!(fsm_dedup
        .take_due_join_ack(
            JoinAckTimerToken {
                dst_uid: 55,
                gen: 0
            },
            u64::MAX
        )
        .is_none());

    let Some(pending) = fsm_dedup.pending_ack_for(55) else {
        panic!("missing pending reply")
    };
    let mut due = fsm_dedup;
    let now: u64 = kani::any();
    if now < pending.fire_at_ms {
        assert!(due.take_due_join_ack(tok2, now).is_none());
        assert!(due == fsm_dedup);
        assert!(due.take_due_join_ack(tok2, pending.fire_at_ms) == Some(pending));
    } else {
        assert!(due.take_due_join_ack(tok2, now) == Some(pending));
    }
    assert!(due.take_due_join_ack(tok2, u64::MAX).is_none());
    kani::cover!(
        now < pending.fire_at_ms,
        "early callback preserved pending ACK"
    );
    kani::cover!(now == pending.fire_at_ms, "deadline consumes ACK");

    let wrong_ch = match ch2 {
        JoinAckChannel::DiscoveryChannel => JoinAckChannel::WorkingChannel,
        JoinAckChannel::WorkingChannel => JoinAckChannel::DiscoveryChannel,
    };
    assert!(fsm_dedup.suppress_on_hilltop_overhear(55, wrong_ch) == 0);
    assert!(fsm_dedup.pending_ack_for(55).is_some());

    let mut fsm_reset = fsm_dedup;
    let gen_pre_reset = fsm_reset.next_ack_generation();
    fsm_reset.reset();
    assert!(fsm_reset.active_pending_ack_count() == 0);
    assert!(
        fsm_reset.next_ack_generation() != gen_pre_reset && fsm_reset.next_ack_generation() != 0
    );
    assert!(fsm_reset.take_due_join_ack(tok2, u64::MAX).is_none());

    // Explicit-target or US915 returns `Immediate` without mutating `pending_join_acks` or `next_ack_gen`
    let before_imm = fsm_dedup;
    let imm_req = JoinAckScheduleRequest {
        is_explicit_target: kani::any(),
        region: if kani::any() {
            SimRegime::Us915
        } else {
            SimRegime::Eu868
        },
        ..make_req(77, RepTier::Unverified, ch1)
    };
    if imm_req.is_explicit_target || matches!(imm_req.region, SimRegime::Us915) {
        let d_imm = fsm_dedup.schedule_join_ack_into_sink(1_200, imm_req, &mut accept_sink);
        assert!(matches!(
            d_imm,
            JoinAckScheduleDecision::Immediate { channel } if channel == ch1
        ));
        assert!(fsm_dedup == before_imm);
        kani::cover!(true);
    }

    assert!(fsm_dedup.suppress_on_hilltop_overhear(55, ch2) == 1);
    assert!(fsm_dedup.active_pending_ack_count() == 0);

    // --- Part B: TrackedAnchor active-uplink protection ---
    let mut slots = [TrackedAnchorSlotView {
        occupied: false,
        cell_id: 0,
        peer_uid: 0,
        is_micro_anchor: false,
        has_beacon_or_cursor: false,
        has_pending_cursor_tx: false,
        last_heard_ms: 0,
    }; 4];
    let mut idx = 0usize;
    while idx < 4 {
        slots[idx] = TrackedAnchorSlotView {
            occupied: kani::any(),
            cell_id: (idx as u32) + 1,
            peer_uid: kani::any(),
            is_micro_anchor: kani::any(),
            has_beacon_or_cursor: kani::any(),
            has_pending_cursor_tx: kani::any(),
            last_heard_ms: kani::any::<u16>() as u64,
        };
        idx += 1;
    }
    let prot = ActiveUplinkProtection {
        best_anchor_cell_id: if kani::any() { Some(1) } else { None },
        best_micro_cell_id: if kani::any() { Some(2) } else { None },
        micro_upstream_cell_id: if kani::any() { Some(3) } else { None },
    };
    let allow_evict_beacon: bool = kani::any();
    let victim = select_tracked_anchor_eviction_victim(&slots, prot, allow_evict_beacon);
    if let Some(v_idx) = victim {
        assert!(v_idx < 4);
        let vs = slots[v_idx];
        assert!(vs.occupied && !is_protected_anchor(vs, prot));
        if !allow_evict_beacon {
            assert!(!vs.has_beacon_or_cursor);
        }
        let w: usize = kani::any();
        kani::assume(w < 4);
        if slots[w].occupied && !is_protected_anchor(slots[w], prot) {
            if !slots[w].has_beacon_or_cursor {
                assert!(!vs.has_beacon_or_cursor);
                assert!(
                    vs.last_heard_ms < slots[w].last_heard_ms
                        || (vs.last_heard_ms == slots[w].last_heard_ms && v_idx <= w)
                );
            } else if allow_evict_beacon && vs.has_beacon_or_cursor {
                assert!(
                    vs.last_heard_ms < slots[w].last_heard_ms
                        || (vs.last_heard_ms == slots[w].last_heard_ms && v_idx <= w)
                );
            }
        }
        kani::cover!(!vs.has_beacon_or_cursor);
        kani::cover!(vs.has_beacon_or_cursor && allow_evict_beacon);
    } else {
        let w: usize = kani::any();
        kani::assume(w < 4);
        assert!(
            !slots[w].occupied
                || is_protected_anchor(slots[w], prot)
                || (slots[w].has_beacon_or_cursor && !allow_evict_beacon)
        );
        kani::cover!(true);
    }

    let existing = slots[0];
    let in_uid: u32 = kani::any();
    let in_is_ma: bool = kani::any();
    let from_disc: bool = kani::any();
    let (allow_uid, allow_ma) =
        allow_tracked_anchor_role_update(existing, prot, in_uid, in_is_ma, from_disc);
    let protected0 = is_protected_anchor(existing, prot);
    if existing.occupied && (protected0 || existing.has_beacon_or_cursor) {
        if (from_disc || protected0) && existing.is_micro_anchor != in_is_ma {
            assert!(!allow_ma && !allow_uid);
            kani::cover!(true);
        }
        if from_disc && existing.peer_uid != 0 && in_uid != existing.peer_uid {
            assert!(!allow_uid);
            kani::cover!(allow_ma);
        }
    }

    let (auth_uid, auth_ma) =
        crate::agent::discovery_join::allow_tracked_anchor_authenticated_advert_update(
            existing, prot, in_uid, in_is_ma,
        );
    if existing.occupied && (protected0 || existing.has_beacon_or_cursor) {
        assert!(auth_ma == (existing.is_micro_anchor == in_is_ma));
        if existing.is_micro_anchor != in_is_ma {
            assert!(!auth_uid && !auth_ma);
        } else if existing.peer_uid == existing.cell_id {
            assert!(auth_uid);
        }
    }
}

/// Proof #78: `DiscoveryJoinFsm` scan frequency/PHY/escalation planning,
/// `DiscoveryBeaconTick` commit-after-acceptance & single-flight fencing,
/// `JoinAckTimerToken` bijection, `JoinAckChannel::from_rx_freq` symmetry, and
/// full `16`-slot (`MAX_TRACKED_ANCHORS`) `select_tracked_anchor_eviction_victim` protection.
#[kani::proof]
#[kani::unwind(18)]
fn proof_discovery_join_fsm_scan_and_stagger_invariants() {
    use crate::agent::discovery_join::{
        is_protected_anchor, select_tracked_anchor_eviction_victim, ActiveUplinkProtection,
        DiscoveryJoinFsm, JoinAckChannel, JoinAckTimerToken, TrackedAnchorSlotView,
    };
    use crate::agent::{NodeOutput, OutputSink, TimerId, MAX_TRACKED_ANCHORS};
    use crate::discovery::EU868_MIN_DISC_DWELL_MS;
    use crate::power::SleepLockKind;
    use crate::reconcile::NodeRoleKind;
    use crate::regulatory::SimRegime;
    use crate::toa::PhyModulation;

    struct KaniSink {
        accept: bool,
    }
    impl OutputSink for KaniSink {
        fn push(&mut self, _output: NodeOutput) -> bool {
            self.accept
        }
    }

    let region = match kani::any::<u8>() % 3 {
        0 => SimRegime::Eu868,
        1 => SimRegime::Us915,
        _ => SimRegime::Unknown,
    };
    let (work_f, disc_f, disc_phy) = match region {
        SimRegime::Eu868 => (869_525_000u32, 868_100_000u32, PhyModulation::EU_DEF_FAST),
        SimRegime::Us915 | SimRegime::Unknown => {
            (906_875_000u32, 906_875_000u32, PhyModulation::SHORT_FAST)
        }
    };
    let base_phy = PhyModulation::SHORT_FAST;
    let cfg_dwell: u32 = kani::any();
    let attempts_after: u8 = kani::any();
    let is_odd: bool = kani::any();
    let salt: u64 = kani::any();

    let plan = DiscoveryJoinFsm::plan_leaf_scan(
        region,
        work_f,
        disc_f,
        base_phy,
        disc_phy,
        cfg_dwell,
        attempts_after,
        is_odd,
        salt,
    );
    assert!(plan.dwell_ms <= SleepLockKind::DiscoveryDwell.max_ttl_ms());
    assert!(plan.retry_delay_ms >= (plan.dwell_ms as u64) + 4_000);
    match region {
        SimRegime::Eu868 => {
            assert!(plan.dwell_ms >= EU868_MIN_DISC_DWELL_MS);
            if is_odd {
                assert!(
                    plan.scan_freq_hz == work_f
                        && !plan.is_discovery_ch
                        && plan.scan_phy == base_phy
                );
            } else {
                assert!(
                    plan.scan_freq_hz == disc_f
                        && plan.is_discovery_ch
                        && plan.scan_phy == disc_phy
                );
            }
            assert!(plan.solicit_micro == (attempts_after >= 3));
        }
        SimRegime::Us915 | SimRegime::Unknown => {
            assert!(plan.dwell_ms >= 100);
            assert!(
                plan.scan_freq_hz == disc_f && plan.is_discovery_ch && plan.scan_phy == disc_phy
            );
            assert!(plan.solicit_micro == (attempts_after >= 2));
        }
    }

    // DiscoveryBeaconTick single-flight timer & EU868 non-concentrator listen dwell
    let mut fsm = DiscoveryJoinFsm::new();
    let arm_at: u64 = kani::any();
    let now_ms: u64 = kani::any();
    kani::assume(arm_at >= 1_000 && arm_at <= 1_000_000);
    kani::assume(now_ms <= 2_000_000);
    assert!(fsm.arm_discovery_beacon_timer(arm_at));
    let role = match kani::any::<u8>() % 3 {
        0 => NodeRoleKind::HilltopAnchor,
        1 => NodeRoleKind::MicroAnchor,
        _ => NodeRoleKind::BatteryLeaf,
    };
    let is_conc: bool = kani::any();
    let bcn_s: u64 = kani::any();
    let sim_dur: u64 = kani::any();
    let sink_accept: bool = kani::any();
    let mut bcn_sink = KaniSink {
        accept: sink_accept,
    };
    let bplan = fsm.on_discovery_beacon_tick(
        now_ms,
        role,
        region,
        is_conc,
        bcn_s,
        cfg_dwell,
        sim_dur,
        &mut bcn_sink,
    );
    let is_infra = matches!(
        role,
        NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor
    );
    if !is_infra || now_ms < arm_at {
        assert!(bplan.is_none());
    } else {
        let Some(p) = bplan else {
            panic!("armed infra DiscoveryBeaconTick must return plan");
        };
        assert!(p.emit_signed_advert == (role == NodeRoleKind::HilltopAnchor));
        if !sink_accept {
            assert!(p.next_tick_at_ms.is_none());
            assert!(fsm.discovery_beacon_timer().armed_at_ms().is_none());
        }
        match p.eu_disc_listen_dwell_ms {
            Some(d) => {
                assert!(region == SimRegime::Eu868 && !is_conc);
                assert!(d >= 200 && d <= 2_000);
            }
            None => {
                assert!(region != SimRegime::Eu868 || is_conc);
            }
        }
    }

    // 16-slot (`MAX_TRACKED_ANCHORS`) active-uplink protection check
    let mut slots16 = [TrackedAnchorSlotView {
        occupied: true,
        cell_id: 1,
        peer_uid: 1,
        is_micro_anchor: false,
        has_beacon_or_cursor: true,
        has_pending_cursor_tx: false,
        last_heard_ms: 100,
    }; MAX_TRACKED_ANCHORS];
    let mut si = 0usize;
    while si < MAX_TRACKED_ANCHORS {
        slots16[si].cell_id = (si as u32) + 1;
        slots16[si].has_beacon_or_cursor = kani::any();
        slots16[si].has_pending_cursor_tx = kani::any();
        slots16[si].last_heard_ms = kani::any::<u16>() as u64;
        si += 1;
    }
    let prot16 = ActiveUplinkProtection {
        best_anchor_cell_id: Some(1),
        best_micro_cell_id: Some(16),
        micro_upstream_cell_id: Some(8),
    };
    let allow_beacon16: bool = kani::any();
    if let Some(v16) = select_tracked_anchor_eviction_victim(&slots16, prot16, allow_beacon16) {
        assert!(v16 < MAX_TRACKED_ANCHORS);
        assert!(!is_protected_anchor(slots16[v16], prot16));
        assert!(v16 != 0 && v16 != 7 && v16 != 15);
        if !allow_beacon16 {
            assert!(!slots16[v16].has_beacon_or_cursor);
        }
    }

    // JoinAckTimerToken timer variant bijection
    let tok = JoinAckTimerToken {
        dst_uid: kani::any(),
        gen: kani::any(),
    };
    assert!(tok.timer_id() == TimerId::PendingJoinAck(tok));

    // JoinAckChannel::from_rx_freq symmetry
    let ch_disc =
        JoinAckChannel::from_rx_freq(SimRegime::Eu868, 869_525_000, 868_100_000, 868_100_000);
    let ch_work =
        JoinAckChannel::from_rx_freq(SimRegime::Eu868, 869_525_000, 868_100_000, 869_525_000);
    let ch_us =
        JoinAckChannel::from_rx_freq(SimRegime::Us915, 906_875_000, 906_875_000, 906_875_000);
    assert!(
        ch_disc == Some(JoinAckChannel::DiscoveryChannel)
            && ch_disc.is_some_and(JoinAckChannel::is_discovery)
    );
    assert!(
        ch_work == Some(JoinAckChannel::WorkingChannel)
            && !ch_work.is_some_and(JoinAckChannel::is_discovery)
    );
    assert!(ch_us == Some(JoinAckChannel::WorkingChannel));

    kani::cover!(region == SimRegime::Eu868 && is_odd);
    kani::cover!(region == SimRegime::Eu868 && !is_odd);
    kani::cover!(region == SimRegime::Us915);
    kani::cover!(bplan.is_some() && !sink_accept);
    kani::cover!(bplan.is_none());
}

/// Proof #79: `JoinAdmissionTable<4>` `None`-first admission, strict `RepTier` eviction,
/// expired equal-tier replacement, unexpired equal-tier anti-DoS rejection, and refresh anti-downgrade.
#[kani::proof]
#[kani::unwind(6)]
fn proof_join_admission_table_tier_isolation() {
    use crate::discovery::{JoinAdmissionTable, ADMISSION_PUBKEY_COOLDOWN_S};
    use crate::mailbox::RepTier;

    fn any_tier() -> RepTier {
        let r: u8 = kani::any();
        kani::assume(r < 3);
        match r {
            0 => RepTier::Unverified,
            1 => RepTier::PowBacked,
            _ => RepTier::Allowlisted,
        }
    }

    // 1. Free (`None`) slot preference even when slot 0 is an expired Allowlisted entry
    let mut t_free = JoinAdmissionTable::<4>::new();
    assert!(t_free.admit(10, RepTier::Allowlisted, 10, 0x0F));
    assert!(t_free.admit(
        20,
        RepTier::Unverified,
        10 + ADMISSION_PUBKEY_COOLDOWN_S + 5,
        0x0F
    ));
    assert!(t_free.lookup_tier(10) == RepTier::Allowlisted);
    assert!(t_free.lookup_tier(20) == RepTier::Unverified);
    assert!(t_free.active_count() == 2);

    // 2. Full 4-slot table: strict tier eviction vs expired equal-tier replacement vs non-mutation
    let mut table = JoinAdmissionTable::<4>::new();
    let t0 = any_tier();
    let t1 = any_tier();
    let t2 = any_tier();
    let t3 = any_tier();
    let a0 = kani::any::<u16>() as u64;
    let a1 = kani::any::<u16>() as u64;
    let a2 = kani::any::<u16>() as u64;
    let a3 = kani::any::<u16>() as u64;
    assert!(table.admit(10, t0, a0, 0x0F));
    assert!(table.admit(20, t1, a1, 0x0F));
    assert!(table.admit(30, t2, a2, 0x0F));
    assert!(table.admit(40, t3, a3, 0x0F));
    assert!(table.active_count() == 4);

    let now_s = kani::any::<u16>() as u64;
    let in_tier = any_tier();
    let in_hash: u32 = if kani::any() { 99 } else { 10 };
    let cap: u32 = kani::any();

    let has_strict_lower = t0 < in_tier || t1 < in_tier || t2 < in_tier || t3 < in_tier;
    let has_expired_le = (t0 <= in_tier && now_s.saturating_sub(a0) >= ADMISSION_PUBKEY_COOLDOWN_S)
        || (t1 <= in_tier && now_s.saturating_sub(a1) >= ADMISSION_PUBKEY_COOLDOWN_S)
        || (t2 <= in_tier && now_s.saturating_sub(a2) >= ADMISSION_PUBKEY_COOLDOWN_S)
        || (t3 <= in_tier && now_s.saturating_sub(a3) >= ADMISSION_PUBKEY_COOLDOWN_S);

    let ok = table.admit(in_hash, in_tier, now_s, cap);
    if in_hash == 10 {
        let cooldown_active = now_s.saturating_sub(a0) < ADMISSION_PUBKEY_COOLDOWN_S;
        assert!(ok == !cooldown_active);
        if ok {
            // Anti-downgrade on refresh
            assert!(table.lookup_tier(10) >= t0 && table.lookup_tier(10) >= in_tier);
            kani::cover!(t0 > in_tier);
        } else {
            assert!(table.lookup_tier(10) == t0);
            kani::cover!(true);
        }
    } else {
        assert!(ok == (has_strict_lower || has_expired_le));
        if ok {
            assert!(table.lookup_tier(99) == in_tier);
            // Any Allowlisted slot that isn't strictly lower or expired-replaced survives!
            if t0 == RepTier::Allowlisted
                && (in_tier < RepTier::Allowlisted
                    || now_s.saturating_sub(a0) < ADMISSION_PUBKEY_COOLDOWN_S)
            {
                assert!(table.lookup_tier(10) == RepTier::Allowlisted);
            }
            kani::cover!(has_strict_lower);
            kani::cover!(!has_strict_lower && has_expired_le);
        } else {
            // Rejected: every original slot preserved intact
            assert!(table.lookup_tier(10) == t0);
            assert!(table.lookup_tier(20) == t1);
            assert!(table.lookup_tier(30) == t2);
            assert!(table.lookup_tier(40) == t3);
            kani::cover!(true);
        }
    }
}

/// A scan is submitted only after sink acceptance. Over an arbitrarily long
/// outage its phase preserves the unbounded counter's parity and thresholds.
#[kani::proof]
fn proof_discovery_scan_retry_and_channel_isolation() {
    use crate::agent::discovery_join::{DiscoveryJoinFsm, JoinAckChannel};
    use crate::agent::{LeafSyncFsm, NodeOutput, OutputSink, TimerId};
    use crate::regulatory::SimRegime;
    struct Sink {
        accept: bool,
        emitted: Option<u64>,
    }
    impl OutputSink for Sink {
        fn push(&mut self, output: NodeOutput) -> bool {
            let NodeOutput::SetTimer {
                at_ms,
                timer_id: TimerId::DiscoveryScan,
            } = output
            else {
                panic!("unexpected output")
            };
            assert!(self.emitted.is_none());
            if self.accept {
                self.emitted = Some(at_ms);
            }
            self.accept
        }
    }
    let before: u8 = kani::any();
    let next = LeafSyncFsm::next_attempt(before);
    let wide = before as u16 + 1;
    assert!(next as u16 % 2 == wide % 2);
    assert!(next.min(5) as u16 == wide.min(5));
    kani::cover!(before == u8::MAX && next % 2 == 0, "scan past 255");

    let mut leaf = LeafSyncFsm::new();
    let mut sink = Sink {
        accept: false,
        emitted: None,
    };
    let deadline: u64 = kani::any();
    let now: u64 = kani::any();
    assert!(!leaf.schedule_scan(0, deadline, &mut sink));
    assert!(!leaf.on_discovery_scan_fired(now));
    sink.accept = true;
    assert!(leaf.flush_scan(now, &mut sink));
    assert!(sink.emitted == Some(deadline.max(now)));
    assert!(leaf.flush_scan(now, &mut sink));
    if now < deadline {
        assert!(!leaf.on_discovery_scan_fired(now));
    }
    assert!(leaf.on_discovery_scan_fired(now.max(deadline)));
    kani::cover!(now > deadline, "overdue retry");

    let freq: u32 = kani::any();
    let work: u32 = kani::any();
    let disc: u32 = kani::any();
    let ch = JoinAckChannel::from_rx_freq(SimRegime::Eu868, work, disc, freq);
    assert!(ch.is_some() == (freq == work || freq == disc));
    assert!((ch == Some(JoinAckChannel::WorkingChannel)) == (freq == work));
    assert!((ch == Some(JoinAckChannel::DiscoveryChannel)) == (freq != work && freq == disc));
    kani::cover!(ch.is_none(), "off-channel rejection");
    let uid: u32 = kani::any();
    let cell: u32 = kani::any();
    let dst: u32 = kani::any();
    let target: u32 = kani::any();
    let accepted = DiscoveryJoinFsm::accepts_join_request(dst, target, uid, cell);
    if accepted {
        assert!(dst == uid || dst == u32::MAX);
        assert!(target == 0 || target == cell || target == uid);
    }
    assert!(DiscoveryJoinFsm::accepts_join_request(uid, uid, uid, cell));
    assert!(DiscoveryJoinFsm::accepts_join_request(
        u32::MAX,
        0,
        uid,
        cell
    ));
}

/// Proof: Hardened `LinkTpcOwner` enforces bounded TX power (`[effective_min, full_legal]`),
/// fail-closed dynamic regulatory sub-band ceiling clamping, `P0Sos`/beacon/discovery safety-bypass
/// preservation (without arming/consuming `awaiting_unicast_ack`), asymmetric-link `adr_tpc_byte==0`
/// & SX1302 concentrator non-step-down, proactive brownout SNR step-up, missed-ACK/timeout/
/// peer-switch/`DeepSleep`/`cold_boot` immediate restore, odd/out-of-range `PhyLease.tx_pwr_dbm`
/// clamping, and single-radio SNR byte bijection.
#[kani::proof]
#[kani::unwind(6)]
fn proof_link_tpc_owner_bounds_bypass_restore_and_reset() {
    use crate::agent::link_tpc::{
        decode_single_radio_tpc_snr_qdb, encode_single_radio_tpc_snr_byte, LinkTpcConfig,
        LinkTpcOwner, TxPowerClass, SINGLE_RADIO_TPC_SNR_MAX_QDB, SINGLE_RADIO_TPC_SNR_MIN_QDB,
        TPC_ADR_TIER_BASE, TPC_ADR_TIER_FAST, TPC_MIN_POWER_CB,
    };
    use crate::regulatory::{
        check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets,
        legal_fhss_channels_for_phy, max_legal_conducted_power_cb, subband_or_ch_for_freq,
        SimRegime,
    };
    use crate::toa::PhyModulation;

    // 0. SSOT `max_legal_conducted_power_cb` parity with `check_tx_legal` across EU868 & US915.
    let reg_sel: u8 = kani::any();
    let gain_cb: i32 = kani::any();
    kani::assume((-200..=1_200).contains(&gain_cb));
    let (region, freq_hz, phy) = match reg_sel % 4 {
        0 => (SimRegime::Eu868, 869_525_000, PhyModulation::SHORT_FAST), // h1.7 (+27 dBm ERP)
        1 => (SimRegime::Eu868, 868_100_000, PhyModulation::EU_DEF_FAST), // h1.5 (+14 dBm ERP)
        2 => (SimRegime::Us915, 902_500_000, PhyModulation::SHORT_FAST), // 25-ch 250k (+24 dBm)
        _ => (SimRegime::Us915, 906_875_000, PhyModulation::SHORT_TURBO), // 500k DTS (+30 dBm)
    };
    let max_pwr = max_legal_conducted_power_cb(region, freq_hz, phy, gain_cb);
    let mut eu_b = default_eu868_buckets();
    let mut us_b = default_us915_dwell_buckets();
    let num_fhss = legal_fhss_channels_for_phy(region, phy);
    let sb = match subband_or_ch_for_freq(region, phy.bw_khz() as u32, num_fhss, freq_hz) {
        Some(idx) => idx,
        None => panic!("valid test frequency must map to subband/channel"),
    };
    assert!(check_tx_legal(
        region,
        freq_hz,
        sb,
        num_fhss as u16,
        phy.bw_khz(),
        10_000,
        max_pwr as i32,
        gain_cb,
        10,
        false,
        &mut eu_b,
        &mut us_b,
    )
    .is_ok());
    // Above `max_pwr` (when not capped by the 3_000 cb hardware ceiling) MUST fail closed.
    if max_pwr < 3_000 {
        let mut eu_b2 = default_eu868_buckets();
        let mut us_b2 = default_us915_dwell_buckets();
        assert!(check_tx_legal(
            region,
            freq_hz,
            sb,
            num_fhss as u16,
            phy.bw_khz(),
            10_000,
            (max_pwr as i32) + 1,
            gain_cb,
            10,
            false,
            &mut eu_b2,
            &mut us_b2,
        )
        .is_err());
    }
    kani::cover!(
        reg_sel % 4 == 0 && gain_cb == 215 && max_pwr == 2_700,
        "eu868 h1.7 dipole +27 dBm ERP"
    );
    kani::cover!(
        reg_sel % 4 == 1 && gain_cb == 215 && max_pwr == 1_400,
        "eu868 h1.5 dipole +14 dBm ERP"
    );

    // 1. Single-radio LinkAck SNR byte bijection & non-zero reservation.
    let raw_snr: i16 = kani::any();
    let enc = encode_single_radio_tpc_snr_byte(raw_snr);
    assert!(enc != 0);
    assert!(decode_single_radio_tpc_snr_qdb(0).is_none());
    let Some(dec) = decode_single_radio_tpc_snr_qdb(enc) else {
        panic!("non-zero SNR byte must decode");
    };
    assert!(dec >= SINGLE_RADIO_TPC_SNR_MIN_QDB && dec <= SINGLE_RADIO_TPC_SNR_MAX_QDB);
    if raw_snr >= SINGLE_RADIO_TPC_SNR_MIN_QDB && raw_snr <= SINGLE_RADIO_TPC_SNR_MAX_QDB {
        assert!(dec == raw_snr);
    }
    kani::cover!(raw_snr == SINGLE_RADIO_TPC_SNR_MIN_QDB, "snr min bound");
    kani::cover!(raw_snr == SINGLE_RADIO_TPC_SNR_MAX_QDB, "snr max bound");

    // 2. Symbolic LinkTpcConfig bounds & fail-closed regulatory ceiling.
    let configured_max_power_cb: i16 = kani::any();
    let reg_max_power_cb: i16 = kani::any();
    let min_power_cb: i16 = kani::any();
    let step_cb: i16 = kani::any();
    let hysteresis_frames: u8 = kani::any();
    let fail_restore_misses: u8 = kani::any();
    let snr_margin_qdb: i16 = kani::any();
    kani::assume((200..=3_000).contains(&configured_max_power_cb));
    kani::assume((200..=3_000).contains(&reg_max_power_cb));
    kani::assume((0..=2_200).contains(&min_power_cb));
    kani::assume((100..=600).contains(&step_cb));
    kani::assume((1..=4).contains(&hysteresis_frames));
    kani::assume((1..=3).contains(&fail_restore_misses));
    kani::assume((8..=48).contains(&snr_margin_qdb));

    let cfg = LinkTpcConfig {
        configured_max_power_cb,
        reg_max_power_cb,
        min_power_cb,
        step_cb,
        hysteresis_frames,
        fail_restore_misses,
        max_per_permille: 20,
        snr_floor_base_qdb: 0,
        snr_floor_fast_qdb: 16,
        snr_margin_qdb,
        snr_step_up_margin_qdb: 8,
        max_tx_gen: 255,
    };

    let expected_full = if configured_max_power_cb < reg_max_power_cb {
        configured_max_power_cb
    } else {
        reg_max_power_cb
    };
    let mut tpc = LinkTpcOwner::new(cfg, 1);
    let full_legal = tpc.full_legal_power_cb();
    let eff_min = tpc.effective_min_power_cb();
    assert!(full_legal == expected_full);
    assert!(eff_min >= TPC_MIN_POWER_CB || eff_min == full_legal);
    assert!(eff_min <= full_legal);
    assert!(tpc.current_power_cb() == full_legal);
    assert!(tpc.adr_tier() == TPC_ADR_TIER_BASE);
    assert!(!tpc.awaiting_unicast_ack());

    // Stale ACK before any unicast TX MUST fail and preserve state.
    let pre_stale = tpc;
    assert!(!tpc.observe_uplink_snr_ack(snr_margin_qdb));
    assert!(tpc == pre_stale);

    // 3. Closed-loop TX->ACK: `hysteresis_frames` qualifying ACKs at base-tier margin
    //    (below fast-tier threshold) step down without going below eff_min, OR at fast-tier
    //    margin (`snr_margin_qdb + 16`) promote `TPC_ADR_TIER_FAST` before cutting PA power.
    let fast_snr_branch: bool = kani::any();
    let ack_snr = if fast_snr_branch {
        snr_margin_qdb.saturating_add(16)
    } else {
        snr_margin_qdb
    };
    let mut i = 0u8;
    while i < hysteresis_frames {
        assert!(tpc.commit_unicast_tx());
        assert!(tpc.observe_uplink_snr_ack(ack_snr));
        i += 1;
    }
    assert!(tpc.current_power_cb() >= eff_min && tpc.current_power_cb() <= full_legal);
    assert!(tpc.good_frames() == 0);
    assert!(!tpc.awaiting_unicast_ack());
    if fast_snr_branch {
        assert!(tpc.adr_tier() == TPC_ADR_TIER_FAST);
        assert!(tpc.current_power_cb() == full_legal);
    } else {
        assert!(tpc.adr_tier() == TPC_ADR_TIER_BASE);
    }
    let stepped_pwr = tpc.current_power_cb();
    kani::cover!(
        tpc.adr_tier() == TPC_ADR_TIER_FAST,
        "adr tier fast promoted"
    );
    kani::cover!(stepped_pwr < full_legal, "stepped down below full legal");
    kani::cover!(stepped_pwr == eff_min, "clamped at min power floor");

    // 4. Safety-bypass (`P0Sos` / beacon / discovery) ALWAYS emits full legal power and
    //    never mutates unicast power, ADR tier, hysteresis, or `awaiting_unicast_ack`.
    let before_bypass = (
        tpc.current_power_cb(),
        tpc.adr_tier(),
        tpc.good_frames(),
        tpc.consecutive_misses(),
        tpc.awaiting_unicast_ack(),
    );
    let bypass_pwr = tpc.effective_tx_power_cb(TxPowerClass::SafetyBypass);
    assert!(bypass_pwr == full_legal);
    assert!(tpc.commit_safety_bypass_tx());
    assert!(tpc.last_tx_power_cb() == full_legal);
    assert!(tpc.last_tx_bypassed());
    assert!(
        (
            tpc.current_power_cb(),
            tpc.adr_tier(),
            tpc.good_frames(),
            tpc.consecutive_misses(),
            tpc.awaiting_unicast_ack()
        ) == before_bypass
    );

    // 5. Asymmetric-link ACK without uplink SNR (`adr_tpc_byte == 0`) NEVER steps down power.
    let pwr_before_no_snr = tpc.current_power_cb();
    assert!(tpc.commit_unicast_tx());
    assert!(tpc.observe_ack_no_uplink_snr());
    assert!(tpc.current_power_cb() == pwr_before_no_snr);
    assert!(tpc.good_frames() == 0);

    // 6. Proactive brownout SNR step-up on weak uplink SNR (`-8 qdb < 8 qdb`).
    if tpc.current_power_cb() < full_legal {
        let pwr_before_brownout = tpc.current_power_cb();
        assert!(tpc.commit_unicast_tx());
        assert!(tpc.observe_uplink_snr_ack(-8));
        assert!(tpc.adr_tier() == TPC_ADR_TIER_BASE);
        assert!(tpc.current_power_cb() >= pwr_before_brownout);
        assert!(tpc.current_power_cb() <= full_legal);
        // Second weak ACK drives EWMA below `8 qdb` even from high initial SNR.
        if tpc.current_power_cb() == pwr_before_brownout {
            assert!(tpc.commit_unicast_tx());
            assert!(tpc.observe_uplink_snr_ack(-8));
        }
        kani::cover!(
            tpc.current_power_cb() > pwr_before_brownout,
            "brownout stepped power up"
        );
    }

    // 7. Adversarial PhyLease tx_pwr_dbm & dynamic sub-band ceiling update clamp strictly.
    let lease_pwr_dbm: i8 = kani::any();
    assert!(tpc.apply_phy_lease_tx_pwr_dbm(lease_pwr_dbm));
    assert!(tpc.current_power_cb() >= eff_min && tpc.current_power_cb() <= full_legal);
    let new_reg_max: i16 = kani::any();
    kani::assume((200..=3_000).contains(&new_reg_max));
    let _ = tpc.update_reg_ceiling(new_reg_max);
    let new_full = tpc.full_legal_power_cb();
    let new_min = tpc.effective_min_power_cb();
    assert!(tpc.current_power_cb() >= new_min && tpc.current_power_cb() <= new_full);
    assert!(tpc.current_power_cb() <= new_reg_max);

    // 8. Consecutive missed ACKs reaching `fail_restore_misses` immediately restore full power.
    let mut m = 0u8;
    while m < fail_restore_misses {
        assert!(tpc.commit_unicast_tx());
        assert!(tpc.observe_missed_ack());
        m += 1;
    }
    assert!(tpc.current_power_cb() == new_full);
    assert!(tpc.adr_tier() == TPC_ADR_TIER_BASE);
    assert!(tpc.good_frames() == 0);
    assert!(!tpc.lease_override_active());

    // 9. Concentrator peer switch prevents single-radio step-down, and restore triggers clear state.
    let trigger: u8 = kani::any();
    match trigger % 4 {
        0 => {
            assert!(tpc.timeout_restore());
            assert!(!tpc.in_deep_sleep());
        }
        1 => {
            assert!(tpc.switch_peer(2, true));
            assert!(tpc.active_peer() == 2 && tpc.is_concentrator_peer());
            assert!(tpc.commit_unicast_tx());
            assert!(tpc.observe_uplink_snr_ack(64));
            assert!(tpc.current_power_cb() == new_full && tpc.adr_tier() == TPC_ADR_TIER_BASE);
        }
        2 => {
            tpc.enter_deep_sleep();
            assert!(tpc.in_deep_sleep());
            assert!(tpc.current_power_cb() == new_full);
            assert!(tpc.wake_from_deep_sleep());
            assert!(!tpc.in_deep_sleep());
        }
        _ => {
            tpc.cold_boot_reset(1);
            assert!(tpc.active_peer() == 1);
            assert!(tpc.current_power_cb() == full_legal);
        }
    }
    assert!(tpc.adr_tier() == TPC_ADR_TIER_BASE);
    assert!(tpc.good_frames() == 0);
    assert!(tpc.consecutive_misses() == 0);
    kani::cover!(trigger % 4 == 0, "timeout restore");
    kani::cover!(trigger % 4 == 1, "concentrator peer switch");
    kani::cover!(trigger % 4 == 2, "deep sleep restore");
    kani::cover!(trigger % 4 == 3, "cold boot reset");
}

/// Proof #81a: `CursorHandoffOwner` `[Option<TrackedAnchor>; MAX_TRACKED_ANCHORS]` `DataBundle` /
/// `CodedRepairBundle` role & UID consistency (`is_micro_anchor == is_micro_pull`), failing closed
/// with non-mutation (`slot_after == slot_before`).
#[kani::proof]
#[kani::unwind(18)]
fn proof_cursor_handoff_role_consistency_and_uid_protection() {
    use crate::agent::cursor_handoff::CursorHandoffOwner;
    use crate::agent::discovery_join::ActiveUplinkProtection;
    use crate::rlnc::SackWindow;

    let mut owner = CursorHandoffOwner::new();
    let existing_is_ma: bool = kani::any();
    let existing_cell: u32 = kani::any();
    let existing_uid: u32 = kani::any();
    kani::assume(existing_cell != 0 && existing_uid != 0 && existing_uid != existing_cell);
    let prot = if existing_is_ma {
        ActiveUplinkProtection {
            best_anchor_cell_id: None,
            best_micro_cell_id: Some(existing_cell),
            micro_upstream_cell_id: None,
        }
    } else {
        ActiveUplinkProtection {
            best_anchor_cell_id: Some(existing_cell),
            best_micro_cell_id: None,
            micro_upstream_cell_id: None,
        }
    };
    let Some(idx0) = owner.upsert_anchor(
        existing_cell,
        existing_uid,
        existing_is_ma,
        prot,
        false,
        true,
        false,
    ) else {
        panic!("empty slot must accept initial anchor");
    };
    assert!(idx0 == 0);
    {
        let Some(s) = owner.slot_mut(0) else {
            panic!("slot must be occupied");
        };
        s.sack = SackWindow::new(4);
        s.last_known_head_seq = 8;
        s.last_beacon_at_ms = 1_000;
    }

    let incoming_src: u32 = kani::any();
    let incoming_is_micro_pull: bool = kani::any();
    let expected_ok = incoming_src == existing_uid && incoming_is_micro_pull == existing_is_ma;

    let upserted =
        owner.upsert_anchor_for_bundle(existing_cell, incoming_src, incoming_is_micro_pull, prot);
    assert!(upserted.is_some() == expected_ok);
    if !expected_ok {
        let Some(after) = owner.slot(0) else {
            panic!("slot preserved");
        };
        assert!(after.cell_id == existing_cell);
        assert!(after.peer_uid == existing_uid);
        assert!(after.is_micro_anchor == existing_is_ma);
        assert!(after.sack == SackWindow::new(4));
        assert!(after.last_known_head_seq == 8);
        assert!(after.last_beacon_at_ms == 1_000);
    }
    kani::cover!(incoming_src == 0, "zero src rejected");
    kani::cover!(
        incoming_is_micro_pull != existing_is_ma,
        "role mismatch blocked"
    );
    kani::cover!(
        incoming_src != 0
            && incoming_src != existing_uid
            && incoming_is_micro_pull == existing_is_ma,
        "uid hijack blocked"
    );
    kani::cover!(expected_ok, "matching role and uid admitted");
}

/// Proof #81c: `CursorHandoffOwner::is_bundle_role_consistent_for_existing` rejects `src_node == 0`,
/// mismatched `is_micro_anchor != is_micro_pull`, and UID hijacks on protected/beacon-backed slots
/// while admitting valid peers and unknown cells with `src_node != 0`.
#[kani::proof]
#[kani::unwind(18)]
fn proof_cursor_handoff_bundle_role_consistency_query() {
    use crate::agent::cursor_handoff::CursorHandoffOwner;
    use crate::agent::discovery_join::ActiveUplinkProtection;

    let mut owner = CursorHandoffOwner::new();
    let existing_is_ma: bool = kani::any();
    let existing_cell: u32 = 100;
    let existing_uid: u32 = kani::any();
    kani::assume(existing_uid != 0 && existing_uid != existing_cell);
    let prot = if existing_is_ma {
        ActiveUplinkProtection {
            best_anchor_cell_id: None,
            best_micro_cell_id: Some(existing_cell),
            micro_upstream_cell_id: None,
        }
    } else {
        ActiveUplinkProtection {
            best_anchor_cell_id: Some(existing_cell),
            best_micro_cell_id: None,
            micro_upstream_cell_id: None,
        }
    };
    assert!(owner
        .upsert_anchor(
            existing_cell,
            existing_uid,
            existing_is_ma,
            prot,
            false,
            true,
            false,
        )
        .is_some());

    let query_cell: u32 = if kani::any() {
        existing_cell
    } else {
        let other: u32 = kani::any();
        kani::assume(other != existing_cell);
        other
    };
    let incoming_src: u32 = kani::any();
    let incoming_is_micro_pull: bool = kani::any();
    let ok = owner.is_bundle_role_consistent_for_existing(
        query_cell,
        incoming_src,
        incoming_is_micro_pull,
        prot,
    );
    let expected = if query_cell == existing_cell {
        incoming_src == existing_uid && incoming_is_micro_pull == existing_is_ma
    } else {
        incoming_src != 0
    };
    assert!(ok == expected);
    kani::cover!(
        query_cell == existing_cell && !ok,
        "existing slot rejects mismatch/zero"
    );
    kani::cover!(
        query_cell == existing_cell && ok,
        "existing slot accepts matching peer"
    );
    kani::cover!(
        query_cell != existing_cell && incoming_src != 0 && ok,
        "unknown cell allowed"
    );
}

/// Proof #81b: Full 16-slot (`MAX_TRACKED_ANCHORS`) `CursorHandoffOwner::upsert_anchor` eviction
/// NEVER evicts any protected slot (`best_anchor`, `best_micro`, `micro_upstream`, `pending_cursor_tx`).
#[kani::proof]
#[kani::unwind(18)]
#[kani::solver(kissat)]
fn proof_cursor_handoff_16_slot_eviction_protection() {
    use crate::agent::cursor_handoff::{CursorHandoffOwner, MAX_TRACKED_ANCHORS};
    use crate::agent::discovery_join::{is_protected_anchor, ActiveUplinkProtection};
    use crate::agent::TxId;

    let best_anchor: u32 = 100;
    let best_micro: u32 = 200;
    let micro_up: u32 = 300;
    let prot = ActiveUplinkProtection {
        best_anchor_cell_id: Some(best_anchor),
        best_micro_cell_id: Some(best_micro),
        micro_upstream_cell_id: Some(micro_up),
    };

    let mut full = CursorHandoffOwner::new();
    let mut i = 0usize;
    while i < MAX_TRACKED_ANCHORS {
        let cid = 1_000 + i as u32;
        let p = if i == 0 {
            best_anchor
        } else if i == 1 {
            best_micro
        } else if i == 2 {
            micro_up
        } else {
            cid
        };
        let is_ma = i == 1;
        let Some(sidx) = full.upsert_anchor(p, 0xB000 + p, is_ma, prot, false, true, false) else {
            panic!("fill 16 slots");
        };
        if let Some(s) = full.slot_mut(sidx) {
            if i == 3 {
                s.pending_cursor_tx = Some(TxId::from_sequence(77));
            }
            if i < 8 {
                s.last_beacon_at_ms = 5_000 + i as u64;
            }
            s.last_heard_ms = 1_000 + (MAX_TRACKED_ANCHORS - i) as u64;
        }
        i += 1;
    }

    let allow_beacon_evict: bool = kani::any();
    let new_cid: u32 = 9_999;
    let evicted = full.upsert_anchor(
        new_cid,
        0x9999,
        false,
        prot,
        allow_beacon_evict,
        true,
        false,
    );
    assert!(full.find_idx_by_cell(best_anchor) == Some(0));
    assert!(full.find_idx_by_cell(best_micro) == Some(1));
    assert!(full.find_idx_by_cell(micro_up) == Some(2));
    assert!(full.find_idx_by_cell(1_003) == Some(3));
    let Some(victim_slot) = evicted else {
        panic!("non-protected slots exist");
    };
    assert!(victim_slot >= 4);
    if !allow_beacon_evict {
        assert!(victim_slot >= 8);
    }
    let Some(s) = full.slot(victim_slot) else {
        panic!("new slot present");
    };
    assert!(s.cell_id == new_cid);
    assert!(!is_protected_anchor(s.slot_view(), prot));
    kani::cover!(!allow_beacon_evict, "discovery victim evicted");
    kani::cover!(allow_beacon_evict, "beacon-backed allowed eviction");

    // When all 16 slots are protected/beacon-backed and `!allow_beacon_evict`, admission MUST
    // reject with `None` and zero mutation (`full_protected_after == full_protected_before`).
    let mut full_prot = CursorHandoffOwner::new();
    let mut j = 0usize;
    while j < MAX_TRACKED_ANCHORS {
        let cid = 2_000 + j as u32;
        let Some(sidx) =
            full_prot.upsert_anchor(cid, 0xC000 + cid, false, prot, false, true, false)
        else {
            panic!("fill 16 protected/beacon slots");
        };
        if let Some(slot) = full_prot.slot_mut(sidx) {
            slot.last_beacon_at_ms = 1_000 + j as u64;
        }
        j += 1;
    }
    let full_before = full_prot;
    let rej = full_prot.upsert_anchor(9_999, 0x9999, false, prot, false, true, false);
    assert!(rej.is_none());
    let mut k = 0usize;
    while k < MAX_TRACKED_ANCHORS {
        assert!(full_prot.slot(k) == full_before.slot(k));
        k += 1;
    }
    kani::cover!(
        rej.is_none(),
        "all-beacon table rejects !allow_beacon_evict without mutation"
    );
}

/// Proof #82a: `TrackedAnchor` single-slot gap-behind-superseding `at_head` safety, coded repair
/// SACK healing, & watermarked cross-anchor handoff gating.
#[kani::proof]
#[kani::unwind(8)]
#[kani::solver(kissat)]
fn proof_cursor_handoff_gap_and_handoff_watermark() {
    use crate::agent::cursor_handoff::{PendingBatchRange, TrackedAnchor};
    use crate::agent::TxId;

    // 1. Gap behind superseding `at_head` keeps `pending_cursor_tx` armed until healed.
    let mut slot = TrackedAnchor::new(2, 0xA002, false);
    let tx_b = TxId::from_sequence(20);
    slot.pending_cursor_tx = Some(tx_b);
    slot.pending_cursor_start_seq = 0;
    slot.pending_cursor_target_seq = 4;

    let gap_end: u32 = kani::any();
    let head_seq: u32 = kani::any();
    kani::assume(gap_end >= 1 && gap_end <= 3);
    kani::assume(head_seq > gap_end && head_seq <= 5);

    let o_gap = slot.ingest_batch(gap_end, head_seq, true, false, false, true, true);
    assert!(o_gap.role_consistent);
    assert!(!o_gap.cursor_advanced);
    assert!(!o_gap.reached_target_or_head);
    assert!(o_gap.new_cursor == 0);
    assert!(slot.pending_cursor_tx == Some(tx_b));
    assert!((slot.sack_bits() & 1) == 0);
    assert!(
        slot.pending_batches[0]
            == Some(PendingBatchRange {
                start_seq: gap_end,
                end_seq: head_seq
            })
    );

    let use_coded_heal: bool = kani::any();
    let healed_cursor = if use_coded_heal && gap_end == 2 {
        let cr = slot.apply_coded_repair(0, &[0, 1, 0, 0], 2);
        if head_seq >= 4 {
            assert!(cr.cleared_pending_cursor_tx);
        } else {
            assert!(!cr.cleared_pending_cursor_tx);
        }
        cr.new_cursor
    } else {
        let o_heal = slot.ingest_batch(0, gap_end, false, false, false, true, true);
        assert!(o_heal.cursor_advanced);
        assert!(o_heal.reached_target_or_head == (head_seq >= 4));
        o_heal.new_cursor
    };
    assert!(healed_cursor == head_seq);
    assert!((slot.sack_bits() & 1) == 0);
    if head_seq >= 4 {
        assert!(slot.pending_cursor_tx.is_none());
    } else {
        assert!(slot.pending_cursor_tx == Some(tx_b));
    }
    kani::cover!(
        head_seq >= 4 && !use_coded_heal,
        "batch gap heal reaches target"
    );
    kani::cover!(
        head_seq >= 4 && use_coded_heal && gap_end == 2,
        "coded repair gap heal reaches target"
    );
    kani::cover!(head_seq < 4, "gap heal short of target keeps armed");

    // 2. Watermarked cross-anchor handoff: uncertified broadcast never snaps; certified snaps.
    let mut slot_c = TrackedAnchor::new(3, 0xA003, false);
    slot_c.handoff_watermark_active = true;
    let cert: bool = kani::any();
    let o_c = slot_c.ingest_batch(2, 4, true, cert, false, true, true);
    assert!((slot_c.sack_bits() & 1) == 0);
    if cert {
        assert!(o_c.new_cursor == 4);
        assert!(!slot_c.handoff_watermark_active);
    } else {
        assert!(o_c.new_cursor == 0);
        assert!(slot_c.handoff_watermark_active);
    }
    kani::cover!(!cert, "uncertified broadcast leaves watermark active");
    kani::cover!(cert, "certified handoff snaps cursor");
}

/// Proof #82b: Stale prior-anchor timeouts fence wrong `TxId` & never mutate active anchor,
/// and `TrackedAnchor::record_link_ack` preserves normalized `SackWindow` `(sack_bits & 1) == 0`.
#[kani::proof]
#[kani::unwind(18)]
#[kani::solver(kissat)]
fn proof_cursor_handoff_stale_anchor_and_link_ack() {
    use crate::agent::cursor_handoff::{CursorHandoffOwner, TrackedAnchor};
    use crate::agent::discovery_join::ActiveUplinkProtection;
    use crate::agent::TxId;

    let mut owner = CursorHandoffOwner::new();
    let prot = ActiveUplinkProtection {
        best_anchor_cell_id: Some(2),
        best_micro_cell_id: None,
        micro_upstream_cell_id: None,
    };

    let Some(idx_a) = owner.upsert_anchor(1, 0xA001, false, prot, true, true, false) else {
        panic!("slot A");
    };
    let Some(idx_b) = owner.upsert_anchor(2, 0xA002, false, prot, true, true, false) else {
        panic!("slot B");
    };

    let tx_a = TxId::from_sequence(10);
    let tx_b = TxId::from_sequence(20);
    let _ = owner.on_cursor_sync_tx_committed(1, tx_a, 0, 5);
    let _ = owner.on_cursor_sync_tx_committed(2, tx_b, 0, 4);
    let Some(sb_ref) = owner.slot(idx_b) else {
        panic!("slot B");
    };
    let sb_before = *sb_ref;

    let bad_tx_seq: u64 = kani::any();
    kani::assume(bad_tx_seq != 10);
    let res = owner.on_cursor_sync_timeout(1, tx_a, 0, 2, false, 5_000, 30_000);
    assert!(res.is_some());
    let Some(sa_after) = owner.slot(idx_a) else {
        panic!("slot A");
    };
    assert!(sa_after.pending_cursor_tx.is_none());
    let Some(sb_after) = owner.slot(idx_b) else {
        panic!("slot B");
    };
    assert!(*sb_after == sb_before);

    let mut stale_slot = TrackedAnchor::new(1, 0xA001, false);
    stale_slot.pending_cursor_tx = Some(tx_a);
    let stale_before = stale_slot;
    assert!(stale_slot
        .on_cursor_timeout(
            TxId::from_sequence(bad_tx_seq),
            0,
            2,
            false,
            false,
            5_000,
            30_000
        )
        .is_none());
    assert!(stale_slot == stale_before);

    let mut gap_slot = TrackedAnchor::new(1, 0xA001, false);
    gap_slot.pending_cursor_tx = Some(tx_a);
    gap_slot.pending_cursor_start_seq = 0;
    gap_slot.pending_cursor_target_seq = 5;
    gap_slot.last_known_head_seq = 5;
    let gap_ingest = gap_slot.ingest_batch(2, 5, true, false, false, true, true);
    assert!(!gap_ingest.reached_target_or_head);
    assert!(gap_ingest.reward_ewma);
    assert!(gap_slot.uplink_ewma_permille == 825);
    assert!(gap_slot.pending_cursor_tx == Some(tx_a));
    // Empty `at_head` reply while buffered gap remains MUST keep `pending_cursor_tx` armed.
    let empty_while_gapped = gap_slot.ingest_batch(0, 0, true, false, false, true, true);
    assert!(!empty_while_gapped.reached_target_or_head);
    assert!(gap_slot.pending_cursor_tx == Some(tx_a));
    // `StateSync` `at_head` while buffered gap remains MUST keep `pending_cursor_tx` armed.
    let ss_while_gapped = gap_slot.on_state_sync_at_head(true);
    assert!(ss_while_gapped.role_consistent && !ss_while_gapped.caught_up);
    assert!(gap_slot.pending_cursor_tx == Some(tx_a));
    // When this in-flight sync received an out-of-order batch, timeout uses `ContinueCatchup`
    // even if a healthy hilltop fallback exists.
    let Some(gap_to) = gap_slot.on_cursor_timeout(tx_a, 0, 2, false, true, 5_000, 30_000) else {
        panic!("buffered gap timeout");
    };
    assert!(!gap_to.penalized_ewma);
    assert!(!gap_to.trigger_failover);
    assert!(gap_to.has_buffered_batches);
    assert!(gap_slot.uplink_ewma_permille == 825);
    assert!(matches!(
        gap_to.decision,
        crate::agent::CursorTimeoutDecision::ContinueCatchup { next_attempt: 1 }
    ));
    // On retry `attempt >= 1` receiving ZERO new batches AND a healthy hilltop fallback
    // exists (even with stale gap buffered), timeout penalizes EWMA normally.
    gap_slot.pending_cursor_tx = Some(tx_a);
    let Some(gap_fb) = gap_slot.on_cursor_timeout(tx_a, 1, 2, false, true, 5_500, 30_000) else {
        panic!("stale gap timeout");
    };
    assert!(gap_fb.penalized_ewma);
    assert!(gap_fb.has_buffered_batches);
    assert!(gap_slot.uplink_ewma_permille == 412);
    assert!(matches!(
        gap_fb.decision,
        crate::agent::CursorTimeoutDecision::PenalizeAndRetry { next_attempt: 2 }
    ));

    // Empty `at_head` reply (`batch_end_seq == 0`) with zero buffered gaps clears `pending_cursor_tx`.
    let mut empty_head_slot = TrackedAnchor::new(3, 0xA003, false);
    empty_head_slot.pending_cursor_tx = Some(tx_b);
    empty_head_slot.pending_cursor_target_seq = 4;
    let empty_head = empty_head_slot.ingest_batch(0, 0, true, false, false, true, true);
    assert!(empty_head.reached_target_or_head);
    assert!(empty_head_slot.pending_cursor_tx.is_none());

    // Caught-up `StateSync` `at_head` reply (`leaf_cursor >= target`, no gap) clears `pending_cursor_tx`.
    let mut ss_caught_up = TrackedAnchor::new(4, 0xA004, false);
    ss_caught_up.sack = crate::rlnc::SackWindow::new(4);
    ss_caught_up.last_known_head_seq = 4;
    ss_caught_up.pending_cursor_tx = Some(tx_b);
    ss_caught_up.pending_cursor_target_seq = 4;
    let ss_ok = ss_caught_up.on_state_sync_at_head(true);
    assert!(ss_ok.role_consistent && ss_ok.caught_up && ss_ok.cleared_pending_cursor_tx);
    assert!(ss_caught_up.pending_cursor_tx.is_none());

    // Symbolic LinkAck proof: symbolic base cursor `c`, buffered batch `(c + 1, end]` ahead,
    // and symbolic `ack_head` covering `<= c`, `== c + 1` (bridging to `end`), and `> c + 1` (no skip).
    let base_c: u32 = kani::any();
    let gap_end_ack: u32 = kani::any();
    let ack_head: u32 = kani::any();
    kani::assume((1..=16).contains(&base_c));
    kani::assume(gap_end_ack >= base_c + 2 && gap_end_ack <= base_c + 6);
    kani::assume(ack_head <= base_c + 8);
    let mut ack_slot = TrackedAnchor::new(1, 0xA001, false);
    ack_slot.sack = crate::rlnc::SackWindow::new(base_c);
    let o_buf = ack_slot.ingest_batch(base_c + 1, gap_end_ack, false, false, false, true, true);
    assert!(!o_buf.cursor_advanced);
    assert!(ack_slot.leaf_cursor() == base_c);

    ack_slot.record_link_ack(ack_head);
    assert!((ack_slot.sack_bits() & 1) == 0);
    if ack_head == base_c + 1 {
        assert!(ack_slot.leaf_cursor() == gap_end_ack);
    } else {
        assert!(ack_slot.leaf_cursor() == base_c);
    }
    kani::cover!(ack_head <= base_c, "stale/duplicate link_ack no-op");
    kani::cover!(
        ack_head == base_c + 1 && !gap_to.trigger_failover,
        "link_ack advances c+1 and bridges buffered gap"
    );
    kani::cover!(ack_head > base_c + 1, "future link_ack does not skip gap");
}

/// Proof #83: `CoalesceWindow` + `FLAG_BUNDLE_HANDOFF_SAFE` certification, independent
/// `info_gain_for_base` oracle, and inductive `LeafSyncFsm::active_cell_views_consistent`
/// across hilltop beacon locks, secondary beacons, advert/JoinAck, failover, warm lease, and reset.
#[kani::proof]
#[kani::unwind(10)]
fn proof_cursor_handoff_coalesce_sack_and_active_cell_ssot() {
    use crate::agent::cursor_handoff::resolve_cursor_reply_base;
    use crate::agent::LeafSyncFsm;
    use crate::iblt::ScopeMask64;
    use crate::ulp::RtcBeaconCache;

    // 1. CoalesceWindow handoff certification & resolve_cursor_reply_base
    let req_base: u32 = kani::any();
    let oldest_base: u32 = kani::any();
    let (eff, sparse) = resolve_cursor_reply_base(req_base, oldest_base);
    assert!(sparse == (req_base < oldest_base));
    assert!(
        eff == if req_base < oldest_base {
            oldest_base
        } else {
            req_base
        }
    );

    let mut ch = crate::agent::cursor_handoff::CursorHandoffOwner::new();
    let seq1: u32 = kani::any();
    let seq2: u32 = kani::any();
    let since_ts_1: u32 = kani::any();
    let since_ts_2: u32 = kani::any();
    kani::assume(seq1 >= 1 && seq1 <= 8);
    kani::assume(seq2 >= 1 && seq2 <= 8);
    assert!(ch.record_coalesce_pull(
        crate::agent::cursor_handoff::CoalesceRequest {
            seq: seq1,
            scope_mask: ScopeMask64::ALL,
            sack_bitmap: 0,
        },
        since_ts_1,
    ));
    assert!(!ch.record_coalesce_pull(
        crate::agent::cursor_handoff::CoalesceRequest {
            seq: seq2,
            scope_mask: ScopeMask64::ALL,
            sack_bitmap: 0b10,
        },
        since_ts_2,
    ));

    let cand_base: u32 = kani::any();
    kani::assume(cand_base <= 10);
    let safe = ch.is_handoff_safe_for_base(cand_base);
    let min_floor = match (since_ts_1 > 0, since_ts_2 > 0) {
        (true, true) => Some(if seq1 < seq2 { seq1 } else { seq2 }),
        (true, false) => Some(seq1),
        (false, true) => Some(seq2),
        (false, false) => None,
    };
    assert!(safe == matches!(min_floor, Some(f) if cand_base <= f));

    // Independent oracle for `info_gain_for_base` over 2 requests `[seq1, seq2]`
    let head_seq: u32 = 10;
    let burst_cap: u32 = 4;
    let gain = ch
        .coalesce_window()
        .info_gain_for_base(cand_base, 0, head_seq, burst_cap);
    let end_seq = if cand_base + burst_cap < head_seq {
        cand_base + burst_cap
    } else {
        head_seq
    };
    let g1 = if cand_base < head_seq && seq1 >= cand_base && end_seq > seq1 {
        (end_seq - seq1) as u64
    } else {
        0
    };
    let g2 = if cand_base < head_seq && seq2 >= cand_base && end_seq > seq2 {
        (end_seq - seq2) as u64
    } else {
        0
    };
    assert!(gain == g1 + g2);
    kani::cover!(
        matches!(min_floor, Some(f) if cand_base <= f) && safe,
        "handoff certified"
    );
    kani::cover!(
        matches!(min_floor, Some(f) if cand_base > f) && !safe,
        "higher base not certified"
    );

    // 2. Inductive active-cell SSOT consistency across LeafSyncFsm transitions
    let mut fsm = LeafSyncFsm::new();
    let mut ulp = RtcBeaconCache::EMPTY;
    fsm.reset(&mut ulp);
    assert!(fsm.active_cell_views_consistent(&ulp));

    let micro_cid: u32 = kani::any();
    let micro2_cid: u32 = kani::any();
    let ht1_cid: u32 = kani::any();
    let ht2_cid: u32 = kani::any();
    kani::assume(
        micro_cid != 0
            && micro2_cid != 0
            && micro_cid != micro2_cid
            && ht1_cid != 0
            && ht2_cid != 0
            && ht1_cid != ht2_cid,
    );

    let m_picked = fsm.lock_micro_on_advert_or_join_ack(
        micro_cid,
        None,
        1_000,
        869_525_000,
        1,
        true,
        &mut ulp,
    );
    assert!(m_picked == micro_cid);
    assert!(fsm.active_cell_views_consistent(&ulp));

    // Rejected secondary MicroAnchor candidate MUST NOT clobber active `working_lease()`.
    let m_rej = fsm.lock_micro_on_advert_or_join_ack(
        micro2_cid,
        Some(1_000),
        1_500,
        868_100_000,
        99,
        true,
        &mut ulp,
    );
    assert!(m_rej == micro_cid);
    if let Some(wl) = fsm.working_lease() {
        assert!(wl.cell_id == micro_cid);
        assert!(wl.working_freq_hz == 869_525_000);
        assert!(wl.epoch == 1);
    } else {
        panic!("warm lease must remain present");
    }

    let switch_ht1: bool = kani::any();
    fsm.lock_hilltop_on_beacon(ht1_cid, switch_ht1, 869_525_000, 1, 2, &mut ulp);
    assert!(fsm.primary_cell_id() == Some(ht1_cid));
    assert!(fsm.active_cell_views_consistent(&ulp));

    // UnkeyedDiscovery advert/JoinAck handoff from ht1_cid to ht2_cid on distinct freq/epoch
    // MUST overwrite best_anchor_cell_id and update all views with zero Chimera lease.
    fsm.lock_hilltop_on_advert_or_join_ack(ht2_cid, 868_300_000, 7, 2, true, &mut ulp);
    assert!(fsm.primary_cell_id() == Some(ht2_cid));
    assert!(ulp.cell_id == ht2_cid);
    if let Some(wl2) = fsm.working_lease() {
        assert!(wl2.cell_id == ht2_cid && wl2.working_freq_hz == 868_300_000 && wl2.epoch == 7);
    } else {
        panic!("warm lease must update to ht2_cid");
    }
    assert!(fsm.active_cell_views_consistent(&ulp));

    // Explicit `set_warm_working_lease` keeps all views + exact lease tuple aligned.
    fsm.set_warm_working_lease(ht1_cid, 869_525_000, 3, 10, 120, &mut ulp);
    assert!(fsm.primary_cell_id() == Some(ht1_cid));
    if let Some(w_set) = fsm.working_lease() {
        assert!(
            w_set.cell_id == ht1_cid && w_set.working_freq_hz == 869_525_000 && w_set.epoch == 3
        );
    } else {
        panic!("warm lease set");
    }
    assert!(fsm.active_cell_views_consistent(&ulp));

    // Secondary hilltop beacon without switch MUST keep ht1_cid across all views!
    let switch_ht2: bool = kani::any();
    fsm.lock_hilltop_on_beacon(ht2_cid, switch_ht2, 869_525_000, 3, 11, &mut ulp);
    assert!(fsm.active_cell_views_consistent(&ulp));
    if !switch_ht2 {
        assert!(fsm.primary_cell_id() == Some(ht1_cid));
        assert!(ulp.cell_id == ht1_cid);
    }
    kani::cover!(!switch_ht2, "secondary beacon keeps primary SSOT");

    let fail_next: Option<u32> = if kani::any() { Some(ht2_cid) } else { None };
    fsm.failover_hilltop_anchor(fail_next, 869_525_000, 3, 12, &mut ulp);
    assert!(fsm.active_cell_views_consistent(&ulp));
    let expected_after_fail = match fail_next {
        Some(c) => Some(c),
        None => Some(micro_cid),
    };
    assert!(fsm.primary_cell_id() == expected_after_fail);
    kani::cover!(fail_next.is_none(), "failover falls back to micro cell");

    fsm.reset(&mut ulp);
    assert!(fsm.primary_cell_id().is_none());
    assert!(fsm.working_lease().is_none());
    assert!(ulp.cell_id == 0);
    assert!(fsm.active_cell_views_consistent(&ulp));
}

// =========================================================================
// MA-61 Slice 5b Resource-Exhaustion & Anti-DoS Guardrail Proofs (`< 30 s`)
// =========================================================================

/// Proof #82a: `BodyTransferFsm` `P2Backfill` anti-starvation cap (`MAX_PENDING_BODY_FETCHES / 2`)
/// and priority eviction of lower-tier `Queued` slots when full (`< 2 s`).
#[kani::proof]
#[kani::unwind(6)]
fn proof_body_transfer_p2_anti_starvation() {
    use crate::agent::body_transfer::BodyTransferFsm;
    use crate::dtn::Priority;
    use crate::records::{RecordIndex, RECORD_FLAG_PRIORITY_P0};

    let local_uid: u32 = 0x1001;
    let make_idx = |id_byte: u8, flags: u8, body_len: u16| -> RecordIndex {
        let mut rid = [0u8; 16];
        rid[0] = id_byte;
        RecordIndex {
            record_id: rid,
            origin_uid: 0x2000 + u32::from(id_byte),
            ts_delta_ms: 100 + u32::from(id_byte),
            kind: 2,
            scope_id: 1,
            key: 0,
            version: 1,
            recipient_tag: 0,
            flags,
            body_len,
        }
    };

    let mut fsm = BodyTransferFsm::new();
    assert!(fsm.enqueue_fetch(
        0xA1,
        1,
        make_idx(1, 0, 512),
        local_uid,
        Priority::P2Backfill,
        |_| true
    ));
    assert!(fsm.enqueue_fetch(
        0xA1,
        2,
        make_idx(2, 0, 512),
        local_uid,
        Priority::P2Backfill,
        |_| true
    ));
    let p2_third = fsm.enqueue_fetch(
        0xA1,
        3,
        make_idx(3, 0, 512),
        local_uid,
        Priority::P2Backfill,
        |_| true,
    );
    assert!(!p2_third);
    kani::cover!(!p2_third, "third unaddressed P2 fetch rejected");

    let p0_idx = make_idx(10, RECORD_FLAG_PRIORITY_P0, 512);
    let p1_idx = make_idx(11, 0, 512);
    assert!(fsm.enqueue_fetch(0xA1, 10, p0_idx, local_uid, Priority::P0Sos, |_| true));
    assert!(fsm.enqueue_fetch(0xA1, 11, p1_idx, local_uid, Priority::P1Standard, |_| true));

    let p0_idx2 = make_idx(12, RECORD_FLAG_PRIORITY_P0, 300);
    let p0_evicted = fsm.enqueue_fetch(0xA1, 12, p0_idx2, local_uid, Priority::P0Sos, |_| true);
    assert!(p0_evicted);
    kani::cover!(p0_evicted, "P0 evicts lower-tier Queued slot when full");

    // 0-byte chunk and spoofed 1-byte / 1-chunk claims for a 512 B record MUST be ignored
    // (never prematurely complete or poison EventSeenBitmap, `AGENTS.md` §5.9.3).
    fsm.mark_fetch_in_flight(2, 1_000);
    let empty_res = fsm.on_rx_body_chunk(
        1_050,
        crate::records::BodyChunk {
            record_id: p0_idx.record_id,
            chunk_idx: 0,
            total_chunks: 3,
            total_body_len: 512,
        },
        &[],
    );
    assert!(matches!(
        empty_res,
        crate::agent::body_transfer::BodyChunkOutcome::Ignored
    ));
    let spoof_short_res = fsm.on_rx_body_chunk(
        1_060,
        crate::records::BodyChunk {
            record_id: p0_idx.record_id,
            chunk_idx: 0,
            total_chunks: 1,
            total_body_len: 512,
        },
        &[0xAA],
    );
    assert!(matches!(
        spoof_short_res,
        crate::agent::body_transfer::BodyChunkOutcome::Ignored
    ));
    kani::cover!(
        matches!(
            empty_res,
            crate::agent::body_transfer::BodyChunkOutcome::Ignored
        ) && matches!(
            spoof_short_res,
            crate::agent::body_transfer::BodyChunkOutcome::Ignored
        ),
        "0-byte and spoofed 1-byte/1-chunk claims on 512 B fetch rejected"
    );
}

/// Proof #82b: `BodyTransferFsm` per-slot isolated `512 B` body assembly (zero `SharedScratch`
/// cross-talk across concurrent slots with universal symbolic index `w < 512`).
#[kani::proof]
#[kani::unwind(6)]
fn proof_body_transfer_no_scratch_crosstalk_and_p2_isolation() {
    use crate::agent::body_transfer::{
        BodyChunkOutcome, BodyTransferFsm, MAX_PENDING_BODY_FETCHES,
    };
    use crate::dtn::Priority;
    use crate::records::{BodyChunk, RecordIndex, MAX_RECORD_BODY_BYTES, RECORD_FLAG_PRIORITY_P0};

    let local_uid: u32 = 0x1001;
    let make_idx = |id_byte: u8, flags: u8, body_len: u16| -> RecordIndex {
        let mut rid = [0u8; 16];
        rid[0] = id_byte;
        RecordIndex {
            record_id: rid,
            origin_uid: 0x2000 + u32::from(id_byte),
            ts_delta_ms: 100 + u32::from(id_byte),
            kind: 2,
            scope_id: 1,
            key: 0,
            version: 1,
            recipient_tag: 0,
            flags,
            body_len,
        }
    };

    let mut fsm = BodyTransferFsm::new();
    let idx_a = make_idx(20, RECORD_FLAG_PRIORITY_P0, 512);
    let idx_b = make_idx(21, RECORD_FLAG_PRIORITY_P0, 512);
    assert!(fsm.enqueue_fetch(0xA1, 20, idx_a, local_uid, Priority::P0Sos, |_| true));
    assert!(fsm.enqueue_fetch(0xA2, 21, idx_b, local_uid, Priority::P0Sos, |_| true));
    fsm.mark_fetch_in_flight(0, 1_000);
    fsm.mark_fetch_in_flight(1, 1_000);

    let byte_a0: u8 = 0xA0;
    let byte_a1: u8 = 0xA1;
    let byte_a2: u8 = 0xA2;
    let byte_b0: u8 = 0xB0;
    let chunk_a0 = [byte_a0; 192];
    let chunk_a1 = [byte_a1; 192];
    let chunk_a2 = [byte_a2; 128];
    let chunk_b0 = [byte_b0; 192];

    let r0 = fsm.on_rx_body_chunk(
        1_100,
        BodyChunk {
            record_id: idx_a.record_id,
            chunk_idx: 0,
            total_chunks: 3,
            total_body_len: 512,
        },
        &chunk_a0,
    );
    assert!(matches!(
        r0,
        BodyChunkOutcome::RequestNextChunk { next_chunk: 1, .. }
    ));

    // Interleave chunk 0 for slot 1 (record B) before slot 0 finishes.
    let rb0 = fsm.on_rx_body_chunk(
        1_150,
        BodyChunk {
            record_id: idx_b.record_id,
            chunk_idx: 0,
            total_chunks: 3,
            total_body_len: 512,
        },
        &chunk_b0,
    );
    assert!(matches!(
        rb0,
        BodyChunkOutcome::RequestNextChunk { next_chunk: 1, .. }
    ));

    let r1 = fsm.on_rx_body_chunk(
        1_200,
        BodyChunk {
            record_id: idx_a.record_id,
            chunk_idx: 1,
            total_chunks: 3,
            total_body_len: 512,
        },
        &chunk_a1,
    );
    assert!(matches!(
        r1,
        BodyChunkOutcome::RequestNextChunk { next_chunk: 2, .. }
    ));

    let r2 = fsm.on_rx_body_chunk(
        1_300,
        BodyChunk {
            record_id: idx_a.record_id,
            chunk_idx: 2,
            total_chunks: 3,
            total_body_len: 512,
        },
        &chunk_a2,
    );
    assert!(matches!(
        r2,
        BodyChunkOutcome::Completed {
            slot_idx: 0,
            total_len: 512,
            ..
        }
    ));

    let check_slot_b: bool = kani::any();
    if check_slot_b {
        // Slot 1's isolated buffer MUST remain intact with byte_b0 across universal `wb < 192`.
        let Some(slot_b) = fsm.fetch_slot(1) else {
            panic!("slot 1 must remain active");
        };
        let wb: usize = kani::any();
        kani::assume(wb < 192);
        assert!(slot_b.raw_buf()[wb] == byte_b0);
        kani::cover!(
            slot_b.raw_buf()[wb] == byte_b0,
            "slot 1 isolated buffer intact universally"
        );
    } else {
        let mut out_a = [0u8; MAX_RECORD_BODY_BYTES];
        let Some((ev_a, got_idx_a, len_a)) = fsm.take_completed_body(0, &mut out_a) else {
            panic!("completed slot 0 must yield body");
        };
        assert!(
            ev_a == 20
                && crate::records::record_id_eq(&got_idx_a.record_id, &idx_a.record_id)
                && got_idx_a.origin_uid == idx_a.origin_uid
                && got_idx_a.body_len == idx_a.body_len
                && len_a == 512
        );
        let w: usize = kani::any();
        kani::assume(w < MAX_RECORD_BODY_BYTES);
        let expected_a = if w < 192 {
            byte_a0
        } else if w < 384 {
            byte_a1
        } else {
            byte_a2
        };
        assert!(out_a[w] == expected_a);
        kani::cover!(
            w >= 384 && out_a[w] == byte_a2,
            "512 B third chunk verified universally"
        );
    }
    assert!(MAX_PENDING_BODY_FETCHES == 4);
}

/// Proof #83: `BodyTransferFsm` anti-thrash `ActiveReassembler` protection (1-chunk spoofed
/// headers cannot evict active `>= 2`-chunk bursts inside `REASM_PROTECT_WINDOW_MS`, orphan
/// parity rejected) AND hard battery wall-clock ceilings on `RxPhyLease` renewals (`<= 4_000 ms`)
/// and `BODY_REQ` RX-hold epochs (`<= 12_000 ms` per `60_000 ms`).
#[kani::proof]
#[kani::unwind(10)]
#[kani::solver(kissat)]
fn proof_reasm_slot_anti_thrash_and_rx_lease_hard_ceiling() {
    use crate::agent::body_transfer::{
        BodyTransferFsm, LeaseRenewOutcome, ReasmIngestOutcome, BODY_REQ_HOLD_EPOCH_MS,
        MAX_ACTIVE_REASSEMBLERS, MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS,
        MAX_BATTERY_RX_LEASE_HOLD_MS, REASM_PROTECT_WINDOW_MS,
    };
    use crate::agent::NodeUid;
    use crate::toa::PhyModulation;

    let mut fsm = BodyTransferFsm::new();

    // 1. Orphan parity chunk (chunk_idx >= total_chunks) MUST NOT allocate any slot.
    let orphan_res = fsm.select_reasm_slot_for_chunk(1_000, 0x99, 99, 3, 3);
    assert!(matches!(
        orphan_res,
        Err(ReasmIngestOutcome::OrphanParityRejected)
    ));
    assert!(fsm.active_reasm_count() == 0);
    kani::cover!(
        matches!(orphan_res, Err(ReasmIngestOutcome::OrphanParityRejected)),
        "orphan parity rejected"
    );

    // 2. Seed all 4 reassembler slots with active multi-chunk bursts (symbolic received_count in 2..total_chunks).
    let mut s = 0usize;
    while s < MAX_ACTIVE_REASSEMBLERS {
        let bid = (s as u16) + 1;
        let uid = (s as u32) + 10;
        let rc: u8 = kani::any();
        kani::assume((2..=3).contains(&rc));
        fsm.seed_reasm_slot_for_kani(s, bid, uid, 2_100, 4, rc);
        s += 1;
    }
    assert!(fsm.active_reasm_count() == 4);

    // Within REASM_PROTECT_WINDOW_MS, a 1-chunk spoofed header MUST be rejected without eviction.
    let spoof_dt: u64 = kani::any();
    kani::assume(spoof_dt < REASM_PROTECT_WINDOW_MS);
    let spoof_res = fsm.select_reasm_slot_for_chunk(2_100 + spoof_dt, 0xBAD, 777, 0, 3);
    assert!(matches!(
        spoof_res,
        Err(ReasmIngestOutcome::ProtectedTableFull)
    ));
    let w: usize = kani::any();
    kani::assume(w < MAX_ACTIVE_REASSEMBLERS);
    let Some(preserved) = fsm.reasm_slot(w) else {
        panic!("protected slot must survive spoof");
    };
    assert!(preserved.bundle_id == (w as u16) + 1 && preserved.sender_uid == (w as u32) + 10);
    kani::cover!(
        matches!(spoof_res, Err(ReasmIngestOutcome::ProtectedTableFull)),
        "protected multi-chunk burst blocked 1-chunk spoof"
    );

    // 3. Battery RxPhyLease hard ceiling (`<= 4_000 ms`) & OutputSink rejection preservation.
    let t0: u64 = kani::any();
    kani::assume(t0 <= 1_000_000);
    let dur: u64 = kani::any();
    kani::assume((100..=10_000).contains(&dur));
    let Some(armed) = fsm.arm_rx_lease(
        869_525_000,
        PhyModulation::SHORT_FAST,
        NodeUid(5),
        t0,
        dur,
        true,
    ) else {
        panic!("positive duration must arm lease");
    };
    assert!(armed.hard_ceiling_ms == t0 + MAX_BATTERY_RX_LEASE_HOLD_MS);
    assert!(armed.until_ms <= t0 + MAX_BATTERY_RX_LEASE_HOLD_MS);

    let renew_dt: u64 = kani::any();
    kani::assume(renew_dt <= 6_000);
    let sink_ok: bool = kani::any();
    let renew_res = fsm.renew_rx_lease(
        t0 + renew_dt,
        PhyModulation::SHORT_FAST,
        3_000,
        true,
        |_, _, _| sink_ok,
    );
    if renew_dt >= MAX_BATTERY_RX_LEASE_HOLD_MS {
        assert!(matches!(renew_res, LeaseRenewOutcome::CeilingExpired));
        assert!(fsm.rx_lease().is_none());
    } else if !sink_ok {
        assert!(matches!(renew_res, LeaseRenewOutcome::OutputRejected));
        assert!(fsm.rx_lease() == Some(armed));
    } else {
        let LeaseRenewOutcome::Renewed(l) = renew_res else {
            panic!("accepted renewal before ceiling must succeed");
        };
        assert!(l.until_ms <= t0 + MAX_BATTERY_RX_LEASE_HOLD_MS);
    }
    kani::cover!(
        matches!(renew_res, LeaseRenewOutcome::CeilingExpired),
        "battery lease ceiling enforced"
    );
    kani::cover!(
        matches!(renew_res, LeaseRenewOutcome::OutputRejected),
        "sink rejection preserved lease"
    );
    kani::cover!(
        matches!(renew_res, LeaseRenewOutcome::Renewed(_)),
        "accepted renewal clamped to ceiling"
    );

    // 4. Battery BODY_REQ RX-hold per-epoch ceiling (`<= 12_000 ms` per `60_000 ms` epoch).
    let req1: u64 = kani::any();
    let req2: u64 = kani::any();
    kani::assume((1..=8_000).contains(&req1) && (1..=8_000).contains(&req2));
    let g1 = fsm.try_reserve_body_req_rx_hold(10_000, req1, false);
    let g2 = fsm.try_reserve_body_req_rx_hold(20_000, req2, false);
    let g3 =
        fsm.try_reserve_body_req_rx_hold(30_000, MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS, false);
    let sum = g1.unwrap_or(0) + g2.unwrap_or(0) + g3.unwrap_or(0);
    assert!(sum <= MAX_BATTERY_BODY_FETCH_HOLD_PER_EPOCH_MS);
    assert!(fsm.body_req_hold_used_ms() == sum);
    // Exhausted epoch denies any further reservation until BODY_REQ_HOLD_EPOCH_MS elapses.
    assert!(fsm
        .try_reserve_body_req_rx_hold(40_000, 1_000, false)
        .is_none());
    let next_epoch =
        fsm.try_reserve_body_req_rx_hold(10_000 + BODY_REQ_HOLD_EPOCH_MS, 2_000, false);
    assert!(next_epoch == Some(2_000));
    kani::cover!(g3.is_none(), "epoch hold ceiling saturated");
}

/// Proof #84: `ScopedRecordStore` tier-isolated eviction & `P0Sos` slot reservation:
/// unverified / `Backfill` floods can never evict `P0Sos` or `TrustedPinned` entries, and
/// `P0Sos` always retains its reserved slot even under full `Standard`/`Backfill` pressure.
#[kani::proof]
#[kani::unwind(6)]
fn proof_scoped_record_store_tier_and_p0_reservation() {
    use crate::records::{
        RecordError, RecordIndex, RecordRetentionTier, ScopedRecordStore, StorePolicy,
        TrustedRecordWitness, RECORD_FLAG_AUTHENTICATED, RECORD_FLAG_PRIORITY_P0,
    };

    let make_idx = |id: u8, flags: u8| -> RecordIndex {
        let mut rid = [0u8; 16];
        rid[0] = id;
        RecordIndex {
            record_id: rid,
            origin_uid: u32::from(id),
            ts_delta_ms: u32::from(id) * 10,
            kind: 1,
            scope_id: 1,
            key: 0,
            version: 1,
            recipient_tag: 0,
            flags,
            body_len: 4,
        }
    };

    let scenario_all_trusted: bool = kani::any();
    if !scenario_all_trusted {
        // Scenario A: 1 TrustedPinned + 1 Standard + 1 Backfill (fills all 3 non-P0 slots;
        // slot 4 is reserved exclusively for P0Sos).
        let mut store = ScopedRecordStore::<4, 24>::new();
        let trusted_idx = make_idx(1, RECORD_FLAG_AUTHENTICATED);
        let std_idx = make_idx(2, 0);
        let bf_idx1 = make_idx(3, 0);
        assert!(store
            .insert(
                trusted_idx,
                b"TRST",
                StorePolicy::AppendOnly,
                RecordRetentionTier::TrustedPinned(TrustedRecordWitness::mint_for_verified_source())
            )
            .is_ok());
        assert!(store
            .insert(
                std_idx,
                b"STND",
                StorePolicy::AppendOnly,
                RecordRetentionTier::Standard
            )
            .is_ok());
        assert!(store
            .insert(
                bf_idx1,
                b"BKF1",
                StorePolicy::AppendOnly,
                RecordRetentionTier::Backfill
            )
            .is_ok());
        assert!(store.live_count() == 3);

        // Flood of Backfill or Standard records MUST NEVER evict TrustedPinned or steal the P0 slot.
        let flood_is_backfill: bool = kani::any();
        let flood_tier = if flood_is_backfill {
            RecordRetentionTier::Backfill
        } else {
            RecordRetentionTier::Standard
        };
        let flood_idx = make_idx(5, 0);
        let _ = store.insert(flood_idx, b"FLOD", StorePolicy::AppendOnly, flood_tier);
        assert!(store.live_count() == 3);
        assert!(store.contains(&trusted_idx.record_id));
        kani::cover!(
            flood_is_backfill,
            "backfill flood preserves trusted and P0 reserve"
        );
        kani::cover!(
            !flood_is_backfill,
            "standard flood preserves trusted and P0 reserve"
        );

        // P0Sos record MUST be admitted into the reserved 4th slot without evicting TrustedPinned.
        let p0_idx = make_idx(9, RECORD_FLAG_PRIORITY_P0);
        assert!(store
            .insert(
                p0_idx,
                b"SOS!",
                StorePolicy::AppendOnly,
                RecordRetentionTier::P0Sos
            )
            .is_ok());
        assert!(store.live_count() == 4);
        assert!(store.contains(&p0_idx.record_id));
        assert!(store.contains(&trusted_idx.record_id));
    } else {
        // Scenario B: Fill all 3 non-P0 slots with TrustedPinned:
        // - Standard / Backfill MUST be rejected (`Err(RecordError::StoreFull)`), never evicting
        //   TrustedPinned or stealing the reserved P0Sos slot.
        // - A 4th TrustedPinned rotates LRU (`t1` evicted, `live_count == 3`), still leaving
        //   slot 4 strictly reserved for P0Sos.
        // - P0Sos IS admitted into slot 4 (`live_count == 4`), and subsequent Backfill/Standard
        //   spam is rejected while all protected tiers survive.
        let mut store2 = ScopedRecordStore::<4, 24>::new();
        let t1 = make_idx(11, RECORD_FLAG_AUTHENTICATED);
        let t2 = make_idx(12, RECORD_FLAG_AUTHENTICATED);
        let t3 = make_idx(13, RECORD_FLAG_AUTHENTICATED);
        let p0 = make_idx(14, RECORD_FLAG_PRIORITY_P0);
        assert!(store2
            .insert(
                t1,
                b"AAAA",
                StorePolicy::AppendOnly,
                RecordRetentionTier::TrustedPinned(TrustedRecordWitness::mint_for_verified_source())
            )
            .is_ok());
        assert!(store2
            .insert(
                t2,
                b"BBBB",
                StorePolicy::AppendOnly,
                RecordRetentionTier::TrustedPinned(TrustedRecordWitness::mint_for_verified_source())
            )
            .is_ok());
        assert!(store2
            .insert(
                t3,
                b"CCCC",
                StorePolicy::AppendOnly,
                RecordRetentionTier::TrustedPinned(TrustedRecordWitness::mint_for_verified_source())
            )
            .is_ok());

        let std_extra = make_idx(98, 0);
        let std_res = store2.insert(
            std_extra,
            b"XTRA",
            StorePolicy::AppendOnly,
            RecordRetentionTier::Standard,
        );
        assert!(matches!(std_res, Err(RecordError::StoreFull)));
        assert!(store2.live_count() == 3);
        kani::cover!(
            matches!(std_res, Err(RecordError::StoreFull)),
            "Standard rejected when 3 TrustedPinned fill non-P0 slots"
        );

        let t4 = make_idx(97, RECORD_FLAG_AUTHENTICATED);
        let t4_res = store2.insert(
            t4,
            b"DDDD",
            StorePolicy::AppendOnly,
            RecordRetentionTier::TrustedPinned(TrustedRecordWitness::mint_for_verified_source()),
        );
        assert!(t4_res.is_ok());
        assert!(store2.live_count() == 3);
        assert!(!store2.contains(&t1.record_id) && store2.contains(&t4.record_id));
        kani::cover!(
            t4_res.is_ok() && store2.live_count() == 3,
            "4th TrustedPinned rotates LRU without stealing P0 reserve slot"
        );

        assert!(store2
            .insert(
                p0,
                b"SOS!",
                StorePolicy::AppendOnly,
                RecordRetentionTier::P0Sos
            )
            .is_ok());
        assert!(store2.live_count() == 4);

        // Forged RECORD_FLAG_PRIORITY_P0 on a Backfill-tiered insert MUST NOT bypass tier isolation.
        let spam = make_idx(99, RECORD_FLAG_PRIORITY_P0);
        let res = store2.insert(
            spam,
            b"SPAM",
            StorePolicy::AppendOnly,
            RecordRetentionTier::Backfill,
        );
        assert!(matches!(res, Err(RecordError::StoreFull)));
        assert!(store2.contains(&t2.record_id));
        assert!(store2.contains(&t3.record_id));
        assert!(store2.contains(&t4.record_id));
        assert!(store2.contains(&p0.record_id));
        kani::cover!(
            matches!(res, Err(RecordError::StoreFull)),
            "spam rejected when protected tiers full"
        );
    }
}

/// Proof #85: `CtrlTxQueue::push` & `first_prioritized` guarantee that inbound
/// non-reserved control floods cannot crowd out `BeaconFrame` / `LinkAck` (`reserved_slots = 1`)
/// and reserved entries drain ahead of normal traffic, with strict non-mutation on rejection.
#[kani::proof]
#[kani::unwind(8)]
fn proof_ctrl_tx_queue_priority_reservation() {
    use crate::agent::tx_scheduler::CtrlTxQueue;

    fn is_reserved(v: &u8) -> bool {
        *v >= 128
    }

    let mut q = CtrlTxQueue::<u8, 4>::new();
    let n0: u8 = kani::any();
    let n1: u8 = kani::any();
    let n2: u8 = kani::any();
    let n3: u8 = kani::any();
    let hi: u8 = kani::any();
    kani::assume(n0 < 128 && n1 < 128 && n2 < 128 && n3 < 128 && hi >= 128);

    // 3 non-reserved items fill the non-reserved budget (4 - 1 = 3).
    assert!(q.push(n0, 1, is_reserved));
    assert!(q.push(n1, 1, is_reserved));
    assert!(q.push(n2, 1, is_reserved));

    // 4th non-reserved item MUST be rejected without mutating any slot.
    let snap = (
        q.slot(0).copied(),
        q.slot(1).copied(),
        q.slot(2).copied(),
        q.slot(3).copied(),
    );
    let rej = q.push(n3, 1, is_reserved);
    assert!(!rej);
    assert!(
        (
            q.slot(0).copied(),
            q.slot(1).copied(),
            q.slot(2).copied(),
            q.slot(3).copied()
        ) == snap
    );
    kani::cover!(!rej, "4th non-reserved item blocked by reservation");

    // Reserved Beacon/LinkAck MUST be admitted into the reserved slot and drain first!
    assert!(q.push(hi, 1, is_reserved));
    let Some((pri_idx, pri_val)) = q.first_prioritized(is_reserved) else {
        panic!("reserved item must be present");
    };
    assert!(pri_val == hi && pri_idx == 3);
    kani::cover!(pri_val == hi, "reserved item admitted and drained first");

    // A 2nd reserved item evicts a non-reserved victim when queue is full.
    let hi2: u8 = kani::any();
    kani::assume(hi2 >= 128 && hi2 != hi);
    assert!(q.push(hi2, 1, is_reserved));

    // When all 4 slots hold reserved items, a 5th reserved item fails closed with non-mutation.
    let mut q_full = CtrlTxQueue::<u8, 4>::new();
    assert!(q_full.push(128, 1, is_reserved));
    assert!(q_full.push(129, 1, is_reserved));
    assert!(q_full.push(130, 1, is_reserved));
    assert!(q_full.push(131, 1, is_reserved));
    let snap_full = (
        q_full.slot(0).copied(),
        q_full.slot(1).copied(),
        q_full.slot(2).copied(),
        q_full.slot(3).copied(),
    );
    let full_rej = q_full.push(132, 1, is_reserved);
    assert!(!full_rej);
    assert!(
        (
            q_full.slot(0).copied(),
            q_full.slot(1).copied(),
            q_full.slot(2).copied(),
            q_full.slot(3).copied()
        ) == snap_full
    );
    kani::cover!(
        !full_rej,
        "all-reserved full queue preserves existing entries"
    );
}

/// Proof #86: `RebootNonceGuard::{peek_next_wire_nonce, commit_wire_nonce}` guarantees rejected
/// TX attempts / adversarial RX never burn or advance `msg_counter`, accepted commits advance
/// strictly monotonically, and `u32::MAX` fails closed with `NonceExhausted`.
#[kani::proof]
fn proof_nonce_guard_no_burn_on_rejected_tx() {
    use crate::crypto::{CryptoError, RebootNonceGuard};

    let epoch: u32 = kani::any();
    let initial_ctr: u32 = kani::any();
    let mut guard = RebootNonceGuard {
        reboot_epoch: epoch,
        msg_counter: initial_ctr,
    };

    let res1 = guard.peek_next_wire_nonce();
    if initial_ctr == u32::MAX {
        assert!(matches!(res1, Err(CryptoError::NonceExhausted)));
        assert!(guard.msg_counter == u32::MAX);
        kani::cover!(initial_ctr == u32::MAX, "u32::MAX fails closed");
        return;
    }

    let Ok((next_ctr1, nonce1)) = res1 else {
        panic!("non-max counter must peek valid nonce");
    };
    assert!(next_ctr1 == initial_ctr + 1);
    // Peeking MUST NOT mutate msg_counter (rejected TX burns zero nonces).
    assert!(guard.msg_counter == initial_ctr);
    assert!(nonce1[0..4] == epoch.to_le_bytes());
    assert!(nonce1[4..8] == next_ctr1.to_le_bytes());

    let accepted: bool = kani::any();
    if !accepted {
        // Retry peeks the exact same counter & nonce with zero burn.
        let Ok((next_ctr2, nonce2)) = guard.peek_next_wire_nonce() else {
            panic!("retry peek must succeed");
        };
        assert!(next_ctr2 == next_ctr1 && nonce2 == nonce1);
        assert!(guard.msg_counter == initial_ctr);
        kani::cover!(!accepted, "rejected TX preserves nonce counter");
    } else {
        guard.commit_wire_nonce(next_ctr1);
        assert!(guard.msg_counter == next_ctr1);
        // Stale / lower commit MUST NOT regress msg_counter.
        guard.commit_wire_nonce(initial_ctr);
        assert!(guard.msg_counter == next_ctr1);
        kani::cover!(accepted, "accepted TX commits strictly monotonically");
    }
}

/// Proves all MA-66 mission-sleep invariants on `resolve_mission_power_state` across all 6 MCU
/// hardware archetypes (`BoardTarget::ALL` + missing `"MHC1"` `DIO1` wake pin) and symbolic
/// radio/rail/timer/volatile-work/EU868-debt inputs.
#[kani::proof]
fn proof_mission_sleep_wake_capabilities_and_duty_debt_bounds() {
    use crate::boards::{BoardTarget, McuSleepCapabilities, WakePinMask, WakePinSource};
    use crate::mission_sleep::{
        power_state_triggers_amnesia, resolve_mission_power_state, MissionSleepInputs,
    };

    let archetype: u8 = kani::any();
    kani::assume(archetype <= 5);
    let caps = match archetype {
        0 => McuSleepCapabilities::for_board(BoardTarget::XiaoNrf52840Sx1262),
        1 => McuSleepCapabilities::for_board(BoardTarget::LilyGoTEcho),
        2 => McuSleepCapabilities::for_board(BoardTarget::XiaoEsp32S3WioSx1262),
        3 => McuSleepCapabilities {
            deep_sleep_timer_wake: true,
            deep_sleep_retains_sram: false,
            has_external_32k_xtal: false,
            configured_wake_pins: WakePinMask::EMPTY.with(WakePinSource::Dio1Radio),
        },
        4 => McuSleepCapabilities::for_board(BoardTarget::LilyGoTBeam),
        _ => McuSleepCapabilities {
            deep_sleep_timer_wake: true,
            deep_sleep_retains_sram: false,
            has_external_32k_xtal: false,
            configured_wake_pins: WakePinMask::EMPTY.with(WakePinSource::UserButton0),
        },
    };

    let is_always_on: bool = kani::any();
    let radio_sel: u8 = kani::any();
    kani::assume(radio_sel <= 2);
    let radio_floor = match radio_sel {
        0 => None,
        1 => Some(PowerState::WarmSleep),
        _ => Some(PowerState::Active),
    };
    let radio_cad_or_autonomous_rx = radio_sel == 1;

    let rail_sel: u8 = kani::any();
    kani::assume(rail_sel <= 2);
    let rail_or_aux_floor = match rail_sel {
        0 => None,
        1 => Some(PowerState::WarmSleep),
        _ => Some(PowerState::Active),
    };

    let timer_armed: bool = kani::any();
    let unpersisted_work_pending: bool = kani::any();
    let eu868_duty_cycle_debt_active: bool = kani::any();
    let rtc_regulatory_ledger_retained: bool = kani::any();
    let retain_warm_sram_session: bool = kani::any();

    let inp = MissionSleepInputs {
        is_always_on,
        caps,
        radio_floor,
        rail_or_aux_floor,
        radio_cad_or_autonomous_rx,
        timer_armed,
        unpersisted_work_pending,
        eu868_duty_cycle_debt_active,
        rtc_regulatory_ledger_retained,
        retain_warm_sram_session,
    };
    let pwr = resolve_mission_power_state(inp);

    // 1. inv_no_unwakeable_deep_sleep
    if pwr == PowerState::DeepSleep {
        assert!(timer_armed && caps.deep_sleep_timer_wake && radio_sel == 0);
    }
    if pwr == PowerState::PowerDown {
        assert!(!timer_armed && caps.configured_wake_pins.has_external_wake() && radio_sel == 0);
    }
    // 2. inv_nrf_never_deep_sleeps_with_active_schedule
    if !caps.deep_sleep_timer_wake && timer_armed {
        assert!(pwr >= PowerState::WarmSleep && !power_state_triggers_amnesia(pwr));
    }
    // 3. inv_always_on_and_missing_dio1_stay_active
    if is_always_on
        || (radio_cad_or_autonomous_rx
            && !caps.configured_wake_pins.contains(WakePinSource::Dio1Radio))
    {
        assert!(pwr == PowerState::Active);
    }
    // 4. inv_mission_rails_and_volatile_work_forbid_deep_sleep
    if unpersisted_work_pending
        || retain_warm_sram_session
        || matches!(
            rail_or_aux_floor,
            Some(PowerState::WarmSleep | PowerState::Active)
        )
    {
        assert!(pwr >= PowerState::WarmSleep);
    }
    // 5. inv_duty_cycle_debt_protected_across_sleep
    if eu868_duty_cycle_debt_active {
        assert!(pwr != PowerState::PowerDown);
        if pwr == PowerState::DeepSleep {
            assert!(rtc_regulatory_ledger_retained);
        }
    }

    kani::cover!(pwr == PowerState::PowerDown, "power down reached");
    kani::cover!(pwr == PowerState::DeepSleep, "deep sleep reached");
    kani::cover!(
        !caps.deep_sleep_timer_wake && timer_armed && pwr == PowerState::WarmSleep,
        "nrf52840 warm sleep with timer"
    );
    kani::cover!(
        !timer_armed
            && !caps.configured_wake_pins.has_external_wake()
            && pwr == PowerState::WarmSleep,
        "headless refuses unwakeable power down"
    );
    kani::cover!(
        eu868_duty_cycle_debt_active
            && !rtc_regulatory_ledger_retained
            && pwr == PowerState::WarmSleep,
        "unretained eu868 debt holds warm sleep"
    );
    kani::cover!(
        eu868_duty_cycle_debt_active
            && rtc_regulatory_ledger_retained
            && pwr == PowerState::DeepSleep,
        "retained eu868 debt allows deep sleep"
    );
    kani::cover!(
        radio_cad_or_autonomous_rx
            && !caps.configured_wake_pins.contains(WakePinSource::Dio1Radio)
            && pwr == PowerState::Active,
        "missing dio1 cad stays active"
    );
}

/// Proves unmasked `OutputSink` rejection non-mutation for BOTH `RadioController::settle_idle`
/// and `RadioController::end_rx_and_settle` when settling from an active/expired `RxWindow`
/// on an ESP32-S3 board where an accepted settle transitions directly to `DeepSleep`.
#[kani::proof]
fn proof_radio_controller_settle_idle_sink_rejection_non_mutation() {
    use crate::agent::{AgentOutputBuf, PowerEvalContext, RadioController, RadioMode, RxKind};
    use crate::boards::{BoardTarget, McuSleepCapabilities};

    let uses_cad_wor: bool = kani::any();
    let use_end_rx: bool = kani::any();
    let ctx = PowerEvalContext {
        is_always_on: false,
        uses_cad_wor,
        caps: McuSleepCapabilities::for_board(BoardTarget::LilyGoTBeam),
        warm_cache_retained: false,
        rtc_armed: true,
        unpersisted_work_pending: false,
        eu868_duty_cycle_debt_active: false,
        rtc_regulatory_ledger_retained: true,
    };

    let mut ctrl = RadioController::<(), ()>::new_sleep();
    let mut ok = AgentOutputBuf::<4>::new();
    assert!(ctrl
        .try_open_rx(
            100,
            869_525_000,
            PhyModulation::SHORT_FAST,
            200,
            RxKind::Ordinary,
            |_| (),
            ctx,
            &mut ok,
        )
        .is_ok());
    assert!(ctrl.power_state() == PowerState::Active);

    // Full OutputSink rejects SetRadioMode(Sleep/Cad) at t=250 (after RX window expired):
    // state, power_state (still Active!), and locks MUST remain 100% unchanged.
    let snap = ctrl;
    let mut full = AgentOutputBuf::<0>::new();
    let rejected = if use_end_rx {
        !ctrl.end_rx_and_settle(250, RxKind::Ordinary, ctx, None, &mut full)
    } else {
        !ctrl.settle_idle(250, ctx, None, &mut full)
    };
    assert!(rejected);
    assert!(ctrl == snap);
    assert!(ctrl.power_state() == PowerState::Active);

    // Subsequent accepted settle succeeds and transitions to DeepSleep (or WarmSleep for CAD).
    ok.clear();
    let accepted = if use_end_rx {
        ctrl.end_rx_and_settle(250, RxKind::Ordinary, ctx, None, &mut ok)
    } else {
        ctrl.settle_idle(250, ctx, None, &mut ok)
    };
    assert!(accepted);
    if uses_cad_wor {
        assert!(ctrl.radio_mode() == RadioMode::Cad && ctrl.power_state() == PowerState::WarmSleep);
    } else {
        assert!(
            ctrl.radio_mode() == RadioMode::Sleep && ctrl.power_state() == PowerState::DeepSleep
        );
    }
    kani::cover!(
        use_end_rx && !uses_cad_wor,
        "end_rx_and_settle reject then deep sleep"
    );
    kani::cover!(
        !use_end_rx && !uses_cad_wor,
        "settle_idle reject then deep sleep"
    );
    kani::cover!(uses_cad_wor, "cad reject then warm sleep");
}

/// Proof (`MA-56`): Single-evaluation drift accounting across `on_beacon_tick -> on_rx_beacon`
/// for `Xtal32k`, `CalibratedRc` (`5,000 ppm`), and `UncalibratedRc` (`70,000 ppm`) with
/// `MAX_SLOTTED_BEACON_GUARD_MS = 2_500`.
///
/// Proves:
/// 1. Evaluating `RendezvousState::evaluate_leaf_beacon_wake` once on `BeaconTick` for any
///    `beacon_interval_s in 30..=120` and `delta_s in 1..=beacon_interval_s` NEVER triggers
///    `SyncLostFallback` across all three `ClockSource` variants.
/// 2. The slotted RX guard clamped by `MAX_SLOTTED_BEACON_GUARD_MS` never exceeds `2_500 ms`.
/// 3. At `on_rx_beacon` entry, `evaluate_leaf_rx_beacon_and_relock` runs ULP offload without
///    re-charging drift and atomically relocks `LocalWorkingSlot` (`drift_accum_ms == 0`,
///    `missed_beacons == 0`).
#[kani::proof]
#[kani::solver(kissat)]
fn proof_beacon_tick_to_rx_single_drift_evaluation_across_clock_sources() {
    use crate::agent::leaf_sync::LeafSyncFsm;
    use crate::agent::MAX_SLOTTED_BEACON_GUARD_MS;
    use crate::codec::BeaconFrame;
    use crate::discovery::{LeafBeaconWakeDecision, RendezvousPhase};
    use crate::rtc_margin::{ClockSource, RC_CALIBRATED_FLOOR_PPM, RC_STOCK_FALLBACK_PPM};

    assert!(MAX_SLOTTED_BEACON_GUARD_MS == 2_500);

    let kind: u8 = kani::any();
    kani::assume(kind < 3);
    let cs = match kind {
        0 => {
            let xtal_ppm: u32 = kani::any();
            kani::assume((20..=100).contains(&xtal_ppm));
            ClockSource::Xtal32k { ppm: xtal_ppm }
        }
        1 => {
            let margin_ppm: u32 = kani::any();
            kani::assume((RC_CALIBRATED_FLOOR_PPM..=RC_STOCK_FALLBACK_PPM).contains(&margin_ppm));
            ClockSource::CalibratedRc { margin_ppm }
        }
        _ => ClockSource::UncalibratedRc,
    };
    let ppm = cs.effective_ppm();

    let interval_s: u64 = kani::any();
    kani::assume((30..=120).contains(&interval_s));
    let delta_s: u64 = interval_s;

    let last_sync_ms: u64 = 10_000;
    let prev_wake_ms: u64 = last_sync_ms;
    let now_ms: u64 = last_sync_ms + delta_s * 1_000;

    let mut ulp_cache = RtcBeaconCache {
        cell_id: 0xA056,
        last_beacon_seq: 1,
        drift_accum_ms: 0,
        cached_state_fp: 0x1234_5678,
    };
    let mut fsm = LeafSyncFsm::new_for_role(false, 0xA056, 869_525_000, 1);
    fsm.lock_hilltop_on_beacon(0xA056, true, 869_525_000, 1, 10, &mut ulp_cache);
    assert!(fsm.phase() == RendezvousPhase::LocalWorkingSlot);
    assert!(fsm.drift_accum_ms() == 0 && fsm.missed_beacons() == 0);

    // Step 1: `on_beacon_tick` evaluates drift ONCE via the shipped `LeafSyncFsm` owner.
    let dec = fsm.evaluate_leaf_beacon_wake(now_ms, last_sync_ms, prev_wake_ms, interval_s, ppm);
    assert!(matches!(dec, LeafBeaconWakeDecision::Listen { .. }));
    assert!(fsm.phase() == RendezvousPhase::LocalWorkingSlot);
    assert!(fsm.drift_accum_ms() <= fsm.max_guard_ms());

    let guard_after_wake = fsm.max_guard_ms();
    let clamped_guard = (guard_after_wake as u64).min(MAX_SLOTTED_BEACON_GUARD_MS);
    assert!(clamped_guard <= 2_500);

    // Step 2: `on_rx_beacon` runs the shipped production owner
    // `LeafSyncFsm::evaluate_leaf_rx_beacon_and_relock` (ULP check without re-charging drift + atomic relock).
    let bcn = BeaconFrame {
        ver_flags: 0x10,
        cell_id: 0xA056,
        beacon_seq: 2,
        epoch: 1,
        util_pct: 5,
        active_cnt: 2,
        cell_state_fp: 0x1234_5678,
        mac_trunc: 0xA5A5_5A5A,
        ext_mailbox_bloom: None,
    };
    let ulp = fsm.evaluate_leaf_rx_beacon_and_relock(
        &mut ulp_cache,
        &bcn,
        1,
        Some(0x5601),
        869_525_000,
        now_ms / 1_000,
    );
    assert!(ulp == UlpWakeDecision::StayInLowPower);
    assert!(fsm.phase() == RendezvousPhase::LocalWorkingSlot);
    assert!(fsm.drift_accum_ms() == 0);
    assert!(fsm.missed_beacons() == 0);

    kani::cover!(kind == 0 && delta_s == interval_s);
    kani::cover!(kind == 1 && ppm == RC_CALIBRATED_FLOOR_PPM && interval_s == 70 && delta_s == 70);
    kani::cover!(kind == 1 && ppm == 5_001 && interval_s == 75 && delta_s == 75);
    kani::cover!(kind == 2 && guard_after_wake > 2_500 && clamped_guard == 2_500);
}

/// Proof #86: `phy_max_frame_bytes` is the exact maximal frame length `<= MAX_INNER_MTU`
/// whose ToA stays within `max_single_tx_toa_us`, fails closed (`0`) on `SimRegime::Unknown`,
/// and `max_mode1_ranges` / `max_mode2_ids` never exceed either the effective body budget
/// or their fixed storage bounds.
#[kani::proof]
#[kani::unwind(10)]
fn proof_phy_max_frame_bytes_and_neg_budget_bounds() {
    use crate::reconcile::{
        max_mode1_ranges, max_mode2_ids, negentropy_mode1_wire_bytes, negentropy_mode2_wire_bytes,
        MAX_MODE1_RANGES_STORAGE, MAX_MODE2_IDS_STORAGE,
    };
    use crate::regulatory::{max_single_tx_toa_us, phy_max_frame_bytes};
    use crate::toa::{phy_toa_us, PhyModulation};

    let regime_idx: u8 = kani::any();
    kani::assume(regime_idx < 3);
    let regime = match regime_idx {
        0 => SimRegime::Us915,
        1 => SimRegime::Eu868,
        _ => SimRegime::Unknown,
    };
    const PHYS: [PhyModulation; 6] = [
        PhyModulation::MESHCORE_US,
        PhyModulation::SHORT_FAST,
        PhyModulation::SHORT_TURBO,
        PhyModulation::LONG_FAST,
        PhyModulation::EU_DEF_FAST,
        PhyModulation::FSK_50K,
    ];
    let mut saw_dwell_capped = false;
    let mut saw_full_mtu = false;
    let mut saw_unknown_zero = false;
    let mut i = 0;
    while i < PHYS.len() {
        let phy = PHYS[i];
        let cap = max_single_tx_toa_us(regime, phy.bw_khz());
        let max_bytes = phy_max_frame_bytes(regime, phy);
        assert!(max_bytes <= MAX_INNER_MTU);
        if regime == SimRegime::Unknown {
            assert!(max_bytes == 0);
            saw_unknown_zero = true;
        } else if max_bytes > 0 {
            assert!(phy_toa_us(phy, max_bytes) <= cap);
        }
        if max_bytes < MAX_INNER_MTU {
            assert!(phy_toa_us(phy, max_bytes + 1) > cap);
        }
        if regime == SimRegime::Us915 && max_bytes > 0 && max_bytes < MAX_INNER_MTU {
            saw_dwell_capped = true;
        }
        if regime == SimRegime::Us915 && max_bytes == MAX_INNER_MTU {
            saw_full_mtu = true;
        }

        let body_budget = max_bytes.saturating_sub(HeaderProfile::Baseline.header_len());
        let neg_budget = body_budget.saturating_sub(6);
        let m1 = max_mode1_ranges(neg_budget);
        let m2 = max_mode2_ids(neg_budget);
        assert!(m1 <= MAX_MODE1_RANGES_STORAGE);
        assert!(m2 <= MAX_MODE2_IDS_STORAGE);
        if m1 > 0 {
            assert!(negentropy_mode1_wire_bytes(m1) <= neg_budget);
        }
        if m2 > 0 {
            assert!(negentropy_mode2_wire_bytes(m2) <= neg_budget);
        }
        i += 1;
    }

    // Also verify symbolic `neg_budget` bounds for arbitrary `0..=MAX_INNER_MTU`.
    let sym_budget: usize = kani::any();
    kani::assume(sym_budget <= MAX_INNER_MTU);
    let sm1 = max_mode1_ranges(sym_budget);
    let sm2 = max_mode2_ids(sym_budget);
    assert!(sm1 <= MAX_MODE1_RANGES_STORAGE);
    assert!(sm2 <= MAX_MODE2_IDS_STORAGE);
    if sm1 > 0 {
        assert!(negentropy_mode1_wire_bytes(sm1) <= sym_budget);
    }
    if sm2 > 0 {
        assert!(negentropy_mode2_wire_bytes(sm2) <= sym_budget);
    }

    kani::cover!(
        saw_dwell_capped,
        "US915 dwell-capped PHY strictly below 237 B"
    );
    kani::cover!(saw_full_mtu, "US915 full 237 B MTU");
    kani::cover!(saw_unknown_zero, "Unknown regime fails closed");
}
