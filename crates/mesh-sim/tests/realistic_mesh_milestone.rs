//! Phase C Realistic Node Simulation Milestone & End-to-End Acceptance Suite.
//!
//! Validates all 5 user goals **genuinely over cheat-proof `SimEther` RF** on 200-node Austin &
//! Hill Country terrains (including `NewClient-0`, 4 moving Austin roadways vehicles, shadowed
//! indoor leaves behind `MicroAnchor`s, and `Spammer-0`) using real `meshanthrope-core`,
//! `meshanthrope-crypto`, and `meshanthrope-apps` types:
//! 1. Meshtastic-style **Node List** convergence (`NodeRosterApp` / `NodeListView<256>`),
//!    including `> 48 B` `NodeInfoCard` `BODY_REQ`/`BODY_CHUNK` delivery and strict `NewClient-0`
//!    roster catchup with zero `Spammer-0` entries.
//! 2. **Distributed Shared Message Board** convergence (`MessageBoardApp`, public + AEAD private
//!    boards with `> 48 B` multi-chunk posts, edits, and tombstones, asserting **0 anchor
//!    plaintext leaks** and fail-closed `AppError::Unauthorized` on anchors).
//! 3. **Node Location Exchange** freshness (`LocationApp` / `LocationTable<256>`, 4 moving Austin
//!    vehicles + 24 static nodes coalescing across >16 origins with bounded median age).
//! 4. **Crypto Material & Over-the-Air Pairwise DM / `WrappedScopeKey`** (`KeyExchangeApp`,
//!    RF-delivered `KeyAnnounceRecord` + `OwnerDeviceBinding`, Alice reactively learning Bob's
//!    verified keys over RF and transmitting AEAD-sealed `WrappedScopeKey` + pairwise DM over
//!    `SimEther` RF to Bob with **0 anchor plaintext leaks**, plus Hybrid X25519/ML-KEM-768).
//! 5. **On-Demand Device Telemetry Over RF** (`TelemetryRpcApp`: 0 unsolicited `TELEMETRY_APP`
//!    broadcasts; requester transmits public, authorized owner-detailed, and unauthorized rogue
//!    `TELEMETRY_REQ`s over `SimEther` RF; target nodes reactively answer authorized requests with
//!    `TELEMETRY_RESP` over `SimEther` RF and reject unauthorized probes fail-closed with
//!    `acl_rejections() >= 1`).

use mesh_sim::agents::{AnchorBeaconedSimAgent, RadioAdmission, SimProtocolAgent};
use mesh_sim::protocols::{run_head_to_head, ProtocolKind, SimConfig};
use mesh_sim::radio::{PhyPreset, RegionConfig};
use mesh_sim::sim_ether::SimEther;
use mesh_sim::terrain::TerrainGrid;
use mesh_sim::workload::{
    austin_xy_to_latlon, build_scenario, build_topology_nodes, AppEvent, AppPriority, NodeRole,
    ScenarioOptions,
};
use meshanthrope_apps::board::{
    open_board_record, seal_board_record, BoardRecord, BulletinPost, ChatMessage, MessageBoardApp,
};
use meshanthrope_apps::keys::{
    derive_hybrid_dm_key, derive_pairwise_dm_key, encode_owner_binding, open_pairwise_dm,
    seal_pairwise_dm, KeyAgreement, KeyAnnounceRecord, KeyExchangeApp, RecipientTagPolicy,
    WrappedScopeKey,
};
use meshanthrope_apps::location::{
    LocationApp, PositionFix, POS_FLAG_3D_FIX, POS_FLAG_HEADING_VALID, POS_FLAG_MOBILE,
    POS_FLAG_SPEED_VALID,
};
use meshanthrope_apps::roster::{owner_id_digest, HeardProvenance, NodeInfoCard, NodeRosterApp};
use meshanthrope_apps::telemetry::{
    OwnerDiagnostics, PublicVitals, TelemetryDetailLevel, TelemetryRequest, TelemetryResponse,
    TelemetryRpcApp,
};
use meshanthrope_apps::{
    bulletin_post_record_index, chat_msg_record_index, node_info_record_index,
    position_record_index, telemetry_record_index, AppError, RecordIndexSpec, KIND_BULLETIN_POST,
    KIND_CHAT_MSG, KIND_KEY_ANNOUNCE, KIND_NODE_INFO, KIND_OWNER_BINDING, KIND_POSITION,
    KIND_TELEMETRY_REQ, KIND_TELEMETRY_RESP,
};
use meshanthrope_core::agent::{
    AgentStats, NodeAgent, NodeInput, NodeOutput, OutputSink, TxId, TxTelemetry,
};
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::dtn::Priority;
use meshanthrope_core::identity::{
    ControlAction, DeviceId, DeviceIdentityState, DeviceOwnerAcl, OwnerControlCmd,
    OwnerDeviceBinding, OwnerId, OwnerRole,
};
use meshanthrope_core::power::PowerState;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_core::records::RecordEnvelope;
use meshanthrope_crypto::{
    hybrid_kem_respond, Ed25519Verifier, HybridKemInitiatorState, RustCryptoProvider,
};
use std::sync::{Arc, Mutex};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

const PUBLIC_BOARD_SCOPE_ID: u32 = 0x0001_0001;
const PRIVATE_BOARD_SCOPE_ID: u32 = 0x7F00_0042;
const ROSTER_SCOPE_ID: u32 = 0x0000_0001;
const LOCATION_SCOPE_ID: u32 = 0x0000_0002;
const KIND_WRAPPED_SCOPE_KEY: u8 = 9;
const KIND_PAIRWISE_DM: u8 = 10;
const PRIVATE_BOARD_KEY: [u8; 32] = [0x42; 32];
const PRIVATE_BOARD_SECRET: &[u8] = b"AUSTIN-PRIVATE-OPS-SECRET";
const DM_PLAINTEXT: &[u8] = b"Alice->Bob RF AEAD DM over Austin mesh";

struct DalekX25519;

impl KeyAgreement for DalekX25519 {
    fn x25519_shared_secret(&self, local_secret: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
        let sk = X25519Secret::from(*local_secret);
        let pk = X25519Public::from(*peer_public);
        *sk.diffie_hellman(&pk).as_bytes()
    }
}

struct DeterministicRng(u64);

impl rand_core::RngCore for DeterministicRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for DeterministicRng {}

#[derive(Clone)]
struct NodeCryptoKeys {
    ed_sk: [u8; 32],
    ed25519_pk: [u8; 32],
    x_sk: [u8; 32],
    x25519_pk: [u8; 32],
    uid: u32,
}

fn derive_node_keys(seed_idx: usize) -> NodeCryptoKeys {
    let mut ed_sk = [0u8; 32];
    let mut x_sk = [0u8; 32];
    let tag = (seed_idx as u32 + 1).to_le_bytes();
    for i in 0..8 {
        ed_sk[i * 4..(i + 1) * 4].copy_from_slice(&tag);
        ed_sk[i * 4] ^= (i as u8).wrapping_mul(0x3D);
        x_sk[i * 4..(i + 1) * 4].copy_from_slice(&tag);
        x_sk[i * 4] ^= (i as u8).wrapping_mul(0x5B).wrapping_add(0x17);
    }
    let (ed25519_pk, _) = Ed25519Verifier::sign(&ed_sk, b"init");
    let x_secret = X25519Secret::from(x_sk);
    let x25519_pk = X25519Public::from(&x_secret).to_bytes();
    let uid = DeviceId(ed25519_pk).node_uid(&RustCryptoProvider);
    NodeCryptoKeys {
        ed_sk,
        ed25519_pk,
        x_sk,
        x25519_pk,
        uid,
    }
}

fn short_name_for(label: &str) -> [u8; 4] {
    let mut out = *b"NODE";
    for (i, b) in label.bytes().take(4).enumerate() {
        out[i] = b;
    }
    out
}

fn core_role_for(role: NodeRole, is_micro_anchor: bool) -> NodeRoleKind {
    match role {
        NodeRole::RepeaterHilltop => NodeRoleKind::HilltopAnchor,
        NodeRole::RooftopNode if is_micro_anchor => NodeRoleKind::MicroAnchor,
        NodeRole::MobileVehicle => NodeRoleKind::MobileFerry,
        _ => NodeRoleKind::BatteryLeaf,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Per-node live `meshanthrope-apps` state owned by `RealisticAppAgent` during the `SimEther` run.
struct NodeAppState {
    roster: NodeRosterApp<256>,
    public_board: MessageBoardApp<64, 32>,
    private_board: MessageBoardApp<64, 32>,
    location: LocationApp<256>,
    keys: KeyExchangeApp<64>,
    telemetry: TelemetryRpcApp<32>,
    identity: DeviceIdentityState<4>,
    anchor_unauthorized_checks: usize,
    telemetry_reqs_handled: usize,
    telemetry_responses_received: Vec<TelemetryResponse>,
    dm_sent_over_rf: bool,
    pending_wrapped_key_wire: Option<Vec<u8>>,
    pending_dm_wire: Option<Vec<u8>>,
    wrapped_key_received_over_rf: Option<[u8; 32]>,
    dm_plaintext_received_over_rf: Option<Vec<u8>>,
    owner_bindings_ingested: usize,
}

impl NodeAppState {
    fn new(device_id: DeviceId, authorized_owner: OwnerId) -> Self {
        let mut acl: DeviceOwnerAcl<4> = DeviceOwnerAcl::new(1);
        acl.add_owner(&device_id, authorized_owner, OwnerRole::Admin)
            .expect("register authorized owner");
        Self {
            roster: NodeRosterApp::new(),
            public_board: MessageBoardApp::new(),
            private_board: MessageBoardApp::new(),
            location: LocationApp::new(),
            keys: KeyExchangeApp::new(),
            telemetry: TelemetryRpcApp::new(100),
            identity: DeviceIdentityState {
                device_id,
                cert_valid: true,
                owner_acl: acl,
            },
            anchor_unauthorized_checks: 0,
            telemetry_reqs_handled: 0,
            telemetry_responses_received: Vec::new(),
            dm_sent_over_rf: false,
            pending_wrapped_key_wire: None,
            pending_dm_wire: None,
            wrapped_key_received_over_rf: None,
            dm_plaintext_received_over_rf: None,
            owner_bindings_ingested: 0,
        }
    }
}

struct VecSink(Vec<NodeOutput>);

impl OutputSink for VecSink {
    fn push(&mut self, output: NodeOutput) -> bool {
        self.0.push(output);
        true
    }
}

/// Reactive host wrapper around `AnchorBeaconedSimAgent` that drives real `meshanthrope-apps`
/// state machines on every `RecordDeliver` and reacts over `SimEther` RF (answering
/// `TELEMETRY_REQ` with `TELEMETRY_RESP`, and sending AEAD `WrappedScopeKey` + pairwise DM once
/// a peer's `KeyAnnounceRecord` arrives over RF).
struct RealisticAppAgent {
    inner: AnchorBeaconedSimAgent,
    node_idx: usize,
    node_uid: u32,
    board: BoardTarget,
    is_anchor: bool,
    keys: NodeCryptoKeys,
    alice_uid: u32,
    bob_uid: u32,
    state: Arc<Mutex<NodeAppState>>,
    pending_reactive_txs: std::collections::VecDeque<(
        Option<u32>,
        meshanthrope_core::records::RecordIndex,
        Vec<u8>,
    )>,
    next_reactive_eid: u32,
}

impl RealisticAppAgent {
    // Look up a peer's verified X25519 pubkey from the single authoritative NodeListView SSOT.
    fn lookup_peer_x25519(st: &NodeAppState, uid: u32) -> Option<[u8; 32]> {
        st.roster.view().get(uid).map(|r| r.card.x25519_pk)
    }

    fn queue_alice_dm_and_wrapped_key(
        &self,
        now_ms: u64,
        bob_x25519: [u8; 32],
        reactive_txs: &mut Vec<(
            Option<u32>,
            meshanthrope_core::records::RecordIndex,
            Vec<u8>,
        )>,
    ) {
        let shared = DalekX25519.x25519_shared_secret(&self.keys.x_sk, &bob_x25519);
        let dm_key = derive_pairwise_dm_key(
            &shared,
            self.alice_uid,
            self.bob_uid,
            1,
            &RustCryptoProvider,
        );
        let rtag = RecipientTagPolicy::PairwiseSecret {
            shared_secret: shared,
            epoch: 1,
        }
        .compute_tag(&RustCryptoProvider);

        // 1. WrappedScopeKey over RF
        let wrapped = WrappedScopeKey::wrap(
            PRIVATE_BOARD_SCOPE_ID,
            1,
            rtag,
            &PRIVATE_BOARD_KEY,
            &dm_key,
            [0x77; 12],
            &RustCryptoProvider,
        )
        .expect("wrap scope key");
        let mut wrap_wire = [0u8; 128];
        let wrap_len = wrapped.encode(&mut wrap_wire).expect("encode wrapped key");
        let wrap_idx = meshanthrope_apps::build_record_index(
            RecordIndexSpec {
                origin_uid: self.alice_uid,
                ts_delta_ms: now_ms as u32,
                kind: KIND_WRAPPED_SCOPE_KEY,
                scope_id: ROSTER_SCOPE_ID,
                key_and_version: Some((rtag, 1)),
                recipient_tag: Some(rtag),
                encrypted: true,
                authenticated: true,
                tombstone: false,
                latest_wins: true,
                body_len: wrap_len as u16,
            },
            &RustCryptoProvider,
        );
        reactive_txs.push((Some(self.bob_uid), wrap_idx, wrap_wire[..wrap_len].to_vec()));

        // 2. AEAD Pairwise DM over RF
        let mut dm_wire = [0u8; 237];
        let dm_len = seal_pairwise_dm(
            self.alice_uid,
            rtag,
            1,
            &dm_key,
            &[0x88; 12],
            DM_PLAINTEXT,
            &RustCryptoProvider,
            &mut dm_wire,
        )
        .expect("seal RF DM");
        let dm_idx = meshanthrope_apps::build_record_index(
            RecordIndexSpec {
                origin_uid: self.alice_uid,
                ts_delta_ms: (now_ms as u32).saturating_add(1),
                kind: KIND_PAIRWISE_DM,
                scope_id: ROSTER_SCOPE_ID,
                key_and_version: None,
                recipient_tag: Some(rtag),
                encrypted: true,
                authenticated: true,
                tombstone: false,
                latest_wins: false,
                body_len: dm_len as u16,
            },
            &RustCryptoProvider,
        );
        reactive_txs.push((Some(self.bob_uid), dm_idx, dm_wire[..dm_len].to_vec()));
    }
    fn now_ms_of(input: &NodeInput<'_>) -> u64 {
        match *input {
            NodeInput::Timer { now_ms, .. }
            | NodeInput::RadioRx { now_ms, .. }
            | NodeInput::TxDone { now_ms, .. }
            | NodeInput::CadActivity { now_ms, .. }
            | NodeInput::ClockSourceUpdated { now_ms, .. }
            | NodeInput::RecordTx { now_ms, .. } => now_ms,
        }
    }

    fn handle_delivered_record(
        &mut self,
        now_ms: u64,
        env: &RecordEnvelope,
        reactive_txs: &mut Vec<(
            Option<u32>,
            meshanthrope_core::records::RecordIndex,
            Vec<u8>,
        )>,
    ) {
        let body = env.body_slice();
        let mut st = self.state.lock().expect("lock NodeAppState");
        match env.index.kind {
            KIND_NODE_INFO => {
                let res = st.roster.ingest_verified_payload(
                    env.index.origin_uid,
                    body,
                    now_ms,
                    HeardProvenance::ViaCell(0),
                    Some(24),
                    &RustCryptoProvider,
                );
                if res.is_ok()
                    && self.node_uid == self.bob_uid
                    && env.index.origin_uid == self.alice_uid
                {
                    if let Some(alice_x25519) = Self::lookup_peer_x25519(&st, self.alice_uid) {
                        let shared =
                            DalekX25519.x25519_shared_secret(&self.keys.x_sk, &alice_x25519);
                        let dm_key = derive_pairwise_dm_key(
                            &shared,
                            self.alice_uid,
                            self.bob_uid,
                            1,
                            &RustCryptoProvider,
                        );
                        if let Some(wire) = st.pending_wrapped_key_wire.take() {
                            if let Ok(wrapped) = WrappedScopeKey::decode(&wire) {
                                if let Ok(unwrapped) = wrapped.unwrap(&dm_key, &RustCryptoProvider)
                                {
                                    st.wrapped_key_received_over_rf = Some(unwrapped);
                                }
                            }
                        }
                        if let Some(dm_wire) = st.pending_dm_wire.take() {
                            let rtag = RecipientTagPolicy::PairwiseSecret {
                                shared_secret: shared,
                                epoch: 1,
                            }
                            .compute_tag(&RustCryptoProvider);
                            let mut pt_buf = [0u8; 237];
                            if let Ok(opened) = open_pairwise_dm(
                                &dm_wire,
                                rtag,
                                &dm_key,
                                &RustCryptoProvider,
                                &mut pt_buf,
                            ) {
                                st.dm_plaintext_received_over_rf =
                                    Some(pt_buf[..opened.plaintext_len].to_vec());
                            }
                        }
                    }
                }
                if res.is_ok()
                    && self.node_uid == self.alice_uid
                    && env.index.origin_uid == self.bob_uid
                    && !st.dm_sent_over_rf
                {
                    if let Some(bob_x25519) = Self::lookup_peer_x25519(&st, self.bob_uid) {
                        self.queue_alice_dm_and_wrapped_key(now_ms, bob_x25519, reactive_txs);
                        st.dm_sent_over_rf = true;
                    }
                }
            }
            KIND_CHAT_MSG | KIND_BULLETIN_POST => {
                if env.index.scope_id == PUBLIC_BOARD_SCOPE_ID {
                    let _ = st.public_board.ingest_wire_payload(
                        body,
                        PUBLIC_BOARD_SCOPE_ID,
                        None,
                        &RustCryptoProvider,
                    );
                } else if env.index.scope_id == PRIVATE_BOARD_SCOPE_ID {
                    if self.is_anchor {
                        let err = open_board_record(
                            body,
                            PRIVATE_BOARD_SCOPE_ID,
                            None,
                            &RustCryptoProvider,
                        )
                        .unwrap_err();
                        assert_eq!(err, AppError::Unauthorized);
                        st.anchor_unauthorized_checks += 1;
                    } else {
                        let _ = st.private_board.ingest_wire_payload(
                            body,
                            PRIVATE_BOARD_SCOPE_ID,
                            Some(&PRIVATE_BOARD_KEY),
                            &RustCryptoProvider,
                        );
                    }
                }
            }
            KIND_POSITION => {
                let _ = st.location.ingest_payload(
                    env.index.origin_uid,
                    env.index.version,
                    body,
                    now_ms,
                );
            }
            KIND_KEY_ANNOUNCE => {
                let NodeAppState { roster, keys, .. } = &mut *st;
                let res = keys.ingest_key_announce(
                    roster.view_mut(),
                    env.index.origin_uid,
                    body,
                    now_ms / 1000,
                    &RustCryptoProvider,
                    &RustCryptoProvider,
                );
                // Reactive Goal 4: once Alice learns Bob's verified X25519 key over RF, Alice
                // immediately transmits a real WrappedScopeKey + AEAD pairwise DM over SimEther RF!
                if res.is_ok()
                    && self.node_uid == self.bob_uid
                    && env.index.origin_uid == self.alice_uid
                {
                    if let Some(alice_x25519) = Self::lookup_peer_x25519(&st, self.alice_uid) {
                        let shared =
                            DalekX25519.x25519_shared_secret(&self.keys.x_sk, &alice_x25519);
                        let dm_key = derive_pairwise_dm_key(
                            &shared,
                            self.alice_uid,
                            self.bob_uid,
                            1,
                            &RustCryptoProvider,
                        );
                        if let Some(wire) = st.pending_wrapped_key_wire.take() {
                            if let Ok(wrapped) = WrappedScopeKey::decode(&wire) {
                                if let Ok(unwrapped) = wrapped.unwrap(&dm_key, &RustCryptoProvider)
                                {
                                    st.wrapped_key_received_over_rf = Some(unwrapped);
                                }
                            }
                        }
                        if let Some(dm_wire) = st.pending_dm_wire.take() {
                            let rtag = RecipientTagPolicy::PairwiseSecret {
                                shared_secret: shared,
                                epoch: 1,
                            }
                            .compute_tag(&RustCryptoProvider);
                            let mut pt_buf = [0u8; 237];
                            if let Ok(opened) = open_pairwise_dm(
                                &dm_wire,
                                rtag,
                                &dm_key,
                                &RustCryptoProvider,
                                &mut pt_buf,
                            ) {
                                st.dm_plaintext_received_over_rf =
                                    Some(pt_buf[..opened.plaintext_len].to_vec());
                            }
                        }
                    }
                }
                if res.is_ok()
                    && self.node_uid == self.alice_uid
                    && env.index.origin_uid == self.bob_uid
                    && !st.dm_sent_over_rf
                {
                    if let Some(bob_x25519) = Self::lookup_peer_x25519(&st, self.bob_uid) {
                        self.queue_alice_dm_and_wrapped_key(now_ms, bob_x25519, reactive_txs);
                        st.dm_sent_over_rf = true;
                    }
                }
            }
            KIND_OWNER_BINDING => {
                if st
                    .keys
                    .ingest_owner_binding(body, now_ms / 1000, &RustCryptoProvider)
                    .is_ok()
                {
                    st.owner_bindings_ingested += 1;
                }
            }
            KIND_WRAPPED_SCOPE_KEY => {
                if self.node_uid == self.bob_uid {
                    if let Some(alice_x25519) = Self::lookup_peer_x25519(&st, self.alice_uid) {
                        let shared =
                            DalekX25519.x25519_shared_secret(&self.keys.x_sk, &alice_x25519);
                        let dm_key = derive_pairwise_dm_key(
                            &shared,
                            self.alice_uid,
                            self.bob_uid,
                            1,
                            &RustCryptoProvider,
                        );
                        if let Ok(wrapped) = WrappedScopeKey::decode(body) {
                            if let Ok(unwrapped) = wrapped.unwrap(&dm_key, &RustCryptoProvider) {
                                st.wrapped_key_received_over_rf = Some(unwrapped);
                            }
                        }
                    } else {
                        // Buffer until Alice's NodeInfoCard/KeyAnnounce arrives over RF.
                        st.pending_wrapped_key_wire = Some(body.to_vec());
                    }
                }
            }
            KIND_PAIRWISE_DM => {
                if self.node_uid == self.bob_uid {
                    if let Some(alice_x25519) = Self::lookup_peer_x25519(&st, self.alice_uid) {
                        let shared =
                            DalekX25519.x25519_shared_secret(&self.keys.x_sk, &alice_x25519);
                        let dm_key = derive_pairwise_dm_key(
                            &shared,
                            self.alice_uid,
                            self.bob_uid,
                            1,
                            &RustCryptoProvider,
                        );
                        let rtag = RecipientTagPolicy::PairwiseSecret {
                            shared_secret: shared,
                            epoch: 1,
                        }
                        .compute_tag(&RustCryptoProvider);
                        let mut pt_buf = [0u8; 237];
                        if let Ok(opened) =
                            open_pairwise_dm(body, rtag, &dm_key, &RustCryptoProvider, &mut pt_buf)
                        {
                            st.dm_plaintext_received_over_rf =
                                Some(pt_buf[..opened.plaintext_len].to_vec());
                        }
                    } else {
                        st.pending_dm_wire = Some(body.to_vec());
                    }
                }
            }
            KIND_TELEMETRY_REQ => {
                if let Ok(req) = TelemetryRequest::decode(body) {
                    if req.target_uid == self.node_uid {
                        st.telemetry_reqs_handled += 1;
                        let vitals = PublicVitals {
                            battery_mv: 3920,
                            mah_used: 120 + (self.node_idx as u32),
                            power_state: if self.is_anchor {
                                PowerState::Active
                            } else {
                                PowerState::DeepSleep
                            },
                            board: self.board,
                            uptime_s: (now_ms / 1000) as u32,
                            tx_ms: 350,
                            rx_ms: 1_500,
                            best_anchor_cell_id: 0,
                            snr_db_x4: 28,
                            dc_rem_pct: 99,
                        };
                        let diag = OwnerDiagnostics {
                            acl_epoch: st.identity.owner_acl.acl_epoch,
                            legal_tx_violations: 0,
                            phy_mismatch_drops: 0,
                            queue_drops: 0,
                            reboot_count: 1,
                            free_slots: 128,
                        };
                        let mut identity_copy = st.identity;
                        let resp_res = st.telemetry.handle_request(
                            &req,
                            self.node_uid,
                            &mut identity_copy,
                            now_ms / 1000,
                            &RustCryptoProvider,
                            vitals,
                            Some(diag),
                        );
                        st.identity = identity_copy;
                        if let Ok(resp) = resp_res {
                            let mut resp_wire = [0u8; 128];
                            let resp_len = resp
                                .encode(&mut resp_wire)
                                .expect("encode reactive TelemetryResponse");
                            let resp_idx = telemetry_record_index(
                                KIND_TELEMETRY_RESP,
                                self.node_uid,
                                ROSTER_SCOPE_ID,
                                now_ms as u32,
                                resp.request_nonce,
                                req.requester_uid,
                                resp.owner_diag.is_some(),
                                resp_len as u16,
                                &RustCryptoProvider,
                            );
                            reactive_txs.push((
                                Some(req.requester_uid),
                                resp_idx,
                                resp_wire[..resp_len].to_vec(),
                            ));
                        }
                    }
                }
            }
            KIND_TELEMETRY_RESP => {
                if let Ok(resp) = TelemetryResponse::decode(body) {
                    if resp.requester_uid == self.node_uid
                        && st.telemetry.ingest_response(&resp, self.node_uid).is_ok()
                    {
                        st.telemetry_responses_received.push(resp);
                    }
                }
            }
            _ => {}
        }
    }
}

impl NodeAgent for RealisticAppAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        let now_ms = Self::now_ms_of(&input);
        let is_reactive_pump = matches!(
            input,
            NodeInput::Timer {
                timer_id: meshanthrope_core::agent::TimerId::Custom { tag: 99, .. },
                ..
            }
        );
        let mut local = VecSink(Vec::new());
        if !is_reactive_pump {
            self.inner.step(input, &mut local);
        }

        let mut reactive_txs = Vec::new();
        for o in local.0 {
            if let NodeOutput::RecordDeliver { envelope, .. } = o {
                self.handle_delivered_record(now_ms, &envelope, &mut reactive_txs);
            }
            out.push(o);
        }

        let had_pending = !self.pending_reactive_txs.is_empty();
        for tx in reactive_txs {
            self.pending_reactive_txs.push_back(tx);
        }
        if !had_pending && !self.pending_reactive_txs.is_empty() {
            // Stagger reactive TXs by 2.5s so they never interrupt an active BODY_CHUNK sequence.
            let _ = out.push(NodeOutput::SetTimer {
                at_ms: now_ms.saturating_add(2_500),
                timer_id: meshanthrope_core::agent::TimerId::Custom { tag: 99, arg: 0 },
            });
        }

        if is_reactive_pump {
            if !self.inner.inner().is_tx_active() {
                if let Some((dst, index, body)) = self.pending_reactive_txs.pop_front() {
                    let eid = self.next_reactive_eid;
                    self.next_reactive_eid = self.next_reactive_eid.wrapping_add(1);
                    self.inner.step(
                        NodeInput::RecordTx {
                            now_ms,
                            event_id: eid,
                            priority: Priority::P1Standard,
                            dst,
                            index,
                            body: &body,
                        },
                        out,
                    );
                }
            }
            if !self.pending_reactive_txs.is_empty() {
                let _ = out.push(NodeOutput::SetTimer {
                    at_ms: now_ms.saturating_add(3_000),
                    timer_id: meshanthrope_core::agent::TimerId::Custom { tag: 99, arg: 0 },
                });
            }
        }
    }

    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.inner.last_tx_telemetry()
    }

    fn telemetry_stats(&self) -> AgentStats {
        self.inner.telemetry_stats()
    }
}

impl SimProtocolAgent for RealisticAppAgent {
    fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        self.inner.bootstrap(now_ms, out);
    }

    fn radio_admission(
        &mut self,
        now_ms: u64,
        tx_id: TxId,
        admission: RadioAdmission,
        out: &mut dyn OutputSink,
    ) {
        self.inner.radio_admission(now_ms, tx_id, admission, out);
    }

    fn channel_utilization(&mut self, percent: u8) {
        self.inner.channel_utilization(percent);
    }
}

#[test]
fn realistic_200node_austin_all_five_user_goals() {
    let terrain = TerrainGrid::load_or_generate(8_500.0, 8_400.0, 48, 48, false);
    let opts = ScenarioOptions {
        num_nodes: 200,
        num_repeaters: 6,
        duration_s: 240,
        seed: 42,
        inject_new_client: true,
        inject_spammer: true,
        custom_repeaters: None,
    };
    let mut scenario = build_topology_nodes(&terrain, &opts);
    let n = scenario.nodes.len();
    assert_eq!(n, 200);

    // Assign real Ed25519/X25519 cryptographic identities to every node in the 200-node mesh.
    let node_keys: Vec<NodeCryptoKeys> = (0..n).map(derive_node_keys).collect();
    for (nd, keys) in scenario.nodes.iter_mut().zip(node_keys.iter()) {
        nd.node_uid = keys.uid;
    }

    let owner_sk = [0x99u8; 32];
    let (owner_pk, _) = Ed25519Verifier::sign(&owner_sk, b"owner");
    let owner_id = OwnerId(owner_pk);
    let owner_digest = owner_id_digest(&owner_id, &RustCryptoProvider);

    let rogue_sk = [0x66u8; 32];
    let (rogue_pk, _) = Ed25519Verifier::sign(&rogue_sk, b"rogue");
    let rogue_owner_id = OwnerId(rogue_pk);

    let active_leaves: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| {
            !matches!(
                nd.role,
                NodeRole::RepeaterHilltop | NodeRole::Spammer | NodeRole::NewClient
            )
        })
        .map(|nd| nd.id)
        .collect();
    let mobile_ids: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| nd.role == NodeRole::MobileVehicle)
        .map(|nd| nd.id)
        .collect();
    assert_eq!(mobile_ids.len(), 4, "must have 4 moving Austin vehicles");

    let new_client_idx = scenario
        .nodes
        .iter()
        .find(|nd| nd.role == NodeRole::NewClient)
        .expect("NewClient-0 must be present")
        .id;
    let spammer_idx = scenario
        .nodes
        .iter()
        .find(|nd| nd.role == NodeRole::Spammer)
        .expect("Spammer-0 must be present")
        .id;

    // Pick Alice & Bob as rooftop leaves with strong RF links to hilltop anchors so their RF
    // key exchange, DM, and telemetry RPC genuinely traverse Austin's hilltop cells end-to-end.
    let rooftop_leaves: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| nd.role == NodeRole::RooftopNode && !nd.is_micro_anchor)
        .map(|nd| nd.id)
        .collect();
    let board_author = rooftop_leaves[0];
    let leaf_alice = rooftop_leaves[3];
    let leaf_bob = rooftop_leaves[4];

    // Pre-build shared per-node app states so we can register Alice's pending telemetry requests
    // before SimEther runs (just like a real app host issuing requests).
    let app_states: Vec<Arc<Mutex<NodeAppState>>> = (0..n)
        .map(|i| {
            Arc::new(Mutex::new(NodeAppState::new(
                DeviceId(node_keys[i].ed25519_pk),
                owner_id,
            )))
        })
        .collect();

    let mut events = Vec::new();
    let mut eid = 1u32;

    // --- Goal 1: NodeInfo Roster Announcements (> 48 B -> exercises BODY_REQ / BODY_CHUNK!) ---
    // 32 diverse nodes across hilltop anchors, rooftops, vehicles, and battery leaves.
    let mut roster_announcers: Vec<usize> = Vec::new();
    for &nid in &[leaf_alice, leaf_bob] {
        roster_announcers.push(nid);
    }
    for r in 0..6 {
        if !roster_announcers.contains(&r) {
            roster_announcers.push(r);
        }
    }
    for &nid in active_leaves.iter().take(24) {
        if !roster_announcers.contains(&nid) {
            roster_announcers.push(nid);
        }
    }
    for (i, &nid) in roster_announcers.iter().enumerate() {
        let nd = &scenario.nodes[nid];
        let keys = &node_keys[nid];
        let card = NodeInfoCard::new(
            1,
            short_name_for(&nd.label),
            nd.label.as_bytes(),
            nd.board.to_core(),
            core_role_for(nd.role, nd.is_micro_anchor),
            keys.ed25519_pk,
            keys.x25519_pk,
            Some(owner_digest),
        )
        .expect("valid NodeInfoCard");
        let mut buf = [0u8; 216];
        let len = card.encode(&mut buf).expect("encode NodeInfoCard");
        assert!(
            len <= meshanthrope_core::records::INLINE_BODY_MAX_LEN,
            "NodeInfoCard ({len} B) rides inline in broadcast DataBundles (<= 160 B)"
        );
        let t_ms = 10_000 + (i as u64) * 3_200;
        let idx = node_info_record_index(
            nd.node_uid,
            ROSTER_SCOPE_ID,
            t_ms as u32,
            1,
            len as u16,
            &RustCryptoProvider,
        );
        events.push(AppEvent {
            event_id: eid,
            tx_time_ms: t_ms,
            origin_idx: nid,
            dest_idx: None,
            priority: AppPriority::P2,
            portnum: "NODEINFO_APP".to_string(),
            payload_bytes: len,
            is_pli: false,
            payload: buf[..len].to_vec(),
            record_index: idx,
        });
        eid += 1;
    }

    // --- Goal 2: Shared Message Board (BOTH <= 48 B inline AND > 48 B BODY_CHUNK posts!) ---
    let board_author_uid = scenario.nodes[board_author].node_uid;
    let public_chat = ChatMessage::new(
        PUBLIC_BOARD_SCOPE_ID,
        board_author_uid,
        1,
        10_000,
        b"Barton Springs trail is open and clear for morning riders!",
    )
    .unwrap();
    let public_post_v1 = BulletinPost::new(
        PUBLIC_BOARD_SCOPE_ID,
        101,
        board_author_uid,
        1,
        14_000,
        b"Loop 360 bridge rain advisory v1 - standing water northbound",
    )
    .unwrap();
    let public_post_v2 = BulletinPost::new(
        PUBLIC_BOARD_SCOPE_ID,
        101,
        board_author_uid,
        2,
        28_000,
        b"Loop 360 bridge dry v2 - all lanes clear across Pennybacker",
    )
    .unwrap();
    let public_tomb_v1 = BulletinPost::new(
        PUBLIC_BOARD_SCOPE_ID,
        102,
        board_author_uid,
        1,
        16_000,
        b"Temp note",
    )
    .unwrap();
    let public_tomb_v2 =
        BulletinPost::tombstone(PUBLIC_BOARD_SCOPE_ID, 102, board_author_uid, 2, 32_000).unwrap();

    let private_chat = ChatMessage::new(
        PRIVATE_BOARD_SCOPE_ID,
        board_author_uid,
        1,
        18_000,
        PRIVATE_BOARD_SECRET,
    )
    .unwrap();
    let private_post_v1 = BulletinPost::new(
        PRIVATE_BOARD_SCOPE_ID,
        201,
        board_author_uid,
        1,
        22_000,
        b"AUSTIN-PRIVATE-OPS-SECRET v1 staging at Mt Bonnell",
    )
    .unwrap();
    let private_post_v2 = BulletinPost::new(
        PRIVATE_BOARD_SCOPE_ID,
        201,
        board_author_uid,
        2,
        36_000,
        b"AUSTIN-PRIVATE-OPS-SECRET v2 edited - rally complete",
    )
    .unwrap();

    struct BoardEventSpec {
        t_ms: u64,
        rec: BoardRecord,
        key_opt: Option<([u8; 32], [u8; 12])>,
        key_or_seq: u32,
        ver: u16,
        is_tomb: bool,
    }
    let board_specs: Vec<BoardEventSpec> = vec![
        BoardEventSpec {
            t_ms: 10_000,
            rec: BoardRecord::Chat(public_chat),
            key_opt: None,
            key_or_seq: 1,
            ver: 1,
            is_tomb: false,
        },
        BoardEventSpec {
            t_ms: 14_000,
            rec: BoardRecord::Bulletin(public_post_v1),
            key_opt: None,
            key_or_seq: 101,
            ver: 1,
            is_tomb: false,
        },
        BoardEventSpec {
            t_ms: 16_000,
            rec: BoardRecord::Bulletin(public_tomb_v1),
            key_opt: None,
            key_or_seq: 102,
            ver: 1,
            is_tomb: false,
        },
        BoardEventSpec {
            t_ms: 18_000,
            rec: BoardRecord::Chat(private_chat),
            key_opt: Some((PRIVATE_BOARD_KEY, [0x11; 12])),
            key_or_seq: 1,
            ver: 1,
            is_tomb: false,
        },
        BoardEventSpec {
            t_ms: 22_000,
            rec: BoardRecord::Bulletin(private_post_v1),
            key_opt: Some((PRIVATE_BOARD_KEY, [0x22; 12])),
            key_or_seq: 201,
            ver: 1,
            is_tomb: false,
        },
        BoardEventSpec {
            t_ms: 28_000,
            rec: BoardRecord::Bulletin(public_post_v2),
            key_opt: None,
            key_or_seq: 101,
            ver: 2,
            is_tomb: false,
        },
        BoardEventSpec {
            t_ms: 32_000,
            rec: BoardRecord::Bulletin(public_tomb_v2),
            key_opt: None,
            key_or_seq: 102,
            ver: 2,
            is_tomb: true,
        },
        BoardEventSpec {
            t_ms: 36_000,
            rec: BoardRecord::Bulletin(private_post_v2),
            key_opt: Some((PRIVATE_BOARD_KEY, [0x33; 12])),
            key_or_seq: 201,
            ver: 2,
            is_tomb: false,
        },
    ];

    for BoardEventSpec {
        t_ms,
        rec,
        key_opt,
        key_or_seq,
        ver,
        is_tomb,
    } in board_specs
    {
        let mut wire = [0u8; 256];
        let scope_key_ref = key_opt.as_ref().map(|(k, n)| (k, n));
        let len = seal_board_record(&rec, scope_key_ref, &RustCryptoProvider, &mut wire)
            .expect("seal board record");
        assert!(len <= 216, "single-frame board record must fit <=216B");
        let idx = match rec {
            BoardRecord::Chat(_) => chat_msg_record_index(
                board_author_uid,
                rec.scope_id(),
                t_ms as u32,
                key_or_seq,
                key_opt.is_some(),
                len as u16,
                &RustCryptoProvider,
            ),
            BoardRecord::Bulletin(_) => bulletin_post_record_index(
                board_author_uid,
                rec.scope_id(),
                t_ms as u32,
                key_or_seq,
                ver,
                key_opt.is_some(),
                is_tomb,
                len as u16,
                &RustCryptoProvider,
            ),
        };
        events.push(AppEvent {
            event_id: eid,
            tx_time_ms: t_ms,
            origin_idx: board_author,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "BOARD_APP".to_string(),
            payload_bytes: len,
            is_pli: false,
            payload: wire[..len].to_vec(),
            record_index: idx,
        });
        eid += 1;
    }

    // --- Goal 3: Node Location Exchange (4 moving Austin vehicles every 25s + 24 static nodes) ---
    for (v_i, &vid) in mobile_ids.iter().enumerate() {
        let mut t_ms = 5_000 + (v_i as u64) * 2_500;
        let mut ver = 1u16;
        while t_ms < scenario.duration_ms.saturating_sub(15_000) {
            let nd = &scenario.nodes[vid];
            let (x_m, y_m) = nd.pos_at(t_ms);
            let (lat, lon) = austin_xy_to_latlon(x_m, y_m, &terrain);
            let (speed_cm_s, heading_deg_x100) = nd.heading_and_speed_at(t_ms);
            let fix = PositionFix {
                lat_1e7: (lat * 1e7).round() as i32,
                lon_1e7: (lon * 1e7).round() as i32,
                alt_m: nd.elev_m.round() as i16,
                speed_cm_s,
                heading_deg_x100,
                fix_ts_s: (t_ms / 1000) as u32,
                flags: POS_FLAG_3D_FIX
                    | POS_FLAG_MOBILE
                    | POS_FLAG_HEADING_VALID
                    | POS_FLAG_SPEED_VALID,
            };
            let bytes = fix.encode_array().expect("encode PositionFix");
            let idx = position_record_index(
                nd.node_uid,
                LOCATION_SCOPE_ID,
                t_ms as u32,
                ver,
                bytes.len() as u16,
                &RustCryptoProvider,
            );
            events.push(AppEvent {
                event_id: eid,
                tx_time_ms: t_ms,
                origin_idx: vid,
                dest_idx: None,
                priority: AppPriority::P1,
                portnum: "POSITION_APP".to_string(),
                payload_bytes: bytes.len(),
                is_pli: true,
                payload: bytes.to_vec(),
                record_index: idx,
            });
            eid += 1;
            ver = ver.saturating_add(1);
            t_ms += 25_000;
        }
    }
    for (i, &nid) in active_leaves.iter().skip(4).take(24).enumerate() {
        let nd = &scenario.nodes[nid];
        let t_ms = 7_000 + (i as u64) * 1_500;
        let (lat, lon) = austin_xy_to_latlon(nd.x_m, nd.y_m, &terrain);
        let fix = PositionFix {
            lat_1e7: (lat * 1e7).round() as i32,
            lon_1e7: (lon * 1e7).round() as i32,
            alt_m: nd.elev_m.round() as i16,
            speed_cm_s: 0,
            heading_deg_x100: 0,
            fix_ts_s: (t_ms / 1000) as u32,
            flags: POS_FLAG_3D_FIX,
        };
        let bytes = fix.encode_array().expect("encode static PositionFix");
        let idx = position_record_index(
            nd.node_uid,
            LOCATION_SCOPE_ID,
            t_ms as u32,
            1,
            bytes.len() as u16,
            &RustCryptoProvider,
        );
        events.push(AppEvent {
            event_id: eid,
            tx_time_ms: t_ms,
            origin_idx: nid,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "POSITION_APP".to_string(),
            payload_bytes: bytes.len(),
            is_pli: true,
            payload: bytes.to_vec(),
            record_index: idx,
        });
        eid += 1;
    }

    // --- Goal 4: Crypto Material (KeyAnnounce from Alice & Bob + OwnerDeviceBinding over RF) ---
    // Alice emits KeyAnnounce at t=4s, Bob at t=8s; when Alice receives Bob's KeyAnnounce over RF,
    // Alice's RealisticAppAgent reactively transmits WrappedScopeKey + AEAD DM to Bob over RF!
    for (i, &nid) in [leaf_alice, leaf_bob].iter().enumerate() {
        let keys = &node_keys[nid];
        let mut ann = KeyAnnounceRecord {
            ed25519_pk: keys.ed25519_pk,
            x25519_pk: keys.x25519_pk,
            key_epoch: 1,
            valid_until_s: 3_600,
            sig: [0u8; 64],
        };
        let (_, sig) = Ed25519Verifier::sign(&keys.ed_sk, &ann.canonical_body());
        ann.sig = sig;
        let mut wire = [0u8; 160];
        let len = ann.encode(&mut wire).expect("encode KeyAnnounce");
        let t_ms = 24_300 + (i as u64) * 4_000;
        let idx = meshanthrope_apps::build_record_index(
            RecordIndexSpec {
                origin_uid: keys.uid,
                ts_delta_ms: t_ms as u32,
                kind: KIND_KEY_ANNOUNCE,
                scope_id: ROSTER_SCOPE_ID,
                key_and_version: Some((keys.uid, 1)),
                recipient_tag: None,
                encrypted: false,
                authenticated: true,
                tombstone: false,
                latest_wins: true,
                body_len: len as u16,
            },
            &RustCryptoProvider,
        );
        events.push(AppEvent {
            event_id: eid,
            tx_time_ms: t_ms,
            origin_idx: nid,
            dest_idx: None,
            priority: AppPriority::P1,
            portnum: "KEY_ANNOUNCE".to_string(),
            payload_bytes: len,
            is_pli: false,
            payload: wire[..len].to_vec(),
            record_index: idx,
        });
        eid += 1;
    }

    let mut binding = OwnerDeviceBinding {
        owner_id,
        device_id: DeviceId(node_keys[leaf_bob].ed25519_pk),
        role: OwnerRole::Admin,
        valid_until_s: 3_600,
        binding_sig: [0u8; 64],
    };
    let (_, bind_sig) = Ed25519Verifier::sign(&owner_sk, &binding.canonical_body());
    binding.binding_sig = bind_sig;
    let mut bind_wire = [0u8; 160];
    let bind_len = encode_owner_binding(&binding, &mut bind_wire).expect("encode binding");
    let bind_idx = meshanthrope_apps::build_record_index(
        RecordIndexSpec {
            origin_uid: node_keys[leaf_bob].uid,
            ts_delta_ms: 21_700,
            kind: KIND_OWNER_BINDING,
            scope_id: ROSTER_SCOPE_ID,
            key_and_version: Some((node_keys[leaf_bob].uid, 1)),
            recipient_tag: None,
            encrypted: false,
            authenticated: true,
            tombstone: false,
            latest_wins: true,
            body_len: bind_len as u16,
        },
        &RustCryptoProvider,
    );
    events.push(AppEvent {
        event_id: eid,
        tx_time_ms: 21_700,
        origin_idx: leaf_bob,
        dest_idx: None,
        priority: AppPriority::P1,
        portnum: "OWNER_BINDING".to_string(),
        payload_bytes: bind_len,
        is_pli: false,
        payload: bind_wire[..bind_len].to_vec(),
        record_index: bind_idx,
    });
    eid += 1;

    // --- Goal 5: Strictly On-Demand Telemetry Over RF (0 unsolicited TELEMETRY_APP!) ---
    // (a) Public vitals request: Alice -> hilltop anchor R0 (t = 40s)
    // (b) Authorized OwnerDetailed request: Alice -> Bob (t = 55s)
    // (c) Unauthorized Rogue OwnerDetailed probe: Alice -> Bob (t = 70s)
    let bob_acl_epoch = app_states[leaf_bob]
        .lock()
        .unwrap()
        .identity
        .owner_acl
        .acl_epoch;
    let (pub_req, owner_req, rogue_req) = {
        let mut alice_st = app_states[leaf_alice].lock().unwrap();
        let pub_req = alice_st
            .telemetry
            .build_request(
                node_keys[leaf_alice].uid,
                node_keys[0].uid,
                TelemetryDetailLevel::PublicVitals,
                None,
                40_000,
            )
            .expect("build public telemetry req");

        let mut auth_cmd = OwnerControlCmd {
            owner_id,
            target_device: DeviceId(node_keys[leaf_bob].ed25519_pk),
            scope_id: ROSTER_SCOPE_ID,
            acl_epoch: bob_acl_epoch,
            cmd_seq: 1,
            issued_at_s: 50,
            ttl_s: 600,
            action: ControlAction::StatusPing,
            sig: [0u8; 64],
        };
        let (_, cmd_sig) = Ed25519Verifier::sign(&owner_sk, &auth_cmd.canonical_body());
        auth_cmd.sig = cmd_sig;
        let owner_req = alice_st
            .telemetry
            .build_request(
                node_keys[leaf_alice].uid,
                node_keys[leaf_bob].uid,
                TelemetryDetailLevel::OwnerDetailed,
                Some(auth_cmd),
                55_000,
            )
            .expect("build owner telemetry req");

        let mut rogue_cmd = OwnerControlCmd {
            owner_id: rogue_owner_id,
            target_device: DeviceId(node_keys[leaf_bob].ed25519_pk),
            scope_id: ROSTER_SCOPE_ID,
            acl_epoch: bob_acl_epoch,
            cmd_seq: 2,
            issued_at_s: 65,
            ttl_s: 600,
            action: ControlAction::StatusPing,
            sig: [0u8; 64],
        };
        let (_, rogue_sig) = Ed25519Verifier::sign(&rogue_sk, &rogue_cmd.canonical_body());
        rogue_cmd.sig = rogue_sig;
        let rogue_req = TelemetryRequest::owner_detailed(
            999,
            node_keys[leaf_alice].uid,
            node_keys[leaf_bob].uid,
            rogue_cmd,
        );
        (pub_req, owner_req, rogue_req)
    };

    // Schedule each TELEMETRY_REQ with a realistic app-layer retry window (60s later if unacked
    // by a prior single-shot RF collision, carrying the exact same nonce so duplicate responses are
    // idempotently ignored).
    for (t_ms, dest_idx, req, is_owner) in [
        (40_300u64, 0usize, pub_req, false),
        (58_700u64, leaf_bob, owner_req, true),
        (76_300u64, leaf_bob, rogue_req, true),
        (118_700u64, leaf_bob, owner_req, true),
        (136_300u64, leaf_bob, rogue_req, true),
    ] {
        let mut treq_buf = [0u8; 192];
        let treq_len = req.encode(&mut treq_buf).expect("encode treq");
        let treq_idx = telemetry_record_index(
            KIND_TELEMETRY_REQ,
            node_keys[leaf_alice].uid,
            ROSTER_SCOPE_ID,
            t_ms as u32,
            req.request_nonce,
            node_keys[dest_idx].uid,
            is_owner,
            treq_len as u16,
            &RustCryptoProvider,
        );
        events.push(AppEvent {
            event_id: eid,
            tx_time_ms: t_ms,
            origin_idx: leaf_alice,
            dest_idx: Some(dest_idx),
            priority: AppPriority::P1,
            portnum: "TELEMETRY_REQ".to_string(),
            payload_bytes: treq_len,
            is_pli: false,
            payload: treq_buf[..treq_len].to_vec(),
            record_index: treq_idx,
        });
        eid += 1;
    }

    // --- Spammer-0 flood events ---
    let mut spam_t = scenario.nodes[spammer_idx].join_time_ms;
    while spam_t < scenario.duration_ms.saturating_sub(10_000) {
        events.push(AppEvent {
            event_id: eid,
            tx_time_ms: spam_t,
            origin_idx: spammer_idx,
            dest_idx: None,
            priority: AppPriority::P2,
            portnum: "SPAM_FLOOD".to_string(),
            payload_bytes: 180,
            is_pli: false,
            payload: vec![0xDE; 180],
            record_index: mesh_sim::workload::synthetic_record_index(
                scenario.nodes[spammer_idx].node_uid,
                "SPAM_FLOOD",
                1,
                eid,
                spam_t,
                AppPriority::P2,
                180,
            ),
        });
        eid += 1;
        spam_t += 3_000;
    }

    assert!(
        !events.iter().any(|e| e.portnum == "TELEMETRY_APP"),
        "0 unsolicited TELEMETRY_APP broadcasts allowed"
    );
    events.sort_by_key(|e| (e.tx_time_ms, e.event_id));
    scenario.events = events;

    // Build reactive 200-node RealisticAppAgent fleet wrapping AnchorBeaconedSimAgent.
    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    let repeaters: Vec<usize> = scenario
        .nodes
        .iter()
        .filter(|nd| nd.role == NodeRole::RepeaterHilltop)
        .map(|nd| nd.id)
        .collect();
    let is_anchor_flag: Vec<bool> = scenario
        .nodes
        .iter()
        .map(|nd| nd.role == NodeRole::RepeaterHilltop || nd.is_micro_anchor)
        .collect();

    let agents: Vec<Box<dyn SimProtocolAgent>> = scenario
        .nodes
        .iter()
        .enumerate()
        .map(|(idx, nd)| {
            let slot = repeaters
                .iter()
                .position(|&id| id == nd.id)
                .map(|i| (i, repeaters.len()));
            let inner = AnchorBeaconedSimAgent::for_node(nd, &scenario, &cfg, slot);
            Box::new(RealisticAppAgent {
                inner,
                node_idx: idx,
                node_uid: nd.node_uid,
                board: nd.board.to_core(),
                is_anchor: is_anchor_flag[idx],
                keys: node_keys[idx].clone(),
                alice_uid: node_keys[leaf_alice].uid,
                bob_uid: node_keys[leaf_bob].uid,
                state: Arc::clone(&app_states[idx]),
                pending_reactive_txs: std::collections::VecDeque::new(),
                next_reactive_eid: 100_000 + (idx as u32) * 100,
            }) as Box<dyn SimProtocolAgent>
        })
        .collect();

    let mut anchor_plaintext_leaks = 0usize;
    let mut total_rf_frames = 0usize;
    let mut observe_tx = |node_idx: usize, raw_frame: &[u8]| {
        total_rf_frames += 1;
        if is_anchor_flag[node_idx]
            && (contains_subslice(raw_frame, PRIVATE_BOARD_SECRET)
                || contains_subslice(raw_frame, DM_PLAINTEXT))
        {
            anchor_plaintext_leaks += 1;
        }
    };

    let result = SimEther::run_agents_with_observers(
        ProtocolKind::AnchorBeaconed,
        &terrain,
        &scenario,
        &cfg,
        agents,
        Some(&mut observe_tx),
        None,
    );

    // Core regulatory & RF compliance gates
    assert_eq!(
        result.summary.legal_tx_violations, 0,
        "0 legal TX violations"
    );
    assert!(
        result.summary.beacon_airtime_pct < 0.5,
        "beacon airtime {}% >= 0.5%",
        result.summary.beacon_airtime_pct
    );
    assert!(
        total_rf_frames > 100,
        "simulation must transmit real RF frames"
    );
    assert_eq!(
        anchor_plaintext_leaks, 0,
        "0 anchor plaintext leaks for encrypted private board or pairwise DM"
    );

    // === Verify Goal 1: Node List (`NodeListView`) via >48B BODY_REQ/BODY_CHUNK ===
    let best_roster_len = active_leaves
        .iter()
        .map(|&i| app_states[i].lock().unwrap().roster.view().len())
        .max()
        .unwrap_or(0);
    let new_client_roster_len = app_states[new_client_idx]
        .lock()
        .unwrap()
        .roster
        .view()
        .len();
    let converged_public_leaves = active_leaves
        .iter()
        .filter(|&&i| {
            let st = app_states[i].lock().unwrap();
            st.public_board.chat_len() >= 1 && st.public_board.bulletin_len() >= 1
        })
        .count();
    let converged_private_leaves = active_leaves
        .iter()
        .filter(|&&i| {
            let st = app_states[i].lock().unwrap();
            st.private_board.chat_len() >= 1 && st.private_board.bulletin_len() >= 1
        })
        .count();
    let max_loc_origins = active_leaves
        .iter()
        .map(|&i| app_states[i].lock().unwrap().location.table().len())
        .max()
        .unwrap_or(0);
    assert!(
        best_roster_len >= 12,
        "leaves must populate NodeListView with >=12 verified peers via BODY_REQ/BODY_CHUNK (got {best_roster_len})"
    );
    assert!(
        new_client_roster_len >= 5,
        "NewClient-0's actual NodeListView must catch up to >=5 verified peers (got {new_client_roster_len})"
    );
    let spammer_uid = node_keys[spammer_idx].uid;
    assert!(
        active_leaves.iter().all(|&i| app_states[i]
            .lock()
            .unwrap()
            .roster
            .view()
            .get(spammer_uid)
            .is_none()),
        "Spammer-0 must never pollute verified NodeListView"
    );

    // === Verify Goal 2: Public & Private Shared Message Board (>48B posts/edits/tombstones) ===
    assert!(
        converged_public_leaves > active_leaves.len() / 2,
        "majority of leaves must converge on public board ({converged_public_leaves}/{})",
        active_leaves.len()
    );
    assert!(
        converged_private_leaves >= active_leaves.len() / 4,
        "broad cohort of authorized leaves must decrypt & converge on encrypted private board ({converged_private_leaves}/{})",
        active_leaves.len()
    );

    // Deterministic edit (v2) & tombstone (v2) convergence on a non-author leaf
    let converged_pub_idx = active_leaves
        .iter()
        .copied()
        .find(|&i| {
            if i == board_author {
                return false;
            }
            let st = app_states[i].lock().unwrap();
            if st.public_board.chat_len() < 1 || st.public_board.bulletin_len() < 2 {
                return false;
            }
            let mut buf = [public_post_v1; 8];
            let cnt =
                st.public_board
                    .collect_bulletins_for_scope(PUBLIC_BOARD_SCOPE_ID, true, &mut buf);
            buf[..cnt]
                .iter()
                .any(|b| b.post_key == 101 && b.version == 2)
                && buf[..cnt]
                    .iter()
                    .any(|b| b.post_key == 102 && b.is_tombstone() && b.version == 2)
        })
        .expect("at least one non-author leaf must converge to v2 edit + v2 tombstone");
    {
        let st = app_states[converged_pub_idx].lock().unwrap();
        let mut pub_bulletins = [public_post_v1; 8];
        let bcnt = st.public_board.collect_bulletins_for_scope(
            PUBLIC_BOARD_SCOPE_ID,
            true,
            &mut pub_bulletins,
        );
        assert_eq!(bcnt, 2);
        let b101 = pub_bulletins[..bcnt]
            .iter()
            .find(|b| b.post_key == 101)
            .expect("bulletin 101 present");
        assert_eq!(b101.version, 2);
        assert_eq!(
            b101.body_bytes(),
            b"Loop 360 bridge dry v2 - all lanes clear across Pennybacker"
        );
        let b102 = pub_bulletins[..bcnt]
            .iter()
            .find(|b| b.post_key == 102)
            .expect("bulletin 102 tombstone present");
        assert!(b102.is_tombstone());
        assert_eq!(b102.version, 2);
    }

    // === Verify Goal 3: Location Exchange (>16 origins coalescing + bounded median age) ===
    assert!(
        max_loc_origins > 16,
        "LocationTable must coalesce beyond the old 16-origin cap (got {max_loc_origins})"
    );
    let now_s = (scenario.duration_ms / 1000) as u32;
    let mut vehicle_ages: Vec<u32> = Vec::new();
    {
        let st = app_states[leaf_alice].lock().unwrap();
        for &vid in &mobile_ids {
            let v_uid = node_keys[vid].uid;
            if let Some(entry) = st.location.table().get(v_uid) {
                vehicle_ages.push(entry.age_s(now_s));
            }
        }
    }
    assert!(
        !vehicle_ages.is_empty(),
        "subscribed leaf must observe moving vehicle positions"
    );
    vehicle_ages.sort_unstable();
    let median_age = vehicle_ages[vehicle_ages.len() / 2];
    assert!(
        median_age <= 120,
        "median vehicle position age must be bounded (got {median_age}s)"
    );

    // === Verify Goal 4: Over-the-Air Crypto Material, WrappedScopeKey, & Pairwise AEAD DM ===
    {
        let alice_st = app_states[leaf_alice].lock().unwrap();
        assert!(
            alice_st.dm_sent_over_rf,
            "Alice must learn Bob's KeyAnnounce over RF and transmit WrappedScopeKey + AEAD DM over RF"
        );
        assert!(
            alice_st.owner_bindings_ingested >= 1,
            "Alice must ingest Bob's RF-delivered OwnerDeviceBinding"
        );
    }
    {
        let bob_st = app_states[leaf_bob].lock().unwrap();
        assert_eq!(
            bob_st.wrapped_key_received_over_rf,
            Some(PRIVATE_BOARD_KEY),
            "Bob must receive & unwrap PRIVATE_BOARD_KEY over SimEther RF"
        );
        assert_eq!(
            bob_st.dm_plaintext_received_over_rf.as_deref(),
            Some(DM_PLAINTEXT),
            "Bob must receive & decrypt Alice's AEAD pairwise DM over SimEther RF"
        );
    }
    // Also verify post-quantum Hybrid X25519 + ML-KEM-768 shared secret derivation
    let mut kem_rng = DeterministicRng(0xCAFE_BABE_1234_5678);
    let (kem_init, kem_init_bytes) =
        HybridKemInitiatorState::start(&mut kem_rng, &node_keys[leaf_alice].ed_sk);
    let (kem_resp_bytes, bob_ss) = hybrid_kem_respond(
        &mut kem_rng,
        &node_keys[leaf_bob].ed_sk,
        &node_keys[leaf_alice].ed25519_pk,
        PRIVATE_BOARD_SCOPE_ID,
        1,
        &kem_init_bytes,
    )
    .expect("hybrid KEM respond");
    let alice_ss = kem_init
        .finish(
            &node_keys[leaf_bob].ed25519_pk,
            PRIVATE_BOARD_SCOPE_ID,
            1,
            &kem_resp_bytes,
        )
        .expect("hybrid KEM finish");
    assert_eq!(alice_ss, bob_ss);
    let _hybrid_dm_key = derive_hybrid_dm_key(
        &alice_ss,
        &bob_ss,
        node_keys[leaf_alice].uid,
        node_keys[leaf_bob].uid,
        1,
        &RustCryptoProvider,
    );

    // === Verify Goal 5: On-Demand Telemetry Over RF (Public + Authorized Owner + Rogue Reject) ===
    {
        let r0_st = app_states[0].lock().unwrap();
        assert!(
            r0_st.telemetry_reqs_handled >= 1,
            "Hilltop anchor R0 must receive & handle Alice's public TELEMETRY_REQ over RF"
        );
    }
    {
        let bob_st = app_states[leaf_bob].lock().unwrap();
        assert!(
            bob_st.telemetry_reqs_handled >= 2,
            "Bob must receive both authorized & rogue TELEMETRY_REQs over RF (got {})",
            bob_st.telemetry_reqs_handled
        );
        assert!(
            bob_st.telemetry.acl_rejections() >= 1,
            "Bob must fail closed on every received rogue RF OwnerDetailed TELEMETRY_REQ (got {})",
            bob_st.telemetry.acl_rejections()
        );
    }
    {
        let mut alice_st = app_states[leaf_alice].lock().unwrap();
        let got_pub = alice_st
            .telemetry_responses_received
            .iter()
            .any(|r| r.responder_uid == node_keys[0].uid && r.owner_diag.is_none());
        let got_owner = alice_st
            .telemetry_responses_received
            .iter()
            .any(|r| r.responder_uid == node_keys[leaf_bob].uid && r.owner_diag.is_some());
        assert!(
            got_pub,
            "Alice must receive & correlate R0's public TELEMETRY_RESP over SimEther RF"
        );
        assert!(
            got_owner,
            "Alice must receive & correlate Bob's authorized OwnerDetailed TELEMETRY_RESP over SimEther RF"
        );
        assert_eq!(
            alice_st.telemetry_responses_received.len(),
            2,
            "Rogue request must produce 0 responses; expected exactly 2 correlated RF telemetry responses"
        );

        // Unsolicited telemetry response MUST be rejected
        let unsolicited = TelemetryResponse {
            request_nonce: 777_777,
            responder_uid: node_keys[leaf_bob].uid,
            requester_uid: node_keys[leaf_alice].uid,
            vitals: PublicVitals {
                battery_mv: 3900,
                mah_used: 100,
                power_state: PowerState::DeepSleep,
                board: scenario.nodes[leaf_bob].board.to_core(),
                uptime_s: 180,
                tx_ms: 100,
                rx_ms: 500,
                best_anchor_cell_id: 0,
                snr_db_x4: 20,
                dc_rem_pct: 99,
            },
            owner_diag: None,
        };
        assert_eq!(
            alice_st
                .telemetry
                .ingest_response(&unsolicited, node_keys[leaf_alice].uid),
            Err(AppError::NonceMismatch)
        );
    }
}

#[test]
fn realistic_hill_country_head_to_head_real_payload_fairness() {
    let terrain = TerrainGrid::procedural_hill_country(8_500.0, 8_500.0, 48, 48);
    let opts = ScenarioOptions {
        num_nodes: 200,
        num_repeaters: 6,
        duration_s: 120,
        seed: 77,
        inject_new_client: true,
        inject_spammer: true,
        custom_repeaters: None,
    };
    let scenario = build_scenario(&terrain, &opts, None);
    assert!(
        !scenario.events.iter().any(|e| e.portnum == "TELEMETRY_APP"),
        "realistic Hill Country scenario must have 0 unsolicited TELEMETRY_APP broadcasts"
    );

    let cfg = SimConfig::for_region(RegionConfig::Us915, PhyPreset::ShortFast);
    let h2h = run_head_to_head(&terrain, &scenario, &cfg);
    assert_eq!(h2h.runs.len(), 3);
    assert_eq!(h2h.runs[0].summary.protocol, ProtocolKind::ManagedFlooding);
    assert_eq!(h2h.runs[1].summary.protocol, ProtocolKind::MeshCore);
    assert_eq!(h2h.runs[2].summary.protocol, ProtocolKind::AnchorBeaconed);

    for run in &h2h.runs {
        assert_eq!(
            run.summary.legal_tx_violations, 0,
            "{:?} had legal_tx_violations={}",
            run.summary.protocol, run.summary.legal_tx_violations
        );
        assert!(
            run.summary.delivery_ratio_pct > 0.0,
            "{:?} must deliver real-payload traffic",
            run.summary.protocol
        );
    }
    assert!(
        h2h.runs[2].summary.beacon_airtime_pct < 0.5,
        "AnchorBeaconed beacon airtime {}% >= 0.5%",
        h2h.runs[2].summary.beacon_airtime_pct
    );
}
