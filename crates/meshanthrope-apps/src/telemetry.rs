//! `TelemetryRpcApp` (`KIND_TELEMETRY_REQ = 7` -> `KIND_TELEMETRY_RESP = 8`).
//!
//! Strictly on-demand addressed telemetry request/response:
//! - Public vitals (`battery_mv`, `mah_used`, `PowerState`, `BoardTarget`, `uptime_s`, `tx_ms`,
//!   `rx_ms`, `best_anchor_cell_id`, `snr_db_x4`, `dc_rem_pct`)
//! - Owner-detailed diagnostics gated fail-closed by `DeviceOwnerAcl` + `OwnerControlCmd`
//!   signature, epoch, replay-seq, and TTL verification.
//! - Correlates responses by `(request_nonce, responder_uid)` and rejects unsolicited responses.

use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use meshanthrope_core::identity::{
    authorize_owner_command, ControlAction, CryptoVerifier, DeviceId, DeviceIdentityState,
    OwnerControlCmd, OwnerId,
};
use meshanthrope_core::power::PowerState;

use crate::{
    board_target_from_u8, power_state_from_u8, AppError, KIND_TELEMETRY_REQ, KIND_TELEMETRY_RESP,
};

pub const TELEMETRY_SCHEMA_VER: u8 = 1;
pub const TELEMETRY_REQ_PUBLIC_LEN: usize = 14;
pub const TELEMETRY_REQ_OWNER_LEN: usize = 175; // 14 + 97 (canonical_body) + 64 (sig)
pub const PUBLIC_VITALS_WIRE_LEN: usize = 27;
pub const OWNER_DIAG_WIRE_LEN: usize = 26;
pub const TELEMETRY_RESP_PUBLIC_LEN: usize = 14 + PUBLIC_VITALS_WIRE_LEN; // 41 B
pub const TELEMETRY_RESP_OWNER_LEN: usize = TELEMETRY_RESP_PUBLIC_LEN + OWNER_DIAG_WIRE_LEN; // 67 B
const RESP_FLAG_HAS_OWNER_DIAG: u8 = 0x01;

pub const DEFAULT_MAX_PENDING_TELEMETRY: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TelemetryDetailLevel {
    PublicVitals = 0,
    OwnerDetailed = 1,
}

impl TelemetryDetailLevel {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::PublicVitals),
            1 => Some(Self::OwnerDetailed),
            _ => None,
        }
    }
}

fn control_action_from_u8(v: u8) -> Option<ControlAction> {
    match v {
        0 => Some(ControlAction::StatusPing),
        1 => Some(ControlAction::StageChannelPlan),
        2 => Some(ControlAction::EnterLowPower),
        3 => Some(ControlAction::RevokeOwner),
        4 => Some(ControlAction::RemoteWipe),
        _ => None,
    }
}

/// Addressed on-demand telemetry request (`KIND_TELEMETRY_REQ = 7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelemetryRequest {
    pub request_nonce: u32,
    pub requester_uid: u32,
    pub target_uid: u32,
    pub detail_level: TelemetryDetailLevel,
    pub owner_cmd: Option<OwnerControlCmd>,
}

impl TelemetryRequest {
    pub const KIND: u8 = KIND_TELEMETRY_REQ;

    pub const fn public(request_nonce: u32, requester_uid: u32, target_uid: u32) -> Self {
        Self {
            request_nonce,
            requester_uid,
            target_uid,
            detail_level: TelemetryDetailLevel::PublicVitals,
            owner_cmd: None,
        }
    }

    pub const fn owner_detailed(
        request_nonce: u32,
        requester_uid: u32,
        target_uid: u32,
        owner_cmd: OwnerControlCmd,
    ) -> Self {
        Self {
            request_nonce,
            requester_uid,
            target_uid,
            detail_level: TelemetryDetailLevel::OwnerDetailed,
            owner_cmd: Some(owner_cmd),
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        let needed = match self.detail_level {
            TelemetryDetailLevel::PublicVitals => {
                if self.owner_cmd.is_some() {
                    return Err(AppError::InvalidRequest);
                }
                TELEMETRY_REQ_PUBLIC_LEN
            }
            TelemetryDetailLevel::OwnerDetailed => {
                if self.owner_cmd.is_none() {
                    return Err(AppError::Unauthorized);
                }
                TELEMETRY_REQ_OWNER_LEN
            }
        };
        if needed > MAX_LORA_PAYLOAD_BYTES {
            return Err(AppError::PayloadExceedsMtu);
        }
        if out.len() < needed {
            return Err(AppError::BufferTooSmall);
        }

        out[0] = TELEMETRY_SCHEMA_VER;
        out[1] = self.detail_level as u8;
        out[2..6].copy_from_slice(&self.request_nonce.to_le_bytes());
        out[6..10].copy_from_slice(&self.requester_uid.to_le_bytes());
        out[10..14].copy_from_slice(&self.target_uid.to_le_bytes());
        if let Some(cmd) = &self.owner_cmd {
            let body = cmd.canonical_body();
            out[14..111].copy_from_slice(&body);
            out[111..175].copy_from_slice(&cmd.sig);
        }
        Ok(needed)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() < TELEMETRY_REQ_PUBLIC_LEN {
            return Err(AppError::TruncatedInput);
        }
        if buf.len() > MAX_LORA_PAYLOAD_BYTES {
            return Err(AppError::PayloadExceedsMtu);
        }
        if buf[0] != TELEMETRY_SCHEMA_VER {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let detail_level = TelemetryDetailLevel::from_u8(buf[1]).ok_or(AppError::InvalidEnumTag)?;
        let request_nonce = u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let requester_uid = u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]);
        let target_uid = u32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]);

        let owner_cmd = match detail_level {
            TelemetryDetailLevel::PublicVitals => {
                if buf.len() != TELEMETRY_REQ_PUBLIC_LEN {
                    return Err(AppError::TruncatedInput);
                }
                None
            }
            TelemetryDetailLevel::OwnerDetailed => {
                if buf.len() != TELEMETRY_REQ_OWNER_LEN {
                    return Err(AppError::TruncatedInput);
                }
                let mut target_dev = [0u8; 32];
                target_dev.copy_from_slice(&buf[14..46]);
                let mut owner_pk = [0u8; 32];
                owner_pk.copy_from_slice(&buf[46..78]);
                let acl_epoch = u64::from_le_bytes([
                    buf[78], buf[79], buf[80], buf[81], buf[82], buf[83], buf[84], buf[85],
                ]);
                let cmd_seq = u64::from_le_bytes([
                    buf[86], buf[87], buf[88], buf[89], buf[90], buf[91], buf[92], buf[93],
                ]);
                let scope_id = u32::from_le_bytes([buf[94], buf[95], buf[96], buf[97]]);
                let issued_at_s = u64::from_le_bytes([
                    buf[98], buf[99], buf[100], buf[101], buf[102], buf[103], buf[104], buf[105],
                ]);
                let ttl_s = u32::from_le_bytes([buf[106], buf[107], buf[108], buf[109]]);
                let action = control_action_from_u8(buf[110]).ok_or(AppError::InvalidEnumTag)?;
                let mut sig = [0u8; 64];
                sig.copy_from_slice(&buf[111..175]);
                Some(OwnerControlCmd {
                    target_device: DeviceId(target_dev),
                    owner_id: OwnerId(owner_pk),
                    acl_epoch,
                    cmd_seq,
                    scope_id,
                    issued_at_s,
                    ttl_s,
                    action,
                    sig,
                })
            }
        };

        Ok(Self {
            request_nonce,
            requester_uid,
            target_uid,
            detail_level,
            owner_cmd,
        })
    }
}

/// Public device vitals snapshot (`27 B` on wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicVitals {
    pub battery_mv: u16,
    pub mah_used: u32,
    pub power_state: PowerState,
    pub board: BoardTarget,
    pub uptime_s: u32,
    pub tx_ms: u32,
    pub rx_ms: u32,
    pub best_anchor_cell_id: u32,
    pub snr_db_x4: i16,
    pub dc_rem_pct: u8,
}

impl PublicVitals {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if self.dc_rem_pct > 100 {
            return Err(AppError::InvalidRequest);
        }
        if out.len() < PUBLIC_VITALS_WIRE_LEN {
            return Err(AppError::BufferTooSmall);
        }
        out[0..2].copy_from_slice(&self.battery_mv.to_le_bytes());
        out[2..6].copy_from_slice(&self.mah_used.to_le_bytes());
        out[6] = self.power_state as u8;
        out[7] = self.board as u8;
        out[8..12].copy_from_slice(&self.uptime_s.to_le_bytes());
        out[12..16].copy_from_slice(&self.tx_ms.to_le_bytes());
        out[16..20].copy_from_slice(&self.rx_ms.to_le_bytes());
        out[20..24].copy_from_slice(&self.best_anchor_cell_id.to_le_bytes());
        out[24..26].copy_from_slice(&self.snr_db_x4.to_le_bytes());
        out[26] = self.dc_rem_pct;
        Ok(PUBLIC_VITALS_WIRE_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() != PUBLIC_VITALS_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        let power_state = power_state_from_u8(buf[6]).ok_or(AppError::InvalidEnumTag)?;
        let board = board_target_from_u8(buf[7]).ok_or(AppError::InvalidEnumTag)?;
        let dc_rem_pct = buf[26];
        if dc_rem_pct > 100 {
            return Err(AppError::InvalidRequest);
        }
        Ok(Self {
            battery_mv: u16::from_le_bytes([buf[0], buf[1]]),
            mah_used: u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]),
            power_state,
            board,
            uptime_s: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            tx_ms: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            rx_ms: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            best_anchor_cell_id: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            snr_db_x4: i16::from_le_bytes([buf[24], buf[25]]),
            dc_rem_pct,
        })
    }
}

/// Owner-only extended diagnostics (`26 B` on wire), gated by `DeviceOwnerAcl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerDiagnostics {
    pub acl_epoch: u64,
    pub legal_tx_violations: u32,
    pub phy_mismatch_drops: u32,
    pub queue_drops: u32,
    pub reboot_count: u32,
    pub free_slots: u16,
}

impl OwnerDiagnostics {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        if out.len() < OWNER_DIAG_WIRE_LEN {
            return Err(AppError::BufferTooSmall);
        }
        out[0..8].copy_from_slice(&self.acl_epoch.to_le_bytes());
        out[8..12].copy_from_slice(&self.legal_tx_violations.to_le_bytes());
        out[12..16].copy_from_slice(&self.phy_mismatch_drops.to_le_bytes());
        out[16..20].copy_from_slice(&self.queue_drops.to_le_bytes());
        out[20..24].copy_from_slice(&self.reboot_count.to_le_bytes());
        out[24..26].copy_from_slice(&self.free_slots.to_le_bytes());
        Ok(OWNER_DIAG_WIRE_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() != OWNER_DIAG_WIRE_LEN {
            return Err(AppError::TruncatedInput);
        }
        Ok(Self {
            acl_epoch: u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            legal_tx_violations: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            phy_mismatch_drops: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            queue_drops: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            reboot_count: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            free_slots: u16::from_le_bytes([buf[24], buf[25]]),
        })
    }
}

/// Addressed on-demand telemetry response (`KIND_TELEMETRY_RESP = 8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelemetryResponse {
    pub request_nonce: u32,
    pub responder_uid: u32,
    pub requester_uid: u32,
    pub vitals: PublicVitals,
    pub owner_diag: Option<OwnerDiagnostics>,
}

impl TelemetryResponse {
    pub const KIND: u8 = KIND_TELEMETRY_RESP;

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AppError> {
        let needed = if self.owner_diag.is_some() {
            TELEMETRY_RESP_OWNER_LEN
        } else {
            TELEMETRY_RESP_PUBLIC_LEN
        };
        if out.len() < needed {
            return Err(AppError::BufferTooSmall);
        }
        out[0] = TELEMETRY_SCHEMA_VER;
        out[1] = if self.owner_diag.is_some() {
            RESP_FLAG_HAS_OWNER_DIAG
        } else {
            0
        };
        out[2..6].copy_from_slice(&self.request_nonce.to_le_bytes());
        out[6..10].copy_from_slice(&self.responder_uid.to_le_bytes());
        out[10..14].copy_from_slice(&self.requester_uid.to_le_bytes());
        self.vitals.encode(&mut out[14..41])?;
        if let Some(diag) = &self.owner_diag {
            diag.encode(&mut out[41..67])?;
        }
        Ok(needed)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AppError> {
        if buf.len() < TELEMETRY_RESP_PUBLIC_LEN {
            return Err(AppError::TruncatedInput);
        }
        if buf[0] != TELEMETRY_SCHEMA_VER {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let flags = buf[1];
        if (flags & !RESP_FLAG_HAS_OWNER_DIAG) != 0 {
            return Err(AppError::InvalidMagicOrVersion);
        }
        let has_diag = (flags & RESP_FLAG_HAS_OWNER_DIAG) != 0;
        let expected_len = if has_diag {
            TELEMETRY_RESP_OWNER_LEN
        } else {
            TELEMETRY_RESP_PUBLIC_LEN
        };
        if buf.len() != expected_len {
            return Err(AppError::TruncatedInput);
        }
        let request_nonce = u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let responder_uid = u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]);
        let requester_uid = u32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]);
        let vitals = PublicVitals::decode(&buf[14..41])?;
        let owner_diag = if has_diag {
            Some(OwnerDiagnostics::decode(&buf[41..67])?)
        } else {
            None
        };
        Ok(Self {
            request_nonce,
            responder_uid,
            requester_uid,
            vitals,
            owner_diag,
        })
    }
}

/// Pending outbound telemetry request tracked for response correlation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingTelemetryReq {
    pub request_nonce: u32,
    pub target_uid: u32,
    pub detail_level: TelemetryDetailLevel,
    pub issued_at_ms: u64,
}

/// Strictly on-demand addressed telemetry RPC owner (`KIND_TELEMETRY_REQ` / `KIND_TELEMETRY_RESP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelemetryRpcApp<const MAX_PENDING: usize = DEFAULT_MAX_PENDING_TELEMETRY> {
    pending: [Option<PendingTelemetryReq>; MAX_PENDING],
    pending_count: usize,
    next_nonce: u32,
    acl_rejections: u32,
    unsolicited_rejects: u32,
    evicted_pending: u32,
}

impl<const MAX_PENDING: usize> Default for TelemetryRpcApp<MAX_PENDING> {
    fn default() -> Self {
        Self::new(1)
    }
}

impl<const MAX_PENDING: usize> TelemetryRpcApp<MAX_PENDING> {
    pub const REQ_KIND: u8 = KIND_TELEMETRY_REQ;
    pub const RESP_KIND: u8 = KIND_TELEMETRY_RESP;

    pub const fn new(initial_nonce: u32) -> Self {
        Self {
            pending: [None; MAX_PENDING],
            pending_count: 0,
            next_nonce: if initial_nonce == 0 { 1 } else { initial_nonce },
            acl_rejections: 0,
            unsolicited_rejects: 0,
            evicted_pending: 0,
        }
    }

    pub const fn pending_count(&self) -> usize {
        self.pending_count
    }

    pub const fn acl_rejections(&self) -> u32 {
        self.acl_rejections
    }

    pub const fn unsolicited_rejects(&self) -> u32 {
        self.unsolicited_rejects
    }

    pub const fn evicted_pending(&self) -> u32 {
        self.evicted_pending
    }

    pub fn reset(&mut self) {
        let mut i = 0;
        while i < MAX_PENDING {
            self.pending[i] = None;
            i += 1;
        }
        self.pending_count = 0;
        self.acl_rejections = 0;
        self.unsolicited_rejects = 0;
        self.evicted_pending = 0;
    }

    /// Allocate a fresh nonce, register the pending request, and build a `TelemetryRequest`.
    pub fn build_request(
        &mut self,
        requester_uid: u32,
        target_uid: u32,
        detail_level: TelemetryDetailLevel,
        owner_cmd: Option<OwnerControlCmd>,
        now_ms: u64,
    ) -> Result<TelemetryRequest, AppError> {
        if MAX_PENDING == 0 {
            return Err(AppError::TableFull);
        }
        match detail_level {
            TelemetryDetailLevel::PublicVitals if owner_cmd.is_some() => {
                return Err(AppError::InvalidRequest);
            }
            TelemetryDetailLevel::OwnerDetailed if owner_cmd.is_none() => {
                return Err(AppError::Unauthorized);
            }
            _ => {}
        }

        let nonce = self.next_nonce;
        self.next_nonce = self.next_nonce.wrapping_add(1).max(1);

        let entry = PendingTelemetryReq {
            request_nonce: nonce,
            target_uid,
            detail_level,
            issued_at_ms: now_ms,
        };

        let mut placed = false;
        let mut i = 0;
        while i < MAX_PENDING {
            if self.pending[i].is_none() {
                self.pending[i] = Some(entry);
                self.pending_count += 1;
                placed = true;
                break;
            }
            i += 1;
        }
        if !placed {
            // Evict oldest pending request.
            let mut oldest_idx = 0usize;
            let mut oldest_ts = u64::MAX;
            let mut j = 0;
            while j < MAX_PENDING {
                if let Some(p) = &self.pending[j] {
                    if p.issued_at_ms < oldest_ts {
                        oldest_ts = p.issued_at_ms;
                        oldest_idx = j;
                    }
                }
                j += 1;
            }
            self.pending[oldest_idx] = Some(entry);
            self.evicted_pending = self.evicted_pending.saturating_add(1);
        }

        Ok(TelemetryRequest {
            request_nonce: nonce,
            requester_uid,
            target_uid,
            detail_level,
            owner_cmd,
        })
    }

    /// Handle an incoming `TelemetryRequest` on the target node.
    ///
    /// Fails closed on target UID mismatch or unauthorized `OwnerDetailed` requests
    /// (verifying `DeviceOwnerAcl` + `OwnerControlCmd` Ed25519 signature, epoch, seq, and TTL).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_request<const MAX_OWNERS: usize>(
        &mut self,
        req: &TelemetryRequest,
        local_uid: u32,
        device_state: &mut DeviceIdentityState<MAX_OWNERS>,
        now_s: u64,
        verifier: &dyn CryptoVerifier,
        vitals: PublicVitals,
        owner_diag: Option<OwnerDiagnostics>,
    ) -> Result<TelemetryResponse, AppError> {
        if req.target_uid != local_uid {
            return Err(AppError::InvalidRequest);
        }
        match req.detail_level {
            TelemetryDetailLevel::PublicVitals => Ok(TelemetryResponse {
                request_nonce: req.request_nonce,
                responder_uid: local_uid,
                requester_uid: req.requester_uid,
                vitals,
                owner_diag: None,
            }),
            TelemetryDetailLevel::OwnerDetailed => {
                let Some(cmd) = req.owner_cmd else {
                    self.acl_rejections = self.acl_rejections.saturating_add(1);
                    return Err(AppError::Unauthorized);
                };
                if let Err(e) = authorize_owner_command(&cmd, &[], device_state, now_s, verifier) {
                    self.acl_rejections = self.acl_rejections.saturating_add(1);
                    return Err(AppError::Identity(e));
                }
                Ok(TelemetryResponse {
                    request_nonce: req.request_nonce,
                    responder_uid: local_uid,
                    requester_uid: req.requester_uid,
                    vitals,
                    owner_diag,
                })
            }
        }
    }

    /// Correlate an incoming `TelemetryResponse` with an active pending request.
    /// Rejects unsolicited or mismatched-responder responses.
    pub fn ingest_response(
        &mut self,
        resp: &TelemetryResponse,
        local_uid: u32,
    ) -> Result<PendingTelemetryReq, AppError> {
        if resp.requester_uid != local_uid {
            self.unsolicited_rejects = self.unsolicited_rejects.saturating_add(1);
            return Err(AppError::NonceMismatch);
        }
        let mut i = 0;
        while i < MAX_PENDING {
            if let Some(p) = self.pending[i] {
                if p.request_nonce == resp.request_nonce && p.target_uid == resp.responder_uid {
                    self.pending[i] = None;
                    self.pending_count -= 1;
                    return Ok(p);
                }
            }
            i += 1;
        }
        self.unsolicited_rejects = self.unsolicited_rejects.saturating_add(1);
        Err(AppError::NonceMismatch)
    }

    /// Expire pending requests older than `timeout_ms`.
    pub fn expire_pending(&mut self, now_ms: u64, timeout_ms: u64) -> usize {
        let mut expired = 0usize;
        let mut i = 0;
        while i < MAX_PENDING {
            if let Some(p) = &self.pending[i] {
                if now_ms.saturating_sub(p.issued_at_ms) > timeout_ms {
                    self.pending[i] = None;
                    self.pending_count -= 1;
                    expired += 1;
                }
            }
            i += 1;
        }
        expired
    }
}
