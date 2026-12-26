//! Separated User/Owner vs. Hardware Device Identity, Certificates, Multi-Owner ACLs,
//! Authorized Remote Owner Control, and Anti-Spoofing (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Spec: `docs/04-identity-ownership-and-crypto.md` §1.1
//! Formal: `formal/alloy/lora_topology_and_bridge.als` (`DeviceIdDistinctFromOwnerId`,
//!         `SpoofedOwnerOrUnboundDeviceNeverControls`, `MultiOwnerThresholdEnforced`,
//!         `RevokedOwnerOrStaleEpochRejected`),
//!         `formal/quint/lora_reconcile.qnt` (`inv_owner_device_identity_integrity`, `execOwnerControl`),
//!         `kani_proofs.rs` (`proof_identity_user_device_separation_and_anti_spoofing`,
//!                           `proof_multi_owner_acl_monotonic_cmd_and_threshold`)

use crate::boards::BoardTarget;

pub const MAX_TRUST_ROOTS: usize = 4;
pub const MAX_DEFAULT_OWNERS: usize = 8;

/// Hardware Device Identity (Ed25519 public key). Strictly separate from `OwnerId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceId(pub [u8; 32]);

impl DeviceId {
    pub const ZERO: Self = Self([0u8; 32]);

    /// Compact 32-bit wire alias: `Trunc32(SHA256("DEV-UID-V1" || DeviceId))`.
    pub fn node_uid(&self, hasher: &impl CryptoHash) -> u32 {
        let mut msg = [0u8; 42];
        msg[0..10].copy_from_slice(b"DEV-UID-V1");
        msg[10..42].copy_from_slice(&self.0);
        let digest = hasher.sha256(&msg);
        u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
    }
}

/// Human User / Operator Identity (Ed25519 public key). Never equal to or conflated with `DeviceId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerId(pub [u8; 32]);

impl OwnerId {
    pub const ZERO: Self = Self([0u8; 32]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum OwnerRole {
    Viewer = 0,
    Operator = 1,
    Admin = 2,
}

impl OwnerRole {
    pub const fn can_execute_control(self, action: ControlAction) -> bool {
        match action {
            ControlAction::StatusPing => true,
            ControlAction::StageChannelPlan | ControlAction::EnterLowPower => {
                matches!(self, Self::Operator | Self::Admin)
            }
            ControlAction::RevokeOwner | ControlAction::RemoteWipe => matches!(self, Self::Admin),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityError {
    DeviceCannotSelfAuthorize,
    TargetDeviceMismatch,
    InvalidDeviceCert,
    ExpiredDeviceCert,
    UntrustedCertIssuer,
    OwnerNotAuthorized,
    OwnerRevoked,
    InsufficientOwnerRole,
    AclEpochMismatch,
    StaleOrReplayedCmdSeq,
    ExpiredCommandTtl,
    InvalidSignature,
    InsufficientThresholdApprovals,
    AclFull,
    InvalidThreshold,
    SpoofedSender,
}

/// Pluggable constant-time signature verifier trait (firmware plugs real Ed25519; tests/Kani plug deterministic verifier).
pub trait CryptoVerifier {
    fn verify_ed25519(&self, pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool;
}

/// Pluggable SHA-256 cryptographic hash trait (firmware/sim plug RustCrypto `sha2`; Kani plugs bounded mock).
pub trait CryptoHash {
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeterministicTestHash;

#[cfg(test)]
impl CryptoHash for DeterministicTestHash {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut s0: u64 = 0x517C_C1B7_2722_0A95;
        let mut s1: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut i = 0usize;
        while i < data.len() {
            s0 = s0.wrapping_mul(0x100_0000_01B3) ^ (data[i] as u64).wrapping_add(i as u64);
            s1 = s1
                .wrapping_mul(0xBF58_476D_1CE4_E5B9)
                .wrapping_add((data[i] as u64).rotate_left((i % 31) as u32));
            i += 1;
        }
        let mut k = 0usize;
        while k < 4 {
            s0 = s0.rotate_left(13).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            s1 = s1.rotate_right(11).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let mut mixed = s0 ^ s1;
            let mut b = 0usize;
            while b < 8 {
                out[k * 8 + b] = (mixed & 0xFF) as u8;
                mixed >>= 8;
                b += 1;
            }
            k += 1;
        }
        out
    }
}

#[cfg(test)]
impl CryptoVerifier for DeterministicTestHash {
    fn verify_ed25519(&self, pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        DeterministicTestVerifier.verify_ed25519(pubkey, message, signature)
    }
}

#[cfg(test)]
impl crate::crypto::AeadCipher for DeterministicTestHash {
    fn encrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> [u8; 16] {
        crate::crypto::tests::DeterministicTestAead
            .encrypt_in_place_detached(key, nonce12, aad, buffer)
    }

    fn decrypt_in_place_detached(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), crate::crypto::CryptoError> {
        crate::crypto::tests::DeterministicTestAead
            .decrypt_in_place_detached(key, nonce12, aad, buffer, tag)
    }

    fn decrypt_in_place_truncated_4b(
        &self,
        key: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag4: &[u8; 4],
    ) -> Result<(), crate::crypto::CryptoError> {
        crate::crypto::tests::DeterministicTestAead
            .decrypt_in_place_truncated_4b(key, nonce12, aad, buffer, tag4)
    }
}

/// Deterministic constant-time MAC/signature verifier for `#![no_std]` simulator & bounded Kani verification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeterministicTestVerifier;

impl DeterministicTestVerifier {
    /// Compute deterministic 64-byte test signature over `(pubkey, message)`.
    pub fn sign(pubkey: &[u8; 32], message: &[u8]) -> [u8; 64] {
        let mut s0: u64 = 0x517C_C1B7_2722_0A95;
        let mut s1: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut i = 0;
        while i < 32 {
            s0 = s0
                .wrapping_mul(0x100_0000_01B3)
                .wrapping_add(pubkey[i] as u64);
            s1 = s1.wrapping_mul(0xBF58_476D_1CE4_E5B9)
                ^ (pubkey[i] as u64).rotate_left((i % 31) as u32);
            i += 1;
        }
        let mut j = 0;
        while j < message.len() {
            s0 = s0.wrapping_mul(0x100_0000_01B3) ^ (message[j] as u64).wrapping_add(j as u64);
            s1 = s1
                .wrapping_mul(0x94D0_49BB_1331_11EB)
                .wrapping_add((message[j] as u64).rotate_left(7));
            j += 1;
        }
        let mut sig = [0u8; 64];
        let mut k = 0;
        while k < 4 {
            s0 = s0.rotate_left(13).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            s1 = s1.rotate_right(11).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let b0 = s0.to_le_bytes();
            let b1 = s1.to_le_bytes();
            sig[k * 16..k * 16 + 8].copy_from_slice(&b0);
            sig[k * 16 + 8..k * 16 + 16].copy_from_slice(&b1);
            k += 1;
        }
        sig
    }
}

impl CryptoVerifier for DeterministicTestVerifier {
    fn verify_ed25519(&self, pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        let expected = Self::sign(pubkey, message);
        ct_eq_64(&expected, signature)
    }
}

/// Hardware device certificate issued by manufacturer or fleet trust root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    pub device_id: DeviceId,
    pub issuer_id: [u8; 32],
    pub hw_class: BoardTarget,
    pub valid_from_s: u64,
    pub valid_until_s: u64,
    pub serial_hash: [u8; 8],
    pub cert_sig: [u8; 64],
}

impl DeviceCert {
    pub fn canonical_body(&self) -> [u8; 89] {
        let mut buf = [0u8; 89];
        buf[0..32].copy_from_slice(&self.device_id.0);
        buf[32..64].copy_from_slice(&self.issuer_id);
        buf[64] = self.hw_class as u8;
        buf[65..73].copy_from_slice(&self.valid_from_s.to_le_bytes());
        buf[73..81].copy_from_slice(&self.valid_until_s.to_le_bytes());
        buf[81..89].copy_from_slice(&self.serial_hash);
        buf
    }

    pub fn verify(
        &self,
        expected_device: &DeviceId,
        trust_roots: &[[u8; 32]],
        now_s: u64,
        verifier: &dyn CryptoVerifier,
    ) -> Result<(), IdentityError> {
        if self.device_id != *expected_device || self.device_id == DeviceId::ZERO {
            return Err(IdentityError::InvalidDeviceCert);
        }
        if now_s < self.valid_from_s || now_s > self.valid_until_s {
            return Err(IdentityError::ExpiredDeviceCert);
        }
        let mut trusted = false;
        let mut i = 0;
        while i < trust_roots.len() {
            if trust_roots[i] != [0u8; 32] && ct_eq_32(&trust_roots[i], &self.issuer_id) {
                trusted = true;
                break;
            }
            i += 1;
        }
        if !trusted {
            return Err(IdentityError::UntrustedCertIssuer);
        }
        let body = self.canonical_body();
        if !verifier.verify_ed25519(&self.issuer_id, &body, &self.cert_sig) {
            return Err(IdentityError::InvalidSignature);
        }
        Ok(())
    }
}

/// Binds one `OwnerId` to a `DeviceId` (one owner may bind arbitrarily many devices).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerDeviceBinding {
    pub owner_id: OwnerId,
    pub device_id: DeviceId,
    pub role: OwnerRole,
    pub valid_until_s: u64,
    pub binding_sig: [u8; 64],
}

impl OwnerDeviceBinding {
    pub fn canonical_body(&self) -> [u8; 73] {
        let mut buf = [0u8; 73];
        buf[0..32].copy_from_slice(&self.owner_id.0);
        buf[32..64].copy_from_slice(&self.device_id.0);
        buf[64] = self.role as u8;
        buf[65..73].copy_from_slice(&self.valid_until_s.to_le_bytes());
        buf
    }

    pub fn verify(&self, now_s: u64, verifier: &dyn CryptoVerifier) -> Result<(), IdentityError> {
        if self.owner_id.0 == self.device_id.0 {
            return Err(IdentityError::DeviceCannotSelfAuthorize);
        }
        if now_s > self.valid_until_s {
            return Err(IdentityError::ExpiredCommandTtl);
        }
        let body = self.canonical_body();
        if !verifier.verify_ed25519(&self.owner_id.0, &body, &self.binding_sig) {
            return Err(IdentityError::InvalidSignature);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerAclEntry {
    pub owner_id: OwnerId,
    pub role: OwnerRole,
    pub revoked: bool,
    pub last_cmd_seq: u64,
}

/// Bounded multi-owner shared-control ACL stored in Cold flash (`1`-of-`N` or `M`-of-`N`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceOwnerAcl<const MAX_OWNERS: usize> {
    pub owners: [Option<OwnerAclEntry>; MAX_OWNERS],
    pub required_threshold: u8,
    pub acl_epoch: u64,
}

impl<const MAX_OWNERS: usize> DeviceOwnerAcl<MAX_OWNERS> {
    pub const fn new(required_threshold: u8) -> Self {
        Self {
            owners: [None; MAX_OWNERS],
            required_threshold: if required_threshold == 0 {
                1
            } else {
                required_threshold
            },
            acl_epoch: 1,
        }
    }

    pub fn active_owner_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_OWNERS {
            if let Some(entry) = &self.owners[i] {
                if !entry.revoked {
                    count += 1;
                }
            }
            i += 1;
        }
        count
    }

    pub fn add_owner(
        &mut self,
        device_id: &DeviceId,
        owner_id: OwnerId,
        role: OwnerRole,
    ) -> Result<(), IdentityError> {
        if owner_id.0 == device_id.0 || owner_id == OwnerId::ZERO {
            return Err(IdentityError::DeviceCannotSelfAuthorize);
        }
        let mut i = 0;
        while i < MAX_OWNERS {
            if let Some(entry) = &mut self.owners[i] {
                if entry.owner_id == owner_id {
                    entry.role = role;
                    entry.revoked = false;
                    self.acl_epoch = self.acl_epoch.saturating_add(1);
                    return Ok(());
                }
            }
            i += 1;
        }
        let mut j = 0;
        while j < MAX_OWNERS {
            if self.owners[j].is_none() {
                self.owners[j] = Some(OwnerAclEntry {
                    owner_id,
                    role,
                    revoked: false,
                    last_cmd_seq: 0,
                });
                self.acl_epoch = self.acl_epoch.saturating_add(1);
                return Ok(());
            }
            j += 1;
        }
        Err(IdentityError::AclFull)
    }

    pub fn revoke_owner(&mut self, owner_id: OwnerId) -> Result<(), IdentityError> {
        let mut i = 0;
        while i < MAX_OWNERS {
            if let Some(entry) = &mut self.owners[i] {
                if entry.owner_id == owner_id {
                    entry.revoked = true;
                    self.acl_epoch = self.acl_epoch.saturating_add(1);
                    return Ok(());
                }
            }
            i += 1;
        }
        Err(IdentityError::OwnerNotAuthorized)
    }

    pub fn set_threshold(&mut self, threshold: u8) -> Result<(), IdentityError> {
        let active = self.active_owner_count();
        if threshold == 0 || (threshold as usize) > active {
            return Err(IdentityError::InvalidThreshold);
        }
        self.required_threshold = threshold;
        self.acl_epoch = self.acl_epoch.saturating_add(1);
        Ok(())
    }

    fn find_owner_mut(&mut self, owner_id: &OwnerId) -> Option<&mut OwnerAclEntry> {
        let mut i = 0;
        let mut found: Option<usize> = None;
        while i < MAX_OWNERS {
            if let Some(entry) = &self.owners[i] {
                if entry.owner_id == *owner_id {
                    found = Some(i);
                    break;
                }
            }
            i += 1;
        }
        match found {
            Some(idx) => self.owners[idx].as_mut(),
            None => None,
        }
    }

    fn find_owner(&self, owner_id: &OwnerId) -> Option<&OwnerAclEntry> {
        let mut i = 0;
        while i < MAX_OWNERS {
            if let Some(entry) = &self.owners[i] {
                if entry.owner_id == *owner_id {
                    return Some(entry);
                }
            }
            i += 1;
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ControlAction {
    StatusPing = 0,
    StageChannelPlan = 1,
    EnterLowPower = 2,
    RevokeOwner = 3,
    RemoteWipe = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerApproval {
    pub owner_id: OwnerId,
    pub sig: [u8; 64],
}

/// Authorized remote owner control command (`MsgType::OwnerControl = 0x0C`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerControlCmd {
    pub target_device: DeviceId,
    pub owner_id: OwnerId,
    pub acl_epoch: u64,
    pub cmd_seq: u64,
    pub scope_id: u32,
    pub issued_at_s: u64,
    pub ttl_s: u32,
    pub action: ControlAction,
    pub sig: [u8; 64],
}

impl OwnerControlCmd {
    pub fn canonical_body(&self) -> [u8; 97] {
        let mut buf = [0u8; 97];
        buf[0..32].copy_from_slice(&self.target_device.0);
        buf[32..64].copy_from_slice(&self.owner_id.0);
        buf[64..72].copy_from_slice(&self.acl_epoch.to_le_bytes());
        buf[72..80].copy_from_slice(&self.cmd_seq.to_le_bytes());
        buf[80..84].copy_from_slice(&self.scope_id.to_le_bytes());
        buf[84..92].copy_from_slice(&self.issued_at_s.to_le_bytes());
        buf[92..96].copy_from_slice(&self.ttl_s.to_le_bytes());
        buf[96] = self.action as u8;
        buf
    }
}

/// Device runtime identity + Cold ACL context required for command authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceIdentityState<const MAX_OWNERS: usize> {
    pub device_id: DeviceId,
    pub cert_valid: bool,
    pub owner_acl: DeviceOwnerAcl<MAX_OWNERS>,
}

/// Fail-closed authorization of a remote `OwnerControlCmd` (single-owner `1`-of-`N`).
pub fn authorize_owner_command<const MAX_OWNERS: usize>(
    cmd: &OwnerControlCmd,
    device_state: &mut DeviceIdentityState<MAX_OWNERS>,
    now_s: u64,
    verifier: &dyn CryptoVerifier,
) -> Result<(), IdentityError> {
    authorize_owner_command_with_approvals(cmd, &[], device_state, now_s, verifier)
}

/// Fail-closed authorization of a remote `OwnerControlCmd` with optional `M`-of-`N` co-approvals.
pub fn authorize_owner_command_with_approvals<const MAX_OWNERS: usize>(
    cmd: &OwnerControlCmd,
    co_approvals: &[OwnerApproval],
    device_state: &mut DeviceIdentityState<MAX_OWNERS>,
    now_s: u64,
    verifier: &dyn CryptoVerifier,
) -> Result<(), IdentityError> {
    if !device_state.cert_valid || device_state.device_id == DeviceId::ZERO {
        return Err(IdentityError::InvalidDeviceCert);
    }
    if cmd.target_device != device_state.device_id {
        return Err(IdentityError::TargetDeviceMismatch);
    }
    if cmd.owner_id.0 == device_state.device_id.0 || cmd.owner_id == OwnerId::ZERO {
        return Err(IdentityError::DeviceCannotSelfAuthorize);
    }
    if cmd.acl_epoch != device_state.owner_acl.acl_epoch {
        return Err(IdentityError::AclEpochMismatch);
    }
    let expiry = cmd.issued_at_s.saturating_add(cmd.ttl_s as u64);
    if now_s < cmd.issued_at_s || now_s > expiry {
        return Err(IdentityError::ExpiredCommandTtl);
    }

    let primary = device_state
        .owner_acl
        .find_owner(&cmd.owner_id)
        .ok_or(IdentityError::OwnerNotAuthorized)?;
    if primary.revoked {
        return Err(IdentityError::OwnerRevoked);
    }
    if !primary.role.can_execute_control(cmd.action) {
        return Err(IdentityError::InsufficientOwnerRole);
    }
    if cmd.cmd_seq <= primary.last_cmd_seq || cmd.cmd_seq == 0 {
        return Err(IdentityError::StaleOrReplayedCmdSeq);
    }

    let body = cmd.canonical_body();
    if !verifier.verify_ed25519(&cmd.owner_id.0, &body, &cmd.sig) {
        return Err(IdentityError::InvalidSignature);
    }

    // Count distinct valid approvals including primary owner
    let threshold = device_state.owner_acl.required_threshold.max(1);
    let mut approved_count: u8 = 1;
    let mut seen_owners: [Option<OwnerId>; 8] = [None; 8];
    seen_owners[0] = Some(cmd.owner_id);

    let mut idx = 0;
    while idx < co_approvals.len() && (approved_count as usize) < seen_owners.len() {
        let appr = &co_approvals[idx];
        if appr.owner_id.0 != device_state.device_id.0 {
            let mut duplicate = false;
            let mut s = 0;
            while s < seen_owners.len() {
                if seen_owners[s] == Some(appr.owner_id) {
                    duplicate = true;
                    break;
                }
                s += 1;
            }
            if !duplicate {
                if let Some(entry) = device_state.owner_acl.find_owner(&appr.owner_id) {
                    if !entry.revoked
                        && entry.role.can_execute_control(cmd.action)
                        && verifier.verify_ed25519(&appr.owner_id.0, &body, &appr.sig)
                    {
                        seen_owners[approved_count as usize] = Some(appr.owner_id);
                        approved_count = approved_count.saturating_add(1);
                    }
                }
            }
        }
        idx += 1;
    }

    if approved_count < threshold {
        return Err(IdentityError::InsufficientThresholdApprovals);
    }

    if let Some(entry) = device_state.owner_acl.find_owner_mut(&cmd.owner_id) {
        entry.last_cmd_seq = cmd.cmd_seq;
    }
    Ok(())
}

/// Anti-spoofing check: header `src_node` MUST match verified `DeviceId::node_uid()` and AAD verification.
pub fn verify_sender_binding(
    hdr_src_node: u32,
    verified_device: &DeviceId,
    aad_tag_verified: bool,
    hasher: &impl CryptoHash,
) -> Result<(), IdentityError> {
    if !aad_tag_verified || *verified_device == DeviceId::ZERO {
        return Err(IdentityError::SpoofedSender);
    }
    if hdr_src_node != verified_device.node_uid(hasher) {
        return Err(IdentityError::SpoofedSender);
    }
    Ok(())
}

#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[inline]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < 16 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[inline]
pub fn ct_eq_64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < 64 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_device_and_multi_owner_threshold_auth() {
        let dev1 = DeviceId([0x11; 32]);
        let dev2 = DeviceId([0x22; 32]);
        let owner_a = OwnerId([0xA1; 32]);
        let owner_b = OwnerId([0xB2; 32]);
        let verifier = DeterministicTestVerifier;

        // 1 owner bound to 2 devices
        let mut b1 = OwnerDeviceBinding {
            owner_id: owner_a,
            device_id: dev1,
            role: OwnerRole::Admin,
            valid_until_s: 5000,
            binding_sig: [0; 64],
        };
        b1.binding_sig = DeterministicTestVerifier::sign(&owner_a.0, &b1.canonical_body());
        let mut b2 = OwnerDeviceBinding {
            owner_id: owner_a,
            device_id: dev2,
            role: OwnerRole::Admin,
            valid_until_s: 5000,
            binding_sig: [0; 64],
        };
        b2.binding_sig = DeterministicTestVerifier::sign(&owner_a.0, &b2.canonical_body());
        assert!(b1.verify(100, &verifier).is_ok());
        assert!(b2.verify(100, &verifier).is_ok());

        // 2-of-2 shared control on dev2
        let mut acl = DeviceOwnerAcl::<4>::new(1);
        acl.add_owner(&dev2, owner_a, OwnerRole::Admin).unwrap();
        acl.add_owner(&dev2, owner_b, OwnerRole::Admin).unwrap();
        acl.set_threshold(2).unwrap();
        let mut dev_state = DeviceIdentityState {
            device_id: dev2,
            cert_valid: true,
            owner_acl: acl,
        };

        let mut cmd = OwnerControlCmd {
            target_device: dev2,
            owner_id: owner_a,
            acl_epoch: dev_state.owner_acl.acl_epoch,
            cmd_seq: 1,
            scope_id: 7,
            issued_at_s: 100,
            ttl_s: 60,
            action: ControlAction::StageChannelPlan,
            sig: [0; 64],
        };
        cmd.sig = DeterministicTestVerifier::sign(&owner_a.0, &cmd.canonical_body());

        // Fails with only 1-of-2
        assert_eq!(
            authorize_owner_command(&cmd, &mut dev_state, 120, &verifier),
            Err(IdentityError::InsufficientThresholdApprovals)
        );

        // Succeeds with 2-of-2 co-approval
        let appr_b = OwnerApproval {
            owner_id: owner_b,
            sig: DeterministicTestVerifier::sign(&owner_b.0, &cmd.canonical_body()),
        };
        assert!(authorize_owner_command_with_approvals(
            &cmd,
            &[appr_b],
            &mut dev_state,
            120,
            &verifier
        )
        .is_ok());

        // Replay rejected
        assert_eq!(
            authorize_owner_command_with_approvals(&cmd, &[appr_b], &mut dev_state, 120, &verifier),
            Err(IdentityError::StaleOrReplayedCmdSeq)
        );
    }
}
