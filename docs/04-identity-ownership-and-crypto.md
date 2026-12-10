# 04 — Separated User/Owner Identity, Device Certificates, and Cryptography

> **Cross-protocol identity direction:** [20](./20-cross-protocol-identity-claims.md) specifies proposed owner associations, out-of-band exchange and verifiable device claiming across Meshanthrope, Meshtastic and MeshCore. These are not implemented by the existing Meshanthrope owner/device binding or ACL primitives.

> [!NOTE]
> **Navigation:** [Architecture MOC](./README.md) · Previous: [Bridge Scoping & Protocol Evolution](./03-bridge-scoping-and-evolution.md) · Next: [Joining, Warm/Cold Persistence, and TTLs](./05-joining-warm-cold-persistence-and-ttls.md) · Related: [SRAM Budgets](./07-sram-budgets-and-memory-safety.md)

---

## 1. What It Is

Meshanthrope strictly separates **hardware device identities** from **human user/owner identities** inside `crates/meshanthrope-core/src/identity.rs` and `crypto.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

### 1.1 Separated Principals & Multi-Owner Control (`identity.rs`)

- **Device Identity (`DeviceId` & `DeviceCert`):**
  - `DeviceId(pub [u8; 32])` (hardware `Ed25519` public key) with compact 32-bit wire alias `node_uid: u32 = Trunc32(SHA256("DEV-UID-V1" || DeviceId))`.
  - `DeviceCert`: `{ device_id: DeviceId, issuer_id: [u8; 32], hw_class: BoardTarget, valid_from_s: u64, valid_until_s: u64, serial_hash: [u8; 8], cert_sig: [u8; 64] }`. Verified via pluggable constant-time `CryptoVerifier` trait (deterministic test/sim backend + hardware `Ed25519` hook for firmware).
- **User/Owner Identity (`OwnerId`):**
  - `OwnerId(pub [u8; 32])` (user/operator `Ed25519` public key) — **never equal to or conflated with `DeviceId`**. A `DeviceId` cannot self-authorize owner-level commands unless explicitly registered in the device's owner ACL.
- **Multi-Device per Owner (`OwnerDeviceBinding`):**
  - `{ owner_id: OwnerId, device_id: DeviceId, role: OwnerRole (Admin | Operator | Viewer), valid_until_s: u64, binding_sig: [u8; 64] }` — a single `OwnerId` may bind arbitrarily many `DeviceId`s across a fleet.
- **Multi-Owner Shared Control (`DeviceOwnerAcl<const MAX_OWNERS: usize>`):**
  - Persisted in **Cold** storage (`owners: [Option<OwnerAclEntry>; MAX_OWNERS]`, `required_threshold: u8` supporting $1\text{-of-}N$ shared control or $M\text{-of-}N$ multi-sig control, and strictly monotonic `acl_epoch: u64`).
- **Authorized Remote Owner Control (`OwnerControlCmd`, `MsgType = 0x0C`):**
  - `{ target_device: DeviceId, owner_id: OwnerId, acl_epoch: u64, cmd_seq: u64, scope_id: u32, issued_at_s: u64, ttl_s: u32, action: ControlAction, sig: [u8; 64] }`.
  - `authorize_owner_command(cmd, device_state, now_s, verifier) -> Result<(), IdentityError>` **fails closed** on:
    1. `cmd.target_device != device_state.device_id`
    2. `owner_id` absent from `DeviceOwnerAcl`, revoked, or insufficient role
    3. `cmd.acl_epoch != device_state.owner_acl.acl_epoch`
    4. `cmd.cmd_seq <= last_cmd_seq_for_owner` (replay rejection)
    5. Expired TTL (`now_s > cmd.issued_at_s + cmd.ttl_s as u64`)
    6. Invalid signature (`CryptoVerifier::verify_ed25519`)
    7. Insufficient threshold approvals when `required_threshold > 1`
- **Anti-Spoofing & Private Node-to-Node Comms:**
  - Every authenticated frame binds `(src_node_uid, src_device_id, scope_id, epoch, wire_nonce)` into the `25 B` cleartext AAD (`ScopedAead`) or `Ed25519` signature (`DiscoveryAdvert`, `JoinReq`, `ConfigEpoch`).
  - Leaf endpoints reject any packet whose `src_node` does not match the verified key/AAD binding (`IdentityError::SpoofedSender`).
  - Private `DirectP2p` (`0x07`) sessions use end-to-end session keys bound to verified `DeviceId`/`OwnerId` identities, remaining **100% opaque to repeaters**.

### 1.2 Scoped AEAD, AAD, Reboot Nonce Guard & Crypto Agility (`crypto.rs`)

- **39 B Scoped AEAD Envelope (`198 B` encrypted payload inside `237 B` MTU; `35 B` / `202 B` for broadcast):**
  - **25 B Canonical Cleartext Authenticated Header (AAD):** `msg_type (1B) || proto_ver (1B) || src_node (4B) || dst_node (4B) || epoch (2B) || flags_suite (1B) || scope_id (4B) || wire_nonce (8B)` built via `build_scoped_aad(hdr, wire_nonce) -> [u8; 25]` (on wire, `FrameHeader` packs `(proto_ver:2b | is_bcast:1b | msg_type:5b)`, `epoch: u8`, and omits `dst_node == u32::MAX` when broadcast).
  - **16 B AEAD Tag:** Poly1305 (`0x01`) or AES-256-GCM (`0x02`), serialized via `seal_frame_header` / `open_frame_header` (eliminating zeroed `13..hlen` auth fields).
  - **96-bit Nonce & `RebootNonceGuard`:** `nonce_96 = src_node (4B) || wire_nonce (8B)`. `wire_nonce` packs `(reboot_epoch: u32, msg_counter: u32)` where `monotonic_reboot_epoch` persists in **Cold** flash and increments on every `DeepSleep`/`PowerDown` wake — guaranteeing zero nonce reuse across brownouts.
- **Cipher Suite Registry (`CipherSuite`) & Downgrade Rejection:**
  - `0x01` = `X25519ChaCha20Poly1305` (default software AEAD on `nRF52840`)
  - `0x02` = `X25519Aes256Gcm` (hardware-accelerated on `ESP32-S3`)
  - `0x03` = `LegacyPskAesCtrHmac` (deprecated bridge compatibility; **rejected** whenever `min_allowed_suite >= 0x01`)
  - `0x10` = `HybridX25519MlKem768` (post-quantum handshake only via `KemHandshakeChunker` `MsgType::KemHandshake = 0x0D`: `KEM_INIT` = `1,280 B` [`1,184 B` ML-KEM pk + `32 B` X25519 + `64 B` Ed25519] across `7–8` frames; `KEM_RESP` = `1,184 B` [`1,088 B` ct + `32 B` X25519 + `64 B` Ed25519] across `6–7` frames).
  - `authorize_crypto_envelope` & `validate_suite_negotiation` fail closed on unknown suite IDs, mismatched `scope_id`, or downgrade attempts.

### 1.3 Forward-Safe Post-Quantum Transition Plan (NIST Dec 3, 2026 / NISTIR 8547)

To keep Meshanthrope forward-safe under NIST's accelerated PQC deprecation timeline (**FIPS 203 ML-KEM**, **FIPS 204 ML-DSA**, **FIPS 205 SLH-DSA**), the wire architecture decouples per-packet LoRa framing from public-key algorithm sizes:

| Phase & Layer | Mechanism & Wire Impact | PQC Readiness & Target |
|---|---|---|
| **Phase A — Hash & AEAD (`Done`)** | Zero hand-rolled crypto in `meshanthrope-core`: `CryptoHash`, `CryptoVerifier`, and `AeadCipher` traits backed by audited `#![no_std]` RustCrypto (`sha2`, `chacha20poly1305`, `chacha20`, `poly1305`) in `meshanthrope-crypto::RustCryptoProvider`; `ChaCha20-Poly1305` payload encryption & `BeaconFrame.mac_trunc` verification. | **`128-bit` PQ-safe** (256-bit symmetric keys & digests remain Grover-safe; `0 B` header growth). |
| **Phase B — Key Exchange (`FIPS 203`)** | Wire `#![no_std]` `ML-KEM-768` into `KemHandshakeChunker` (`1,280 B` / `1,184 B`) and raise default `ColdState.min_allowed_suite` floor from `0x01` to **`0x10` (`HybridX25519MlKem768`)**. | **Defeats Harvest-Now-Decrypt-Later**; blocks downgrade to classical X25519. |
| **Phase C — Hash-Indirected Identity (`Immutable 32 B`)** | Keep `DeviceId` / `OwnerId` as `32 B` `SHA256("PK-ID-V2" \|\| sig_suite \|\| raw_pubkey)` commitments (`node_uid = Trunc32(...)`). | **Zero header breakage:** `237 B` AAD & `DeviceOwnerAcl` stay `32 B`/principal even when rotating to `1,312 B` `ML-DSA-44` keys. |
| **Phase D — Chunked PQ Signatures (`FIPS 204 / 205`)** | Version `CryptoVerifier` with `SigSuite`: `0x10` `MlDsa44` (`2,420 B` sig in ~13 LoRa chunks for `DeviceCert` / `OwnerControlCmd` / `ConfigEpoch`), `0x11` Hybrid, `0x20` `SlhDsa` (offline root CAs / IP/HaLow). | **Full classical-signature retirement:** data packets still pay only `16 B` Poly1305 tag on air. |

---

## 2. How It Fits Together

```mermaid
flowchart TB
    CA["Manufacturer / Fleet CA"] -->|"Signs DeviceCert"| DEV["DeviceId (Hardware Ed25519)<br/>node_uid = Trunc32(SHA256(...))"]
    OWN1["Owner A (OwnerId)"] -->|"OwnerDeviceBinding (Multi-Device)"| DEV
    OWN2["Owner B (OwnerId)"] -->|"Shared Co-Owner Entry"| ACL["ColdState: DeviceOwnerAcl<br/>(acl_epoch, threshold M-of-N)"]
    DEV --> ACL

    ACL -->|"authorize_owner_command()<br/>(epoch, cmd_seq, ttl, sig, M-of-N)"| CMD["Remote OwnerControlCmd (0x0C)"]
    DEV -->|"25 B AAD + RebootNonceGuard"| AEAD["39 B Scoped AEAD (0x01/0x02)<br/>or 0x10 Hybrid-MLKEM768"]
    AEAD -->|"Ciphertext + 25 B Cleartext AAD"| REP["Opaque Repeater<br/>(0 Payload Keys Held)"]
    REP -->|"Verifies PoW / DeviceCert Only"| LEAF["Target Leaf<br/>Verifies AAD + Sender Binding"]
```

---

## 3. Why It Is There & Why It Is Important

- **Fixes Conflated User/Device Identity:** Treating a radio's MAC/NodeNum as both hardware identity and user authority (as in legacy meshes) breaks when one operator owns 3 devices (handheld, truck radio, ridge relay), when 2 operators share a team repeater, or when a stolen node must be remotely wiped/revoked via `OwnerControlCmd`.
- **Closes the Zeroed-Header Hole:** Earlier `encode_frame` implementations zeroed bytes `13..hlen` instead of binding `wire_nonce` and computing/checking the 16 B tag over the 25 B AAD, leaving `scope_id`, `epoch`, and `src_node` unprotected against spoofing or tampering.
- **Maintains Opaque-Repeater Isolation:** Repeaters authenticate outer discovery/PoW envelopes and inspect only the `25 B` cleartext AAD without ever possessing `scope_key`.

---

## 4. System Impact

- **Wire Overhead:** Scoped AEAD trades `20 B` vs. the `19 B` baseline (`39 B` header $\rightarrow$ `198 B` payload; `35 B` / `202 B` broadcast), preserving `7` Negentropy `Mode 1` ranges (`176 B`) or `11` `Mode 2` IDs (`185 B`) inside a single `237 B` frame.
- **Airtime of PQC Handshake:** `13–14` frames for `Hybrid-X25519-MLKEM768` costs `2.43–2.62 s` at `SF7/250`, or just `84.9–91.4 ms` over an Extension 1 `FSK 300 kbps` lease — amortized over the entire epoch.
- **SRAM:** `DeviceOwnerAcl<8>` + `ColdState` metadata fits in `< 1 KB` of static RAM/NVS.

---

## 5. How the 3 Parts Connect

| Verification / Code Layer | Artifact | Exact Targets & Cross-References |
|---|---|---|
| **Part 1 — Human Spec** | `docs/04-identity-ownership-and-crypto.md` | `DeviceId`, `DeviceCert`, `OwnerId`, `OwnerDeviceBinding`, `DeviceOwnerAcl`, `OwnerControlCmd`, `39 B` AEAD, `RebootNonceGuard`, `0x10` ML-KEM |
| **Part 2a — Alloy 6.2.0** | `formal/alloy/lora_topology_and_bridge.als` | `check DeviceIdDistinctFromOwnerId`, `check SpoofedOwnerOrUnboundDeviceNeverControls`, `check MultiOwnerThresholdEnforced`, `check RevokedOwnerOrStaleEpochRejected`, `check OpaqueRepeaterIsolation`, `run witness_multi_device_and_shared_owner` |
| **Part 2b — Quint + ITF** | `formal/quint/lora_reconcile.qnt` | `ownerAclEpoch`, `lastOwnerCmdSeq`, `deviceVerified`, action `execOwnerControl`, invariant `inv_owner_device_identity_integrity` |
| **Part 2c — Kani (`#![no_std]`)** | `crates/meshanthrope-core/src/kani_proofs.rs` | `proof_crypto_scope_and_suite_boundaries`, `proof_identity_user_device_separation_and_anti_spoofing`, `proof_multi_owner_acl_monotonic_cmd_and_threshold` |
| **Part 3 — Rust Core, Crypto & Sim** | `crates/meshanthrope-core/src/{identity,crypto,codec,ulp,conformance}.rs`, `crates/meshanthrope-crypto/src/lib.rs` | `CryptoHash` / `CryptoVerifier` / `AeadCipher` traits (`meshanthrope-core`), `RustCryptoProvider` (`sha2`, `chacha20poly1305`, `chacha20`, `poly1305`, `ed25519-dalek`), `HybridKemInitiatorState` / `hybrid_kem_respond` (`ML-KEM-768` + `X25519` + `HKDF-SHA256`), `authorize_owner_command`, `build_scoped_aad`, `seal_frame_header` / `open_frame_header`, `ReplayWindow`, `RebootNonceGuard`, `BeaconFrame::compute_mac_trunc`, `validate_suite_negotiation`, `KemHandshakeChunker` |
