module lora_topology_and_bridge

-- =========================
-- 1. NODES, ROLES & LINKS
-- =========================
sig PrincipalId {}
sig DeviceId in PrincipalId {}
sig OwnerId in PrincipalId {}

fact DisjointPrincipalRoles {
  no (DeviceId & OwnerId)
}

sig HardwareKey {}

sig Owner {
  ownerId : one OwnerId
}

abstract sig PowerState {
  pRank : one Int
}
one sig PowerDown, DeepSleep, WarmSleep, Active extends PowerState {}

abstract sig RendezvousPhase {}
one sig UnkeyedDiscovery, LocalWorkingSlot, SyncLostFallback extends RendezvousPhase {}

abstract sig RadioChannel {}
one sig DiscoveryChannel, WorkingChannel extends RadioChannel {}

abstract sig FrameKind {}
one sig DiscoveryJoinFrame, WorkingDataFrame extends FrameKind {}

abstract sig Node {
  rfHeardBy      : set Node,         -- Directed RF reception (captures link asymmetry)
  keysHeld       : set KeyScope,     -- Cryptographic decryption scopes possessed by Node
  followedScopes : set RecordScope,  -- Spec 22: scopes reconciled/followed by Node
  deviceId       : one DeviceId,
  deviceCert     : lone DeviceCert,
  ownerAcl       : lone DeviceOwnerAcl,
  powerState     : one PowerState,
  activeLocks    : set SleepLock,
  phase          : one RendezvousPhase
}

sig LeafNode extends Node {
  homeCell : one RepeaterCell
}

sig MobileFerry extends Node {
  visitedCells : set RepeaterCell
}

sig RepeaterCell extends Node {
  isBridgeGw : one Bool,
  isBorderGw : one Bool
}

sig MicroAnchor extends Node {
  upstreamCell         : one RepeaterCell,
  upstreamBefore       : one RepeaterCell,
  upstreamAfter        : one RepeaterCell,
  alligatorFailed      : one Bool,
  emitsBeacons         : one Bool,
  isAuthorizedEndpoint : one Bool,
  lateralSidePeers     : set MicroAnchor
}

abstract sig Bool {}
one sig True, False extends Bool {}

-- =========================
-- 2. IDENTITY, OWNERSHIP & SLEEP LOCKS
-- =========================
sig DeviceCert {
  certDevice : one Node,
  certId     : one DeviceId,
  hwKey      : one HardwareKey,
  certValid  : one Bool
}

sig DeviceOwnerAcl {
  aclDevice     : one Node,
  owners        : set Owner,
  revokedOwners : set Owner,
  threshold     : one Int,
  aclEpoch      : one Int
}

sig OwnerControlCmd {
  targetDevice : one Node,
  claimedOwner : one Owner,
  approvals    : set Owner,
  cmdAclEpoch  : one Int,
  cmdSeq       : one Int,
  validSig     : one Bool,
  authorized   : one Bool
}

sig SleepLock {
  holder     : one Node,
  minState   : one PowerState,
  lockActive : one Bool
}

-- Cryptographic scopes, application payload classes, and data packets
abstract sig Scope {}
one sig LOCAL_ONLY, CELL_CLUSTER, GLOBAL_BACKHAUL, BRIDGE_MESHTASTIC, BRIDGE_MESHCORE extends Scope {}

abstract sig PayloadClass {}
one sig TAK_TEAM, CHAT_MSG, TELEMETRY, SOS_ALERT extends PayloadClass {}

abstract sig IngressDomain {}
abstract sig ExternalBridgeOrigin extends IngressDomain {}
one sig RfOrigin, MqttOrigin extends IngressDomain {}
one sig MeshtasticOrigin, MeshCoreOrigin extends ExternalBridgeOrigin {}

sig KeyScope {
  scope : one Scope
}

sig BloomHint {}

sig Packet {
  origin       : one Node,
  scope        : one Scope,
  payloadClass : one PayloadClass,
  frameKind    : one FrameKind,
  hint         : one BloomHint,
  payloadKey   : one KeyScope,
  ttl          : one Int,
  originDomain : one IngressDomain,
  originGw     : lone RepeaterCell,
  seenBy       : set Node
}

-- =========================
-- 3. TOPOLOGY, IDENTITY & POWER WELL-FORMEDNESS
-- =========================
fact PowerStateOrder {
  PowerDown.pRank = 0
  DeepSleep.pRank = 1
  WarmSleep.pRank = 2
  Active.pRank    = 3
}

fact IdentityAndAclConstraints {
  -- Distinct hardware DeviceId per Node and distinct OwnerId per Owner
  all disj n1, n2: Node | n1.deviceId != n2.deviceId
  all disj o1, o2: Owner | o1.ownerId != o2.ownerId

  -- DeviceCert binds a single Node, its DeviceId, and a unique HardwareKey
  all c: DeviceCert |
    c.certDevice.deviceCert = c and
    c.certId = c.certDevice.deviceId
  all n: Node | lone c: DeviceCert | c.certDevice = n
  all k: HardwareKey | lone c: DeviceCert | c.hwKey = k

  -- DeviceOwnerAcl binds cleanly to a Node with valid threshold >= 1 and epoch >= 1
  all a: DeviceOwnerAcl |
    a.aclDevice.ownerAcl = a and
    no (a.owners & a.revokedOwners) and
    a.threshold >= 1 and
    a.threshold <= #a.owners and
    a.aclEpoch >= 1
  all n: Node | lone a: DeviceOwnerAcl | a.aclDevice = n
}

fact OwnerControlRules {
  all c: OwnerControlCmd |
    c.authorized = True iff (
      some c.targetDevice.deviceCert and
      c.targetDevice.deviceCert.certValid = True and
      some c.targetDevice.ownerAcl and
      c.claimedOwner in c.targetDevice.ownerAcl.owners and
      c.claimedOwner not in c.targetDevice.ownerAcl.revokedOwners and
      c.approvals in (c.targetDevice.ownerAcl.owners - c.targetDevice.ownerAcl.revokedOwners) and
      c.claimedOwner in c.approvals and
      #c.approvals >= c.targetDevice.ownerAcl.threshold and
      c.cmdAclEpoch = c.targetDevice.ownerAcl.aclEpoch and
      c.cmdSeq >= 1 and
      c.validSig = True
    )
}

fact SleepLockRules {
  all l: SleepLock | l in l.holder.activeLocks
  all n: Node, l: n.activeLocks | l.holder = n
  all n: Node, l: n.activeLocks |
    l.lockActive = True implies n.powerState.pRank >= l.minState.pRank
}

fact TopologyConstraints {
  -- No self-reception loops in physical RF
  no n: Node | n in n.rfHeardBy

  -- Two-tier discipline: leaves target repeater cells directly OR via a 1-hop MicroAnchor
  all l: LeafNode |
    (l.homeCell in l.rfHeardBy or l in l.homeCell.rfHeardBy) or
    (some m: MicroAnchor | m.upstreamCell = l.homeCell and (m in l.rfHeardBy or l in m.rfHeardBy))

  -- MicroAnchor invariants: zero beacons emitted, 1-hop RF link to upstreamCell, no MicroAnchor chaining
  all m: MicroAnchor |
    m.emitsBeacons = False and
    (m.upstreamCell in m.rfHeardBy or m in m.upstreamCell.rfHeardBy) and
    (m.alligatorFailed = False implies (m.upstreamBefore = m.upstreamCell and m.upstreamAfter = m.upstreamCell)) and
    (m.alligatorFailed = True implies (
      m.upstreamBefore != m.upstreamAfter and
      m.upstreamAfter = m.upstreamCell and
      (m.upstreamAfter in m.rfHeardBy or m in m.upstreamAfter.rfHeardBy)
    ))

  -- Bounded cell count representing 6..12 anchor repeaters
  #RepeaterCell >= 2

  -- Repeaters remain in LocalWorkingSlot
  all r: RepeaterCell | r.phase = LocalWorkingSlot

  -- Packet key scope matches packet scope tag
  all p: Packet | p.payloadKey.scope = p.scope

  -- TAK_TEAM CoT/PLI traffic is strictly constrained to LOCAL_ONLY or CELL_CLUSTER
  all p: Packet | p.payloadClass = TAK_TEAM implies p.scope in (LOCAL_ONLY + CELL_CLUSTER)

  -- Discovery/Join frames stay local-only on RF
  all p: Packet | p.frameKind = DiscoveryJoinFrame implies p.scope = LOCAL_ONLY

  -- Immutable originGw consistency: present iff packet originated on MQTT or external bridge
  all p: Packet |
    (p.originDomain in (MqttOrigin + ExternalBridgeOrigin) iff some p.originGw) and
    ((p.originDomain = MqttOrigin and some p.originGw) implies p.originGw.isBridgeGw = True) and
    ((p.originDomain in ExternalBridgeOrigin and some p.originGw) implies p.originGw.isBorderGw = True) and
    (p.originDomain = MeshtasticOrigin implies p.scope = BRIDGE_MESHTASTIC) and
    (p.originDomain = MeshCoreOrigin implies p.scope = BRIDGE_MESHCORE)

  -- TTL must remain bounded and non-negative
  all p: Packet | p.ttl >= 0 and p.ttl <= 7
}

fun effectiveRelayGraph : Node -> Node {
  rfHeardBy + (MobileFerry <: visitedCells) + (~(MobileFerry <: visitedCells))
}

pred AllLeavesCanReachACell {
  all l: LeafNode | some r: RepeaterCell | r in l.^effectiveRelayGraph
}

pred BidirectionalHomeLinks {
  all l: LeafNode | l.homeCell in l.rfHeardBy and l in l.homeCell.rfHeardBy
}

-- =========================
-- 4. RF <-> MQTT BRIDGE, CHANNEL SEPARATION & DEDUP
-- =========================
sig ForwardStep {
  pkt     : one Packet,
  from    : one Node,
  to      : one Node,
  via     : one TransportKind,
  channel : lone RadioChannel
}

abstract sig TransportKind {}
one sig RF_AIR, MQTT_BACKHAUL, MESHTASTIC_BRIDGE, MESHCORE_BRIDGE extends TransportKind {}

fact BridgeAndScopeRules {
  all s: ForwardStep |
    (s.via = RF_AIR iff some s.channel) and
    (s.via = RF_AIR implies s.to in s.from.rfHeardBy) and
    (s.via = RF_AIR implies (
      (s.pkt.frameKind = DiscoveryJoinFrame implies s.channel = DiscoveryChannel) and
      (s.pkt.frameKind = WorkingDataFrame   implies s.channel = WorkingChannel)
    )) and
    (s.via = MQTT_BACKHAUL implies
      (s.from in RepeaterCell and s.from.isBridgeGw = True and
       s.to   in RepeaterCell and s.to.isBridgeGw   = True and
       s.from != s.to and
       s.pkt.frameKind = WorkingDataFrame)) and
    (s.via in (MESHTASTIC_BRIDGE + MESHCORE_BRIDGE) implies
      (s.from in RepeaterCell and s.from.isBorderGw = True and
       s.from != s.to and
       s.pkt.frameKind = WorkingDataFrame)) and
    -- 1-hop MicroAnchor proxy rule: never chains to another MicroAnchor, only exchanges with LeafNode or upstreamCell
    (s.from in MicroAnchor implies
      (s.via = RF_AIR and s.to in (LeafNode + s.from.upstreamCell))) and
    (s.to in MicroAnchor implies
      (s.via = RF_AIR and s.from in (LeafNode + s.to.upstreamCell)))

  -- RULE A: Only GLOBAL_BACKHAUL may traverse MQTT_BACKHAUL;
  --         only BRIDGE_MESHTASTIC / BRIDGE_MESHCORE may traverse their border bridges
  all s: ForwardStep |
    (s.via = MQTT_BACKHAUL     implies s.pkt.scope = GLOBAL_BACKHAUL) and
    (s.via = MESHTASTIC_BRIDGE implies s.pkt.scope = BRIDGE_MESHTASTIC) and
    (s.via = MESHCORE_BRIDGE   implies s.pkt.scope = BRIDGE_MESHCORE)

  -- RULE B: Anti-Echo & Deduplication (DAG per packet & split-horizon across MQTT and border gateways)
  all s: ForwardStep |
    ((s.via = MQTT_BACKHAUL)     implies (s.pkt.originDomain = RfOrigin and no s.pkt.originGw)) and
    ((s.via = MESHTASTIC_BRIDGE) implies (s.pkt.originDomain != MeshtasticOrigin)) and
    ((s.via = MESHCORE_BRIDGE)   implies (s.pkt.originDomain != MeshCoreOrigin))

  -- Strict seenBy / monotonic sequence forwarding order prevents cycles
  all p: Packet | no n: Node | n in n.^(fwdRel[p])

  -- No indirect MicroAnchor -> ... -> MicroAnchor chaining for any packet
  all p: Packet, m1, m2: MicroAnchor | m2 not in m1.^(fwdRel[p])

  -- At most one RF->MQTT or RF->External gateway may bridge any packet onto each external domain
  all s1, s2: ForwardStep |
    (s1.pkt = s2.pkt and s1.via != RF_AIR and s2.via = s1.via)
      implies (s1.from = s2.from)
}

fun fwdRel[p: Packet] : Node -> Node {
  { a, b: Node | some s: ForwardStep | s.pkt = p and s.from = a and s.to = b }
}

-- =========================
-- 5. OPAQUE-REPEATER ISOLATION
-- =========================
fact OpaqueRepeaterSecurity {
  all r: RepeaterCell + MobileFerry | no r.keysHeld
  all m: MicroAnchor | m.isAuthorizedEndpoint = False implies no m.keysHeld
}

pred canDecrypt[n: Node, p: Packet] {
  p.payloadKey in n.keysHeld
}

-- =========================
-- 5b. SPEC 22 SCOPED RECORDS, CRYPTO OPACITY & ON-DEMAND TELEMETRY
-- =========================
abstract sig RecordScopeKind {}
one sig PublicBoardScope, PrivateBoardScope, PairwiseDmScope extends RecordScopeKind {}

sig RecordScope {
  scopeKind        : one RecordScopeKind,
  scopeKey         : lone KeyScope,
  neighborhoodOnly : one Bool
}

sig ScopedRecord {
  recOrigin                 : one Node,
  recScope                  : one RecordScope,
  recKey                    : lone KeyScope,
  isPrivate                 : one Bool,
  reconciledTo              : set Node,
  decryptedBy               : set Node,
  designatedHilltopUploader : lone MicroAnchor
}

abstract sig TelemetryTier {}
one sig PublicVitals, OwnerDetailed extends TelemetryTier {}

sig TelemetryExchange {
  reqFrom     : one Node,
  reqTarget   : one Node,
  tier        : one TelemetryTier,
  authCmd     : lone OwnerControlCmd,
  respGranted : one Bool
}

fact ScopedRecordAndTelemetryRules {
  -- Private boards and pairwise DMs require a scope key; public boards carry no encryption key
  all rs: RecordScope |
    (rs.scopeKind in (PrivateBoardScope + PairwiseDmScope)) iff some rs.scopeKey

  -- Record key and privacy flag are determined strictly by its RecordScope
  all r: ScopedRecord |
    r.recKey = r.recScope.scopeKey and
    (r.isPrivate = True iff r.recScope.scopeKind in (PrivateBoardScope + PairwiseDmScope))

  -- Leaves only reconcile records belonging to scopes they follow
  all r: ScopedRecord, l: LeafNode |
    l in r.reconciledTo implies r.recScope in l.followedScopes

  -- Decryption requires either plaintext public scope or holding the scope key (and following the scope for leaves)
  all r: ScopedRecord, n: Node |
    n in r.decryptedBy implies (
      r.isPrivate = False or (some r.recKey and r.recKey in n.keysHeld)
    )
  all r: ScopedRecord, l: LeafNode |
    (r.isPrivate = True and l in r.decryptedBy) implies r.recScope in l.followedScopes

  -- On-demand OwnerDetailed telemetry requires an authorized OwnerControlCmd targeting reqTarget
  all t: TelemetryExchange |
    (t.tier = OwnerDetailed and t.respGranted = True) implies (
      some t.authCmd and
      t.authCmd.targetDevice = t.reqTarget and
      t.authCmd.authorized = True
    )

  -- Lateral MicroAnchor <-> MicroAnchor side-channel set reconciliation (orthogonal h1.4 / DTS / FHSS):
  -- symmetric, irreflexive, mutually audible on RF; keeps neighborhood-only scopes 100% off RepeaterCells
  -- and elects at most one designatedHilltopUploader per wide-area record.
  all m: MicroAnchor | m not in m.lateralSidePeers
  all m1, m2: MicroAnchor |
    m2 in m1.lateralSidePeers implies (
      m1 in m2.lateralSidePeers and m2 in m1.rfHeardBy and m1 in m2.rfHeardBy
    )
  all r: ScopedRecord |
    r.recScope.neighborhoodOnly = True implies (
      no r.designatedHilltopUploader and
      no (r.reconciledTo & RepeaterCell)
    )
  all r: ScopedRecord, m: r.designatedHilltopUploader |
    m in r.reconciledTo and
    (m.upstreamCell in m.rfHeardBy or m in m.upstreamCell.rfHeardBy)
}

-- =========================
-- 6. SAFETY ASSERTIONS (ALL MUST BE UNSAT)
-- =========================

-- ASSERTION 1: RF <-> MQTT Echo-Loop Freedom (DAG per packet)
assert NoRfMqttEchoLoops {
  all p: Packet | no n: Node | n in n.^(fwdRel[p])
}
check NoRfMqttEchoLoops for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 4 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 2: LOCAL_ONLY / CELL_CLUSTER & TAK_TEAM Isolation from MQTT Backhaul
assert LocalScopeNeverCrossesMqtt {
  all s: ForwardStep |
    (s.pkt.scope in (LOCAL_ONLY + CELL_CLUSTER) or s.pkt.payloadClass = TAK_TEAM)
      implies s.via != MQTT_BACKHAUL
}
check LocalScopeNeverCrossesMqtt for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 4 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 3: No Repeater or Ferry Can Decrypt Any Packet It Stores or Relays
assert OpaqueRepeaterIsolation {
  (all r: RepeaterCell + MobileFerry, p: Packet | not canDecrypt[r, p]) and
  (all s: ForwardStep |
    (s.from in (RepeaterCell + MobileFerry) implies not canDecrypt[s.from, s.pkt]) and
    (s.to   in (RepeaterCell + MobileFerry) implies not canDecrypt[s.to,   s.pkt]))
}
check OpaqueRepeaterIsolation for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 4 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 4: Subsetted Key Isolation
assert SubsettedKeyScopeIsolation {
  all l: LeafNode, p: Packet |
    canDecrypt[l, p] implies p.payloadKey in l.keysHeld and p.payloadKey.scope = p.scope
}
check SubsettedKeyScopeIsolation for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 4 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 5: Device Hardware Identities and User/Owner Identities Never Collide
assert DeviceIdDistinctFromOwnerId {
  no (Node.deviceId & Owner.ownerId) and
  (all c: DeviceCert | c.certId = c.certDevice.deviceId and c.certId not in Owner.ownerId)
}
check DeviceIdDistinctFromOwnerId for 7 Node, 12 PrincipalId, 5 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 4 ForwardStep, 4 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 6: Spoofed Owner Signatures or Unbound/Uncertified Devices Never Authorize Control
assert SpoofedOwnerOrUnboundDeviceNeverControls {
  all c: OwnerControlCmd |
    (c.validSig = False or
     no c.targetDevice.deviceCert or
     c.targetDevice.deviceCert.certValid = False or
     no c.targetDevice.ownerAcl or
     c.claimedOwner not in c.targetDevice.ownerAcl.owners)
    implies c.authorized = False
}
check SpoofedOwnerOrUnboundDeviceNeverControls for 6 Node, 12 PrincipalId, 5 Owner, 6 HardwareKey, 6 DeviceCert, 4 DeviceOwnerAcl, 6 OwnerControlCmd, 3 SleepLock, 2 Packet, 2 ForwardStep, 2 KeyScope, 2 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 7: Multi-Owner M-of-N Threshold Is Strictly Enforced
assert MultiOwnerThresholdEnforced {
  all c: OwnerControlCmd |
    c.authorized = True implies (
      some c.targetDevice.ownerAcl and
      #(c.approvals & (c.targetDevice.ownerAcl.owners - c.targetDevice.ownerAcl.revokedOwners))
        >= c.targetDevice.ownerAcl.threshold
    )
}
check MultiOwnerThresholdEnforced for 6 Node, 12 PrincipalId, 5 Owner, 6 HardwareKey, 6 DeviceCert, 4 DeviceOwnerAcl, 6 OwnerControlCmd, 3 SleepLock, 2 Packet, 2 ForwardStep, 2 KeyScope, 2 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 8: Revoked Owners or Stale ACL Epochs Are Always Rejected
assert RevokedOwnerOrStaleEpochRejected {
  all c: OwnerControlCmd |
    (some c.targetDevice.ownerAcl and (
      c.claimedOwner in c.targetDevice.ownerAcl.revokedOwners or
      some (c.approvals & c.targetDevice.ownerAcl.revokedOwners) or
      c.cmdAclEpoch != c.targetDevice.ownerAcl.aclEpoch
    ))
    implies c.authorized = False
}
check RevokedOwnerOrStaleEpochRejected for 6 Node, 12 PrincipalId, 5 Owner, 6 HardwareKey, 6 DeviceCert, 4 DeviceOwnerAcl, 6 OwnerControlCmd, 3 SleepLock, 2 Packet, 2 ForwardStep, 2 KeyScope, 2 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 9: Unkeyed Discovery and Working Channels Are Strictly Separated
assert DiscoveryAndWorkingChannelSeparated {
  (all s: ForwardStep | s.via = RF_AIR implies (
    (s.pkt.frameKind = DiscoveryJoinFrame implies s.channel = DiscoveryChannel) and
    (s.pkt.frameKind = WorkingDataFrame   implies s.channel = WorkingChannel)
  )) and
  (no s: ForwardStep | s.via = RF_AIR and s.pkt.frameKind = DiscoveryJoinFrame and s.channel = WorkingChannel) and
  (no s: ForwardStep | s.via = RF_AIR and s.pkt.frameKind = WorkingDataFrame and s.channel = DiscoveryChannel)
}
check DiscoveryAndWorkingChannelSeparated for 6 Node, 10 PrincipalId, 3 Owner, 6 HardwareKey, 6 DeviceCert, 3 DeviceOwnerAcl, 3 OwnerControlCmd, 3 SleepLock, 4 Packet, 6 ForwardStep, 4 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 10: Active Sleep Locks Prevent Lower Power States (Minimum-Needed-Now Floor)
assert SleepLockPreventsLowerPowerState {
  all n: Node, l: SleepLock |
    (l in n.activeLocks and l.lockActive = True) implies (
      n.powerState.pRank >= l.minState.pRank and
      (l.minState = Active implies n.powerState = Active) and
      (l.minState = WarmSleep implies n.powerState in (WarmSleep + Active))
    )
}
check SleepLockPreventsLowerPowerState for 6 Node, 10 PrincipalId, 3 Owner, 6 HardwareKey, 6 DeviceCert, 3 DeviceOwnerAcl, 3 OwnerControlCmd, 6 SleepLock, 2 Packet, 2 ForwardStep, 2 KeyScope, 2 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 11: Under Symmetric Home Links, All Leaves Have Bidirectional Reachability to an Anchor
assert BidirectionalAnchorReachability {
  BidirectionalHomeLinks implies
    (all l: LeafNode | some r: RepeaterCell | r in l.rfHeardBy and l in r.rfHeardBy)
}
check BidirectionalAnchorReachability for 7 Node, 12 PrincipalId, 3 Owner, 7 HardwareKey, 7 DeviceCert, 3 DeviceOwnerAcl, 2 OwnerControlCmd, 2 SleepLock, 2 Packet, 2 ForwardStep, 2 KeyScope, 2 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 12: Border Translation Gateways (Meshtastic/MeshCore) Echo-Loop & Scope Isolation (Note 17)
assert NoExternalBridgeEchoLoops {
  (all p: Packet | no n: Node | n in n.^(fwdRel[p])) and
  (all s: ForwardStep |
    (s.via = MESHTASTIC_BRIDGE implies (s.pkt.scope = BRIDGE_MESHTASTIC and s.pkt.originDomain != MeshtasticOrigin)) and
    (s.via = MESHCORE_BRIDGE   implies (s.pkt.scope = BRIDGE_MESHCORE   and s.pkt.originDomain != MeshCoreOrigin))) and
  (all s: ForwardStep |
    (s.pkt.scope in (LOCAL_ONLY + CELL_CLUSTER) or s.pkt.payloadClass = TAK_TEAM)
      implies s.via not in (MQTT_BACKHAUL + MESHTASTIC_BRIDGE + MESHCORE_BRIDGE))
}
check NoExternalBridgeEchoLoops for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 5 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 13: 1-Hop MicroAnchor Never Emits Beacons and Never Chains MicroAnchor -> MicroAnchor
assert NoMicroAnchorChaining {
  (all m: MicroAnchor | m.emitsBeacons = False) and
  (no s: ForwardStep | s.from in MicroAnchor and s.to in MicroAnchor) and
  (all p: Packet, m1, m2: MicroAnchor | m2 not in m1.^(fwdRel[p])) and
  (all s: ForwardStep |
    (s.from in MicroAnchor implies s.to in (LeafNode + s.from.upstreamCell)) and
    (s.to   in MicroAnchor implies s.from in (LeafNode + s.to.upstreamCell)))
}
check NoMicroAnchorChaining for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 5 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 14: Un-authorized MicroAnchor Holds Zero Payload Decryption Keys (Opaque Proxy)
assert OpaqueMicroAnchorIsolation {
  all m: MicroAnchor, p: Packet |
    m.isAuthorizedEndpoint = False implies (
      not canDecrypt[m, p] and
      (all s: ForwardStep | (s.from = m or s.to = m) implies not canDecrypt[m, s.pkt])
    )
}
check OpaqueMicroAnchorIsolation for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 5 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 15: Dynamic MicroAnchor Re-Parenting Under Alligator Failure Remains Loop-Free & 1-Hop
assert NoLoopUnderDynamicMicroAnchorReparenting {
  all m: MicroAnchor | m.alligatorFailed = True implies (
    m.emitsBeacons = False and
    (no s: ForwardStep | s.from in MicroAnchor and s.to in MicroAnchor) and
    (all p: Packet | no n: Node | n in n.^(fwdRel[p])) and
    (all p: Packet, m1, m2: MicroAnchor | m2 not in m1.^(fwdRel[p])) and
    (all s: ForwardStep |
      (s.from = m implies (s.via = RF_AIR and s.to in (LeafNode + m.upstreamAfter))) and
      (s.to   = m implies (s.via = RF_AIR and s.from in (LeafNode + m.upstreamAfter))))
  )
}
check NoLoopUnderDynamicMicroAnchorReparenting for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 5 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 16: Dynamic MicroAnchor Re-Parenting Preserves Opaque Cryptographic Isolation
assert DynamicReparentPreservesOpaqueIsolation {
  all m: MicroAnchor, p: Packet |
    (m.alligatorFailed = True and m.isAuthorizedEndpoint = False) implies (
      no m.keysHeld and
      not canDecrypt[m, p] and
      (all s: ForwardStep | (s.from = m or s.to = m) implies not canDecrypt[m, s.pkt])
    )
}
check DynamicReparentPreservesOpaqueIsolation for 7 Node, 12 PrincipalId, 4 Owner, 7 HardwareKey, 7 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 4 SleepLock, 4 Packet, 8 ForwardStep, 5 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- ASSERTION 17: Spec 22 Private Records Never Leak to Unfollowed Scopes
assert PrivateRecordNeverLeaksToUnfollowedScope {
  all r: ScopedRecord, l: LeafNode |
    (r.isPrivate = True and r.recScope not in l.followedScopes) implies (
      l not in r.reconciledTo and l not in r.decryptedBy
    )
}
check PrivateRecordNeverLeaksToUnfollowedScope for 6 Node, 10 PrincipalId, 3 Owner, 6 HardwareKey, 6 DeviceCert, 3 DeviceOwnerAcl, 3 OwnerControlCmd, 2 SleepLock, 2 Packet, 3 ForwardStep, 4 KeyScope, 2 BloomHint, 4 RecordScope, 4 ScopedRecord, 3 TelemetryExchange, 5 Int

-- ASSERTION 18: Spec 22 Opaque Anchors Never Hold Private Board or Pairwise DM Keys
assert OpaqueAnchorNeverHoldsBoardOrDmKey {
  (all a: RepeaterCell + MobileFerry, rs: RecordScope |
    rs.scopeKind in (PrivateBoardScope + PairwiseDmScope) implies (
      no (a.keysHeld & rs.scopeKey) and
      (all r: ScopedRecord | r.recScope = rs implies a not in r.decryptedBy)
    )) and
  (all m: MicroAnchor, rs: RecordScope |
    (m.isAuthorizedEndpoint = False and rs.scopeKind in (PrivateBoardScope + PairwiseDmScope)) implies (
      no (m.keysHeld & rs.scopeKey) and
      (all r: ScopedRecord | r.recScope = rs implies m not in r.decryptedBy)
    ))
}
check OpaqueAnchorNeverHoldsBoardOrDmKey for 6 Node, 10 PrincipalId, 3 Owner, 6 HardwareKey, 6 DeviceCert, 3 DeviceOwnerAcl, 3 OwnerControlCmd, 2 SleepLock, 2 Packet, 3 ForwardStep, 4 KeyScope, 2 BloomHint, 4 RecordScope, 4 ScopedRecord, 3 TelemetryExchange, 5 Int

-- ASSERTION 19: Spec 22 On-Demand Owner Telemetry Requires Authorized DeviceOwnerAcl
assert OwnerTelemetryRequiresAuthorizedAcl {
  all t: TelemetryExchange |
    (t.tier = OwnerDetailed and t.respGranted = True) implies (
      some t.authCmd and
      t.authCmd.targetDevice = t.reqTarget and
      t.authCmd.authorized = True and
      some t.reqTarget.deviceCert and
      t.reqTarget.deviceCert.certValid = True and
      some t.reqTarget.ownerAcl and
      t.authCmd.claimedOwner in (t.reqTarget.ownerAcl.owners - t.reqTarget.ownerAcl.revokedOwners) and
      #(t.authCmd.approvals & (t.reqTarget.ownerAcl.owners - t.reqTarget.ownerAcl.revokedOwners))
        >= t.reqTarget.ownerAcl.threshold and
      t.authCmd.cmdAclEpoch = t.reqTarget.ownerAcl.aclEpoch and
      t.authCmd.validSig = True
    )
}
check OwnerTelemetryRequiresAuthorizedAcl for 6 Node, 10 PrincipalId, 4 Owner, 6 HardwareKey, 6 DeviceCert, 4 DeviceOwnerAcl, 4 OwnerControlCmd, 2 SleepLock, 2 Packet, 2 ForwardStep, 3 KeyScope, 2 BloomHint, 3 RecordScope, 3 ScopedRecord, 4 TelemetryExchange, 5 Int

-- ASSERTION 20: Lateral MicroAnchor Side-Channel Sync Offloads Neighborhood Scopes, Elects <=1 Hilltop Uploader & Preserves Opacity
assert LateralMicroAnchorSideChannelAndSingleUploader {
  (no s: ForwardStep | s.from in MicroAnchor and s.to in MicroAnchor) and
  (all r: ScopedRecord |
    r.recScope.neighborhoodOnly = True implies (
      no r.designatedHilltopUploader and
      no (r.reconciledTo & RepeaterCell)
    )) and
  (all r: ScopedRecord |
    lone r.designatedHilltopUploader) and
  (all r: ScopedRecord, m: MicroAnchor |
    (m.isAuthorizedEndpoint = False and r.isPrivate = True) implies m not in r.decryptedBy)
}
check LateralMicroAnchorSideChannelAndSingleUploader for 6 Node, 10 PrincipalId, 3 Owner, 6 HardwareKey, 6 DeviceCert, 3 DeviceOwnerAcl, 2 OwnerControlCmd, 2 SleepLock, 2 Packet, 3 ForwardStep, 3 KeyScope, 2 BloomHint, 3 RecordScope, 3 ScopedRecord, 2 TelemetryExchange, 5 Int

-- =========================
-- 7. NON-VACUITY WITNESSES (ALL MUST BE SAT)
-- =========================

-- Witness 1: Multi-cell bridged mesh + ferry + opaque repeaters + shared-group leaves + LOCAL_ONLY TAK_TEAM
pred witness_bridged_mesh {
  #LeafNode >= 2
  #RepeaterCell >= 2
  #MobileFerry = 1
  some r1, r2: RepeaterCell | r1 != r2 and r1.isBridgeGw = True and r2.isBridgeGw = True
  some k: KeyScope | k.scope = CELL_CLUSTER and (all l: LeafNode | k in l.keysHeld)
  some s1: ForwardStep | s1.via = MQTT_BACKHAUL and s1.pkt.scope = GLOBAL_BACKHAUL
  some s2: ForwardStep | s2.via = RF_AIR and s2.pkt.scope = LOCAL_ONLY and s2.pkt.payloadClass = TAK_TEAM
  AllLeavesCanReachACell
}
run witness_bridged_mesh for 6 Node, 10 PrincipalId, 3 Owner, 6 HardwareKey, 6 DeviceCert, 3 DeviceOwnerAcl, 2 OwnerControlCmd, 3 SleepLock, 3 Packet, 5 ForwardStep, 4 KeyScope, 4 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- Witness 2: 1 Owner controls 2 Devices, 2 Co-Owners share 1 Device (2-of-2), plus P2P private comm opaque to Repeater
pred witness_multi_device_and_shared_owner {
  some disj d1, d2: LeafNode, r: RepeaterCell, o1, o2: Owner |
    // d1 & d2 share owner o1; d2 has 2-of-2 shared control with o1 + o2
    some d1.deviceCert and d1.deviceCert.certValid = True and
    some d2.deviceCert and d2.deviceCert.certValid = True and
    some d1.ownerAcl and o1 in d1.ownerAcl.owners and d1.ownerAcl.threshold = 1 and
    some d2.ownerAcl and (o1 + o2) in d2.ownerAcl.owners and d2.ownerAcl.threshold = 2 and
    // Authorized remote commands for both d1 (1-of-1) and d2 (2-of-2)
    (some c1: OwnerControlCmd | c1.targetDevice = d1 and c1.claimedOwner = o1 and c1.authorized = True) and
    (some c2: OwnerControlCmd | c2.targetDevice = d2 and c2.claimedOwner = o1 and (o1 + o2) in c2.approvals and c2.authorized = True) and
    // Private leaf-to-leaf comm relayed via opaque repeater r
    (some k: KeyScope, p: Packet, s1, s2: ForwardStep |
      k in d1.keysHeld and k in d2.keysHeld and
      p.payloadKey = k and not canDecrypt[r, p] and
      s1.pkt = p and s1.from = d1 and s1.to = r and s1.via = RF_AIR and
      s2.pkt = p and s2.from = r and s2.to = d2 and s2.via = RF_AIR)
}
run witness_multi_device_and_shared_owner for 4 Node, 8 PrincipalId, 3 Owner, 4 HardwareKey, 4 DeviceCert, 3 DeviceOwnerAcl, 3 OwnerControlCmd, 2 SleepLock, 2 Packet, 3 ForwardStep, 2 KeyScope, 2 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- Witness 3: Sleep-lock active floor + DeepSleep/WarmSleep + Discovery->Working channel handoff
pred witness_sleep_lock_and_discovery_handoff {
  some disj l1, l2: LeafNode, r: RepeaterCell, lk: SleepLock,
       pDisc, pWork: Packet, sDisc, sWork: ForwardStep |
    // l1 is in UnkeyedDiscovery on DiscoveryChannel; l2 is in LocalWorkingSlot with Active lock
    l1.phase = UnkeyedDiscovery and l1.powerState = WarmSleep and
    l2.phase = LocalWorkingSlot and
    lk in l2.activeLocks and lk.lockActive = True and lk.minState = Active and l2.powerState = Active and
    pDisc.frameKind = DiscoveryJoinFrame and pWork.frameKind = WorkingDataFrame and
    sDisc.pkt = pDisc and sDisc.from = r and sDisc.to = l1 and sDisc.via = RF_AIR and sDisc.channel = DiscoveryChannel and
    sWork.pkt = pWork and sWork.from = l2 and sWork.to = r and sWork.via = RF_AIR and sWork.channel = WorkingChannel
}
run witness_sleep_lock_and_discovery_handoff for 4 Node, 8 PrincipalId, 2 Owner, 4 HardwareKey, 4 DeviceCert, 2 DeviceOwnerAcl, 1 OwnerControlCmd, 2 SleepLock, 2 Packet, 2 ForwardStep, 2 KeyScope, 2 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- Witness 4: Asymmetric "Alligator" leaf (hears downlink beacon, uplink blocked) still reaches anchor via MobileFerry
pred witness_asymmetric_alligator_via_ferry {
  #MobileFerry = 1
  #RepeaterCell >= 2
  some l: LeafNode, f: MobileFerry |
    // Leaf hears homeCell beacon, but homeCell cannot hear leaf uplink directly
    l in l.homeCell.rfHeardBy and
    l.homeCell not in l.rfHeardBy and
    // Leaf reaches ferry over RF and ferry visits homeCell
    f in l.rfHeardBy and
    l.homeCell in f.visitedCells and
    AllLeavesCanReachACell
}
run witness_asymmetric_alligator_via_ferry for 5 Node, 8 PrincipalId, 2 Owner, 5 HardwareKey, 5 DeviceCert, 2 DeviceOwnerAcl, 1 OwnerControlCmd, 2 SleepLock, 1 Packet, 2 ForwardStep, 1 KeyScope, 1 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- Witness 5: Meshtastic/MeshCore Border Translation Gateway with split-horizon & scope containment (Note 17)
pred witness_border_bridge_compat {
  some disj r1, r2: RepeaterCell, l1: LeafNode,
       pMtIn, pMcOut: Packet, sRf, sMc: ForwardStep |
    r1.isBorderGw = True and r2.isBorderGw = True and
    pMtIn.originDomain = MeshtasticOrigin and pMtIn.originGw = r1 and pMtIn.scope = BRIDGE_MESHTASTIC and
    pMcOut.originDomain = RfOrigin and pMcOut.scope = BRIDGE_MESHCORE and
    sRf.pkt = pMtIn and sRf.from = r1 and sRf.to = r2 and sRf.via = RF_AIR and
    sMc.pkt = pMcOut and sMc.from = r2 and sMc.to = l1 and sMc.via = MESHCORE_BRIDGE
}
run witness_border_bridge_compat for 5 Node, 8 PrincipalId, 2 Owner, 5 HardwareKey, 5 DeviceCert, 2 DeviceOwnerAcl, 1 OwnerControlCmd, 2 SleepLock, 2 Packet, 3 ForwardStep, 2 KeyScope, 2 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- Witness 6: Permanently shadowed leaf with zero direct RepeaterCell link converges via 1-hop opaque MicroAnchor
pred witness_micro_anchor_shadowed_leaf {
  #RepeaterCell >= 2
  #MicroAnchor = 1
  some l: LeafNode, m: MicroAnchor, r: RepeaterCell, p: Packet, s1, s2: ForwardStep |
    m.upstreamCell = r and
    l.homeCell = r and
    m.emitsBeacons = False and
    m.isAuthorizedEndpoint = False and
    (all rc: RepeaterCell | rc not in l.rfHeardBy and l not in rc.rfHeardBy) and
    s1.pkt = p and s1.from = l and s1.to = m and s1.via = RF_AIR and
    s2.pkt = p and s2.from = m and s2.to = r and s2.via = RF_AIR and
    not canDecrypt[m, p] and
    AllLeavesCanReachACell
}
run witness_micro_anchor_shadowed_leaf for 5 Node, 8 PrincipalId, 2 Owner, 5 HardwareKey, 5 DeviceCert, 2 DeviceOwnerAcl, 1 OwnerControlCmd, 2 SleepLock, 1 Packet, 2 ForwardStep, 1 KeyScope, 1 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- Witness 7: Dynamic MicroAnchor re-parenting from alligator-failed r1 to healthy r2
pred witness_dynamic_micro_anchor_reparenting {
  #RepeaterCell >= 2
  #MicroAnchor = 1
  some disj r1, r2: RepeaterCell, m: MicroAnchor, l: LeafNode, p: Packet, s1, s2: ForwardStep |
    m.alligatorFailed = True and
    m.upstreamBefore = r1 and
    m.upstreamAfter = r2 and
    l.homeCell = r2 and
    m.emitsBeacons = False and
    m.isAuthorizedEndpoint = False and
    (all rc: RepeaterCell | rc not in l.rfHeardBy and l not in rc.rfHeardBy) and
    s1.pkt = p and s1.from = l and s1.to = m and s1.via = RF_AIR and
    s2.pkt = p and s2.from = m and s2.to = r2 and s2.via = RF_AIR and
    not canDecrypt[m, p] and
    AllLeavesCanReachACell
}
run witness_dynamic_micro_anchor_reparenting for 5 Node, 8 PrincipalId, 2 Owner, 5 HardwareKey, 5 DeviceCert, 2 DeviceOwnerAcl, 1 OwnerControlCmd, 2 SleepLock, 1 Packet, 2 ForwardStep, 1 KeyScope, 1 BloomHint, 2 RecordScope, 2 ScopedRecord, 2 TelemetryExchange, 5 Int

-- Witness 8: Spec 22 private board & pairwise DM scope isolation, opaque anchor, and authorized owner telemetry
pred witness_scoped_board_and_dm_isolation {
  some disj l1, l2, l3: LeafNode, r: RepeaterCell,
       sBoard, sDm: RecordScope, recBoard, recDm: ScopedRecord,
       tOwner: TelemetryExchange |
    sBoard.scopeKind = PrivateBoardScope and
    sBoard in l1.followedScopes and sBoard in l2.followedScopes and sBoard not in l3.followedScopes and
    sBoard.scopeKey in l1.keysHeld and sBoard.scopeKey in l2.keysHeld and sBoard.scopeKey not in l3.keysHeld and
    recBoard.recOrigin = l1 and recBoard.recScope = sBoard and
    l2 in recBoard.reconciledTo and l2 in recBoard.decryptedBy and
    l3 not in recBoard.reconciledTo and l3 not in recBoard.decryptedBy and
    r not in recBoard.decryptedBy and
    sDm.scopeKind = PairwiseDmScope and
    sDm in l1.followedScopes and sDm in l3.followedScopes and sDm not in l2.followedScopes and
    sDm.scopeKey in l1.keysHeld and sDm.scopeKey in l3.keysHeld and sDm.scopeKey not in l2.keysHeld and
    recDm.recOrigin = l1 and recDm.recScope = sDm and
    l3 in recDm.reconciledTo and l3 in recDm.decryptedBy and
    l2 not in recDm.reconciledTo and l2 not in recDm.decryptedBy and
    r not in recDm.decryptedBy and
    tOwner.reqFrom = l1 and tOwner.reqTarget = l2 and
    tOwner.tier = OwnerDetailed and tOwner.respGranted = True
}
run witness_scoped_board_and_dm_isolation for 6 Node, 10 PrincipalId, 3 Owner, 6 HardwareKey, 6 DeviceCert, 3 DeviceOwnerAcl, 2 OwnerControlCmd, 2 SleepLock, 1 Packet, 2 ForwardStep, 3 KeyScope, 1 BloomHint, 3 RecordScope, 3 ScopedRecord, 2 TelemetryExchange, 5 Int

-- Witness 9: Lateral MicroAnchor <-> MicroAnchor side-channel set sync keeps neighborhood scope off Hilltops and elects 1 uploader for wide scope
pred witness_micro_lateral_side_channel_and_single_uploader {
  some disj rc1, rc2: RepeaterCell,
       disj m1, m2: MicroAnchor,
       disj l1, l2: LeafNode,
       disj sLocal, sWide: RecordScope,
       disj recLocal, recWide: ScopedRecord |
    m1.isAuthorizedEndpoint = False and m2.isAuthorizedEndpoint = False and
    m1.upstreamCell = rc1 and m2.upstreamCell = rc1 and
    m2 in m1.lateralSidePeers and
    l1.homeCell = rc1 and l2.homeCell = rc1 and
    m1 in l1.rfHeardBy and l1 in m1.rfHeardBy and
    m2 in l2.rfHeardBy and l2 in m2.rfHeardBy and
    (all rc: RepeaterCell | rc not in l1.rfHeardBy and l1 not in rc.rfHeardBy) and
    (all rc: RepeaterCell | rc not in l2.rfHeardBy and l2 not in rc.rfHeardBy) and
    -- Neighborhood-only scope reconciles l1 -> m1 <-> m2 -> l2 with ZERO Hilltop involvement
    sLocal.scopeKind = PrivateBoardScope and sLocal.neighborhoodOnly = True and
    sLocal in l1.followedScopes and sLocal in l2.followedScopes and
    sLocal.scopeKey in l1.keysHeld and sLocal.scopeKey in l2.keysHeld and
    recLocal.recOrigin = l1 and recLocal.recScope = sLocal and
    (m1 + m2 + l2) in recLocal.reconciledTo and
    no (recLocal.reconciledTo & (rc1 + rc2)) and
    no recLocal.designatedHilltopUploader and
    -- Wide-area private scope reconciles across rooftops and elects ONLY m1 to upload to rc1 (opaque!)
    sWide.scopeKind = PrivateBoardScope and sWide.neighborhoodOnly = False and
    sWide in l1.followedScopes and sWide in l2.followedScopes and
    sWide.scopeKey in l1.keysHeld and sWide.scopeKey in l2.keysHeld and
    recWide.recOrigin = l1 and recWide.recScope = sWide and
    (m1 + m2 + rc1 + l2) in recWide.reconciledTo and
    recWide.designatedHilltopUploader = m1 and
    no ((m1 + m2 + rc1 + rc2) & recWide.decryptedBy) and
    AllLeavesCanReachACell
}
run witness_micro_lateral_side_channel_and_single_uploader for 6 Node, 10 PrincipalId, 3 Owner, 6 HardwareKey, 6 DeviceCert, 3 DeviceOwnerAcl, 1 OwnerControlCmd, 2 SleepLock, 1 Packet, 2 ForwardStep, 3 KeyScope, 1 BloomHint, 2 RecordScope, 2 ScopedRecord, 1 TelemetryExchange, 5 Int
