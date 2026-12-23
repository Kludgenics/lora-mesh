// Spec 22 focused safety model for scoped data records, latest-wins supersede-by-key
// monotonicity, subscriber-driven retention under bounded eviction, and on-demand
// telemetry request/response correlation with owner ACL gating.
module scoped_records {
  type RecordAction =
    | ActInit
    | ActPutLatest
    | ActPutStale
    | ActToggleLease
    | ActAnchorInsert
    | ActAnchorEvict
    | ActReconcileLeaf1
    | ActReconcileLeaf2
    | ActTelemetryReq
    | ActTelemetryResp

  pure val KEYS: Set[int] = Set(1, 2)
  pure val SCOPES: Set[int] = Set(1, 2)
  pure val REC_IDS: Set[int] = Set(1, 2, 3, 4)
  pure val REQ_IDS: Set[int] = Set(1, 2, 3)
  pure val ANCHOR_CAP: int = 3
  pure val MAX_VERSION: int = 4

  // Scope 1 = public/shared scope (records 1, 2); Scope 2 = private scope (records 3, 4).
  pure def recScope(rid: int): int =
    if (rid <= 2) 1 else 2

  // Latest-wins supersede-by-key store state
  var slotVersion: int -> int
  var slotTombstoned: int -> bool
  var maxAcceptedVersion: int -> int
  var staleRejects: int
  var staleRejectsBefore: int
  var lastAccepted: bool

  // Bounded anchor store, subscriber interest leases & per-scope leaf views
  var anchorStore: Set[int]
  var scopeLeaseActive: int -> bool
  var evictions: int
  var unleasedCountBefore: int
  var lastEvictedLeased: bool
  var leaf1View: Set[int]
  var leaf2View: Set[int]

  // On-demand telemetry request/response correlation & owner ACL gating
  var pendingReqId: int
  var pendingReqIdBefore: int
  var pendingReqOwnerTier: bool
  var pendingReqAclValid: bool
  var lastRespReqId: int
  var lastRespOwnerTier: bool
  var lastRespAclVerified: bool
  var lastRespGranted: bool
  var ownerAclRejects: int

  var lastAction: RecordAction

  action init = all {
    slotVersion' = Map(1 -> 0, 2 -> 0),
    slotTombstoned' = Map(1 -> false, 2 -> false),
    maxAcceptedVersion' = Map(1 -> 0, 2 -> 0),
    staleRejects' = 0,
    staleRejectsBefore' = 0,
    lastAccepted' = true,
    anchorStore' = Set(),
    scopeLeaseActive' = Map(1 -> true, 2 -> false),
    evictions' = 0,
    unleasedCountBefore' = 0,
    lastEvictedLeased' = false,
    leaf1View' = Set(),
    leaf2View' = Set(),
    pendingReqId' = 0,
    pendingReqIdBefore' = 0,
    pendingReqOwnerTier' = false,
    pendingReqAclValid' = false,
    lastRespReqId' = 0,
    lastRespOwnerTier' = false,
    lastRespAclVerified' = false,
    lastRespGranted' = false,
    ownerAclRejects' = 0,
    lastAction' = ActInit,
  }

  // Strictly newer version supersedes prior slot (including tombstones).
  action stepPutLatest = {
    nondet k = oneOf(KEYS)
    nondet ver = oneOf(1.to(MAX_VERSION))
    nondet isTombstone = oneOf(Set(false, true))
    all {
      ver > slotVersion.get(k),
      slotVersion' = slotVersion.set(k, ver),
      slotTombstoned' = slotTombstoned.set(k, isTombstone),
      maxAcceptedVersion' = maxAcceptedVersion.set(k, ver),
      staleRejects' = staleRejects,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = true,
      anchorStore' = anchorStore,
      scopeLeaseActive' = scopeLeaseActive,
      evictions' = evictions,
      unleasedCountBefore' = unleasedCountBefore,
      lastEvictedLeased' = lastEvictedLeased,
      leaf1View' = leaf1View,
      leaf2View' = leaf2View,
      pendingReqId' = pendingReqId,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = pendingReqOwnerTier,
      pendingReqAclValid' = pendingReqAclValid,
      lastRespReqId' = lastRespReqId,
      lastRespOwnerTier' = lastRespOwnerTier,
      lastRespAclVerified' = lastRespAclVerified,
      lastRespGranted' = lastRespGranted,
      ownerAclRejects' = ownerAclRejects,
      lastAction' = ActPutLatest,
    }
  }

  // Stale or duplicate version is rejected without overwriting the slot.
  action stepPutStale = {
    nondet k = oneOf(KEYS)
    nondet ver = oneOf(1.to(MAX_VERSION))
    all {
      slotVersion.get(k) > 0,
      ver <= slotVersion.get(k),
      slotVersion' = slotVersion,
      slotTombstoned' = slotTombstoned,
      maxAcceptedVersion' = maxAcceptedVersion,
      staleRejects' = staleRejects + 1,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = false,
      anchorStore' = anchorStore,
      scopeLeaseActive' = scopeLeaseActive,
      evictions' = evictions,
      unleasedCountBefore' = unleasedCountBefore,
      lastEvictedLeased' = lastEvictedLeased,
      leaf1View' = leaf1View,
      leaf2View' = leaf2View,
      pendingReqId' = pendingReqId,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = pendingReqOwnerTier,
      pendingReqAclValid' = pendingReqAclValid,
      lastRespReqId' = lastRespReqId,
      lastRespOwnerTier' = lastRespOwnerTier,
      lastRespAclVerified' = lastRespAclVerified,
      lastRespGranted' = lastRespGranted,
      ownerAclRejects' = ownerAclRejects,
      lastAction' = ActPutStale,
    }
  }

  // Operator/subscriber toggles an interest lease for a scope.
  action stepToggleLease = {
    nondet s = oneOf(SCOPES)
    nondet active = oneOf(Set(false, true))
    all {
      scopeLeaseActive.get(s) != active,
      slotVersion' = slotVersion,
      slotTombstoned' = slotTombstoned,
      maxAcceptedVersion' = maxAcceptedVersion,
      staleRejects' = staleRejects,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = lastAccepted,
      anchorStore' = anchorStore,
      scopeLeaseActive' = scopeLeaseActive.set(s, active),
      evictions' = evictions,
      unleasedCountBefore' = unleasedCountBefore,
      lastEvictedLeased' = lastEvictedLeased,
      leaf1View' = leaf1View,
      leaf2View' = leaf2View,
      pendingReqId' = pendingReqId,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = pendingReqOwnerTier,
      pendingReqAclValid' = pendingReqAclValid,
      lastRespReqId' = lastRespReqId,
      lastRespOwnerTier' = lastRespOwnerTier,
      lastRespAclVerified' = lastRespAclVerified,
      lastRespGranted' = lastRespGranted,
      ownerAclRejects' = ownerAclRejects,
      lastAction' = ActToggleLease,
    }
  }

  // Anchor ingests a record while spare capacity remains.
  action stepAnchorInsert = {
    nondet rid = oneOf(REC_IDS)
    all {
      not(anchorStore.contains(rid)),
      anchorStore.size() < ANCHOR_CAP,
      slotVersion' = slotVersion,
      slotTombstoned' = slotTombstoned,
      maxAcceptedVersion' = maxAcceptedVersion,
      staleRejects' = staleRejects,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = lastAccepted,
      anchorStore' = anchorStore.union(Set(rid)),
      scopeLeaseActive' = scopeLeaseActive,
      evictions' = evictions,
      unleasedCountBefore' = unleasedCountBefore,
      lastEvictedLeased' = false,
      leaf1View' = leaf1View,
      leaf2View' = leaf2View,
      pendingReqId' = pendingReqId,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = pendingReqOwnerTier,
      pendingReqAclValid' = pendingReqAclValid,
      lastRespReqId' = lastRespReqId,
      lastRespOwnerTier' = lastRespOwnerTier,
      lastRespAclVerified' = lastRespAclVerified,
      lastRespGranted' = lastRespGranted,
      ownerAclRejects' = ownerAclRejects,
      lastAction' = ActAnchorInsert,
    }
  }

  // Anchor is full: subscriber-driven eviction must evict an unleased record first if any exists.
  action stepAnchorEvict = {
    val unleased = anchorStore.filter(r => not(scopeLeaseActive.get(recScope(r))))
    val candidates = if (unleased.size() > 0) unleased else anchorStore
    nondet rid = oneOf(REC_IDS)
    nondet victim = oneOf(candidates)
    all {
      not(anchorStore.contains(rid)),
      anchorStore.size() == ANCHOR_CAP,
      slotVersion' = slotVersion,
      slotTombstoned' = slotTombstoned,
      maxAcceptedVersion' = maxAcceptedVersion,
      staleRejects' = staleRejects,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = lastAccepted,
      anchorStore' = anchorStore.exclude(Set(victim)).union(Set(rid)),
      scopeLeaseActive' = scopeLeaseActive,
      evictions' = evictions + 1,
      unleasedCountBefore' = unleased.size(),
      lastEvictedLeased' = scopeLeaseActive.get(recScope(victim)),
      leaf1View' = leaf1View,
      leaf2View' = leaf2View,
      pendingReqId' = pendingReqId,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = pendingReqOwnerTier,
      pendingReqAclValid' = pendingReqAclValid,
      lastRespReqId' = lastRespReqId,
      lastRespOwnerTier' = lastRespOwnerTier,
      lastRespAclVerified' = lastRespAclVerified,
      lastRespGranted' = lastRespGranted,
      ownerAclRejects' = ownerAclRejects,
      lastAction' = ActAnchorEvict,
    }
  }

  // Leaf 1 follows ONLY scope 1 (public); it never reconciles private scope 2 records.
  action stepReconcileLeaf1 = {
    nondet rid = oneOf(anchorStore)
    all {
      recScope(rid) == 1,
      not(leaf1View.contains(rid)),
      slotVersion' = slotVersion,
      slotTombstoned' = slotTombstoned,
      maxAcceptedVersion' = maxAcceptedVersion,
      staleRejects' = staleRejects,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = lastAccepted,
      anchorStore' = anchorStore,
      scopeLeaseActive' = scopeLeaseActive,
      evictions' = evictions,
      unleasedCountBefore' = unleasedCountBefore,
      lastEvictedLeased' = lastEvictedLeased,
      leaf1View' = leaf1View.union(Set(rid)),
      leaf2View' = leaf2View,
      pendingReqId' = pendingReqId,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = pendingReqOwnerTier,
      pendingReqAclValid' = pendingReqAclValid,
      lastRespReqId' = lastRespReqId,
      lastRespOwnerTier' = lastRespOwnerTier,
      lastRespAclVerified' = lastRespAclVerified,
      lastRespGranted' = lastRespGranted,
      ownerAclRejects' = ownerAclRejects,
      lastAction' = ActReconcileLeaf1,
    }
  }

  // Leaf 2 follows scopes 1 and 2 (holds private scope 2 key).
  action stepReconcileLeaf2 = {
    nondet rid = oneOf(anchorStore)
    all {
      not(leaf2View.contains(rid)),
      slotVersion' = slotVersion,
      slotTombstoned' = slotTombstoned,
      maxAcceptedVersion' = maxAcceptedVersion,
      staleRejects' = staleRejects,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = lastAccepted,
      anchorStore' = anchorStore,
      scopeLeaseActive' = scopeLeaseActive,
      evictions' = evictions,
      unleasedCountBefore' = unleasedCountBefore,
      lastEvictedLeased' = lastEvictedLeased,
      leaf1View' = leaf1View,
      leaf2View' = leaf2View.union(Set(rid)),
      pendingReqId' = pendingReqId,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = pendingReqOwnerTier,
      pendingReqAclValid' = pendingReqAclValid,
      lastRespReqId' = lastRespReqId,
      lastRespOwnerTier' = lastRespOwnerTier,
      lastRespAclVerified' = lastRespAclVerified,
      lastRespGranted' = lastRespGranted,
      ownerAclRejects' = ownerAclRejects,
      lastAction' = ActReconcileLeaf2,
    }
  }

  // On-demand addressed telemetry request (public vitals or owner-detailed diagnostics).
  action stepTelemetryReq = {
    nondet reqId = oneOf(REQ_IDS)
    nondet ownerTier = oneOf(Set(false, true))
    nondet aclValid = oneOf(Set(false, true))
    all {
      pendingReqId == 0,
      slotVersion' = slotVersion,
      slotTombstoned' = slotTombstoned,
      maxAcceptedVersion' = maxAcceptedVersion,
      staleRejects' = staleRejects,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = lastAccepted,
      anchorStore' = anchorStore,
      scopeLeaseActive' = scopeLeaseActive,
      evictions' = evictions,
      unleasedCountBefore' = unleasedCountBefore,
      lastEvictedLeased' = lastEvictedLeased,
      leaf1View' = leaf1View,
      leaf2View' = leaf2View,
      pendingReqId' = reqId,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = ownerTier,
      pendingReqAclValid' = aclValid,
      lastRespReqId' = lastRespReqId,
      lastRespOwnerTier' = lastRespOwnerTier,
      lastRespAclVerified' = lastRespAclVerified,
      lastRespGranted' = lastRespGranted,
      ownerAclRejects' = ownerAclRejects,
      lastAction' = ActTelemetryReq,
    }
  }

  // Telemetry response correlated 1-to-1 to pendingReqId; owner-detailed tier strictly ACL-gated.
  action stepTelemetryResp = {
    val granted = if (pendingReqOwnerTier) pendingReqAclValid else true
    all {
      pendingReqId != 0,
      slotVersion' = slotVersion,
      slotTombstoned' = slotTombstoned,
      maxAcceptedVersion' = maxAcceptedVersion,
      staleRejects' = staleRejects,
      staleRejectsBefore' = staleRejects,
      lastAccepted' = lastAccepted,
      anchorStore' = anchorStore,
      scopeLeaseActive' = scopeLeaseActive,
      evictions' = evictions,
      unleasedCountBefore' = unleasedCountBefore,
      lastEvictedLeased' = lastEvictedLeased,
      leaf1View' = leaf1View,
      leaf2View' = leaf2View,
      pendingReqId' = 0,
      pendingReqIdBefore' = pendingReqId,
      pendingReqOwnerTier' = false,
      pendingReqAclValid' = false,
      lastRespReqId' = pendingReqId,
      lastRespOwnerTier' = pendingReqOwnerTier,
      lastRespAclVerified' = pendingReqAclValid,
      lastRespGranted' = granted,
      ownerAclRejects' = if (granted) ownerAclRejects else ownerAclRejects + 1,
      lastAction' = ActTelemetryResp,
    }
  }

  action step = any {
    stepPutLatest,
    stepPutStale,
    stepToggleLease,
    stepAnchorInsert,
    stepAnchorEvict,
    stepReconcileLeaf1,
    stepReconcileLeaf2,
    stepTelemetryReq,
    stepTelemetryResp,
  }

  // =========================
  // INVARIANTS (ALL INCLUDED IN inv_all)
  // =========================
  val inv_latest_wins_monotonic =
    KEYS.forall(k => slotVersion.get(k) == maxAcceptedVersion.get(k) and slotVersion.get(k) >= 0 and slotVersion.get(k) <= MAX_VERSION)

  val inv_stale_version_rejected =
    and(
      staleRejects >= 0,
      (lastAction == ActPutStale) implies (not(lastAccepted) and staleRejects == staleRejectsBefore + 1)
    )

  val inv_anchor_bounded_capacity =
    anchorStore.size() <= ANCHOR_CAP and evictions >= 0

  val inv_subscriber_retention_priority =
    (lastAction == ActAnchorEvict and unleasedCountBefore > 0) implies not(lastEvictedLeased)

  val inv_scoped_isolation =
    leaf1View.forall(r => recScope(r) == 1) and leaf2View.forall(r => recScope(r) == 1 or recScope(r) == 2)

  val inv_telemetry_acl_gated =
    and(
      ownerAclRejects >= 0,
      (lastAction == ActTelemetryResp and lastRespGranted and lastRespOwnerTier) implies lastRespAclVerified,
      (lastAction == ActTelemetryResp and lastRespOwnerTier and not(lastRespAclVerified)) implies not(lastRespGranted)
    )

  val inv_telemetry_req_resp_correlated =
    (lastAction == ActTelemetryResp) implies (lastRespReqId == pendingReqIdBefore and pendingReqIdBefore != 0 and pendingReqId == 0)

  val inv_latest_wins_tombstone_requires_live_version =
    KEYS.forall(k => slotTombstoned.get(k) implies (slotVersion.get(k) > 0 and slotVersion.get(k) == maxAcceptedVersion.get(k)))

  val inv_all = and(
    inv_latest_wins_monotonic,
    inv_stale_version_rejected,
    inv_anchor_bounded_capacity,
    inv_subscriber_retention_priority,
    inv_scoped_isolation,
    inv_telemetry_acl_gated,
    inv_telemetry_req_resp_correlated,
    inv_latest_wins_tombstone_requires_live_version
  )
}
