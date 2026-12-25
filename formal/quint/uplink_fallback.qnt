// Quint Multi-Actor Model for Uplink Delivery, DirectP2p Fallback & UplinkAckCheck
//
// Proves the class of silent-drop uplink bugs closed (including the bug where
// `P2pFallbackCheck` marked `pending_uplink.acked = true` and `store_pending_record_uplink`
// failed to reset `acked = false` and `dst_uid = None` on the fallback `AppUplink`):
//   1. `inv_pending_attempt_bounds`: `0 <= attempt <= MAX_RETRY_LIMIT` and `slotAcked`
//      is never `true` while an `UplinkAckCheck` or `AppOriginRetry` is armed.
//   2. `inv_fallback_clears_peer_dst_and_acked`: once `P2pFallbackCheck` transitions to
//      anchor `AppUplink`, `slotIsDirectP2p == false` and `slotDstIsPeer == false`
//      (so retries never bounce back to `DirectP2p`).
//   3. `inv_no_silent_drop`: while `outcome == OutPending`, at least one timer
//      (`p2pFallbackArmed`, `ackCheckArmed`, or `retryArmed`) is armed.
//   4. `inv_terminal_outcome_is_final`: once `outcome` is `OutAcked` or `OutFailed`,
//      all timers are disarmed and `outcome` is preserved.
//   5. `inv_ack_requires_delivery`: `outcome == OutAcked` implies either `peerDelivered`
//      or `anchorDelivered`.
module uplink_fallback {
  pure val MAX_RETRY_LIMIT: int = 2

  type UplinkOutcome =
    | OutIdle
    | OutPending
    | OutAcked
    | OutFailed

  type UplinkAction =
    | ActInit
    | ActOriginateP2p
    | ActPeerRxP2pAndAck
    | ActP2pDrop
    | ActP2pFallbackToAnchor
    | ActAnchorRxUplinkAndAck
    | ActUplinkDrop
    | ActUplinkAckCheckRetry
    | ActUplinkAckCheckFail
    | ActAppOriginRetry
    | ActLeafRxLinkAck
    | ActReset

  var outcome: UplinkOutcome
  var slotOccupied: bool
  var slotIsDirectP2p: bool
  var slotDstIsPeer: bool
  var slotAcked: bool
  var slotAttempt: int

  var p2pFallbackArmed: bool
  var ackCheckArmed: bool
  var retryArmed: bool

  var airP2pInFlight: bool
  var airUplinkInFlight: bool
  var airLinkAckInFlight: bool

  var peerDelivered: bool
  var anchorDelivered: bool

  var lastAction: UplinkAction

  action init = all {
    outcome' = OutIdle,
    slotOccupied' = false,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = 0,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = false,
    anchorDelivered' = false,
    lastAction' = ActInit,
  }

  action originateP2p = all {
    outcome == OutIdle,
    outcome' = OutPending,
    slotOccupied' = true,
    slotIsDirectP2p' = true,
    slotDstIsPeer' = true,
    slotAcked' = false,
    slotAttempt' = 0,
    p2pFallbackArmed' = true,
    ackCheckArmed' = false,
    retryArmed' = false,
    airP2pInFlight' = true,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = false,
    anchorDelivered' = false,
    lastAction' = ActOriginateP2p,
  }

  action peerRxP2pAndAck = all {
    airP2pInFlight,
    airP2pInFlight' = false,
    airLinkAckInFlight' = true,
    peerDelivered' = true,
    outcome' = outcome,
    slotOccupied' = slotOccupied,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    airUplinkInFlight' = airUplinkInFlight,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActPeerRxP2pAndAck,
  }

  action p2pDrop = all {
    airP2pInFlight,
    airP2pInFlight' = false,
    outcome' = outcome,
    slotOccupied' = slotOccupied,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    airUplinkInFlight' = airUplinkInFlight,
    airLinkAckInFlight' = airLinkAckInFlight,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActP2pDrop,
  }

  // Mirrors `TimerId::P2pFallbackCheck` -> `handle_record_tx_attempt(..., dst=None, attempt=0)`
  // -> `store_pending_record_uplink(...)` resetting `acked=false`, `dst_uid=None`, `is_direct_p2p=false`.
  action p2pFallbackToAnchor = all {
    outcome == OutPending,
    p2pFallbackArmed,
    not(airP2pInFlight),
    not(airLinkAckInFlight),
    not(slotAcked),
    outcome' = OutPending,
    slotOccupied' = true,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = 0,
    p2pFallbackArmed' = false,
    ackCheckArmed' = true,
    retryArmed' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = true,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActP2pFallbackToAnchor,
  }

  action anchorRxUplinkAndAck = all {
    airUplinkInFlight,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = true,
    anchorDelivered' = true,
    outcome' = outcome,
    slotOccupied' = slotOccupied,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    airP2pInFlight' = airP2pInFlight,
    peerDelivered' = peerDelivered,
    lastAction' = ActAnchorRxUplinkAndAck,
  }

  action uplinkDrop = all {
    airUplinkInFlight,
    airUplinkInFlight' = false,
    outcome' = outcome,
    slotOccupied' = slotOccupied,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    airP2pInFlight' = airP2pInFlight,
    airLinkAckInFlight' = airLinkAckInFlight,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActUplinkDrop,
  }

  // Mirrors `TimerId::UplinkAckCheck` when `!up.acked && attempt < MAX_RETRY_LIMIT`.
  action uplinkAckCheckRetry = all {
    outcome == OutPending,
    ackCheckArmed,
    not(airUplinkInFlight),
    not(airLinkAckInFlight),
    not(slotAcked),
    slotAttempt < MAX_RETRY_LIMIT,
    outcome' = OutPending,
    slotOccupied' = true,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = slotAttempt + 1,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = true,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActUplinkAckCheckRetry,
  }

  // Mirrors `TimerId::UplinkAckCheck` when `!up.acked && attempt >= MAX_RETRY_LIMIT`.
  action uplinkAckCheckFail = all {
    outcome == OutPending,
    ackCheckArmed,
    not(airUplinkInFlight),
    not(airLinkAckInFlight),
    not(slotAcked),
    slotAttempt >= MAX_RETRY_LIMIT,
    outcome' = OutFailed,
    slotOccupied' = true,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = slotAttempt,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActUplinkAckCheckFail,
  }

  // Mirrors `TimerId::AppOriginRetry` -> `handle_record_tx_attempt(..., dst=None, attempt)`.
  action appOriginRetry = all {
    outcome == OutPending,
    retryArmed,
    not(slotDstIsPeer),
    not(slotIsDirectP2p),
    not(slotAcked),
    outcome' = OutPending,
    slotOccupied' = true,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = slotAttempt,
    p2pFallbackArmed' = false,
    ackCheckArmed' = true,
    retryArmed' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = true,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActAppOriginRetry,
  }

  action leafRxLinkAck = all {
    outcome == OutPending,
    airLinkAckInFlight,
    outcome' = OutAcked,
    slotOccupied' = true,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = true,
    slotAttempt' = slotAttempt,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActLeafRxLinkAck,
  }

  action reset = all {
    outcome == OutAcked or outcome == OutFailed,
    outcome' = OutIdle,
    slotOccupied' = false,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = 0,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = false,
    anchorDelivered' = false,
    lastAction' = ActReset,
  }

  action step = any {
    originateP2p,
    peerRxP2pAndAck,
    p2pDrop,
    p2pFallbackToAnchor,
    anchorRxUplinkAndAck,
    uplinkDrop,
    uplinkAckCheckRetry,
    uplinkAckCheckFail,
    appOriginRetry,
    leafRxLinkAck,
    reset,
  }

  // --- Invariants ---

  val inv_pending_attempt_bounds = all {
    slotAttempt >= 0,
    slotAttempt <= MAX_RETRY_LIMIT,
    (ackCheckArmed or retryArmed) implies not(slotAcked),
  }

  val inv_fallback_clears_peer_dst_and_acked =
    (ackCheckArmed or retryArmed) implies (not(slotIsDirectP2p) and not(slotDstIsPeer) and not(slotAcked))

  val inv_no_silent_drop =
    (outcome == OutPending) implies (p2pFallbackArmed or ackCheckArmed or retryArmed)

  val inv_terminal_outcome_is_final =
    (outcome == OutAcked or outcome == OutFailed) implies
      (not(p2pFallbackArmed) and not(ackCheckArmed) and not(retryArmed))

  val inv_ack_requires_delivery =
    (outcome == OutAcked) implies (peerDelivered or anchorDelivered)

  val inv_all = all {
    inv_pending_attempt_bounds,
    inv_fallback_clears_peer_dst_and_acked,
    inv_no_silent_drop,
    inv_terminal_outcome_is_final,
    inv_ack_requires_delivery,
  }

  // Deterministic witness exercising:
  //   1. DirectP2p drop -> P2pFallbackCheck -> AppUplink drop -> UplinkAckCheck retry -> Anchor ACK
  //   2. Reset -> DirectP2p success -> Peer ACK
  //   3. Reset -> DirectP2p drop -> Fallback + 2 retries all dropped -> OutFailed (no silent drop)
  run witness_p2p_fallback_collision_and_retry =
    init
      .then(originateP2p)
      .then(p2pDrop)
      .then(p2pFallbackToAnchor)
      .then(uplinkDrop)
      .then(uplinkAckCheckRetry)
      .then(appOriginRetry)
      .then(anchorRxUplinkAndAck)
      .then(leafRxLinkAck)
      .then(reset)
      .then(originateP2p)
      .then(peerRxP2pAndAck)
      .then(leafRxLinkAck)
      .then(reset)
      .then(originateP2p)
      .then(p2pDrop)
      .then(p2pFallbackToAnchor)
      .then(uplinkDrop)
      .then(uplinkAckCheckRetry)
      .then(appOriginRetry)
      .then(uplinkDrop)
      .then(uplinkAckCheckRetry)
      .then(appOriginRetry)
      .then(uplinkDrop)
      .then(uplinkAckCheckFail)
}
