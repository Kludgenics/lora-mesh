// Quint Multi-Actor Model for Uplink Delivery, DirectP2p Fallback, Generation-Fenced Timers,
// Pre-TX Initial Deferral, & OutputSink Obligation Recovery (`MA-61 Slice 3`)
//
// Proves the full class of uplink lifecycle defects closed:
//   1. `inv_pending_attempt_bounds`: `0 <= slotAttempt <= MAX_RETRY_LIMIT` and `slotAcked`
//      is never `true` while an `UplinkAckCheck` or `AppOriginRetry` is armed.
//   2. `inv_fallback_clears_peer_dst_and_acked`: once `P2pFallbackCheck` transitions to
//      anchor `AppUplink`, `slotIsDirectP2p == false` and `slotDstIsPeer == false`
//      (so retries never bounce back to `DirectP2p`).
//   3. `inv_no_silent_drop`: while `outcome == OutPending`, either a live timer
//      (`p2pFallbackArmed`, `ackCheckArmed`, `retryArmed`) OR an explicit `pendingTimerObligation`
//      retained after `OutputSink` rejection is held by the slot.
//   4. `inv_terminal_outcome_is_final`: once `outcome` is `OutAcked` or `OutFailed`,
//      all timers and pending timer obligations are disarmed and `slotPhase == PhTerminal`.
//   5. `inv_no_ack_before_tx`: `PhDeferredInitial` (`txSentCount == 0`) rejects wire `LINK_ACK`s;
//      `outcome == OutAcked` requires `txSentCount >= 1` and `(peerDelivered or anchorDelivered)`.
//   6. `inv_stale_gen_rejected`: `nextGen` is strictly monotonic across `reset` and same-event
//      slot reuse, so stale timers carrying `staleTimerGen < slotGen` never advance or fail the slot.
//   7. `inv_pending_status_never_evicted`: while a slot holds an active attempt or an unaccepted
//      terminal status (`pendingStatusObligation`), table exhaustion backpressure rejects new
//      admissions rather than evicting the pending obligation.
module uplink_fallback {
  pure val MAX_RETRY_LIMIT: int = 2
  pure val MAX_GEN_BOUND: int = 4

  type UplinkOutcome =
    | OutIdle
    | OutPending
    | OutAcked
    | OutFailed

  type SlotPhase =
    | PhEmpty
    | PhDeferredInitial
    | PhAwaitingP2pAck
    | PhAwaitingAnchorAck
    | PhPostTxRetry
    | PhTerminal

  type UplinkAction =
    | ActInit
    | ActOriginateP2p
    | ActOriginateDeferred
    | ActOriginateTimerRejected
    | ActSpuriousPreTxLinkAck
    | ActPeerRxP2pAndAck
    | ActP2pDrop
    | ActP2pFallbackToAnchor
    | ActAnchorRxUplinkAndAck
    | ActUplinkDrop
    | ActUplinkAckCheckRetry
    | ActUplinkAckCheckFail
    | ActFailStatusRejected
    | ActTryAdmitWhileBlocked
    | ActFlushObligations
    | ActAppOriginRetry
    | ActLeafRxLinkAck
    | ActDeliverStaleGenTimer
    | ActReset

  var outcome: UplinkOutcome
  var slotPhase: SlotPhase
  var slotGen: int
  var nextGen: int
  var staleTimerGen: int

  var slotIsDirectP2p: bool
  var slotDstIsPeer: bool
  var slotAcked: bool
  var slotAttempt: int
  var txSentCount: int

  var p2pFallbackArmed: bool
  var ackCheckArmed: bool
  var retryArmed: bool
  var pendingTimerObligation: bool
  var pendingStatusObligation: bool
  var admitRejectedByBackpressure: bool

  var airP2pInFlight: bool
  var airUplinkInFlight: bool
  var airLinkAckInFlight: bool

  var peerDelivered: bool
  var anchorDelivered: bool

  var lastAction: UplinkAction

  action init = all {
    outcome' = OutIdle,
    slotPhase' = PhEmpty,
    slotGen' = 0,
    nextGen' = 1,
    staleTimerGen' = 0,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = 0,
    txSentCount' = 0,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = false,
    anchorDelivered' = false,
    lastAction' = ActInit,
  }

  action originateP2p = all {
    outcome == OutIdle,
    slotPhase == PhEmpty,
    nextGen <= MAX_GEN_BOUND,
    outcome' = OutPending,
    slotPhase' = PhAwaitingP2pAck,
    slotGen' = nextGen,
    nextGen' = nextGen + 1,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = true,
    slotDstIsPeer' = true,
    slotAcked' = false,
    slotAttempt' = 0,
    txSentCount' = 1,
    p2pFallbackArmed' = true,
    ackCheckArmed' = false,
    retryArmed' = false,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = true,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = false,
    anchorDelivered' = false,
    lastAction' = ActOriginateP2p,
  }

  // Initial deferral before any wire transmission (TDMA PostBeaconSnoop or busy radio on attempt 0).
  action originateDeferred = all {
    outcome == OutIdle,
    slotPhase == PhEmpty,
    nextGen <= MAX_GEN_BOUND,
    outcome' = OutPending,
    slotPhase' = PhDeferredInitial,
    slotGen' = nextGen,
    nextGen' = nextGen + 1,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = 0,
    txSentCount' = 0,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = true,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = false,
    anchorDelivered' = false,
    lastAction' = ActOriginateDeferred,
  }

  // Initial deferral where bounded OutputSink rejects SetTimer -> obligation retained in slot!
  action originateTimerRejected = all {
    outcome == OutIdle,
    slotPhase == PhEmpty,
    nextGen <= MAX_GEN_BOUND,
    outcome' = OutPending,
    slotPhase' = PhDeferredInitial,
    slotGen' = nextGen,
    nextGen' = nextGen + 1,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = 0,
    txSentCount' = 0,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    pendingTimerObligation' = true,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = false,
    anchorDelivered' = false,
    lastAction' = ActOriginateTimerRejected,
  }

  // Spurious wire LINK_ACK arriving before first transmission (`PhDeferredInitial`): MUST be rejected!
  action spuriousPreTxLinkAck = all {
    outcome == OutPending,
    slotPhase == PhDeferredInitial,
    txSentCount == 0,
    outcome' = outcome,
    slotPhase' = slotPhase,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = false,
    slotAttempt' = slotAttempt,
    txSentCount' = 0,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    pendingTimerObligation' = pendingTimerObligation,
    pendingStatusObligation' = pendingStatusObligation,
    admitRejectedByBackpressure' = admitRejectedByBackpressure,
    airP2pInFlight' = airP2pInFlight,
    airUplinkInFlight' = airUplinkInFlight,
    airLinkAckInFlight' = airLinkAckInFlight,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActSpuriousPreTxLinkAck,
  }

  action peerRxP2pAndAck = all {
    airP2pInFlight,
    airP2pInFlight' = false,
    airLinkAckInFlight' = true,
    peerDelivered' = true,
    outcome' = outcome,
    slotPhase' = slotPhase,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    pendingTimerObligation' = pendingTimerObligation,
    pendingStatusObligation' = pendingStatusObligation,
    admitRejectedByBackpressure' = admitRejectedByBackpressure,
    airUplinkInFlight' = airUplinkInFlight,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActPeerRxP2pAndAck,
  }

  action p2pDrop = all {
    airP2pInFlight,
    airP2pInFlight' = false,
    outcome' = outcome,
    slotPhase' = slotPhase,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    pendingTimerObligation' = pendingTimerObligation,
    pendingStatusObligation' = pendingStatusObligation,
    admitRejectedByBackpressure' = admitRejectedByBackpressure,
    airUplinkInFlight' = airUplinkInFlight,
    airLinkAckInFlight' = airLinkAckInFlight,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActP2pDrop,
  }

  // Mirrors `TimerId::P2pFallbackCheck { event_id, gen }` -> anchor `AppUplink`
  // clearing `dst_uid = None` and `slotIsDirectP2p = false` permanently.
  action p2pFallbackToAnchor = all {
    outcome == OutPending,
    slotPhase == PhAwaitingP2pAck,
    p2pFallbackArmed,
    not(airP2pInFlight),
    not(airLinkAckInFlight),
    not(slotAcked),
    outcome' = OutPending,
    slotPhase' = PhAwaitingAnchorAck,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = 0,
    txSentCount' = txSentCount + 1,
    p2pFallbackArmed' = false,
    ackCheckArmed' = true,
    retryArmed' = false,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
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
    slotPhase' = slotPhase,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    pendingTimerObligation' = pendingTimerObligation,
    pendingStatusObligation' = pendingStatusObligation,
    admitRejectedByBackpressure' = admitRejectedByBackpressure,
    airP2pInFlight' = airP2pInFlight,
    peerDelivered' = peerDelivered,
    lastAction' = ActAnchorRxUplinkAndAck,
  }

  action uplinkDrop = all {
    airUplinkInFlight,
    airUplinkInFlight' = false,
    outcome' = outcome,
    slotPhase' = slotPhase,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    pendingTimerObligation' = pendingTimerObligation,
    pendingStatusObligation' = pendingStatusObligation,
    admitRejectedByBackpressure' = admitRejectedByBackpressure,
    airP2pInFlight' = airP2pInFlight,
    airLinkAckInFlight' = airLinkAckInFlight,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActUplinkDrop,
  }

  // Mirrors `TimerId::UplinkAckCheck` strictly in `PhAwaitingAnchorAck` when `attempt < MAX_RETRY_LIMIT`.
  action uplinkAckCheckRetry = all {
    outcome == OutPending,
    slotPhase == PhAwaitingAnchorAck,
    ackCheckArmed,
    not(airUplinkInFlight),
    not(airLinkAckInFlight),
    not(slotAcked),
    slotAttempt < MAX_RETRY_LIMIT,
    outcome' = OutPending,
    slotPhase' = PhPostTxRetry,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = slotAttempt + 1,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = true,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActUplinkAckCheckRetry,
  }

  // Mirrors `TimerId::UplinkAckCheck` when `attempt >= MAX_RETRY_LIMIT` and OutputSink accepts status.
  action uplinkAckCheckFail = all {
    outcome == OutPending,
    slotPhase == PhAwaitingAnchorAck,
    ackCheckArmed,
    not(airUplinkInFlight),
    not(airLinkAckInFlight),
    not(slotAcked),
    slotAttempt >= MAX_RETRY_LIMIT,
    outcome' = OutFailed,
    slotPhase' = PhTerminal,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActUplinkAckCheckFail,
  }

  // Exhausted retry where OutputSink temporarily rejects `NodeOutput::UplinkStatus::Failed`.
  action failStatusRejected = all {
    outcome == OutPending,
    slotPhase == PhAwaitingAnchorAck,
    ackCheckArmed,
    not(airUplinkInFlight),
    not(airLinkAckInFlight),
    not(slotAcked),
    slotAttempt >= MAX_RETRY_LIMIT,
    outcome' = OutFailed,
    slotPhase' = PhTerminal,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    pendingTimerObligation' = false,
    pendingStatusObligation' = true,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActFailStatusRejected,
  }

  // Table saturation backpressure: attempting to claim an occupied / unemitted-status slot
  // is rejected without evicting or clobbering the slot's pending status/timer obligation.
  action tryAdmitWhileBlocked = all {
    outcome == OutPending or pendingStatusObligation,
    outcome' = outcome,
    slotPhase' = slotPhase,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    pendingTimerObligation' = pendingTimerObligation,
    pendingStatusObligation' = pendingStatusObligation,
    admitRejectedByBackpressure' = true,
    airP2pInFlight' = airP2pInFlight,
    airUplinkInFlight' = airUplinkInFlight,
    airLinkAckInFlight' = airLinkAckInFlight,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActTryAdmitWhileBlocked,
  }

  // `UplinkAttemptTable::flush_obligations` drains pending timer / terminal status when sink recovers.
  action flushObligations = all {
    pendingTimerObligation or pendingStatusObligation,
    outcome' = outcome,
    slotPhase' = slotPhase,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = if (pendingTimerObligation) true else retryArmed,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = airP2pInFlight,
    airUplinkInFlight' = airUplinkInFlight,
    airLinkAckInFlight' = airLinkAckInFlight,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActFlushObligations,
  }

  // Mirrors `TimerId::AppOriginRetry { event_id, attempt, gen }` from either `PhDeferredInitial` or `PhPostTxRetry`.
  action appOriginRetry = all {
    outcome == OutPending,
    slotPhase == PhDeferredInitial or slotPhase == PhPostTxRetry,
    retryArmed,
    not(slotDstIsPeer),
    not(slotIsDirectP2p),
    not(slotAcked),
    outcome' = OutPending,
    slotPhase' = PhAwaitingAnchorAck,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount + 1,
    p2pFallbackArmed' = false,
    ackCheckArmed' = true,
    retryArmed' = false,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = true,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActAppOriginRetry,
  }

  // Inbound `LINK_ACK` is ONLY accepted in post-TX phases (`PhAwaitingP2pAck`, `PhAwaitingAnchorAck`, `PhPostTxRetry`).
  action leafRxLinkAck = all {
    outcome == OutPending,
    slotPhase == PhAwaitingP2pAck or slotPhase == PhAwaitingAnchorAck or slotPhase == PhPostTxRetry,
    txSentCount >= 1,
    airLinkAckInFlight,
    outcome' = OutAcked,
    slotPhase' = PhTerminal,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = true,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActLeafRxLinkAck,
  }

  // Stale timer callback carrying `staleTimerGen < slotGen` after reset + slot reuse -> strictly ignored!
  action deliverStaleGenTimer = all {
    outcome == OutPending,
    slotPhase != PhEmpty,
    staleTimerGen > 0,
    staleTimerGen < slotGen,
    outcome' = outcome,
    slotPhase' = slotPhase,
    slotGen' = slotGen,
    nextGen' = nextGen,
    staleTimerGen' = staleTimerGen,
    slotIsDirectP2p' = slotIsDirectP2p,
    slotDstIsPeer' = slotDstIsPeer,
    slotAcked' = slotAcked,
    slotAttempt' = slotAttempt,
    txSentCount' = txSentCount,
    p2pFallbackArmed' = p2pFallbackArmed,
    ackCheckArmed' = ackCheckArmed,
    retryArmed' = retryArmed,
    pendingTimerObligation' = pendingTimerObligation,
    pendingStatusObligation' = pendingStatusObligation,
    admitRejectedByBackpressure' = admitRejectedByBackpressure,
    airP2pInFlight' = airP2pInFlight,
    airUplinkInFlight' = airUplinkInFlight,
    airLinkAckInFlight' = airLinkAckInFlight,
    peerDelivered' = peerDelivered,
    anchorDelivered' = anchorDelivered,
    lastAction' = ActDeliverStaleGenTimer,
  }

  // Clear / reuse slot once terminal obligation has been emitted (preserving monotonic `nextGen`!).
  action reset = all {
    (outcome == OutAcked or outcome == OutFailed) and not(pendingStatusObligation),
    nextGen <= MAX_GEN_BOUND,
    outcome' = OutIdle,
    slotPhase' = PhEmpty,
    slotGen' = 0,
    nextGen' = nextGen,
    staleTimerGen' = slotGen,
    slotIsDirectP2p' = false,
    slotDstIsPeer' = false,
    slotAcked' = false,
    slotAttempt' = 0,
    txSentCount' = 0,
    p2pFallbackArmed' = false,
    ackCheckArmed' = false,
    retryArmed' = false,
    pendingTimerObligation' = false,
    pendingStatusObligation' = false,
    admitRejectedByBackpressure' = false,
    airP2pInFlight' = false,
    airUplinkInFlight' = false,
    airLinkAckInFlight' = false,
    peerDelivered' = false,
    anchorDelivered' = false,
    lastAction' = ActReset,
  }

  action step = any {
    originateP2p,
    originateDeferred,
    originateTimerRejected,
    spuriousPreTxLinkAck,
    peerRxP2pAndAck,
    p2pDrop,
    p2pFallbackToAnchor,
    anchorRxUplinkAndAck,
    uplinkDrop,
    uplinkAckCheckRetry,
    uplinkAckCheckFail,
    failStatusRejected,
    tryAdmitWhileBlocked,
    flushObligations,
    appOriginRetry,
    leafRxLinkAck,
    deliverStaleGenTimer,
    reset,
  }

  // --- Invariants (all `inv_*` included in `inv_all`) ---

  val inv_pending_attempt_bounds = all {
    slotAttempt >= 0,
    slotAttempt <= MAX_RETRY_LIMIT,
    (ackCheckArmed or retryArmed) implies not(slotAcked),
  }

  val inv_fallback_clears_peer_dst_and_acked =
    (slotPhase == PhAwaitingAnchorAck or slotPhase == PhPostTxRetry)
      implies (not(slotIsDirectP2p) and not(slotDstIsPeer) and not(slotAcked))

  val inv_no_silent_drop =
    (outcome == OutPending)
      implies (p2pFallbackArmed or ackCheckArmed or retryArmed or pendingTimerObligation)

  val inv_terminal_outcome_is_final =
    (outcome == OutAcked or outcome == OutFailed) implies all {
      slotPhase == PhTerminal,
      not(p2pFallbackArmed),
      not(ackCheckArmed),
      not(retryArmed),
      not(pendingTimerObligation),
    }

  val inv_no_ack_before_tx = all {
    (outcome == OutAcked) implies (txSentCount >= 1 and (peerDelivered or anchorDelivered)),
    (slotPhase == PhDeferredInitial) implies (txSentCount == 0 and not(slotAcked)),
  }

  val inv_stale_gen_rejected = all {
    nextGen >= 1,
    (slotPhase != PhEmpty) implies (slotGen >= 1 and slotGen < nextGen),
    (staleTimerGen > 0 and slotPhase != PhEmpty) implies (staleTimerGen < slotGen),
    (lastAction == ActDeliverStaleGenTimer) implies (outcome == OutPending),
  }

  val inv_pending_status_never_evicted =
    (lastAction == ActTryAdmitWhileBlocked)
      implies (admitRejectedByBackpressure and (outcome == OutPending or pendingStatusObligation))

  val inv_all = all {
    inv_pending_attempt_bounds,
    inv_fallback_clears_peer_dst_and_acked,
    inv_no_silent_drop,
    inv_terminal_outcome_is_final,
    inv_no_ack_before_tx,
    inv_stale_gen_rejected,
    inv_pending_status_never_evicted,
  }

  // Deterministic witness exercising 100% of all 19 `UplinkAction` variants:
  //   1. DirectP2p drop -> P2pFallbackCheck -> AppUplink drop -> UplinkAckCheck retry -> Anchor ACK
  //   2. Reset -> DeferredInitial (timer rejected!) -> Spurious pre-TX ACK rejected -> Flush timer ->
  //      Stale generation timer rejected -> AppOriginRetry -> Exhaust retries with status rejected ->
  //      Backpressure blocks slot eviction -> Flush terminal Failed status
  //   3. Reset -> OriginateDeferred -> AppOriginRetry -> Drop -> Exhaust retries -> UplinkAckCheckFail
  //   4. Reset -> DirectP2p success -> Peer ACK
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
      .then(originateTimerRejected)
      .then(spuriousPreTxLinkAck)
      .then(flushObligations)
      .then(deliverStaleGenTimer)
      .then(appOriginRetry)
      .then(uplinkDrop)
      .then(uplinkAckCheckRetry)
      .then(appOriginRetry)
      .then(uplinkDrop)
      .then(uplinkAckCheckRetry)
      .then(appOriginRetry)
      .then(uplinkDrop)
      .then(failStatusRejected)
      .then(tryAdmitWhileBlocked)
      .then(flushObligations)
      .then(reset)
      .then(originateDeferred)
      .then(appOriginRetry)
      .then(uplinkDrop)
      .then(uplinkAckCheckRetry)
      .then(appOriginRetry)
      .then(uplinkDrop)
      .then(uplinkAckCheckRetry)
      .then(appOriginRetry)
      .then(uplinkDrop)
      .then(uplinkAckCheckFail)
      .then(reset)
      .then(originateP2p)
      .then(peerRxP2pAndAck)
      .then(leafRxLinkAck)
}
