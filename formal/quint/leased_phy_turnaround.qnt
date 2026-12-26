// Quint Multi-Actor Model for Leased PHY / Split-Channel Turnaround & Multi-Chunk Transfer
//
// Proves the class of `RxPhyLease` / `phy_mismatch_drops` bugs closed:
//   1. `inv_phy_freq_agreement_on_rx`: every in-flight leased chunk matches the
//      requester's active `(reqPhy, reqFreq)` lease (zero PHY/frequency mismatch).
//   2. `inv_lease_released_on_completion`: once a transfer completes (`reqBodyComplete`)
//      or exhausts retries (`reqBodyMissingEmitted`), the requester cleanly releases
//      `reqLeaseActive` and returns to `(PHY_BASE, FREQ_WORK)`.
//   3. `inv_responder_returns_to_base`: when `respBurstActive == false`, the responder
//      is back on `(PHY_BASE, FREQ_WORK)`.
//   4. `inv_chunk_bounds`: `0 <= reqChunksReceived <= TOTAL_CHUNKS` and
//      `0 <= reqRetries <= MAX_BODY_RETRIES`.
//   5. `inv_complete_implies_all_chunks`: `reqBodyComplete` implies
//      `reqChunksReceived == TOTAL_CHUNKS`.
module leased_phy_turnaround {
  pure val PHY_BASE: int = 0
  pure val PHY_FAST: int = 1
  pure val FREQ_WORK: int = 0
  pure val FREQ_SPLIT: int = 1
  pure val TOTAL_CHUNKS: int = 2
  pure val MAX_BODY_RETRIES: int = 1

  type TurnaroundAction =
    | ActInit
    | ActStartLeasedTransfer
    | ActRespEmitChunk
    | ActReqRxChunk
    | ActChunkDrop
    | ActReqTimeoutRetry
    | ActReqTimeoutExhausted
    | ActReset

  var reqPhy: int
  var reqFreq: int
  var reqLeaseActive: bool
  var reqChunksReceived: int
  var reqBodyComplete: bool
  var reqBodyMissingEmitted: bool
  var reqRetries: int

  var respPhy: int
  var respFreq: int
  var respBurstActive: bool
  var respNextChunk: int

  var airChunkInFlight: bool
  var airChunkIdx: int
  var airChunkPhy: int
  var airChunkFreq: int

  var lastAction: TurnaroundAction

  action init = all {
    reqPhy' = PHY_BASE,
    reqFreq' = FREQ_WORK,
    reqLeaseActive' = false,
    reqChunksReceived' = 0,
    reqBodyComplete' = false,
    reqBodyMissingEmitted' = false,
    reqRetries' = 0,
    respPhy' = PHY_BASE,
    respFreq' = FREQ_WORK,
    respBurstActive' = false,
    respNextChunk' = 0,
    airChunkInFlight' = false,
    airChunkIdx' = 0,
    airChunkPhy' = PHY_BASE,
    airChunkFreq' = FREQ_WORK,
    lastAction' = ActInit,
  }

  // Requester negotiates a leased (PHY_FAST, FREQ_SPLIT) turnaround and arms RxPhyLease.
  action startLeasedTransfer = all {
    not(reqLeaseActive),
    not(reqBodyComplete),
    not(reqBodyMissingEmitted),
    reqPhy' = PHY_FAST,
    reqFreq' = FREQ_SPLIT,
    reqLeaseActive' = true,
    reqChunksReceived' = 0,
    reqBodyComplete' = false,
    reqBodyMissingEmitted' = false,
    reqRetries' = 0,
    respPhy' = PHY_FAST,
    respFreq' = FREQ_SPLIT,
    respBurstActive' = true,
    respNextChunk' = 0,
    airChunkInFlight' = false,
    airChunkIdx' = 0,
    airChunkPhy' = PHY_BASE,
    airChunkFreq' = FREQ_WORK,
    lastAction' = ActStartLeasedTransfer,
  }

  action respEmitChunk = all {
    respBurstActive,
    not(airChunkInFlight),
    respNextChunk < TOTAL_CHUNKS,
    reqPhy' = reqPhy,
    reqFreq' = reqFreq,
    reqLeaseActive' = reqLeaseActive,
    reqChunksReceived' = reqChunksReceived,
    reqBodyComplete' = reqBodyComplete,
    reqBodyMissingEmitted' = reqBodyMissingEmitted,
    reqRetries' = reqRetries,
    respPhy' = if (respNextChunk + 1 == TOTAL_CHUNKS) PHY_BASE else respPhy,
    respFreq' = if (respNextChunk + 1 == TOTAL_CHUNKS) FREQ_WORK else respFreq,
    respBurstActive' = (respNextChunk + 1 < TOTAL_CHUNKS),
    respNextChunk' = respNextChunk + 1,
    airChunkInFlight' = true,
    airChunkIdx' = respNextChunk,
    airChunkPhy' = respPhy,
    airChunkFreq' = respFreq,
    lastAction' = ActRespEmitChunk,
  }

  action reqRxChunk = all {
    airChunkInFlight,
    reqLeaseActive,
    airChunkPhy == reqPhy,
    airChunkFreq == reqFreq,
    val nextCount = reqChunksReceived + 1
    val done = nextCount == TOTAL_CHUNKS
    all {
      reqChunksReceived' = nextCount,
      reqBodyComplete' = done,
      reqBodyMissingEmitted' = false,
      reqLeaseActive' = not(done),
      reqPhy' = if (done) PHY_BASE else reqPhy,
      reqFreq' = if (done) FREQ_WORK else reqFreq,
      reqRetries' = reqRetries,
      respPhy' = respPhy,
      respFreq' = respFreq,
      respBurstActive' = respBurstActive,
      respNextChunk' = respNextChunk,
      airChunkInFlight' = false,
      airChunkIdx' = 0,
      airChunkPhy' = PHY_BASE,
      airChunkFreq' = FREQ_WORK,
      lastAction' = ActReqRxChunk,
    }
  }

  action chunkDrop = all {
    airChunkInFlight,
    airChunkInFlight' = false,
    airChunkIdx' = 0,
    airChunkPhy' = PHY_BASE,
    airChunkFreq' = FREQ_WORK,
    reqPhy' = reqPhy,
    reqFreq' = reqFreq,
    reqLeaseActive' = reqLeaseActive,
    reqChunksReceived' = reqChunksReceived,
    reqBodyComplete' = reqBodyComplete,
    reqBodyMissingEmitted' = reqBodyMissingEmitted,
    reqRetries' = reqRetries,
    respPhy' = respPhy,
    respFreq' = respFreq,
    respBurstActive' = respBurstActive,
    respNextChunk' = respNextChunk,
    lastAction' = ActChunkDrop,
  }

  // Lease expires after a dropped chunk; requester retries once on (PHY_FAST, FREQ_SPLIT).
  action reqTimeoutRetry = all {
    reqLeaseActive,
    not(airChunkInFlight),
    not(respBurstActive),
    reqChunksReceived < TOTAL_CHUNKS,
    reqRetries < MAX_BODY_RETRIES,
    reqPhy' = PHY_FAST,
    reqFreq' = FREQ_SPLIT,
    reqLeaseActive' = true,
    reqChunksReceived' = reqChunksReceived,
    reqBodyComplete' = false,
    reqBodyMissingEmitted' = false,
    reqRetries' = reqRetries + 1,
    respPhy' = PHY_FAST,
    respFreq' = FREQ_SPLIT,
    respBurstActive' = true,
    respNextChunk' = reqChunksReceived,
    airChunkInFlight' = false,
    airChunkIdx' = 0,
    airChunkPhy' = PHY_BASE,
    airChunkFreq' = FREQ_WORK,
    lastAction' = ActReqTimeoutRetry,
  }

  // Retries exhausted: release lease cleanly back to (PHY_BASE, FREQ_WORK) and emit RecordBodyMissing.
  action reqTimeoutExhausted = all {
    reqLeaseActive,
    not(airChunkInFlight),
    not(respBurstActive),
    reqChunksReceived < TOTAL_CHUNKS,
    reqRetries >= MAX_BODY_RETRIES,
    reqPhy' = PHY_BASE,
    reqFreq' = FREQ_WORK,
    reqLeaseActive' = false,
    reqChunksReceived' = reqChunksReceived,
    reqBodyComplete' = false,
    reqBodyMissingEmitted' = true,
    reqRetries' = reqRetries,
    respPhy' = PHY_BASE,
    respFreq' = FREQ_WORK,
    respBurstActive' = false,
    respNextChunk' = respNextChunk,
    airChunkInFlight' = false,
    airChunkIdx' = 0,
    airChunkPhy' = PHY_BASE,
    airChunkFreq' = FREQ_WORK,
    lastAction' = ActReqTimeoutExhausted,
  }

  action reset = all {
    reqBodyComplete or reqBodyMissingEmitted,
    reqPhy' = PHY_BASE,
    reqFreq' = FREQ_WORK,
    reqLeaseActive' = false,
    reqChunksReceived' = 0,
    reqBodyComplete' = false,
    reqBodyMissingEmitted' = false,
    reqRetries' = 0,
    respPhy' = PHY_BASE,
    respFreq' = FREQ_WORK,
    respBurstActive' = false,
    respNextChunk' = 0,
    airChunkInFlight' = false,
    airChunkIdx' = 0,
    airChunkPhy' = PHY_BASE,
    airChunkFreq' = FREQ_WORK,
    lastAction' = ActReset,
  }

  action step = any {
    startLeasedTransfer,
    respEmitChunk,
    reqRxChunk,
    chunkDrop,
    reqTimeoutRetry,
    reqTimeoutExhausted,
    reset,
  }

  // --- Invariants ---

  val inv_phy_freq_agreement_on_rx =
    (airChunkInFlight and reqLeaseActive) implies (airChunkPhy == reqPhy and airChunkFreq == reqFreq)

  val inv_lease_released_on_completion =
    (reqBodyComplete or reqBodyMissingEmitted) implies
      (not(reqLeaseActive) and reqPhy == PHY_BASE and reqFreq == FREQ_WORK)

  val inv_responder_returns_to_base =
    not(respBurstActive) implies (respPhy == PHY_BASE and respFreq == FREQ_WORK)

  val inv_chunk_bounds =
    reqChunksReceived >= 0 and reqChunksReceived <= TOTAL_CHUNKS and
    reqRetries >= 0 and reqRetries <= MAX_BODY_RETRIES

  val inv_complete_implies_all_chunks =
    reqBodyComplete implies (reqChunksReceived == TOTAL_CHUNKS)

  val inv_all = all {
    inv_phy_freq_agreement_on_rx,
    inv_lease_released_on_completion,
    inv_responder_returns_to_base,
    inv_chunk_bounds,
    inv_complete_implies_all_chunks,
  }

  run witness_leased_phy_turnaround =
    init
      .then(startLeasedTransfer)
      .then(respEmitChunk)
      .then(reqRxChunk)
      .then(respEmitChunk)
      .then(chunkDrop)
      .then(reqTimeoutRetry)
      .then(respEmitChunk)
      .then(reqRxChunk)
      .then(reset)
      .then(startLeasedTransfer)
      .then(respEmitChunk)
      .then(chunkDrop)
      .then(respEmitChunk)
      .then(chunkDrop)
      .then(reqTimeoutRetry)
      .then(respEmitChunk)
      .then(chunkDrop)
      .then(respEmitChunk)
      .then(chunkDrop)
      .then(reqTimeoutExhausted)
}
