// Quint Multi-Actor Model for Inter-Anchor Jump-Stay Rendezvous & Convergence
//
// Proves the class of multi-channel inter-anchor sync bugs closed:
//   1. `inv_rendezvous_within_bound`: two anchors on orthogonal EU868 home channels
//      (`CH_A = 0`, `CH_B = 1`) using the Jump-Stay schedule (`slot % 3`) rendezvous
//      on a common channel within `<= 3` slots.
//   2. `inv_records_monotonic`: anchors never lose previously held records.
//   3. `inv_convergence_after_sync`: once a rendezvous exchange completes,
//      `setA == setB == Set(1, 2)`.
//   4. `inv_slot_bounds`: `0 <= slot <= MAX_SLOTS`.
module inter_anchor_sync {
  pure val CH_A: int = 0
  pure val CH_B: int = 1
  pure val MAX_SLOTS: int = 4

  // Mirrors `jump_stay_sync_freq_hz` for 2 orthogonal channels:
  //   slot % 3 == 0: Stay on home channel (A -> CH_A, B -> CH_B)
  //   slot % 3 == 1: Jump to CH_A (A -> CH_A, B -> CH_A) => Rendezvous!
  //   slot % 3 == 2: Jump to CH_B (A -> CH_B, B -> CH_B) => Rendezvous!
  pure def channelForSlot(homeCh: int, slot: int): int =
    if (slot % 3 == 0) homeCh
    else if (slot % 3 == 1) CH_A
    else CH_B

  type SyncAction =
    | ActInit
    | ActAdvanceSlotNoRendezvous
    | ActAdvanceSlotRendezvous
    | ActExchangeOnRendezvous
    | ActReset

  var slot: int
  var chA: int
  var chB: int
  var rendezvousCount: int
  var setA: Set[int]
  var setB: Set[int]
  var synced: bool
  var lastAction: SyncAction

  action init = all {
    slot' = 0,
    chA' = channelForSlot(CH_A, 0),
    chB' = channelForSlot(CH_B, 0),
    rendezvousCount' = 0,
    setA' = Set(1),
    setB' = Set(2),
    synced' = false,
    lastAction' = ActInit,
  }

  action advanceSlotNoRendezvous = all {
    slot < MAX_SLOTS,
    val nextSlot = slot + 1
    val nextChA = channelForSlot(CH_A, nextSlot)
    val nextChB = channelForSlot(CH_B, nextSlot)
    all {
      nextChA != nextChB,
      slot' = nextSlot,
      chA' = nextChA,
      chB' = nextChB,
      rendezvousCount' = rendezvousCount,
      setA' = setA,
      setB' = setB,
      synced' = synced,
      lastAction' = ActAdvanceSlotNoRendezvous,
    }
  }

  action advanceSlotRendezvous = all {
    slot < MAX_SLOTS,
    val nextSlot = slot + 1
    val nextChA = channelForSlot(CH_A, nextSlot)
    val nextChB = channelForSlot(CH_B, nextSlot)
    all {
      nextChA == nextChB,
      slot' = nextSlot,
      chA' = nextChA,
      chB' = nextChB,
      rendezvousCount' = rendezvousCount + 1,
      setA' = setA,
      setB' = setB,
      synced' = synced,
      lastAction' = ActAdvanceSlotRendezvous,
    }
  }

  action exchangeOnRendezvous = all {
    chA == chB,
    not(synced),
    val merged = setA.union(setB)
    all {
      slot' = slot,
      chA' = chA,
      chB' = chB,
      rendezvousCount' = rendezvousCount,
      setA' = merged,
      setB' = merged,
      synced' = true,
      lastAction' = ActExchangeOnRendezvous,
    }
  }

  action reset = all {
    synced,
    slot == MAX_SLOTS,
    slot' = 0,
    chA' = channelForSlot(CH_A, 0),
    chB' = channelForSlot(CH_B, 0),
    rendezvousCount' = 0,
    setA' = Set(1),
    setB' = Set(2),
    synced' = false,
    lastAction' = ActReset,
  }

  action step = any {
    advanceSlotNoRendezvous,
    advanceSlotRendezvous,
    exchangeOnRendezvous,
    reset,
  }

  // --- Invariants ---

  val inv_rendezvous_within_bound =
    (slot >= 1) implies (rendezvousCount >= 1)

  val inv_records_monotonic =
    setA.contains(1) and setB.contains(2)

  val inv_convergence_after_sync =
    synced implies (setA == setB and setA == Set(1, 2))

  val inv_slot_bounds =
    slot >= 0 and slot <= MAX_SLOTS

  val inv_all = all {
    inv_rendezvous_within_bound,
    inv_records_monotonic,
    inv_convergence_after_sync,
    inv_slot_bounds,
  }

  run witness_inter_anchor_sync =
    init
      .then(advanceSlotRendezvous)
      .then(exchangeOnRendezvous)
      .then(advanceSlotRendezvous)
      .then(advanceSlotNoRendezvous)
      .then(advanceSlotRendezvous)
      .then(reset)
}
