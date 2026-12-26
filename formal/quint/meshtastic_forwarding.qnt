// Abstract local transaction and retry safety model, docs/18. This is not yet
// an upstream firmware model or a Rust ITF conformance replay.
module meshtastic_forwarding {
  // 0 idle, 1 queued, 2 waiting for ACK, 3 complete
  var phase: int
  var remaining: int
  var sent: int
  var sentBefore: int
  var phaseBefore: int
  var localDeliveries: int
  var lastAction: int

  action init = all {
    phase' = 0, remaining' = 0, sent' = 0, sentBefore' = 0, phaseBefore' = 0,
    localDeliveries' = 0, lastAction' = 7,
  }
  action step = {
    // submit, rejected output, accepted output, retry, ACK, duplicate RX,
    // fresh RX, reset
    nondet choice = oneOf(0.to(7))
    all {
      (choice == 0) implies phase == 0,
      (choice == 1) implies (phase == 1 or (phase == 2 and remaining > 0)),
      (choice == 2) implies phase == 1,
      (choice == 3) implies (phase == 2 and remaining > 0),
      (choice == 4) implies phase == 2,
      (choice == 5) implies localDeliveries == 1,
      (choice == 6) implies localDeliveries == 0,
      phase' = if (choice == 0) 1
               else if (choice == 2 or choice == 3) 2
               else if (choice == 4) 3
               else if (choice == 7) 0
               else phase,
      remaining' = if (choice == 0) 2
                   else if (choice == 3) remaining - 1
                   else if (choice == 7) 0
                   else remaining,
      sent' = if (choice == 2 or choice == 3) sent + 1 else if (choice == 7) 0 else sent,
      sentBefore' = if (choice == 7) 0 else sent,
      phaseBefore' = if (choice == 7) 0 else phase,
      localDeliveries' = if (choice == 6) 1 else if (choice == 7) 0 else localDeliveries,
      lastAction' = choice,
    }
  }
  val inv_rejected_preserves_work = (lastAction == 1) implies (phase == phaseBefore and sent == sentBefore)
  val inv_bounded_retry = remaining >= 0 and remaining <= 2
  val inv_bounded_sends = sent >= 0 and sent <= 3
  val inv_duplicate_delivery = localDeliveries >= 0 and localDeliveries <= 1
  val inv_reset_clears_volatile = (lastAction == 7) implies (phase == 0 and remaining == 0 and sent == 0 and localDeliveries == 0)
  val inv_all = and(inv_rejected_preserves_work, inv_bounded_retry, inv_bounded_sends, inv_duplicate_delivery, inv_reset_clears_volatile)
}
