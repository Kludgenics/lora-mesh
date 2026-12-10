// Abstract transaction contract, not a proof of the Rust or upstream firmware.
module meshtastic_forwarding
sig Packet {}
sig Snapshot { queued: set Packet, outbox: set Packet }
pred reject[s0, s1: Snapshot] {
  s1.queued = s0.queued
  s1.outbox = s0.outbox
}
pred transmit[s0, s1: Snapshot, p: Packet] {
  p in s0.queued
  s1.queued = s0.queued - p
  s1.outbox = s0.outbox + p
}
pred reset[s0, s1: Snapshot] {
  s1.queued = none
  s1.outbox = none
}
assert RejectedKeepsWork {
  all b, a: Snapshot | reject[b, a] implies (a.queued = b.queued and a.outbox = b.outbox)
}
assert AcceptedMovesToOutbox {
  all b, a: Snapshot, p: Packet | transmit[b, a, p] implies (p not in a.queued and p in a.outbox)
}
assert ResetClearsWork {
  all b, a: Snapshot | reset[b, a] implies (no a.queued and no a.outbox)
}
pred AcceptedWitness { some b, a: Snapshot, p: Packet | transmit[b, a, p] }
pred RejectWitness { some b, a: Snapshot | some b.queued and reject[b, a] }
pred ResetWitness { some b, a: Snapshot | some b.outbox and reset[b, a] }
check RejectedKeepsWork for 4
check AcceptedMovesToOutbox for 4
check ResetClearsWork for 4
run AcceptedWitness for 4
run RejectWitness for 4
run ResetWitness for 4
