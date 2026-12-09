# 23 — Anchor Election (Ad-Hoc and Fallback Anchors)

> **Status:** draft design spec, not implemented. Addresses the no-infrastructure gap: without an anchor today, nodes only get 1-hop `DirectP2p`. Election lets ordinary nodes (handhelds, vehicles, rooftop nodes) take the anchor role when none is reachable, and give it back when better anchors appear.

---

## 1. Why not Raft

Raft (and Paxos) give **agreement on a single ordered log with one leader**. Meshanthrope does not need that:

- Anchor state is a **set** reconciled by Negentropy / `MmrLog` (union with per-key latest-wins, doc [22](./22-mesh-data-records-and-stores.md)). Two anchors serving the same area merge cleanly; there is no log that must be totally ordered across anchors.
- "Split brain" is therefore **harmless for correctness**: the cost of two anchors is extra beacon airtime and duplicated storage, not divergence.
- Raft's requirements (stable membership, majority quorums, frequent heartbeats, two-way links) are a poor fit for asymmetric, duty-cycled, partitioned radio links.

So election is a **coverage optimization**, not consensus. It needs: at least one anchor per connected neighborhood (liveness), few redundant anchors (no-storm), and no flapping (stability).

## 2. Mechanism: scored self-election with suppression

A Trickle/RPL-style suppression scheme with a deterministic tie-break.

### 2.1 Eligibility and score

- **Eligibility** (host/operator policy): role capability (can store/serve), battery/power state above a threshold, legal TX budget available (`check_tx_legal`, duty cycle/dwell), operator permits auto-anchor.
- **Score** (u16, policy-defined, integer): weighted sum of power source (mains > solar > battery), battery level, height/link quality (median SNR to neighbors), neighbor count, uptime, and a **duty-share decay** (time already served as anchor lowers the score so battery nodes rotate, LEACH-style).
- Tie-break: higher score, then lower `node_uid`. Deterministic, no messages needed.

### 2.2 States

```mermaid
stateDiagram-v2
    [*] --> Leaf
    Leaf --> Candidate: no anchor beacon for N intervals and eligible
    Candidate --> Leaf: heard anchor or higher-score candidate during backoff
    Candidate --> Provisional: backoff expired, no better candidate heard
    Provisional --> Leaf: higher-score anchor heard with coverage for H intervals
    Provisional --> Anchor: M intervals without a better challenger
    Anchor --> Handoff: better anchor covers my leaves for H intervals, or ineligible
    Handoff --> Leaf: store synced to successor, leaves re-attached
```

### 2.3 Rules

1. **Trigger:** a leaf that hears no usable anchor beacon (or only anchors below an SNR floor) for `N` beacon intervals becomes a Candidate if eligible.
2. **Backoff:** wait `delay = base × (1 − score/score_max) + jitter`. Higher scores fire first. Keep listening.
3. **Suppression:** cancel if, during backoff, it hears an anchor beacon or a candidate/provisional announcement with a higher `(score, −uid)`. With a redundancy constant `k` (default 1), suppress once `k` better anchors are heard.
4. **Provisional:** emit beacons with a `provisional` flag and its score; serve sync immediately (data merges regardless). Confirm to Anchor after `M` intervals without a better challenger.
5. **Step-down (hysteresis):** an Anchor or Provisional yields only if a better anchor has been heard covering its area for `H` intervals and its score exceeds its own by margin `Δ`. Before going back to Leaf, it **hands off** by reconciling its store with the successor (normal Negentropy), so nothing is lost.
6. **Rotation:** duty-share decay lowers a serving battery node's score over time, so when another eligible node's score exceeds it by `Δ`, rule 5 rotates the role.
7. **Fixed anchors win:** operator-designated anchors advertise a pinned high score; ad-hoc anchors yield to them under rule 5.

### 2.4 Why it converges

- Liveness: in a connected neighborhood with ≥1 eligible node, someone's backoff expires without suppression, so ≥1 anchor emerges within `N + base + M` intervals.
- No-storm: suppression bounds simultaneous anchors to roughly `k` per hearing range, plus collisions within the jitter window (which resolve via rule 5).
- Stability: hysteresis `(H, Δ)` prevents flapping when scores fluctuate.
- Correctness: independent of election outcome, because state merges.

## 3. Core primitives vs. extension

Consistent with doc 22 §2: the **mechanism** is core, the **policy** is not.

| Core (`meshanthrope-core`) | Policy (host/extension) |
|---|---|
| Role FSM (Leaf/Candidate/Provisional/Anchor/Handoff) as a typed sum type; timers; suppression and tie-break rules | Score function and weights; eligibility rules |
| Beacon fields: `provisional` flag, `score` (u16), optional `pinned` | Constants `N, M, H, Δ, k, base` per deployment profile |
| Handoff via existing reconciliation; counters (elections, step-downs, flaps) | Whether a device class may auto-anchor at all |
| All anchor TX still passes `check_tx_legal`; beacon airtime budget unchanged | Operator-pinned anchors |

## 4. Interactions

- **Micro-anchors** (doc 01): an ad-hoc anchor must not chain; existing `NoMicroAnchorChaining` rules apply.
- **Leaf power:** a battery node serving as anchor loses its leaf power profile; duty-share decay and eligibility thresholds bound the drain.
- **HF / multi-band (doc 21):** score includes which bands/PHYs a node can serve; election runs per band plan.
- **Doc 22 retention:** a new anchor starts with an empty store and fills by reconciliation and on-demand body pulls; subscriber leases re-register on beacon discovery.

## 4a. Policy defaults (decided 2026-12-09)

- **Automatic, opt-out:** eligible nodes (including battery handhelds) take part in election/rotation by default; users or operators can opt a device out.
- **Demote-and-forward on battery:** when a serving node's battery falls below the policy threshold it steps down (rule 5 without waiting for a better anchor), hands its store off via reconciliation to the next-ranked neighbor, and keeps acting as a plain forwarding leaf instead of going silent.
- Policy parameters (thresholds, weights, opt-out) are host/operator policy, not core.

## 4b. Alternative: leaderless duty roster (no election messages)

Instead of electing a standing anchor, neighbors can share the anchor duty window by window:

1. **Locally agreed listening windows.** Nodes in a neighborhood share a window schedule (period, length, channel plan) advertised in beacons/discovery and kept aligned with the existing drift handling ([05](./05-joining-warm-cold-persistence-and-ttls.md), [11](./11-extensions-phy-tdma.md) DESYNC). Everyone wakes briefly at window start.
2. **Self-selected custodian per window, fair by connectivity.** Each node computes, for window `w` and each candidate `i` in its recent neighbor set, a **weighted rendezvous hash**: `r_i(w) = H(w ‖ uid_i)` mapped to `[0,1)`, ranked by `r_i(w)^(1/weight_i)`. Highest rank is the custodian for `w`. `weight_i` combines connectivity (neighbor count, median link quality), energy and opt-out (weight 0). This rotates duty in proportion to weight with no messages.
3. **Carrier-detect cascade.** Rank 1 announces in slot 0 of the window. If others' CAD sees no preamble in slot 0, rank 2 takes slot 1, and so on, up to `k` ranks. This tolerates neighbors having slightly different candidate sets or a missing custodian.
4. **Self-selected start times.** Within the window, nodes with data pick their own TX offsets (jittered, CAD/LBT before TX) and the custodian collects uplinks and serves sync for that window.
5. **Continuity.** The next custodian reconciles with the previous one at the window boundary (index-first, cheap), so the area's store follows the duty.

Trade-offs vs. election:

| | Standing anchor (election, §2) | Duty roster (§4b) |
|---|---|---|
| Messages to choose a leader | Few, only on change | None (deterministic from neighbor set) |
| Leaf power | Leaves sleep; anchor stays awake | Everyone wakes each window; custodian awake longer only for its window |
| Fairness / battery spread | Via duty-share decay | Built in, proportional to weight |
| Needs time alignment | Loose | Window alignment required (drift budget) |
| Store continuity | Stable at one node | Hand-off every rotation (bounded, index-first) |
| Inconsistent neighbor views | N/A | Handled by CAD cascade with `k` ranks |
| Best fit | Areas with mains/rooftop nodes, many sleeping leaves | Peer groups of similar devices with no infrastructure (handhelds, vehicles) |

Proposal: support both, selected per neighborhood by policy. Fixed/pinned anchors take precedence; where none exist, use the duty roster for peer groups and fall back to election when window alignment cannot be maintained.

## 5. Verification

Quint: liveness (eventually ≥1 anchor per connected component), bounded anchors per neighborhood, no flapping under stable scores, handoff loses no records. Kani: FSM transition legality, score/tie-break determinism, timer bounds. Simulator: zero-infra scenarios (handhelds only), anchor loss, rotation; report anchors over time, election latency, flaps, and data loss across handoff.

## 6. Open questions

1. Default redundancy `k`: 1 (minimal airtime) or 2 (resilience)?
2. ~~Battery handhelds auto-anchor?~~ Decided: automatic, opt-out, demote-and-forward on low battery (§4a).
3. Score inputs: which are mandatory vs. optional (e.g., is height/GNSS used)?
4. Should election be per scope/channel or per area only?
5. Duty roster: window period/length defaults, `k` cascade depth, and how the candidate set is agreed (heard in last epoch? beacon-advertised roster?).
6. Mode selection: when does a neighborhood switch between election and duty roster?
