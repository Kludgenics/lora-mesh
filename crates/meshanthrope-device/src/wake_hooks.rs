//! Budgeted wake-hook scheduling with sleep-entry headroom and overrun suspension.

/// Execution phase within a wake cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WakePhase {
    PreSleep = 0,
    PostWake = 1,
    IdleMaintenance = 2,
}

/// Static declaration for a periodic wake hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookSpec {
    pub id: u8,
    pub phase: WakePhase,
    pub budget_us: u32,
    pub max_overruns: u8,
}

/// Result recorded for an individual wake hook invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookOutcome {
    Completed,
    Overran,
    Suspended,
    SkippedBudget,
}

/// Per-hook execution statistics owned by [`WakeScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookStats {
    pub runs: u32,
    pub overruns: u8,
    pub suspended: bool,
    pub max_elapsed_us: u32,
}

impl HookStats {
    pub const EMPTY: Self = Self {
        runs: 0,
        overruns: 0,
        suspended: false,
        max_elapsed_us: 0,
    };
}

/// Fixed-capacity ordered list of hook identifiers selected for a wake cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeQueue<const N: usize> {
    ids: [u8; N],
    len: usize,
}

impl<const N: usize> Default for WakeQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> WakeQueue<N> {
    pub const fn new() -> Self {
        Self {
            ids: [0; N],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push(&mut self, id: u8) -> bool {
        if self.len >= N {
            return false;
        }
        self.ids[self.len] = id;
        self.len += 1;
        true
    }

    pub fn get(&self, idx: usize) -> Option<u8> {
        if idx < self.len {
            Some(self.ids[idx])
        } else {
            None
        }
    }
}

/// Output plan produced by [`WakeScheduler::plan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakePlan<const N: usize> {
    pub queue: WakeQueue<N>,
    pub reserved_us: u32,
    pub skipped_budget: u8,
    pub skipped_suspended: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HookEntry {
    active: bool,
    spec: HookSpec,
    stats: HookStats,
}

impl HookEntry {
    const EMPTY: Self = Self {
        active: false,
        spec: HookSpec {
            id: 0,
            phase: WakePhase::IdleMaintenance,
            budget_us: 0,
            max_overruns: 1,
        },
        stats: HookStats::EMPTY,
    };
}

/// Budgeted wake-hook scheduler reserving sleep-entry headroom and suspending runaway hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeScheduler<const N: usize> {
    sleep_headroom_us: u32,
    entries: [HookEntry; N],
}

impl<const N: usize> WakeScheduler<N> {
    pub const fn new(sleep_headroom_us: u32) -> Self {
        Self {
            sleep_headroom_us,
            entries: [HookEntry::EMPTY; N],
        }
    }

    pub const fn sleep_headroom_us(&self) -> u32 {
        self.sleep_headroom_us
    }

    /// Registers or replaces a wake hook spec. Returns `false` if the table is full.
    pub fn register(&mut self, spec: HookSpec) -> bool {
        let max_overruns = if spec.max_overruns == 0 {
            1
        } else {
            spec.max_overruns
        };
        let normalized = HookSpec {
            max_overruns,
            ..spec
        };
        let mut i = 0usize;
        while i < N {
            if self.entries[i].active && self.entries[i].spec.id == normalized.id {
                self.entries[i].spec = normalized;
                return true;
            }
            i += 1;
        }
        let mut j = 0usize;
        while j < N {
            if !self.entries[j].active {
                self.entries[j] = HookEntry {
                    active: true,
                    spec: normalized,
                    stats: HookStats::EMPTY,
                };
                return true;
            }
            j += 1;
        }
        false
    }

    /// Plans hooks for `phase`, guaranteeing `sleep_headroom_us` remains unused.
    pub fn plan(&self, phase: WakePhase, available_us: u32) -> WakePlan<N> {
        let usable_us = available_us.saturating_sub(self.sleep_headroom_us);
        let mut reserved_us: u32 = 0;
        let mut queue = WakeQueue::<N>::new();
        let mut skipped_budget: u8 = 0;
        let mut skipped_suspended: u8 = 0;

        let mut i = 0usize;
        while i < N {
            let e = self.entries[i];
            if e.active && e.spec.phase == phase {
                if e.stats.suspended {
                    skipped_suspended = skipped_suspended.saturating_add(1);
                } else if reserved_us.saturating_add(e.spec.budget_us) <= usable_us {
                    let _ = queue.push(e.spec.id);
                    reserved_us = reserved_us.saturating_add(e.spec.budget_us);
                } else {
                    skipped_budget = skipped_budget.saturating_add(1);
                }
            }
            i += 1;
        }

        WakePlan {
            queue,
            reserved_us,
            skipped_budget,
            skipped_suspended,
        }
    }

    /// Records completion time for hook `id`, suspending it once `overruns >= max_overruns`.
    pub fn complete(&mut self, id: u8, elapsed_us: u32) -> HookOutcome {
        let mut i = 0usize;
        while i < N {
            if self.entries[i].active && self.entries[i].spec.id == id {
                let e = &mut self.entries[i];
                e.stats.runs = e.stats.runs.saturating_add(1);
                if elapsed_us > e.stats.max_elapsed_us {
                    e.stats.max_elapsed_us = elapsed_us;
                }
                if elapsed_us > e.spec.budget_us {
                    e.stats.overruns = e.stats.overruns.saturating_add(1);
                    if e.stats.overruns >= e.spec.max_overruns {
                        e.stats.suspended = true;
                        return HookOutcome::Suspended;
                    }
                    return HookOutcome::Overran;
                }
                return HookOutcome::Completed;
            }
            i += 1;
        }
        HookOutcome::SkippedBudget
    }

    pub fn stats(&self, id: u8) -> Option<HookStats> {
        let mut i = 0usize;
        while i < N {
            if self.entries[i].active && self.entries[i].spec.id == id {
                return Some(self.entries[i].stats);
            }
            i += 1;
        }
        None
    }

    pub fn unsuspend(&mut self, id: u8) -> bool {
        let mut i = 0usize;
        while i < N {
            if self.entries[i].active && self.entries[i].spec.id == id {
                self.entries[i].stats.suspended = false;
                self.entries[i].stats.overruns = 0;
                return true;
            }
            i += 1;
        }
        false
    }

    /// Clears all registered wake hooks and accumulated runtime stats.
    pub fn reset(&mut self) {
        self.entries = [HookEntry::EMPTY; N];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_scheduler_reserves_headroom_and_suspends_overrunning_hook() {
        let mut sched = WakeScheduler::<4>::new(200);
        assert!(sched.register(HookSpec {
            id: 1,
            phase: WakePhase::PreSleep,
            budget_us: 300,
            max_overruns: 2,
        }));
        assert!(sched.register(HookSpec {
            id: 2,
            phase: WakePhase::PreSleep,
            budget_us: 600,
            max_overruns: 2,
        }));
        let plan = sched.plan(WakePhase::PreSleep, 1_000);
        assert_eq!(plan.reserved_us, 300);
        assert_eq!(plan.queue.len(), 1);
        assert_eq!(plan.skipped_budget, 1);

        assert_eq!(sched.complete(1, 350), HookOutcome::Overran);
        assert_eq!(sched.complete(1, 400), HookOutcome::Suspended);
        let plan2 = sched.plan(WakePhase::PreSleep, 1_000);
        assert_eq!(plan2.skipped_suspended, 1);
        assert!(sched.unsuspend(1));
        assert_eq!(sched.plan(WakePhase::PreSleep, 1_000).queue.len(), 1);

        // Table-full register, unknown complete, and reset().
        assert!(sched.register(HookSpec {
            id: 3,
            phase: WakePhase::PostWake,
            budget_us: 100,
            max_overruns: 1,
        }));
        assert!(sched.register(HookSpec {
            id: 4,
            phase: WakePhase::PostWake,
            budget_us: 100,
            max_overruns: 1,
        }));
        assert!(!sched.register(HookSpec {
            id: 5,
            phase: WakePhase::PostWake,
            budget_us: 100,
            max_overruns: 1,
        }));
        assert_eq!(sched.complete(99, 10), HookOutcome::SkippedBudget);
        sched.reset();
        assert_eq!(sched.stats(1), None);
        assert_eq!(sched.plan(WakePhase::PreSleep, 1_000).queue.len(), 0);
    }
}
