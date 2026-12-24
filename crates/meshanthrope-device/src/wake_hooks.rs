//! Quiet-wake piggyback hook scheduler (`Overlap` + `PostWake`, aging `< 255`, headroom safety
//! margin, and exempt `per_wake_budget_us` enforcement) re-exported from [`miser::wake_hooks`].

pub use miser::wake_hooks::{
    required_headroom_for_budget, HookList, HookOutcome, HookSpec, HookStats, WakePhase, WakePlan,
    WakeQueue, WakeScheduler, MAX_AGED_PRIORITY,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_plan_aging_round_robin_exempt_budget_and_overrun_suspension() {
        let mut sched = WakeScheduler::<4>::new(1_800, 1_000);
        assert!(sched.register(HookSpec {
            id: 1,
            priority: 128,
            phase: WakePhase::PostWake,
            interval_ms: 10_000,
            budget_us: 1_500,
            min_radio_headroom_us: 1_500,
            max_overruns: 2,
        }));
        assert!(!sched.register(HookSpec {
            id: 1,
            priority: 200,
            phase: WakePhase::PostWake,
            interval_ms: 10_000,
            budget_us: 500,
            min_radio_headroom_us: 500,
            max_overruns: 2,
        }));
        assert!(sched.register(HookSpec {
            id: 2,
            priority: 128,
            phase: WakePhase::PostWake,
            interval_ms: 10_000,
            budget_us: 1_200,
            min_radio_headroom_us: 0,
            max_overruns: 2,
        }));
        assert!(sched.register(HookSpec {
            id: 3,
            priority: 200,
            phase: WakePhase::Overlap,
            interval_ms: 10_000,
            budget_us: 800,
            min_radio_headroom_us: 1_500,
            max_overruns: 2,
        }));

        let p = sched.plan_wake(10_000, 0, Some(2_000));
        assert_eq!(p.overlap.len(), 1);
        assert_eq!(p.overlap.get(0), Some(3));
        assert_eq!(p.post_wake.len(), 1);
        assert_eq!(p.post_wake.get(0), Some(2));
        assert_eq!(p.skipped_headroom, 1);
        assert_eq!(sched.stats(1).unwrap().skipped_headroom, 1);

        assert_eq!(
            sched.record_completion(2, 10_000, 2_000),
            HookOutcome::Overran
        );
        assert_eq!(
            sched.record_completion(2, 20_000, 2_000),
            HookOutcome::Suspended
        );
        assert!(sched.stats(2).unwrap().suspended);
        assert!(sched.unsuspend(2));
        assert!(!sched.stats(2).unwrap().suspended);

        sched.reset();
        assert!(sched.is_empty());
    }
}
