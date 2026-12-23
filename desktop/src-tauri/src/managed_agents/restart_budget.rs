//! Bounded retry policy for an unexpectedly exited auto-start runtime.
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(15 * 60);
const LIMIT: usize = 5;

#[derive(Default)]
pub(super) struct RestartBudget {
    pending: bool,
    attempts: VecDeque<Instant>,
    next: Option<Instant>,
}

impl RestartBudget {
    pub(super) fn unexpected_exit(&mut self, now: Instant) {
        self.prune(now);
        self.pending = true;
        self.next = Some(now + Duration::from_secs((2 << self.attempts.len().min(4)).min(30)));
    }

    pub(super) fn due(&mut self, now: Instant) -> bool {
        self.prune(now);
        self.pending && self.attempts.len() < LIMIT && self.next.is_some_and(|at| now >= at)
    }

    pub(super) fn attempted(&mut self, now: Instant, success: bool) {
        self.prune(now);
        self.attempts.push_back(now);
        self.pending = !success;
        if !success {
            self.unexpected_exit(now);
        }
    }

    fn prune(&mut self, now: Instant) {
        while self
            .attempts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= WINDOW)
        {
            self.attempts.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_waits_for_backoff_and_success_stops_retrying() {
        let now = Instant::now();
        let mut budget = RestartBudget::default();
        assert!(!budget.due(now));
        budget.unexpected_exit(now);
        assert!(!budget.due(now));
        assert!(budget.due(now + Duration::from_secs(2)));
        budget.attempted(now + Duration::from_secs(2), true);
        assert!(!budget.due(now + WINDOW));
    }

    #[test]
    fn repeated_failures_are_bounded_and_eventually_retry() {
        let started = Instant::now();
        let mut now = started;
        let mut budget = RestartBudget::default();
        budget.unexpected_exit(now);
        for _ in 0..LIMIT {
            now += Duration::from_secs(31);
            assert!(budget.due(now));
            budget.attempted(now, false);
        }
        assert!(!budget.due(now + Duration::from_secs(31)));
        assert!(budget.due(started + WINDOW + Duration::from_secs(31)));
    }

    #[test]
    fn a_later_crash_preserves_the_recent_restart_budget() {
        let now = Instant::now();
        let mut budget = RestartBudget::default();
        budget.unexpected_exit(now);
        budget.attempted(now + Duration::from_secs(2), true);
        budget.unexpected_exit(now + Duration::from_secs(3));
        assert!(!budget.due(now + Duration::from_secs(6)));
        assert!(budget.due(now + Duration::from_secs(7)));
    }
}
