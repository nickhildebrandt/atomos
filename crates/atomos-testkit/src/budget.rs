// SPDX-License-Identifier: Apache-2.0

//! A performance budget's trial in a `harness = false` target (CONTRIBUTING
//! §5d rule 45): judged in every build but the one measured for coverage,
//! and listed as ignored there -- what
//! `#[cfg_attr(coverage, ignore = "a performance budget: judged in a build
//! not measured for coverage")]` does for a test of libtest's own harness
//! (§5d rule 33).
//!
//! In the build measured for coverage every counter the code passes is
//! processor time of its own: what a budget counts there is the
//! measurement's work beside the code's, and the libraries of C it does not
//! instrument weigh less beside it, so that a share of two processes' times
//! is no longer the shipped programs' share (measurement 0195, its appendix
//! of 2026-12-24). The code's lines are covered by the tests of its behaviour.

use atomos_test_harness::{Failed, Trial};

/// The trial of the performance budget `name`, which `check` judges: run
/// in every build but the one measured for coverage, and ignored there.
pub fn trial(name: &str, check: impl FnOnce() -> Result<(), Failed> + Send + 'static) -> Trial {
    Trial::test(name, check).with_ignored_flag(cfg!(coverage))
}

#[cfg(test)]
mod tests {
    use super::trial;

    /// Verifies: REQ-CI-619. Technique: partition (this build, measured for
    /// coverage or not). Oracle: specification -- §5d rule 45, a budget is
    /// judged in every build but the one measured for coverage.
    #[test]
    fn a_budget_is_judged_in_every_build_but_the_one_measured_for_coverage() {
        let budget = trial("the_start_keeps_its_budget", || Ok(()));
        assert_eq!(budget.name(), "the_start_keeps_its_budget");
        #[cfg(coverage)]
        assert!(
            budget.has_ignored_flag(),
            "a budget run in the build measured for coverage"
        );
        #[cfg(not(coverage))]
        assert!(
            !budget.has_ignored_flag(),
            "a budget ignored in a build not measured for coverage"
        );
    }
}
