// SPDX-License-Identifier: Apache-2.0

//! proptest's own sampler of a range of floats, characterised: the defect
//! that §5d rule 34 and `atomos_testkit::floats` exist for
//! ([measurement 0361]). proptest 1.12.0 counts the steps of a range
//! whose lower bound is the lesser in magnitude down from the upper bound,
//! and its debug assertion compares the overshoot below the lower bound,
//! positive, with that negative step, so it fails at every draw that lands
//! there (`src/num/float_samplers.rs`, line 139; a panic places it at line
//! 499 for an `f32`). The range of the three floats from `1.0 - 2^-24` to
//! `1.0 + 2^-23` lands there at one draw in eight; a deterministic runner
//! meets it at its fourth draw.
//!
//! This file is the one place a property test's range of floats reaches
//! proptest's sampler: §5d rule 34 names it as its one exemption (the
//! coordinator, 2026-12-24). Its test holds while the defect does. **When it
//! fails because no draw panicked,** the proptest release the lock holds
//! carries the fix (proptest issue 683, pull request 684): remove §5d rule
//! 34, its conformance rule (`atomos-conformance`'s `float_ranges`),
//! `atomos_testkit::floats` and this file, and draw floats from proptest's
//! ranges again (roadmap M0.396).
//!
//! The test exists in a build with debug assertions alone, every test build
//! of the tiers: without them proptest clamps the draw and asserts nothing,
//! and there is no defect to see.
//!
//! [measurement 0361]: ../../../docs/measurements/0361-proptest-s-sampler-of-a-float-range.md

#![cfg(debug_assertions)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

/// Draws enough for the defect to show many times over: one draw in eight
/// meets it, so a thousand draws pass it by at (7/8)^1000, about 10^-58.
const DRAWS: usize = 1000;

#[test]
#[should_panic(expected = "assertion failed: self.low - result < initial.step")]
fn proptest_s_sampler_of_a_float_range_fails_its_own_assertion_while_its_defect_holds() {
    let (low, high) = (1.0_f32.next_down(), 1.0 + f32::EPSILON);
    let mut runner = TestRunner::deterministic();
    for _ in 0..DRAWS {
        let value = (low..=high)
            .new_tree(&mut runner)
            .unwrap_or_else(|why| panic!("no value: {why}"))
            .current();
        assert!((low..=high).contains(&value), "{value} of {low}..={high}");
    }
    panic!(
        "proptest's sampler drew {DRAWS} floats of {low}..={high} without failing its own \
         assertion: the release the lock holds carries the fix of proptest issue 683; remove \
         \u{a7}5d rule 34, its conformance rule, atomos_testkit::floats and this test \
         (measurement 0361, roadmap M0.396)"
    );
}
