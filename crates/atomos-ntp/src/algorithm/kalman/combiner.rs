// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Adopted from ntp-proto 1.9.0's `src/algorithm/kalman/combiner.rs`, which it
//! follows no longer: Statime replaced that algorithm by statime-algo's
//! (decision 0153 item 12); what atomos changed from it is in the crate's
//! `ATTRIBUTION.md`.
//!
//! The selected sources combined into one estimate, each weighted by its
//! uncertainty, and the leap second they announce by majority.

use std::collections::BTreeMap;

use super::source::FilterState;
use super::{AlgorithmConfiguration, SourceSnapshot};
use crate::configuration::Origin;
use crate::packet::LeapIndicator;
use crate::time::SignedDuration;

/// The combined estimate.
pub(super) struct Combine<Index: Copy> {
    /// The estimate.
    pub(super) estimate: FilterState,
    /// The sources it is made of, the most certain first.
    pub(super) sources: Vec<Index>,
    /// The shortest round trip to a reference among them.
    pub(super) delay: SignedDuration,
    /// The leap second a majority of the operators announces; no warning
    /// without a majority.
    pub(super) leap_indicator: LeapIndicator,
}

/// The leap second a strict majority of the operators that speak of leap
/// seconds announces, and no warning without one (decision 0207: agreement
/// is counted per operator, not per server). An operator says what a
/// strict majority of its selected sources says, and is undecided where
/// they are split -- counted, so that it is no vote for a leap second; a
/// source that says nothing of leap seconds (`Unknown`: the hypervisor's
/// clock, which carries none) is not counted at all.
fn vote_leap<Index: Copy>(selection: &[SourceSnapshot<Index>]) -> LeapIndicator {
    let mut by_origin: BTreeMap<Origin, Vec<Option<LeapIndicator>>> = BTreeMap::new();
    for snapshot in selection {
        if speaks(snapshot.leap_indicator) {
            by_origin
                .entry(snapshot.origin)
                .or_default()
                .push(Some(snapshot.leap_indicator));
        }
    }
    let votes: Vec<Option<LeapIndicator>> = by_origin.values().map(|said| majority(said)).collect();
    majority(&votes).unwrap_or(LeapIndicator::NoWarning)
}

/// Whether `indicator` says anything of a leap second: the selection
/// takes no unsynchronised source, and `Unknown` says nothing.
const fn speaks(indicator: LeapIndicator) -> bool {
    matches!(
        indicator,
        LeapIndicator::NoWarning | LeapIndicator::Leap59 | LeapIndicator::Leap61
    )
}

/// The indicator more than half of `said` says, an undecided one (`None`)
/// counted against every indicator.
fn majority(said: &[Option<LeapIndicator>]) -> Option<LeapIndicator> {
    [
        LeapIndicator::NoWarning,
        LeapIndicator::Leap59,
        LeapIndicator::Leap61,
    ]
    .into_iter()
    .find(|indicator| {
        said.iter()
            .filter(|vote| **vote == Some(*indicator))
            .count()
            * 2
            > said.len()
    })
}

/// The selection combined, the leap second voted by `voters` -- every
/// source that agrees, those that only vouch for the time among them, so
/// that one operator giving the time alone never decides a leap; none where
/// nothing was selected.
pub(super) fn combine<Index: Copy>(
    selection: &[SourceSnapshot<Index>],
    voters: &[SourceSnapshot<Index>],
    algorithm: &AlgorithmConfiguration,
) -> Option<Combine<Index>> {
    let first = selection.first()?;
    let estimate_of = |snapshot: &SourceSnapshot<Index>| {
        if algorithm.ignore_server_dispersion {
            snapshot.state
        } else {
            snapshot
                .state
                .add_server_dispersion(snapshot.source_uncertainty.to_seconds())
        }
    };
    let mut estimate = estimate_of(first);
    let mut used = vec![(first.index, estimate.uncertainty.determinant())];
    for snapshot in &selection[1..] {
        let source_estimate = estimate_of(snapshot);
        used.push((snapshot.index, source_estimate.uncertainty.determinant()));
        estimate = estimate.merge(&source_estimate);
    }
    used.sort_by(|one, other| one.1.total_cmp(&other.1));
    let delay = selection
        .iter()
        .map(|snapshot| SignedDuration::from_seconds(snapshot.delay) + snapshot.source_delay)
        .min()
        .unwrap_or(SignedDuration::MAX);
    Some(Combine {
        estimate,
        sources: used.into_iter().map(|(index, _)| index).collect(),
        delay,
        leap_indicator: vote_leap(voters),
    })
}

#[cfg(test)]
mod tests {
    use super::{combine, vote_leap};
    use crate::algorithm::kalman::matrix::{Matrix, Vector};
    use crate::algorithm::kalman::source::FilterState;
    use crate::algorithm::kalman::{AlgorithmConfiguration, SourceSnapshot};
    use crate::configuration::{Operator, Origin};
    use crate::packet::LeapIndicator;
    use crate::time::{SignedDuration, Timestamp};

    fn snapshot(
        index: usize,
        offset: f64,
        variance: f64,
        leap: LeapIndicator,
    ) -> SourceSnapshot<usize> {
        SourceSnapshot {
            index,
            origin: Origin::Server(Operator(u32::try_from(index).expect("few"))),
            state: FilterState {
                state: Vector::new_vector([offset, 0.0]),
                uncertainty: Matrix::new([[variance, 0.0], [0.0, 1e-12]]),
                time: Timestamp::default(),
            },
            wander: 0.0,
            delay: 0.01,
            source_uncertainty: SignedDuration::from_seconds(0.001),
            source_delay: SignedDuration::from_seconds(0.002),
            leap_indicator: leap,
            last_update: Timestamp::default(),
            starting: false,
        }
    }

    /// Verifies: REQ-TIME-243. Technique: partition. Oracle: specification.
    #[test]
    fn the_more_certain_source_weighs_more_and_comes_first() {
        let selection = [
            snapshot(0, 1.0, 1e-2, LeapIndicator::NoWarning),
            snapshot(1, 0.0, 1e-6, LeapIndicator::NoWarning),
        ];
        let combined =
            combine(&selection, &selection, &AlgorithmConfiguration::default()).expect("combined");
        assert_eq!(combined.sources, [1, 0]);
        assert!(
            combined.estimate.offset() < 0.01,
            "{}",
            combined.estimate.offset()
        );
        assert!((combined.delay.to_seconds() - 0.012).abs() < 1e-6);
        assert_eq!(combined.leap_indicator, LeapIndicator::NoWarning);
        let ignoring = AlgorithmConfiguration {
            ignore_server_dispersion: true,
            ..AlgorithmConfiguration::default()
        };
        let without = combine(&selection, &selection, &ignoring).expect("combined");
        assert!(without.estimate.offset_variance() < combined.estimate.offset_variance());
        assert!(combine::<usize>(&[], &[], &ignoring).is_none());
    }

    /// Verifies: REQ-TIME-12, REQ-TIME-18, REQ-TIME-39. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_leap_second_is_announced_by_majority_alone() {
        use LeapIndicator::{Leap59, Leap61, NoWarning, Unknown, Unsynchronised};

        let leap = |indicators: &[LeapIndicator]| {
            let selection: Vec<_> = indicators
                .iter()
                .enumerate()
                .map(|(index, indicator)| snapshot(index, 0.0, 1e-6, *indicator))
                .collect();
            vote_leap(&selection)
        };
        assert_eq!(leap(&[Leap61, Leap61, NoWarning]), Leap61);
        assert_eq!(leap(&[Leap59, Leap59, Unknown]), Leap59);
        // No majority, no leap second: the clock is told there is none.
        assert_eq!(leap(&[Leap61, NoWarning]), NoWarning);
        assert_eq!(leap(&[NoWarning, Unknown]), NoWarning);
        // Nobody that speaks of leap seconds: none.
        assert_eq!(leap(&[Unknown, Unsynchronised]), NoWarning);
        assert_eq!(leap(&[]), NoWarning);
    }

    /// Verifies: REQ-TIME-12, REQ-TIME-38, REQ-TIME-39. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_leap_second_is_voted_once_per_operator() {
        use LeapIndicator::{Leap61, NoWarning, Unknown};

        let of = |origin, indicator| SourceSnapshot {
            origin,
            ..snapshot(0, 0.0, 1e-6, indicator)
        };
        let ptb = Origin::Server(Operator(1));
        let netnod = Origin::Server(Operator(2));
        let timenl = Origin::Server(Operator(3));
        // Two servers of one operator against another operator: one vote
        // each, and no majority -- not two to one.
        assert_eq!(
            vote_leap(&[of(ptb, Leap61), of(ptb, Leap61), of(netnod, NoWarning)]),
            NoWarning
        );
        // Two operators against one, however many servers the one has.
        assert_eq!(
            vote_leap(&[
                of(ptb, Leap61),
                of(netnod, Leap61),
                of(timenl, NoWarning),
                of(timenl, NoWarning),
            ]),
            Leap61
        );
        // An operator whose servers are split is undecided, and counted:
        // one operator announcing among three is no majority.
        assert_eq!(
            vote_leap(&[
                of(ptb, Leap61),
                of(netnod, Leap61),
                of(netnod, NoWarning),
                of(timenl, Leap61),
                of(timenl, NoWarning),
            ]),
            NoWarning
        );
        // The hypervisor's clock says nothing of leap seconds and is not
        // counted: one operator beside it decides.
        assert_eq!(
            vote_leap(&[of(ptb, Leap61), of(Origin::Hypervisor, Unknown)]),
            Leap61
        );
    }
}
