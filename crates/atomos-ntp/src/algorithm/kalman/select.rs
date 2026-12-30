// SPDX-License-Identifier: Apache-2.0
//
// Follows ntp-proto 1.9.0's src/algorithm/kalman/select.rs by the ntpd-rs
// contributors (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0
// OR MIT (ATTRIBUTION.md).

//! The selection: which sources agree on the time, counted by operator.
//!
//! Each usable source stands for an interval its time lies in, its offset
//! give or take its uncertainty and part of its round trip. atomos counts
//! **operators**, not servers (the owner's quorum rule of 2026-12-20,
//! decision 0207): two servers of one operator share their fate, so an
//! operator is one interval, the intersection of its servers' -- every
//! server of an honest operator holds the true time, so their intersection
//! does too, and an operator whose servers do not meet has none and counts
//! as wrong.
//!
//! How operators agree depends on whether the clock is set ([`Agreement`],
//! decision 0207 as amended 2026-12-30):
//!
//! - **While it is not set** -- the first step, which takes the whole
//!   offset -- each source stands for its *correctness interval*, which an
//!   honest server's time lies in: its offset give or take half its round
//!   trip (RFC 5905 sections 8 and 10: however unevenly the delay falls on
//!   the way there and back), what its estimate has grown less sure of
//!   since it measured, and the server's own root distance ([`correctness`]).
//!   A source whose interval's half is over
//!   [`AlgorithmConfiguration::maximum_source_uncertainty`] takes no part
//!   ([`distant`], [`left_out`]): an interval that wide agrees with any
//!   liar's. The operators agree by Marzullo's algorithm: the most whose
//!   intervals share one time, where they are a strict majority, and the
//!   clock is stepped to a time within what they share ([`Agreed::held`]).
//!   Two honest operators agree whatever their round trips -- each interval
//!   holds the true time -- and a liar agreeing with an honest operator
//!   moves the step no further than that operator's own interval, its
//!   half at most that bound from the operator's centre. RFC
//!   5905's count of centres refused exactly such pairs: two operators
//!   whose round trips differ, an asymmetric path putting the farther one's
//!   centre outside the closer one's interval, and the clock waited a poll
//!   or more.
//! - **Once it is set** -- only slews follow -- RFC 5905's clock select
//!   (section 11.2.1, after Marzullo), over intervals of
//!   [`AlgorithmConfiguration::range_statistical_weight`] standard
//!   deviations and [`AlgorithmConfiguration::range_delay_weight`] of the
//!   round trip: allowing for `f` wrong operators of `m`, from nought up
//!   while `2f < m`, it seeks the lowest point where `m - f` intervals
//!   overlap and the highest, and takes that span where it holds no more
//!   than `f` centres short of it. The operators whose centre lies in it
//!   survive, with all their servers. A filter that has settled knows its
//!   offset to far less than its path's asymmetry, which its own interval
//!   no longer holds; the centres bound what a liar steers. The slews after
//!   the step keep that bound, not the step's.
//!
//! Either way the clock is stepped or steered only where the operators that
//! agree are a strict majority of the operators among the candidates and at
//! least
//! [`Synchronisation::agreeing_operators`] known operators -- the servers
//! of none known ([`Origin::Unattributed`]) one voice among the candidates
//! where known operators are written, never one of that quorum; where none
//! is, each a voice of its own, and
//! [`Synchronisation::agreeing_unattributed`] of them the quorum -- or
//! where the hypervisor's clock is among them, which is enough alone on a
//! virtual machine and is still outvoted by a majority of operators.
//!
//! Upstream sweeps for the one point the most intervals overlap at and
//! takes the first stretch with the most, which counts two servers of one
//! operator twice and, where two stretches tie, takes whichever is further
//! left -- possibly a liar's whose interval only touches an honest one --
//! and steers to its sources' mean, which may lie outside it. Once the
//! clock is set, RFC 5905's span with its count of centres outside refuses
//! that case. Before, a tie is taken at its lowest stretch, as upstream
//! takes it: where a majority shares each tied stretch, each holds an
//! honest operator, and the step held within the stretch stays within that
//! operator's interval, while refusing a tie let one liar of three, placed
//! beside one honest interval, keep the clock from being set at all.

use std::collections::BTreeMap;

use super::{AlgorithmConfiguration, SourceSnapshot};
use crate::configuration::{Origin, Synchronisation};

/// Which part of an interval an edge is. At the same time a start sorts
/// first and an end last, so that intervals that touch overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Edge {
    /// The interval opens.
    Start,
    /// Its centre.
    Centre,
    /// It closes.
    End,
}

/// An operator's interval: the intersection of its servers', where they
/// meet.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Interval {
    /// Its lower bound.
    low: f64,
    /// Its upper bound.
    high: f64,
}

impl Interval {
    /// Its centre.
    fn centre(self) -> f64 {
        self.low.midpoint(self.high)
    }

    /// Whether it holds the whole of `other`.
    fn holds(self, other: Self) -> bool {
        self.low <= other.low && other.high <= self.high
    }
}

/// How operators agree, by whether the clock is set (the module's doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Agreement {
    /// Before the first step: Marzullo's, over correctness intervals, the
    /// step held within the time shared.
    Intersection,
    /// Once the clock is set: RFC 5905's, with its count of centres.
    Midpoints,
}

/// What the operators that agree agreed on.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Agreed<Index: Copy> {
    /// Their sources, all of each operator's.
    pub(super) sources: Vec<SourceSnapshot<Index>>,
    /// The time every one of them holds possible, which a step lands in:
    /// under [`Agreement::Intersection`] alone, as under
    /// [`Agreement::Midpoints`] every centre lies in the span already.
    shared: Option<Interval>,
}

impl<Index: Copy> Agreed<Index> {
    /// The offset `estimated` held within the time the operators share:
    /// their sources' mean, weighted by their uncertainties, may lie
    /// outside it where one interval is far narrower than another -- and a
    /// liar's may be as narrow as it likes.
    pub(super) fn held(&self, estimated: f64) -> f64 {
        self.shared.map_or(estimated, |shared| {
            estimated.max(shared.low).min(shared.high)
        })
    }
}

/// Half a source's correctness interval, in seconds: half its round trip,
/// which an honest server's offset lies within however unevenly the delay
/// falls (RFC 5905 sections 8 and 10, lambda's `delta / 2`); and what its
/// estimate is less sure of beyond that -- a starting filter's variance is
/// that half round trip's square, grown by the time since it measured --
/// at [`AlgorithmConfiguration::range_statistical_weight`] standard
/// deviations, added, not merged, as a clock's drift since adds to a
/// path's asymmetry; and the server's own distance from its reference,
/// half its root delay and its root dispersion (lambda's `epsilon`, the
/// root synchronisation distance of section 11.2.1). A settled filter's
/// estimate, surer than half its round trip, is given that half alone: no
/// average takes away a path's asymmetry. The hypervisor's clock, whose
/// round trip stands for four times its accuracy, is given twice that.
fn correctness<Index: Copy>(
    algorithm: &AlgorithmConfiguration,
    snapshot: &SourceSnapshot<Index>,
) -> f64 {
    let half = snapshot.delay / 2.0;
    let beyond = (snapshot.state.offset_variance() - half * half)
        .max(0.0)
        .sqrt();
    half + beyond * algorithm.range_statistical_weight
        + snapshot.source_delay.to_seconds() / 2.0
        + snapshot.source_uncertainty.to_seconds()
}

/// Half a source's interval once the clock is set, in seconds:
/// [`AlgorithmConfiguration::range_statistical_weight`] standard deviations
/// and [`AlgorithmConfiguration::range_delay_weight`] of its round trip.
fn range<Index: Copy>(algorithm: &AlgorithmConfiguration, snapshot: &SourceSnapshot<Index>) -> f64 {
    snapshot.offset_uncertainty() * algorithm.range_statistical_weight
        + snapshot.delay * algorithm.range_delay_weight
}

/// Whether a source may take part in a selection at all, either way: its
/// server synchronised, and its interval once the clock is set within
/// [`AlgorithmConfiguration::maximum_source_uncertainty`] (REQ-TIME-220).
fn eligible<Index: Copy>(
    algorithm: &AlgorithmConfiguration,
    snapshot: &SourceSnapshot<Index>,
) -> bool {
    range(algorithm, snapshot) <= algorithm.maximum_source_uncertainty
        && snapshot.leap_indicator.is_synchronised()
}

/// Whether a source eligible is left out before the first step: its
/// correctness interval's half over
/// [`AlgorithmConfiguration::maximum_source_uncertainty`]. Nothing else
/// bounds a server's own root distance, which an answer may say is up to
/// 65,536 s, and an interval that wide agrees with any liar's (decision
/// 0207, amended 2026-12-30): left out, no interval that votes is wider
/// than that bound, nor is the step's distance from an honest operator's
/// centre.
fn distant<Index: Copy>(
    algorithm: &AlgorithmConfiguration,
    snapshot: &SourceSnapshot<Index>,
) -> bool {
    correctness(algorithm, snapshot) > algorithm.maximum_source_uncertainty
}

/// The sources among `candidates` left out before the first step for
/// their distance ([`distant`]), each with its server's root distance, in
/// seconds: what is said where the clock is not set for want of them.
pub(super) fn left_out<Index: Copy>(
    algorithm: &AlgorithmConfiguration,
    candidates: &[SourceSnapshot<Index>],
) -> Vec<(Index, f64)> {
    candidates
        .iter()
        .filter(|snapshot| eligible(algorithm, snapshot) && distant(algorithm, snapshot))
        .map(|snapshot| {
            (
                snapshot.index,
                snapshot.source_delay.to_seconds() / 2.0 + snapshot.source_uncertainty.to_seconds(),
            )
        })
        .collect()
}

/// The stretch of time the most of the `intervals` share, Marzullo's: the
/// lowest where two stretches tie. Without an interval it is the point
/// nought, which no operator holds, so that none agrees.
fn shared(intervals: &[Interval]) -> Interval {
    let mut edges: Vec<(f64, Edge)> = Vec::with_capacity(2 * intervals.len());
    for interval in intervals {
        edges.push((interval.low, Edge::Start));
        edges.push((interval.high, Edge::End));
    }
    edges.sort_by(|one, other| one.0.total_cmp(&other.0).then(one.1.cmp(&other.1)));
    // How many are open, the most so far, and whether the stretch with the
    // most has ended: its first end closes it, and a stretch as deep as it
    // beginning later is a tie, left.
    let (mut open, mut most, mut closed) = (0usize, 0usize, false);
    let (mut low, mut high) = (0.0, 0.0);
    for (time, edge) in edges {
        if edge == Edge::Start {
            open += 1;
            if open > most {
                (most, low, closed) = (open, time, false);
            }
        } else {
            if open == most && !closed {
                (high, closed) = (time, true);
            }
            open = open.saturating_sub(1);
        }
    }
    Interval { low, high }
}

/// The span RFC 5905's clock select finds over the `intervals` of `count`
/// operators, those without one wrong already: the lowest and the highest
/// point where all but `f` overlap, for the least `f` that gives one with
/// no more than `f` wrong or centres outside; none where no `f` below half
/// does. A span of a single point is one, where RFC 5905 asks for more: a
/// clock read directly may have no width to speak of.
fn span(intervals: &[Interval], count: usize) -> Option<Interval> {
    let mut edges: Vec<(f64, Edge)> = Vec::with_capacity(3 * intervals.len());
    for interval in intervals {
        edges.push((interval.low, Edge::Start));
        edges.push((interval.centre(), Edge::Centre));
        edges.push((interval.high, Edge::End));
    }
    edges.sort_by(|one, other| one.0.total_cmp(&other.0).then(one.1.cmp(&other.1)));
    // How many intervals are open after an edge, and whether it is a
    // centre passed.
    let step = |open: &mut usize, edge: Edge, opening: Edge| -> bool {
        match edge {
            Edge::Centre => return true,
            edge if edge == opening => *open += 1,
            _ => *open = open.saturating_sub(1),
        }
        false
    };
    for allowed in (0..count).take_while(|allowed| 2 * allowed < count) {
        let needed = count - allowed;
        let mut outside = count - intervals.len();
        let mut open = 0;
        let mut low = None;
        for &(time, edge) in &edges {
            if step(&mut open, edge, Edge::Start) {
                outside += 1;
            } else if open >= needed {
                low = Some(time);
                break;
            }
        }
        open = 0;
        let mut high = None;
        for &(time, edge) in edges.iter().rev() {
            if step(&mut open, edge, Edge::End) {
                outside += 1;
            } else if open >= needed {
                high = Some(time);
                break;
            }
        }
        // With no more outside than allowed, both bounds were met -- else
        // every centre was passed -- and the lower is no higher: the
        // stretches where `needed` overlap lie between them.
        if outside <= allowed
            && let (Some(low), Some(high)) = (low, high)
        {
            return Some(Interval { low, high });
        }
    }
    None
}

/// Whom a source votes as in the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Voice {
    /// Its origin's voice.
    Of(Origin),
    /// The one voice of every server of no known operator, where known
    /// operators are written.
    Unattributed,
}

/// What the operators that agree on the time agreed on, by `agreement`,
/// where their agreement may set the clock; none where it may not.
pub(super) fn select<Index: Copy>(
    synchronisation: Synchronisation,
    agreement: Agreement,
    algorithm: &AlgorithmConfiguration,
    candidates: &[SourceSnapshot<Index>],
) -> Option<Agreed<Index>> {
    // Which sources take part: the eligible, and before the first step
    // none whose correctness interval is too wide to bound anything.
    let usable: Vec<&SourceSnapshot<Index>> = candidates
        .iter()
        .filter(|snapshot| {
            eligible(algorithm, snapshot)
                && (agreement == Agreement::Midpoints || !distant(algorithm, snapshot))
        })
        .collect();
    let radius = |snapshot: &SourceSnapshot<Index>| match agreement {
        Agreement::Intersection => correctness(algorithm, snapshot),
        Agreement::Midpoints => range(algorithm, snapshot),
    };

    // Whom a source votes as: its origin -- but where known operators are
    // written, the servers of none known are one voice among them, as one
    // operator could stand behind every address; only where none is
    // written is each a voice of its own.
    let voice = |origin: Origin| match origin {
        Origin::Unattributed(_) if synchronisation.agreeing_operators > 0 => Voice::Unattributed,
        origin => Voice::Of(origin),
    };
    // Each voice's interval, the intersection of its servers'; a voice
    // whose servers do not meet has none, and still counts.
    let mut operators: BTreeMap<Voice, Option<Interval>> = BTreeMap::new();
    for snapshot in &usable {
        let radius = radius(snapshot);
        let own = Interval {
            low: snapshot.offset() - radius,
            high: snapshot.offset() + radius,
        };
        operators
            .entry(voice(snapshot.origin))
            .and_modify(|interval| {
                *interval = interval
                    .map(|interval| Interval {
                        low: interval.low.max(own.low),
                        high: interval.high.min(own.high),
                    })
                    .filter(|interval| interval.low <= interval.high);
            })
            .or_insert(Some(own));
    }
    let intervals: Vec<Interval> = operators
        .values()
        .filter_map(|interval| *interval)
        .collect();
    let agreed = match agreement {
        Agreement::Intersection => shared(&intervals),
        Agreement::Midpoints => span(&intervals, operators.len())?,
    };
    // Under the intersection an operator agrees where its interval holds
    // the whole of what is shared -- every one open there holds it, the
    // stretch ending where the first of them ends; under the midpoints
    // where its centre lies in the span.
    let agreeing: Vec<Voice> = operators
        .iter()
        .filter_map(|(origin, interval)| {
            interval
                .filter(|interval| match agreement {
                    Agreement::Intersection => interval.holds(agreed),
                    Agreement::Midpoints => (agreed.low..=agreed.high).contains(&interval.centre()),
                })
                .map(|_| *origin)
        })
        .collect();
    let majority = agreeing.len() * 2 > operators.len();
    // Known operators alone make the quorum: the servers of none known
    // could all be one of them.
    let known = agreeing
        .iter()
        .filter(|voice| matches!(voice, Voice::Of(Origin::Server(_))))
        .count();
    let unattributed = agreeing
        .iter()
        .filter(|voice| matches!(voice, Voice::Of(Origin::Unattributed(_))))
        .count();
    let quorum = (!agreeing.is_empty()
        && known >= synchronisation.agreeing_operators
        && unattributed >= synchronisation.agreeing_unattributed)
        || agreeing.contains(&Voice::Of(Origin::Hypervisor));
    (majority && quorum).then(|| Agreed {
        sources: usable
            .into_iter()
            .filter(|snapshot| agreeing.contains(&voice(snapshot.origin)))
            .copied()
            .collect(),
        shared: (agreement == Agreement::Intersection).then_some(agreed),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_testkit::floats;
    use proptest::prelude::{prop_assert, prop_assert_eq, prop_assume, proptest};

    use super::Agreement::{Intersection, Midpoints};
    use super::{Agreed, select};
    use crate::algorithm::kalman::combiner::combine;
    use crate::algorithm::kalman::tests::{server, snapshot};
    use crate::algorithm::kalman::{AlgorithmConfiguration, SourceSnapshot};
    use crate::configuration::{Origin, SourceId, Synchronisation};
    use crate::packet::NtpLeapIndicator;
    use crate::time::NtpDuration;

    /// The server of source `index`, of no known operator.
    fn unattributed(index: u32) -> Origin {
        Origin::Unattributed(SourceId(index))
    }

    /// The sources agreed on, by their indices; none without agreement.
    fn indices(agreed: Option<&Agreed<usize>>) -> Vec<usize> {
        let mut indices: Vec<usize> = agreed
            .into_iter()
            .flat_map(|agreed| agreed.sources.iter().map(|snapshot| snapshot.index))
            .collect();
        indices.sort_unstable();
        indices
    }

    /// The sources agreed on, which the two agreements agree on: these
    /// inputs lie where the rule for the clock not set and the rule for
    /// the clock set decide alike.
    fn either(
        synchronisation: Synchronisation,
        algorithm: &AlgorithmConfiguration,
        candidates: &[SourceSnapshot<usize>],
    ) -> Vec<usize> {
        let midpoints = indices(select(synchronisation, Midpoints, algorithm, candidates).as_ref());
        let intersection =
            indices(select(synchronisation, Intersection, algorithm, candidates).as_ref());
        assert_eq!(intersection, midpoints, "the two agreements differ");
        midpoints
    }

    /// A server of `operator`'s source still starting, `centre` seconds
    /// off with a round trip of `delay`: half of it its standard
    /// deviation, as a starting filter has it.
    fn starting(index: usize, operator: u32, centre: f64, delay: f64) -> SourceSnapshot<usize> {
        SourceSnapshot {
            delay,
            ..snapshot(index, server(operator), centre, delay / 2.0)
        }
    }

    /// The time the operators of `agreed` share, as its two ends: where
    /// any estimate is held.
    fn shared(agreed: &Agreed<usize>) -> (f64, f64) {
        (agreed.held(f64::MIN), agreed.held(f64::MAX))
    }

    /// Whether a stretch `(low, high)` is the single point `time`.
    fn at((low, high): (f64, f64), time: f64) -> bool {
        (low - time).abs() < 1e-12 && (high - time).abs() < 1e-12
    }

    fn two() -> Synchronisation {
        Synchronisation::default()
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: partition. Oracle: specification.
    #[test]
    fn two_operators_that_agree_set_the_clock_and_one_that_lies_is_left_out() {
        let algorithm = AlgorithmConfiguration::default();
        let candidates = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(1), 0.001, 0.01),
            snapshot(2, server(2), 0.002, 0.01),
            snapshot(3, server(3), 0.1, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &candidates), [0, 1, 2]);
    }

    /// Verifies: REQ-TIME-9, REQ-TIME-10. Technique: partition. Oracle: specification.
    #[test]
    fn two_servers_of_one_lying_operator_never_outvote_two_honest_operators() {
        let algorithm = AlgorithmConfiguration::default();
        let candidates = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(2), 0.0, 0.01),
            snapshot(2, server(3), 0.1, 0.01),
            snapshot(3, server(3), 0.1, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &candidates), [0, 1]);
    }

    /// Verifies: REQ-TIME-34. Technique: boundary. Oracle: specification.
    #[test]
    fn one_operator_alone_never_meets_a_quorum_of_two() {
        let algorithm = AlgorithmConfiguration::default();
        let candidates = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(1), 0.0, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &candidates), Vec::<usize>::new());
        // Written alone, one operator is enough.
        let one = Synchronisation {
            agreeing_operators: 1,
            agreeing_unattributed: 0,
        };
        assert_eq!(either(one, &algorithm, &candidates), [0, 1]);
    }

    /// Verifies: REQ-TIME-36. Technique: decision-table, boundary. Oracle: specification.
    #[test]
    fn servers_of_no_known_operator_never_make_up_the_quorum() {
        let algorithm = AlgorithmConfiguration::default();
        // One known operator and servers of none known, all agreeing: one
        // known operator of the two asked for -- the addresses could be
        // that operator's own.
        let candidates = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, unattributed(1), 0.0, 0.01),
            snapshot(2, unattributed(2), 0.0, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &candidates), Vec::<usize>::new());
        // Two known operators agreeing meet it, the unattributed with them.
        let with_two = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(2), 0.0, 0.01),
            snapshot(2, unattributed(2), 0.0, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &with_two), [0, 1, 2]);
        // Where only servers of no known operator are written, two of
        // them agreeing is enough; one alone never is.
        let none_known = Synchronisation {
            agreeing_operators: 0,
            agreeing_unattributed: 2,
        };
        assert_eq!(
            either(
                none_known,
                &algorithm,
                &[snapshot(0, unattributed(0), 0.0, 0.01)]
            ),
            Vec::<usize>::new()
        );
        let addresses = [
            snapshot(0, unattributed(0), 0.0, 0.01),
            snapshot(1, unattributed(1), 0.0, 0.01),
        ];
        assert_eq!(either(none_known, &algorithm, &addresses), [0, 1]);
        assert_eq!(either(none_known, &algorithm, &[]), Vec::<usize>::new());
        // Each a voice of its own: of three, the one that lies is
        // outvoted, and the two that agree set the clock.
        let one_lies = [
            snapshot(0, unattributed(0), 0.0, 0.01),
            snapshot(1, unattributed(1), 0.0, 0.01),
            snapshot(2, unattributed(2), 30.0, 0.01),
        ];
        assert_eq!(either(none_known, &algorithm, &one_lies), [0, 1]);
    }

    /// Verifies: REQ-TIME-36, REQ-TIME-34. Technique: partition. Oracle: specification.
    #[test]
    fn beside_known_operators_the_servers_of_none_known_are_one_voice() {
        let algorithm = AlgorithmConfiguration::default();
        // Three routers of one site, wrong together, beside two known
        // operators that agree: one voice against two, outvoted.
        let routers = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(2), 0.0, 0.01),
            snapshot(2, unattributed(2), 30.0, 0.01),
            snapshot(3, unattributed(3), 30.0, 0.01),
            snapshot(4, unattributed(4), 30.0, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &routers), [0, 1]);
        // Two of five known operators lying, with two addresses beside
        // them: three voices of six, no majority -- not four of seven.
        let liars = [
            snapshot(0, server(1), 30.0, 0.01),
            snapshot(1, server(2), 0.0, 0.01),
            snapshot(2, server(3), 0.0, 0.01),
            snapshot(3, server(4), 30.0, 0.01),
            snapshot(4, server(5), 0.0, 0.01),
            snapshot(5, unattributed(5), 30.0, 0.01),
            snapshot(6, unattributed(6), 30.0, 0.01),
        ];
        let selected = either(two(), &algorithm, &liars);
        assert!(
            !selected.iter().any(|index| [0, 3, 5, 6].contains(index)),
            "{selected:?}"
        );
    }

    /// Verifies: REQ-TIME-38. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_hypervisor_alone_meets_the_quorum_but_a_majority_outvotes_it() {
        let algorithm = AlgorithmConfiguration::default();
        let alone = [snapshot(0, Origin::Hypervisor, 0.0, 0.001)];
        assert_eq!(either(two(), &algorithm, &alone), [0]);
        let outvoted = [
            snapshot(0, Origin::Hypervisor, 0.5, 0.001),
            snapshot(1, server(1), 0.0, 0.01),
            snapshot(2, server(2), 0.0, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &outvoted), [1, 2]);
        // One server against it is no majority either way.
        let tied = [
            snapshot(0, Origin::Hypervisor, 0.5, 0.001),
            snapshot(1, server(1), 0.0, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &tied), Vec::<usize>::new());
    }

    /// Verifies: REQ-TIME-34, REQ-TIME-36, REQ-TIME-38. Technique: decision-table, boundary. Oracle: specification.
    #[test]
    fn each_condition_of_the_quorum_decides_the_selection_alone() {
        // The quorum is met where the agreeing known operators number
        // `agreeing_operators` at least (K), the agreeing servers of no
        // known operator `agreeing_unattributed` at least (U) -- or where
        // the hypervisor's clock agrees (H). Each row agrees in full, so
        // the strict majority and a non-empty agreement hold in every row:
        // the span RFC 5905's clock select finds leaves fewer than half
        // the operators outside it, so no input makes either decide alone.
        // The pairs that show each condition deciding alone: K, rows 1
        // and 2; U, rows 3 and 4; H, rows 2 and 5. The known operators'
        // quorum of two at three values: one short (row 2), met (row 1) and
        // one beyond (row 6); the unattributed quorum of two missed by one
        // (row 3) and met (row 4).
        let algorithm = AlgorithmConfiguration::default();
        let quorum = |agreeing_operators, agreeing_unattributed| Synchronisation {
            agreeing_operators,
            agreeing_unattributed,
        };
        let rows: [(&str, Synchronisation, Vec<SourceSnapshot<usize>>, bool); 6] = [
            (
                "1: K, U, not H",
                quorum(2, 0),
                vec![
                    snapshot(0, server(1), 0.0, 0.01),
                    snapshot(1, server(2), 0.0, 0.01),
                ],
                true,
            ),
            (
                "2: not K, U, not H",
                quorum(2, 0),
                vec![snapshot(0, server(1), 0.0, 0.01)],
                false,
            ),
            (
                "3: K, not U, not H",
                quorum(0, 2),
                vec![snapshot(0, unattributed(0), 0.0, 0.01)],
                false,
            ),
            (
                "4: K, U, not H",
                quorum(0, 2),
                vec![
                    snapshot(0, unattributed(0), 0.0, 0.01),
                    snapshot(1, unattributed(1), 0.0, 0.01),
                ],
                true,
            ),
            (
                "5: not K, U, H",
                quorum(2, 0),
                vec![snapshot(0, Origin::Hypervisor, 0.0, 0.01)],
                true,
            ),
            (
                "6: K beyond its quorum, U, not H",
                quorum(2, 0),
                vec![
                    snapshot(0, server(1), 0.0, 0.01),
                    snapshot(1, server(2), 0.0, 0.01),
                    snapshot(2, server(3), 0.0, 0.01),
                ],
                true,
            ),
        ];
        for (row, synchronisation, candidates, selected) in rows {
            let chosen = either(synchronisation, &algorithm, &candidates);
            let all: Vec<usize> = (0..candidates.len()).collect();
            if selected {
                assert_eq!(chosen, all, "row {row}");
            } else {
                assert_eq!(chosen, Vec::<usize>::new(), "row {row}");
            }
        }
    }

    /// Verifies: REQ-TIME-220. Technique: partition. Oracle: specification.
    #[test]
    fn unsynchronised_and_uncertain_sources_take_no_part() {
        let algorithm = AlgorithmConfiguration::default();
        let mut unsynchronised = snapshot(0, server(1), 0.0, 0.01);
        unsynchronised.leap_indicator = NtpLeapIndicator::Unsynchronised;
        let candidates = [
            unsynchronised,
            snapshot(1, server(2), 0.0, 1.0),
            snapshot(2, server(3), 0.0, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &candidates), Vec::<usize>::new());
        assert_eq!(either(two(), &algorithm, &[]), Vec::<usize>::new());
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-11. Technique: boundary. Oracle: specification.
    #[test]
    fn a_liar_touching_one_of_two_honest_operators_sets_nothing_once_the_clock_is_set() {
        let algorithm = AlgorithmConfiguration::default();
        // A liar whose interval ends where an honest one starts makes a
        // pair as good as the honest pair, and upstream meets it first;
        // with two centres outside either pair's overlap, RFC 5905 takes
        // neither. The numbers are binary fractions, so that the touching
        // is exact.
        let candidates = [
            snapshot(0, server(1), -0.046_875, 0.007_812_5),
            snapshot(1, server(2), -0.015_625, 0.007_812_5),
            snapshot(2, server(3), 0.015_625, 0.007_812_5),
        ];
        assert_eq!(
            indices(select(two(), Midpoints, &algorithm, &candidates).as_ref()),
            Vec::<usize>::new()
        );
    }

    /// Verifies: REQ-TIME-264. Technique: boundary. Oracle: specification.
    #[test]
    fn before_the_first_step_a_liar_touching_an_honest_operator_moves_it_no_further_than_that_operator_s_interval()
     {
        let algorithm = AlgorithmConfiguration::default();
        // The touching three of the test above, each interval the centre
        // give or take twice its uncertainty, as their round trips are
        // nought: operators 1 and 2 meet at -1/32 alone, 2 and 3 at nought
        // alone -- a tie. 1 and 3 do not meet, so one of them lies and 2 is
        // honest; the lowest stretch is taken, and the step lands at -1/32,
        // the edge of 2's interval. Refused, the tie would let the liar
        // keep the clock from being set.
        let candidates = [
            snapshot(0, server(1), -0.046_875, 0.007_812_5),
            snapshot(1, server(2), -0.015_625, 0.007_812_5),
            snapshot(2, server(3), 0.015_625, 0.007_812_5),
        ];
        let agreed = select(two(), Intersection, &algorithm, &candidates);
        assert_eq!(indices(agreed.as_ref()), [0, 1]);
        let agreed = agreed.expect("agreed");
        assert!(at(shared(&agreed), -0.031_25), "{:?}", shared(&agreed));
        assert!((agreed.held(0.5) + 0.031_25).abs() < 1e-12);
        // Just apart, there is no tie, and the honest operator agrees with
        // the one it meets.
        let apart = [
            snapshot(0, server(1), -0.046_875 - 0.001, 0.007_812_5),
            candidates[1],
            candidates[2],
        ];
        let agreed = select(two(), Intersection, &algorithm, &apart);
        assert_eq!(indices(agreed.as_ref()), [1, 2]);
        let shared = shared(&agreed.expect("agreed"));
        assert!(at(shared, 0.0), "{shared:?}");
    }

    /// Verifies: REQ-TIME-264, REQ-TIME-11. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn before_the_first_step_two_operators_whose_round_trips_differ_agree_and_not_by_their_centres()
    {
        let algorithm = AlgorithmConfiguration::default();
        // The red of 2026-12-29 (atomos-build17, run A2): PTB's first
        // answer over 1.594 ms, Netnod's 2.486 ms further over 6.654 ms --
        // Netnod's centre 0.49 ms outside PTB's interval of 1.992 ms under
        // the centres, so nothing was set for a poll. Each correctness
        // interval holds the true time, and they share a stretch: agreed,
        // the step held within it.
        let red = [
            starting(0, 1, 0.0, 0.001_594),
            starting(1, 2, 0.002_486, 0.006_654),
        ];
        assert_eq!(
            indices(select(two(), Midpoints, &algorithm, &red).as_ref()),
            Vec::<usize>::new()
        );
        let agreed = select(two(), Intersection, &algorithm, &red);
        assert_eq!(indices(agreed.as_ref()), [0, 1]);
        // PTB's interval lies inside Netnod's: what they share is PTB's.
        let (low, high) = shared(&agreed.expect("agreed"));
        assert!((low + 0.000_797).abs() < 1e-12, "{low}");
        assert!((high - 0.000_797).abs() < 1e-12, "{high}");
        // The boundary, in binary fractions so that it is exact: half
        // round trips of 1/128 and 1/64 touch where the centres lie 3/128
        // apart, and a hair further they do not meet.
        for (apart, agreeing) in [(0.023_437_5, vec![0, 1]), (0.023_438_5, vec![])] {
            let pair = [
                starting(0, 1, 0.0, 0.015_625),
                starting(1, 2, apart, 0.031_25),
            ];
            assert_eq!(
                indices(select(two(), Intersection, &algorithm, &pair).as_ref()),
                agreeing,
                "{apart}"
            );
        }
        // The interval's half is a sum, not the wider of two: half the
        // round trip, plus twice the square root of what the variance
        // exceeds that half's square by -- nothing where it does not --
        // plus the server's own root distance: a settled filter, its
        // deviation far under its path's asymmetry, still holds half its
        // round trip, and a server half a millisecond from its reference is
        // given it -- which alone makes the last pair meet.
        let settled = |index, operator, centre| SourceSnapshot {
            delay: 0.004,
            ..snapshot(index, server(operator), centre, 0.000_01)
        };
        let far = [settled(0, 1, 0.0), settled(1, 2, 0.003_9)];
        assert_eq!(
            indices(select(two(), Intersection, &algorithm, &far).as_ref()),
            [0, 1]
        );
        let further = [settled(0, 1, 0.0), settled(1, 2, 0.004_45)];
        assert_eq!(
            indices(select(two(), Intersection, &algorithm, &further).as_ref()),
            Vec::<usize>::new()
        );
        let rooted = [
            settled(0, 1, 0.0),
            SourceSnapshot {
                source_delay: NtpDuration::from_seconds(0.000_4),
                source_uncertainty: NtpDuration::from_seconds(0.000_3),
                ..settled(1, 2, 0.004_45)
            },
        ];
        assert_eq!(
            indices(select(two(), Intersection, &algorithm, &rooted).as_ref()),
            [0, 1]
        );
        // A starting filter's estimate grown less sure since it measured
        // -- a standard deviation of 1.5 ms over a round trip of 2 ms --
        // is given that growth twice beyond half its round trip, 3.24 ms in
        // all: it meets an interval from 3.2 ms, not one from 3.3 ms.
        let grown = SourceSnapshot {
            delay: 0.002,
            ..snapshot(0, server(1), 0.0, 0.001_5)
        };
        for (centre, agreeing) in [(0.004_2, vec![0, 1]), (0.004_3, vec![])] {
            let pair = [grown, starting(1, 2, centre, 0.002)];
            assert_eq!(
                indices(select(two(), Intersection, &algorithm, &pair).as_ref()),
                agreeing,
                "{centre}"
            );
        }
    }

    /// A server of `operator` still starting over a round trip of 20 ms at
    /// the true time, whose own root dispersion has grown to `dispersion`
    /// seconds: an honest server whose reference was lost.
    fn degraded(index: usize, operator: u32, dispersion: f64) -> SourceSnapshot<usize> {
        SourceSnapshot {
            source_uncertainty: NtpDuration::from_seconds(dispersion),
            ..starting(index, operator, 0.0, 0.02)
        }
    }

    /// Verifies: REQ-TIME-264, REQ-TIME-220. Technique: state-transition. Oracle: specification.
    ///
    /// The review of 2026-12-30, two operators: an honest one whose server
    /// lost its reference, its root dispersion grown to 3 s, and a liar 2.5
    /// s ahead over a short round trip. The honest interval holds the
    /// liar's, so the two would agree and the step land on the liar's
    /// time; the honest source, its interval's half over 250 ms, takes no
    /// part, and the liar alone sets nothing. RFC 5905's centres, which
    /// count no root distance, refuse the pair as well.
    #[test]
    fn before_the_first_step_a_source_too_far_from_its_reference_lets_no_liar_set_the_clock() {
        let algorithm = AlgorithmConfiguration::default();
        let pair = [degraded(0, 1, 3.0), starting(1, 2, 2.5, 0.001)];
        assert_eq!(either(two(), &algorithm, &pair), Vec::<usize>::new());
        assert_eq!(super::left_out(&algorithm, &pair), [(0, 3.0)]);
        // Within the bound the honest interval votes -- 10 ms of half its
        // round trip and 200 ms of dispersion -- and a liar inside it, 200
        // ms ahead, takes the step there: no further than that interval's
        // half, 210 ms, from the honest centre, the most a liar gains.
        let near = [degraded(0, 1, 0.2), starting(1, 2, 0.2, 0.001)];
        let agreed = select(two(), Intersection, &algorithm, &near);
        assert_eq!(indices(agreed.as_ref()), [0, 1]);
        let (low, high) = shared(&agreed.expect("agreed"));
        assert!(
            (low - 0.1995).abs() < 1e-9 && (high - 0.2005).abs() < 1e-9,
            "[{low}, {high}]"
        );
        assert_eq!(super::left_out(&algorithm, &near), []);
    }

    /// Verifies: REQ-TIME-264, REQ-TIME-220. Technique: state-transition. Oracle: specification.
    ///
    /// The review's three operators: the degraded honest one, an honest
    /// one at the time and a liar 100 ms behind, each over a short round
    /// trip. The wide interval meets both narrow ones, two stretches of two
    /// tie, and the lowest, the liar's, would be taken; left out, it leaves
    /// two operators that do not meet, and nothing is set.
    #[test]
    fn before_the_first_step_a_source_too_far_from_its_reference_ties_no_liar_into_a_step() {
        let algorithm = AlgorithmConfiguration::default();
        let three = [
            starting(0, 1, -0.1, 0.002),
            degraded(1, 2, 3.0),
            starting(2, 3, 0.0, 0.002),
        ];
        assert_eq!(
            indices(select(two(), Intersection, &algorithm, &three).as_ref()),
            Vec::<usize>::new()
        );
        assert_eq!(super::left_out(&algorithm, &three), [(1, 3.0)]);
        // Once the clock is set the bound is the centres', which take no
        // root distance: the two at the time agree there.
        assert_eq!(
            indices(select(two(), Midpoints, &algorithm, &three).as_ref()),
            [1, 2]
        );
    }

    /// Verifies: REQ-TIME-220, REQ-TIME-264. Technique: boundary. Oracle: specification.
    ///
    /// A correctness interval's half of exactly 250 ms votes -- twice a
    /// deviation of 1/16 s over no round trip, and a root dispersion of
    /// 1/8 s, all exact in binary -- and one 2^-20 s more is left out, said
    /// with its root distance: half its root delay and its dispersion. A
    /// source left out by its leap indicator, or near enough, is not said.
    #[test]
    fn before_the_first_step_a_source_votes_up_to_a_quarter_second_s_distance_and_no_further() {
        let algorithm = AlgorithmConfiguration::default();
        let rooted = |dispersion: f64| SourceSnapshot {
            source_uncertainty: NtpDuration::from_seconds(dispersion),
            ..snapshot(0, server(1), 0.0, 0.062_5)
        };
        let at = [rooted(0.125), snapshot(1, server(2), 0.0, 0.01)];
        assert_eq!(
            indices(select(two(), Intersection, &algorithm, &at).as_ref()),
            [0, 1]
        );
        assert_eq!(super::left_out(&algorithm, &at), []);
        let past = 0.125 + f64::powi(2.0, -20);
        let beyond = [rooted(past), snapshot(1, server(2), 0.0, 0.01)];
        assert_eq!(
            indices(select(two(), Intersection, &algorithm, &beyond).as_ref()),
            Vec::<usize>::new()
        );
        assert_eq!(super::left_out(&algorithm, &beyond), [(0, past)]);
        let delayed = SourceSnapshot {
            index: 2,
            source_delay: NtpDuration::from_seconds(0.125),
            source_uncertainty: NtpDuration::from_seconds(0.187_5),
            ..snapshot(2, server(3), 0.0, 0.062_5)
        };
        let mut unsynchronised = rooted(past);
        unsynchronised.leap_indicator = NtpLeapIndicator::Unsynchronised;
        assert_eq!(
            super::left_out(&algorithm, &[unsynchronised, delayed]),
            [(2, 0.25)]
        );
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-11. Technique: boundary. Oracle: specification.
    #[test]
    fn once_the_clock_is_set_two_operators_agree_where_each_centre_lies_in_the_other_s_interval() {
        let algorithm = AlgorithmConfiguration::default();
        // Each interval is the centre give or take twice the uncertainty;
        // binary fractions, so that the edges meet exactly.
        let edge = [
            snapshot(0, server(1), 0.0, 0.007_812_5),
            snapshot(1, server(2), 0.015_625, 0.007_812_5),
        ];
        assert_eq!(
            indices(select(two(), Midpoints, &algorithm, &edge).as_ref()),
            [0, 1]
        );
        // Intervals that overlap with each centre outside the other's are
        // two operators each the other calls wrong.
        let apart = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(2), 0.03, 0.01),
        ];
        assert_eq!(
            indices(select(two(), Midpoints, &algorithm, &apart).as_ref()),
            Vec::<usize>::new()
        );
    }

    /// Verifies: REQ-TIME-9. Technique: partition. Oracle: specification.
    #[test]
    fn an_operator_whose_servers_disagree_counts_as_wrong() {
        let algorithm = AlgorithmConfiguration::default();
        let candidates = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(1), 0.1, 0.01),
            snapshot(2, server(2), 0.0, 0.01),
            snapshot(3, server(3), 0.001, 0.01),
        ];
        assert_eq!(either(two(), &algorithm, &candidates), [2, 3]);
        // Against one other operator it leaves no majority.
        assert_eq!(
            either(two(), &algorithm, &candidates[..3]),
            Vec::<usize>::new()
        );
    }

    /// Verifies: REQ-TIME-9. Technique: decision-table. Oracle: specification.
    ///
    /// Operator 1's two servers (sources 0 and 1) beside two honest
    /// operators at nought (sources 2 and 3), each interval its centre give
    /// or take twice its uncertainty once the clock is set, and once before
    /// -- row 1's servers then meet at a single point. The conditions:
    /// whether operator 1's servers' intervals meet (M), and whether that
    /// intersection's centre lies where the other operators agree (A). The
    /// pairs that show each deciding alone: M, rows 1 and 2 -- in row 2
    /// each server's own centre lies inside the honest intervals, so
    /// counting by server would take both; A, rows 1 and 3. Rows 4 and 5
    /// show the operator whose servers do not meet still counted, as a
    /// wrong voice: beside one honest operator it leaves no majority, while
    /// that operator alone, with a quorum of one, sets the clock.
    #[test]
    fn an_operator_counts_once_by_the_intersection_of_its_servers() {
        let algorithm = AlgorithmConfiguration::default();
        let honest = |index| {
            snapshot(
                index,
                server(u32::try_from(index).expect("small")),
                0.0,
                0.01,
            )
        };
        let operator = |low: f64, high: f64| {
            vec![
                snapshot(0, server(1), low, 0.005),
                snapshot(1, server(1), high, 0.005),
            ]
        };
        let one = Synchronisation {
            agreeing_operators: 1,
            agreeing_unattributed: 0,
        };
        let with = |mut own: Vec<SourceSnapshot<usize>>, others: &[usize]| {
            own.extend(others.iter().map(|index| honest(*index)));
            own
        };
        let rows = [
            (
                "1: M, A",
                two(),
                with(operator(-0.005, 0.005), &[2, 3]),
                vec![0, 1, 2, 3],
            ),
            (
                "2: not M",
                two(),
                with(operator(-0.015, 0.015), &[2, 3]),
                vec![2, 3],
            ),
            (
                "3: M, not A",
                two(),
                with(operator(0.1, 0.105), &[2, 3]),
                vec![2, 3],
            ),
            (
                "4: not M, one honest",
                one,
                with(operator(-0.015, 0.015), &[2]),
                vec![],
            ),
            ("5: one honest alone", one, with(Vec::new(), &[2]), vec![2]),
        ];
        for (row, synchronisation, candidates, selected) in rows {
            assert_eq!(
                either(synchronisation, &algorithm, &candidates),
                selected,
                "row {row}"
            );
        }
    }

    /// Verifies: REQ-TIME-11. Technique: decision-table. Oracle: specification.
    ///
    /// The conditions: whether two stretches of agreement tie (T), and
    /// whether two agreeing operators' centres lie outside each other's
    /// intervals (O); each interval is its centre give or take 0.02 s. The
    /// pairs that show each deciding alone: O, rows 1 and 2; T, rows 1 and
    /// 3 -- row 3 adds a second pair as good as the first. Row 4 breaks
    /// the tie of row 3 by one operator more and sets the clock.
    #[test]
    fn once_the_clock_is_set_a_tie_or_centres_outside_each_other_s_interval_set_nothing() {
        let algorithm = AlgorithmConfiguration::default();
        let at = |offsets: &[f64]| -> Vec<SourceSnapshot<usize>> {
            offsets
                .iter()
                .enumerate()
                .map(|(index, offset)| {
                    snapshot(
                        index,
                        server(u32::try_from(index).expect("small")),
                        *offset,
                        0.01,
                    )
                })
                .collect()
        };
        let rows = [
            ("1: not T, not O", at(&[0.0, 0.01]), vec![0, 1]),
            ("2: not T, O", at(&[0.0, 0.03]), vec![]),
            ("3: T, not O", at(&[0.0, 0.01, 1.0, 1.01]), vec![]),
            (
                "4: the tie broken",
                at(&[0.0, 0.01, 0.005, 1.0, 1.01]),
                vec![0, 1, 2],
            ),
        ];
        for (row, candidates, selected) in rows {
            assert_eq!(
                indices(select(two(), Midpoints, &algorithm, &candidates).as_ref()),
                selected,
                "row {row}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-11. Technique: property. Oracle: specification.
        ///
        /// Once the clock is set, two operators steer it exactly where
        /// each centre lies in the other's interval, and as many operators
        /// split evenly between two stretches apart never do.
        #[test]
        fn once_the_clock_is_set_two_operators_agree_only_with_each_centre_in_the_other_s_interval(
            centre in floats::within(-1.0..1.0f64),
            apart in floats::within(0.0..0.08f64),
            uncertainty in floats::within(0.001..0.02f64),
            pairs in 1..4usize,
            distance in floats::within(0.5..5.0f64),
        ) {
            let algorithm = AlgorithmConfiguration::default();
            let radius = 2.0 * uncertainty;
            prop_assume!((apart - radius).abs() > 1e-9);
            let two_operators = [
                snapshot(0, server(1), centre, uncertainty),
                snapshot(1, server(2), centre + apart, uncertainty),
            ];
            let selected = indices(select(two(), Midpoints, &algorithm, &two_operators).as_ref());
            if apart <= radius {
                prop_assert_eq!(selected, vec![0, 1]);
            } else {
                prop_assert_eq!(selected, Vec::<usize>::new());
            }
            let tied: Vec<SourceSnapshot<usize>> = (0..2 * pairs)
                .map(|index| {
                    let offset = if index < pairs { centre } else { centre + distance };
                    snapshot(index, server(u32::try_from(index).expect("small")), offset, 0.01)
                })
                .collect();
            prop_assert_eq!(indices(select(two(), Midpoints, &algorithm, &tied).as_ref()), Vec::<usize>::new());
        }

        /// Verifies: REQ-TIME-36. Technique: property. Oracle: specification.
        ///
        /// Beside known operators, any number of servers of none known is
        /// one voice that never counts towards the quorum: the clock is set
        /// exactly where two known operators agree, and servers of none
        /// known that lie together are outvoted however many they are.
        /// Where none is known, each is a voice of its own and two that
        /// agree are the quorum, whatever fewer liars say.
        #[test]
        fn servers_of_no_known_operator_are_one_voice_beside_known_ones(
            known in 0..4usize,
            addresses in 1..7usize,
            lying in proptest::bool::ANY,
            honest in 1..5usize,
            liars in 0..4usize,
        ) {
            let algorithm = AlgorithmConfiguration::default();
            let mut candidates: Vec<SourceSnapshot<usize>> = (0..known)
                .map(|index| snapshot(index, server(u32::try_from(index).expect("small")), 0.0, 0.01))
                .collect();
            let offset = if lying { 30.0 } else { 0.0 };
            for index in known..known + addresses {
                candidates.push(snapshot(
                    index,
                    unattributed(u32::try_from(index).expect("small")),
                    offset,
                    0.01,
                ));
            }
            let selected = either(two(), &algorithm, &candidates);
            let expected: Vec<usize> = match (known >= 2, lying) {
                (false, _) => Vec::new(),
                (true, false) => (0..known + addresses).collect(),
                (true, true) => (0..known).collect(),
            };
            prop_assert_eq!(selected, expected);

            let liars = liars.min(honest.saturating_sub(1));
            let none_known = Synchronisation {
                agreeing_operators: 0,
                agreeing_unattributed: 2,
            };
            let mut addresses: Vec<SourceSnapshot<usize>> = (0..honest)
                .map(|index| snapshot(index, unattributed(u32::try_from(index).expect("small")), 0.0, 0.01))
                .collect();
            for number in 0..liars {
                let index = honest + number;
                addresses.push(snapshot(
                    index,
                    unattributed(u32::try_from(index).expect("small")),
                    10.0 * f64::from(u32::try_from(number + 1).expect("small")),
                    0.01,
                ));
            }
            let selected = either(none_known, &algorithm, &addresses);
            if honest >= 2 {
                prop_assert_eq!(selected, (0..honest).collect::<Vec<usize>>());
            } else {
                prop_assert_eq!(selected, Vec::<usize>::new());
            }
        }


        /// Verifies: REQ-TIME-9, REQ-TIME-10. Technique: property. Oracle: invariant.
        #[test]
        fn once_the_clock_is_set_honest_operators_in_the_majority_decide_whatever_the_others_say(
            honest in 2..5usize,
            servers in 1..3usize,
            liars in proptest::collection::vec(floats::within(-10.0..10.0f64), 0..4),
            noise in proptest::collection::vec(floats::within(-0.004..0.004f64), 12),
        ) {
            // Honest operators, each with up to two servers near the true
            // offset, nought; fewer lying operators, each anywhere and with
            // as many servers as it likes.
            prop_assert!(noise.len() >= honest * servers);
            let liars: Vec<f64> = liars.into_iter().take(honest - 1).collect();
            let algorithm = AlgorithmConfiguration::default();
            let mut candidates = Vec::new();
            for operator in 0..honest {
                for server_number in 0..servers {
                    let index = candidates.len();
                    candidates.push(snapshot(
                        index,
                        server(u32::try_from(operator).expect("small")),
                        noise[operator * servers + server_number],
                        0.01,
                    ));
                }
            }
            for (number, offset) in liars.iter().enumerate() {
                for _ in 0..3 {
                    let index = candidates.len();
                    candidates.push(snapshot(
                        index,
                        server(u32::try_from(100 + number).expect("small")),
                        *offset,
                        0.01,
                    ));
                }
            }
            let selected = select(two(), Midpoints, &algorithm, &candidates)
                .map_or_else(Vec::new, |agreed| agreed.sources);
            // Every survivor's centre lies where an honest interval is.
            for snapshot in &selected {
                prop_assert!(snapshot.offset().abs() <= 0.004 + 0.02 + 1e-12);
            }
            // And the honest operators survive, a majority: RFC 5905 may
            // call one of them wrong, never so many that no majority is
            // left.
            let honest_selected: BTreeSet<Origin> = selected
                .iter()
                .filter(|snapshot| snapshot.index < honest * servers)
                .map(|snapshot| snapshot.origin)
                .collect();
            prop_assert!(honest_selected.len() * 2 > honest + liars.len());
        }

        /// Verifies: REQ-TIME-264. Technique: property. Oracle: invariant.
        ///
        /// Two honest operators, each still starting, over any round trips
        /// and any asymmetry of their paths, each server off its reference
        /// by no more than its root distance: before the first step they
        /// always agree, and what they share -- where the step lands --
        /// holds the true time, nought.
        #[test]
        fn before_the_first_step_two_honest_operators_always_agree_on_a_stretch_holding_the_time(
            delays in proptest::array::uniform2(floats::within(0.000_1..0.19f64)),
            asymmetries in proptest::array::uniform2(floats::within(-1.0..1.0f64)),
            roots in proptest::array::uniform2((
                floats::within(0.0..0.05f64),
                floats::within(0.0..0.01f64),
                floats::within(-1.0..1.0f64),
            )),
        ) {
            let algorithm = AlgorithmConfiguration::default();
            let pair: Vec<SourceSnapshot<usize>> = (0..2)
                .map(|index| {
                    let (root_delay, root_dispersion, off) = roots[index];
                    let offset = asymmetries[index] * delays[index] / 2.0
                        + off * (root_delay / 2.0 + root_dispersion);
                    SourceSnapshot {
                        source_delay: NtpDuration::from_seconds(root_delay),
                        source_uncertainty: NtpDuration::from_seconds(root_dispersion),
                        ..starting(index, u32::try_from(index).expect("small"), offset, delays[index])
                    }
                })
                .collect();
            let agreed = select(two(), Intersection, &algorithm, &pair);
            prop_assert_eq!(indices(agreed.as_ref()), vec![0, 1]);
            let (low, high) = shared(&agreed.expect("agreed"));
            prop_assert!(low <= 1e-9 && -1e-9 <= high, "[{}, {}]", low, high);
        }

        /// Verifies: REQ-TIME-264. Technique: property. Oracle: invariant.
        ///
        /// A liar beside one honest operator, the quorum two, before the
        /// first step: whatever it says -- any offset, any round trip, any
        /// deviation of a filter settled or starting, any root distance --
        /// where the two agree the step lands within the honest operator's
        /// own correctness interval, no further from its centre than half
        /// its round trip plus its root distance, and that never more than
        /// 250 ms: an honest server further from its reference than that
        /// takes no part, and the liar alone sets nothing. Where the honest
        /// root distance is nought, half the round trip is the bound, where
        /// RFC 5905's centres let a settled liar move it two and a half
        /// times as far (the simulation of 2026-12-30, M5.279); a root
        /// distance over an eighth to three quarters of the round trip
        /// makes it wider than theirs, which counted none.
        #[test]
        fn before_the_first_step_a_liar_moves_it_no_further_than_the_honest_operator_s_interval(
            honest_delay in floats::within(0.000_1..0.19f64),
            asymmetry in floats::within(-1.0..1.0f64),
            honest_root in (floats::within(0.0..0.2f64), floats::within(0.0..0.3f64)),
            offset in floats::within(-1.0..1.0f64),
            delay in floats::within(0.0..0.19f64),
            deviation in floats::within(0.000_000_1..0.1f64),
            root_delay in floats::within(0.0..0.1f64),
            root_dispersion in floats::within(0.0..0.05f64),
        ) {
            let algorithm = AlgorithmConfiguration::default();
            let centre = asymmetry * honest_delay / 2.0;
            let honest = SourceSnapshot {
                source_delay: NtpDuration::from_seconds(honest_root.0),
                source_uncertainty: NtpDuration::from_seconds(honest_root.1),
                ..starting(0, 1, centre, honest_delay)
            };
            let radius = super::correctness(&algorithm, &honest);
            let liar = SourceSnapshot {
                delay,
                source_delay: NtpDuration::from_seconds(root_delay),
                source_uncertainty: NtpDuration::from_seconds(root_dispersion),
                ..snapshot(1, server(2), offset, deviation)
            };
            let agreed = select(two(), Intersection, &algorithm, &[honest, liar]);
            if radius > algorithm.maximum_source_uncertainty {
                prop_assert!(agreed.is_none(), "set beside an honest source left out");
            }
            if let Some(agreed) = agreed {
                prop_assert_eq!(indices(Some(&agreed)), vec![0, 1]);
                // The step: their mean, weighted -- a settled liar's weight
                // as great as it likes --, held within what they share.
                let mean = combine(&agreed.sources, &algorithm)
                    .expect("combined")
                    .estimate
                    .offset();
                let step = agreed.held(mean);
                prop_assert!(
                    (step - centre).abs() <= radius + 1e-12
                        && radius <= algorithm.maximum_source_uncertainty,
                    "{} beyond {} give or take {}", step, centre, radius
                );
            }
        }

        /// Verifies: REQ-TIME-264, REQ-TIME-9. Technique: property. Oracle: invariant.
        ///
        /// Honest operators in the majority, each of one or two servers
        /// still starting over any round trip and asymmetry, and fewer
        /// lying operators of up to three servers each, near the time and
        /// as certain as they like: before the first step they always
        /// agree -- a liar can neither block it nor tie it away -- and the
        /// step lands within an honest operator's interval.
        #[test]
        fn before_the_first_step_honest_operators_in_the_majority_always_agree_and_bound_the_step(
            honest in 2..5usize,
            servers in 1..3usize,
            paths in proptest::collection::vec(
                (floats::within(0.000_1..0.05f64), floats::within(-1.0..1.0f64)),
                8,
            ),
            liars in proptest::collection::vec(
                (
                    floats::within(-0.1..0.1f64),
                    floats::within(0.000_000_1..0.05f64),
                    floats::within(0.0..0.1f64),
                    1..4usize,
                ),
                0..4,
            ),
        ) {
            prop_assert!(paths.len() >= honest * servers);
            let liars: Vec<_> = liars.into_iter().take(honest - 1).collect();
            let algorithm = AlgorithmConfiguration::default();
            let mut candidates = Vec::new();
            // Each honest operator's interval: the intersection of its
            // servers' correctness intervals.
            let mut intervals = Vec::new();
            for operator in 0..honest {
                let (mut low, mut high) = (f64::MIN, f64::MAX);
                for (delay, asymmetry) in &paths[operator * servers..(operator + 1) * servers] {
                    let index = candidates.len();
                    let operator = u32::try_from(operator).expect("small");
                    candidates.push(starting(index, operator, asymmetry * delay / 2.0, *delay));
                    low = low.max(asymmetry * delay / 2.0 - delay / 2.0);
                    high = high.min(asymmetry * delay / 2.0 + delay / 2.0);
                }
                intervals.push((low, high));
            }
            for (number, (offset, deviation, delay, count)) in liars.iter().enumerate() {
                for _ in 0..*count {
                    let index = candidates.len();
                    candidates.push(SourceSnapshot {
                        delay: *delay,
                        ..snapshot(index, server(u32::try_from(100 + number).expect("small")), *offset, *deviation)
                    });
                }
            }
            let agreed = select(two(), Intersection, &algorithm, &candidates);
            prop_assert!(agreed.is_some(), "no agreement");
            let (low, high) = shared(&agreed.expect("agreed"));
            prop_assert!(
                intervals.iter().any(|(start, end)| start - 1e-12 <= low && high <= end + 1e-12),
                "[{}, {}] in no honest interval of {:?}", low, high, intervals
            );
        }
    }
}
