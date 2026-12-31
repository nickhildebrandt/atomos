// SPDX-License-Identifier: Apache-2.0

//! Follows `ntp-proto`: `src/algorithm/kalman/select.rs`; changed by atomos as
//! the crate's `ATTRIBUTION.md` says file by file.
//!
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
//! Over the operators' intervals the selection is RFC 5905's (section
//! 11.2.1, the clock select algorithm after Marzullo): allowing for `f`
//! wrong operators of `m`, from nought up while `2f < m`, it seeks the
//! lowest point where `m - f` intervals overlap and the highest, and takes
//! that span where it holds no more than `f` centres short of it. The
//! operators whose centre lies in it survive, with all their servers. The
//! clock may be set only where they are a strict majority of the operators
//! among the candidates and at least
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
//! left -- possibly a liar's whose interval only touches an honest one.
//! RFC 5905's span with its count of centres outside refuses that case.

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
/// meet; or the span the operators agree in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Interval {
    /// Its lower bound.
    pub(super) low: f64,
    /// Its upper bound.
    pub(super) high: f64,
}

impl Interval {
    /// Its centre.
    fn centre(self) -> f64 {
        self.low.midpoint(self.high)
    }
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

/// What the selection takes, where their agreement may set the clock.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Selection<Index: Copy> {
    /// Every source of the operators that agree.
    pub(super) sources: Vec<SourceSnapshot<Index>>,
    /// The span they agree in, which the time they give is held within:
    /// each server's own offset weighs in the combination, and one of an
    /// operator that agrees by the intersection of its servers' intervals
    /// may say a time outside it.
    pub(super) span: Interval,
}

/// The sources of the operators that agree on the time and the span they
/// agree in, where their agreement may set the clock; none where it may
/// not.
pub(super) fn select<Index: Copy>(
    synchronisation: Synchronisation,
    algorithm: &AlgorithmConfiguration,
    candidates: &[SourceSnapshot<Index>],
) -> Option<Selection<Index>> {
    let radius = |snapshot: &SourceSnapshot<Index>| {
        snapshot.offset_uncertainty() * algorithm.range_statistical_weight
            + snapshot.delay * algorithm.range_delay_weight
    };
    let usable: Vec<&SourceSnapshot<Index>> = candidates
        .iter()
        .filter(|snapshot| {
            radius(snapshot) <= algorithm.maximum_source_uncertainty
                && snapshot.leap_indicator.is_synchronised()
        })
        .collect();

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
    let agreed = span(&intervals, operators.len())?;
    let agreeing: Vec<Voice> = operators
        .iter()
        .filter_map(|(origin, interval)| {
            interval
                .filter(|interval| (agreed.low..=agreed.high).contains(&interval.centre()))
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
    (majority && quorum).then(|| Selection {
        sources: usable
            .into_iter()
            .filter(|snapshot| agreeing.contains(&voice(snapshot.origin)))
            .copied()
            .collect(),
        span: agreed,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_testkit::floats;
    use proptest::prelude::{prop_assert, prop_assert_eq, prop_assume, proptest};

    use super::{Selection, select};
    use crate::algorithm::kalman::tests::{server, snapshot};
    use crate::algorithm::kalman::{AlgorithmConfiguration, SourceSnapshot};
    use crate::configuration::{Origin, SourceId, Synchronisation};
    use crate::packet::NtpLeapIndicator;

    /// The server of source `index`, of no known operator.
    fn unattributed(index: u32) -> Origin {
        Origin::Unattributed(SourceId(index))
    }

    /// The sources of the operators that agree, by index; none where none
    /// does.
    fn indices(selected: Option<Selection<usize>>) -> Vec<usize> {
        let mut indices: Vec<usize> = selected
            .into_iter()
            .flat_map(|selected| selected.sources)
            .map(|snapshot| snapshot.index)
            .collect();
        indices.sort_unstable();
        indices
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
        assert_eq!(indices(select(two(), &algorithm, &candidates)), [0, 1, 2]);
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
        assert_eq!(indices(select(two(), &algorithm, &candidates)), [0, 1]);
    }

    /// Verifies: REQ-TIME-34. Technique: boundary. Oracle: specification.
    #[test]
    fn one_operator_alone_never_meets_a_quorum_of_two() {
        let algorithm = AlgorithmConfiguration::default();
        let candidates = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(1), 0.0, 0.01),
        ];
        assert_eq!(
            indices(select(two(), &algorithm, &candidates)),
            Vec::<usize>::new()
        );
        // Written alone, one operator is enough.
        let one = Synchronisation {
            agreeing_operators: 1,
            agreeing_unattributed: 0,
        };
        assert_eq!(indices(select(one, &algorithm, &candidates)), [0, 1]);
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
        assert_eq!(
            indices(select(two(), &algorithm, &candidates)),
            Vec::<usize>::new()
        );
        // Two known operators agreeing meet it, the unattributed with them.
        let with_two = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(2), 0.0, 0.01),
            snapshot(2, unattributed(2), 0.0, 0.01),
        ];
        assert_eq!(indices(select(two(), &algorithm, &with_two)), [0, 1, 2]);
        // Where only servers of no known operator are written, two of
        // them agreeing is enough; one alone never is.
        let none_known = Synchronisation {
            agreeing_operators: 0,
            agreeing_unattributed: 2,
        };
        assert_eq!(
            indices(select(
                none_known,
                &algorithm,
                &[snapshot(0, unattributed(0), 0.0, 0.01)]
            )),
            Vec::<usize>::new()
        );
        let addresses = [
            snapshot(0, unattributed(0), 0.0, 0.01),
            snapshot(1, unattributed(1), 0.0, 0.01),
        ];
        assert_eq!(indices(select(none_known, &algorithm, &addresses)), [0, 1]);
        assert_eq!(
            indices(select(none_known, &algorithm, &[])),
            Vec::<usize>::new()
        );
        // Each a voice of its own: of three, the one that lies is
        // outvoted, and the two that agree set the clock.
        let one_lies = [
            snapshot(0, unattributed(0), 0.0, 0.01),
            snapshot(1, unattributed(1), 0.0, 0.01),
            snapshot(2, unattributed(2), 30.0, 0.01),
        ];
        assert_eq!(indices(select(none_known, &algorithm, &one_lies)), [0, 1]);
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
        assert_eq!(indices(select(two(), &algorithm, &routers)), [0, 1]);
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
        let selected = indices(select(two(), &algorithm, &liars));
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
        assert_eq!(indices(select(two(), &algorithm, &alone)), [0]);
        let outvoted = [
            snapshot(0, Origin::Hypervisor, 0.5, 0.001),
            snapshot(1, server(1), 0.0, 0.01),
            snapshot(2, server(2), 0.0, 0.01),
        ];
        assert_eq!(indices(select(two(), &algorithm, &outvoted)), [1, 2]);
        // One server against it is no majority either way.
        let tied = [
            snapshot(0, Origin::Hypervisor, 0.5, 0.001),
            snapshot(1, server(1), 0.0, 0.01),
        ];
        assert_eq!(
            indices(select(two(), &algorithm, &tied)),
            Vec::<usize>::new()
        );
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
            let chosen = indices(select(synchronisation, &algorithm, &candidates));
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
        assert_eq!(
            indices(select(two(), &algorithm, &candidates)),
            Vec::<usize>::new()
        );
        assert_eq!(
            indices(select::<usize>(two(), &algorithm, &[])),
            Vec::<usize>::new()
        );
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-11. Technique: boundary. Oracle: specification.
    #[test]
    fn a_liar_touching_one_of_two_honest_operators_sets_nothing() {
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
            indices(select(two(), &algorithm, &candidates)),
            Vec::<usize>::new()
        );
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-11. Technique: boundary. Oracle: specification.
    #[test]
    fn two_operators_agree_where_each_centre_lies_in_the_other_s_interval() {
        let algorithm = AlgorithmConfiguration::default();
        // Each interval is the centre give or take twice the uncertainty;
        // binary fractions, so that the edges meet exactly.
        let edge = [
            snapshot(0, server(1), 0.0, 0.007_812_5),
            snapshot(1, server(2), 0.015_625, 0.007_812_5),
        ];
        assert_eq!(indices(select(two(), &algorithm, &edge)), [0, 1]);
        // Intervals that overlap with each centre outside the other's are
        // two operators each the other calls wrong.
        let apart = [
            snapshot(0, server(1), 0.0, 0.01),
            snapshot(1, server(2), 0.03, 0.01),
        ];
        assert_eq!(
            indices(select(two(), &algorithm, &apart)),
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
        assert_eq!(indices(select(two(), &algorithm, &candidates)), [2, 3]);
        // Against one other operator it leaves no majority.
        assert_eq!(
            indices(select(two(), &algorithm, &candidates[..3])),
            Vec::<usize>::new()
        );
    }

    /// Verifies: REQ-TIME-9. Technique: decision-table. Oracle: specification.
    ///
    /// Operator 1's two servers (sources 0 and 1) beside two honest
    /// operators at nought (sources 2 and 3), each interval its centre give
    /// or take twice its uncertainty. The conditions: whether operator 1's
    /// servers' intervals meet (M), and whether that intersection's centre
    /// lies where the other operators agree (A). The pairs that show each
    /// deciding alone: M, rows 1 and 2 -- in row 2 each server's own centre
    /// lies inside the honest intervals, so counting by server would take
    /// both; A, rows 1 and 3. Rows 4 and 5 show the operator whose servers
    /// do not meet still counted, as a wrong voice: beside one honest
    /// operator it leaves no majority, while that operator alone, with a
    /// quorum of one, sets the clock.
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
                indices(select(synchronisation, &algorithm, &candidates)),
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
    fn a_tie_or_centres_outside_each_other_s_interval_set_nothing() {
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
                indices(select(two(), &algorithm, &candidates)),
                selected,
                "row {row}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-11. Technique: property. Oracle: specification.
        ///
        /// Two operators set the clock exactly where each centre lies in
        /// the other's interval, and as many operators split evenly
        /// between two stretches apart never do.
        #[test]
        fn two_operators_agree_only_with_each_centre_in_the_other_s_interval(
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
            let selected = indices(select(two(), &algorithm, &two_operators));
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
            prop_assert_eq!(indices(select(two(), &algorithm, &tied)), Vec::<usize>::new());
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
            let selected = indices(select(two(), &algorithm, &candidates));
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
            let selected = indices(select(none_known, &algorithm, &addresses));
            if honest >= 2 {
                prop_assert_eq!(selected, (0..honest).collect::<Vec<usize>>());
            } else {
                prop_assert_eq!(selected, Vec::<usize>::new());
            }
        }


        /// Verifies: REQ-TIME-9, REQ-TIME-10. Technique: property. Oracle: invariant.
        #[test]
        fn honest_operators_in_the_majority_decide_whatever_the_others_say(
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
            let selected = select(two(), &algorithm, &candidates);
            let selected = selected.map_or_else(Vec::new, |selected| selected.sources);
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
    }
}
