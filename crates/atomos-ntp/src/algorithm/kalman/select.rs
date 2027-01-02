// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Adopted from ntp-proto 1.9.0's `src/algorithm/kalman/select.rs`, which it
//! follows no longer: Statime replaced that algorithm by statime-algo's
//! (decision 0153 item 12); what atomos changed from it is in the crate's
//! `ATTRIBUTION.md`.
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
//! that span where it holds a centre and no more than `f` short of it -- a
//! centre outside counting short only where its operator does not vouch.
//! The operators whose centre lies in it survive with all their servers,
//! and give the time; an operator whose centre lies outside, but within
//! one of whose standard deviations every centre inside lies, vouches for
//! that time without giving one: it counts for the majority and the quorum
//! and votes the leap second, and the time is held within its core
//! (decision 0207, amended 2026-12-31). Two honest operators of unequal
//! width agree so -- the wide one's centre may lie outside the narrow
//! one's whole interval -- where RFC 5905 alone set nothing until a later
//! answer happened to fall in it. The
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
//! A liar whose interval only touches an honest one makes a stretch
//! covered by as many intervals as the honest pair's: the span then
//! reaches from the one stretch to the other, and the liar's centre lies
//! outside it, so it never gives the time; where an honest centre lies
//! outside too, as when the honest pair only touches, nothing is set.

use std::collections::BTreeMap;

use super::{AlgorithmConfiguration, SourceSnapshot};
use crate::configuration::{Origin, Synchronisation};

/// Which bound of an interval an edge is. At the same time a start sorts
/// first and an end last, so that intervals that touch overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Edge {
    /// The interval opens.
    Start,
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

    /// Whether `point` lies in it, its bounds included.
    fn holds(self, point: f64) -> bool {
        self.low <= point && point <= self.high
    }

    /// Where it and `other` meet; none where they do not.
    fn meeting(self, other: Self) -> Option<Self> {
        Some(Self {
            low: self.low.max(other.low),
            high: self.high.min(other.high),
        })
        .filter(|met| met.low <= met.high)
    }
}

/// An operator's interval and its core: the intersection of its servers'
/// offsets give or take their standard deviations times
/// [`AlgorithmConfiguration::vouching_statistical_weight`] -- none where
/// they do not meet.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Voiced {
    /// Where its time lies.
    interval: Interval,
    /// The time it vouches for, where it gives none in the span.
    core: Option<Interval>,
}

/// Whether the operator `voiced` agrees with the time `span` gives among
/// the operators `all`: its centre lies in the span, or its core holds
/// every centre of theirs that does -- it vouches for the time those give
/// without giving one.
fn agrees(span: Interval, voiced: Voiced, all: &[Voiced]) -> bool {
    span.holds(voiced.interval.centre())
        || voiced.core.is_some_and(|core| {
            all.iter()
                .map(|other| other.interval.centre())
                .filter(|centre| span.holds(*centre))
                .all(|centre| core.holds(centre))
        })
}

/// The lowest point, taking `edges` from below, where `needed` intervals
/// are open -- or, from above with `opening` an end, the highest.
fn bound<'a>(
    edges: impl Iterator<Item = &'a (f64, Edge)>,
    opening: Edge,
    needed: usize,
) -> Option<f64> {
    let mut open = 0usize;
    for &(time, edge) in edges {
        if edge == opening {
            open += 1;
            if open >= needed {
                return Some(time);
            }
        } else {
            open = open.saturating_sub(1);
        }
    }
    None
}

/// The span RFC 5905's clock select finds over the operators `voiced` of
/// `count`, those without an interval wrong already: the lowest and the
/// highest point where all but `f` overlap, for the least `f` that gives
/// one with a centre in it and no more than `f` wrong or disagreeing
/// ([`agrees`]); none where no `f` below half does. A span of a single
/// point is one, where RFC 5905 asks for more: a clock read directly may
/// have no width to speak of.
fn span(voiced: &[Voiced], count: usize) -> Option<Interval> {
    let mut edges: Vec<(f64, Edge)> = Vec::with_capacity(2 * voiced.len());
    for one in voiced {
        edges.push((one.interval.low, Edge::Start));
        edges.push((one.interval.high, Edge::End));
    }
    edges.sort_by(|one, other| one.0.total_cmp(&other.0).then(one.1.cmp(&other.1)));
    for allowed in (0..count).take_while(|allowed| 2 * allowed < count) {
        let needed = count - allowed;
        let (Some(low), Some(high)) = (
            bound(edges.iter(), Edge::Start, needed),
            bound(edges.iter().rev(), Edge::End, needed),
        ) else {
            continue;
        };
        let span = Interval { low, high };
        let centred = voiced.iter().any(|one| span.holds(one.interval.centre()));
        let outside = count - voiced.len()
            + voiced
                .iter()
                .filter(|one| !agrees(span, **one, voiced))
                .count();
        if centred && outside <= allowed {
            return Some(span);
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

/// Each voice's interval and core among the `usable` sources, whom each
/// votes as by `voice`, its interval `radius` wide on a side and its core
/// `vouching` standard deviations: the intersections of its servers'; a
/// voice whose servers do not meet has no interval, and still counts.
fn voices_of<Index: Copy>(
    usable: &[&SourceSnapshot<Index>],
    voice: impl Fn(Origin) -> Voice,
    radius: impl Fn(&SourceSnapshot<Index>) -> f64,
    vouching: f64,
) -> BTreeMap<Voice, Option<Voiced>> {
    let mut operators: BTreeMap<Voice, Option<Voiced>> = BTreeMap::new();
    for snapshot in usable {
        let around = |radius: f64| Interval {
            low: snapshot.offset() - radius,
            high: snapshot.offset() + radius,
        };
        let own = Voiced {
            interval: around(radius(snapshot)),
            core: Some(around(snapshot.offset_uncertainty() * vouching)),
        };
        operators
            .entry(voice(snapshot.origin))
            .and_modify(|voiced| {
                *voiced = voiced.and_then(|voiced| {
                    Some(Voiced {
                        interval: voiced.interval.meeting(own.interval)?,
                        core: voiced
                            .core
                            .zip(own.core)
                            .and_then(|(one, other)| one.meeting(other)),
                    })
                });
            })
            .or_insert(Some(own));
    }
    operators
}

/// What the selection takes, where their agreement may set the clock.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Selection<Index: Copy> {
    /// Every source of an operator that agrees: the majority and the
    /// quorum are counted over these, and the leap second voted.
    pub(super) agreeing: Vec<SourceSnapshot<Index>>,
    /// Those whose operator's centre lies in the span: the time is theirs
    /// alone.
    pub(super) steering: Vec<SourceSnapshot<Index>>,
    /// Where the time they give is held: the span, and within it the core
    /// of every operator that only vouches. Each server's own offset
    /// weighs in the combination, and one of an operator that agrees by
    /// the intersection of its servers' intervals may say a time outside
    /// it.
    pub(super) held: Interval,
    /// The span they agree in.
    pub(super) span: Interval,
    /// The stretches a majority of every operator counted covers with its
    /// interval -- not only those that give the time, so that a liar does
    /// not pick the electorate.
    pub(super) covered: Vec<Interval>,
}

impl<Index: Copy> Selection<Index> {
    /// Where a time combined at `offset` is set: the nearest point of
    /// where it is held that a majority of the operators' intervals
    /// covers; where that holds none, the nearest point of the span one
    /// covers -- the span's ends are such points, as `m - f` intervals
    /// overlap there and `2f < m`. None only where no point is covered.
    /// With one operator lying, the time so lies in an honest operator's
    /// interval (decision 0207, amended 2026-12-31).
    pub(super) fn place(&self, offset: f64) -> Option<f64> {
        let nearest = |within: Interval| {
            self.covered
                .iter()
                .filter_map(|stretch| stretch.meeting(within))
                .map(|piece| offset.max(piece.low).min(piece.high))
                .min_by(|one, other| (one - offset).abs().total_cmp(&(other - offset).abs()))
        };
        nearest(self.held).or_else(|| nearest(self.span))
    }
}

/// The stretches of the operators' intervals `voiced` where `needed` of
/// them overlap at least, its bounds included: intervals that touch
/// overlap.
fn covered(voiced: &[Voiced], needed: usize) -> Vec<Interval> {
    let mut edges: Vec<(f64, Edge)> = Vec::with_capacity(2 * voiced.len());
    for one in voiced {
        edges.push((one.interval.low, Edge::Start));
        edges.push((one.interval.high, Edge::End));
    }
    edges.sort_by(|one, other| one.0.total_cmp(&other.0).then(one.1.cmp(&other.1)));
    let mut stretches = Vec::new();
    let mut open = 0usize;
    let mut from = None;
    for (time, edge) in edges {
        if edge == Edge::Start {
            open += 1;
            if open == needed {
                from = Some(time);
            }
        } else {
            if open == needed
                && let Some(low) = from.take()
            {
                stretches.push(Interval { low, high: time });
            }
            open = open.saturating_sub(1);
        }
    }
    stretches
}

/// The sources of the operators that agree on the time, those that give
/// it, and where it is held, where their agreement may set the clock; none
/// where it may not.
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
    let operators = voices_of(
        &usable,
        voice,
        radius,
        algorithm.vouching_statistical_weight,
    );
    let voiced: Vec<Voiced> = operators.values().filter_map(|voiced| *voiced).collect();
    let agreed = span(&voiced, operators.len())?;
    let agreeing: Vec<Voice> = operators
        .iter()
        .filter_map(|(origin, one)| {
            one.filter(|one| agrees(agreed, *one, &voiced))
                .map(|_| *origin)
        })
        .collect();
    let steering: Vec<Voice> = operators
        .iter()
        .filter_map(|(origin, one)| {
            one.filter(|one| agreed.holds(one.interval.centre()))
                .map(|_| *origin)
        })
        .collect();
    // The span, and within it every vouching core: each holds every
    // centre in the span, and one is there at least.
    let held = operators
        .iter()
        .filter(|(origin, _)| agreeing.contains(*origin) && !steering.contains(*origin))
        .filter_map(|(_, one)| one.and_then(|one| one.core))
        .fold(agreed, |held, core| held.meeting(core).unwrap_or(held));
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
    (majority && quorum).then(|| {
        let of = |voices: &[Voice]| -> Vec<SourceSnapshot<Index>> {
            usable
                .iter()
                .filter(|snapshot| voices.contains(&voice(snapshot.origin)))
                .map(|snapshot| **snapshot)
                .collect()
        };
        Selection {
            agreeing: of(&agreeing),
            steering: of(&steering),
            held,
            span: agreed,
            covered: covered(&voiced, operators.len() / 2 + 1),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_testkit::floats;
    use proptest::prelude::{prop_assert, prop_assert_eq, prop_assume, proptest};

    use super::{Selection, select};
    use crate::algorithm::kalman::combiner::combine;
    use crate::algorithm::kalman::tests::{server, snapshot};
    use crate::algorithm::kalman::{AlgorithmConfiguration, SourceSnapshot};
    use crate::configuration::{Origin, SourceId, Synchronisation};
    use crate::packet::LeapIndicator;

    /// The server of source `index`, of no known operator.
    fn unattributed(index: u32) -> Origin {
        Origin::Unattributed(SourceId(index))
    }

    /// The sources of the operators that agree, by index; none where none
    /// does.
    fn indices(selected: Option<Selection<usize>>) -> Vec<usize> {
        steering_of(&selected.map_or_else(Vec::new, |selected| selected.agreeing))
    }

    /// The indices of `selected`, in order.
    fn steering_of(selected: &[SourceSnapshot<usize>]) -> Vec<usize> {
        let mut indices: Vec<usize> = selected.iter().map(|snapshot| snapshot.index).collect();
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
        unsynchronised.leap_indicator = LeapIndicator::Unsynchronised;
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
        // pair as good as the honest pair, left of it, where a sweep from
        // below meets it first; with two centres outside either pair's
        // overlap, RFC 5905 takes neither. The numbers are binary
        // fractions, so that the touching is exact.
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

    /// An answer of `operator`'s server, source `index`: `centre` seconds
    /// off, give or take `uncertainty` (a standard deviation), over a round
    /// trip of `delay` seconds -- its interval twice the one and a quarter
    /// of the other wide on each side, its core the one, under the
    /// defaults.
    fn heard(
        index: usize,
        operator: u32,
        centre: f64,
        uncertainty: f64,
        delay: f64,
    ) -> SourceSnapshot<usize> {
        let mut heard = snapshot(index, server(operator), centre, uncertainty);
        heard.delay = delay;
        heard
    }

    /// The time `selected` gives -- its steering sources combined, held
    /// where it is held -- and the leap second every agreeing one votes.
    fn time_of(selected: &Selection<usize>) -> (f64, LeapIndicator) {
        let combined = combine(
            &selected.steering,
            &selected.agreeing,
            &AlgorithmConfiguration::default(),
        )
        .expect("one steering at least");
        let time = selected
            .place(combined.estimate.offset())
            .expect("a point a majority covers");
        (time, combined.leap_indicator)
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-11, REQ-TIME-34. Technique: boundary. Oracle: specification.
    #[test]
    fn two_operators_of_unequal_width_agree_in_either_order_and_the_narrow_one_gives_the_time() {
        let algorithm = AlgorithmConfiguration::default();
        // The two first answers of 2026-12-31's year-before run, measured
        // 18 microseconds apart: netnod's narrow interval lies inside
        // PTB's, whose centre lies 0.54 ms short of it -- 0.76 of PTB's
        // standard deviation from netnod's centre. RFC 5905 alone counted
        // that centre against the span, and nothing was set for 16.5 s,
        // until PTB's next answer fell inside.
        let netnod = |index| heard(index, 1, 3_434_082.929_518, 0.000_301, 0.000_602);
        let ptb = |index| heard(index, 2, 3_434_082.928_224, 0.001_714, 0.003_427);
        for (order, candidates) in [
            ("netnod first", [netnod(0), ptb(1)]),
            ("PTB first", [ptb(0), netnod(1)]),
        ] {
            let selected = select(two(), &algorithm, &candidates).expect("agreed");
            let narrow = usize::from(order == "PTB first");
            assert_eq!(steering_of(&selected.agreeing), [0, 1], "{order}");
            assert_eq!(steering_of(&selected.steering), [narrow], "{order}");
            assert_eq!(
                time_of(&selected),
                (3_434_082.929_518, LeapIndicator::NoWarning),
                "{order}"
            );
            // RFC 5905's select alone: nothing.
            let alone = AlgorithmConfiguration {
                vouching_statistical_weight: 0.0,
                ..algorithm
            };
            assert_eq!(select(two(), &alone, &candidates), None, "{order}");
        }
        // PTB's next answer, 16.5 s on: its centre in netnod's interval,
        // both give the time, as before.
        let later = [
            netnod(0),
            heard(1, 2, 3_434_082.928_935, 0.001_714, 0.003_427),
        ];
        let selected = select(two(), &algorithm, &later).expect("agreed");
        assert_eq!(steering_of(&selected.steering), [0, 1]);
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-11. Technique: boundary. Oracle: specification.
    #[test]
    fn two_operators_that_only_touch_or_overlap_beside_their_centres_set_nothing() {
        let algorithm = AlgorithmConfiguration::default();
        // The breaker of the one that vouches: two operators share the
        // span they meet in; where neither centre lies in it, there is no
        // time to vouch for and nothing is set, however wide a core.
        // Binary fractions, so that the touching is exact.
        let touching = [
            snapshot(0, server(1), 0.0, 0.007_812_5),
            snapshot(1, server(2), 0.031_25, 0.007_812_5),
        ];
        let overlapping = [heard(0, 1, 0.0, 0.01, 0.0), heard(1, 2, 0.03, 0.005, 0.04)];
        let wide = AlgorithmConfiguration {
            vouching_statistical_weight: 10.0,
            ..algorithm
        };
        for candidates in [touching, overlapping] {
            assert_eq!(
                select(two(), &algorithm, &candidates),
                None,
                "{candidates:?}"
            );
            assert_eq!(select(two(), &wide, &candidates), None, "{candidates:?}");
        }
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_answer_whose_round_trip_was_drawn_out_neither_vouches_nor_pulls() {
        let algorithm = AlgorithmConfiguration::default();
        // An answer of a small uncertainty whose round trip an attacker on
        // the path drew out: its interval is wide by the delay and holds
        // the honest centre, its own centre 0.15 s away, 1,500 of its
        // standard deviations. It vouches for nothing: beside one honest
        // operator there is no quorum, beside two it is left out, and the
        // time is theirs.
        let drawn = heard(2, 3, 0.15, 0.000_1, 0.8);
        let honest = heard(0, 1, 0.0, 0.001, 0.0);
        assert_eq!(select(two(), &algorithm, &[honest, drawn]), None);
        let candidates = [honest, heard(1, 2, 0.000_5, 0.001, 0.0), drawn];
        let selected = select(two(), &algorithm, &candidates).expect("agreed");
        assert_eq!(steering_of(&selected.agreeing), [0, 1]);
        assert_eq!(steering_of(&selected.steering), [0, 1]);
        let (time, _) = time_of(&selected);
        assert!((0.0..=0.000_5).contains(&time), "{time}");
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: partition. Oracle: specification.
    #[test]
    fn one_operator_of_three_that_disagrees_is_left_out_beside_one_that_vouches() {
        let algorithm = AlgorithmConfiguration::default();
        // A narrow honest operator, a wide one whose centre lies outside
        // the narrow interval but within whose standard deviation the
        // narrow centre lies, and a liar half a second away: the two agree,
        // a majority of three; the liar is left out, and the narrow one
        // alone gives the time.
        let candidates = [
            heard(0, 1, 0.0, 0.001, 0.0),
            heard(1, 2, 0.008, 0.01, 0.0),
            heard(2, 3, 0.5, 0.001, 0.0),
        ];
        let selected = select(two(), &algorithm, &candidates).expect("agreed");
        assert_eq!(steering_of(&selected.agreeing), [0, 1]);
        assert_eq!(steering_of(&selected.steering), [0]);
        assert_eq!(time_of(&selected).0, 0.0);
        // The third between them instead of away: its centre lies in the
        // span with the narrow one's, and the wide one vouches for both.
        let between = [
            heard(0, 1, 0.0, 0.001, 0.0),
            heard(1, 2, 0.008, 0.01, 0.0),
            heard(2, 3, 0.003, 0.001, 0.0),
        ];
        let selected = select(two(), &algorithm, &between).expect("agreed");
        assert_eq!(steering_of(&selected.agreeing), [0, 1, 2]);
        assert_eq!(steering_of(&selected.steering), [0, 2]);
    }

    /// Verifies: REQ-TIME-220, REQ-TIME-34. Technique: boundary. Oracle: specification.
    #[test]
    fn an_interval_past_the_distance_limit_neither_counts_nor_vouches() {
        let algorithm = AlgorithmConfiguration::default();
        // `maximum_source_uncertainty`, 0.25 s: an operator whose core
        // holds the narrow centre vouches up to it, and an interval wider
        // on a side than that is no second voice. Binary fractions, so
        // that the radius meets the limit exactly.
        let at = |delay: f64| {
            [
                heard(0, 1, 0.0, 1.0 / 8192.0, 0.0),
                heard(1, 2, 1.0 / 2048.0, 1.0 / 1024.0, delay),
            ]
        };
        let selected = select(two(), &algorithm, &at(0.992_187_5)).expect("at the limit");
        assert_eq!(steering_of(&selected.agreeing), [0, 1]);
        assert_eq!(steering_of(&selected.steering), [0]);
        assert_eq!(
            select(two(), &algorithm, &at(0.992_187_5 + 1.0 / 1024.0)),
            None
        );
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: fault-injection. Oracle: specification.
    #[test]
    fn of_two_operators_a_leap_second_is_taken_only_where_both_say_it() {
        let algorithm = AlgorithmConfiguration::default();
        // A narrow liar inside the honest core gives the time alone, the
        // honest operator vouching: it announces a leap second the honest
        // one does not, and none is taken; where both say it, it is.
        let honest = heard(0, 1, 0.0, 0.001, 0.004);
        let mut liar = heard(1, 2, 0.000_9, 0.000_001, 0.0);
        liar.leap_indicator = LeapIndicator::Leap61;
        let selected = select(two(), &algorithm, &[honest, liar]).expect("agreed");
        assert_eq!(steering_of(&selected.steering), [1]);
        assert_eq!(time_of(&selected).1, LeapIndicator::NoWarning);
        let mut both = honest;
        both.leap_indicator = LeapIndicator::Leap61;
        let selected = select(two(), &algorithm, &[both, liar]).expect("agreed");
        assert_eq!(time_of(&selected).1, LeapIndicator::Leap61);
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_time_is_set_only_where_a_majority_of_the_operators_intervals_covers_it() {
        let algorithm = AlgorithmConfiguration::default();
        // An honest operator at 0 s, give or take 10 ms; a second whose
        // path was held back 0.49 s one way, its centre 0.245 s off and its
        // interval reaching back to 0 s; a liar at 0.4 s of a microsecond.
        // RFC 5905 allowing one wrong spans 0 s to 0.4 s, all three
        // centres in it: 0.4 s is covered by the second and the liar, two
        // of three, and is set -- within the delayed honest interval,
        // the bound its path allows. The same mirrored.
        for side in [1.0, -1.0] {
            let candidates = [
                heard(0, 1, 0.0, 0.005, 0.0),
                heard(1, 2, side * 0.245, 0.000_001, 0.98),
                heard(2, 3, side * 0.4, 0.000_001, 0.0),
            ];
            let selected = select(two(), &algorithm, &candidates).expect("agreed");
            let (time, _) = time_of(&selected);
            assert!((time - side * 0.4).abs() < 1e-5, "{side}: {time}");
            assert!((time - side * 0.245).abs() <= 0.245_002, "{side}: {time}");
        }
        // Two honest intervals apart and a liar of a microsecond whose
        // round trip, drawn out, bridges them at 16 ms -- covered by it
        // alone, inside neither honest interval: the time moves to the
        // nearest point a majority covers, 20 ms, where the bridge meets
        // the second.
        let bridged = [
            heard(0, 1, 0.0, 0.005, 0.0),
            heard(1, 2, 0.03, 0.005, 0.0),
            heard(2, 3, 0.016, 0.000_001, 0.12),
        ];
        let selected = select(two(), &algorithm, &bridged).expect("agreed");
        let (time, _) = time_of(&selected);
        assert!((time - 0.02).abs() < 1e-9, "{time}");
        // Honest [-10, 10] ms and [-1, 30] ms and a liar at 20 ms: 20 ms is
        // covered by the second and the liar, and set -- no liar keeps a
        // clock unset by sitting where one honest interval does not reach.
        let liveness = [
            heard(0, 1, 0.0, 0.005, 0.0),
            heard(1, 2, 0.014_5, 0.005, 0.022),
            heard(2, 3, 0.02, 0.000_001, 0.0),
        ];
        let selected = select(two(), &algorithm, &liveness).expect("agreed");
        let (time, _) = time_of(&selected);
        assert!((time - 0.02).abs() < 1e-5, "{time}");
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
        /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: property. Oracle: specification.
        ///
        /// One lying operator, of one server or two, beside an honest one
        /// whose path may be delayed one way, each with filters starting or
        /// stable: every case RFC 5905's select alone sets is set the same
        /// with vouching, and a case only vouching sets lies within the
        /// honest operator's standard deviation of its centre -- no
        /// further than today's worst, which a liar built for the case
        /// reaches under RFC 5905 alone: 0.625 of the honest round trip
        /// while filters start, the honest interval's edge once they are
        /// stable. No leap second one operator alone says is taken.
        #[test]
        fn vouching_moves_the_time_no_further_than_rfc_5905_alone_lets_a_liar(
            honest_starting in proptest::bool::ANY,
            liar_starting in proptest::bool::ANY,
            honest_delay in floats::within(0.001..0.2f64),
            honest_stable in floats::within(0.000_1..0.05f64),
            shift in floats::within(-0.5..0.5f64),
            servers in 1..3usize,
            near in proptest::bool::ANY,
            liars in proptest::collection::vec(
                (floats::within(-1.0..1.0f64), floats::within(0.0..1.2f64), floats::within(0.000_001..0.1f64)),
                2,
            ),
            leaps in proptest::bool::ANY,
        ) {
            let algorithm = AlgorithmConfiguration::default();
            let alone = AlgorithmConfiguration {
                vouching_statistical_weight: 0.0,
                ..algorithm
            };
            // A filter starting holds half its round trip as its standard
            // deviation (`SourceController`'s first reading).
            let sigma = |starting: bool, delay: f64, stable: f64| {
                if starting { delay / 2.0 } else { stable }
            };
            let honest_sigma = sigma(honest_starting, honest_delay, honest_stable);
            let radius = 2.0 * honest_sigma + honest_delay / 4.0;
            // The path to the honest server delayed one way moves its centre
            // by up to half its round trip.
            let honest = shift * honest_delay;
            let honest_answer = heard(0, 1, honest, honest_sigma, honest_delay);
            // Today's worst, reached by RFC 5905's select alone: starting, a
            // liar of the honest round trip whose centre lies at the honest
            // edge, both centres in the span, weighed alike; stable, a liar
            // of tiny uncertainty and a long round trip at the edge.
            let edge = honest + radius * (1.0 - 1e-6);
            let worst = if honest_starting {
                heard(1, 2, edge, honest_delay / 2.0, honest_delay)
            } else {
                heard(1, 2, edge, 0.000_001, 4.0 * radius)
            };
            let worst = [honest_answer, worst];
            let taken = select(two(), &alone, &worst).expect("taken alone");
            let reach = (time_of(&taken).0 - honest).abs();
            let built = if honest_starting { (edge - honest) / 2.0 } else { edge - honest };
            prop_assert!((reach - built).abs() <= radius * 1e-3, "{} {}", reach, built);
            let now = select(two(), &algorithm, &worst).expect("taken now");
            prop_assert_eq!(time_of(&now), time_of(&taken));
            // A liar drawn anywhere, or near: within one and a half honest
            // deviations, where vouching decides.
            let mut candidates = vec![honest_answer];
            for (index, (centre, delay, stable)) in liars.iter().take(servers).enumerate() {
                let centre = if near { centre * 1.5 * honest_sigma } else { centre * 0.6 };
                let mut liar = heard(
                    index + 1,
                    2,
                    honest + centre,
                    sigma(liar_starting, *delay, *stable),
                    *delay,
                );
                if leaps {
                    liar.leap_indicator = LeapIndicator::Leap61;
                }
                candidates.push(liar);
            }
            let now = select(two(), &algorithm, &candidates);
            let before = select(two(), &alone, &candidates);
            if let Some(before) = &before {
                let now = now.as_ref().expect("set as before");
                prop_assert_eq!(time_of(now), time_of(before));
                // Held within the span, and so the honest interval.
                prop_assert!((time_of(before).0 - honest).abs() <= radius * (1.0 + 1e-9) + 1e-12);
            } else if let Some(now) = &now {
                let away = (time_of(now).0 - honest).abs();
                prop_assert!(away <= honest_sigma * (1.0 + 1e-9) + 1e-12, "{}", away);
                prop_assert!(away <= reach + 1e-12, "{} past {}", away, reach);
            }
            if let Some(now) = &now {
                prop_assert_eq!(time_of(now).1, LeapIndicator::NoWarning);
            }
        }

        /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: property. Oracle: specification.
        ///
        /// Of three or four operators, one lying with one server or two and
        /// the paths to the honest ones delayed one way, each filter
        /// starting or stable: wherever the clock is set, its time lies
        /// within an honest operator's interval; and the majority's cover
        /// refuses nothing the selection took -- there is always a point a
        /// majority covers.
        #[test]
        fn of_three_or_four_operators_one_liar_never_sets_a_time_outside_every_honest_interval(
            honest in proptest::collection::vec(
                (floats::within(0.001..0.2f64), floats::within(0.000_1..0.05f64), floats::within(-1.0..1.0f64), proptest::bool::ANY),
                2..4,
            ),
            liars in proptest::collection::vec(
                (floats::within(-0.6..0.6f64), floats::within(0.0..1.2f64), floats::within(0.000_001..0.1f64), proptest::bool::ANY),
                1..3,
            ),
        ) {
            let algorithm = AlgorithmConfiguration::default();
            let sigma = |starting: bool, delay: f64, stable: f64| {
                if starting { delay / 2.0 } else { stable }
            };
            let mut candidates = Vec::new();
            let mut intervals = Vec::new();
            for (index, (delay, stable, shift, starting)) in honest.iter().enumerate() {
                let deviation = sigma(*starting, *delay, *stable);
                let radius = 2.0 * deviation + delay / 4.0;
                // Held back one way, by up to half its round trip: its
                // interval may leave out the true time, 0 s, and two honest
                // intervals may not meet -- where a liar's certainty bridged
                // them, the hold within the span alone set a time inside
                // neither.
                let centre = shift * delay / 2.0;
                intervals.push((centre - radius, centre + radius));
                let operator = u32::try_from(index + 1).expect("small");
                candidates.push(heard(index, operator, centre, deviation, *delay));
            }
            for (centre, delay, stable, starting) in &liars {
                let index = candidates.len();
                candidates.push(heard(index, 100, *centre, sigma(*starting, *delay, *stable), *delay));
            }
            if let Some(selected) = select(two(), &algorithm, &candidates) {
                let combined = combine(&selected.steering, &selected.agreeing, &algorithm)
                    .expect("one steering at least");
                let time = selected.place(combined.estimate.offset());
                prop_assert!(time.is_some(), "no point covered: {:?}", selected.covered);
                let time = time.unwrap_or_default();
                let slack = 1e-9;
                prop_assert!(
                    intervals.iter().any(|(low, high)| low - slack <= time && time <= high + slack),
                    "{} outside {:?}",
                    time,
                    intervals
                );
            }
        }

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
            let selected = selected.map_or_else(Vec::new, |selected| selected.agreeing);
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
