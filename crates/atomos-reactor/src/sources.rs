// SPDX-License-Identifier: Apache-2.0

//! The connections each source holds, bounded across every thread of a
//! reactor (API-1118): a source that opens more than its share is refused
//! at the accept, before any byte of it is read.
//!
//! A source is a peer's IPv4 address, or its IPv6 address's /64 -- the
//! prefix one host is given, inside which it chooses addresses at will.
//! The counts are kept without a lock, in a count-min table: two rows of
//! counters, a source counted in one counter of each row, chosen by keyed
//! hashes whose key is drawn at the reactor's start, so that no peer can
//! choose addresses that share its counters with another's. A source's
//! count is the lesser of its two counters: never less than what it holds,
//! more only where both its counters are shared -- a source refused early
//! rather than one let past its bound.
//!
//! Admits of one source on several threads at once interleave their adds,
//! so an admit is not judged by what its own two adds answered: two admits
//! can each be the first on one row and both be let in. It adds to row 0,
//! then to row 1, then looks at row 0 again, and is judged by that second
//! look, less its own add, and by what its add on row 1 answered. Of the
//! admits let in together, the one whose add on row 1 comes last finds all
//! the others in both -- in row 1 by their adds before its own, in row 0
//! by the ordering that add takes from theirs -- so no source is let past
//! its bound whatever the threads do; [`Sources::admit`] holds the proof.

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// The bits of a row's index: 65 536 counters a row.
const ROW_BITS: u32 = 16;

/// The counters of a row.
const ROW: usize = 1 << ROW_BITS;

/// The bits of a hash that index a row.
const ROW_MASK: u64 = (1 << ROW_BITS) - 1;

/// The connections of each source, held across a reactor's threads.
#[derive(Debug)]
pub(crate) struct Sources {
    /// The most connections one source holds at once.
    most: u32,
    /// The rows of counters, each counter a source's connections where no
    /// other source shares it.
    rows: [Box<[AtomicU32]>; 2],
    /// The keys of the rows' hashes.
    keys: [RandomState; 2],
}

/// A connection a source was let hold: its count given back as it is
/// dropped.
#[derive(Debug)]
#[must_use = "the connection is counted while this is held"]
pub(crate) struct Admitted {
    sources: Arc<Sources>,
    places: [usize; 2],
}

impl Sources {
    /// Every source held to at most `most` connections at once.
    #[must_use]
    pub(crate) fn new(most: u32) -> Self {
        Self {
            most,
            rows: [row(), row()],
            keys: [RandomState::new(), RandomState::new()],
        }
    }

    /// A connection of `peer` counted, where its source holds fewer than
    /// the bound; `None` where it holds as many.
    ///
    /// Why no source is let past its bound, whatever the threads do: take
    /// the admits let in for one source and held together -- none giving
    /// its count back before the others are judged -- and among them the
    /// one whose add on row 1 comes last in that counter's order of
    /// changes. That add answers all the others' adds on row 1. Each of
    /// them added on row 0 before it added on row 1, and every change of a
    /// counter is a read-modify-write, which continues the release
    /// sequence of each add before it: the last add's acquire half takes
    /// the others' release halves, so their adds on row 0 happen before its
    /// second look at row 0, which by coherence reads none older. Both of
    /// its answers count every other admit held, so were the others as
    /// many as the bound, it would have been refused: at most the bound are
    /// let in together. A give-back only
    /// takes away what its own add put, so no counter reads less than the
    /// admits still counted in it. An admit that meets no other is judged
    /// by what its source holds, and is let in where that is below the
    /// bound; the first of several to add on row 1 is let in where the
    /// source held fewer than the bound before them.
    #[must_use = "the connection is counted while what it answers is held"]
    pub(crate) fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<Admitted> {
        let places = self.places(peer);
        // Ordering: AcqRel -- paired with the other admits' second look at row 0 (Acquire); what
        // the bound needs of this add is that it comes before this admit's add on row 1, whose
        // release half publishes it.
        self.counter(0, places[0]).fetch_add(1, Ordering::AcqRel);
        // Ordering: AcqRel -- the chain the bound rests on: the release half publishes this
        // admit's add on row 0 to every admit whose add on row 1 comes later, and the acquire
        // half takes the adds on row 0 of every admit whose add on row 1 came before.
        let second = self.counter(1, places[1]).fetch_add(1, Ordering::AcqRel);
        // Ordering: Acquire -- paired with the adds on row 0 (AcqRel); it follows this admit's
        // acquiring add on row 1, so it reads every add on row 0 that add took. Less its own add,
        // which it reads too.
        let first = self
            .counter(0, places[0])
            .load(Ordering::Acquire)
            .saturating_sub(1);
        let admitted = Admitted {
            sources: Arc::clone(self),
            places,
        };
        if first.min(second) < self.most {
            Some(admitted)
        } else {
            // Dropped, it gives back what it took.
            None
        }
    }

    /// The counter of each row `peer`'s source is counted in.
    fn places(&self, peer: IpAddr) -> [usize; 2] {
        let source = source(peer);
        [0, 1].map(|row| usize::try_from(self.keys[row].hash_one(source) & ROW_MASK).unwrap_or(0))
    }

    /// The counter `place` of row `row`.
    fn counter(&self, row: usize, place: usize) -> &AtomicU32 {
        // Both rows have `ROW` counters and every place is below it.
        &self.rows[row][place % ROW]
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        for (row, &place) in self.places.iter().enumerate() {
            // Ordering: Release -- paired with the admits' acquiring adds and second looks: the
            // connection's end comes before the place it frees is counted free. A give-back is a
            // read-modify-write, so it continues the release sequence of every add before it on
            // its counter and breaks no admit's chain.
            self.sources
                .counter(row, place)
                .fetch_sub(1, Ordering::Release);
        }
    }
}

/// A row of counters, none counting.
fn row() -> Box<[AtomicU32]> {
    (0..ROW).map(|_| AtomicU32::new(0)).collect()
}

/// The source of a peer's address: an IPv4 address whole, an IPv6
/// address's /64 -- an IPv4 address mapped into IPv6 taken as the IPv4
/// address it is.
fn source(peer: IpAddr) -> u128 {
    match peer {
        IpAddr::V4(address) => u128::from(address.to_bits()),
        IpAddr::V6(address) => address.to_ipv4_mapped().map_or_else(
            || (address.to_bits() >> 64) | (1 << 64),
            |mapped| u128::from(mapped.to_bits()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Barrier};

    use proptest::prelude::*;

    use super::{Sources, source};

    /// How many connections `peer`'s source holds in `sources`, as its
    /// table counts them: never fewer than it holds.
    fn table_count(sources: &Sources, peer: IpAddr) -> u32 {
        let places = sources.places(peer);
        [0, 1]
            .map(|row| {
                // Ordering: Relaxed -- read on the thread that counted and gave back, after
                // it did, or after the threads that did are joined; the counters publish no
                // other data.
                sources.counter(row, places[row]).load(Ordering::Relaxed)
            })
            .into_iter()
            .min()
            .unwrap_or(0)
    }

    /// How an admit is judged, in the model of its steps.
    #[derive(Debug, Clone, Copy)]
    enum Judging {
        /// `admit`'s: by a second look at row 0, less its own add, and by
        /// what its add on row 1 answered.
        SecondLook,
        /// The form before it: by what its own two adds answered alone.
        OwnAdds,
    }

    /// One admit in the model: its next step, and what its adds answered.
    ///
    /// Its steps are `admit`'s and its refusal's atomic ones: 0 adds to
    /// row 0, 1 adds to row 1, 2 looks at row 0 again and judges; one
    /// refused gives back on row 0 at 3 and on row 1 at 4. At 5 it has
    /// ended, let in and held, or refused and given back.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    struct Admit {
        /// Its next step.
        next: u8,
        /// What its add on row 0 answered.
        first: u32,
        /// What its add on row 1 answered.
        second: u32,
    }

    /// The model of one source's two counters, the admits on it, and the
    /// drop of one connection it held from the start.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct Model {
        counters: [u32; 2],
        admits: Vec<Admit>,
        /// The drop's steps left: at 2 it gives back on row 0 -- the
        /// connection ended --, at 1 on row 1, at 0 it has ended.
        drop: u8,
        /// The connections let in and not ended.
        held: u32,
        /// The admits let in.
        let_in: u32,
    }

    impl Model {
        /// The model after the next step of `thread` -- an admit, or past
        /// the admits the drop --, `None` where that thread has ended.
        fn step(&self, thread: usize, judging: Judging, most: u32) -> Option<Self> {
            let mut next = self.clone();
            let Some(admit) = next.admits.get_mut(thread) else {
                match next.drop {
                    2 => {
                        next.counters[0] -= 1;
                        next.held -= 1;
                    }
                    1 => next.counters[1] -= 1,
                    _ => return None,
                }
                next.drop -= 1;
                return Some(next);
            };
            match admit.next {
                0 => {
                    admit.first = next.counters[0];
                    next.counters[0] += 1;
                }
                1 => {
                    admit.second = next.counters[1];
                    next.counters[1] += 1;
                }
                2 => {
                    let first = match judging {
                        Judging::SecondLook => next.counters[0] - 1,
                        Judging::OwnAdds => admit.first,
                    };
                    if first.min(admit.second) < most {
                        admit.next = 5;
                        next.held += 1;
                        next.let_in += 1;
                        return Some(next);
                    }
                }
                3 => next.counters[0] -= 1,
                4 => next.counters[1] -= 1,
                _ => return None,
            }
            admit.next += 1;
            Some(next)
        }
    }

    /// What every interleaving of a model's steps came to.
    #[derive(Debug, Default)]
    struct Outcome {
        /// Whether any held more than the bound at once.
        past_bound: bool,
        /// Whether any ended with none of the admits let in.
        none_let_in: bool,
        /// The states the interleavings pass through.
        states: usize,
    }

    /// Every interleaving of `admits` admits' steps of one source bound to
    /// `most`, which holds `held` connections at the start -- one, whose
    /// drop is a thread too, or none: each state reached is searched once,
    /// and every step out of it taken.
    fn interleavings(judging: Judging, admits: usize, most: u32, held: u32) -> Outcome {
        let start = Model {
            counters: [held; 2],
            admits: vec![Admit::default(); admits],
            drop: if held == 0 { 0 } else { 2 },
            held,
            let_in: 0,
        };
        let mut seen = HashSet::new();
        let mut open = vec![start];
        let mut outcome = Outcome::default();
        while let Some(model) = open.pop() {
            if !seen.insert(model.clone()) {
                continue;
            }
            let steps: Vec<Model> = (0..=admits)
                .filter_map(|thread| model.step(thread, judging, most))
                .collect();
            if steps.is_empty() {
                outcome.none_let_in |= model.let_in == 0;
            }
            for next in steps {
                outcome.past_bound |= next.held > most;
                open.push(next);
            }
        }
        outcome.states = seen.len();
        outcome
    }

    /// Verifies: API-1118. Technique: exhaustive. Oracle: invariant.
    /// Two and three admits of one source, bound to one and to two, with
    /// none held or with one held whose drop runs among them: in every
    /// interleaving of their atomic steps none is let past the bound, and
    /// where the source held fewer than the bound one at least is let in.
    /// The form before, judged by its own two adds alone, is caught past
    /// its bound in every configuration whose admits and held connection
    /// are more than the bound -- two let in past a bound of one among
    /// them -- and in no other.
    #[test]
    fn no_interleaving_of_admits_and_a_drop_lets_a_source_past_its_bound() {
        for admits in [2, 3] {
            for most in [1, 2] {
                for held in [0, 1] {
                    let case = format!("{admits} admits, bound {most}, {held} held");
                    let mended = interleavings(Judging::SecondLook, admits, most, held);
                    assert!(!mended.past_bound, "{case}: let past its bound");
                    assert!(mended.states > 1, "{case}: no step taken");
                    if held < most {
                        assert!(!mended.none_let_in, "{case}: none let in");
                    }
                    let before = interleavings(Judging::OwnAdds, admits, most, held);
                    let can_pass = u32::try_from(admits).expect("a few") + held > most;
                    assert_eq!(before.past_bound, can_pass, "{case}: the form before");
                }
            }
        }
    }

    /// Verifies: API-1118. Technique: scenario. Oracle: invariant.
    /// Sixteen threads started together admit one address over and over,
    /// each holding what it is let in a moment and dropping it: the most
    /// held at once, counted between each let-in and its drop, never
    /// passes the bound, and the table counts none once all have ended.
    #[test]
    fn many_threads_admitting_one_address_at_once_never_hold_past_its_bound() {
        const THREADS: usize = 16;
        const ROUNDS: usize = 20_000;
        const MOST: u32 = 2;
        let sources = Arc::new(Sources::new(MOST));
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let held = AtomicU32::new(0);
        let most_held = AtomicU32::new(0);
        let start = Barrier::new(THREADS);
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    start.wait();
                    for _ in 0..ROUNDS {
                        if let Some(admitted) = sources.admit(peer) {
                            let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                            most_held.fetch_max(now, Ordering::SeqCst);
                            held.fetch_sub(1, Ordering::SeqCst);
                            drop(admitted);
                        }
                    }
                });
            }
        });
        let most_held = most_held.into_inner();
        assert!(most_held <= MOST, "{most_held} held at once, past {MOST}");
        assert!(most_held > 0, "none let in");
        assert_eq!(table_count(&sources, peer), 0);
    }

    #[test]
    fn a_source_holds_at_most_its_bound_and_is_let_in_again_as_one_ends() {
        let sources = Arc::new(Sources::new(2));
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let first = sources.admit(peer).expect("the first");
        let second = sources.admit(peer).expect("the second");
        assert_eq!(sources.admit(peer).map(|_| ()), None);
        assert_eq!(table_count(&sources, peer), 2);
        // Another source is not this one's.
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));
        let _other = sources.admit(other).expect("another source's");
        drop(first);
        assert_eq!(table_count(&sources, peer), 1);
        let _third = sources.admit(peer).expect("let in again");
        drop(second);
    }

    #[test]
    fn an_ipv6_host_is_its_slash_64_and_a_mapped_ipv4_address_the_address() {
        let one: Ipv6Addr = "2001:db8:1:2::1".parse().expect("an address");
        let other: Ipv6Addr = "2001:db8:1:2:ffff::9".parse().expect("an address");
        let next: Ipv6Addr = "2001:db8:1:3::1".parse().expect("an address");
        assert_eq!(source(IpAddr::V6(one)), source(IpAddr::V6(other)));
        assert_eq!(source(IpAddr::V6(next)), (next.to_bits() >> 64) | (1 << 64));
        let mapped = Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped();
        assert_eq!(
            source(IpAddr::V6(mapped)),
            source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
        );
        let sources = Arc::new(Sources::new(1));
        let _held = sources.admit(IpAddr::V6(one)).expect("the first");
        assert_eq!(sources.admit(IpAddr::V6(other)).map(|_| ()), None);
        let _next = sources.admit(IpAddr::V6(next)).expect("another /64");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// However many sources hold connections, none is let past its
        /// bound, and every refusal is of a source the table counts at it.
        #[test]
        fn no_source_is_let_past_its_bound(
            peers in proptest::collection::vec(any::<u32>(), 1..400),
            most in 1_u32..4,
        ) {
            let sources = Arc::new(Sources::new(most));
            let mut held = Vec::new();
            let mut counted = std::collections::HashMap::<u32, u32>::new();
            for peer in peers {
                let address = IpAddr::V4(Ipv4Addr::from_bits(peer % 64));
                match sources.admit(address) {
                    Some(admitted) => {
                        let count = counted.entry(peer % 64).or_default();
                        *count += 1;
                        prop_assert!(*count <= most);
                        held.push(admitted);
                    }
                    None => prop_assert!(table_count(&sources, address) >= most),
                }
            }
            drop(held);
            prop_assert_eq!(table_count(&sources, IpAddr::V4(Ipv4Addr::from_bits(1))), 0);
        }
    }
}
