// SPDX-License-Identifier: Apache-2.0

//! A model of a cluster of three voters, two of which two administrators
//! publish to at the same moment, each restart admitted by the member
//! itself ([`atomos_etcd::turn::Admission`]), each member, started again,
//! putting the turn it holds again under a lease of its own
//! ([`atomos_etcd::turn::Renewal`]) and, on trial, either marked good --
//! then giving the turn back once the quorum is whole
//! ([`atomos_etcd::turn::Rejoin`]) -- or starting again into the version
//! before, a restart admitted as any -- checked over every order of every
//! step (roadmap M5.244; decision 0148, amended 2026-12-26).
//!
//! Requirement: a cluster never loses its majority by an update of atomos
//! itself -- at most one voter away at any moment -- and of two members
//! asked to restart at once, exactly one goes; and both do, in turn.
//! Technique: exhaustive model checking -- a breadth-first search over
//! every interleaving of the two admissions' questions (each one etcd
//! answers atomically, as raft orders it), the restarts' stops and starts,
//! the renewals, each trial's end either way, each member's streams
//! noticing a peer gone or back (etcd's five seconds, in any order), an
//! admission or a renewal giving up at its bound, and the turn's lease
//! lapsing. Oracle: the invariant, checked in every state reached; and the
//! states where both restarts are done.
//!
//! The lease lapses at any step but these: while the admission that put
//! the turn under it runs, and between that admission and its machine's
//! stop -- minutes, inside the half hour it lasts (`turn::HELD_FOR`) -- and
//! while its holder is stopped but some running member's streams still
//! reach it, which etcd marks inactive within five seconds. No lease of any
//! length could do without these: a turn lapsed while its holder decides
//! lets another decide the same, and one lapsed before the others see the
//! holder gone lets another count it. Everywhere else it may lapse -- a
//! start slower than the half hour, a trial whose renewal was missed -- and
//! the invariant holds all the same.

mod common;

use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};

use atomos_etcd::answers::{Member, Members, Transacted};
use atomos_etcd::turn::{Admission, Advanced, Rejoin, Renewal, Waiting as _};
use atomos_etcd::{Error, Etcd, Expected, Keys, Then};

use common::voters::id;

/// The members, by their place: 0 and 1 are published to, 2 is not.
const MEMBERS: usize = 3;

/// Where a publication to a member is; each `bool` says whether the
/// restart is the trial's, into the version before.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Publication {
    /// Its restart asked to be admitted; whether the last step said to
    /// wait.
    Admitting(Admission, bool, bool),
    /// Admitted: the machine restarts next.
    Admitted(bool),
    /// Stopped, starting again.
    Stopped(bool),
    /// Started again, its renewal asking; whether the last step said to
    /// wait.
    Renewing(Renewal, bool, bool),
    /// The version written on trial: marked good next, or started out of.
    OnTrial,
    /// Marked good, or back on the version before: its rejoin asking.
    Rejoining(Rejoin),
    /// Back, the turn given back: done.
    Done,
    /// Not admitted within its bound: refused -- the version laid, or a
    /// trial not started out of -- the machine running.
    Refused,
}

/// The cluster's state: each member running or not, each member's view
/// of each other -- whether its streams reach it -- and the turn's key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Cluster {
    running: [bool; MEMBERS],
    /// `reaches[a][b]`: whether `a`'s streams reach `b`.
    reaches: [[bool; MEMBERS]; MEMBERS],
    /// The turn's value and its lease.
    turn: Option<(Vec<u8>, i64)>,
    leases: i64,
    /// The breaker: every transaction says it held, and the key is never
    /// kept -- the turn as if it were not there.
    turnless: bool,
    /// The second breaker: a trial's start again into the version before
    /// is not admitted.
    unadmitted: bool,
}

impl Cluster {
    fn whole() -> Self {
        Self {
            running: [true; MEMBERS],
            reaches: [[true; MEMBERS]; MEMBERS],
            turn: None,
            leases: 0,
            turnless: false,
            unadmitted: false,
        }
    }

    /// Whether a write is committed: raft needs a majority running.
    fn quorate(&self) -> bool {
        self.running.iter().filter(|running| **running).count() * 2 > MEMBERS
    }
}

/// The member at `at`'s own etcd, over the shared cluster.
struct Seen<'a> {
    cluster: &'a RefCell<Cluster>,
    at: usize,
}

impl Etcd for Seen<'_> {
    fn members(&self) -> Result<Option<Members>, Error> {
        let cluster = self.cluster.borrow();
        if !cluster.running[self.at] {
            return Ok(None);
        }
        Ok(Some(Members {
            answering: id(self.at),
            members: (0..MEMBERS)
                .map(|member| Member {
                    id: id(member),
                    learner: false,
                })
                .collect(),
        }))
    }

    fn reached(&self) -> Result<BTreeSet<u64>, Error> {
        let cluster = self.cluster.borrow();
        Ok((0..MEMBERS)
            .filter(|other| *other != self.at && cluster.reaches[self.at][*other])
            .map(id)
            .collect())
    }
}

impl Keys for Seen<'_> {
    fn granted(&self, _: u64) -> Result<i64, Error> {
        let mut cluster = self.cluster.borrow_mut();
        if !cluster.running[self.at] || !cluster.quorate() {
            return Err(Error::Unreached("no quorum".to_owned()));
        }
        cluster.leases += 1;
        Ok(cluster.leases)
    }

    fn compared(&self, _: &str, expected: &Expected, then: &Then) -> Result<Transacted, Error> {
        let mut cluster = self.cluster.borrow_mut();
        if !cluster.running[self.at] || !cluster.quorate() {
            return Err(Error::Unreached("no quorum".to_owned()));
        }
        if cluster.turnless {
            return Ok(Transacted {
                succeeded: true,
                value: None,
            });
        }
        let held = cluster.turn.as_ref().map(|(value, _)| value.clone());
        let holds = match expected {
            Expected::Absent => held.is_none(),
            Expected::Holding(value) => held.as_ref() == Some(value),
        };
        if !holds {
            return Ok(Transacted {
                succeeded: false,
                value: held,
            });
        }
        cluster.turn = match then {
            Then::Put { value, lease } => Some((value.clone(), *lease)),
            Then::Delete => None,
        };
        Ok(Transacted {
            succeeded: true,
            value: None,
        })
    }
}

/// The whole model's state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct State {
    cluster: Cluster,
    publications: [Publication; 2],
}

/// The states one step of the publication to `publishing` leads to from
/// `state`, pushed onto `after`: its next question or move, and where it
/// may, giving up at its bound or a trial's start out of it.
fn stepped(state: &State, publishing: usize, after: &mut Vec<State>) {
    let publication = &state.publications[publishing];
    let mut moved = state.clone();
    let cluster = RefCell::new(moved.cluster.clone());
    let seen = Seen {
        cluster: &cluster,
        at: publishing,
    };
    let changed = match publication {
        Publication::Admitting(admission, waiting, trial) => {
            let mut admission = admission.clone();
            let step = match admission.advance(&seen) {
                Advanced::Done(_) => Publication::Admitted(*trial),
                Advanced::Asking => Publication::Admitting(admission.clone(), false, *trial),
                Advanced::Waiting => Publication::Admitting(admission.clone(), true, *trial),
            };
            // At its bound, a wait gives up, its turn given back.
            if *waiting {
                let mut refused = state.clone();
                let cluster = RefCell::new(refused.cluster.clone());
                let _ = admission.given_back(&Seen {
                    cluster: &cluster,
                    at: publishing,
                });
                refused.cluster = cluster.into_inner();
                refused.publications[publishing] = Publication::Refused;
                after.push(refused);
            }
            Some(step)
        }
        Publication::Admitted(trial) => {
            cluster.borrow_mut().running[publishing] = false;
            Some(Publication::Stopped(*trial))
        }
        Publication::Stopped(trial) => {
            cluster.borrow_mut().running[publishing] = true;
            Some(Publication::Renewing(Renewal::default(), false, *trial))
        }
        Publication::Renewing(renewal, waiting, trial) => {
            // Renewed, or given up at its bound: the version written on
            // trial, or the version before, marked good, rejoining.
            let then = if *trial {
                Publication::Rejoining(Rejoin::default())
            } else {
                Publication::OnTrial
            };
            if *waiting {
                let mut given_up = state.clone();
                given_up.publications[publishing] = then.clone();
                after.push(given_up);
            }
            let mut renewal = renewal.clone();
            Some(match renewal.advance(&seen) {
                Advanced::Done(_) => then,
                Advanced::Asking => Publication::Renewing(renewal, false, *trial),
                Advanced::Waiting => Publication::Renewing(renewal, true, *trial),
            })
        }
        Publication::OnTrial => {
            // Started out of, by the machine alone: admitted as any
            // restart -- or, the second breaker, not.
            let mut fallen = state.clone();
            fallen.publications[publishing] = if state.cluster.unadmitted {
                fallen.cluster.running[publishing] = false;
                Publication::Stopped(true)
            } else {
                Publication::Admitting(Admission::default(), false, true)
            };
            after.push(fallen);
            Some(Publication::Rejoining(Rejoin::default()))
        }
        Publication::Rejoining(rejoin) => {
            let mut rejoin = rejoin.clone();
            Some(match rejoin.advance(&seen) {
                Advanced::Done(()) => Publication::Done,
                Advanced::Asking | Advanced::Waiting => Publication::Rejoining(rejoin),
            })
        }
        Publication::Done | Publication::Refused => None,
    };
    if let Some(publication) = changed {
        moved.cluster = cluster.into_inner();
        moved.publications[publishing] = publication;
        after.push(moved);
    }
}

/// Every state one step on from `state`.
fn next(state: &State) -> Vec<State> {
    let mut after = Vec::new();
    for publishing in 0..2 {
        stepped(state, publishing, &mut after);
    }
    // A member's streams notice another gone, or back, in any order.
    for (from, to) in (0..MEMBERS).flat_map(|from| (0..MEMBERS).map(move |to| (from, to))) {
        let cluster = &state.cluster;
        if from == to || !cluster.running[from] {
            continue;
        }
        let reached = cluster.reaches[from][to];
        if reached != cluster.running[to] {
            let mut moved = state.clone();
            moved.cluster.reaches[from][to] = cluster.running[to];
            after.push(moved);
        }
    }
    // The lease lapses at any step but while the admission that holds the
    // turn runs, between it and its machine's stop, and while its holder is
    // stopped and not yet marked away.
    if let Some((value, _)) = &state.cluster.turn {
        let holder = (0..MEMBERS).find(|member| format!("{:x}", id(*member)).as_bytes() == value);
        let deciding = holder
            .and_then(|holder| state.publications.get(holder))
            .is_some_and(|publication| {
                matches!(
                    publication,
                    Publication::Admitting(..) | Publication::Admitted(_)
                )
            });
        // A holder stopped is marked away by every running member's
        // streams within etcd's five seconds, long before half an hour.
        let unmarked = holder.is_some_and(|holder| {
            !state.cluster.running[holder]
                && (0..MEMBERS).any(|other| {
                    state.cluster.running[other] && state.cluster.reaches[other][holder]
                })
        });
        if !deciding && !unmarked {
            let mut moved = state.clone();
            moved.cluster.turn = None;
            after.push(moved);
        }
    }
    after
}

/// What a search of every order from two publications at once found.
struct Searched {
    /// The states reached.
    states: usize,
    /// The first state with two voters away, or two members admitted at
    /// once, where one was reached.
    broken: Option<State>,
    /// The ends where both restarts are done, the turn given back.
    both_done: usize,
    /// The ends where one was refused at its bound.
    refused: usize,
}

/// Every state reachable from two publications at once, on a cluster whose
/// turn is `turnless` or not, and whose trials start out of the version
/// written `unadmitted` or admitted.
fn searched(turnless: bool, unadmitted: bool) -> Searched {
    let start = State {
        cluster: Cluster {
            turnless,
            unadmitted,
            ..Cluster::whole()
        },
        publications: [
            Publication::Admitting(Admission::default(), false, false),
            Publication::Admitting(Admission::default(), false, false),
        ],
    };
    // Asked, never walked: std's table, by the states' own equality.
    let mut seen: atomos_lookup::Members<State> = [start.clone()].into_iter().collect();
    let mut queue = VecDeque::from([start]);
    let mut found = Searched {
        states: 0,
        broken: None,
        both_done: 0,
        refused: 0,
    };
    while let Some(state) = queue.pop_front() {
        found.states += 1;
        let away = state
            .cluster
            .running
            .iter()
            .filter(|running| !**running)
            .count();
        let going = state
            .publications
            .iter()
            .filter(|publication| {
                matches!(
                    publication,
                    Publication::Admitted(_) | Publication::Stopped(_)
                )
            })
            .count();
        if away > 1 || going > 1 {
            found.broken = Some(state);
            return found;
        }
        let successors = next(&state);
        if successors.is_empty() {
            if let [Publication::Done, Publication::Done] = &state.publications {
                found.both_done += 1;
                assert_eq!(state.cluster.turn, None, "the turn is given back");
            } else {
                found.refused += 1;
            }
        }
        for successor in successors {
            if seen.insert(successor.clone()) {
                queue.push_back(successor);
            }
        }
    }
    found
}

#[test]
fn two_members_published_at_once_never_take_a_second_voter_and_both_restart_in_turn() {
    let found = searched(false, false);
    assert_eq!(
        found.broken, None,
        "two voters away, or two admitted at once"
    );
    // Both went, in turn, along some orders; and a wait given up at its
    // bound ends in a refusal along others -- each reached.
    assert!(found.both_done > 0, "no order restarts both");
    assert!(found.refused > 0, "no order gives up");
    // The search was whole: thousands of states, not a few.
    assert!(found.states > 1000, "{} states", found.states);
}

#[test]
fn without_the_turn_two_members_published_at_once_take_two_voters() {
    // The breaker: the same admissions on a cluster whose turn holds for
    // every taker -- asking the others' standing alone, which two members
    // that look at the same moment each find kept. Oracle: the search
    // finds two voters away, so the invariant above is no empty one.
    let found = searched(true, false);
    let broken = found.broken.expect("two voters away");
    assert!(
        broken
            .cluster
            .running
            .iter()
            .filter(|running| !**running)
            .count()
            > 1
            || broken.publications.iter().all(|publication| matches!(
                publication,
                Publication::Admitted(_) | Publication::Stopped(_)
            )),
        "{broken:#?}"
    );
}

#[test]
fn a_trial_started_out_of_without_its_admission_takes_a_second_voter() {
    // The second breaker: the same cluster, its trials started out of
    // without asking -- the restart the machine decides alone, as before
    // decision 0148's amendment of 2026-12-26. Oracle: the search finds two
    // voters away -- a lease lapsed on trial, the other member admitted,
    // the first then starting out of its trial -- so that the admission of
    // that restart is what holds the invariant, not the lease.
    let found = searched(false, true);
    let broken = found.broken.expect("two voters away");
    assert!(
        broken
            .cluster
            .running
            .iter()
            .filter(|running| !**running)
            .count()
            > 1
            || broken.publications.iter().all(|publication| matches!(
                publication,
                Publication::Admitted(_) | Publication::Stopped(_)
            )),
        "{broken:#?}"
    );
}
