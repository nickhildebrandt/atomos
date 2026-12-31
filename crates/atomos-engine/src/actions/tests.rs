// SPDX-License-Identifier: Apache-2.0

//! The admission of a run's steps across its machines, apart from any build:
//! machines as threads that say their steps and take their turns, the steps
//! as keys and expected costs alone, so that what starts when, and what one
//! machine lands for another, is seen without a tree or a cache.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use proptest::prelude::*;

use super::{Budget, Expected, Run, Said, Turn, UNKNOWN};

/// A machine's actions by their keys, each expected to cost `cost`, and
/// no tree.
fn said(keys: &[&str], cost: Expected) -> Said {
    Said {
        actions: keys
            .iter()
            .map(|key| (Some((*key).to_owned()), cost))
            .collect(),
        ..Said::default()
    }
}

/// Plenty of both.
const PLENTY: Budget = Budget {
    cores: 8,
    memory_bytes: 1 << 40,
};

/// How each machine of a run took its steps: by key, whether it ran it.
type Taken = Vec<Vec<(String, bool)>>;

/// The name a step goes by in a [`Watch`]: its key, or for a step said
/// without one its machine and its place.
fn named(key: Option<&String>, machine: usize, position: usize) -> String {
    key.cloned()
        .unwrap_or_else(|| format!("{machine}:{position}"))
}

/// Every machine of `machines` on a thread of its own, saying its actions
/// and taking each in turn; `running` is told each action's start and end,
/// and when each machine's tree comes and goes: from its first action to
/// its packing's end, or to its own end.
fn ran(machines: &[Said], budget: Budget, running: &Watch) -> Taken {
    let run = Run::new(machines.len(), budget);
    let taken = Mutex::new(vec![Vec::new(); machines.len()]);
    std::thread::scope(|threads| {
        for (machine, said) in machines.iter().enumerate() {
            let (run, taken) = (&run, &taken);
            threads.spawn(move || {
                let seat = run.seat(machine);
                seat.said(said.clone());
                let mut tree = false;
                for (position, (key, cost)) in said.actions.iter().enumerate() {
                    let key = named(key.as_ref(), machine, position);
                    let turn = seat.turn(position);
                    if !tree {
                        // Held from its first action on.
                        running.tree(machine, said.tree_bytes, true);
                        tree = true;
                    }
                    let packed = said.packed == Some(position);
                    let took = match turn {
                        Turn::Take(lease) => {
                            running.began(machine, &key, cost.memory_bytes);
                            std::thread::yield_now();
                            running.ended(machine, cost.memory_bytes);
                            if packed {
                                running.tree(machine, said.tree_bytes, false);
                            }
                            lease.ended(false);
                            true
                        }
                        Turn::Landed { .. } => false,
                        Turn::Stopped => panic!("nothing failed, and {key} was stopped"),
                    };
                    taken.lock().expect("held by nobody")[machine].push((key, took));
                }
                if tree && said.packed.is_none() {
                    running.tree(machine, said.tree_bytes, false);
                }
                seat.ended();
            });
        }
    });
    taken.into_inner().expect("held by nobody")
}

/// What runs at once: each machine's actions, the run's, the trees held and
/// the memory held -- trees and actions -- and the most of each seen, and
/// whether the memory ever went past the budget while more than one
/// machine's tree was held.
#[derive(Default)]
struct Watch {
    budget: u64,
    held: Mutex<Held>,
    most_steps: AtomicU64,
    most_memory: AtomicU64,
    most_trees: AtomicU64,
    most_of_one_machine: AtomicU64,
    over: AtomicBool,
    /// Each key, as often as it began.
    began: Mutex<BTreeMap<String, u64>>,
}

/// What is held at one moment.
#[derive(Default)]
struct Held {
    by_machine: BTreeMap<usize, u64>,
    steps: u64,
    memory: u64,
    trees: BTreeSet<usize>,
}

impl Watch {
    fn of(budget: Budget) -> Self {
        Self {
            budget: budget.memory_bytes,
            ..Self::default()
        }
    }

    /// The memory as it stands now, held to the budget: past it only where
    /// one machine's tree alone is held.
    fn judged(&self, held: &Held) {
        self.most_memory.fetch_max(held.memory, Ordering::SeqCst);
        let trees = u64::try_from(held.trees.len()).expect("a count");
        self.most_trees.fetch_max(trees, Ordering::SeqCst);
        if held.memory > self.budget && trees > 1 {
            self.over.store(true, Ordering::SeqCst);
        }
    }

    fn tree(&self, machine: usize, bytes: u64, held_now: bool) {
        let mut held = self.held.lock().expect("held by nobody");
        if held_now {
            held.trees.insert(machine);
            held.memory += bytes;
        } else {
            held.trees.remove(&machine);
            held.memory -= bytes;
        }
        self.judged(&held);
    }

    fn began(&self, machine: usize, key: &str, memory: u64) {
        {
            let mut held = self.held.lock().expect("held by nobody");
            let mine = held.by_machine.entry(machine).or_default();
            *mine += 1;
            let mine = *mine;
            self.most_of_one_machine.fetch_max(mine, Ordering::SeqCst);
            held.steps += 1;
            self.most_steps.fetch_max(held.steps, Ordering::SeqCst);
            held.memory += memory;
            self.judged(&held);
        }
        *self
            .began
            .lock()
            .expect("held by nobody")
            .entry(key.to_owned())
            .or_default() += 1;
    }

    fn ended(&self, machine: usize, memory: u64) {
        let mut held = self.held.lock().expect("held by nobody");
        *held.by_machine.entry(machine).or_default() -= 1;
        held.steps -= 1;
        held.memory -= memory;
    }
}

/// Verifies: REQ-BUILD-739. Technique: partition. Oracle: specification.
///
/// A shared prefix, then each machine's own step: no key run twice (PF-5),
/// each machine's steps in its order (decision 0022).
#[test]
fn a_key_two_machines_share_is_taken_by_one_and_landed_for_the_other() {
    let machines = [
        said(&["a", "b", "c"], UNKNOWN),
        said(&["a", "b", "d"], UNKNOWN),
    ];
    let watch = Watch::of(PLENTY);
    let taken = ran(&machines, PLENTY, &watch);
    let began = watch.began.into_inner().expect("held by nobody");
    assert_eq!(
        began,
        [("a", 1), ("b", 1), ("c", 1), ("d", 1)]
            .into_iter()
            .map(|(key, times)| (key.to_owned(), times))
            .collect(),
        "each key once"
    );
    for (machine, own) in [(0, "c"), (1, "d")] {
        let keys: Vec<&str> = taken[machine].iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys[..2], ["a", "b"], "machine {machine} in its order");
        assert_eq!(
            taken[machine][2],
            (own.to_owned(), true),
            "its own step, run"
        );
    }
    let shared_runs = |key: &str| {
        taken
            .iter()
            .flatten()
            .filter(|(taken, ran)| taken == key && *ran)
            .count()
    };
    assert_eq!((shared_runs("a"), shared_runs("b")), (1, 1));
    assert_eq!(
        watch.most_of_one_machine.into_inner(),
        1,
        "one tree, one step"
    );
}

/// Verifies: REQ-CONTAINER-5. Technique: specification-based, one machine.
/// Oracle: the scheduler's dependency order -- an action beside the chain
/// requires none of it, so the list starts it with the first step, and the
/// two run at once within the run's cores.
#[test]
fn an_action_beside_the_chain_runs_while_its_first_step_runs() {
    let run = Run::new(
        1,
        Budget {
            cores: 2,
            memory_bytes: 1 << 40,
        },
    );
    let seat = run.seat(0);
    seat.said(Said {
        beside: vec![(Some("images".to_owned()), UNKNOWN)],
        ..said(&["a", "b"], UNKNOWN)
    });
    let Turn::Take(step) = seat.turn(0) else {
        panic!("the first step is the machine's to take");
    };
    // Taken while the first step's lease is held: started beside it, not
    // after it.
    let Turn::Take(images) = seat.turn_beside(0) else {
        panic!("the images are the machine's to take");
    };
    images.ended(false);
    step.ended(false);
    let Turn::Take(second) = seat.turn(1) else {
        panic!("the second step is the machine's to take");
    };
    second.ended(false);
    seat.ended();
}

/// Verifies: REQ-CONTAINER-5. Technique: boundary, one core. Oracle:
/// specification -- as a build takes them: the images packed on a thread
/// of their own beside the steps, which the machine waits for before its
/// image's actions; the images start before any step, so the one core is
/// never held by an action whose machine waits for them.
#[test]
fn on_one_core_an_action_beside_the_chain_comes_before_the_steps() {
    let run = Run::new(
        1,
        Budget {
            cores: 1,
            memory_bytes: 1 << 40,
        },
    );
    let seat = run.seat(0);
    seat.said(Said {
        beside: vec![(Some("images".to_owned()), UNKNOWN)],
        ..said(&["a", "verdict"], UNKNOWN)
    });
    let order = Mutex::new(Vec::new());
    std::thread::scope(|threads| {
        let packing = threads.spawn(|| {
            let Turn::Take(images) = seat.turn_beside(0) else {
                panic!("the images are the machine's to take");
            };
            order.lock().expect("held by nobody else").push("images");
            images.ended(false);
        });
        let Turn::Take(step) = seat.turn(0) else {
            panic!("the step is the machine's to take");
        };
        order.lock().expect("held by nobody else").push("a");
        step.ended(false);
        packing.join().expect("the images packed");
        let Turn::Take(verdict) = seat.turn(1) else {
            panic!("the verdict is the machine's to take");
        };
        order.lock().expect("held by nobody else").push("verdict");
        verdict.ended(false);
    });
    seat.ended();
    assert_eq!(
        order.into_inner().expect("held by nobody else"),
        ["images", "a", "verdict"]
    );
}

/// Verifies: REQ-CONTAINER-5. Technique: boundary, the memory for one tree.
/// Oracle: specification -- an action beside a chain holds no tree, so it
/// starts while the memory a machine's tree needs is another's.
#[test]
fn an_action_beside_the_chain_holds_no_tree_and_waits_for_none() {
    let budget = Budget {
        cores: 4,
        memory_bytes: 100,
    };
    let run = Run::new(2, budget);
    let (first, second) = (run.seat(0), run.seat(1));
    let tree = |keys: &[&str], beside: &[&str]| Said {
        tree_bytes: 100,
        beside: (beside.iter())
            .map(|key| (Some((*key).to_owned()), UNKNOWN))
            .collect(),
        ..said(keys, UNKNOWN)
    };
    let holding = std::sync::Barrier::new(2);
    let packed = AtomicBool::new(false);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            first.said(tree(&["a"], &[]));
            let Turn::Take(step) = first.turn(0) else {
                panic!("the first machine's step is its to take");
            };
            // Its tree holds all the memory now, until the second machine's
            // images are packed.
            holding.wait();
            holding.wait();
            step.ended(false);
            first.ended();
        });
        threads.spawn(|| {
            second.said(tree(&["b"], &["images"]));
            holding.wait();
            let Turn::Take(images) = second.turn_beside(0) else {
                panic!("the images are the second machine's to take");
            };
            // Ordering: Relaxed -- the barrier that follows orders it before its read.
            packed.store(true, Ordering::Relaxed);
            images.ended(false);
            holding.wait();
            let Turn::Take(step) = second.turn(0) else {
                panic!("the second machine's step is its to take");
            };
            step.ended(false);
            second.ended();
        });
    });
    assert!(packed.into_inner());
}

/// Verifies: REQ-CONTAINER-5. Technique: partition, a key two machines
/// share. Oracle: specification -- one node per key: the images two
/// machines pack alike are taken by one and landed for the other.
#[test]
fn an_action_beside_two_chains_under_one_key_is_taken_once() {
    let run = Run::new(2, PLENTY);
    let seats = [run.seat(0), run.seat(1)];
    let taken = AtomicU64::new(0);
    std::thread::scope(|threads| {
        for (machine, seat) in seats.iter().enumerate() {
            let taken = &taken;
            threads.spawn(move || {
                let own = format!("{machine}");
                seat.said(Said {
                    beside: vec![(Some("images".to_owned()), UNKNOWN)],
                    ..said(&[&own], UNKNOWN)
                });
                match seat.turn_beside(0) {
                    Turn::Take(images) => {
                        // Ordering: Relaxed -- read only once the scope has joined each thread.
                        taken.fetch_add(1, Ordering::Relaxed);
                        images.ended(false);
                    }
                    Turn::Landed { .. } => {}
                    Turn::Stopped => panic!("nothing failed"),
                }
                let Turn::Take(step) = seat.turn(0) else {
                    panic!("each machine's own step is its own");
                };
                step.ended(false);
            });
        }
    });
    for seat in seats {
        seat.ended();
    }
    assert_eq!(taken.into_inner(), 1);
}

/// Verifies: REQ-BUILD-742. Technique: boundary. Oracle: specification.
///
/// Expected memory one byte past the budget: given all the memory, never refused.
#[test]
fn a_step_expected_to_take_more_memory_than_the_run_has_runs_alone() {
    let budget = Budget {
        cores: 4,
        memory_bytes: 1000,
    };
    let large = Expected {
        microseconds: 10,
        memory_bytes: 1001,
    };
    let small = Expected {
        microseconds: 10,
        memory_bytes: 1,
    };
    let machines = [said(&["large"], large), said(&["small"], small)];
    let watch = Watch::of(budget);
    let taken = ran(&machines, budget, &watch);
    assert_eq!(taken[0], [("large".to_owned(), true)], "run, not refused");
    assert_eq!(taken[1], [("small".to_owned(), true)]);
    assert_eq!(
        watch.most_steps.into_inner(),
        1,
        "the large step held all the memory, so the two ran one after the other"
    );
}

/// Verifies: REQ-BUILD-741. Technique: state-transition. Oracle: specification.
///
/// Taken, failed, stopped: nothing starts after a failure, what runs ends.
#[test]
fn a_failed_step_stops_every_start_and_what_runs_ends() {
    let run = Run::new(2, PLENTY);
    let (first, second) = (run.seat(0), run.seat(1));
    std::thread::scope(|threads| {
        threads.spawn(|| first.said(said(&["a", "b"], UNKNOWN)));
        second.said(said(&["c", "d"], UNKNOWN));
    });
    let Turn::Take(running) = second.turn(0) else {
        panic!("its first step starts at once");
    };
    let Turn::Take(failing) = first.turn(0) else {
        panic!("so does the other's");
    };
    drop(failing);
    assert!(matches!(first.turn(1), Turn::Stopped), "nothing after it");
    running.ended(false);
    assert!(
        matches!(second.turn(0), Turn::Stopped),
        "what ran ended, and is landed for nobody once the run stopped"
    );
    assert!(matches!(second.turn(1), Turn::Stopped), "and nothing more");
}

/// Verifies: REQ-BUILD-741. Technique: state-transition. Oracle: specification.
///
/// Started by the list, not yet taken, when another machine's step fails:
/// never taken after the failure.
#[test]
fn a_step_started_but_not_taken_when_another_fails_is_never_taken() {
    let run = Run::new(2, PLENTY);
    let (first, second) = (run.seat(0), run.seat(1));
    std::thread::scope(|threads| {
        threads.spawn(|| first.said(said(&["a"], UNKNOWN)));
        second.said(said(&["b"], UNKNOWN));
    });
    let Turn::Take(failing) = first.turn(0) else {
        panic!("its one step starts at once");
    };
    drop(failing);
    assert!(
        matches!(second.turn(0), Turn::Stopped),
        "started, never taken"
    );
}

/// Verifies: REQ-BUILD-740. Technique: state-transition. Oracle: specification.
///
/// What a machine that ran a step says of its tree reaches every machine
/// that lands it: whether a step that installs packages had run afresh
/// before it (Q-082), so that none of them takes from the cache what an
/// earlier archive made.
#[test]
fn a_landed_step_carries_whether_its_tree_was_installed_afresh() {
    for afresh in [false, true] {
        let run = Run::new(2, PLENTY);
        let (first, second) = (run.seat(0), run.seat(1));
        std::thread::scope(|threads| {
            threads.spawn(|| first.said(said(&["packages"], UNKNOWN)));
            second.said(said(&["packages"], UNKNOWN));
        });
        let Turn::Take(lease) = first.turn(0) else {
            panic!("the first to ask takes it");
        };
        lease.ended(afresh);
        assert!(
            matches!(second.turn(0), Turn::Landed { afresh: landed } if landed == afresh),
            "afresh {afresh}"
        );
        first.ended();
        second.ended();
    }
}

/// Verifies: REQ-BUILD-739. Technique: partition. Oracle: specification.
///
/// A step said without a key -- its result one the cache will not serve --
/// is no other machine's: each runs its own.
#[test]
fn a_step_said_without_a_key_is_each_machine_s_own() {
    let unkeyed = Said {
        actions: vec![(None, UNKNOWN)],
        ..Said::default()
    };
    let watch = Watch::of(PLENTY);
    let taken = ran(&[unkeyed.clone(), unkeyed], PLENTY, &watch);
    assert_eq!(taken[0], [("0:0".to_owned(), true)]);
    assert_eq!(taken[1], [("1:0".to_owned(), true)]);
}

/// Verifies: REQ-BUILD-741. Technique: state-transition. Oracle: specification.
///
/// The barrier left by a failure: no program runs anywhere before every
/// plan is through its checks.
#[test]
fn a_machine_that_fails_before_it_says_its_steps_stops_the_run() {
    for failing_first in [true, false] {
        let run = Run::new(2, PLENTY);
        let waiting = run.seat(1);
        if failing_first {
            // Before any machine said its steps.
            drop(run.seat(0));
            waiting.said(said(&["a"], UNKNOWN));
        } else {
            std::thread::scope(|threads| {
                threads.spawn(|| waiting.said(said(&["a"], UNKNOWN)));
                drop(run.seat(0));
            });
        }
        assert!(
            matches!(waiting.turn(0), Turn::Stopped),
            "failing first {failing_first}"
        );
    }
}

/// Verifies: REQ-BUILD-742. Technique: state-transition. Oracle: specification.
///
/// A machine that ends without taking the steps it said: the list ends
/// every node nobody asks for, so what waits behind it starts.
#[test]
fn a_machine_whose_build_went_through_leaves_no_step_waiting_for_it() {
    let run = Run::new(
        2,
        Budget {
            cores: 1,
            memory_bytes: 0,
        },
    );
    let (leaving, staying) = (run.seat(0), run.seat(1));
    let urgent = Expected {
        microseconds: 1_000_000_000,
        memory_bytes: 0,
    };
    std::thread::scope(|threads| {
        threads.spawn(|| leaving.said(said(&["long", "longer"], urgent)));
        staying.said(said(&["short"], UNKNOWN));
    });
    leaving.ended();
    let Turn::Take(lease) = staying.turn(0) else {
        panic!("started once the other's steps were ended unasked");
    };
    lease.ended(false);
    staying.ended();
}

/// Verifies: REQ-BUILD-739. Technique: boundary. Oracle: specification.
///
/// One position past what the machine said.
#[test]
fn a_step_not_said_is_none_of_the_list_s() {
    let run = Run::new(1, PLENTY);
    let seat = run.seat(0);
    seat.said(said(&["a"], UNKNOWN));
    assert!(matches!(seat.turn(1), Turn::Landed { afresh: false }));
    let Turn::Take(lease) = seat.turn(0) else {
        panic!("its one step");
    };
    lease.ended(false);
    seat.ended();
}

/// Verifies: REQ-BUILD-739. Technique: partition. Oracle: specification.
///
/// Two machines whose same key comes after an action each says without
/// one: a key is derived over every action before it, so after one no
/// other machine shares, neither shares it -- each runs its own, and
/// neither waits for the other's action (which, with each tree held
/// alone, would wait for ever).
#[test]
fn a_key_after_an_action_no_other_machine_shares_is_shared_by_none() {
    let machine = Said {
        actions: vec![(None, UNKNOWN), (Some("after".to_owned()), UNKNOWN)],
        tree_bytes: 600,
        packed: Some(1),
        beside: Vec::new(),
    };
    let taken = ran(&[machine.clone(), machine], PLENTY, &Watch::of(PLENTY));
    for (at, actions) in taken.iter().enumerate() {
        let ran: Vec<bool> = actions.iter().map(|(_, took)| *took).collect();
        assert_eq!(
            ran,
            [true, true],
            "machine {at} ran both its own: {taken:?}"
        );
    }
}

/// Verifies: REQ-BUILD-742. Technique: partition. Oracle: specification.
///
/// What a phase after the steps is expected to take: what its lines took
/// when the machine was last built, together, and no memory beside the
/// tree; a phase nothing says, [`UNKNOWN`]; the tree as the build said it.
#[test]
fn a_phase_after_the_steps_is_expected_to_take_what_its_lines_took() {
    let expected = super::Expectations::default()
        .with_phases([("pack".to_owned(), 3), ("pack".to_owned(), 4)])
        .with_tree(Some(9));
    assert_eq!(
        expected.of_phase("pack"),
        Expected {
            microseconds: 7,
            memory_bytes: 0,
        }
    );
    assert_eq!(expected.of_phase("boot"), UNKNOWN);
    assert_eq!(expected.tree_bytes(), Some(9));
}

/// Machines whose steps share prefixes: each a path down a tree of keys,
/// now and then a step said without one; each with a tree of its own,
/// let go at its last action's end or at its own.
fn machines() -> impl Strategy<Value = Vec<Said>> {
    let steps = proptest::collection::vec((0_u8..4, 1_u64..1000, 0_u64..1000), 0..6);
    let machine = (steps, 0_u64..800, any::<bool>());
    proptest::collection::vec(machine, 1..5).prop_map(|machines| {
        machines
            .into_iter()
            .map(|(steps, tree_bytes, packs)| {
                // A key is the chain of choices to it, as a step's key is
                // derived over the one before it: none after a step said
                // without one, as none after a step the cache does not serve.
                let mut key = String::new();
                let mut alone = false;
                let mut actions: Vec<(Option<String>, Expected)> = steps
                    .into_iter()
                    .map(|(choice, microseconds, memory_bytes)| {
                        key.push(char::from(b'a' + choice));
                        alone |= choice == 3;
                        (
                            (!alone).then(|| key.clone()),
                            Expected {
                                microseconds,
                                memory_bytes,
                            },
                        )
                    })
                    .collect();
                // Its packing its own, as an image's is.
                let packed = packs.then(|| {
                    actions.push((None, UNKNOWN));
                    actions.len() - 1
                });
                Said {
                    actions,
                    tree_bytes,
                    packed,
                    beside: Vec::new(),
                }
            })
            .collect()
    })
}

/// Verifies: REQ-BUILD-742. Technique: boundary. Oracle: specification.
///
/// The coordinator's case (actiongraph, 2026-12-28): eight machines, each a
/// tree of 400 bytes held from its first action to its packing's end and
/// actions of 100 besides, under a budget that holds two such machines and
/// no third: never more than two trees at once, never past the budget, and
/// every machine built.
#[test]
fn eight_machines_under_memory_for_two_trees_hold_two_at_most() {
    let budget = Budget {
        cores: 8,
        memory_bytes: 1000,
    };
    let step = Expected {
        microseconds: 10,
        memory_bytes: 100,
    };
    let packing = Expected {
        microseconds: 10,
        memory_bytes: 0,
    };
    let machines: Vec<Said> = (0..8)
        .map(|machine| Said {
            actions: vec![
                (Some(format!("{machine}-a")), step),
                (Some(format!("{machine}-b")), step),
                (None, packing),
                (None, UNKNOWN),
            ],
            tree_bytes: 400,
            packed: Some(2),
            beside: Vec::new(),
        })
        .collect();
    let watch = Watch::of(budget);
    let taken = ran(&machines, budget, &watch);
    assert!(taken.iter().all(|actions| actions.len() == 4), "{taken:?}");
    assert!(watch.most_trees.load(Ordering::SeqCst) <= 2);
    assert!(watch.most_memory.load(Ordering::SeqCst) <= budget.memory_bytes);
    assert!(!watch.over.load(Ordering::SeqCst));
}

/// Verifies: REQ-BUILD-742. Technique: boundary. Oracle: specification.
///
/// A machine whose tree alone is larger than the memory: built alone,
/// never refused, and the machine beside it after it.
#[test]
fn a_tree_larger_than_the_memory_is_held_alone_and_never_refused() {
    let budget = Budget {
        cores: 4,
        memory_bytes: 1000,
    };
    let machines = [
        Said {
            tree_bytes: 1001,
            packed: Some(0),
            ..said(&["large"], UNKNOWN)
        },
        Said {
            tree_bytes: 10,
            packed: Some(0),
            ..said(&["small"], UNKNOWN)
        },
    ];
    let watch = Watch::of(budget);
    let taken = ran(&machines, budget, &watch);
    assert_eq!(taken[0], [("large".to_owned(), true)], "run, not refused");
    assert_eq!(taken[1], [("small".to_owned(), true)]);
    assert_eq!(
        watch.most_trees.load(Ordering::SeqCst),
        1,
        "one tree at a time"
    );
    assert!(!watch.over.load(Ordering::SeqCst));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-739, REQ-BUILD-742. Technique: property. Oracle: invariant.
    ///
    /// Machines sharing prefixes, with trees, core counts and memory
    /// budgets, under any interleaving the threads make: one key run once
    /// (PF-5), one step at a time on a machine's tree (decision 0022), never
    /// more cores than there are, the trees held and the actions running
    /// within the memory at every moment but where one machine alone is
    /// held (M3.109), every step taken.
    #[test]
    fn every_key_is_taken_once_each_machine_s_steps_one_at_a_time_within_the_budget(
        machines in machines(),
        cores in 1_u64..5,
        memory_bytes in 1_u64..3000,
    ) {
        let budget = Budget { cores, memory_bytes };
        let watch = Watch::of(budget);
        let taken = ran(&machines, budget, &watch);
        let mut keys = std::collections::BTreeSet::new();
        for (machine, steps) in machines.iter().enumerate() {
            let took: Vec<&String> = taken[machine].iter().map(|(key, _)| key).collect();
            let said: Vec<String> = (steps.actions.iter().enumerate())
                .map(|(position, (key, _))| named(key.as_ref(), machine, position))
                .collect();
            prop_assert_eq!(took, said.iter().collect::<Vec<_>>(), "machine {} took each step it said, in order", machine);
            keys.extend(said);
        }
        let began = watch.began.lock().expect("held by nobody").clone();
        prop_assert_eq!(began.len(), keys.len(), "every key ran");
        prop_assert!(began.values().all(|&times| times == 1), "and once: {:?}", began);
        prop_assert!(watch.most_of_one_machine.load(Ordering::SeqCst) <= 1);
        prop_assert!(watch.most_steps.load(Ordering::SeqCst) <= cores);
        // At every moment the trees held and the actions running together
        // within the budget -- or one machine alone held.
        prop_assert!(
            !watch.over.load(Ordering::SeqCst),
            "past the budget with more than one tree held"
        );
    }
}

/// Verifies: REQ-BUILD-788. Technique: a breaker -- the same two machines
/// each in a run of its own, as each built alone. Oracle: the count of
/// askings whether the sandbox can be made, and the refusal each machine
/// is given.
#[test]
fn the_machines_of_a_run_ask_whether_the_sandbox_can_be_made_once() {
    let asked = AtomicU64::new(0);
    let ready = || {
        // Ordering: Relaxed -- a count, read once all that adds to it is done.
        asked.fetch_add(1, Ordering::Relaxed);
        Err(atomos_modulekit::sandbox::Refusal(
            "no subordinate ids".to_owned(),
        ))
    };
    let run = Run::new(2, PLENTY);
    let (first, second) = (run.seat(0), run.seat(1));
    let said: Vec<String> = std::thread::scope(|threads| {
        let machines = [&first, &second]
            .map(|seat| threads.spawn(move || seat.ready(ready).map_err(|refusal| refusal.0)));
        machines
            .into_iter()
            .map(|machine| machine.join().expect("asked").expect_err("refused"))
            .collect()
    });
    assert_eq!(said, ["no subordinate ids", "no subordinate ids"]);
    // Ordering: Relaxed -- a count, read once all that adds to it is done.
    assert_eq!(asked.load(Ordering::Relaxed), 1);
    // The breaker: a run each.
    let (alone, apart) = (Run::new(1, PLENTY), Run::new(1, PLENTY));
    for run in [&alone, &apart] {
        assert!(run.seat(0).ready(ready).is_err());
    }
    // Ordering: Relaxed -- a count, read once all that adds to it is done.
    assert_eq!(asked.load(Ordering::Relaxed), 3);
}
