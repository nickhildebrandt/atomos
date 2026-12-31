// SPDX-License-Identifier: Apache-2.0

//! The machines of one run built at once, each on a thread of its own, their
//! steps started by one list (decision 0275 point 6; roadmap M15.50 and
//! M15.79; [`atomos_engine::actions`]): each machine's tree is the bytes its
//! steps make one after another, however the run timed them, and no step's
//! key is built twice.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use atomos_engine::actions::{Budget, Expectations, Expected, Run, UNKNOWN};
use atomos_engine::keys::Key;
use atomos_engine::plan::{Plan, Planned};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::sandbox::Refusing;
use atomos_modulekit::sources::Sources;
use proptest::prelude::*;

/// The module every step of these machines is a step of.
const CHAIN: ModuleId = ModuleId::new("chain");

/// The summary of a step that fails.
const FAILING: &str = "fail";

/// A module whose every step writes one file, named and filled by the
/// step's summary, and counts each step it runs; a step summarised
/// [`FAILING`] fails.
struct Chain {
    ran: Arc<Mutex<BTreeMap<String, u32>>>,
}

impl atomos_modulekit::module::Module for Chain {
    fn id(&self) -> ModuleId {
        CHAIN
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Chain {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        // Planned by hand, below.
        Ok(Vec::new())
    }

    fn run(
        &self,
        step: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        *(self.ran.lock().expect("held by nobody"))
            .entry(step.summary.clone())
            .or_default() += 1;
        let refused = |why: &str| atomos_modulekit::module::Error::Unsupported {
            module: CHAIN,
            problem: why.to_owned(),
        };
        if step.summary == FAILING {
            return Err(refused("the step that fails"));
        }
        build
            .image
            .write(&chain_wrote(&step.summary), step.summary.as_bytes(), 0o644)
            .map_err(|_| refused("not written"))
    }
}

/// Where the step `summary` writes.
fn chain_wrote(summary: &str) -> String {
    format!("/step-{summary}")
}

/// The plan of a machine whose steps are `summaries`, in order: each keyed
/// over the one before it, as the planner keys them.
fn plan_of(summaries: &[String]) -> Plan {
    let mut parent = Key::root();
    Plan {
        steps: summaries
            .iter()
            .map(|summary| {
                let step = atomos_modulekit::step::Step::new(
                    CHAIN,
                    summary.clone(),
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .reads_nothing()
                .writes(atomos_modulekit::effects::Place::path(chain_wrote(summary)));
                // What the step does is its summary here: in its key, as
                // the planner's keys hold what a step does.
                let mut does = [0; 32];
                for (at, byte) in does.iter_mut().zip(summary.bytes()) {
                    *at = byte;
                }
                let key = atomos_engine::keys::derive(parent, &does, &step, &[]);
                parent = key;
                Planned {
                    step,
                    module: CHAIN,
                    key,
                    own: key,
                    installs: false,
                }
            })
            .collect(),
    }
}

/// The registry of [`Chain`], counting into `ran`.
fn chain_registry(ran: &Arc<Mutex<BTreeMap<String, u32>>>) -> atomos_modulekit::registry::Registry {
    atomos_modulekit::registry::Registry::new(
        vec![Box::new(Chain {
            ran: Arc::clone(ran),
        })],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers")
}

/// Each machine of `plans` built at once in one run of `budget`, each by a
/// cache of its own on the one directory `cache`, as `expected` says its
/// steps cost: each machine's tree, or why its build failed.
fn at_once(
    plans: &[Plan],
    registry: &atomos_modulekit::registry::Registry,
    (cache, budget, expected): (&std::path::Path, Budget, &Expectations),
) -> Vec<Result<BTreeMap<String, Entry>, run::Error>> {
    let run = Run::new(plans.len(), budget);
    std::thread::scope(|threads| {
        let building: Vec<_> = (plans.iter().enumerate())
            .map(|(machine, plan)| {
                let seat = run.seat(machine);
                threads.spawn(move || {
                    let cache = Cache::at(cache).expect("a usable cache");
                    let mut image = Rootfs::new();
                    let beside = run::Beside {
                        seat: &seat,
                        expected,
                    };
                    // Every step said, from the first the cache does not
                    // hold, as a build says them; no image's actions.
                    let first = run::first_to_run(plan, registry, &cache, None);
                    run::said(
                        beside,
                        plan,
                        registry,
                        (&cache, None),
                        (first, &[], None),
                        Vec::new(),
                    );
                    let built = run::stepped(
                        plan,
                        registry,
                        &mut image,
                        &Sources::new("/nonexistent"),
                        (&Refusing, None),
                        (
                            &cache,
                            &atomos_engine::accounting::Accounting::of_the_clock_alone(
                                "a test that reads no step's cost",
                            ),
                        ),
                        (&atomos_engine::progress::Silent, Some(beside)),
                    );
                    if built.is_ok() {
                        seat.ended();
                    }
                    built.map(|_| image.entries().clone())
                })
            })
            .collect();
        (building.into_iter())
            .map(|thread| thread.join().expect("the machine's thread ended"))
            .collect()
    })
}

/// Verifies: REQ-BUILD-742. Technique: boundary. Oracle: specification.
///
/// What a machine says of its steps' memory: at least each step's room,
/// which its tmpfs holds in memory (Q-308) -- for a cold build, which no
/// record speaks for, that alone -- and what a step held when it last ran
/// where that was more; the tree, where no record says, every room
/// together; a step the cache holds, nothing.
#[test]
fn a_step_is_expected_to_hold_at_least_its_room_and_the_tree_every_room() {
    let room = atomos_modulekit::room::Room::mebibytes(64, 4096);
    let summaries = ["roomed", "more", "none"].map(str::to_owned);
    let mut plan = plan_of(&summaries);
    for planned in &mut plan.steps[..2] {
        planned.step = planned.step.clone().bounded(room);
    }
    let ran = Arc::new(Mutex::new(BTreeMap::new()));
    let registry = chain_registry(&ran);
    let directory = tempfile::tempdir().expect("a directory for the cache");
    let cache = Cache::at(directory.path()).expect("a usable cache");
    let more = Expected {
        microseconds: 5,
        memory_bytes: room.bytes() * 2,
    };
    let recorded: Expectations = [((CHAIN.word().to_owned(), "more".to_owned()), more)]
        .into_iter()
        .collect();
    let memory = |first, expected: &Expectations| -> (Vec<u64>, u64) {
        let said = run::saying(
            expected,
            &plan,
            &registry,
            (&cache, None),
            (first, &[], None),
        );
        let memory = (said.actions.iter()).map(|(_, cost)| cost.memory_bytes);
        (memory.collect(), said.tree_bytes)
    };
    let cold = memory(0, &Expectations::default());
    assert_eq!(
        cold,
        (vec![room.bytes(), room.bytes(), 0], 2 * room.bytes())
    );
    let warm = memory(0, &recorded);
    assert_eq!(warm.0, [room.bytes(), more.memory_bytes, 0]);
    let held = memory(1, &recorded.clone().with_tree(Some(7)));
    assert_eq!(held, (vec![0, more.memory_bytes, 0], 7));
}

/// The tree a machine's steps make one after another, alone, with no cache.
fn alone(plan: &Plan, registry: &atomos_modulekit::registry::Registry) -> BTreeMap<String, Entry> {
    let mut image = Rootfs::new();
    run::run(
        plan,
        registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &Refusing,
        &Cache::none(),
    )
    .expect("built alone");
    image.entries().clone()
}

/// Machines whose steps share prefixes: each step's summary the chain of
/// choices up to it, so that two machines share a step exactly where they
/// share every step before it, as two machines share a key.
fn machines() -> impl Strategy<Value = Vec<Vec<String>>> {
    let machine = proptest::collection::vec(0_u8..3, 1..6);
    proptest::collection::vec(machine, 1..5).prop_map(|machines| {
        machines
            .into_iter()
            .map(|choices| {
                let mut summary = String::new();
                choices
                    .into_iter()
                    .map(|choice| {
                        summary.push(char::from(b'a' + choice));
                        summary.clone()
                    })
                    .collect()
            })
            .collect()
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-740, REQ-BUILD-739. Technique: property. Oracle: differential, invariant.
    ///
    /// Machines sharing chains of steps, at any core count and memory, each
    /// step expected to take any time and memory -- so that the list starts
    /// them in any order it may -- under whatever interleaving the threads
    /// make: each machine's tree equal to its steps run alone with no cache
    /// (decision 0275 point 6), every key run once (PF-5).
    #[test]
    fn each_machine_s_tree_is_its_steps_alone_and_no_key_is_built_twice(
        machines in machines(),
        cores in 1_u64..5,
        memory_bytes in 1_u64..3000,
        costs in proptest::collection::vec((1_u64..1_000_000, 0_u64..2000), 1..16),
    ) {
        let ran = Arc::new(Mutex::new(BTreeMap::new()));
        // The oracle's builds count apart from the run's.
        let oracle = chain_registry(&Arc::new(Mutex::new(BTreeMap::new())));
        let registry = chain_registry(&ran);
        let plans: Vec<Plan> = machines.iter().map(|summaries| plan_of(summaries)).collect();
        let directory = common::directory("beside");
        let budget = Budget { cores, memory_bytes };
        // Each step's cost one of `costs`, picked by its summary.
        let expected: Expectations = (machines.iter().flatten())
            .map(|summary| {
                let (microseconds, memory_bytes) =
                    costs[summary.bytes().map(usize::from).sum::<usize>() % costs.len()];
                (("chain".to_owned(), summary.clone()), Expected { microseconds, memory_bytes })
            })
            .collect();
        let built = at_once(&plans, &registry, (directory.path(), budget, &expected));
        for (plan, built) in plans.iter().zip(built) {
            let built = built.map_err(|error| atomos_error::said(&error));
            prop_assert_eq!(built, Ok(alone(plan, &oracle)));
        }
        let ran = ran.lock().expect("held by nobody").clone();
        let keys: std::collections::BTreeSet<&String> = machines.iter().flatten().collect();
        prop_assert_eq!(ran.len(), keys.len(), "every step ran: {:?}", ran);
        prop_assert!(ran.values().all(|&times| times == 1), "and once: {:?}", ran);
    }
}

/// Verifies: REQ-BUILD-739, REQ-BUILD-740. Technique: partition. Oracle: differential, specification.
///
/// Two machines of the same steps: each step runs once, on the machine
/// that takes it, and the other takes its result from the cache in its
/// turn -- each tree the steps make alone.
#[test]
fn two_machines_of_the_same_steps_run_each_once_and_take_it_from_the_cache() {
    let ran = Arc::new(Mutex::new(BTreeMap::new()));
    let registry = chain_registry(&ran);
    let plan = plan_of(&["a".to_owned(), "ab".to_owned()]);
    let directory = common::directory("twice");
    let budget = Budget {
        cores: 1,
        memory_bytes: u64::MAX,
    };
    let plans = [plan.clone(), plan.clone()];
    let built = at_once(
        &plans,
        &registry,
        (directory.path(), budget, &Expectations::default()),
    );
    let oracle = chain_registry(&Arc::new(Mutex::new(BTreeMap::new())));
    for built in built {
        assert_eq!(
            built.map_err(|error| atomos_error::said(&error)),
            Ok(alone(&plan, &oracle))
        );
    }
    let ran = ran.lock().expect("held by nobody").clone();
    assert_eq!(
        ran,
        [("a".to_owned(), 1), ("ab".to_owned(), 1)].into(),
        "each once"
    );
}

/// Verifies: REQ-BUILD-741. Technique: state-transition. Oracle: specification.
///
/// One core, the failing step the most urgent (expected to take longest),
/// so that it runs first and alone: the other machine's first step is said
/// stopped, by its place and summary, and never runs.
#[test]
fn a_failed_step_stops_the_steps_of_every_other_machine_not_yet_started() {
    let ran = Arc::new(Mutex::new(BTreeMap::new()));
    let registry = chain_registry(&ran);
    let plans = [
        plan_of(&[FAILING.to_owned()]),
        plan_of(&["a".to_owned(), "ab".to_owned()]),
    ];
    let directory = common::directory("stopped");
    let expected: Expectations = [(
        ("chain".to_owned(), FAILING.to_owned()),
        Expected {
            microseconds: 1_000_000_000,
            memory_bytes: 0,
        },
    )]
    .into_iter()
    .collect();
    assert_eq!(expected.of("chain", "a"), UNKNOWN);
    let budget = Budget {
        cores: 1,
        memory_bytes: u64::MAX,
    };
    let built = at_once(&plans, &registry, (directory.path(), budget, &expected));
    assert!(
        matches!(&built[0], Err(run::Error::Step { position: 1, .. })),
        "{:?}",
        built[0].as_ref().map_err(|error| atomos_error::said(error))
    );
    let Err(stopped) = &built[1] else {
        panic!("built after a failure");
    };
    assert!(
        matches!(stopped, run::Error::Stopped { position: 1, total: 2, summary } if summary == "a"),
        "{}",
        atomos_error::said(stopped)
    );
    assert_eq!(
        atomos_error::said(stopped),
        "step 1 of 2, \"a\", was not started: another machine this run builds failed first, \
         and a run starts nothing after a failure"
    );
    assert_eq!(
        ran.lock()
            .expect("held by nobody")
            .keys()
            .collect::<Vec<_>>(),
        [FAILING],
        "nothing else ran"
    );
}

/// Verifies: REQ-BUILD-739. Technique: state-transition. Oracle: differential.
///
/// A step this machine takes whose result the cache holds, after one whose
/// result it does not: the first runs, the second is taken from the cache
/// in its turn and its lease ended there -- the tree the steps make alone.
#[test]
fn a_step_taken_whose_result_is_kept_is_restored_in_its_turn() {
    let ran = Arc::new(Mutex::new(BTreeMap::new()));
    let registry = chain_registry(&ran);
    let plan = plan_of(&["a".to_owned(), "ab".to_owned()]);
    let directory = common::directory("kept-after");
    // The second step's result kept, the first's not: as a cache whose
    // first entry was collected.
    let mut tree = Rootfs::new();
    let record = tree.recorded();
    for summary in ["a", "ab"] {
        record
            .take_changes(&mut tree)
            .expect("in its record's custody");
        tree.write(&chain_wrote(summary), summary.as_bytes(), 0o644)
            .expect("written");
    }
    let changed = record
        .take_changes(&mut tree)
        .expect("in its record's custody");
    let cache = Cache::at(directory.path()).expect("a usable cache");
    cache
        .keep(
            &plan.steps[1].key,
            &tree,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("ab", "a module"),
        )
        .expect("kept");
    let budget = Budget {
        cores: 1,
        memory_bytes: u64::MAX,
    };
    let built = at_once(
        std::slice::from_ref(&plan),
        &registry,
        (directory.path(), budget, &Expectations::default()),
    );
    let oracle = chain_registry(&Arc::new(Mutex::new(BTreeMap::new())));
    let [built] = <[_; 1]>::try_from(built).expect("one machine");
    assert_eq!(
        built.map_err(|error| atomos_error::said(&error)),
        Ok(alone(&plan, &oracle))
    );
    assert_eq!(
        ran.lock()
            .expect("held by nobody")
            .keys()
            .collect::<Vec<_>>(),
        ["a"],
        "the second taken from the cache"
    );
}
