// SPDX-License-Identifier: Apache-2.0

//! Tracked reads and woken computations (the desktop's rulebook, R4.3; the
//! brief uicomponentmodel1's item 8): a read while a computation runs
//! records it a reader, a write wakes exactly the readers of what it wrote,
//! each once, a computation's reads are taken anew on each run, a removed
//! scope's computations never run again, and effects that write what they
//! wake are refused at the bound.

mod common;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use atomos_view::{
    Binding, Checking, EffectContext, Error, NodeElement, ROUNDS, Runtime, Signal, StateContext,
    ViewContext, scope,
};
use proptest::prelude::{Strategy, any, prop, proptest};

use common::kinds::{Column, Label, Text};

/// Which computations ran, in the order they ran: each pushes its number.
#[derive(Debug, Clone, Default)]
struct Log(Rc<RefCell<Vec<usize>>>);

impl Log {
    /// Notes that computation `id` ran.
    fn push(&self, id: usize) {
        self.0.borrow_mut().push(id);
    }

    /// What ran since the last time it was drained.
    fn drain(&self) -> Vec<usize> {
        std::mem::take(&mut self.0.borrow_mut())
    }
}

/// The log is no part of what a probe shows: every probe's is the same.
impl PartialEq for Log {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// What a computation reads: some signals always, and where the signal of
/// `gate` holds an odd number, some more.
#[derive(Debug, Clone, PartialEq)]
struct Reads {
    always: Vec<usize>,
    gate: usize,
    gated: Vec<usize>,
}

impl Reads {
    /// The signals it reads when the signals hold `values`.
    fn of(&self, values: &[u32]) -> BTreeSet<usize> {
        let mut read: BTreeSet<usize> = self.always.iter().copied().collect();
        read.insert(self.gate);
        if values[self.gate] % 2 == 1 {
            read.extend(self.gated.iter().copied());
        }
        read
    }
}

/// A probe's props: its number, its reads, the signals and the log.
#[derive(Debug, Clone, PartialEq)]
struct Probe {
    id: usize,
    reads: Reads,
    signals: Vec<Signal<u32>>,
    log: Log,
}

/// A scope that reads what its props say and notes that it ran.
fn probe(view: &mut ViewContext<'_, Probe>) -> Result<NodeElement, Error> {
    let props = view.props();
    props.log.push(props.id);
    let gate = *view.read(props.signals[props.reads.gate])?;
    for read in &props.reads.always {
        view.read(props.signals[*read])?;
    }
    if gate % 2 == 1 {
        for read in &props.reads.gated {
            view.read(props.signals[*read])?;
        }
    }
    Ok(NodeElement::new(Label))
}

/// The world: the signals, which probes are shown, and the probes' and the
/// effects' reads.
struct World {
    signals: Vec<Signal<u32>>,
    shown: Signal<Vec<bool>>,
    probes: Vec<Reads>,
    effects: Vec<Reads>,
    log: Log,
}

/// The root: the shown probes, each in a scope of its own, and the effects,
/// numbered after the probes.
fn root(view: &mut StateContext<'_, World>) -> Result<NodeElement, Error> {
    let shown = view.state().shown;
    let shown = view.select_from(shown, Clone::clone)?;
    let world = view.state();
    let (signals, log) = (world.signals.clone(), world.log.clone());
    let probes: Vec<(u64, Probe)> = world
        .probes
        .iter()
        .enumerate()
        .filter(|(id, _)| shown[*id])
        .map(|(id, reads)| {
            let probe = Probe {
                id,
                reads: reads.clone(),
                signals: signals.clone(),
                log: log.clone(),
            };
            (u64::try_from(id).expect("a probe's number fits"), probe)
        })
        .collect();
    let first = world.probes.len();
    for (offset, reads) in world.effects.clone().into_iter().enumerate() {
        let (signals, log) = (signals.clone(), log.clone());
        view.effect(move |effect: &mut EffectContext<'_, World>| {
            log.push(first + offset);
            let gate = *effect.read(signals[reads.gate])?;
            for read in &reads.always {
                effect.read(signals[*read])?;
            }
            if gate % 2 == 1 {
                for read in &reads.gated {
                    effect.read(signals[*read])?;
                }
            }
            Ok(())
        });
    }
    Ok(NodeElement::new(Column).keyed(
        probes
            .into_iter()
            .map(|(key, probe)| (key, scope(probe, self::probe))),
    ))
}

/// How many signals the world has.
const SIGNALS: usize = 6;

/// One computation's reads.
fn reads() -> impl Strategy<Value = Reads> {
    (
        prop::collection::vec(0..SIGNALS, 0..3),
        0..SIGNALS,
        prop::collection::vec(0..SIGNALS, 0..3),
    )
        .prop_map(|(always, gate, gated)| Reads {
            always,
            gate,
            gated,
        })
}

/// One step: signals written with values, or a probe shown or hidden.
#[derive(Debug, Clone)]
enum Step {
    Write(Vec<(usize, u32)>),
    Toggle(usize),
}

/// A step among `probes` probes.
fn step(probes: usize) -> impl Strategy<Value = Step> {
    proptest::prop_oneof![
        3 => prop::collection::vec((0..SIGNALS, any::<u32>()), 1..4).prop_map(Step::Write),
        1 => (0..probes).prop_map(Step::Toggle),
    ]
}

/// The computations the oracle expects to run after `written`: each
/// computation shown that read a written signal in its last run.
fn expected(last: &[Option<BTreeSet<usize>>], written: &BTreeSet<usize>) -> BTreeSet<usize> {
    last.iter()
        .enumerate()
        .filter(|(_, read)| read.as_ref().is_some_and(|read| !read.is_disjoint(written)))
        .map(|(id, _)| id)
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R4.3. Technique: property. Oracle: reference.
    /// The reference is a plain model of the readers. The computations a
    /// flush runs are exactly those that read
    /// a signal written since the last flush, each once; a computation that
    /// stopped reading a signal is not woken by it; a hidden probe's scope
    /// never runs.
    #[test]
    fn a_flush_runs_exactly_the_computations_that_read_what_was_written_each_once(
        (probes, effects, steps) in (1_usize..6).prop_flat_map(|probes| (
            prop::collection::vec(reads(), probes),
            prop::collection::vec(reads(), 0..4),
            prop::collection::vec(step(probes), 1..40),
        ))
    ) {
        let log = Log::default();
        let count = probes.len();
        let mut runtime = Runtime::new(|signals| World {
            signals: (0..SIGNALS).map(|_| signals.add(0_u32)).collect(),
            shown: signals.add(vec![true; count]),
            probes: probes.clone(),
            effects: effects.clone(),
            log: log.clone(),
        })
        .checking(Checking::Once);
        runtime.mount((), root).expect("nothing is refused");
        // The oracle: each value, each probe shown, and what each
        // computation read in its last run -- none while a probe is hidden.
        let mut values = vec![0_u32; SIGNALS];
        let mut shown = vec![true; count];
        let all: Vec<Reads> = probes.iter().chain(&effects).cloned().collect();
        let mut last: Vec<Option<BTreeSet<usize>>> =
            all.iter().map(|reads| Some(reads.of(&values))).collect();
        let mounted: BTreeSet<usize> = log.drain().into_iter().collect();
        assert_eq!(mounted, (0..all.len()).collect());
        for step in steps {
            let ran = match step {
                Step::Write(writes) => {
                    let signals = runtime.state().signals.clone();
                    let mut written = BTreeSet::new();
                    for (signal, value) in writes {
                        runtime
                            .handle(|world| world.write(signals[signal]).map(|held| *held = value))
                            .expect("nothing is refused")
                            .expect("the signal is the runtime's");
                        values[signal] = value;
                        written.insert(signal);
                    }
                    let expected = expected(&last, &written);
                    runtime.flush().expect("nothing is refused");
                    let ran = log.drain();
                    let once: BTreeSet<usize> = ran.iter().copied().collect();
                    assert_eq!(once.len(), ran.len(), "a computation ran twice: {ran:?}");
                    assert_eq!(once, expected);
                    once
                }
                Step::Toggle(probe) => {
                    shown[probe] = !shown[probe];
                    let now = shown.clone();
                    let signal = runtime.state().shown;
                    runtime
                        .handle(|world| world.write(signal).map(|held| *held = now))
                        .expect("nothing is refused")
                        .expect("the signal is the runtime's");
                    runtime.flush().expect("nothing is refused");
                    let ran: BTreeSet<usize> = log.drain().into_iter().collect();
                    // Shown again, a probe mounts and runs; hidden, it never
                    // runs; the rest are skipped.
                    let expected: BTreeSet<usize> =
                        if shown[probe] { BTreeSet::from([probe]) } else { BTreeSet::new() };
                    assert_eq!(ran, expected);
                    last[probe] = shown[probe].then(|| all[probe].of(&values));
                    BTreeSet::new()
                }
            };
            for id in ran {
                last[id] = Some(all[id].of(&values));
            }
        }
    }
}

/// An effect that doubles one signal into another, and a second that adds
/// one back into the first: a cycle.
struct Cycle {
    first: Signal<u64>,
    second: Signal<u64>,
    cyclic: bool,
}

/// The effects of the cycle, the second only while `cyclic`.
fn cycle(view: &mut StateContext<'_, Cycle>) -> NodeElement {
    let (first, second, cyclic) = (view.state().first, view.state().second, view.state().cyclic);
    view.effect(move |effect| {
        let doubled = effect.read(first)?.wrapping_mul(2);
        *effect.write(second)? = doubled;
        Ok(())
    });
    if cyclic {
        view.effect(move |effect| {
            let next = effect.read(second)?.wrapping_add(1);
            *effect.write(first)? = next;
            Ok(())
        });
    }
    NodeElement::new(Label)
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn an_effect_that_writes_what_another_reads_runs_it_again_within_the_flush() {
    let mut runtime = Runtime::new(|signals| Cycle {
        first: signals.add(1),
        second: signals.add(0),
        cyclic: false,
    });
    let shown = runtime.mount((), cycle).expect("nothing is refused");
    assert_eq!(shown.counts.effects, 1);
    let (first, second) = (runtime.state().first, runtime.state().second);
    assert_eq!(runtime.read(second), Ok(&2));
    runtime
        .handle(|state| state.write(first).map(|value| *value = 5))
        .expect("nothing is refused")
        .expect("the signal is the runtime's");
    assert_eq!(
        runtime.flush().expect("nothing is refused").counts.effects,
        1
    );
    assert_eq!(runtime.read(second), Ok(&10));
    // A write nothing reads runs nothing.
    runtime
        .handle(|state| state.write(second).map(|value| *value = 0))
        .expect("nothing is refused")
        .expect("the signal is the runtime's");
    assert_eq!(
        runtime.flush().expect("nothing is refused").counts.effects,
        0
    );
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_cycle_of_effects_is_refused_at_the_bound_naming_the_effect_and_the_runtime_goes_on() {
    let mut runtime = Runtime::new(|signals| Cycle {
        first: signals.add(1),
        second: signals.add(0),
        cyclic: true,
    });
    let refused = runtime.mount((), cycle).expect_err("the cycle is refused");
    let Error::Cycle { at, rounds } = refused.clone() else {
        panic!("a cycle, not {refused:?}");
    };
    assert_eq!(rounds, ROUNDS);
    assert_eq!(at.file(), file!());
    assert_eq!(
        Some(at.line()),
        common::line_of(
            include_str!("tracking.rs"),
            "let next = effect.read(second)"
        )
        .map(|line| line - 1)
    );
    // The runtime is used on: the cycle goes on, and is refused again at
    // the next flush, until a handler breaks it.
    assert_eq!(runtime.flush().err(), Some(refused));
    runtime
        .handle(|cycle| cycle.cyclic = false)
        .expect("the runtime is in use");
    let flushed = runtime.flush().expect("the cycle is broken");
    // The changes of the refused flushes come with it: the root shown.
    let mut mirror = common::mirror::Mirror::default();
    mirror.apply(&flushed.changes);
    assert!(mirror.root().is_some());
    let (first, second) = (runtime.state().first, runtime.state().second);
    let doubled = runtime
        .read(first)
        .expect("the signal lives")
        .wrapping_mul(2);
    assert_eq!(runtime.read(second), Ok(&doubled));
    // Nothing is woken any more.
    let idle = runtime.flush().expect("nothing is refused");
    assert_eq!(
        (idle.changes.len(), idle.counts.ran, idle.counts.effects),
        (0, 0, 0)
    );
}

/// Verifies: R4.3. Technique: fault-injection. Oracle: specification.
#[test]
fn an_effect_s_refusal_is_the_flush_s() {
    let mut runtime = Runtime::new(|signals| signals.add(1_u8));
    runtime
        .handle(|state| {
            let foreign = *Runtime::new(|signals| signals.add(2_u8)).state();
            state.effect(move |effect| effect.read(foreign).map(|_| ()));
        })
        .expect("nothing is refused");
    assert!(matches!(
        runtime.flush(),
        Err(Error::ForeignSignal { value: "u8" })
    ));
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_kept_effect_runs_no_more_once_its_view_no_longer_declares_it() {
    let mut runtime = Runtime::new(|signals| Cycle {
        first: signals.add(1),
        second: signals.add(0),
        cyclic: false,
    });
    runtime.mount((), cycle).expect("nothing is refused");
    // Another root: the cycle's scope, and its effect, are gone.
    runtime.mount((), other).expect("nothing is refused");
    let first = runtime.state().first;
    runtime
        .handle(|state| state.write(first).map(|value| *value = 7))
        .expect("nothing is refused")
        .expect("the signal is the runtime's");
    assert_eq!(
        runtime.flush().expect("nothing is refused").counts.effects,
        0
    );
    assert_eq!(runtime.read(runtime.state().second), Ok(&2));
    // The cycle's root again: its effect is declared anew, and runs.
    let shown = runtime.mount((), cycle).expect("nothing is refused");
    assert_eq!(shown.counts.effects, 1);
    assert_eq!(runtime.read(runtime.state().second), Ok(&14));
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A one-off effect a handler leaves that writes a signal wakes its
/// readers within the same flush.
#[test]
fn a_one_off_effect_s_write_wakes_its_readers_within_the_flush() {
    let mut runtime = Runtime::new(|signals| Cycle {
        first: signals.add(1),
        second: signals.add(0),
        cyclic: false,
    });
    runtime.mount((), cycle).expect("nothing is refused");
    let first = runtime.state().first;
    runtime
        .handle(|state| state.effect(move |effect| effect.write(first).map(|value| *value = 21)))
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(flushed.counts.effects, 2);
    assert_eq!(runtime.read(runtime.state().second), Ok(&42));
}

/// A root that declares no effect.
fn other(_: &mut StateContext<'_, Cycle>) -> NodeElement {
    NodeElement::new(Column)
}

/// A count, shown by its parity in the root, whole in a child given it
/// bound, and read by an effect.
struct Parity {
    count: Signal<u64>,
}

/// The root: the count's parity, selected, and the child.
fn parity_root(view: &mut StateContext<'_, Parity>) -> Result<NodeElement, Error> {
    let count = view.state().count;
    let parity = view.select_from(count, |count| count % 2)?;
    view.effect(move |effect| effect.read(count).map(|_| ()));
    Ok(NodeElement::new(Column)
        .set(Text, parity.to_string())
        .child(scope(Binding::new(count), parity_child)))
}

/// The child: the whole count, through the binding it is given.
fn parity_child(view: &mut ViewContext<'_, Binding<u64>>) -> Result<NodeElement, Error> {
    let bound = *view.props();
    let count = *view.read(bound)?;
    Ok(NodeElement::new(Label).set(Text, count.to_string()))
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// Each flush counts the selections it computed again, the scopes it ran
/// and the effects it ran.
#[test]
fn a_flush_counts_the_selections_scopes_and_effects_it_ran() {
    let mut runtime = Runtime::new(|signals| Parity {
        count: signals.add(0),
    })
    .checking(Checking::Once);
    let shown = runtime.mount((), parity_root).expect("nothing is refused");
    assert_eq!((shown.counts.ran, shown.counts.effects), (2, 1));
    let count = runtime.state().count;
    // (the count written, selections computed, scopes run, effects run):
    // an even count leaves the parity and the root; an odd one changes
    // both.
    for (value, evaluated, ran, effects) in [(2, 1, 1, 1), (3, 1, 2, 1), (5, 1, 1, 1)] {
        runtime
            .handle(|tally| tally.write(count).map(|held| *held = value))
            .expect("nothing is refused")
            .expect("the count is the runtime's");
        let counts = runtime.flush().expect("nothing is refused").counts;
        assert_eq!(
            (counts.evaluated, counts.ran, counts.effects),
            (evaluated, ran, effects),
            "{value}"
        );
    }
}

/// A root that passes on a refusal of a cycle it was given.
fn passing_on(_: &mut StateContext<'_, Cycle>) -> Result<NodeElement, Error> {
    Err(Error::Cycle {
        at: std::panic::Location::caller(),
        rounds: 1,
    })
}

/// Verifies: R4.3. Technique: fault-injection. Oracle: specification.
/// A cycle's refusal a view passes on is the view's refusal, which ends
/// the runtime as every other does: only the flush's own bound leaves the
/// runtime in use.
#[test]
fn a_cycle_a_view_passes_on_ends_the_runtime() {
    let mut runtime = Runtime::new(|signals| Cycle {
        first: signals.add(1),
        second: signals.add(0),
        cyclic: false,
    });
    let refused = runtime.mount((), passing_on).expect_err("the view refuses");
    assert!(matches!(refused, Error::Cycle { rounds: 1, .. }));
    assert_eq!(runtime.handle(|_| ()).err(), Some(refused));
}
