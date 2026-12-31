// SPDX-License-Identifier: Apache-2.0

//! A kept answer's key held to every input of the answer (CONTRIBUTING §13,
//! a key held to its inputs): the one property a test asks of a key that
//! its construction does not hold.
//!
//! A cache serves the answer it kept under a key to every request whose key
//! is the same. A key that loses an input the answer reads serves a stale
//! answer to a request that differs in that input alone -- the class the
//! hidden-fault drills planted twice at one site and the tests found once
//! (assurance-r7-2: a waveform kept by a recording's size and modification
//! time, compared by the size alone, which no test changed apart from the
//! time). Where the key is held by construction -- one value compared whole
//! by its derived equality, or one framed digest over a value destructured
//! whole, whose every field the compiler makes its author name -- nothing
//! is left to test. Where it is not, the key's test lists the answer's
//! inputs ([`Keyed`]), each with a strategy of its values and the way it is
//! set on the inputs ([`Input`]), and asks this module's one property in a
//! block of `proptest!` (decision 0259 §4: a metamorphic relation; the
//! defect's test is an instance of its class):
//!
//! ```text
//! proptest! {
//!     #![proptest_config(atomos_testkit::properties::configuration())]
//!     #[test]
//!     fn every_input_of_the_waveform_reaches_its_key(case in cache_key::cases(&Waveform)) {
//!         cache_key::held(&Waveform, &case)?;
//!     }
//! }
//! ```
//!
//! A case draws two values of every input, each pair two values that
//! differ: the first of every input set in their listed order makes the
//! inputs drawn, and each second, set on them alone, an input changed
//! alone. The inputs drawn are given one key however often they are keyed,
//! and the inputs with one input changed alone another key -- or, where
//! setting it left the inputs equal to those drawn, the same.
//!
//! No input is listed that is never changed. Each input's two values, each
//! set on the inputs unset ([`Keyed::unset`]), must make two inputs that
//! differ: a setter that sets nothing the inputs compare fails the case. An
//! input whose strategy has one value cannot make a pair, and a run that
//! cannot draw a case fails as proptest fails it, "Too many local
//! rejects", which names no input: the filter each input's pairs are drawn
//! through names it among the rejections proptest counts.
//!
//! An input that is part of another -- the program of a stand-in that may
//! be absent -- is listed after the whole and set only where the whole is
//! there, so that the inputs drawn take every shape the whole's values
//! give, the whole absent among them; where it is absent, a change of the
//! part leaves the inputs equal. The inputs unset have every whole there,
//! so that each part's setter is held to set something.
//!
//! What the form does not see is an input the answer reads and its test
//! does not list. That is review's to find, as it is in the key; the form
//! proves on every run that each input listed reaches the key, which an
//! example proves only for the inputs its author varied.

use std::fmt;
use std::rc::Rc;

use proptest::strategy::{BoxedStrategy, Strategy};
use proptest::test_runner::TestCaseError;

/// A kept answer's key and the inputs of its answer, as a key's test lists
/// them.
pub trait Keyed {
    /// Every input the answer reads, in one value.
    type Inputs: Clone + PartialEq + fmt::Debug + 'static;

    /// The key the cache keeps the answer under, or the value it compares
    /// to find whether an answer it holds is of a request.
    type Key: PartialEq + fmt::Debug;

    /// The inputs before any is drawn, which every case sets each input of:
    /// with every whole there whose parts are inputs of their own, so that
    /// setting any input to either of two values makes two inputs that
    /// differ.
    fn unset(&self) -> Self::Inputs;

    /// Each input of the answer, with its values and the way it is set.
    fn inputs(&self) -> Vec<Input<Self::Inputs>>;

    /// The key of `inputs`, as the cache makes it.
    fn key(&self, inputs: &Self::Inputs) -> Self::Key;
}

/// One input of an answer, as its key's test lists it: its name, and pairs
/// of two different values of it, each as it is set on the inputs.
pub struct Input<I> {
    /// The input's name.
    name: &'static str,
    /// Two values of the input that differ, each a setting of it.
    pairs: BoxedStrategy<(Setting<I>, Setting<I>)>,
}

impl<I> fmt::Debug for Input<I> {
    /// Its name: its values are drawn.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Input")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl<I: 'static> Input<I> {
    /// The input `name`, of the values `values` draws, set on the inputs by
    /// `set`.
    #[must_use]
    pub fn new<V, S>(name: &'static str, values: S, set: fn(&mut I, V)) -> Self
    where
        V: Clone + PartialEq + fmt::Debug + 'static,
        S: Strategy<Value = V> + 'static,
    {
        let values = values.boxed();
        let pairs = (values.clone(), values)
            .prop_filter(
                format!("two values of the input {name} that differ"),
                |(first, second)| first != second,
            )
            .prop_map(move |(first, second)| {
                (
                    Setting::of(name, first, set),
                    Setting::of(name, second, set),
                )
            })
            .boxed();
        Self { name, pairs }
    }
}

/// One value of an input, as it is set on the inputs.
struct Setting<I> {
    /// The input's name.
    input: &'static str,
    /// The value, as its `Debug` says it.
    value: String,
    /// The value set on the inputs.
    set: Rc<dyn Fn(&mut I)>,
}

impl<I: 'static> Setting<I> {
    /// `value` of the input `input`, set on the inputs by `set`.
    fn of<V>(input: &'static str, value: V, set: fn(&mut I, V)) -> Self
    where
        V: Clone + fmt::Debug + 'static,
    {
        Self {
            input,
            value: format!("{value:?}"),
            set: Rc::new(move |inputs| set(inputs, value.clone())),
        }
    }
}

impl<I> Clone for Setting<I> {
    fn clone(&self) -> Self {
        Self {
            input: self.input,
            value: self.value.clone(),
            set: Rc::clone(&self.set),
        }
    }
}

impl<I> fmt::Debug for Setting<I> {
    /// The input and its value: `size = 4096`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} = {}", self.input, self.value)
    }
}

/// One case of the property: every input's first value, which make the
/// inputs drawn, and every input's second, each set on them alone.
pub struct Case<I> {
    /// Each input's first value, in the order the inputs are listed.
    drawn: Vec<Setting<I>>,
    /// Each input's second value, in the same order.
    changed: Vec<Setting<I>>,
}

impl<I> Clone for Case<I> {
    fn clone(&self) -> Self {
        Self {
            drawn: self.drawn.clone(),
            changed: self.changed.clone(),
        }
    }
}

impl<I> fmt::Debug for Case<I> {
    /// The values drawn, then the value each input is changed to.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Case")
            .field("drawn", &self.drawn)
            .field("changed", &self.changed)
            .finish()
    }
}

impl<I> Case<I> {
    /// The inputs `unset` with the first value of every input set.
    fn inputs(&self, mut unset: I) -> I {
        for setting in &self.drawn {
            (setting.set)(&mut unset);
        }
        unset
    }
}

/// The cases of `keyed`'s property ([`held`]): two different values of
/// each of its inputs.
pub fn cases<K: Keyed>(keyed: &K) -> BoxedStrategy<Case<K::Inputs>> {
    keyed
        .inputs()
        .into_iter()
        .map(|input| input.pairs)
        .collect::<Vec<_>>()
        .prop_map(|pairs| {
            let (drawn, changed) = pairs.into_iter().unzip();
            Case { drawn, changed }
        })
        .boxed()
}

/// Whether `keyed`'s key holds every input of its answer in `case`: the
/// inputs drawn are given one key each time they are made and keyed, and
/// each input changed alone gives another key, or the same where the
/// change left the inputs equal; and each input's two values, set on the
/// inputs unset, make two inputs that differ.
///
/// # Errors
///
/// The case's failure, naming the input whose change the key did not
/// follow, both values and both inputs: where the key's test lists no
/// input, where an input's setter sets nothing the inputs compare, where
/// the inputs drawn are given two keys, where an input
/// changed alone leaves the key as it was, and where a change that left
/// the inputs equal moves it.
pub fn held<K: Keyed>(keyed: &K, case: &Case<K::Inputs>) -> Result<(), TestCaseError> {
    if case.drawn.is_empty() {
        return Err(TestCaseError::fail(
            "the key's test lists no input of the answer, so no input is held to the key",
        ));
    }
    let unset = keyed.unset();
    for (first, second) in case.drawn.iter().zip(&case.changed) {
        let (mut one, mut other) = (unset.clone(), unset.clone());
        (first.set)(&mut one);
        (second.set)(&mut other);
        if one == other {
            return Err(TestCaseError::fail(format!(
                "{first:?} and {second:?}, each set on the inputs unset, {unset:?}, leave them \
                 equal: the input's setter sets nothing the inputs compare"
            )));
        }
    }
    let drawn = case.inputs(unset.clone());
    let key = keyed.key(&drawn);
    let again = keyed.key(&case.inputs(unset));
    if again != key {
        return Err(TestCaseError::fail(format!(
            "the inputs {drawn:?} were given the key {key:?} and, made and keyed again, \
             {again:?}: a key is of its inputs alone"
        )));
    }
    for change in &case.changed {
        let mut changed = drawn.clone();
        (change.set)(&mut changed);
        let other = keyed.key(&changed);
        if changed == drawn && other != key {
            return Err(TestCaseError::fail(format!(
                "{change:?} left the inputs {drawn:?} as they were, and moved their key from \
                 {key:?} to {other:?}: equal inputs are given one key"
            )));
        }
        if changed != drawn && other == key {
            return Err(TestCaseError::fail(format!(
                "{change:?}, changed alone, left the key {key:?} as it was: what is kept for \
                 {drawn:?} would be served for {changed:?}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use proptest::prelude::{any, proptest};
    use proptest::strategy::{Just, Strategy as _, ValueTree as _};
    use proptest::test_runner::{TestError, TestRunner};

    use super::{Case, Input, Keyed, Setting, cases, held};

    /// The inputs of a waveform's answer, as the drills' site kept one: the
    /// recording's size and its time of modification, and the width it is
    /// drawn at.
    #[derive(Debug, Clone, PartialEq)]
    struct Recording {
        size: u64,
        modified: i64,
        width: u16,
    }

    /// How a key of a [`Recording`] is made: whole, or with one input
    /// dropped -- the drills' plant.
    #[derive(Clone, Copy)]
    enum Made {
        /// Of every input.
        Whole,
        /// Of every input but the time of modification.
        WithoutTheTime,
    }

    impl Keyed for Made {
        type Inputs = Recording;
        type Key = (u64, Option<i64>, u16);

        fn unset(&self) -> Recording {
            Recording {
                size: 0,
                modified: 0,
                width: 0,
            }
        }

        fn inputs(&self) -> Vec<Input<Recording>> {
            vec![
                Input::new("size", any::<u64>(), |inputs: &mut Recording, size| {
                    inputs.size = size;
                }),
                Input::new(
                    "modified",
                    any::<i64>(),
                    |inputs: &mut Recording, modified| inputs.modified = modified,
                ),
                Input::new("width", 1_u16..4, |inputs: &mut Recording, width| {
                    inputs.width = width;
                }),
            ]
        }

        fn key(&self, inputs: &Recording) -> Self::Key {
            let modified = match self {
                Self::Whole => Some(inputs.modified),
                Self::WithoutTheTime => None,
            };
            (inputs.size, modified, inputs.width)
        }
    }

    /// The reason `keyed`'s property failed in a run of 64 cases that keeps
    /// none of them -- a breaker's, which fails by design; none where it
    /// held.
    fn failed<K: Keyed>(keyed: &K) -> Option<String> {
        // 64 cases, not the tier's: a breaker's fault is found in its first
        // few, and a key that holds is the property's own test's to run.
        let mut runner = TestRunner::new(crate::properties::with_cases_unkept(64));
        match runner.run(&cases(keyed), |case| held(keyed, &case)) {
            Ok(()) => None,
            Err(TestError::Fail(why, case)) => Some(format!("{why} in {case:?}")),
            Err(TestError::Abort(why)) => Some(format!("aborted: {why}")),
        }
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Verifies: REQ-TEST-904. Technique: property (each input changed
        /// alone, and the inputs keyed twice). Oracle: relation -- a key of
        /// every input is another key for every other value of each.
        #[test]
        fn a_key_of_every_input_holds_each_changed_alone(case in cases(&Made::Whole)) {
            held(&Made::Whole, &case)?;
        }
    }

    /// Verifies: REQ-TEST-904. Technique: fault-injection (the drills'
    /// plant: the time of modification dropped from the key). Oracle:
    /// specification -- the failure names the input dropped and the key it
    /// left as it was.
    #[test]
    fn a_key_that_drops_one_input_fails_naming_that_input() {
        let why = failed(&Made::WithoutTheTime).expect("the dropped input found");
        assert!(why.contains("modified = "), "{why}");
        assert!(why.contains(", changed alone, left the key"), "{why}");
        assert!(why.contains("would be served for"), "{why}");
    }

    /// A key that counts how often it is made: two keys of one value never
    /// agree.
    struct Counted(Cell<u64>);

    impl Keyed for Counted {
        type Inputs = u8;
        type Key = (u8, u64);

        fn unset(&self) -> u8 {
            0
        }

        fn inputs(&self) -> Vec<Input<u8>> {
            vec![Input::new(
                "value",
                any::<u8>(),
                |inputs: &mut u8, value| {
                    *inputs = value;
                },
            )]
        }

        fn key(&self, inputs: &u8) -> Self::Key {
            self.0.set(self.0.get() + 1);
            (*inputs, self.0.get())
        }
    }

    /// Verifies: REQ-TEST-904. Technique: fault-injection (a key that reads
    /// something besides its inputs). Oracle: specification -- equal inputs
    /// are given one key.
    #[test]
    fn a_key_that_reads_more_than_its_inputs_fails_as_two_keys_of_one_inputs() {
        let why = failed(&Counted(Cell::new(0))).expect("two keys found");
        assert!(
            why.contains("made and keyed again") && why.contains("a key is of its inputs alone"),
            "{why}"
        );
    }

    /// Inputs whose equality leaves out the value where the gate is shut,
    /// and a key that reads the value all the same.
    #[derive(Debug, Clone)]
    struct Gated {
        open: bool,
        value: bool,
    }

    impl PartialEq for Gated {
        fn eq(&self, other: &Self) -> bool {
            self.open == other.open && (!self.open || self.value == other.value)
        }
    }

    /// A key of a [`Gated`]'s gate and value, both read.
    struct Coarse;

    impl Keyed for Coarse {
        type Inputs = Gated;
        type Key = (bool, bool);

        fn unset(&self) -> Gated {
            Gated {
                open: true,
                value: false,
            }
        }

        fn inputs(&self) -> Vec<Input<Gated>> {
            vec![
                Input::new("open", any::<bool>(), |inputs: &mut Gated, open| {
                    inputs.open = open;
                }),
                Input::new("value", any::<bool>(), |inputs: &mut Gated, value| {
                    inputs.value = value;
                }),
            ]
        }

        fn key(&self, inputs: &Gated) -> (bool, bool) {
            (inputs.open, inputs.value)
        }
    }

    /// Verifies: REQ-TEST-904. Technique: fault-injection (inputs whose
    /// equality is coarser than what the key reads). Oracle: specification
    /// -- a change that leaves the inputs equal leaves their key.
    #[test]
    fn a_change_that_leaves_the_inputs_equal_and_moves_the_key_fails() {
        let why = failed(&Coarse).expect("the moved key found");
        assert!(why.contains("value = "), "{why}");
        assert!(why.contains("equal inputs are given one key"), "{why}");
    }

    /// A stand-in that may be absent, and its program, a part of it: the
    /// whole listed first, the part after it, set only where the whole is
    /// there -- the listing the module asks for.
    struct Whole;

    impl Keyed for Whole {
        type Inputs = Option<u8>;
        type Key = Option<u8>;

        fn unset(&self) -> Option<u8> {
            Some(0)
        }

        fn inputs(&self) -> Vec<Input<Option<u8>>> {
            vec![
                Input::new(
                    "the stand-in",
                    proptest::option::of(any::<u8>()),
                    |inputs: &mut Option<u8>, whole| *inputs = whole,
                ),
                Input::new(
                    "its program",
                    any::<u8>(),
                    |inputs: &mut Option<u8>, program| {
                        if let Some(part) = inputs {
                            *part = program;
                        }
                    },
                ),
            ]
        }

        fn key(&self, inputs: &Option<u8>) -> Option<u8> {
            *inputs
        }
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Verifies: REQ-TEST-904. Technique: property (a part listed after
        /// its whole, the whole absent and there). Oracle: relation -- the
        /// key of every shape is another for each part changed alone where
        /// the whole is there, and the same where it is absent.
        #[test]
        fn a_part_listed_after_its_whole_is_held_where_the_whole_is_there(
            case in cases(&Whole),
        ) {
            held(&Whole, &case)?;
        }
    }

    /// A key whose test lists the inputs `listed` makes, of a `u8`.
    struct Listed(fn() -> Vec<Input<u8>>);

    impl Keyed for Listed {
        type Inputs = u8;
        type Key = u8;

        fn unset(&self) -> u8 {
            0
        }

        fn inputs(&self) -> Vec<Input<u8>> {
            (self.0)()
        }

        fn key(&self, inputs: &u8) -> u8 {
            *inputs
        }
    }

    /// A `u8` input set to `value`.
    fn set_to(inputs: &mut u8, value: u8) {
        *inputs = value;
    }

    /// Verifies: REQ-TEST-904. Technique: partition (a test that lists
    /// nothing, an input of one value, a setter that sets nothing, and
    /// beside them the same listing of an input of every value). Oracle:
    /// specification -- no input is held by a run that changes none, and
    /// the listing that changes it holds.
    #[test]
    fn a_listing_of_no_input_of_one_value_or_of_a_setter_that_sets_nothing_fails() {
        let why = failed(&Listed(Vec::new)).expect("nothing listed found");
        assert!(why.contains("lists no input of the answer"), "{why}");
        let one = || vec![Input::new("one", Just(7_u8), set_to)];
        assert_eq!(format!("{:?}", one()[0]), "Input { name: \"one\", .. }");
        let why = failed(&Listed(one)).expect("an input of one value found");
        assert_eq!(why, "aborted: Too many local rejects");
        let ignored = || vec![Input::new("ignored", any::<u8>(), |_: &mut u8, _| {})];
        let why = failed(&Listed(ignored)).expect("a setter that sets nothing found");
        assert!(
            why.contains("ignored = ") && why.contains("the input's setter sets nothing"),
            "{why}"
        );
        let every = || vec![Input::new("every", any::<u8>(), set_to)];
        assert_eq!(failed(&Listed(every)), None);
    }

    /// Verifies: REQ-TEST-904. Technique: partition (a whole key over a
    /// case set by hand: the first values, the second, a value equal to the
    /// first). Oracle: specification -- a case's values are set in the
    /// order listed, said by input and value, and a setting of the value
    /// the inputs hold already changes neither.
    #[test]
    fn a_case_sets_each_input_in_order_and_says_each_value() {
        let mut runner = TestRunner::deterministic();
        let case: Case<_> = cases(&Made::Whole)
            .new_tree(&mut runner)
            .expect("a case")
            .current();
        let drawn = case.inputs(Made::Whole.unset());
        let said = format!("{:?}", case.clone());
        for (setting, value) in case.drawn.iter().zip([
            drawn.size.to_string(),
            drawn.modified.to_string(),
            drawn.width.to_string(),
        ]) {
            assert!(said.contains(&format!("{setting:?}")), "{said}");
            assert_eq!(setting.value, value);
        }
        assert!(said.starts_with("Case { drawn: [size = "), "{said}");
        // A part changed where its whole is absent: the inputs equal, and
        // the key with them; the whole changed, another key.
        let whole = |inputs: &mut Option<u8>, whole: Option<u8>| *inputs = whole;
        let part = |inputs: &mut Option<u8>, program: u8| {
            if let Some(kept) = inputs {
                *kept = program;
            }
        };
        let absent = Case {
            drawn: vec![
                Setting::of("the stand-in", None, whole),
                Setting::of("its program", 1_u8, part),
            ],
            changed: vec![
                Setting::of("the stand-in", Some(5), whole),
                Setting::of("its program", 2_u8, part),
            ],
        };
        held(&Whole, &absent).expect("a part changed where its whole is absent, one key");
        // And a run of a key that holds fails nothing.
        assert_eq!(failed(&Made::Whole), None);
    }
}
