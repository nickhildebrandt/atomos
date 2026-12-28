// SPDX-License-Identifier: Apache-2.0

//! One step of a run over the Thompson automaton, the one both runners
//! take: from the states a run is in before a position -- in the order of
//! their priority -- every way that consumes no byte is followed, each
//! assertion decided by the sides of the position, until the states that
//! consume a byte are reached; then the next byte is consumed. A match
//! reached on the way ends every way of a lower priority, which is the
//! leftmost-first meaning every dialect gives its alternatives and its
//! greedy and lazy repetitions. The lazy automaton caches what this
//! function computes; the Pike machine computes it at every position.

use regex_automata::nfa::thompson::{NFA, State};
use regex_automata::util::primitives::StateID;

use crate::program::look::{self, Side};
use crate::steps::Steps;

/// A set of automaton states with the order they were inserted in,
/// cleared in constant time.
#[derive(Debug, Clone)]
pub(crate) struct Ordered {
    /// The states, in order.
    dense: Vec<StateID>,
    /// Where each state stands in `dense`, valid only where `dense` says
    /// the same back.
    sparse: Vec<u32>,
}

impl Ordered {
    /// An empty set for the states of an automaton of `capacity` states.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            dense: Vec::with_capacity(capacity),
            sparse: vec![0; capacity],
        }
    }

    /// Whether the set holds `id`.
    fn contains(&self, id: StateID) -> bool {
        self.sparse
            .get(id.as_usize())
            .and_then(|&at| self.dense.get(at as usize))
            .is_some_and(|&held| held == id)
    }

    /// Inserts `id`; whether it was not in the set before.
    fn insert(&mut self, id: StateID) -> bool {
        if self.contains(id) {
            return false;
        }
        // A set holds at most as many states as an automaton has, which a
        // program's size bound keeps far below `u32::MAX`, and has a place
        // for each.
        self.sparse[id.as_usize()] = u32::try_from(self.dense.len()).unwrap_or(u32::MAX);
        self.dense.push(id);
        true
    }

    /// Empties the set.
    pub(crate) fn clear(&mut self) {
        self.dense.clear();
    }

    /// The states, in the order they were inserted.
    pub(crate) fn as_slice(&self) -> &[StateID] {
        &self.dense
    }
}

/// The scratch space a step uses, kept between steps so that a run
/// allocates nothing once warm.
#[derive(Debug, Clone)]
pub(crate) struct Scratch {
    /// The states the closure has visited.
    visited: Ordered,
    /// The states still to visit, the next one last.
    stack: Vec<StateID>,
    /// The states of the closure that consume a byte, in priority order.
    consuming: Vec<StateID>,
    /// The states the step reaches, in priority order.
    reached: Ordered,
}

impl Scratch {
    /// Scratch space for `nfa`, each part as large as a step can need, so
    /// that none grows after it is made: a closure's stack holds the state
    /// it begins with and at most each state's every successor, and the
    /// states that consume a byte are among the automaton's.
    pub(crate) fn new(nfa: &NFA) -> Self {
        let states = nfa.states().len();
        let successors: usize = nfa
            .states()
            .iter()
            .map(|state| match state {
                State::Union { alternates } => alternates.len(),
                State::BinaryUnion { .. } => 2,
                State::Look { .. } | State::Capture { .. } => 1,
                State::ByteRange { .. }
                | State::Sparse(_)
                | State::Dense(_)
                | State::Fail
                | State::Match { .. } => 0,
            })
            .sum();
        Self {
            visited: Ordered::new(states),
            stack: Vec::with_capacity(successors.saturating_add(1)),
            consuming: Vec::with_capacity(states),
            reached: Ordered::new(states),
        }
    }

    /// The bytes the scratch space holds: its sets and stacks, by their
    /// capacity.
    pub(crate) fn bytes(&self) -> usize {
        [
            self.visited.dense.capacity(),
            self.visited.sparse.capacity(),
            self.stack.capacity(),
            self.consuming.capacity(),
            self.reached.dense.capacity(),
            self.reached.sparse.capacity(),
        ]
        .iter()
        .sum::<usize>()
        .saturating_mul(size_of::<u32>())
    }

    /// The states the last step reached, in priority order.
    pub(crate) fn reached(&self) -> &[StateID] {
        self.reached.as_slice()
    }
}

/// What a step found at its position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stepped {
    /// A match ends at the position; the states of a lower priority were
    /// dropped.
    Matched,
    /// No match ends at the position.
    Unmatched,
}

/// The steps were not granted: the run stops where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ungranted;

/// Takes one step of a run from `threads`, the states it is in before a
/// position, with `before` on the position's one side and `next`, the byte
/// after it, or none at the end of the text, on its other. The states
/// reached by consuming `next` are left in the scratch's
/// [`reached`](Scratch::reached); whether a match ends at the position is
/// returned. Each state visited is a step `steps` must grant.
pub(crate) fn step(
    nfa: &NFA,
    threads: &[StateID],
    before: Side,
    next: Option<u8>,
    scratch: &mut Scratch,
    steps: &mut impl Steps,
) -> Result<Stepped, Ungranted> {
    let after = next.map_or(Side::Edge, Side::of);
    scratch.visited.clear();
    scratch.consuming.clear();
    scratch.reached.clear();
    let mut stepped = Stepped::Unmatched;
    'threads: for &thread in threads {
        scratch.stack.clear();
        scratch.stack.push(thread);
        while let Some(id) = scratch.stack.pop() {
            if !scratch.visited.insert(id) {
                continue;
            }
            if !steps.take(1) {
                return Err(Ungranted);
            }
            match nfa.state(id) {
                State::ByteRange { .. } | State::Sparse(_) | State::Dense(_) => {
                    scratch.consuming.push(id);
                }
                State::Look { look, next } => {
                    if look::holds(*look, before, after) {
                        scratch.stack.push(*next);
                    }
                }
                State::Union { alternates } => {
                    scratch.stack.extend(alternates.iter().rev());
                }
                State::BinaryUnion { alt1, alt2 } => {
                    scratch.stack.push(*alt2);
                    scratch.stack.push(*alt1);
                }
                State::Capture { next, .. } => scratch.stack.push(*next),
                State::Fail => {}
                State::Match { .. } => {
                    stepped = Stepped::Matched;
                    break 'threads;
                }
            }
        }
    }
    let Some(byte) = next else {
        return Ok(stepped);
    };
    for &id in &scratch.consuming {
        if let Some(target) = consumed(nfa.state(id), byte) {
            scratch.reached.insert(target);
        }
    }
    Ok(stepped)
}

/// The state `state` goes to by consuming `byte`, if it consumes it.
pub(crate) fn consumed(state: &State, byte: u8) -> Option<StateID> {
    match state {
        State::ByteRange { trans } => trans.matches_byte(byte).then_some(trans.next),
        State::Sparse(transitions) => transitions.matches_byte(byte),
        State::Dense(transitions) => transitions.matches_byte(byte),
        State::Look { .. }
        | State::Union { .. }
        | State::BinaryUnion { .. }
        | State::Capture { .. }
        | State::Fail
        | State::Match { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use regex_automata::nfa::thompson::{DenseTransitions, NFA, State};
    use regex_automata::util::primitives::StateID;

    use super::{Ordered, Scratch, Stepped, Ungranted, consumed, step};
    use crate::program::look::Side;

    /// The automaton of `pattern` as the regex stack reads it.
    fn automaton(pattern: &str) -> NFA {
        NFA::new(pattern).expect("a pattern the regex stack reads")
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_visits_each_state_once_through_unions_and_failures() {
        let nfa = automaton("a+|b+|c+|[^\\x00-\\x{10FFFF}]");
        let mut scratch = Scratch::new(&nfa);
        let mut steps = u64::MAX;
        let start = nfa.start_anchored();
        let stepped = step(
            &nfa,
            &[start, start],
            Side::Edge,
            Some(b'c'),
            &mut scratch,
            &mut steps,
        );
        assert_eq!(stepped, Ok(Stepped::Unmatched));
        assert_eq!(scratch.reached().len(), 1);
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn only_a_state_of_transitions_consumes_a_byte() {
        let target = StateID::must(7);
        let mut transitions = vec![StateID::ZERO; 256];
        transitions[usize::from(b'a')] = target;
        let dense = State::Dense(DenseTransitions {
            transitions: transitions.into_boxed_slice(),
        });
        assert_eq!(consumed(&dense, b'a'), Some(target));
        assert_eq!(consumed(&dense, b'b'), None);
        assert_eq!(consumed(&State::Fail, b'a'), None);
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_ordered_set_keeps_its_first_order_and_no_state_twice() {
        let mut set = Ordered::new(8);
        for id in [3, 1, 3, 7, 1] {
            set.insert(StateID::must(id));
        }
        assert_eq!(
            set.as_slice(),
            [StateID::must(3), StateID::must(1), StateID::must(7)]
        );
        set.clear();
        assert_eq!(set.as_slice(), []);
        assert!(set.insert(StateID::must(1)));
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_consumes_the_byte_after_its_position() {
        let nfa = automaton("(?-u)ab");
        let mut scratch = Scratch::new(&nfa);
        let mut steps = u64::MAX;
        let start = [nfa.start_anchored()];
        let stepped = step(
            &nfa,
            &start,
            Side::Edge,
            Some(b'a'),
            &mut scratch,
            &mut steps,
        );
        assert_eq!(stepped, Ok(Stepped::Unmatched));
        assert_eq!(scratch.reached().len(), 1);
        let threads = scratch.reached().to_vec();
        let stepped = step(
            &nfa,
            &threads,
            Side::Word,
            Some(b'c'),
            &mut scratch,
            &mut steps,
        );
        assert_eq!(stepped, Ok(Stepped::Unmatched));
        assert_eq!(scratch.reached(), []);
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_match_at_the_end_is_found_by_the_step_that_consumes_nothing() {
        let nfa = automaton("(?-u)a$");
        let mut scratch = Scratch::new(&nfa);
        let mut steps = u64::MAX;
        let start = [nfa.start_anchored()];
        step(
            &nfa,
            &start,
            Side::Edge,
            Some(b'a'),
            &mut scratch,
            &mut steps,
        )
        .expect("granted");
        let threads = scratch.reached().to_vec();
        assert_eq!(
            step(&nfa, &threads, Side::Word, None, &mut scratch, &mut steps),
            Ok(Stepped::Matched)
        );
        assert_eq!(
            step(
                &nfa,
                &threads,
                Side::Word,
                Some(b'\n'),
                &mut scratch,
                &mut steps
            ),
            Ok(Stepped::Unmatched)
        );
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_step_is_refused_once_its_grant_is_spent() {
        let nfa = automaton("(?-u)a|b|c");
        let mut scratch = Scratch::new(&nfa);
        let mut steps = 1_u64;
        let start = [nfa.start_anchored()];
        assert_eq!(
            step(
                &nfa,
                &start,
                Side::Edge,
                Some(b'c'),
                &mut scratch,
                &mut steps
            ),
            Err(Ungranted)
        );
        assert_eq!(steps, 0);
    }
}
