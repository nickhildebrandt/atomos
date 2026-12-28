// SPDX-License-Identifier: Apache-2.0

//! Where a match and each of its groups lie: the Pike machine again, each
//! of its runs carrying the offsets its groups opened and closed at, so
//! that the leftmost-first match comes with the groups the dialect gives
//! it. Only a rule that asks for its groups -- a value taken out of a
//! match -- runs it; every other search needs the end alone.

use std::ops::Range;

use regex_automata::nfa::thompson::{NFA, State};
use regex_automata::util::primitives::StateID;

use crate::program::look::Side;
use crate::program::transition::consumed;
use crate::steps::Steps;

/// The groups of a match: where the match itself (group 0) and each group
/// it holds matched, or `None` for a group that took no part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captures {
    /// Each group's start and end, two slots a group.
    slots: Vec<Option<usize>>,
}

impl Captures {
    /// Where group `group` matched; group 0 is the whole match.
    #[must_use]
    pub fn get(&self, group: usize) -> Option<Range<usize>> {
        let start = self.slots.get(group * 2).copied().flatten()?;
        let end = self.slots.get(group * 2 + 1).copied().flatten()?;
        Some(start..end)
    }

    /// How many groups the expression has, the whole match counted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len() / 2
    }

    /// Whether the expression has no group, which never holds: the whole
    /// match is group 0.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

/// One run of the machine: a state and its groups' slots.
#[derive(Debug, Clone)]
struct Thread {
    /// The state, one that consumes a byte.
    state: StateID,
    /// Its slots.
    slots: Vec<Option<usize>>,
}

/// What is still to do in a closure.
#[derive(Debug, Clone, Copy)]
enum Frame {
    /// Visit a state.
    Visit(StateID),
    /// Put a slot back as it was before a capture changed it.
    Restore(usize, Option<usize>),
}

/// The machine's state between positions.
#[derive(Debug)]
struct Machine<'a> {
    /// The automaton.
    nfa: &'a NFA,
    /// The steps a copy of a run's slots takes: one for each slot, so that
    /// a step takes a time no group count makes longer.
    copy: u64,
    /// The position at which each state was last visited, one past it, so
    /// that a new position needs no clearing: a state is visited at `at`
    /// where it holds `at + 1`.
    visited: Vec<usize>,
    /// The runs that consume the next byte, in priority order.
    threads: Vec<Thread>,
    /// The slots of the best match so far.
    best: Option<Vec<Option<usize>>>,
}

impl Machine<'_> {
    /// Follows every way from `start` with `slots` that consumes no byte at
    /// `at`, between `before` and `after`, into `out`; whether a match was
    /// reached, which ends the closure of every run of a lower priority.
    #[expect(
        clippy::too_many_arguments,
        reason = "a closure needs its position's whole context"
    )]
    fn close(
        &mut self,
        start: StateID,
        slots: &mut [Option<usize>],
        at: usize,
        before: Side,
        after: Side,
        out: &mut Vec<Thread>,
        steps: &mut impl Steps,
    ) -> Result<bool, usize> {
        let mut stack = vec![Frame::Visit(start)];
        while let Some(frame) = stack.pop() {
            let id = match frame {
                Frame::Restore(slot, value) => {
                    // A slot restored is one a capture state named.
                    slots[slot] = value;
                    continue;
                }
                Frame::Visit(id) => id,
            };
            // A state of the automaton has its place among the visited; a
            // position is at most a slice's length, so one past it is a
            // `usize` too.
            let visited = &mut self.visited[id.as_usize()];
            if *visited == at + 1 {
                continue;
            }
            *visited = at + 1;
            if !steps.take(1) {
                return Err(at);
            }
            match self.nfa.state(id) {
                State::ByteRange { .. } | State::Sparse(_) | State::Dense(_) => {
                    if !steps.take(self.copy) {
                        return Err(at);
                    }
                    out.push(Thread {
                        state: id,
                        slots: slots.to_vec(),
                    });
                }
                State::Look { look, next } => {
                    if super::look::holds(*look, before, after) {
                        stack.push(Frame::Visit(*next));
                    }
                }
                State::Union { alternates } => {
                    stack.extend(alternates.iter().rev().map(|&id| Frame::Visit(id)));
                }
                State::BinaryUnion { alt1, alt2 } => {
                    stack.push(Frame::Visit(*alt2));
                    stack.push(Frame::Visit(*alt1));
                }
                State::Capture { next, slot, .. } => {
                    // The slots are the automaton's own, one for each
                    // capture state's slot.
                    let slot = slot.as_usize();
                    stack.push(Frame::Restore(slot, slots[slot]));
                    slots[slot] = Some(at);
                    stack.push(Frame::Visit(*next));
                }
                State::Fail => {}
                State::Match { .. } => {
                    if !steps.take(self.copy) {
                        return Err(at);
                    }
                    self.best = Some(slots.to_vec());
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

/// The leftmost-first match of `nfa` in `haystack` from `from` with its
/// groups, anchored at `from` if `anchored`; `Err` with the offset where a
/// step was refused.
pub(crate) fn run(
    nfa: &NFA,
    haystack: &[u8],
    from: usize,
    anchored: bool,
    steps: &mut impl Steps,
) -> Result<Option<Captures>, usize> {
    let slot_count = nfa.group_info().slot_len();
    let mut machine = Machine {
        nfa,
        copy: u64::try_from(slot_count).unwrap_or(u64::MAX),
        visited: vec![0; nfa.states().len()],
        threads: Vec::new(),
        best: None,
    };
    let mut before = from
        .checked_sub(1)
        .and_then(|at| haystack.get(at))
        .map_or(Side::Edge, |&byte| Side::of(byte));
    let mut at = from;
    loop {
        let next = haystack.get(at).copied();
        let after = next.map_or(Side::Edge, Side::of);
        let mut out = Vec::new();
        let mut matched = false;
        for mut thread in std::mem::take(&mut machine.threads) {
            if machine.close(
                thread.state,
                &mut thread.slots,
                at,
                before,
                after,
                &mut out,
                steps,
            )? {
                matched = true;
                break;
            }
        }
        if !matched && machine.best.is_none() && (!anchored || at == from) {
            let mut slots = vec![None; slot_count];
            machine.close(
                nfa.start_anchored(),
                &mut slots,
                at,
                before,
                after,
                &mut out,
                steps,
            )?;
        }
        let Some(byte) = next else {
            break;
        };
        for thread in out {
            if let Some(target) = consumed(nfa.state(thread.state), byte) {
                machine.threads.push(Thread {
                    state: target,
                    slots: thread.slots,
                });
            }
        }
        if machine.threads.is_empty() && (machine.best.is_some() || anchored) {
            break;
        }
        before = Side::of(byte);
        at += 1;
    }
    Ok(machine.best.map(|slots| Captures { slots }))
}
