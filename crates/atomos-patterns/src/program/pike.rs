// SPDX-License-Identifier: Apache-2.0

//! The Pike machine: a run that follows every state the automaton can be
//! in at once, computing each position's step anew, so that it needs no
//! memory beyond the automaton's size and takes time in proportion to the
//! text's length times the automaton's, never more. The lazy automaton
//! hands a run over to it where its cache would not pay, with the states it
//! was in, so the machine goes on at that very position.

use regex_automata::nfa::thompson::NFA;
use regex_automata::util::primitives::StateID;

use crate::program::Ran;
use crate::program::look::Side;
use crate::program::transition::{Scratch, Stepped, step};
use crate::steps::Steps;

/// A run of the machine over `haystack` from `at`, in `threads` with
/// `before` on the position's one side; `last` is the end of the match a
/// run before it found. `earliest` ends the run at the first match; `ends`
/// says whether the text ends where `haystack` does, else the run is
/// suspended there with its states left in `threads`.
#[expect(
    clippy::too_many_arguments,
    reason = "a run's whole state is handed over from the lazy automaton at once"
)]
pub(crate) fn run(
    nfa: &NFA,
    haystack: &[u8],
    mut at: usize,
    threads: &mut Vec<StateID>,
    before: &mut Side,
    mut last: Option<usize>,
    earliest: bool,
    ends: bool,
    scratch: &mut Scratch,
    steps: &mut impl Steps,
) -> Ran {
    while let Some(&byte) = haystack.get(at) {
        let Ok(stepped) = step(nfa, threads, *before, Some(byte), scratch, steps) else {
            return Ran::Unfinished(at);
        };
        if stepped == Stepped::Matched {
            last = Some(at);
            if earliest {
                return Ran::Matched(at);
            }
        }
        threads.clear();
        threads.extend_from_slice(scratch.reached());
        *before = Side::of(byte);
        at += 1;
        if threads.is_empty() {
            return last.map_or(Ran::Unmatched, Ran::Matched);
        }
    }
    if !ends {
        return Ran::Suspended;
    }
    match step(nfa, threads, *before, None, scratch, steps) {
        Err(_) => Ran::Unfinished(at),
        Ok(Stepped::Matched) => Ran::Matched(at),
        Ok(Stepped::Unmatched) => last.map_or(Ran::Unmatched, Ran::Matched),
    }
}
