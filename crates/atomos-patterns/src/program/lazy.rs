// SPDX-License-Identifier: Apache-2.0

//! The lazy automaton: the deterministic automaton of a program, built a
//! state at a time as a text needs it and kept in a cache of a fixed size.
//! A state is the ordered set of automaton states a run is in before a
//! position, the side of the byte it last consumed, and whether a match
//! ended just before that byte; its transitions are the steps
//! [`transition::step`](crate::program::transition::step) computes,
//! remembered. A full cache is emptied and built again while that pays;
//! where a text keeps making new states faster than it reuses them, the
//! run gives up and hands its states to the Pike machine at the position
//! it reached, which goes on without a cache.
//!
//! A state is named by its set of automaton states, never by a place in
//! the cache, so a run suspended at the end of a segment keeps that set
//! and goes on in any cache of the program, emptied or not.

use std::collections::BTreeMap;

use regex_automata::util::primitives::StateID;

use crate::program::look::Side;
use crate::program::transition::{Scratch, Stepped, Ungranted, step};
use crate::program::{FEWEST_STATES, Program, Ran, STATE_OVERHEAD, pike};
use crate::steps::Steps;

/// A transition not computed yet.
const UNKNOWN: u32 = u32::MAX;

/// The flag of a transition whose target says a match ended just before
/// the byte it consumed.
const MATCHED: u32 = 1 << 31;

/// The dead state: no run goes on from it. A state is named in the table
/// by where its row begins, its number times the program's stride, so that
/// a step reads its next row without a multiplication; the dead state's
/// row is the first.
const DEAD: u32 = 0;

/// How many bytes a run asks its grant for at once, at most.
const CHUNK: usize = 4096;

/// How many bytes a run asks its grant for first. Each later ask is for as
/// many bytes as the run read before it, up to [`CHUNK`], so that the
/// bytes granted double with each ask and a run that ends early was granted
/// at most twice what it read, or this. A refused ask leaves the run
/// unfinished where it asked, and spends what a count of steps had left
/// ([`Steps`]).
const FIRST_CHUNK: usize = 64;

/// How many bytes a run must have searched for each state a cache holds
/// since it was last emptied, for emptying it again to pay.
const BYTES_PER_STATE: usize = 10;

/// What a cache holds of each state beside its transitions.
#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Where its automaton states begin in the cache's `kernels`.
    start: u32,
    /// How many automaton states it has.
    length: u32,
    /// The side of the byte it last consumed.
    before: Side,
}

/// The cache of a program's lazy automaton: the states a run built and
/// their transitions, bounded in size, and the scratch space of a step.
/// It is mutable state of a run, one for each thread that runs a program;
/// a program makes it ([`Program::cache`]), and a cache handed to another
/// program is emptied and taken over by it.
#[derive(Debug, Clone)]
pub struct Cache {
    /// The program the cache belongs to.
    program: u64,
    /// The transitions, `stride` for each state: where the target's row
    /// begins, with [`MATCHED`], or [`UNKNOWN`].
    table: Vec<u32>,
    /// Each state's automaton states and side.
    entries: Vec<Entry>,
    /// The automaton states of every state, one after another.
    kernels: Vec<StateID>,
    /// The number of each state by its identity: its side and match flag,
    /// then its automaton states.
    index: BTreeMap<Box<[u32]>, u32>,
    /// The scratch space of a step.
    scratch: Scratch,
    /// The identity of the state being looked up.
    key: Vec<u32>,
    /// The automaton states of a run handed over or suspended.
    threads: Vec<StateID>,
    /// The side of the byte a run handed over or suspended last consumed.
    before: Side,
    /// How many bytes the cache's states take, by their lengths.
    size: usize,
    /// How many bytes its states may take, beyond the fewest it holds.
    room: usize,
    /// How many times the cache was emptied, over its life.
    emptied: u64,
}

/// A cache that needs room for a state and has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unbuilt {
    /// The steps were refused.
    Ungranted,
    /// The cache is full.
    Full,
}

impl From<Ungranted> for Unbuilt {
    fn from(_: Ungranted) -> Self {
        Self::Ungranted
    }
}

impl Cache {
    /// An empty cache for `program`.
    pub(crate) fn new(program: &Program) -> Self {
        let mut cache = Self {
            program: program.identity,
            table: Vec::new(),
            entries: Vec::new(),
            kernels: Vec::new(),
            index: BTreeMap::new(),
            scratch: Scratch::new(&program.nfa),
            // An identity is a state's automaton states and one more; a
            // run is in at most every automaton state.
            key: Vec::with_capacity(program.nfa.states().len().saturating_add(1)),
            threads: Vec::with_capacity(program.nfa.states().len()),
            before: Side::Edge,
            size: 0,
            room: program.cache_bytes,
            emptied: 0,
        };
        cache.empty(program);
        cache
    }

    /// How many times the cache was emptied to make room, over its life.
    #[must_use]
    pub fn emptied(&self) -> u64 {
        self.emptied
    }

    /// How many states the cache holds now.
    #[must_use]
    pub fn states(&self) -> usize {
        self.entries.len()
    }

    /// How many bytes the cache takes now, as its bound counts them
    /// ([`Limits::cache`](crate::Limits::cache)): its states by their
    /// lengths, and the space of a run -- a step's scratch, the identity
    /// looked up, the states handed over -- by its capacity, which is made
    /// as large as a run can need and never grows.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size.saturating_add(self.run_space())
    }

    /// The bytes the space of a run holds, by its capacity.
    fn run_space(&self) -> usize {
        self.scratch.bytes().saturating_add(
            self.key
                .capacity()
                .saturating_add(self.threads.capacity())
                .saturating_mul(size_of::<u32>()),
        )
    }

    /// Takes the cache over for `program`, emptied, if it was another's.
    pub(crate) fn belong_to(&mut self, program: &Program) {
        if self.program != program.identity {
            *self = Self::new(program);
        }
    }

    /// Empties the cache but for its dead state.
    fn empty(&mut self, program: &Program) {
        self.table.clear();
        self.entries.clear();
        self.kernels.clear();
        self.index.clear();
        self.size = Self::cost(program, 0);
        self.entries.push(Entry {
            start: 0,
            length: 0,
            before: Side::Edge,
        });
        self.table.resize(program.stride, DEAD);
    }

    /// The bytes a state of `length` automaton states takes: its row of
    /// transitions, its automaton states twice (in `kernels` and as its
    /// identity in the index) and its record.
    fn cost(program: &Program, length: usize) -> usize {
        program
            .stride
            .saturating_mul(size_of::<u32>())
            .saturating_add(
                length
                    .saturating_add(1)
                    .saturating_mul(2 * size_of::<u32>()),
            )
            .saturating_add(STATE_OVERHEAD)
    }

    /// The automaton states of state `number`.
    fn kernel(&self, number: u32) -> &[StateID] {
        self.entries
            .get(number as usize)
            .and_then(|entry| {
                self.kernels
                    .get(entry.start as usize..(entry.start + entry.length) as usize)
            })
            .unwrap_or(&[])
    }

    /// The side of state `number`.
    fn side(&self, number: u32) -> Side {
        self.entries
            .get(number as usize)
            .map_or(Side::Edge, |entry| entry.before)
    }

    /// The number of the state of `kernel`, `before` and `matched`, made if
    /// the cache does not hold it.
    fn state(
        &mut self,
        program: &Program,
        kernel: &[StateID],
        before: Side,
        matched: bool,
    ) -> Result<u32, Unbuilt> {
        if kernel.is_empty() && !matched {
            return Ok(DEAD);
        }
        let before = program.normalised(before);
        self.key.clear();
        self.key
            .push(u32::from(before.number()) | (u32::from(matched) << 8));
        self.key.extend(kernel.iter().map(StateID::as_u32));
        if let Some(&number) = self.index.get(self.key.as_slice()) {
            return Ok(number);
        }
        let rows = self.entries.len().saturating_add(1);
        let cost = Self::cost(program, kernel.len());
        if (self.entries.len() >= FEWEST_STATES && self.size().saturating_add(cost) > self.room)
            || rows.saturating_mul(program.stride) >= MATCHED as usize
        {
            return Err(Unbuilt::Full);
        }
        let number = u32::try_from(self.entries.len()).map_err(|_| Unbuilt::Full)?;
        let start = u32::try_from(self.kernels.len()).map_err(|_| Unbuilt::Full)?;
        let length = u32::try_from(kernel.len()).map_err(|_| Unbuilt::Full)?;
        self.kernels.extend_from_slice(kernel);
        self.entries.push(Entry {
            start,
            length,
            before,
        });
        self.table
            .resize(self.table.len() + program.stride, UNKNOWN);
        self.index
            .insert(self.key.clone().into_boxed_slice(), number);
        self.size = self.size.saturating_add(cost);
        Ok(number)
    }

    /// Where the row of state `number` begins.
    fn row(program: &Program, number: u32) -> u32 {
        // The cache holds no state whose row ends past MATCHED (state).
        number * u32::try_from(program.stride).unwrap_or(u32::MAX)
    }

    /// The number of the state whose row begins at `row`.
    fn number(program: &Program, row: u32) -> u32 {
        row / u32::try_from(program.stride).unwrap_or(u32::MAX)
    }

    /// The transition of the state whose row begins at `row` on `byte`,
    /// computed and cached.
    fn transition(
        &mut self,
        program: &Program,
        row: u32,
        byte: u8,
        steps: &mut impl Steps,
    ) -> Result<u32, Unbuilt> {
        let number = Self::number(program, row);
        let kernel = self.kernel(number).to_vec();
        let stepped = step(
            &program.nfa,
            &kernel,
            self.side(number),
            Some(byte),
            &mut self.scratch,
            steps,
        )?;
        let matched = stepped == Stepped::Matched;
        let reached = self.scratch.reached().to_vec();
        let target = self.state(program, &reached, Side::of(byte), matched)?;
        let entry = Self::row(program, target) | if matched { MATCHED } else { 0 };
        // The row is one the cache holds, `stride` wide.
        self.table[row as usize + program.class(byte)] = entry;
        Ok(entry)
    }

    /// The number of the state of `kernel` with `before` on its one side,
    /// made if the cache does not hold it, and the cache emptied first
    /// where it is full. An emptied cache holds the dead state alone and
    /// has room for sixteen whatever its bound, so the second making
    /// succeeds; the dead state stands for a failure that cannot be.
    fn entered(&mut self, program: &Program, kernel: &[StateID], before: Side) -> u32 {
        if let Ok(number) = self.state(program, kernel, before, false) {
            return number;
        }
        self.empty(program);
        self.emptied += 1;
        self.state(program, kernel, before, false).unwrap_or(DEAD)
    }

    /// The automaton states of the last run handed over or suspended.
    pub(crate) fn threads(&self) -> &[StateID] {
        &self.threads
    }

    /// The side of the last run handed over or suspended.
    pub(crate) fn before(&self) -> Side {
        self.before
    }

    /// Runs `program` over `haystack` from `at`, in `threads` with `before`
    /// on the position's one side; `earliest` ends the run at the first
    /// match, and `ends` says whether the text ends where `haystack` does,
    /// else the run is suspended there with its states left in the cache's
    /// [`threads`](Self::threads).
    #[expect(
        clippy::too_many_arguments,
        reason = "a run is asked with its whole start at once"
    )]
    pub(crate) fn run(
        &mut self,
        program: &Program,
        haystack: &[u8],
        mut at: usize,
        threads: &[StateID],
        before: Side,
        earliest: bool,
        ends: bool,
        steps: &mut impl Steps,
    ) -> Ran {
        self.belong_to(program);
        let mut last = None;
        let mut current = Self::row(program, self.entered(program, threads, before));
        let begun = at;
        let mut granted = at;
        let mut since_emptied = 0_usize;
        let mut emptied_in_run = false;
        while let Some(&byte) = haystack.get(at) {
            if at >= granted {
                let chunk = (at - begun)
                    .clamp(FIRST_CHUNK, CHUNK)
                    .min(haystack.len() - at);
                if !steps.take(chunk as u64) {
                    return Ran::Unfinished(at);
                }
                granted = at + chunk;
            }
            let at_table = current as usize + program.class(byte);
            let mut entry = self.table.get(at_table).copied().unwrap_or(UNKNOWN);
            if entry == UNKNOWN {
                entry = match self.transition(program, current, byte, steps) {
                    Ok(entry) => entry,
                    Err(Unbuilt::Ungranted) => return Ran::Unfinished(at),
                    Err(Unbuilt::Full) => {
                        let number = Self::number(program, current);
                        let kernel = self.kernel(number).to_vec();
                        let side = self.side(number);
                        if emptied_in_run
                            && since_emptied < BYTES_PER_STATE.saturating_mul(self.entries.len())
                        {
                            return self.hand_over(
                                program, haystack, at, &kernel, side, last, earliest, ends, steps,
                            );
                        }
                        self.empty(program);
                        self.emptied += 1;
                        emptied_in_run = true;
                        since_emptied = 0;
                        current = Self::row(program, self.entered(program, &kernel, side));
                        continue;
                    }
                };
            }
            current = entry & !MATCHED;
            if entry & MATCHED != 0 {
                last = Some(at);
                if earliest {
                    return Ran::Matched(at);
                }
            }
            at += 1;
            since_emptied += 1;
            if current == DEAD {
                return last.map_or(Ran::Unmatched, Ran::Matched);
            }
        }
        let number = Self::number(program, current);
        if !ends {
            self.threads.clear();
            let kernel = self.kernel(number).to_vec();
            self.threads.extend_from_slice(&kernel);
            self.before = self.side(number);
            return Ran::Suspended;
        }
        let kernel = self.kernel(number).to_vec();
        let side = self.side(number);
        match step(&program.nfa, &kernel, side, None, &mut self.scratch, steps) {
            Err(Ungranted) => Ran::Unfinished(at),
            Ok(Stepped::Matched) => Ran::Matched(at),
            Ok(Stepped::Unmatched) => last.map_or(Ran::Unmatched, Ran::Matched),
        }
    }

    /// Hands a run over to the Pike machine at `at`, in `threads`.
    #[expect(
        clippy::too_many_arguments,
        reason = "a run's whole state is handed over at once"
    )]
    fn hand_over(
        &mut self,
        program: &Program,
        haystack: &[u8],
        at: usize,
        threads: &[StateID],
        before: Side,
        last: Option<usize>,
        earliest: bool,
        ends: bool,
        steps: &mut impl Steps,
    ) -> Ran {
        self.threads.clear();
        self.threads.extend_from_slice(threads);
        self.before = before;
        pike::run(
            &program.nfa,
            haystack,
            at,
            &mut self.threads,
            &mut self.before,
            last,
            earliest,
            ends,
            &mut self.scratch,
            steps,
        )
    }
}
