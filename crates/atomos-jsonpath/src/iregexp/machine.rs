// SPDX-License-Identifier: Apache-2.0

//! A program run as a simulation of its automaton (Thompson, 1968; Cox,
//! "Regular Expression Matching Can Be Simple And Fast", 2007): the set of
//! every state the automaton can be in is carried along the text, a
//! character at a time, each state at most once. A text of n characters
//! takes at most n + 1 steps of at most as many states as the program has
//! instructions, whatever the regexp: there is no backtracking, and no
//! regexp makes a match take more than linear time in the text.

use super::program::{Instruction, Program};
use crate::work::{Exceeded, Work};

/// What a state that reads a character reads.
#[derive(Debug, Clone, Copy)]
enum Reads {
    /// This character.
    Character(char),
    /// A character of the class of this index.
    Class(usize),
}

/// The states the automaton is in.
#[derive(Debug)]
struct States {
    /// The states that read a character, in the order they were reached,
    /// each with what it reads: the others are passed through as they are
    /// reached, and need not be looked at again.
    list: Vec<(usize, Reads)>,
    /// For each instruction, the generation it was last a state in.
    marks: Vec<u64>,
    /// This set's generation: an instruction is a state of it where its
    /// mark is this.
    generation: u64,
    /// Whether the match is among them.
    matched: bool,
}

impl States {
    /// No state, of a program of `size` instructions.
    fn new(size: usize) -> Self {
        Self {
            list: Vec::with_capacity(size),
            marks: vec![0; size],
            generation: 1,
            matched: false,
        }
    }

    /// Every state let go, by a generation of its own: what the marks of
    /// the last one say no longer counts.
    fn clear(&mut self) {
        self.list.clear();
        self.generation += 1;
        self.matched = false;
    }

    /// The state `start` taken, and every state it reaches reading
    /// nothing, each a unit of `work`; `pending` is room to keep what is to
    /// be followed.
    fn add(
        &mut self,
        program: &Program,
        start: usize,
        pending: &mut Vec<usize>,
        work: &mut Work,
    ) -> Result<(), Exceeded> {
        let generation = self.generation;
        pending.push(start);
        while let Some(state) = pending.pop() {
            let (Some(mark), Some(instruction)) = (
                self.marks
                    .get_mut(state)
                    .filter(|mark| **mark != generation),
                program.instructions.get(state),
            ) else {
                continue;
            };
            *mark = generation;
            work.spend(1)?;
            match instruction {
                Instruction::Character(expected) => {
                    self.list.push((state, Reads::Character(*expected)));
                }
                Instruction::Class(index) => self.list.push((state, Reads::Class(*index))),
                Instruction::Jump(target) => pending.push(*target),
                Instruction::Split(first, second) => {
                    pending.push(*second);
                    pending.push(*first);
                }
                Instruction::Match => self.matched = true,
            }
        }
        Ok(())
    }
}

/// Whether `program` matches `text` whole (`whole`), or a part of it,
/// each state reached a unit of `work`.
pub(super) fn run(
    program: &Program,
    text: &str,
    whole: bool,
    work: &mut Work,
) -> Result<bool, Exceeded> {
    let size = program.instructions.len();
    // The two sets' marks, made for every instruction.
    work.spend_count(size)?;
    let mut current = States::new(size);
    let mut next = States::new(size);
    let mut pending = Vec::new();
    current.add(program, 0, &mut pending, work)?;
    for character in text.chars() {
        if !whole && current.matched {
            return Ok(true);
        }
        if whole && current.list.is_empty() {
            return Ok(false);
        }
        next.clear();
        for &(state, reads) in &current.list {
            let read = match reads {
                Reads::Character(expected) => expected == character,
                Reads::Class(index) => program
                    .classes
                    .get(index)
                    .is_some_and(|class| class.holds(character)),
            };
            if read {
                next.add(program, state + 1, &mut pending, work)?;
            }
        }
        std::mem::swap(&mut current, &mut next);
        if !whole {
            current.add(program, 0, &mut pending, work)?;
        }
    }
    Ok(current.matched)
}
