// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `vm::fuel` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: the counter the thread's
// while a render runs, so that work inside a value pays as an instruction does.

//! Fuel: what bounds a render's work. One unit an instruction, one for each 64
//! bytes of text written, made or read at once, and one for each item a list,
//! a comparison or a filter goes through. A render that runs out stops, and
//! says so, never with what it had answered.
//!
//! The counter is the thread's while a render runs, so that work deep inside a
//! value, where no state is handed, is paid for too.

use std::cell::Cell;

use crate::compiler::instructions::Instruction;
use crate::error::{Error, ErrorKind};
use crate::value::Value;

/// Bytes of text one fuel pays for: written to the output, made by an
/// operator, a filter or a value's text, or read in one go. Fifty million
/// fuel is some three gigabytes of text, some seconds' work and no more.
const TEXT_PER_FUEL: u64 = 64;

thread_local! {
    /// What is left of the fuel of the render running on this thread. Kept
    /// here rather than in the render's state, because one instruction can
    /// do work deep inside a value -- an iteration's items, text compared --
    /// where no state is handed, and that work has to be paid for too: a
    /// comparison of two lists that share their items walks them as often as
    /// they are shared, which a hundred levels make more than ever ends.
    /// Outside a render nothing runs out.
    static LEFT: Cell<u64> = const { Cell::new(u64::MAX) };
}

/// The fuel one render has. The render's alone: it takes the thread's
/// counter over while it runs, and gives back what it held before when it
/// ends -- nothing, unless a render runs inside another's.
pub(crate) struct FuelTracker {
    // The initial fuel level.
    initial: u64,
    // Bytes of text not yet paid for: less than `TEXT_PER_FUEL`.
    text: Cell<u64>,
    // What the thread's counter held when this render began.
    outer: u64,
}

impl FuelTracker {
    /// A render's fuel, none of it spent.
    pub(crate) fn new(fuel: u64) -> FuelTracker {
        FuelTracker {
            initial: fuel,
            text: Cell::new(0),
            outer: LEFT.replace(fuel),
        }
    }

    /// Spends fuel on `bytes` of text, a fuel for every [`TEXT_PER_FUEL`].
    pub(crate) fn consume_text(&self, bytes: usize) -> Result<(), Error> {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let owed = self.text.get().saturating_add(bytes);
        self.text.set(owed % TEXT_PER_FUEL);
        match owed / TEXT_PER_FUEL {
            0 => Ok(()),
            fuel => consume(fuel),
        }
    }

    /// Returns the consumed fuel.
    pub(crate) fn consumed(&self) -> u64 {
        self.initial.saturating_sub(remaining())
    }
}

impl Drop for FuelTracker {
    fn drop(&mut self) {
        LEFT.set(self.outer);
    }
}

/// Spends the fuel of an instruction.  If it runs out an error is returned.
pub(crate) fn track(instr: &Instruction) -> Result<(), Error> {
    match fuel_for_instruction(instr) {
        0 => Ok(()),
        cost => consume(cost),
    }
}

/// Spends fuel on work one instruction does in bulk: items a filter builds
/// at once, which no instruction count sees. Saturating rather than
/// wrapping, however much is asked for; the last of it spent is running out.
pub(crate) fn consume(amount: u64) -> Result<(), Error> {
    if spend(amount) {
        Ok(())
    } else {
        Err(Error::from(ErrorKind::OutOfFuel))
    }
}

/// Spends fuel on `count` items built at once by a filter or a function --
/// so that a template asking for a billion of them runs out of fuel rather
/// than of memory.
pub(crate) fn consume_items(count: usize) -> Result<(), Error> {
    consume(u64::try_from(count).unwrap_or(u64::MAX))
}

/// Whether the render has run out: an instruction found nothing left, or
/// work inside a value spent the last of it and stopped short. What such
/// work answered is wrong, so the render ends there.
pub(crate) fn ran_out() -> bool {
    LEFT.get() == 0
}

/// The fuel the render has left.
pub(crate) fn remaining() -> u64 {
    LEFT.get()
}

/// Spends `amount` of the thread's fuel, and says whether any is left: the
/// last of it spent is running out.
fn spend(amount: u64) -> bool {
    let before = LEFT.get();
    LEFT.set(before.saturating_sub(amount));
    before > amount
}

/// Spends fuel on reading `bytes` of text at once -- comparing, searching or
/// counting it, or handing it to a filter -- a fuel for every
/// [`TEXT_PER_FUEL`]. What is short of that is free: whatever read it paid
/// for itself already. Running out stops nothing here; the render stops at
/// its next instruction, the text read being bounded anyway.
pub(crate) fn read(bytes: usize) {
    let fuel = u64::try_from(bytes).unwrap_or(u64::MAX) / TEXT_PER_FUEL;
    if fuel != 0 {
        spend(fuel);
    }
}

/// Spends a fuel on one step of a walk -- an item yielded, a part looked
/// through -- and says whether to go on: a walk that is told no stops short,
/// and the render ends at its next instruction ([`ran_out`]).
pub(crate) fn step() -> bool {
    spend(1)
}

/// As [`step`], for `count` steps at once.
pub(crate) fn steps(count: usize) -> bool {
    spend(u64::try_from(count).unwrap_or(u64::MAX))
}

/// Who pays for the items an iteration yields.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Payer {
    /// The iteration, a fuel an item ([`Metered`]).
    Iteration,
    /// A `{% for %}` loop: each of its turns is an instruction, paid for as
    /// one, and its items are not paid for again.
    Loop,
}

/// An iteration that pays a fuel for each item it yields, and ends where the
/// fuel does. A walk that goes on as long as there are items -- a comparison,
/// a hash, a filter gathering a list -- is held to the fuel through it, and
/// what it answered once cut short never reaches the output: the render ends
/// at its next instruction ([`ran_out`]).
pub(crate) struct Metered<I>(pub(crate) I);

impl<I: Iterator<Item = Value>> Iterator for Metered<I> {
    type Item = Value;

    fn next(&mut self) -> Option<Value> {
        let item = self.0.next()?;
        step().then_some(item)
    }

    // What it would yield with fuel enough: a loop takes its length from
    // this, and a render that runs out ends before the length is wrong.
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

/// How much fuel does an instruction consume?
fn fuel_for_instruction(instruction: &Instruction) -> u64 {
    match instruction {
        Instruction::BeginCapture
        | Instruction::PushLoop(_)
        | Instruction::PushDidNotIterate
        | Instruction::PushScope
        | Instruction::PopFrame
        | Instruction::PopLoopFrame
        | Instruction::DupTop
        | Instruction::DiscardTop
        | Instruction::PushAutoEscape
        | Instruction::PopAutoEscape => 0,
        _ => 1,
    }
}
