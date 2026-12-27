// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `vm::fuel` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: the counter the thread's
// while a render runs, so that work inside a value pays as an instruction does.

//! Fuel: what bounds a render's work. One unit an instruction; for text, a
//! unit for each so many bytes a walk goes through, by what the walk does
//! with each ([`Walk`]); one for each item a list, a comparison or a filter
//! goes through; [`FLOAT_WRITTEN`] for each float written out; and for the
//! work a filter does with each item, what the template doing it would pay
//! -- an item tested an instruction and a call, an addition or each part of
//! an attribute's path looked up an instruction, a field of `format` a call. A render that runs
//! out stops, and says so, never with what it had answered.
//!
//! The counter is the thread's while a render runs, so that work deep inside a
//! value, where no state is handed, is paid for too.
//!
//! The prices are set so that the default fuel lasts about a second whatever
//! a template spends it on (decision 0030, "The work is bounded, always"):
//! measurement 0419's fuel wall loops every built-in over its worst input
//! until the fuel runs out, and every loop of them but `groupby`'s ends
//! within three plain loops of instructions -- `groupby`'s within three and
//! a half, 1.01 seconds.

use std::cell::Cell;

use crate::compiler::instructions::Instruction;
use crate::error::{Error, ErrorKind};
use crate::value::Value;

/// What a walk over text does with each of its bytes, and so how many of
/// them one fuel pays for: the rate table. Each rate is the slowest walk of
/// its kind in measurement 0419's fuel wall, held to about a second for the
/// default fuel on a build VM, where a plain loop of instructions takes a
/// third of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Walk {
    /// Copied, compared, or counted as memory is: text written out, made by
    /// an operator or a filter, handed to a call, compared or joined. 64
    /// bytes a fuel (measurement 0032: a comparison, a count and a sum of
    /// texts; measurement 0419: three gigabytes of copies to the fuel).
    Copied,
    /// Searched for a needle: `in` over text. 16 bytes a fuel (measurement
    /// 0419: a needle of two kilobytes, all but its last byte found again
    /// and again, missing from eight megabytes).
    Searched,
    /// Read a character at a time: each looked up in Python's Unicode
    /// tables -- a word character, a space, a digit, printable -- quoted
    /// or escaped as HTML, or counted against a width. 4 bytes a fuel
    /// (measurement 0419: `escape` over `<`, `replace` of each byte,
    /// `wordcount` over two-letter words).
    Read,
    /// Transformed: read as markup, laid into lines, mapped to another
    /// case, escaped a byte into several, or set apart -- tags, comments
    /// and character references found and read, text cut into words and
    /// the words into lines, a character cased into as many as three, a
    /// byte written as `%XX` or a character as `\uXXXX`, the characters
    /// `trim` takes away put in order. 2 bytes a fuel (measurement 0419:
    /// `upper` over U+0390, `striptags` over character references,
    /// `wordwrap` over two-letter words, `urlencode` and `tojson` past
    /// ASCII).
    Transformed,
}

impl Walk {
    /// The bytes one fuel pays for.
    pub(crate) const fn bytes_per_fuel(self) -> u64 {
        match self {
            Walk::Copied => 64,
            Walk::Searched => 16,
            Walk::Read => 4,
            Walk::Transformed => 2,
        }
    }

    /// The fuel a walk over `bytes` of text pays: a fuel for each
    /// [`bytes_per_fuel`](Self::bytes_per_fuel), and one for what is left
    /// short of that, so that no walk over text is free.
    pub(crate) fn price(self, bytes: usize) -> u64 {
        u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .div_ceil(self.bytes_per_fuel())
    }
}

/// The fuel one comparison of two values pays, as an instruction does: a
/// sort, a set or a table's look-up compares some seventeen times as often
/// as it has a hundred thousand items, which paying for the items alone
/// leaves unpaid (measurement 0419: `sort`, `unique` and `dictsort` over a
/// hundred thousand texts).
pub(crate) const COMPARISON: u64 = 1;

/// The fuel one float written out pays, as Python's `repr` writes it: its
/// shortest digits worked out, and a tie between two looked at exactly
/// (measurement 0419: a list of floats written to the fuel).
pub(crate) const FLOAT_WRITTEN: u64 = 8;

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
    // Bytes of text written not yet paid for: fewer than a fuel's worth of
    // `Walk::Copied`.
    text: Cell<u64>,
    // What the thread's counter held when this render began.
    outer: u64,
}

impl FuelTracker {
    /// A render's fuel, none of it spent.
    pub(crate) fn new(fuel: u64) -> FuelTracker {
        FuelTracker {
            text: Cell::new(0),
            outer: LEFT.replace(fuel),
        }
    }

    /// Spends fuel on `bytes` of text written or made, as
    /// [`Walk::Copied`]: what is short of a fuel is carried to the next, so
    /// that text written a little at a time pays as text written at once.
    pub(crate) fn consume_text(&self, bytes: usize) -> Result<(), Error> {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let owed = self.text.get().saturating_add(bytes);
        let rate = Walk::Copied.bytes_per_fuel();
        self.text.set(owed % rate);
        match owed / rate {
            0 => Ok(()),
            fuel => consume(fuel),
        }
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

/// Spends `amount` of the thread's fuel, and says whether any is left: the
/// last of it spent is running out.
fn spend(amount: u64) -> bool {
    let before = LEFT.get();
    LEFT.set(before.saturating_sub(amount));
    before > amount
}

/// Spends fuel on reading `bytes` of text at once as memory is -- comparing
/// or counting it, or handing it to a call -- a fuel for every
/// [`Walk::Copied`]'s bytes. What is short of that is free: whatever read it
/// paid for itself already. Running out stops nothing here; the render stops
/// at its next instruction, the text read being bounded anyway.
pub(crate) fn read(bytes: usize) {
    let fuel = u64::try_from(bytes).unwrap_or(u64::MAX) / Walk::Copied.bytes_per_fuel();
    if fuel != 0 {
        spend(fuel);
    }
}

/// Pays for a walk over `bytes` of text before it is made: its
/// [`Walk::price`]. A walk that cannot be paid for is not made.
///
/// # Errors
///
/// Running out of fuel.
pub(crate) fn walk(walk: Walk, bytes: usize) -> Result<(), Error> {
    consume(walk.price(bytes))
}

/// Pays for a walk over `bytes` of text inside a value's work, where no
/// error can be handed back: running out stops the render at its next
/// instruction ([`ran_out`]), and the walk is bounded anyway.
pub(crate) fn walked(walk: Walk, bytes: usize) {
    spend(walk.price(bytes));
}

/// Pays for a comparison of two values, [`COMPARISON`]: running out stops
/// the render at its next instruction ([`ran_out`]), the comparisons one
/// instruction makes being bounded by the items it has.
pub(crate) fn compared() {
    spend(COMPARISON);
}

/// Pays for a float written out, [`FLOAT_WRITTEN`]: running out stops the
/// render at its next instruction ([`ran_out`]), the floats one instruction
/// writes being bounded by the items it walks, each paid for.
pub(crate) fn float_written() {
    spend(FLOAT_WRITTEN);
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
