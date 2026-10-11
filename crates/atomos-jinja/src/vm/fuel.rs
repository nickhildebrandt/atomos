// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0 by Armin Ronacher, under the Apache License 2.0, and
// changed for atomos as docs/decisions/0030-the-template-engine-is-ours.md
// records.

use crate::compiler::instructions::Instruction;
use crate::error::{Error, ErrorKind};

use std::cell::Cell;

/// Bytes of text one fuel pays for: written to the output, or made by an
/// operator, a filter or a value's text. Fifty million fuel is some three
/// gigabytes of text, some seconds' work and no more.
const TEXT_PER_FUEL: u64 = 64;

/// The fuel one render has, and what of it is left: the render's alone,
/// counted once for every instruction, and so a plain cell rather than an
/// atomic one.
pub(crate) struct FuelTracker {
    // The initial fuel level.
    initial: u64,
    // What is left, which never goes below nought: spending saturates.
    remaining: Cell<u64>,
    // Bytes of text not yet paid for: less than `TEXT_PER_FUEL`.
    text: Cell<u64>,
}

impl FuelTracker {
    /// A render's fuel, none of it spent.
    pub(crate) fn new(fuel: u64) -> FuelTracker {
        FuelTracker {
            initial: fuel,
            remaining: Cell::new(fuel),
            text: Cell::new(0),
        }
    }

    /// Tracks an instruction.  If it runs out of fuel an error is returned.
    pub(crate) fn track(&self, instr: &Instruction) -> Result<(), Error> {
        match fuel_for_instruction(instr) {
            0 => Ok(()),
            cost => self.consume(cost),
        }
    }

    /// Spends fuel on work one instruction does in bulk: items a filter
    /// builds at once, which no instruction count sees. Saturating rather than
    /// wrapping, however much is asked for; the last of it spent is running
    /// out.
    pub(crate) fn consume(&self, amount: u64) -> Result<(), Error> {
        let before = self.remaining.get();
        self.remaining.set(before.saturating_sub(amount));
        if before <= amount {
            return Err(Error::from(ErrorKind::OutOfFuel));
        }
        Ok(())
    }

    /// Spends fuel on `bytes` of text, a fuel for every [`TEXT_PER_FUEL`].
    pub(crate) fn consume_text(&self, bytes: usize) -> Result<(), Error> {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let owed = self.text.get().saturating_add(bytes);
        self.text.set(owed % TEXT_PER_FUEL);
        match owed / TEXT_PER_FUEL {
            0 => Ok(()),
            fuel => self.consume(fuel),
        }
    }

    /// Returns the remaining fuel.
    pub(crate) fn remaining(&self) -> u64 {
        self.remaining.get()
    }

    /// Returns the consumed fuel.
    pub(crate) fn consumed(&self) -> u64 {
        self.initial.saturating_sub(self.remaining())
    }
}

/// How much fuel does an instruction consume?
fn fuel_for_instruction(instruction: &Instruction) -> u64 {
    match instruction {
        Instruction::BeginCapture
        | Instruction::PushLoop(_)
        | Instruction::PushDidNotIterate
        | Instruction::PushWith
        | Instruction::PopFrame
        | Instruction::PopLoopFrame
        | Instruction::DupTop
        | Instruction::DiscardTop
        | Instruction::PushAutoEscape
        | Instruction::PopAutoEscape => 0,
        _ => 1,
    }
}
