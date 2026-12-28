// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `function::type4` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the values typed as PostScript types them, the
// PostScript errors with the offsets of the operators that meet them, and
// the fuel of an evaluation are atomos's own.

//! The machine that runs a PostScript calculator function's program: its
//! operand stack and its values.
//!
//! The stack holds at most [`STACK`] values, the inputs among them. A
//! value is typed as the PostScript Language Reference (third edition,
//! section 3.3) types it: an integer of 32 bits, a real, or a boolean. A
//! real is single precision, as the Reference's implementation limits
//! give it (Appendix B); the operators compute a real result in double
//! precision and round it to single, and a result past single precision's
//! range is an `undefinedresult`. An operator that meets one of the
//! errors of section 3.11 -- too few operands, too many values, an operand
//! of the wrong type or out of its range, a result it cannot give -- ends
//! the evaluation with it ([`Failure`]), at the operator's byte offset.
//!
//! The machine runs the instructions in order, a jump skipping forward,
//! and counts each it runs: past [`FUEL`] the evaluation fails
//! ([`Failure::Fuel`]). The count is the work the evaluation spends.

use super::{Instruction, Operation};
use crate::function::{FUEL, Failure, STACK};

/// A value on the operand stack.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Value {
    /// An integer.
    Integer(i32),
    /// A real, always finite.
    Real(f32),
    /// A boolean.
    Boolean(bool),
}

impl Value {
    /// The value as a number in double precision; a boolean is no number.
    pub(super) fn number(self) -> Result<f64, Fault> {
        match self {
            Self::Integer(integer) => Ok(f64::from(integer)),
            Self::Real(real) => Ok(f64::from(real)),
            Self::Boolean(_) => Err(Fault::TypeCheck),
        }
    }

    /// The value as an integer; a real or a boolean is none.
    pub(super) fn integer(self) -> Result<i32, Fault> {
        match self {
            Self::Integer(integer) => Ok(integer),
            Self::Real(_) | Self::Boolean(_) => Err(Fault::TypeCheck),
        }
    }
}

/// A PostScript error (PostScript Language Reference section 3.11), not
/// yet placed in the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    /// `stackoverflow`.
    StackOverflow,
    /// `stackunderflow`.
    StackUnderflow,
    /// `typecheck`.
    TypeCheck,
    /// `rangecheck`.
    RangeCheck,
    /// `undefinedresult`.
    UndefinedResult,
}

impl Fault {
    /// The failure of the operator at `offset`.
    fn at(self, offset: usize) -> Failure {
        match self {
            Self::StackOverflow => Failure::StackOverflow { offset },
            Self::StackUnderflow => Failure::StackUnderflow { offset },
            Self::TypeCheck => Failure::TypeCheck { offset },
            Self::RangeCheck => Failure::RangeCheck { offset },
            Self::UndefinedResult => Failure::UndefinedResult { offset },
        }
    }
}

/// The operand stack.
#[derive(Debug)]
pub(super) struct Machine {
    /// The values, the bottom first; those from `len` on are unused.
    values: [Value; STACK],
    /// How many values the stack holds.
    len: usize,
}

impl Machine {
    /// A stack holding `input`, as reals, the first at the bottom.
    fn with_inputs(input: &[f32]) -> Self {
        let mut values = [Value::Integer(0); STACK];
        for (value, input) in values.iter_mut().zip(input) {
            *value = Value::Real(*input);
        }
        Self {
            values,
            len: input.len().min(STACK),
        }
    }

    /// How many values the stack holds.
    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// The value `depth` below the top, the top at depth 0; `depth` is
    /// less than the stack's length.
    pub(super) fn below(&self, depth: usize) -> Value {
        self.len
            .checked_sub(depth.saturating_add(1))
            .and_then(|index| self.values.get(index))
            .copied()
            .unwrap_or(Value::Integer(0))
    }

    /// Pushes `value`.
    pub(super) fn push(&mut self, value: Value) -> Result<(), Fault> {
        let slot = self.values.get_mut(self.len).ok_or(Fault::StackOverflow)?;
        *slot = value;
        self.len += 1;
        Ok(())
    }

    /// Pops the top value.
    pub(super) fn pop(&mut self) -> Result<Value, Fault> {
        let top = self.below(0);
        self.len = self.len.checked_sub(1).ok_or(Fault::StackUnderflow)?;
        Ok(top)
    }

    /// Pops the two values at the top: the deeper first. Fewer than two
    /// are a `stackunderflow`, whatever their types.
    pub(super) fn pop_two(&mut self) -> Result<(Value, Value), Fault> {
        if self.len < 2 {
            return Err(Fault::StackUnderflow);
        }
        let top = self.pop()?;
        Ok((self.pop()?, top))
    }

    /// The `count` values at the top, the deepest first; `count` is at
    /// most the stack's length.
    pub(super) fn top_values(&mut self, count: usize) -> &mut [Value] {
        let start = self.len.saturating_sub(count);
        self.values.get_mut(start..self.len).unwrap_or_default()
    }

    /// Runs one instruction; the instructions to skip after it.
    fn step(&mut self, operation: Operation) -> Result<usize, Fault> {
        match operation {
            Operation::Push(value) => self.push(value).map(|()| 0),
            Operation::Operator(operator) => operator.apply(self).map(|()| 0),
            Operation::JumpUnless(skipped) => match self.pop()? {
                Value::Boolean(true) => Ok(0),
                Value::Boolean(false) => Ok(skipped),
                Value::Integer(_) | Value::Real(_) => Err(Fault::TypeCheck),
            },
            Operation::Jump(skipped) => Ok(skipped),
        }
    }

    /// The `output.len()` values at the top as the outputs, the deepest
    /// first: too few are a `stackunderflow`, a boolean a `typecheck`.
    fn outputs(&self, output: &mut [f32]) -> Result<(), Fault> {
        let start = self
            .len
            .checked_sub(output.len())
            .ok_or(Fault::StackUnderflow)?;
        let values = self.values.get(start..self.len).unwrap_or_default();
        for (output, value) in output.iter_mut().zip(values) {
            *output = match *value {
                Value::Integer(integer) => rounded(i64::from(integer)),
                Value::Real(real) => real,
                Value::Boolean(_) => return Err(Fault::TypeCheck),
            };
        }
        Ok(())
    }
}

/// Runs the program `code`, whose closing brace is at `end`, on `input`,
/// writing its outputs to `output`, and adds the instructions it ran to
/// `work`.
pub(super) fn run(
    code: &[Instruction],
    end: usize,
    input: &[f32],
    output: &mut [f32],
    work: &mut u64,
) -> Result<(), Failure> {
    let mut machine = Machine::with_inputs(input);
    let mut next = 0_usize;
    let mut steps = 0_u64;
    let ran = loop {
        let Some(instruction) = code.get(next) else {
            break Ok(());
        };
        if steps == FUEL {
            break Err(Failure::Fuel);
        }
        steps += 1;
        next += 1;
        match machine.step(instruction.operation) {
            Ok(skipped) => next = next.saturating_add(skipped),
            Err(fault) => break Err(fault.at(instruction.offset)),
        }
    };
    *work = work.saturating_add(steps);
    ran?;
    machine.outputs(output).map_err(|fault| fault.at(end))
}

/// The integer `value` as the nearest real.
#[expect(
    clippy::cast_precision_loss,
    reason = "an integer becomes a real, single precision, rounded to the nearest as the Reference's cvr does"
)]
pub(super) fn rounded(value: i64) -> f32 {
    value as f32
}
