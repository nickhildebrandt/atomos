// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `compiler::instructions` by Armin Ronacher, under the
// Apache License 2.0 (ATTRIBUTION.md); changed for atomos: no instructions for
// blocks, macros or other templates.

//! The instructions a compiled template is: what the code generator emits and
//! the machine in `vm` runs, one at a time, over a stack of values.
//!
//! Each instruction keeps where in the source it came from, by line and by
//! span, so that an error at render time points at the text that made it.

use crate::compiler::tokens::Span;
use crate::value::Value;

/// This loop has the loop var.
pub(crate) const LOOP_FLAG_WITH_LOOP_VAR: u8 = 1;

/// This loop is recursive.
pub(crate) const LOOP_FLAG_RECURSIVE: u8 = 2;

/// This loop keeps the items around the one it is at, for `loop.previtem`
/// and `loop.nextitem`.
pub(crate) const LOOP_FLAG_ADJACENT: u8 = 4;

/// Rust type to represent locals.
pub(crate) type LocalId = u8;

/// The maximum number of filters/tests that can be cached.
pub(crate) const MAX_LOCALS: usize = 50;

/// A comparison operation.
#[derive(Clone, Copy)]
pub(crate) enum CompareOp {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
    In,
    NotIn,
}

/// Represents an instruction for the VM.
#[derive(Clone)]
pub(crate) enum Instruction<'source> {
    /// Emits raw source
    EmitRaw(&'source str),

    /// Stores a variable (only possible in for loops)
    StoreLocal(&'source str),

    /// Load a variable,
    Lookup(&'source str),

    /// Looks up an attribute.
    GetAttr(&'source str),

    /// Sets an attribute.
    SetAttr(&'source str),

    /// Looks up an item.
    GetItem,

    /// Performs a slice operation.
    Slice,

    /// Loads a constant value.
    LoadConst(Value),

    /// Builds a map of the last n pairs on the stack.
    BuildMap(usize),

    /// Builds a kwargs map of the last n pairs on the stack.
    BuildKwargs(usize),

    /// Merges N kwargs maps on the list into one.
    MergeKwargs(usize),

    /// Builds a list of the last n pairs on the stack.
    BuildList(Option<usize>),

    /// Unpacks a list into N stack items.
    UnpackList(usize),

    /// Unpacks N lists onto the stack and pushes the number of items there were unpacked.
    UnpackLists(usize),

    /// Add the top two values
    Add,

    /// Subtract the top two values
    Sub,

    /// Multiply the top two values
    Mul,

    /// Divide the top two values
    Div,

    /// `//`: divides the top two values, rounding toward negative infinity
    /// as Python does -- with `%` the remainder that goes with it.
    IntDiv,

    /// Calculate the remainder the top two values
    Rem,

    /// x to the power of y.
    Pow,

    /// Negates the value.
    Neg,

    /// `+`: a number as it is, a truth as the integer it is.
    Pos,

    /// `=` operator
    Eq,

    /// `!=` operator
    Ne,

    /// `>` operator
    Gt,

    /// `>=` operator
    Gte,

    /// `<` operator
    Lt,

    /// `<=` operator
    Lte,

    /// Unary not
    Not,

    /// String concatenation operator
    StringConcat,

    /// Performs a containment check
    In,

    /// Performs a comparison and preserves the right operand for chained comparisons.
    CompareAndPreserve(CompareOp),

    /// Apply a filter.
    ApplyFilter(&'source str, Option<u16>, LocalId),

    /// Perform a filter.
    PerformTest(&'source str, Option<u16>, LocalId),

    /// Emit the stack top as output
    Emit,

    /// Starts a loop
    ///
    /// The argument are loop flags.
    PushLoop(u8),

    /// Starts a scope of names: a `with` block's, or the body of a `set`,
    /// `filter` or `autoescape` block or of a loop's `else`, which
    /// `PopFrame` ends.
    PushScope,

    /// Does a single loop iteration
    ///
    /// The argument is the jump target for when the loop
    /// ends and must point to a `PopFrame` instruction.
    Iterate(u32),

    /// Push a bool that indicates that the loop iterated.
    PushDidNotIterate,

    /// Pops the topmost frame
    PopFrame,

    /// Pops the topmost frame and runs loop logic
    PopLoopFrame,

    /// Jump to a specific instruction
    Jump(u32),

    /// Jump if the stack top evaluates to false
    JumpIfFalse(u32),

    /// Jump if the stack top evaluates to false or pops the value
    JumpIfFalseOrPop(u32),

    /// Jump if the stack top evaluates to true or pops the value
    JumpIfTrueOrPop(u32),

    /// Sets the auto escape flag to the current value.
    PushAutoEscape,

    /// Resets the auto escape flag to the previous value.
    PopAutoEscape,

    /// Begins capturing of output (false) or discard (true).
    BeginCapture,

    /// Ends capturing of output.
    EndCapture,

    /// Calls a global function
    CallFunction(&'source str, Option<u16>),

    /// Calls a method
    CallMethod(&'source str, Option<u16>),

    /// Calls an object
    CallObject(Option<u16>),

    /// Duplicates the top item
    DupTop,

    /// Discards the top item
    DiscardTop,

    /// A fast loop recurse instruction without intermediate capturing.
    FastRecurse,

    /// Swaps the top two items in the stack.
    Swap,
}

#[derive(Clone, Copy)]
struct LineInfo {
    first_instruction: u32,
    line: u32,
}

#[derive(Clone, Copy)]
struct SpanInfo {
    first_instruction: u32,
    span: Span,
}

/// Wrapper around instructions to help with location management.
pub(crate) struct Instructions<'source> {
    code: Vec<Instruction<'source>>,
    line_infos: Vec<LineInfo>,
    span_infos: Vec<SpanInfo>,
    name: &'source str,
}

impl<'source> Instructions<'source> {
    /// Creates a new instructions object.
    pub(crate) fn new(name: &'source str) -> Instructions<'source> {
        Instructions {
            code: Vec::with_capacity(256),
            line_infos: Vec::with_capacity(128),
            span_infos: Vec::with_capacity(128),
            name,
        }
    }

    /// Returns the name of the template.
    pub(crate) fn name(&self) -> &'source str {
        self.name
    }

    /// Returns an instruction by index
    #[inline]
    pub(crate) fn get(&self, index: u32) -> Option<&Instruction<'source>> {
        self.code.get(usize::try_from(index).ok()?)
    }

    /// Puts `instr` in place of the instruction at `index`: a jump the code
    /// generator added before it knew its target, at the index adding it
    /// gave, which the code, never shortened, still holds.
    pub(crate) fn replace(&mut self, index: u32, instr: Instruction<'source>) {
        self.code[index as usize] = instr;
    }

    /// The index the next instruction added gets.
    ///
    /// A template is held to [`MAX_SOURCE_LEN`](crate::template::MAX_SOURCE_LEN)
    /// bytes, which compile to far fewer instructions than a u32 counts.
    pub(crate) fn next_index(&self) -> u32 {
        u32::try_from(self.code.len()).unwrap_or(u32::MAX)
    }

    /// Adds a new instruction
    pub(crate) fn add(&mut self, instr: Instruction<'source>) -> u32 {
        let rv = self.next_index();
        self.code.push(instr);
        rv
    }

    fn add_line_record(&mut self, instr: u32, line: u32) {
        let same_loc = self
            .line_infos
            .last()
            .is_some_and(|last_loc| last_loc.line == line);
        if !same_loc {
            self.line_infos.push(LineInfo {
                first_instruction: instr,
                line,
            });
        }
    }

    /// Adds a new instruction with line number.
    pub(crate) fn add_with_line(&mut self, instr: Instruction<'source>, line: u32) -> u32 {
        let rv = self.add(instr);
        self.add_line_record(rv, line);

        // if we follow up to a valid span with no more span, clear it out
        {
            if self
                .span_infos
                .last()
                .is_some_and(|x| x.span != Span::default())
            {
                self.span_infos.push(SpanInfo {
                    first_instruction: rv,
                    span: Span::default(),
                });
            }
        }
        rv
    }

    /// Adds a new instruction with span.
    pub(crate) fn add_with_span(&mut self, instr: Instruction<'source>, span: Span) -> u32 {
        let rv = self.add(instr);
        {
            let same_loc = self
                .span_infos
                .last()
                .is_some_and(|last_loc| last_loc.span == span);
            if !same_loc {
                self.span_infos.push(SpanInfo {
                    first_instruction: rv,
                    span,
                });
            }
        }
        self.add_line_record(rv, span.start_line);
        rv
    }

    /// The line of the instruction at `index`: that of the last run of
    /// instructions on one line that begins at or before it, and 0, which an
    /// [`Error`](crate::Error) holds as no line, before the first run.
    pub(crate) fn get_line(&self, index: u32) -> usize {
        let runs = self
            .line_infos
            .partition_point(|run| run.first_instruction <= index);
        runs.checked_sub(1)
            .and_then(|last| self.line_infos.get(last))
            .map_or(0, |run| run.line as usize)
    }

    /// Looks up a span for an instruction.
    pub(crate) fn get_span(&self, index: u32) -> Option<Span> {
        {
            let loc = match self
                .span_infos
                .binary_search_by_key(&index, |x| x.first_instruction)
            {
                Ok(index) => &self.span_infos[index],
                Err(0) => return None,
                Err(index) => &self.span_infos[index - 1],
            };
            (loc.span != Span::default()).then_some(loc.span)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Instruction, Instructions};

    /// An instruction's line is that of the run of instructions on one line
    /// it falls in, and none -- 0, as an error holds it -- before the first
    /// run; a jump put in place of an instruction is there.
    ///
    /// Technique: partition (before, at and after a run's first). Oracle:
    /// specification.
    #[test]
    fn an_instruction_s_line_is_that_of_its_run() {
        let mut code = Instructions::new("lines");
        code.add(Instruction::Swap);
        code.add_with_line(Instruction::Swap, 3);
        code.add_with_line(Instruction::Swap, 3);
        code.add_with_line(Instruction::Swap, 5);
        assert_eq!(
            [0, 1, 2, 3, 4].map(|index| code.get_line(index)),
            [0, 3, 3, 5, 5]
        );
        code.replace(0, Instruction::Jump(3));
        assert!(matches!(code.get(0), Some(Instruction::Jump(3))));
    }

    #[test]
    fn an_instruction_stays_32_bytes() {
        assert_eq!(std::mem::size_of::<Instruction>(), 32);
    }
}
