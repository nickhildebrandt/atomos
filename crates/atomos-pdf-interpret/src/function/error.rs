// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Why a function cannot be read ([`Error`]), and why an evaluation has no
//! result ([`Failure`]).
//!
//! A function is refused when it is read, by the rule of ISO 32000-2
//! section 7.10 it breaks, with the dictionary key or the byte offset in
//! its PostScript program that breaks it, or by the bound of this reader it
//! passes. An evaluation of a function that was read fails only where the
//! caller's input or output has the wrong length, where its value has no
//! finite result, where a Type 4 program meets one of the PostScript errors
//! of the PostScript Language Reference (third edition, section 3.11) --
//! each with the byte offset of the operator it met it at -- or runs past
//! its fuel, or where the budget stops it.

use atomos_budget::{Exhausted, Stop};
use atomos_pdf_syntax::postscript;

atomos_error::error! {
    /// Why a function cannot be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The object is neither a dictionary nor a stream.
        #[error(
            "the object is no function: ISO 32000-2 section 7.10.1 makes a function a dictionary or a stream"
        )]
        NoFunction,
        /// `/FunctionType` is missing, or not the integer 0, 2, 3 or 4.
        #[error(
            "the function's /FunctionType is missing or not 0, 2, 3 or 4 (ISO 32000-2 section 7.10.1)"
        )]
        FunctionType,
        /// A sampled (Type 0) or PostScript calculator (Type 4) function given
        /// as a dictionary: its samples or its program are a stream's data.
        #[error("a function of type {function_type} is a stream (ISO 32000-2 section 7.10.1)")]
        NoStream {
            /// The function's type, 0 or 4.
            function_type: u8,
        },
        /// An entry that is missing where it is required, or whose value
        /// breaks the rule of its clause.
        #[error("the function's /{key} breaks ISO 32000-2 section {section}: {rule}")]
        Entry {
            /// The entry's key, without its solidus.
            key: &'static str,
            /// The clause of ISO 32000-2 that sets the rule.
            section: &'static str,
            /// The rule, in words.
            rule: &'static str,
        },
        /// More inputs than this reader takes ([`INPUTS`](super::INPUTS), or
        /// [`SAMPLED_INPUTS`](super::SAMPLED_INPUTS) for a sampled function).
        #[error("the function has {count} inputs, more than the {most} this reader takes")]
        Inputs {
            /// The inputs the function's `/Domain` gives it.
            count: usize,
            /// The most this reader takes.
            most: usize,
        },
        /// More outputs than this reader takes ([`OUTPUTS`](super::OUTPUTS)).
        #[error("the function has {count} outputs, more than the {most} this reader takes")]
        Outputs {
            /// The outputs the function's entries give it.
            count: usize,
            /// The most this reader takes.
            most: usize,
        },
        /// A sampled function whose stream decodes to fewer bits than its
        /// table of samples needs (section 7.10.2).
        #[error(
            "the sampled function's table needs {needed} bits, and its stream decodes to {available} (ISO 32000-2 section 7.10.2)"
        )]
        Samples {
            /// The bits the table needs: its samples, its outputs and its
            /// bits per sample multiplied, `u64::MAX` past that range.
            needed: u64,
            /// The bits the stream decodes to.
            available: u64,
        },
        /// A function's stream whose filters did not decode it whole: its
        /// data is damaged, an image filter is left, or the budget stopped
        /// the decode (section 7.4).
        #[error("the function's stream does not decode whole (ISO 32000-2 section 7.4)")]
        Undecoded,
        /// Stitching functions nested deeper than
        /// [`NESTING`](super::NESTING) levels.
        #[error("the stitching functions nest deeper than {most} levels")]
        Nesting {
            /// The deepest they may nest.
            most: usize,
        },
        /// A stitching function's subfunction that cannot be read.
        #[error(
            "subfunction {index} of the stitching function cannot be read (ISO 32000-2 section 7.10.4)"
        )]
        Subfunction {
            /// The subfunction's place in `/Functions`, from zero.
            index: usize,
            /// Why it cannot be read.
            #[source]
            cause: Box<Error>,
        },
        /// A PostScript calculator function's program that the lexer refuses.
        #[error(
            "the PostScript calculator function's program is not well formed (ISO 32000-2 section 7.10.5)"
        )]
        Program(#[source] postscript::Error),
        /// A program that is not one procedure: nothing, or something other
        /// than a procedure first, or something after it.
        #[error("the program is not one procedure, at byte {offset} (ISO 32000-2 section 7.10.5.1)")]
        Procedure {
            /// The offset of the first token that breaks the form, or the
            /// program's length where there is none.
            offset: usize,
        },
        /// An executable name that is no operator of ISO 32000-2 Table 42.
        #[error("the program's operator at byte {offset} is not one of ISO 32000-2 Table 42")]
        Operator {
            /// The offset of the name.
            offset: usize,
        },
        /// A token that is neither a number, an operator nor a procedure: a
        /// string, a literal name, an array's or a dictionary's mark.
        #[error(
            "the program's token at byte {offset} is neither a number, an operator nor a procedure (ISO 32000-2 section 7.10.5.1)"
        )]
        Token {
            /// The offset of the token.
            offset: usize,
        },
        /// A real beyond the range of single precision (a `limitcheck`,
        /// PostScript Language Reference Appendix B).
        #[error(
            "the program's number at byte {offset} is beyond the range of a real (PostScript Language Reference Appendix B)"
        )]
        Number {
            /// The offset of the number.
            offset: usize,
        },
        /// A procedure that is not an operand of the `if` or `ifelse` right
        /// after it, or an `if` or `ifelse` without the procedures it takes.
        #[error(
            "the program's procedure or conditional at byte {offset} is not an if or ifelse with its procedures right before it (ISO 32000-2 section 7.10.5.1)"
        )]
        Conditional {
            /// The offset of the procedure's opening brace, or of the `if` or
            /// `ifelse`.
            offset: usize,
        },
        /// The budget stopped the reading: its bytes or its work are spent, or
        /// the request it was for is stale.
        #[error("the function's reading was stopped")]
        Stopped(#[from] Stop),
    }
}

impl From<Exhausted> for Error {
    fn from(exhausted: Exhausted) -> Self {
        Self::Stopped(Stop::Exhausted(exhausted))
    }
}

atomos_error::error! {
    /// Why an evaluation has no result.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Failure {
        /// The input is not as long as the function has inputs.
        #[error("the function takes {expected} inputs, and {given} were given")]
        Inputs {
            /// The function's inputs.
            expected: usize,
            /// The input's length.
            given: usize,
        },
        /// The output is not as long as the function has outputs.
        #[error("the function gives {expected} outputs, and room for {given} was given")]
        Outputs {
            /// The function's outputs.
            expected: usize,
            /// The output's length.
            given: usize,
        },
        /// An exponential interpolation function's power with no finite real
        /// value: a negative input to a power that is no integer, or zero to a
        /// negative power (ISO 32000-2 section 7.10.3), or a result past the
        /// range of a real.
        #[error(
            "the exponential interpolation function has no finite value at its input (ISO 32000-2 section 7.10.3)"
        )]
        Exponential,
        /// A push onto the full operand stack (`stackoverflow`).
        #[error("the program's operator at byte {offset} overflows the operand stack (stackoverflow)")]
        StackOverflow {
            /// The offset of the operator, or of the number pushed.
            offset: usize,
        },
        /// Fewer operands on the stack than the operator takes, or fewer
        /// outputs left than the function gives (`stackunderflow`).
        #[error("the program's operator at byte {offset} finds too few operands (stackunderflow)")]
        StackUnderflow {
            /// The offset of the operator, or of the program's closing brace
            /// for its outputs.
            offset: usize,
        },
        /// An operand, or an output, of a type the operator does not take
        /// (`typecheck`).
        #[error(
            "the program's operator at byte {offset} finds an operand of the wrong type (typecheck)"
        )]
        TypeCheck {
            /// The offset of the operator, or of the program's closing brace
            /// for its outputs.
            offset: usize,
        },
        /// An operand outside the range the operator takes (`rangecheck`).
        #[error(
            "the program's operator at byte {offset} finds an operand out of its range (rangecheck)"
        )]
        RangeCheck {
            /// The offset of the operator.
            offset: usize,
        },
        /// A result with no value the operator can give: a division by zero,
        /// a real past single precision's range (`undefinedresult`).
        #[error("the program's operator at byte {offset} has no defined result (undefinedresult)")]
        UndefinedResult {
            /// The offset of the operator.
            offset: usize,
        },
        /// A program that would run more instructions than its
        /// [`FUEL`](super::FUEL).
        #[error("the program runs more instructions than an evaluation's fuel")]
        Fuel,
        /// The budget refused the evaluation's work, or the request it was
        /// for is stale.
        #[error("the evaluation was stopped")]
        Stopped(#[from] Stop),
    }
}
