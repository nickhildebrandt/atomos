// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `function::type4` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the program read once with atomos-pdf-syntax's lexer,
// each instruction with its byte offset, the refusals by the rule a
// program breaks, and the instructions' bytes held of the budget are
// atomos's own.

//! PostScript calculator functions (Type 4, ISO 32000-2 section 7.10.5).
//!
//! A Type 4 function is a program, the data of its stream, in the subset
//! of PostScript that section 7.10.5.1 allows: one procedure, `{ ... }`,
//! of integers, reals, the operators of Table 42 -- `true` and `false`
//! among them -- and procedures, each one of the two operands of an `if`
//! or the first or second of an `ifelse` right after it. When it is
//! evaluated, the inputs are pushed onto the operand stack as reals, the
//! first at the bottom, the program runs, and the outputs are the n
//! values left on the top of the stack, the first the deepest.
//!
//! # Reading
//!
//! The program is lexed by atomos-pdf-syntax's PostScript lexer, which
//! bounds the nesting of procedures, and read once into a list of
//! instructions with the byte offset each was read from. A procedure is
//! laid out where it stands, after a jump that the `if` or `ifelse` after
//! it fills in:
//!
//! ```text
//! b {A} if          b  JumpUnless(|A|)  A
//! b {A} {B} ifelse  b  JumpUnless(|A| + 1)  A  Jump(|B|)  B
//! ```
//!
//! so every jump goes forward, and an evaluation runs each instruction at
//! most once, with no recursion. A program that is not one procedure
//! ([`Error::Procedure`]), a name that is no operator of Table 42
//! ([`Error::Operator`]), a string, a literal or immediately evaluated
//! name, or the mark of an array or a dictionary ([`Error::Token`]), a real past single precision ([`Error::Number`]),
//! and a procedure that is no operand of the `if` or `ifelse` right after
//! it ([`Error::Conditional`]) refuse the function, each with its byte
//! offset. Reading the instructions holds their bytes of the budget
//! before they are allocated, and the lexer spends its work.
//!
//! # Evaluating
//!
//! The program is interpreted by [`machine`], which holds the stack and
//! the PostScript Language Reference's types and errors; its operators are
//! in [`operator`].

mod machine;
mod operator;

use atomos_budget::{Budget, Reservation};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::Stream;
use atomos_pdf_syntax::postscript::{self, Lexer, Number, Procedure, Token};

use super::{Error, Failure, bytes_of, real};
use machine::Value;
use operator::Operator;

/// A PostScript calculator function: its program, read.
#[derive(Debug)]
pub(super) struct Calculator {
    /// The instructions.
    code: Vec<Instruction>,
    /// The offset of the program's closing brace, where its outputs are
    /// taken from the stack.
    end: usize,
}

/// An instruction, and the byte offset in the program it was read from.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Instruction {
    /// What the instruction does.
    operation: Operation,
    /// The offset of its token: the number, the operator, or the opening
    /// brace of the procedure its jump stands before.
    offset: usize,
}

/// What an instruction does.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Operation {
    /// Pushes a value: a number, `true` or `false`.
    Push(Value),
    /// Runs an operator of Table 42.
    Operator(Operator),
    /// Pops a boolean, and where it is false skips the instructions
    /// given: an `if`'s or `ifelse`'s first procedure.
    JumpUnless(usize),
    /// Skips the instructions given: an `ifelse`'s second procedure,
    /// after its first.
    Jump(usize),
}

/// Reads the PostScript calculator function of `stream`, its program
/// decoded through `context`, its instructions holding their bytes in
/// `held`.
pub(super) fn read(
    stream: &Stream<'_>,
    context: &Context,
    held: &mut Reservation,
) -> Result<Calculator, Error> {
    let decoded = stream.decode(context, None);
    if !decoded.is_complete() || decoded.pending_image().is_some() {
        return Err(Error::Undecoded);
    }
    let program = decoded.bytes();
    let mut lexer = Lexer::new(program, context.budget());
    let offset = token_start(program, lexer.offset());
    let Some(Token::Procedure(body)) = lexer.read().map_err(lexed)? else {
        return Err(Error::Procedure { offset });
    };
    let end = lexer.offset().saturating_sub(1);
    let after = token_start(program, lexer.offset());
    if lexer.read().map_err(lexed)?.is_some() {
        return Err(Error::Procedure { offset: after });
    }
    let mut reader = Reader {
        program,
        budget: context.budget(),
        code: Vec::new(),
        held,
    };
    reader.procedure(body)?;
    Ok(Calculator {
        code: reader.code,
        end,
    })
}

/// The reading of a program into instructions.
struct Reader<'p, 'h> {
    /// The program's bytes.
    program: &'p [u8],
    /// The budget the lexers spend their work of.
    budget: &'h Budget,
    /// The instructions read so far.
    code: Vec<Instruction>,
    /// The bytes of the budget the instructions hold.
    held: &'h mut Reservation,
}

impl Reader<'_, '_> {
    /// Reads the tokens of `procedure` into instructions; the procedures
    /// in it once for each level of their nesting, which the lexer bounds.
    fn procedure(&mut self, procedure: Procedure<'_>) -> Result<(), Error> {
        let mut tokens = procedure.tokens(self.budget);
        let mut pending = Pending::default();
        loop {
            let offset = token_start(self.program, tokens.offset());
            let Some(token) = tokens.read().map_err(lexed)? else {
                break;
            };
            match token {
                Token::Procedure(inner) => {
                    let at = self.code.len();
                    // The jump before the procedure, which its `if` or
                    // `ifelse` fills in.
                    self.push(Operation::Jump(0), offset)?;
                    self.procedure(inner)?;
                    pending.open(Opened { offset, at })?;
                }
                Token::Number(number) => {
                    pending.none()?;
                    self.push(Operation::Push(value(number, offset)?), offset)?;
                }
                Token::Name(name) if !name.is_literal() && !name.is_immediate() => {
                    match name.as_bytes() {
                        b"if" => {
                            let [then, _] = pending.take(1, offset)?;
                            let skipped = self.code.len() - then.at - 1;
                            self.fill(then.at, Operation::JumpUnless(skipped));
                        }
                        b"ifelse" => {
                            let [then, otherwise] = pending.take(2, offset)?;
                            let skipped = self.code.len() - otherwise.at - 1;
                            self.fill(then.at, Operation::JumpUnless(otherwise.at - then.at));
                            self.fill(otherwise.at, Operation::Jump(skipped));
                        }
                        // The marks of arrays and dictionaries, which the
                        // lexer gives as executable names.
                        b"[" | b"]" | b"<<" | b">>" => return Err(Error::Token { offset }),
                        b"true" | b"false" => {
                            pending.none()?;
                            let truth = name.as_bytes() == b"true";
                            self.push(Operation::Push(Value::Boolean(truth)), offset)?;
                        }
                        bytes => {
                            pending.none()?;
                            let operator =
                                Operator::named(bytes).ok_or(Error::Operator { offset })?;
                            self.push(Operation::Operator(operator), offset)?;
                        }
                    }
                }
                Token::Name(_) | Token::String(_) => return Err(Error::Token { offset }),
            }
        }
        pending.none()
    }

    /// Appends an instruction, holding the bytes of a larger list first
    /// where the list is full.
    fn push(&mut self, operation: Operation, offset: usize) -> Result<(), Error> {
        if self.code.len() == self.code.capacity() {
            let more = self.code.capacity().max(16);
            self.held.grow(bytes_of::<Instruction>(more))?;
            self.code.reserve_exact(more);
        }
        self.code.push(Instruction { operation, offset });
        Ok(())
    }

    /// Sets the jump at `at`, read before its procedure.
    fn fill(&mut self, at: usize, operation: Operation) {
        self.code
            .get_mut(at)
            .into_iter()
            .for_each(|instruction| instruction.operation = operation);
    }
}

/// A procedure read and not yet taken by an `if` or `ifelse`.
#[derive(Debug, Clone, Copy, Default)]
struct Opened {
    /// The offset of its opening brace.
    offset: usize,
    /// The place of the jump before it among the instructions.
    at: usize,
}

/// The procedures read since the last instruction: at most two, the
/// operands of the `if` or `ifelse` that must come next.
#[derive(Debug, Default)]
struct Pending {
    /// The procedures, in the order read.
    opened: [Opened; 2],
    /// How many there are.
    count: usize,
}

impl Pending {
    /// Adds a procedure just read; a third is no conditional's operand.
    fn open(&mut self, opened: Opened) -> Result<(), Error> {
        let [first, _] = self.opened;
        let slot = self.opened.get_mut(self.count).ok_or(Error::Conditional {
            offset: first.offset,
        })?;
        *slot = opened;
        self.count += 1;
        Ok(())
    }

    /// Whether there are none: a procedure followed by anything but
    /// another or a conditional is refused at its brace.
    fn none(&self) -> Result<(), Error> {
        let [first, _] = self.opened;
        if self.count == 0 {
            Ok(())
        } else {
            Err(Error::Conditional {
                offset: first.offset,
            })
        }
    }

    /// Takes the `wanted` procedures of the conditional at `offset`.
    fn take(&mut self, wanted: usize, offset: usize) -> Result<[Opened; 2], Error> {
        if self.count != wanted {
            return Err(Error::Conditional { offset });
        }
        self.count = 0;
        Ok(self.opened)
    }
}

/// The value of the number token at `offset`: an integer, or a real
/// rounded to single precision.
fn value(number: Number, offset: usize) -> Result<Value, Error> {
    match number {
        Number::Integer(integer) => Ok(Value::Integer(integer)),
        Number::Real(real_value) => {
            let rounded = real(real_value);
            if rounded.is_finite() {
                Ok(Value::Real(rounded))
            } else {
                Err(Error::Number { offset })
            }
        }
    }
}

/// The lexer's refusal as the function's: its budget's stop as the
/// reading's.
fn lexed(error: postscript::Error) -> Error {
    match error {
        postscript::Error::Stopped { stop, .. } => Error::Stopped(stop),
        error => Error::Program(error),
    }
}

/// The offset of the first byte from `from` on that is neither white space
/// nor in a comment (PostScript Language Reference section 3.2.1): where
/// the lexer's next token begins.
fn token_start(program: &[u8], from: usize) -> usize {
    let mut offset = from;
    let mut comment = false;
    while let Some(&byte) = program.get(offset) {
        if comment {
            comment = !matches!(byte, b'\n' | b'\r');
        } else if byte == b'%' {
            comment = true;
        } else if !matches!(byte, b'\0' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ') {
            break;
        }
        offset += 1;
    }
    offset
}

impl Calculator {
    /// Evaluates the program at `input`, its inputs clipped, into
    /// `output`, n long, adding a unit of work for each instruction run.
    pub(super) fn evaluate(
        &self,
        input: &[f32],
        output: &mut [f32],
        work: &mut u64,
    ) -> Result<(), Failure> {
        machine::run(&self.code, self.end, input, output, work)
    }
}
