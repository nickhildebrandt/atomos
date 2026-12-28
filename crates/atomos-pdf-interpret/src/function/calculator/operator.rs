// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `function::type4` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the operators on PostScript's typed values -- an
// integer's overflow into a real, the errors of each operator as the
// Reference lists them, and a real result rounded from double precision
// -- are atomos's own.

//! The operators of a PostScript calculator function (ISO 32000-2 Table
//! 42), as the PostScript Language Reference (third edition, chapter 8)
//! defines them on integers, reals and booleans.
//!
//! - *Arithmetic.* `add`, `sub` and `mul` of two integers give an
//!   integer, or the real nearest the exact result where it overflows 32
//!   bits; `abs` and `neg` of the least integer give a real too. Any real
//!   operand makes the result a real. `div`, `exp`, `atan`, `sqrt`, `ln`,
//!   `log`, `sin`, `cos` and `cvr` give reals, `idiv`, `mod` and `cvi`
//!   integers, and `ceiling`, `floor`, `round` and `truncate` a value of
//!   their operand's type; `round` rounds a half up, to the greater
//!   integer. Angles are in degrees, and `atan`'s result is from 0 up to
//!   360. `idiv` and `mod` by zero, `atan` of 0 over 0, and a real result
//!   that is no finite number -- `div` by zero, a power with no real value
//!   or past the range -- are an `undefinedresult`; `sqrt` of a negative
//!   number, `ln` and `log` of one not positive, and `cvi` of a real past
//!   32 bits a `rangecheck`. `idiv` of the least integer by -1, whose
//!   quotient is past 32 bits, is an `undefinedresult` as well.
//! - *Relational, boolean and bitwise.* `eq` and `ne` compare any two
//!   values: numbers by their values, an integer equal to a real of its
//!   value, booleans by their truth, a number and a boolean unequal. `ge`,
//!   `gt`, `le` and `lt` compare numbers. `and`, `or`, `xor` and `not`
//!   take booleans or integers, bitwise on integers, and `bitshift` shifts
//!   an integer's 32 bits left by a positive count and right by a negative
//!   one, filling with zeros, a count past 31 giving zero.
//! - *Stack.* `pop`, `exch`, `dup`, `n copy`, `n index` and `n j roll`. A
//!   negative `n` is a `rangecheck`; an `n` deeper than the stack a
//!   `stackunderflow`, as Ghostscript has them.
//!
//! An operand of a type the operator does not take is a `typecheck`;
//! fewer operands than it takes a `stackunderflow`, whatever their types.

use super::machine::{Fault, Machine, Value, rounded};
use crate::function::real;

/// An operator of Table 42, but for `true`, `false`, `if` and `ifelse`,
/// which the reading of the program turns into pushes and jumps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operator {
    /// An arithmetic operator.
    Arithmetic(Arithmetic),
    /// A relational, boolean or bitwise operator.
    Relational(Relational),
    /// A stack operator.
    Stack(Stack),
}

/// The arithmetic operators of Table 42.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arithmetic {
    /// `abs`.
    Abs,
    /// `add`.
    Add,
    /// `atan`.
    Atan,
    /// `ceiling`.
    Ceiling,
    /// `cos`.
    Cos,
    /// `cvi`.
    Cvi,
    /// `cvr`.
    Cvr,
    /// `div`.
    Div,
    /// `exp`.
    Exp,
    /// `floor`.
    Floor,
    /// `idiv`.
    Idiv,
    /// `ln`.
    Ln,
    /// `log`.
    Log,
    /// `mod`.
    Mod,
    /// `mul`.
    Mul,
    /// `neg`.
    Neg,
    /// `round`.
    Round,
    /// `sin`.
    Sin,
    /// `sqrt`.
    Sqrt,
    /// `sub`.
    Sub,
    /// `truncate`.
    Truncate,
}

/// The relational, boolean and bitwise operators of Table 42, but for
/// `true` and `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Relational {
    /// `and`.
    And,
    /// `bitshift`.
    Bitshift,
    /// `eq`.
    Eq,
    /// `ge`.
    Ge,
    /// `gt`.
    Gt,
    /// `le`.
    Le,
    /// `lt`.
    Lt,
    /// `ne`.
    Ne,
    /// `not`.
    Not,
    /// `or`.
    Or,
    /// `xor`.
    Xor,
}

/// The stack operators of Table 42.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stack {
    /// `copy`.
    Copy,
    /// `dup`.
    Dup,
    /// `exch`.
    Exch,
    /// `index`.
    Index,
    /// `pop`.
    Pop,
    /// `roll`.
    Roll,
}

/// The operators by their names.
const NAMES: [(&[u8], Operator); 38] = [
    (b"abs", Operator::Arithmetic(Arithmetic::Abs)),
    (b"add", Operator::Arithmetic(Arithmetic::Add)),
    (b"atan", Operator::Arithmetic(Arithmetic::Atan)),
    (b"ceiling", Operator::Arithmetic(Arithmetic::Ceiling)),
    (b"cos", Operator::Arithmetic(Arithmetic::Cos)),
    (b"cvi", Operator::Arithmetic(Arithmetic::Cvi)),
    (b"cvr", Operator::Arithmetic(Arithmetic::Cvr)),
    (b"div", Operator::Arithmetic(Arithmetic::Div)),
    (b"exp", Operator::Arithmetic(Arithmetic::Exp)),
    (b"floor", Operator::Arithmetic(Arithmetic::Floor)),
    (b"idiv", Operator::Arithmetic(Arithmetic::Idiv)),
    (b"ln", Operator::Arithmetic(Arithmetic::Ln)),
    (b"log", Operator::Arithmetic(Arithmetic::Log)),
    (b"mod", Operator::Arithmetic(Arithmetic::Mod)),
    (b"mul", Operator::Arithmetic(Arithmetic::Mul)),
    (b"neg", Operator::Arithmetic(Arithmetic::Neg)),
    (b"round", Operator::Arithmetic(Arithmetic::Round)),
    (b"sin", Operator::Arithmetic(Arithmetic::Sin)),
    (b"sqrt", Operator::Arithmetic(Arithmetic::Sqrt)),
    (b"sub", Operator::Arithmetic(Arithmetic::Sub)),
    (b"truncate", Operator::Arithmetic(Arithmetic::Truncate)),
    (b"and", Operator::Relational(Relational::And)),
    (b"bitshift", Operator::Relational(Relational::Bitshift)),
    (b"eq", Operator::Relational(Relational::Eq)),
    (b"ge", Operator::Relational(Relational::Ge)),
    (b"gt", Operator::Relational(Relational::Gt)),
    (b"le", Operator::Relational(Relational::Le)),
    (b"lt", Operator::Relational(Relational::Lt)),
    (b"ne", Operator::Relational(Relational::Ne)),
    (b"not", Operator::Relational(Relational::Not)),
    (b"or", Operator::Relational(Relational::Or)),
    (b"xor", Operator::Relational(Relational::Xor)),
    (b"copy", Operator::Stack(Stack::Copy)),
    (b"dup", Operator::Stack(Stack::Dup)),
    (b"exch", Operator::Stack(Stack::Exch)),
    (b"index", Operator::Stack(Stack::Index)),
    (b"pop", Operator::Stack(Stack::Pop)),
    (b"roll", Operator::Stack(Stack::Roll)),
];

/// 2^31, the absolute value of the least integer: a real.
const TWO_TO_THE_31: f32 = 2_147_483_648.0;

impl Operator {
    /// The operator named `name`, if Table 42 has one.
    pub(super) fn named(name: &[u8]) -> Option<Self> {
        NAMES
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, operator)| *operator)
    }

    /// Runs the operator on `machine`'s stack.
    pub(super) fn apply(self, machine: &mut Machine) -> Result<(), Fault> {
        match self {
            Self::Arithmetic(operator) => operator.apply(machine),
            Self::Relational(operator) => operator.apply(machine),
            Self::Stack(operator) => operator.apply(machine),
        }
    }
}

impl Arithmetic {
    /// Runs the operator on `machine`'s stack.
    fn apply(self, machine: &mut Machine) -> Result<(), Fault> {
        match self {
            Self::Abs => unary(machine, |value| match value {
                Value::Integer(integer) => Ok(integer
                    .checked_abs()
                    .map_or(Value::Real(TWO_TO_THE_31), Value::Integer)),
                other => Ok(Value::Real(finite(other.number()?.abs())?)),
            }),
            Self::Neg => unary(machine, |value| match value {
                Value::Integer(integer) => Ok(integer
                    .checked_neg()
                    .map_or(Value::Real(TWO_TO_THE_31), Value::Integer)),
                other => Ok(Value::Real(finite(-other.number()?)?)),
            }),
            Self::Ceiling => whole(machine, f64::ceil),
            Self::Floor => whole(machine, f64::floor),
            Self::Round => whole(machine, |value| (value + 0.5).floor()),
            Self::Truncate => whole(machine, f64::trunc),
            Self::Cvi => unary(machine, |value| match value {
                Value::Integer(_) => Ok(value),
                other => truncated(other.number()?.trunc()).map(Value::Integer),
            }),
            Self::Cvr => unary(machine, |value| Ok(Value::Real(finite(value.number()?)?))),
            Self::Sqrt => transcendental(machine, |value| {
                if value < 0.0 {
                    Err(Fault::RangeCheck)
                } else {
                    Ok(value.sqrt())
                }
            }),
            Self::Ln => transcendental(machine, |value| positive(value).map(f64::ln)),
            Self::Log => transcendental(machine, |value| positive(value).map(f64::log10)),
            Self::Sin => transcendental(machine, |degrees| Ok(degrees.to_radians().sin())),
            Self::Cos => transcendental(machine, |degrees| Ok(degrees.to_radians().cos())),
            Self::Add => exact_or_real(machine, |a, b| a + b, |a, b| a + b),
            Self::Sub => exact_or_real(machine, |a, b| a - b, |a, b| a - b),
            Self::Mul => exact_or_real(machine, |a, b| a * b, |a, b| a * b),
            Self::Div => binary(machine, |a, b| {
                Ok(Value::Real(finite(a.number()? / b.number()?)?))
            }),
            Self::Exp => binary(machine, |base, exponent| {
                Ok(Value::Real(finite(
                    base.number()?.powf(exponent.number()?),
                )?))
            }),
            Self::Atan => binary(machine, |numerator, denominator| {
                angle(numerator.number()?, denominator.number()?).map(Value::Real)
            }),
            Self::Idiv => binary(machine, |a, b| {
                let (a, b) = (a.integer()?, b.integer()?);
                a.checked_div(b)
                    .map(Value::Integer)
                    .ok_or(Fault::UndefinedResult)
            }),
            Self::Mod => binary(machine, |a, b| {
                let (a, b) = (a.integer()?, b.integer()?);
                if b == 0 {
                    Err(Fault::UndefinedResult)
                } else {
                    Ok(Value::Integer(a.wrapping_rem(b)))
                }
            }),
        }
    }
}

impl Relational {
    /// Runs the operator on `machine`'s stack.
    fn apply(self, machine: &mut Machine) -> Result<(), Fault> {
        match self {
            Self::Eq => binary(machine, |a, b| Ok(Value::Boolean(equal(a, b)))),
            Self::Ne => binary(machine, |a, b| Ok(Value::Boolean(!equal(a, b)))),
            Self::Ge => binary(machine, |a, b| {
                Ok(Value::Boolean(a.number()? >= b.number()?))
            }),
            Self::Gt => binary(machine, |a, b| {
                Ok(Value::Boolean(a.number()? > b.number()?))
            }),
            Self::Le => binary(machine, |a, b| {
                Ok(Value::Boolean(a.number()? <= b.number()?))
            }),
            Self::Lt => binary(machine, |a, b| {
                Ok(Value::Boolean(a.number()? < b.number()?))
            }),
            Self::And => logical(machine, |a, b| a & b, |a, b| a & b),
            Self::Or => logical(machine, |a, b| a | b, |a, b| a | b),
            Self::Xor => logical(machine, |a, b| a ^ b, |a, b| a ^ b),
            Self::Not => unary(machine, |value| match value {
                Value::Integer(integer) => Ok(Value::Integer(!integer)),
                Value::Boolean(truth) => Ok(Value::Boolean(!truth)),
                Value::Real(_) => Err(Fault::TypeCheck),
            }),
            Self::Bitshift => binary(machine, |value, count| {
                Ok(Value::Integer(shifted(value.integer()?, count.integer()?)))
            }),
        }
    }
}

impl Stack {
    /// Runs the operator on `machine`'s stack.
    fn apply(self, machine: &mut Machine) -> Result<(), Fault> {
        match self {
            Self::Pop => machine.pop().map(|_| ()),
            Self::Exch => {
                let (a, b) = machine.pop_two()?;
                machine.push(b)?;
                machine.push(a)
            }
            Self::Dup => {
                if machine.len() == 0 {
                    return Err(Fault::StackUnderflow);
                }
                machine.push(machine.below(0))
            }
            Self::Copy => {
                let count = depth(machine.pop()?.integer()?, machine.len().saturating_add(1))?;
                for _ in 0..count {
                    machine.push(machine.below(count - 1))?;
                }
                Ok(())
            }
            Self::Index => {
                let depth = depth(machine.pop()?.integer()?, machine.len())?;
                machine.push(machine.below(depth))
            }
            Self::Roll => {
                let (count, shift) = machine.pop_two()?;
                let (count, shift) = (count.integer()?, shift.integer()?);
                let count = depth(count, machine.len().saturating_add(1))?;
                let window = machine.top_values(count);
                if let Some(shift) = i64::from(shift)
                    .checked_rem_euclid(i64::try_from(count).unwrap_or(i64::MAX))
                    .and_then(|shift| usize::try_from(shift).ok())
                {
                    window.rotate_right(shift);
                }
                Ok(())
            }
        }
    }
}

/// Pops one operand and pushes `operate`'s result of it.
fn unary(
    machine: &mut Machine,
    operate: impl FnOnce(Value) -> Result<Value, Fault>,
) -> Result<(), Fault> {
    let value = machine.pop()?;
    machine.push(operate(value)?)
}

/// Pops two operands, the deeper first, and pushes `operate`'s result of
/// them.
fn binary(
    machine: &mut Machine,
    operate: impl FnOnce(Value, Value) -> Result<Value, Fault>,
) -> Result<(), Fault> {
    let (a, b) = machine.pop_two()?;
    machine.push(operate(a, b)?)
}

/// `ceiling`, `floor`, `round` or `truncate`: an integer as it is, a real
/// rounded by `round` to a whole real.
fn whole(machine: &mut Machine, round: fn(f64) -> f64) -> Result<(), Fault> {
    unary(machine, |value| match value {
        Value::Integer(_) => Ok(value),
        other => Ok(Value::Real(finite(round(other.number()?))?)),
    })
}

/// An operator of one number whose result is a real: `operate` of the
/// number in double precision, rounded.
fn transcendental(
    machine: &mut Machine,
    operate: impl FnOnce(f64) -> Result<f64, Fault>,
) -> Result<(), Fault> {
    unary(machine, |value| {
        Ok(Value::Real(finite(operate(value.number()?)?)?))
    })
}

/// `add`, `sub` or `mul`: of two integers `exact`, an integer or the real
/// nearest where it overflows; of any real `inexact` in double precision,
/// rounded.
fn exact_or_real(
    machine: &mut Machine,
    exact: fn(i64, i64) -> i64,
    inexact: fn(f64, f64) -> f64,
) -> Result<(), Fault> {
    binary(machine, |a, b| match (a, b) {
        (Value::Integer(a), Value::Integer(b)) => {
            let result = exact(i64::from(a), i64::from(b));
            Ok(i32::try_from(result).map_or_else(|_| Value::Real(rounded(result)), Value::Integer))
        }
        (a, b) => Ok(Value::Real(finite(inexact(a.number()?, b.number()?))?)),
    })
}

/// `and`, `or` or `xor`: of two booleans `truth`, of two integers
/// `bitwise`.
fn logical(
    machine: &mut Machine,
    truth: fn(bool, bool) -> bool,
    bitwise: fn(i32, i32) -> i32,
) -> Result<(), Fault> {
    binary(machine, |a, b| match (a, b) {
        (Value::Boolean(a), Value::Boolean(b)) => Ok(Value::Boolean(truth(a, b))),
        (Value::Integer(a), Value::Integer(b)) => Ok(Value::Integer(bitwise(a, b))),
        _ => Err(Fault::TypeCheck),
    })
}

/// Whether `a` and `b` are equal as `eq` compares them.
#[expect(
    clippy::float_cmp,
    reason = "eq compares two numbers by their values, exactly, as the Reference defines it"
)]
fn equal(a: Value, b: Value) -> bool {
    match (a, b) {
        (Value::Boolean(a), Value::Boolean(b)) => a == b,
        (Value::Boolean(_), _) | (_, Value::Boolean(_)) => false,
        (a, b) => a.number().is_ok_and(|a| b.number().is_ok_and(|b| a == b)),
    }
}

/// `value` rounded to a real, an `undefinedresult` where it is no finite
/// one.
fn finite(value: f64) -> Result<f32, Fault> {
    let rounded = real(value);
    if rounded.is_finite() {
        Ok(rounded)
    } else {
        Err(Fault::UndefinedResult)
    }
}

/// `value` where it is positive, for `ln` and `log`.
fn positive(value: f64) -> Result<f64, Fault> {
    if value > 0.0 {
        Ok(value)
    } else {
        Err(Fault::RangeCheck)
    }
}

/// The whole number `value` as an integer, `cvi`'s: a `rangecheck` past
/// 32 bits.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the whole number is checked to be within the integers' range first"
)]
fn truncated(value: f64) -> Result<i32, Fault> {
    if (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&value) {
        Ok(value as i32)
    } else {
        Err(Fault::RangeCheck)
    }
}

/// `atan`'s angle of `numerator` over `denominator`, in degrees from 0 up
/// to 360.
fn angle(numerator: f64, denominator: f64) -> Result<f32, Fault> {
    if numerator == 0.0 && denominator == 0.0 {
        return Err(Fault::UndefinedResult);
    }
    let mut degrees = numerator.atan2(denominator).to_degrees();
    if degrees < 0.0 {
        degrees += 360.0;
    }
    // A small negative angle is 360 when rounded: the angle is below it.
    let rounded = finite(degrees)?;
    Ok(if rounded >= 360.0 { 0.0 } else { rounded })
}

/// `bitshift`'s `value` shifted by `count` bits, left where it is
/// positive and right where it is negative, zeros filled in.
fn shifted(value: i32, count: i32) -> i32 {
    let bits = value.cast_unsigned();
    let result = if count >= 0 {
        bits.checked_shl(count.cast_unsigned()).unwrap_or(0)
    } else {
        bits.checked_shr(count.unsigned_abs()).unwrap_or(0)
    };
    result.cast_signed()
}

/// The count operand of `copy`, `index` or `roll` as a count: a
/// `rangecheck` where it is negative, a `stackunderflow` where it is
/// `limit` or more.
fn depth(count: i32, limit: usize) -> Result<usize, Fault> {
    let count = usize::try_from(count).map_err(|_| Fault::RangeCheck)?;
    if count < limit {
        Ok(count)
    } else {
        Err(Fault::StackUnderflow)
    }
}
