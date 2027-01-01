// SPDX-License-Identifier: GPL-3.0-or-later

//! The algebra's own tree of an expression: what a person's expression is
//! lowered into before it is printed for Giac, and what Giac's answer is
//! read into before it is checked and written back in the Calculator's
//! language. One tree for both directions, so that what is printed and what
//! is read are held to one meaning, and one evaluation of it in MPFR, the
//! cross-check's.
//!
//! A symbol is an index: the `k`-th name the request declared, `vk` in
//! Giac's text, the person's own name in the Calculator's. Numbers are
//! exact rationals; a decimal Giac wrote is the rational it writes, marked
//! approximate.

use atomos_multiprecision::{Float, Rational};

use crate::budget::Budget;
use crate::error::Error;
use crate::number::{AngleUnit, Number};

/// An expression of the algebra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expression {
    /// An exact number.
    Number(Rational),
    /// A number Giac wrote as a decimal: an approximation, its digits as
    /// the rational they write.
    Approximate(Rational),
    /// The request's symbol of an index.
    Symbol(usize),
    /// A named constant.
    Constant(Constant),
    /// A sum of two terms or more.
    Sum(Vec<Expression>),
    /// `-x`.
    Negation(Box<Expression>),
    /// A product of two factors or more.
    Product(Vec<Expression>),
    /// `x / y`.
    Quotient(Box<Expression>, Box<Expression>),
    /// `x ^ y`.
    Power(Box<Expression>, Box<Expression>),
    /// `x!`.
    Factorial(Box<Expression>),
    /// A function of the allow-list applied to its arguments.
    Call(Function, Vec<Expression>),
    /// A list: the solutions of an equation.
    List(Vec<Expression>),
}

/// A named constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Constant {
    /// The circle's ratio, `pi`.
    Pi,
    /// Euler's number, `e`, which Giac writes `exp(1)`.
    Euler,
    /// The imaginary unit, `i`.
    ImaginaryUnit,
    /// Infinity without a sign: what a two-sided limit approaches.
    Infinity,
    /// Positive infinity, `+infinity`.
    PositiveInfinity,
    /// What Giac answers where a result is undefined, `undef`.
    Undefined,
}

/// The functions both sides know: those the printer may hand Giac and the
/// reader accepts in its answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Function {
    /// `exp`.
    Exponential,
    /// `ln`.
    NaturalLogarithm,
    /// `sin`.
    Sine,
    /// `cos`.
    Cosine,
    /// `tan`.
    Tangent,
    /// `asin`.
    InverseSine,
    /// `acos`.
    InverseCosine,
    /// `atan`.
    InverseTangent,
    /// `sinh`.
    HyperbolicSine,
    /// `cosh`.
    HyperbolicCosine,
    /// `tanh`.
    HyperbolicTangent,
    /// `asinh`.
    InverseHyperbolicSine,
    /// `acosh`.
    InverseHyperbolicCosine,
    /// `atanh`.
    InverseHyperbolicTangent,
    /// `sqrt`.
    SquareRoot,
    /// `surd(x, n)`: the real `n`-th root.
    RealRoot,
    /// `abs`.
    Absolute,
    /// `sign`.
    Sign,
    /// `floor`.
    Floor,
    /// `ceil`.
    Ceiling,
    /// `round`.
    Round,
    /// `frac`.
    FractionalPart,
    /// `re`.
    RealPart,
    /// `im`.
    ImaginaryPart,
    /// `conj`.
    Conjugate,
    /// `comb(n, r)`.
    Combination,
    /// `perm(n, r)`.
    Permutation,
    /// `Gamma`.
    Gamma,
    /// `erf`, the error function.
    ErrorFunction,
    /// `Si`, the sine integral.
    SineIntegral,
    /// `Ci`, the cosine integral.
    CosineIntegral,
    /// `Ei`, the exponential integral.
    ExponentialIntegral,
    /// `order_size`: the bounded factor of a series' remainder, `O(1)`.
    Order,
}

/// Every function of the allow-list.
pub const FUNCTIONS: [Function; 33] = [
    Function::Exponential,
    Function::NaturalLogarithm,
    Function::Sine,
    Function::Cosine,
    Function::Tangent,
    Function::InverseSine,
    Function::InverseCosine,
    Function::InverseTangent,
    Function::HyperbolicSine,
    Function::HyperbolicCosine,
    Function::HyperbolicTangent,
    Function::InverseHyperbolicSine,
    Function::InverseHyperbolicCosine,
    Function::InverseHyperbolicTangent,
    Function::SquareRoot,
    Function::RealRoot,
    Function::Absolute,
    Function::Sign,
    Function::Floor,
    Function::Ceiling,
    Function::Round,
    Function::FractionalPart,
    Function::RealPart,
    Function::ImaginaryPart,
    Function::Conjugate,
    Function::Combination,
    Function::Permutation,
    Function::Gamma,
    Function::ErrorFunction,
    Function::SineIntegral,
    Function::CosineIntegral,
    Function::ExponentialIntegral,
    Function::Order,
];

impl Function {
    /// The function's name in Giac's language.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Exponential => "exp",
            Self::NaturalLogarithm => "ln",
            Self::Sine => "sin",
            Self::Cosine => "cos",
            Self::Tangent => "tan",
            Self::InverseSine => "asin",
            Self::InverseCosine => "acos",
            Self::InverseTangent => "atan",
            Self::HyperbolicSine => "sinh",
            Self::HyperbolicCosine => "cosh",
            Self::HyperbolicTangent => "tanh",
            Self::InverseHyperbolicSine => "asinh",
            Self::InverseHyperbolicCosine => "acosh",
            Self::InverseHyperbolicTangent => "atanh",
            Self::SquareRoot => "sqrt",
            Self::RealRoot => "surd",
            Self::Absolute => "abs",
            Self::Sign => "sign",
            Self::Floor => "floor",
            Self::Ceiling => "ceil",
            Self::Round => "round",
            Self::FractionalPart => "frac",
            Self::RealPart => "re",
            Self::ImaginaryPart => "im",
            Self::Conjugate => "conj",
            Self::Combination => "comb",
            Self::Permutation => "perm",
            Self::Gamma => "Gamma",
            Self::ErrorFunction => "erf",
            Self::SineIntegral => "Si",
            Self::CosineIntegral => "Ci",
            Self::ExponentialIntegral => "Ei",
            Self::Order => "order_size",
        }
    }

    /// The function Giac's language names so, if it is on the allow-list.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        FUNCTIONS
            .into_iter()
            .find(|function| function.word() == word)
    }

    /// How many arguments it takes.
    #[must_use]
    pub const fn arity(self) -> usize {
        match self {
            Self::RealRoot | Self::Combination | Self::Permutation => 2,
            _ => 1,
        }
    }

    /// Its name in the Calculator's language, where the Calculator has it;
    /// the exponential is written as a power of `e` instead.
    #[must_use]
    pub const fn calculator_word(self) -> Option<&'static str> {
        match self {
            Self::NaturalLogarithm => Some("ln"),
            Self::Sine => Some("sin"),
            Self::Cosine => Some("cos"),
            Self::Tangent => Some("tan"),
            Self::InverseSine => Some("asin"),
            Self::InverseCosine => Some("acos"),
            Self::InverseTangent => Some("atan"),
            Self::HyperbolicSine => Some("sinh"),
            Self::HyperbolicCosine => Some("cosh"),
            Self::HyperbolicTangent => Some("tanh"),
            Self::InverseHyperbolicSine => Some("asinh"),
            Self::InverseHyperbolicCosine => Some("acosh"),
            Self::InverseHyperbolicTangent => Some("atanh"),
            Self::SquareRoot => Some("sqrt"),
            Self::Absolute => Some("abs"),
            Self::Sign => Some("sgn"),
            Self::Floor => Some("floor"),
            Self::Ceiling => Some("ceil"),
            Self::Round => Some("round"),
            Self::FractionalPart => Some("frac"),
            Self::RealPart => Some("re"),
            Self::ImaginaryPart => Some("im"),
            Self::Conjugate => Some("conj"),
            Self::Combination => Some("ncr"),
            Self::Permutation => Some("npr"),
            Self::Exponential
            | Self::RealRoot
            | Self::Gamma
            | Self::ErrorFunction
            | Self::SineIntegral
            | Self::CosineIntegral
            | Self::ExponentialIntegral
            | Self::Order => None,
        }
    }
}

/// The largest binary exponent, either way, of a part of a value an
/// expression's evaluation goes through: 2^4096 is about 10^1233. Beyond
/// it MPC's correctly rounded result of one operation takes as many bits
/// as the exponent is large, in one call that cannot be cancelled --
/// `(1+i*2^-n)^i` took 29 ms for n = 4096, 350 ms for 16384, 6 s for
/// 65536 and 120 s for 262144 (x86-64 release build, 2026-12-21) -- and
/// the evaluation is the cross-check's, of an answer from what a person
/// typed, with nobody to cancel it. Only an operation on complex values is
/// slow, but a real value of the size -- `1000!`, `exp(-3000)` -- feeds
/// one as soon as a power of `i` takes it, so it is refused too: a point
/// of the check that reaches one is left out, which leaves a verdict
/// unchecked and never makes it wrong.
pub const LARGEST_MAGNITUDE_BITS: u64 = 4096;

atomos_error::error! {
    /// Why an expression has no value.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unevaluable {
        /// It names what has no number: a symbol beyond the values given, an
        /// infinity, the undefined, a list, a function the Calculator does not
        /// compute.
        #[error("the expression holds {what}, which has no number")]
        NoNumber {
            /// What it holds.
            what: &'static str,
        },
        /// An operation of it failed: a division by zero, a logarithm of zero,
        /// a domain left, the budget spent.
        #[error("the expression could not be computed: {0}")]
        Failed(String),
        /// A value on the way has a part of 2^`LARGEST_MAGNITUDE_BITS` or more
        /// in size, or less than its inverse.
        #[error(
            "the expression reaches a value of 2^{LARGEST_MAGNITUDE_BITS} or more, or less than 2^-{LARGEST_MAGNITUDE_BITS}"
        )]
        Magnitude,
    }
}

/// The value, if each of its parts is less than 2^[`LARGEST_MAGNITUDE_BITS`]
/// in size and at least its inverse; a part that is zero has no exponent
/// and is within. A part is m * 2^e with m in [1/2, 1): within is e in
/// (-bits, bits].
fn within_magnitude(value: Number) -> Result<Number, Unevaluable> {
    let bits = i64::try_from(LARGEST_MAGNITUDE_BITS).unwrap_or(i64::MAX);
    let beyond = [value.real(), value.imaginary()]
        .into_iter()
        .filter_map(Float::exponent)
        .any(|exponent| exponent > bits || exponent <= -bits);
    if beyond {
        return Err(Unevaluable::Magnitude);
    }
    Ok(value)
}

impl From<Error> for Unevaluable {
    fn from(error: Error) -> Self {
        Self::Failed(error.text.to_string())
    }
}

impl Expression {
    /// A product of factors: one where there is none, the one factor of a
    /// product of one.
    #[must_use]
    pub fn product(mut factors: Vec<Self>) -> Self {
        match factors.len() {
            0 => Self::integer(1),
            1 => factors.remove(0),
            _ => Self::Product(factors),
        }
    }

    /// A sum of terms, or the one term of a sum of one.
    #[must_use]
    pub fn sum(mut terms: Vec<Self>) -> Self {
        if terms.len() == 1 {
            terms.remove(0)
        } else {
            Self::Sum(terms)
        }
    }

    /// `base ^ exponent`; a power of Euler's number as the exponential,
    /// as Giac writes it.
    #[must_use]
    pub fn power(base: Self, exponent: Self) -> Self {
        if base == Self::Constant(Constant::Euler) {
            Self::Call(Function::Exponential, vec![exponent])
        } else {
            Self::Power(Box::new(base), Box::new(exponent))
        }
    }

    /// An exact integer.
    #[must_use]
    pub fn integer(value: i64) -> Self {
        Self::Number(Rational::from(value))
    }

    /// Its value with each symbol given the value of its index, at a
    /// precision, angles in a unit, within a budget. Every value on the way
    /// stays within 2^[`LARGEST_MAGNITUDE_BITS`] and its inverse.
    ///
    /// # Errors
    ///
    /// It holds what has no number, one of its operations failed, it is
    /// deeper than the budget's `depth`, or a value on the way is beyond
    /// 2^[`LARGEST_MAGNITUDE_BITS`] or its inverse.
    pub fn value(
        &self,
        symbols: &[Number],
        precision: u32,
        angle: AngleUnit,
        budget: &mut Budget,
    ) -> Result<Number, Unevaluable> {
        self.value_at(1, symbols, precision, angle, budget)
    }

    /// [`Self::value`] at a level of the tree, which goes no deeper than
    /// the budget's `depth`, as the Calculator's own evaluation: each level
    /// takes a frame of the stack.
    fn value_at(
        &self,
        level: usize,
        symbols: &[Number],
        precision: u32,
        angle: AngleUnit,
        budget: &mut Budget,
    ) -> Result<Number, Unevaluable> {
        budget.charge(1)?;
        budget.check_depth(level)?;
        let of = |expression: &Self, budget: &mut Budget| {
            expression.value_at(level + 1, symbols, precision, angle, budget)
        };
        let value = match self {
            Self::Number(value) | Self::Approximate(value) => {
                Number::of_rational(precision, value.clone())
            }
            Self::Symbol(index) => symbols
                .get(*index)
                .cloned()
                .ok_or(Unevaluable::NoNumber { what: "a symbol" })?,
            Self::Constant(constant) => constant.value(precision)?,
            Self::Sum(terms) => {
                let mut total = Number::integer(precision, 0);
                for term in terms {
                    total = total.add(&of(term, budget)?);
                }
                total
            }
            Self::Negation(operand) => of(operand, budget)?.negate(),
            Self::Product(factors) => {
                let mut total = Number::integer(precision, 1);
                for factor in factors {
                    total = total.multiply(&of(factor, budget)?);
                }
                total
            }
            Self::Quotient(dividend, divisor) => {
                of(dividend, budget)?.divide(&of(divisor, budget)?)?
            }
            Self::Power(base, exponent) => {
                let base = of(base, budget)?;
                base.power(&of(exponent, budget)?, budget)?
            }
            Self::Factorial(operand) => of(operand, budget)?.factorial(budget)?,
            Self::Call(function, arguments) => {
                let mut values = Vec::with_capacity(arguments.len());
                for argument in arguments {
                    values.push(of(argument, budget)?);
                }
                call(*function, &values, precision, angle, budget)?
            }
            Self::List(_) => return Err(Unevaluable::NoNumber { what: "a list" }),
        };
        within_magnitude(value.checked()?)
    }
}

impl Constant {
    /// Its value at a precision.
    fn value(self, precision: u32) -> Result<Number, Unevaluable> {
        match self {
            Self::Pi => Ok(Number::pi(precision)),
            Self::Euler => Ok(Number::euler(precision)),
            Self::ImaginaryUnit => Ok(Number::imaginary_unit(precision)),
            Self::Infinity | Self::PositiveInfinity => Err(Unevaluable::NoNumber {
                what: "an infinity",
            }),
            Self::Undefined => Err(Unevaluable::NoNumber {
                what: "the undefined",
            }),
        }
    }
}

/// A function's value at its arguments.
fn call(
    function: Function,
    arguments: &[Number],
    precision: u32,
    angle: AngleUnit,
    budget: &mut Budget,
) -> Result<Number, Unevaluable> {
    let (x, second) = match arguments {
        [x] if function.arity() == 1 => (x, x),
        [x, second] if function.arity() == 2 => (x, second),
        _ => {
            return Err(Unevaluable::NoNumber {
                what: "a call with a count of arguments other than its function's",
            });
        }
    };
    Ok(match function {
        Function::Exponential => Number::euler(precision).power(x, budget)?,
        Function::NaturalLogarithm => x.natural_logarithm()?,
        Function::Sine => x.sine(angle)?,
        Function::Cosine => x.cosine(angle)?,
        Function::Tangent => x.tangent(angle)?,
        Function::InverseSine => x.inverse_sine(angle)?,
        Function::InverseCosine => x.inverse_cosine(angle)?,
        Function::InverseTangent => x.inverse_tangent(angle)?,
        Function::HyperbolicSine => x.hyperbolic_sine()?,
        Function::HyperbolicCosine => x.hyperbolic_cosine()?,
        Function::HyperbolicTangent => x.hyperbolic_tangent()?,
        Function::InverseHyperbolicSine => x.inverse_hyperbolic_sine(),
        Function::InverseHyperbolicCosine => x.inverse_hyperbolic_cosine()?,
        Function::InverseHyperbolicTangent => x.inverse_hyperbolic_tangent()?,
        Function::SquareRoot => x.square_root(budget)?,
        Function::RealRoot => {
            // `surd(x, n)` is the real n-th root, of a whole degree alone:
            // a fraction is never cut to the whole number below it.
            let degree = Some(second)
                .filter(|degree| degree.is_integer())
                .and_then(|degree| degree.to_big_integer().to_i64())
                .ok_or(Unevaluable::NoNumber {
                    what: "a root whose degree is no whole number of 64 bits",
                })?;
            x.root(degree, budget)?
        }
        Function::Absolute => x.absolute(),
        Function::Sign => x.signum(),
        Function::Floor => x.floor()?,
        Function::Ceiling => x.ceiling()?,
        Function::Round => x.round()?,
        Function::FractionalPart => x.fractional_component(),
        Function::RealPart => x.real_component(),
        Function::ImaginaryPart => x.imaginary_component(),
        Function::Conjugate => x.conjugate(),
        Function::Combination => x.combination(second, budget)?,
        Function::Permutation => x.permutation(second, budget)?,
        Function::Gamma
        | Function::ErrorFunction
        | Function::SineIntegral
        | Function::CosineIntegral
        | Function::ExponentialIntegral
        | Function::Order => {
            return Err(Unevaluable::NoNumber {
                what: "a function the Calculator does not compute",
            });
        }
    })
}
