// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/function-manager.vala`, `lib/math-function.vala`; ported to
//! Rust, a static table on the engine's numbers.
//!
//! The built-in functions: lib/function-manager.vala's
//! `FUNCTION_CATEGORIES` and the hidden aliases, and lib/math-function.vala's
//! `evaluate_built_in_function`.
//!
//! A built-in function has a name, a description for the functions popover
//! and the names of its arguments, which say how many it takes: a list that
//! ends in `\u{2026}` takes any number from one. The inverse trigonometric
//! functions are written with a superscript minus one (`sin\u{207b}\u{b9}`),
//! which `asin` and its kin stand for too.
//!
//! The fractions' functions are atomos's (roadmap M12.83, Q-601), named as
//! the table names its own -- a short lower-case word, as `frac`, `ncr` and
//! `modexp` are -- after the names other calculators and number theory's
//! systems give them: `cfrac`, after LaTeX's `\cfrac` and PARI/GP's
//! `contfrac`, for the continued fraction (Giac writes `dfc`, Mathematica
//! `ContinuedFraction`, `SymPy` `continued_fraction`); `fromcfrac` for its
//! inverse, after Mathematica's `FromContinuedFraction` (Giac `dfc2f`,
//! `SymPy` `continued_fraction_reduce`); and `bestfrac` for the best fraction
//! within a bound on the denominator, PARI/GP's `bestappr` and Python's
//! `Fraction.limit_denominator`. A calculation that is one call of such a
//! function shows its result in the form the function is about
//! ([`Builtin::form`]); inside a longer one its value is an ordinary
//! number.

use atomos_gettext::Message;

use crate::budget::Budget;
use crate::error::Error;
use crate::form::Form;
use crate::number::{AngleUnit, Number};

/// One built-in function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Builtin {
    /// Its name, as an expression writes it.
    pub name: &'static str,
    /// What the functions popover says it is.
    pub description: Message,
    /// The names of its arguments; a last `\u{2026}` takes any number more.
    pub arguments: &'static [&'static str],
    /// The form a calculation that is one call of the function shows its
    /// result in: the decimal, as every result first, but for a function
    /// about another form.
    pub form: Form,
}

/// The built-in functions of one kind, under the kind's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Category {
    /// The kind's name.
    pub name: Message,
    /// Its functions, in upstream's order.
    pub functions: &'static [Builtin],
}

/// One argument, `x`.
const ONE: &[&str] = &["x"];
/// Any number of arguments, at least one.
const SEVERAL: &[&str] = &["x\u{2081}", "x\u{2082}", "\u{2026}"];

/// A built-in function of a name, a description and its arguments, whose
/// result is first shown as a decimal.
const fn builtin(
    name: &'static str,
    description: &'static str,
    arguments: &'static [&'static str],
) -> Builtin {
    shown_as(name, description, arguments, Form::Decimal)
}

/// A built-in function of a name, a description, its arguments and the
/// form its call shows its result in.
const fn shown_as(
    name: &'static str,
    description: &'static str,
    arguments: &'static [&'static str],
    form: Form,
) -> Builtin {
    Builtin {
        name,
        description: Message::new(description),
        arguments,
        form,
    }
}

/// The built-in functions by kind, in upstream's order.
pub const CATEGORIES: &[Category] = &[
    Category {
        name: Message::new("Trigonometry"),
        functions: &[
            builtin("sin", "Sine", ONE),
            builtin("cos", "Cosine", ONE),
            builtin("tan", "Tangent", ONE),
            builtin("sin\u{207b}\u{b9}", "Inverse Sine", ONE),
            builtin("cos\u{207b}\u{b9}", "Inverse Cosine", ONE),
            builtin("tan\u{207b}\u{b9}", "Inverse Tangent", ONE),
            builtin("sinh", "Hyperbolic Sine", ONE),
            builtin("cosh", "Hyperbolic Cosine", ONE),
            builtin("tanh", "Hyperbolic Tangent", ONE),
            builtin("sinh\u{207b}\u{b9}", "Inverse Hyperbolic Sine", ONE),
            builtin("cosh\u{207b}\u{b9}", "Inverse Hyperbolic Cosine", ONE),
            builtin("tanh\u{207b}\u{b9}", "Inverse Hyperbolic Tangent", ONE),
        ],
    },
    Category {
        name: Message::new("Complex"),
        functions: &[
            builtin("conj", "Complex Conjugate", ONE),
            builtin("arg", "Complex Argument", ONE),
            builtin("re", "Real Component", ONE),
            builtin("im", "Imaginary Component", ONE),
        ],
    },
    Category {
        name: Message::new("Programming"),
        functions: &[
            builtin("twos", "Two\u{2019}s Complement", ONE),
            builtin("bswap", "Swap Endianness", ONE),
            builtin("mod", "Modulus Divide", &["x", "y"]),
            builtin("modexp", "Modular Exponentiation", &["x", "y", "p"]),
        ],
    },
    Category {
        name: Message::new("Rounding"),
        functions: &[
            builtin("round", "Round", ONE),
            builtin("floor", "Floor", ONE),
            builtin("ceil", "Ceiling", ONE),
            builtin("int", "Integer Component", ONE),
            builtin("frac", "Fractional Component", ONE),
        ],
    },
    Category {
        name: Message::new("Fractions"),
        functions: &[
            shown_as("cfrac", "Continued Fraction", ONE, Form::ContinuedFraction),
            shown_as(
                "fromcfrac",
                "Value of a Continued Fraction",
                &["a\u{2080}", "a\u{2081}", "\u{2026}"],
                Form::ImproperFraction,
            ),
            shown_as(
                "bestfrac",
                "Best Fraction with Denominator at Most n",
                &["x", "n"],
                Form::ImproperFraction,
            ),
        ],
    },
    Category {
        name: Message::new("Statistics"),
        functions: &[
            builtin("sum", "Sum", SEVERAL),
            builtin("sumsq", "Sum of Squares", SEVERAL),
            builtin("average", "Average", SEVERAL),
            builtin("median", "Median", SEVERAL),
            builtin("min", "Minimum Value", SEVERAL),
            builtin("max", "Maximum Value", SEVERAL),
            builtin("stdev", "Sample Standard Deviation", SEVERAL),
            builtin("stdevp", "Population Standard Deviation", SEVERAL),
            builtin("var", "Sample Variance", SEVERAL),
            builtin("varp", "Population Variance", SEVERAL),
        ],
    },
    Category {
        name: Message::new("Sundry"),
        functions: &[
            builtin("log", "Logarithm", &["x", "[y]"]),
            builtin("ln", "Natural Logarithm", ONE),
            builtin("sqrt", "Square Root", ONE),
            builtin("abs", "Absolute Value", ONE),
            builtin("sgn", "Signum", ONE),
            builtin("ncr", "Combination", &["n", "r"]),
            builtin("npr", "Permutation", &["n", "r"]),
            builtin("gcd", "Greatest Common Divisor", SEVERAL),
            builtin("lcm", "Least Common Multiple", SEVERAL),
            builtin("cmp", "Comparison (Kronecker Delta)", &["x", "y"]),
        ],
    },
];

/// The names upstream adds beside the catalogue, for the inverse functions.
pub(crate) const ALIASES: &[Builtin] = &[
    builtin("asin", "Inverse Sine", ONE),
    builtin("acos", "Inverse Cosine", ONE),
    builtin("atan", "Inverse Tangent", ONE),
    builtin("asinh", "Inverse Hyperbolic Sine", ONE),
    builtin("acosh", "Inverse Hyperbolic Cosine", ONE),
    builtin("atanh", "Inverse Hyperbolic Tangent", ONE),
];

/// Every built-in function, the aliases first.
pub fn all() -> impl Iterator<Item = &'static Builtin> {
    ALIASES
        .iter()
        .chain(CATEGORIES.iter().flat_map(|category| category.functions))
}

/// The built-in function of a name, as written.
#[must_use]
pub fn find(name: &str) -> Option<&'static Builtin> {
    all().find(|builtin| builtin.name == name)
}

/// What an evaluation of a built-in function is given beside its
/// arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Context {
    /// The unit of angles.
    pub angle: AngleUnit,
    /// The word size of the programming mode.
    pub word_size: u32,
}

/// Evaluates a built-in function, its arguments' count already checked
/// (`evaluate_built_in_function`).
///
/// # Errors
///
/// The function is undefined for its arguments; the budget is spent.
pub(crate) fn evaluate(
    builtin: &Builtin,
    arguments: &[Number],
    context: Context,
    budget: &mut Budget,
) -> Result<Number, Error> {
    let x = &arguments[0];
    let second = || &arguments[1];
    let angle = context.angle;
    let result = match builtin.name {
        "sin" => x.sine(angle)?,
        "cos" => x.cosine(angle)?,
        "tan" => x.tangent(angle)?,
        "sin\u{207b}\u{b9}" | "asin" => x.inverse_sine(angle)?,
        "cos\u{207b}\u{b9}" | "acos" => x.inverse_cosine(angle)?,
        "tan\u{207b}\u{b9}" | "atan" => x.inverse_tangent(angle)?,
        "sinh" => x.hyperbolic_sine()?,
        "cosh" => x.hyperbolic_cosine()?,
        "tanh" => x.hyperbolic_tangent()?,
        "sinh\u{207b}\u{b9}" | "asinh" => x.inverse_hyperbolic_sine(),
        "cosh\u{207b}\u{b9}" | "acosh" => x.inverse_hyperbolic_cosine()?,
        "tanh\u{207b}\u{b9}" | "atanh" => x.inverse_hyperbolic_tangent()?,
        "conj" => x.conjugate(),
        "arg" => x.argument(angle)?,
        "re" => x.real_component(),
        "im" => x.imaginary_component(),
        "twos" => x.twos_complement(context.word_size, budget)?,
        "bswap" => x.swap_endianness(context.word_size)?,
        "mod" => x.modulus(second())?,
        "modexp" => x.modular_exponentiation(second(), &arguments[2], budget)?,
        "round" => x.round()?,
        "floor" => x.floor()?,
        "ceil" => x.ceiling()?,
        "int" => x.integer_component(),
        "frac" => x.fractional_component(),
        "cfrac" => x.continued_fraction()?,
        "fromcfrac" => Number::of_continued_fraction(arguments, budget)?,
        "bestfrac" => x.best_fraction(second(), budget)?,
        "sum" => Number::sum(arguments),
        "sumsq" => Number::sum_of_squares(arguments, budget)?,
        "average" => Number::average(arguments),
        "median" => Number::median(arguments)?,
        "min" => Number::minimum(arguments)?,
        "max" => Number::maximum(arguments)?,
        "stdev" => Number::variance(arguments, true, budget)?.square_root(budget)?,
        "stdevp" => Number::variance(arguments, false, budget)?.square_root(budget)?,
        "var" => Number::variance(arguments, true, budget)?,
        "varp" => Number::variance(arguments, false, budget)?,
        "log" => match arguments.get(1) {
            Some(base) => x.logarithm(base, budget)?,
            None => x.logarithm(&Number::integer(x.precision(), 10), budget)?,
        },
        "ln" => x.natural_logarithm()?,
        "sqrt" => x.square_root(budget)?,
        "abs" => x.absolute(),
        "sgn" => x.signum(),
        "ncr" => x.combination(second(), budget)?,
        "npr" => x.permutation(second(), budget)?,
        "gcd" => Number::greatest_common_divisor(arguments, budget)?,
        "lcm" => Number::least_common_multiple(arguments, budget)?,
        _ => x.kronecker_delta(second()),
    };
    Ok(result)
}

/// Every message of the built-in functions: the kinds' names and the
/// descriptions.
#[must_use]
pub(crate) fn messages() -> Vec<Message> {
    CATEGORIES
        .iter()
        .flat_map(|category| {
            std::iter::once(category.name).chain(
                category
                    .functions
                    .iter()
                    .map(|function| function.description),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{CATEGORIES, ONE, builtin};
    use crate::form::Form;

    #[test]
    fn the_table_helper_builds_what_the_table_holds() {
        assert_eq!(builtin("sin", "Sine", ONE), CATEGORIES[0].functions[0]);
        assert_eq!(CATEGORIES[0].functions[0].form, Form::Decimal);
    }
}
