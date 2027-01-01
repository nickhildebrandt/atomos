// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/number.vala`, `lib/equation-lexer.vala`,
//! `lib/equation-parser.vala`, `lib/function-manager.vala`, `lib/evaluation-budget.vala`,
//! `lib/serializer.vala`, `lib/math-equation.vala`; ported to Rust, each message the desktop's
//! one message type, the port's own beside them.
//!
//! What the engine says to a person: every message untranslated, as GNOME
//! Calculator wrote it, so that its translations apply unchanged.
//!
//! The engine translates nothing. A message is the desktop's one message
//! type, [`Message`] (CONTRIBUTING §5d rule 28): the `msgid` GNOME
//! Calculator hands `gettext(3)` -- byte for byte, the curly quotes and the
//! dashes included -- with its `msgctxt` where it has one and its plural form
//! where it is a plural. A [`Text`] is a message with the arguments that fill
//! its `printf` placeholders in the order they are written. The program
//! looks the message up in its catalogue and then fills it; [`Text`]'s
//! `Display` fills the English original, which is what a test or a person
//! without a catalogue reads. [`messages`] lists every message the crate can
//! return, which the program's tests hold against the translation template.

use std::fmt;

use atomos_gettext::Message;

/// A message to show, with what fills it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text {
    /// The message, untranslated.
    pub message: Message,
    /// The count that chooses a plural message's form (`ngettext`'s `n`).
    pub count: Option<u64>,
    /// The arguments of the message's placeholders (`%s`, `%d`), in order.
    pub arguments: Vec<String>,
}

impl Text {
    /// `message` with nothing to fill.
    #[must_use]
    pub const fn of(message: Message) -> Self {
        Self {
            message,
            count: None,
            arguments: Vec::new(),
        }
    }

    /// `message` with its placeholders' arguments.
    #[must_use]
    pub fn with(message: Message, arguments: &[&str]) -> Self {
        Self {
            message,
            count: None,
            arguments: arguments
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect(),
        }
    }
}

impl fmt::Display for Text {
    /// The English original with its placeholders filled by the desktop's
    /// one filler, as a translation is filled.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_gettext::filled(
            self.message.english(self.count),
            &self.arguments,
        ))
    }
}

/// Every message the crate can return: the engine's own below, the
/// constants', the functions', the units' and the financial formulas'.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut all: Vec<Message> = ENGINE.to_vec();
    all.extend(crate::constants::messages());
    all.extend(crate::functions::builtin::messages());
    all.extend(crate::units::messages());
    all.extend(crate::financial::messages());
    all.sort();
    all.dedup();
    all
}

// The messages of lib/number.vala.

/// `arg 0`.
pub const ARGUMENT_OF_ZERO: Message = Message::new("Argument not defined for zero");
/// The best fraction of a complex number, or within a bound that is no
/// positive integer.
pub const BEST_FRACTION_ARGUMENTS: Message =
    Message::new("Best fraction needs a real number and a positive integer bound");
/// The best fraction of a float within a bound past what its precision
/// determines; the largest it determines.
pub const BEST_FRACTION_PRECISION: Message =
    Message::new("This number determines its best fraction only up to a denominator of %s");
/// A bitwise AND of what is no natural number.
pub(crate) const BITWISE_AND_NATURAL: Message =
    Message::new("Bitwise AND is only defined for non-negative integers");
/// A bitwise NAND of what is no natural number.
pub(crate) const BITWISE_NAND_NATURAL: Message =
    Message::new("Bitwise NAND is only defined for non-negative integers");
/// A bitwise NOR of what is no natural number.
pub(crate) const BITWISE_NOR_NATURAL: Message =
    Message::new("Bitwise NOR is only defined for non-negative integers");
/// A bitwise NOT of what is no natural number.
pub(crate) const BITWISE_NOT_NATURAL: Message =
    Message::new("Bitwise NOT is only defined for non-negative integers");
/// A bitwise OR of what is no natural number.
pub(crate) const BITWISE_OR_NATURAL: Message =
    Message::new("Bitwise OR is only defined for non-negative integers");
/// A bitwise XNOR of what is no natural number.
pub(crate) const BITWISE_XNOR_NATURAL: Message =
    Message::new("Bitwise XNOR is only defined for non-negative integers");
/// A bitwise XOR of what is no natural number.
pub(crate) const BITWISE_XOR_NATURAL: Message =
    Message::new("Bitwise XOR is only defined for non-negative integers");
/// The ceiling of a complex number.
pub const CEILING_REAL: Message = Message::new("Ceiling is only defined for real numbers");
/// `ncr` of what is no natural number.
pub(crate) const COMBINATION_NATURAL: Message =
    Message::new("Combination is only defined for non-negative integers");
/// `ncr` with `n < r`.
pub(crate) const COMBINATION_ORDER: Message =
    Message::new("Combination is undefined if n is less than r");
/// The continued fraction of a complex number.
pub const CONTINUED_FRACTION_REAL: Message =
    Message::new("Continued fraction is only defined for real numbers");
/// A continued fraction's term that is no integer, or a later term that is
/// not positive.
pub const CONTINUED_FRACTION_TERMS: Message =
    Message::new("A continued fraction\u{2019}s terms are integers, positive after the first");
/// A division by zero.
pub const DIVISION_BY_ZERO: Message = Message::new("Division by zero is undefined");
/// An exponent beyond the budget's bound.
pub const EXPONENT_TOO_LARGE: Message = Message::new("Exponent is too large");
/// A factorial beyond the budget's bound.
pub(crate) const FACTORIAL_TOO_LARGE: Message = Message::new("Factorial is too large");
/// The factorial of a negative integer.
pub(crate) const FACTORIAL_NEGATIVE: Message =
    Message::new("Factorial is undefined for negative integers");
/// The factorial of a complex number.
pub const FACTORIAL_COMPLEX: Message =
    Message::new("Factorial of complex numbers is not supported");
/// The floor of a complex number.
pub const FLOOR_REAL: Message = Message::new("Floor is only defined for real numbers");
/// `gcd` of what is no integer.
pub(crate) const GCD_INTEGER: Message =
    Message::new("Greatest common divisor is only defined for integers");
/// `cos\u{207b}\u{b9}` outside its domain.
pub const INVERSE_COSINE_DOMAIN: Message =
    Message::new("Inverse cosine is undefined for values outside [-1, 1]");
/// `cosh\u{207b}\u{b9}` below one.
pub(crate) const INVERSE_HYPERBOLIC_COSINE_DOMAIN: Message =
    Message::new("Inverse hyperbolic cosine is undefined for values less than one");
/// `tanh\u{207b}\u{b9}` outside its domain.
pub(crate) const INVERSE_HYPERBOLIC_TANGENT_DOMAIN: Message =
    Message::new("Inverse hyperbolic tangent is undefined for values outside [-1, 1]");
/// `sin\u{207b}\u{b9}` outside its domain.
pub const INVERSE_SINE_DOMAIN: Message =
    Message::new("Inverse sine is undefined for values outside [-1, 1]");
/// `tan\u{207b}\u{b9}` of `i` or `-i`.
pub const INVERSE_TANGENT_DOMAIN: Message =
    Message::new("Inverse tangent is undefined for values i and -i");
/// `lcm` of what is no integer.
pub(crate) const LCM_INTEGER: Message =
    Message::new("Least common multiple is only defined for integers");
/// The logarithm of zero.
pub const LOGARITHM_OF_ZERO: Message = Message::new("Logarithm of zero is undefined");
/// A logarithm to the base 0 or 1.
pub const LOGARITHM_BASE: Message = Message::new("Logarithm with base 0 or 1 is undefined");
/// `max` of a complex number.
pub(crate) const MAXIMUM_REAL: Message =
    Message::new("Maximum value is only defined for real numbers");
/// `median` of a complex number.
pub(crate) const MEDIAN_REAL: Message = Message::new("Median is only defined for real numbers");
/// `min` of a complex number.
pub(crate) const MINIMUM_REAL: Message =
    Message::new("Minimum value is only defined for real numbers");
/// A modular exponent beyond the budget's bound.
pub const MODULAR_EXPONENT_TOO_LARGE: Message = Message::new("Modular exponent is too large");
/// `mod` of a complex number.
pub const MODULUS_REAL: Message = Message::new("Modulus division is only defined for real numbers");
/// A result beyond the exponent range of the numbers.
pub const OVERFLOW: Message = Message::new("Overflow error");
/// A value that does not fit the word size.
pub const WORD_OVERFLOW: Message = Message::new("Overflow. Try a bigger word size");
/// `npr` of what is no natural number.
pub(crate) const PERMUTATION_NATURAL: Message =
    Message::new("Permutation is only defined for non-negative integers");
/// A permutation beyond the budget's bound.
pub const PERMUTATION_TOO_LARGE: Message = Message::new("Permutation is too large");
/// `npr` with `n < r`.
pub(crate) const PERMUTATION_ORDER: Message =
    Message::new("Permutation is undefined if n is less than r");
/// A root degree beyond the budget's bound.
pub const ROOT_TOO_LARGE: Message = Message::new("Root is too large");
/// Rounding a complex number.
pub(crate) const ROUND_REAL: Message = Message::new("Round is only defined for real numbers");
/// A shift of what is no integer.
pub const SHIFT_INTEGER: Message = Message::new("Shift is only possible on integers");
/// `bswap` of what is no integer.
pub const SWAP_ENDIANNESS_INTEGER: Message =
    Message::new("Swap endianness is only possible on integers");
/// The tangent at 90 degrees and its multiples of 180.
pub(crate) const TANGENT_UNDEFINED: Message = Message::new(
    "Tangent is undefined for angles that are multiples of \u{3c0} (180\u{b0}) from \u{3c0}\u{2215}2 (90\u{b0})",
);
/// Zero to a negative power.
pub const ZERO_NEGATIVE_POWER: Message =
    Message::new("The power of zero is undefined for a negative exponent");
/// The zeroth root.
pub const ZEROTH_ROOT: Message = Message::new("The zeroth root of a number is undefined");
/// `twos` of what is no natural number.
pub const TWOS_COMPLEMENT_NATURAL: Message =
    Message::new("Two\u{2019}s complement is only defined for non-negative integers");
/// A result too small for the exponent range of the numbers.
pub const UNDERFLOW: Message = Message::new("Underflow error");
/// Zero to the power of zero.
pub const ZERO_POWER_ZERO: Message = Message::new("Zero raised to zero is undefined");

// The messages of lib/equation-lexer.vala.

/// The conversion keyword, which a translation may change (`1 m in cm`).
pub const KEYWORD_IN: Message = Message::new("in");
/// The conversion keyword's second form (`1 m to cm`).
pub(crate) const KEYWORD_TO: Message = Message::new("to");
/// A radix point that no digit follows.
pub(crate) const MISSING_DECIMAL_DIGITS: Message =
    Message::new("Missing digits after decimal point");
/// A superscript minus that no superscript digit follows.
pub(crate) const MISSING_MINUS_DIGITS: Message = Message::new("Missing digits after minus sign");
/// Degrees and minutes without the minute sign.
pub(crate) const MISSING_MINUTE_SYMBOL: Message = Message::new("Missing minute symbol (\u{2032})");
/// Degrees, minutes and seconds without the second sign.
pub(crate) const MISSING_SECOND_SYMBOL: Message = Message::new("Missing second symbol (\u{2033})");

// The messages of lib/equation-parser.vala and lib/function-manager.vala.

/// A function called with nothing between its brackets.
pub(crate) const FUNCTION_MISSING_ARGUMENTS: Message =
    Message::new("Function \u{201c}%s\u{201d} is missing arguments");
/// A function that takes one argument, given more.
pub(crate) const FUNCTION_ONE_ARGUMENT: Message =
    Message::new("Function \u{201c}%s\u{201d} takes 1 argument");
/// `log`, given more than two arguments.
pub(crate) const FUNCTION_ONE_OR_TWO_ARGUMENTS: Message =
    Message::new("Function \u{201c}%s\u{201d} takes 1 or 2 arguments");
/// `stdev` and `var`, given one argument.
pub(crate) const FUNCTION_TWO_ARGUMENTS_AT_LEAST: Message =
    Message::new("Function \u{201c}%s\u{201d} takes at least 2 arguments");
/// A function given another number of arguments than it takes.
pub const FUNCTION_ARGUMENT_COUNT: Message = Message::counted(
    "Function \u{201c}%s\u{201d} takes %d argument",
    "Function \u{201c}%s\u{201d} takes %d arguments",
);

// The messages of lib/evaluation-budget.vala.

/// The deadline passed, or the evaluation was cancelled.
pub(crate) const EVALUATION_TIMED_OUT: Message = Message::new("Evaluation timed out");
/// More steps than the budget allows.
pub const EVALUATION_TOO_MANY_STEPS: Message = Message::new("Evaluation requires too many steps");
/// More tokens than the budget allows, or brackets nested too deep.
pub const EXPRESSION_TOO_COMPLEX: Message = Message::new("Expression is too complex");
/// More characters than the budget allows.
pub const EXPRESSION_TOO_LONG: Message = Message::new("Expression is too long");
/// More digits than the budget allows.
pub const RESULT_TOO_LARGE: Message = Message::new("Result is too large");

// The messages of lib/serializer.vala.

/// A value beyond what the fixed format shows.
pub(crate) const FIXED_FORMAT_TOO_LONG: Message =
    Message::new("The result is too long to display in fixed format. Try other result formats");

// The status messages of lib/math-equation.vala.

/// An evaluation running for longer than a moment.
pub(crate) const CALCULATING: Message = Message::new("Calculating");
/// A function name the expression calls that is not defined.
pub(crate) const FUNCTION_NOT_DEFINED: Message =
    Message::new("Function \u{201c}%s\u{201d} is not defined");
/// An expression the grammar does not take.
pub const MALFORMED_EXPRESSION: Message = Message::new("Malformed expression");
/// Factorising what is no integer.
pub(crate) const FACTORISE_INTEGER: Message = Message::new("Need an integer to factorize");
/// Redo with nothing undone.
pub(crate) const NO_REDO_HISTORY: Message = Message::new("No redo history");
/// Storing a display that holds no number.
pub(crate) const NO_SANE_VALUE: Message = Message::new("No sane value to store");
/// Undo with nothing done.
pub(crate) const NO_UNDO_HISTORY: Message = Message::new("No undo history");
/// A message that is its argument alone.
pub(crate) const VERBATIM: Message = Message::new("%s");
/// A conversion between units of two categories.
pub(crate) const UNKNOWN_CONVERSION: Message = Message::new("Unknown conversion");
/// A unit the conversion names that is not defined.
pub(crate) const UNKNOWN_UNIT: Message = Message::new("Unknown unit \u{201c}%s\u{201d}");
/// A variable the expression names that is not defined.
pub(crate) const UNKNOWN_VARIABLE: Message = Message::new("Unknown variable \u{201c}%s\u{201d}");

// The messages this port adds, for what GNOME Calculator said badly
// or not at all (the porting specification, section 13).

/// A converter's entry that holds no number of its base (new in the port:
/// upstream wrote "Error" into the other entry).
pub const VALUE_NOT_A_NUMBER: Message = Message::new("The value to convert is not a number");
/// A converter's entry longer than an expression an evaluation reads (new
/// in the port: upstream read it whatever its length).
pub const VALUE_TOO_LONG: Message = Message::new("The value to convert is too long");

/// A number the lexer could not read, which upstream showed as the bare
/// characters (`e5`).
pub const MALFORMED_NUMBER: Message = Message::new("Malformed number \u{201c}%s\u{201d}");
/// A user function calling itself, directly or through others, deeper
/// than the bound, which upstream answered with a crash.
pub const FUNCTION_RECURSION: Message =
    Message::new("Function \u{201c}%s\u{201d} recursion is too deep");
/// A function definition that would call itself, directly or through the
/// person's other functions, which no condition of the language could end:
/// the function's name, and the chain of calls.
pub const FUNCTION_CIRCLE: Message =
    Message::new("Function \u{201c}%s\u{201d} would call itself: %s");
/// A function defined where the workspace holds the most it may: the
/// most.
pub(crate) const FUNCTIONS_TOO_MANY: Message =
    Message::new("A worksheet holds at most %s functions: delete one first");
/// An assignment to a name that is a function.
pub const ASSIGNMENT_TO_FUNCTION: Message =
    Message::new("\u{201c}%s\u{201d} is a function and cannot be assigned");
/// Modular exponentiation with a negative exponent whose base has no
/// inverse.
pub const MODULAR_INVERSE: Message = Message::new("The base has no inverse modulo the modulus");
/// An operand larger than one call into GMP may be handed: an integer
/// beyond the budget's bits, or an angle so large that the precision holds
/// none of its turn.
pub const OPERAND_TOO_LARGE: Message = Message::new("Operand is too large");

/// Every message of this module, in the order written.
const ENGINE: &[Message] = &[
    ARGUMENT_OF_ZERO,
    BEST_FRACTION_ARGUMENTS,
    BEST_FRACTION_PRECISION,
    BITWISE_AND_NATURAL,
    BITWISE_NAND_NATURAL,
    BITWISE_NOR_NATURAL,
    BITWISE_NOT_NATURAL,
    BITWISE_OR_NATURAL,
    BITWISE_XNOR_NATURAL,
    BITWISE_XOR_NATURAL,
    CEILING_REAL,
    COMBINATION_NATURAL,
    COMBINATION_ORDER,
    CONTINUED_FRACTION_REAL,
    CONTINUED_FRACTION_TERMS,
    DIVISION_BY_ZERO,
    EXPONENT_TOO_LARGE,
    FACTORIAL_TOO_LARGE,
    FACTORIAL_NEGATIVE,
    FACTORIAL_COMPLEX,
    FLOOR_REAL,
    GCD_INTEGER,
    INVERSE_COSINE_DOMAIN,
    INVERSE_HYPERBOLIC_COSINE_DOMAIN,
    INVERSE_HYPERBOLIC_TANGENT_DOMAIN,
    INVERSE_SINE_DOMAIN,
    INVERSE_TANGENT_DOMAIN,
    LCM_INTEGER,
    LOGARITHM_OF_ZERO,
    LOGARITHM_BASE,
    MAXIMUM_REAL,
    MEDIAN_REAL,
    MINIMUM_REAL,
    MODULAR_EXPONENT_TOO_LARGE,
    MODULUS_REAL,
    OVERFLOW,
    WORD_OVERFLOW,
    PERMUTATION_NATURAL,
    PERMUTATION_TOO_LARGE,
    PERMUTATION_ORDER,
    ROOT_TOO_LARGE,
    ROUND_REAL,
    SHIFT_INTEGER,
    SWAP_ENDIANNESS_INTEGER,
    TANGENT_UNDEFINED,
    ZERO_NEGATIVE_POWER,
    ZEROTH_ROOT,
    TWOS_COMPLEMENT_NATURAL,
    UNDERFLOW,
    ZERO_POWER_ZERO,
    KEYWORD_IN,
    KEYWORD_TO,
    MISSING_DECIMAL_DIGITS,
    MISSING_MINUS_DIGITS,
    MISSING_MINUTE_SYMBOL,
    MISSING_SECOND_SYMBOL,
    FUNCTION_MISSING_ARGUMENTS,
    FUNCTION_ONE_ARGUMENT,
    FUNCTION_ONE_OR_TWO_ARGUMENTS,
    FUNCTION_TWO_ARGUMENTS_AT_LEAST,
    FUNCTION_ARGUMENT_COUNT,
    EVALUATION_TIMED_OUT,
    EVALUATION_TOO_MANY_STEPS,
    EXPRESSION_TOO_COMPLEX,
    EXPRESSION_TOO_LONG,
    RESULT_TOO_LARGE,
    FIXED_FORMAT_TOO_LONG,
    CALCULATING,
    FUNCTION_NOT_DEFINED,
    MALFORMED_EXPRESSION,
    FACTORISE_INTEGER,
    NO_REDO_HISTORY,
    NO_SANE_VALUE,
    NO_UNDO_HISTORY,
    VERBATIM,
    UNKNOWN_CONVERSION,
    UNKNOWN_UNIT,
    UNKNOWN_VARIABLE,
    MALFORMED_NUMBER,
    FUNCTION_RECURSION,
    FUNCTION_CIRCLE,
    FUNCTIONS_TOO_MANY,
    ASSIGNMENT_TO_FUNCTION,
    MODULAR_INVERSE,
    OPERAND_TOO_LARGE,
    VALUE_NOT_A_NUMBER,
    VALUE_TOO_LONG,
];
