// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/math.rs`; its names by atomos's rules,
//! its option reading split and typed, its items documented and tests added.
//!
//! The `math` builtin (`doc_src/cmds/math.rst`): its options, the
//! expression joined from its arguments or read from its standard input,
//! and the result in the scale, rounding and base asked for, or the fault
//! marked under the expression. The expression itself is
//! [`crate::tinyexpr`]'s to evaluate; a module of its own, since every
//! builtin is one.

use atomos_aosh_widestring::L;

use super::prelude::*;
use crate::builtins::Error;
use crate::error_format;
use crate::tinyexpr::{self, evaluate, whole_number};

/// The digits after the point a result has where `--scale` is not given.
const DEFAULT_SCALE: u8 = 6;

/// The largest scale, which `--scale max` names.
const MAXIMUM_SCALE: u8 = 15;

/// 2^53, the first number past which not every whole number is an `f64`:
/// a result of this magnitude or more is refused, since its digits would
/// not be the result's.
const MAXIMUM_CONTIGUOUS_INTEGER: f64 = 9_007_199_254_740_992.0;

/// How a result is brought to its scale (`--scale-mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScaleMode {
    /// Towards nought.
    Truncate,
    /// To the nearest, a half away from nought.
    Round,
    /// Towards negative infinity.
    Floor,
    /// Towards positive infinity.
    Ceiling,
    /// Truncated at scale nought, else as `printf` rounds.
    Default,
}

/// The base a result is said in (`--base`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    /// Decimal, with the scale's digits after the point.
    Decimal,
    /// Octal, the integer part, with a leading `0`.
    Octal,
    /// Hexadecimal, the integer part, with a leading `0x`.
    Hexadecimal,
}

/// The options of one `math`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Options {
    /// Whether `--help` was given.
    print_help: bool,
    /// The digits after the point.
    scale: u8,
    /// Whether `--scale` was given.
    scale_given: bool,
    /// The base of the result.
    base: Base,
    /// How the result is brought to its scale.
    scale_mode: ScaleMode,
}

/// The short options: `+` stops at the first argument that is no option
/// (`REQUIRE_ORDER`), since an expression may start with `-`.
const SHORT_OPTIONS: &wstr = L!("+hs:b:m:");

/// The long options.
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("scale"), ArgType::RequiredArgument, 's'),
    wopt(L!("base"), ArgType::RequiredArgument, 'b'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("scale-mode"), ArgType::RequiredArgument, 'm'),
];

/// The scale `argument` names: `max` or a number from 0 to 15.
fn scale_named(argument: &wstr) -> Option<u8> {
    if argument == "max" {
        return Some(MAXIMUM_SCALE);
    }
    fish_wcstoi(argument)
        .ok()
        .and_then(|scale| u8::try_from(scale).ok())
        .filter(|scale| *scale <= MAXIMUM_SCALE)
}

/// The scale mode `argument` names.
fn scale_mode_named(argument: &wstr) -> Option<ScaleMode> {
    match argument.to_string().as_str() {
        "truncate" | "trunc" => Some(ScaleMode::Truncate),
        "round" => Some(ScaleMode::Round),
        "floor" => Some(ScaleMode::Floor),
        "ceiling" | "ceil" => Some(ScaleMode::Ceiling),
        _ => None,
    }
}

/// The base `argument` names: `hex`, `octal`, 16 or 8.
fn base_named(argument: &wstr) -> Option<Base> {
    if argument == "hex" {
        return Some(Base::Hexadecimal);
    }
    if argument == "octal" {
        return Some(Base::Octal);
    }
    match fish_wcstoi(argument) {
        Ok(16) => Some(Base::Hexadecimal),
        Ok(8) => Some(Base::Octal),
        _ => None,
    }
}

/// The options at the start of `arguments`, and the index of the first
/// argument of the expression; the refusal already said where they are
/// wrong.
fn read_options(
    arguments: &mut [&wstr],
    parser: &mut Parser,
    streams: &mut IoStreams,
) -> Result<(Options, usize), ErrorCode> {
    let command = L!("math");
    let mut options = Options {
        print_help: false,
        scale: DEFAULT_SCALE,
        scale_given: false,
        base: Base::Decimal,
        scale_mode: ScaleMode::Default,
    };
    let mut getopt = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, arguments);
    while let Some(option) = getopt.next_opt() {
        let refused = match (option, getopt.woptarg) {
            ('s', Some(argument)) => scale_named(argument)
                .map(|scale| {
                    options.scale = scale;
                    options.scale_given = true;
                })
                .ok_or_else(|| error_format!("%s: invalid scale", argument)),
            ('m', Some(argument)) => scale_mode_named(argument)
                .map(|mode| options.scale_mode = mode)
                .ok_or_else(|| error_format!("%s: invalid mode", argument)),
            ('b', Some(argument)) => base_named(argument)
                .map(|base| options.base = base)
                .ok_or_else(|| error_format!("%s: invalid base value", argument)),
            ('h', _) => {
                options.print_help = true;
                Ok(())
            }
            (':', _) => {
                let missing = getopt.argv[getopt.wopt_index - 1];
                builtin_missing_argument(parser, streams, command, None, missing, true);
                return Err(STATUS_INVALID_ARGS);
            }
            (';', _) => {
                let surplus = getopt.argv[getopt.wopt_index - 1];
                builtin_unexpected_argument(parser, streams, command, surplus, true);
                return Err(STATUS_INVALID_ARGS);
            }
            // An unknown option starts the expression, which may begin
            // with a minus sign.
            ('?', _) => return Ok((options, getopt.wopt_index - 1)),
            (other, argument) => unreachable!(
                "wgetopt gives only the options of SHORT_OPTIONS, each that takes an argument \
                 with it, or ':', ';' or '?'; it gave {other:?} with {argument:?}"
            ),
        };
        if let Err(error) = refused {
            error.cmd(command).finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
    }
    if options.scale_given && options.scale != 0 && options.base != Base::Decimal {
        error_format!(
            Error::INVALID_OPT_COMBO_WITH_CTX,
            "non-zero scale value only valid for base 10"
        )
        .cmd(command)
        .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    Ok((options, getopt.wopt_index))
}

/// `value` as `options` ask it said.
fn formatted(value: f64, options: Options) -> WString {
    let sign = if value.is_sign_negative() { "-" } else { "" };
    let magnitude = whole_number(value.trunc().abs());
    match options.base {
        Base::Hexadecimal => return sprintf!("%s0x%x", sign, magnitude),
        // Nought is `0`, never `00`.
        Base::Octal if magnitude == 0 => return L!("0").to_owned(),
        Base::Octal => return sprintf!("%s0%o", sign, magnitude),
        Base::Decimal => {}
    }
    let factor = 10_f64.powi(i32::from(options.scale));
    let scaled = value * factor;
    let scaled = match options.scale_mode {
        ScaleMode::Truncate => scaled.trunc(),
        ScaleMode::Round => scaled.round(),
        ScaleMode::Floor => scaled.floor(),
        ScaleMode::Ceiling => scaled.ceil(),
        ScaleMode::Default if options.scale == 0 => scaled.trunc(),
        ScaleMode::Default => scaled,
    };
    let precision = usize::from(options.scale);
    if options.scale == 0 {
        // Said as it is, so that `math -s 0 '22 / 5 - 5'` is `-0`, not `0`.
        return sprintf!("%.*f", precision, scaled);
    }
    let mut said = sprintf!("%.*f", precision, scaled / factor);
    // A scale of one digit or more puts a point in what is said: the zeros
    // that end it go, and then the point where nothing is left after it.
    let zeros = said.chars().rev().take_while(|&digit| digit == '0').count();
    let mut kept = said.len() - zeros;
    if !said.as_char_slice()[kept - 1].is_ascii_digit() {
        kept -= 1;
    }
    said.truncate(kept);
    said
}

/// The fault of a `result` that cannot be said: infinite, not a number, or
/// of a magnitude past which its digits would not be its own.
fn unsayable(result: f64) -> Option<&'static wstr> {
    if result.is_infinite() {
        Some(L!("Result is infinite"))
    } else if result.is_nan() {
        Some(L!("Result is not a number"))
    } else if result.abs() >= MAXIMUM_CONTIGUOUS_INTEGER {
        Some(L!("Result magnitude is too large"))
    } else {
        None
    }
}

/// Evaluates `expression` and writes its result, or its fault with the
/// expression and a mark under its place.
fn evaluate_expression(
    command: &wstr,
    streams: &mut IoStreams,
    options: Options,
    expression: &wstr,
) -> BuiltinResult {
    match evaluate(expression) {
        Ok(result) => {
            if let Some(why) = unsayable(result) {
                error_format!("Error: %s", why)
                    .append_to_message(&sprintf!("\n'%s'\n", expression))
                    .cmd(command)
                    .finish(streams);
                return Err(STATUS_CMD_ERROR);
            }
            let mut said = formatted(result, options);
            said.push('\n');
            streams.out.append(&said);
            Ok(SUCCESS)
        }
        Err(tinyexpr::Error {
            kind,
            position,
            length,
        }) => {
            // The mark: one column further for the quote before the
            // expression, a caret at each end of the fault's span and
            // tildes between them.
            let padding = WString::from_chars(vec![' '; position + 1]);
            let mark = if length >= 2 {
                let tildes = WString::from_chars(vec!['~'; length - 2]);
                sprintf!("\n%s^%s^", padding, tildes)
            } else {
                sprintf!("\n%s^", padding)
            };
            error_format!("Error: %s", kind.description())
                .append_to_message(&sprintf!("\n'%s'", expression))
                .append_to_message(&mark)
                .cmd(command)
                .finish(streams);
            Err(STATUS_CMD_ERROR)
        }
    }
}

/// How much `math` reads of its standard input at once; an expression is
/// short.
const MATH_CHUNK_SIZE: usize = 1024;

/// The `math` builtin: evaluates the expression its arguments make, or
/// its standard input's lines where it has no argument.
///
/// # Errors
///
/// The status `math` ends with where it said a fault: an option refused
/// (2), no expression, or an expression that cannot be evaluated or whose
/// result cannot be said (1).
pub fn math(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let command = argv[0];
    let (options, mut first) = read_options(argv, parser, streams)?;
    if options.print_help {
        builtin_print_help(parser, streams, command);
        return Ok(SUCCESS);
    }
    let mut expression = WString::new();
    for InputValue { arg, .. } in Arguments::new(argv, &mut first, streams, MATH_CHUNK_SIZE) {
        if !expression.is_empty() {
            expression.push(' ');
        }
        expression.push_utfstr(&arg);
    }
    if expression.is_empty() {
        error_format!(Error::MIN_ARG_COUNT, 1, 0)
            .cmd(command)
            .finish(streams);
        return Err(STATUS_CMD_ERROR);
    }
    evaluate_expression(command, streams, options, &expression)
}

#[cfg(test)]
mod tests {
    use rand::RngExt as _;
    use rand::rngs::SmallRng;

    use super::math;
    use crate::builtins::shared::tests::{Answer, run, script};
    use crate::prelude::*;
    use crate::tests::prelude::property;
    use crate::tinyexpr::evaluate;

    /// `math` run with `arguments` after its name.
    fn said(arguments: &[&str]) -> Answer {
        let mut argv = vec!["math"];
        argv.extend_from_slice(arguments);
        run(math, &argv)
    }

    /// The answer of a `math` that wrote `output` and ended well.
    fn answered(output: &str) -> Answer {
        Answer {
            output: output.to_owned(),
            error: String::new(),
            status: 0,
        }
    }

    /// The answer of a `math` that refused with `error` and `status`.
    fn refused(error: &str, status: i32) -> Answer {
        Answer {
            output: String::new(),
            error: error.to_owned(),
            status,
        }
    }

    /// Verifies: REQ-SHELL-188. Technique: partition. Oracle: specification.
    /// The result's form at the default scale and with each `--scale`
    /// and `--scale-mode`, as `doc_src/cmds/math.rst` and fish's
    /// tests/checks/math.fish give it.
    #[test]
    fn the_scale_and_its_mode_shape_the_result() {
        assert_eq!(said(&["3 / 2"]), answered("1.5\n"));
        assert_eq!(said(&["1 / 3"]), answered("0.333333\n"));
        assert_eq!(said(&["10"]), answered("10\n"));
        assert_eq!(said(&["100.000"]), answered("100\n"));
        assert_eq!(said(&["22 / 5 - 5"]), answered("-0.6\n"));
        assert_eq!(said(&["-s", "0", "22 / 5 - 5"]), answered("-0\n"));
        assert_eq!(said(&["-s0", "5 / 3"]), answered("1\n"));
        assert_eq!(said(&["--scale=2", "5 / 3"]), answered("1.67\n"));
        assert_eq!(
            said(&["--scale", "max", "1 / 3"]),
            answered("0.333333333333333\n")
        );
        assert_eq!(
            said(&["-s", "15", "1 / 3"]),
            answered("0.333333333333333\n")
        );
        assert_eq!(
            said(&["-s", "2", "-m", "truncate", "5 / 3"]),
            answered("1.66\n")
        );
        assert_eq!(
            said(&["-s", "2", "-m", "trunc", "-5 / 3"]),
            answered("-1.66\n")
        );
        assert_eq!(said(&["-s", "1", "-m", "round", "0.25"]), answered("0.3\n"));
        assert_eq!(
            said(&["-s", "1", "--scale-mode=floor", "-0.25"]),
            answered("-0.3\n")
        );
        assert_eq!(
            said(&["-s", "1", "-m", "ceiling", "0.21"]),
            answered("0.3\n")
        );
        assert_eq!(
            said(&["-s", "1", "-m", "ceil", "-0.29"]),
            answered("-0.2\n")
        );
        assert_eq!(said(&["sqrt(-0)"]), answered("-0\n"));
        assert_eq!(said(&["5", "+", "2"]), answered("7\n"));
    }

    /// Verifies: REQ-SHELL-188. Technique: partition. Oracle: specification.
    /// `--base` in hexadecimal and octal, by name and by number, nought
    /// in octal, a negative result, and only the integer part.
    #[test]
    fn a_base_says_the_integer_part_in_it() {
        assert_eq!(said(&["--base=16", "255 / 15"]), answered("0x11\n"));
        assert_eq!(said(&["-b", "hex", "-255.9"]), answered("-0xff\n"));
        assert_eq!(said(&["-b", "8", "8"]), answered("010\n"));
        assert_eq!(said(&["-b", "octal", "-9"]), answered("-011\n"));
        assert_eq!(said(&["-b", "octal", "0.5"]), answered("0\n"));
        assert_eq!(said(&["-s", "0", "-b", "16", "16"]), answered("0x10\n"));
    }

    /// Verifies: REQ-SHELL-188. Technique: partition. Oracle: specification.
    /// The refusals of the options, with math.rst's status 2 and the
    /// texts fish's tests/checks/math.fish holds.
    #[test]
    fn a_wrong_option_is_refused_with_its_reason() {
        assert_eq!(
            said(&["-s", "16", "1"]),
            refused("math: 16: invalid scale\n", 2)
        );
        assert_eq!(
            said(&["-s", "-1", "1"]),
            refused("math: -1: invalid scale\n", 2)
        );
        assert_eq!(
            said(&["-s", "x", "1"]),
            refused("math: x: invalid scale\n", 2)
        );
        assert_eq!(
            said(&["-m", "sideways", "1"]),
            refused("math: sideways: invalid mode\n", 2)
        );
        assert_eq!(
            said(&["-b", "2", "1"]),
            refused("math: 2: invalid base value\n", 2)
        );
        assert_eq!(
            said(&["-s", "2", "-b", "16", "1"]),
            refused(
                "math: invalid option combination, non-zero scale value only valid for base 10\n",
                2
            )
        );
        let missing = said(&["--scale"]);
        assert_eq!(missing.status, 2);
        assert!(
            missing
                .error
                .starts_with("math: --scale: option requires an argument\n"),
            "{missing:?}"
        );
        let surplus = said(&["--help=yes"]);
        assert_eq!(surplus.status, 2);
        assert!(
            surplus
                .error
                .starts_with("math: --help=yes: option does not take an argument\n"),
            "{surplus:?}"
        );
    }

    /// Verifies: REQ-SHELL-290. Technique: partition. Oracle: specification.
    /// An expression that starts with a minus is no option, and the
    /// options before it still count.
    #[test]
    fn a_leading_minus_starts_the_expression() {
        assert_eq!(said(&["-5", "+", "2"]), answered("-3\n"));
        assert_eq!(said(&["-s", "1", "-1 / 3"]), answered("-0.3\n"));
    }

    /// Verifies: REQ-SHELL-290. Technique: partition. Oracle: specification.
    /// No expression is refused as math.fish's `not math` shows; an
    /// expression read from standard input where no argument is given.
    #[test]
    fn the_expression_comes_from_the_arguments_or_the_input() {
        assert_eq!(
            said(&[]),
            refused("math: expected >= 1 arguments; got 0\n", 1)
        );
        assert_eq!(script("math < $input", Some("2 * 21\n")), answered("42\n"));
        assert_eq!(
            script("math -s 1 < $input", Some("1 /\n4\n")),
            answered("0.2\n")
        );
    }

    /// Verifies: REQ-SHELL-190. Technique: partition. Oracle: specification.
    /// A result that is infinite, not a number, or of 2^53 or more is
    /// refused with fish's tests/checks/math.fish's texts.
    #[test]
    fn a_result_that_cannot_be_said_is_refused() {
        assert_eq!(
            said(&["2^999999"]),
            refused("math: Error: Result is infinite\n'2^999999'\n\n", 1)
        );
        assert_eq!(
            said(&["sqrt(-1)"]),
            refused("math: Error: Result is not a number\n'sqrt(-1)'\n\n", 1)
        );
        assert_eq!(
            said(&["2^53 + 1"]),
            refused(
                "math: Error: Result magnitude is too large\n'2^53 + 1'\n\n",
                1
            )
        );
        assert_eq!(
            said(&["-2^53 - 1"]),
            refused(
                "math: Error: Result magnitude is too large\n'-2^53 - 1'\n\n",
                1
            )
        );
        assert_eq!(said(&["2^53 - 1"]), answered("9007199254740991\n"));
    }

    /// Verifies: REQ-SHELL-473. Technique: boundary. Oracle: invariant.
    /// An expression nested past the evaluator's bound is refused as every
    /// fault is, with status 1 and its own description.
    #[test]
    fn an_expression_nested_past_the_bound_is_refused_with_status_1() {
        let levels = crate::tinyexpr::DEPTH + 1;
        let expression = format!("{}1{}", "(".repeat(levels), ")".repeat(levels));
        let answer = said(&[&expression]);
        assert_eq!(answer.status, 1, "{answer:?}");
        assert!(
            answer
                .error
                .starts_with("math: Error: Expression is nested too deeply\n"),
            "{answer:?}"
        );
        assert!(answer.output.is_empty(), "{answer:?}");
    }

    /// Verifies: REQ-SHELL-186. Technique: partition. Oracle: specification.
    /// A fault is said with the expression and a mark under its place,
    /// exactly as fish's tests/checks/math.fish holds each.
    #[test]
    fn a_fault_is_marked_under_its_place() {
        let cases: &[(&str, &str, &str)] = &[
            ("2 - ", "Too few arguments", "     ^"),
            ("ncr(1)", "Too few arguments", "       ^"),
            ("min()", "Too few arguments", "      ^"),
            ("blah()", "Unknown function", " ^~~^"),
            ("n + 4", "Unknown function", " ^"),
            ("2 + 2      4", "Missing operator", "      ^~~~~^"),
            ("(1 pow 1,2)", "Missing operator", "   ^"),
            ("1 % 0 - 5", "Division by zero", "   ^"),
            ("min 1 / 0, 5", "Division by zero", "       ^"),
            ("2 x4", "Unknown function", "   ^^"),
            (
                "42 >= 1337",
                "Logical operations are not supported, use `test` instead",
                "    ^",
            ),
            ("log(16", "Missing closing parenthesis", "       ^"),
            (
                "pow sin 3, 5 + 2",
                "Too many arguments",
                "            ^~~~^",
            ),
            (
                "min 5, 4, 3, ncr 2, 1, 5",
                "Too many arguments",
                "                        ^",
            ),
            ("0x0_2.0P-f", "Unexpected token", " ^"),
        ];
        for (expression, description, mark) in cases {
            assert_eq!(
                said(&[expression]),
                refused(
                    &format!("math: Error: {description}\n'{expression}'\n{mark}\n"),
                    1
                ),
                "{expression}"
            );
        }
    }

    /// Verifies: REQ-SHELL-290. Technique: partition. Oracle: specification.
    /// `--help` asks `__fish_print_help` for the builtin's documentation
    /// and ends well.
    #[test]
    fn help_is_asked_for_and_ends_well() {
        assert_eq!(
            script(
                "function __fish_print_help; echo help for $argv; end; math --help; \
                 echo $status; functions -e __fish_print_help",
                None
            ),
            answered("help for math\n0\n")
        );
    }

    /// An expression drawn with its value: a number, or two drawn ones
    /// joined by an operator, parenthesised, or given to a function.
    fn drawn(generator: &mut SmallRng, depth: u32) -> (String, f64) {
        if depth == 0 || generator.random_ratio(1, 3) {
            let value = f64::from(generator.random_range(0_u32..1000)) / 8.0;
            return (format!("{value}"), value);
        }
        let (left, first) = drawn(generator, depth - 1);
        let (right, second) = drawn(generator, depth - 1);
        match generator.random_range(0..7) {
            0 => (format!("({left} + {right})"), first + second),
            1 => (format!("({left} - {right})"), first - second),
            2 => (format!("({left} * {right})"), first * second),
            3 if second != 0.0 => (format!("({left} / {right})"), first / second),
            // +0 above -0, as math.rst's max and min order them.
            4 if first.total_cmp(&second).is_lt() => (format!("max({left}, {right})"), second),
            4 => (format!("max({left}, {right})"), first),
            5 if first.total_cmp(&second).is_gt() => (format!("min({left}, {right})"), second),
            5 => (format!("min({left}, {right})"), first),
            _ => (format!("abs(-{left})"), first.abs()),
        }
    }

    /// Verifies: REQ-SHELL-182. Technique: property. Oracle: relation.
    /// Every expression of the four operations, max, min and abs over
    /// drawn operands, fully parenthesised, evaluates to the value Rust's
    /// own arithmetic computes from the same tree: the reference.
    #[test]
    fn a_drawn_expression_evaluates_to_its_reference_value() {
        property(
            "a_drawn_expression_evaluates_to_its_reference_value",
            |generator| drawn(generator, 4),
            |(expression, expected)| {
                let found = evaluate(&WString::from_str(expression));
                let held = found.is_ok_and(|value| value.to_bits() == expected.to_bits());
                held.then_some(())
                    .ok_or(format!("{found:?} where {expected} was due"))
            },
        );
    }
}
