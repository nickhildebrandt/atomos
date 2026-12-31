// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/random.rs`; its parts split into
//! functions, its seeded engine made here rather than by atomos-aosh-util,
//! its panics and unwraps cut and tests added.
//!
//! The `random` builtin: a pseudo-random integer of a range, with a step,
//! or one of its arguments, from an engine the builtin seeds itself
//! (`doc_src/cmds/random.rst`).

use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use rand::rngs::SmallRng;
use rand::{Rng as _, RngExt as _, SeedableRng as _};

use super::prelude::*;
use crate::builtins::Error;
use crate::{error_format, error_text};

/// The engine every `random` of the process draws from, seeded once from
/// the operating system's randomness, and anew by `random SEED`.
static RNG: LazyLock<Mutex<SmallRng>> =
    LazyLock::new(|| Mutex::new(SmallRng::seed_from_u64(rand::rng().next_u64())));

/// The engine. A builtin that panicked while it held the engine left a
/// valid engine all the same: a draw is no invariant over several steps.
fn engine() -> MutexGuard<'static, SmallRng> {
    RNG.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads `random`'s options: `--help` alone. Gives back whether help was
/// asked, and the index of the first argument.
fn parse_options(
    argv: &mut [&wstr],
    parser: &mut Parser,
    streams: &mut IoStreams,
) -> Result<(bool, usize), ErrorCode> {
    let cmd = argv[0];
    let shortopts: &wstr = L!("+h");
    let longopts: &[WOption] = &[wopt(L!("help"), ArgType::NoArgument, 'h')];

    let mut w = WGetopter::new(shortopts, longopts, argv);
    // Every option ends the reading: help, or a refusal.
    if let Some(c) = w.next_opt() {
        match c {
            'h' => return Ok((true, w.wopt_index)),
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, argv[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            // '?', an unknown option: the only other answer WGetopter gives.
            _ => {
                builtin_unknown_option(parser, streams, cmd, argv[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }
    Ok((false, w.wopt_index))
}

/// A signed integer argument, or a refusal that names it.
fn signed(streams: &mut IoStreams, cmd: &wstr, number: &wstr) -> Result<i64, ErrorCode> {
    fish_wcstol(number).map_err(|_| {
        error_format!(Error::NOT_NUMBER, number)
            .cmd(cmd)
            .finish(streams);
        STATUS_INVALID_ARGS
    })
}

/// The step argument: a positive integer, or a refusal.
fn step(streams: &mut IoStreams, cmd: &wstr, number: &wstr) -> Result<u64, ErrorCode> {
    match fish_wcstoul(number) {
        Err(_) => {
            error_format!(Error::NOT_NUMBER, number)
                .cmd(cmd)
                .finish(streams);
            Err(STATUS_INVALID_ARGS)
        }
        Ok(0) => {
            error_format!("%s must be a positive integer", "STEP")
                .cmd(cmd)
                .finish(streams);
            Err(STATUS_INVALID_ARGS)
        }
        Ok(step) => Ok(step),
    }
}

/// A number of `start..=end` (in either order) at a spacing of `step`
/// from the lower end, uniformly drawn from `engine`.
fn drawn(engine: &mut SmallRng, start: i64, end: i64, step: u64) -> i64 {
    let (low, high) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    // abs_diff() avoids an i64 overflow if low is i64::MIN and high is i64::MAX.
    let possibilities = high.abs_diff(low) / step;
    let steps = engine.random_range(0..=possibilities);
    // At most high.abs_diff(low) above low: high, an i64, at the most, so
    // the sum never wraps.
    low.wrapping_add_unsigned(steps * step)
}

/// Runs `random`: prints a number of the range its arguments give, seeds
/// the engine with one argument, or prints one of the words after
/// `choice`.
///
/// # Errors
///
/// 2 for an option, a number or a step it refuses and for a `choice` of
/// nothing; 1 for more than three numbers.
pub fn random(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let cmd = argv[0];
    let (help, optind) = parse_options(argv, parser, streams)?;
    if help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }
    let arguments = &argv[optind..];

    if arguments.first().is_some_and(|first| *first == "choice") {
        let words = &arguments[1..];
        if words.is_empty() {
            error_text!("nothing to choose from")
                .cmd(cmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
        let chosen = engine().random_range(0..words.len());
        streams.out.appendln(words[chosen]);
        return Ok(SUCCESS);
    }

    let (start, step, end) = match *arguments {
        [] => (0, 1, 32767),
        [seed] => {
            // The same bits seed the engine whatever their sign.
            let seed = signed(streams, cmd, seed)?.cast_unsigned();
            *engine() = SmallRng::seed_from_u64(seed);
            return Ok(SUCCESS);
        }
        [start, end] => (signed(streams, cmd, start)?, 1, signed(streams, cmd, end)?),
        [start, spacing, end] => (
            signed(streams, cmd, start)?,
            step(streams, cmd, spacing)?,
            signed(streams, cmd, end)?,
        ),
        _ => {
            error_text!(Error::TOO_MANY_ARGUMENTS)
                .cmd(cmd)
                .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
    };

    let result = drawn(&mut engine(), start, end, step);
    streams.out.appendln(&result.to_wstring());
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// The cases a property test draws: `ATOMOS_PROPTEST_CASES`, 256 by
    /// default.
    fn cases() -> usize {
        std::env::var("ATOMOS_PROPTEST_CASES")
            .unwrap_or_default()
            .parse()
            .unwrap_or(256)
    }

    /// The numbers a script of `random` calls printed, one a line.
    fn numbers(output: &str) -> Vec<i64> {
        output
            .lines()
            .map(|line| line.parse().expect("random prints an integer"))
            .collect()
    }

    mod ranges {
        use std::fmt::Write as _;

        use rand::rngs::StdRng;
        use rand::{RngExt as _, SeedableRng as _};

        use super::{cases, numbers, ran};

        /// Verifies: REQ-SHELL-79. Technique: boundary. Oracle: specification.
        #[test]
        fn no_argument_draws_from_zero_to_32767() {
            let ran = ran("for i in (string split , (string repeat -n 199 ,)); random; end");
            assert_eq!(ran.status, 0);
            let drawn = numbers(&ran.output);
            assert_eq!(drawn.len(), 200);
            assert!(
                drawn.iter().all(|number| (0..=32767).contains(number)),
                "{drawn:?}"
            );
        }

        /// Verifies: REQ-SHELL-79. Technique: property. Oracle: invariant.
        #[test]
        fn every_number_lies_in_its_range_on_its_step_from_the_lower_end() {
            // ATOMOS_PROPTEST_SEED repeats a run; else the seed is fixed.
            let seed = std::env::var("ATOMOS_PROPTEST_SEED")
                .unwrap_or_default()
                .parse()
                .unwrap_or(0x5eed_0079);
            let mut generator = StdRng::seed_from_u64(seed);
            let mut script = String::new();
            let mut asked = vec![];
            for _ in 0..cases() {
                let start: i64 = generator.random_range(-1000..1000);
                let end: i64 = generator.random_range(-1000..1000);
                let step: u64 = generator.random_range(1..50);
                if generator.random() {
                    writeln!(script, "random -- {start} {step} {end}").expect("a script");
                    asked.push((start, step, end));
                } else {
                    writeln!(script, "random -- {start} {end}").expect("a script");
                    asked.push((start, 1, end));
                }
            }
            let ran = ran(&script);
            let drawn = numbers(&ran.output);
            assert_eq!(drawn.len(), asked.len(), "seed {seed}");
            for (&(start, step, end), &number) in asked.iter().zip(&drawn) {
                let (low, high) = (start.min(end), start.max(end));
                assert!(
                    (low..=high).contains(&number) && (number - low).unsigned_abs() % step == 0,
                    "seed {seed}: random {start} {step} {end} gave {number}"
                );
            }
        }

        /// Verifies: REQ-SHELL-79. Technique: boundary. Oracle: specification.
        #[test]
        fn the_widest_range_and_a_range_of_one_number_are_drawn_from() {
            let ran = ran(
                "random -- -9223372036854775808 9223372036854775807; random 5 5; random 7 9 7; \
                 random -- -3 -3",
            );
            let drawn = numbers(&ran.output);
            assert_eq!(&drawn[1..], [5, 7, -3]);
        }

        /// Verifies: REQ-SHELL-351. Technique: partition. Oracle:
        /// specification (`doc_src/cmds/random.rst`: one argument seeds the
        /// engine for the calls after it and prints nothing) and relation
        /// (the same seed, the same numbers).
        #[test]
        fn a_seed_prints_nothing_and_the_same_seed_gives_the_same_numbers() {
            let ran = ran("random 42; set a (random 1 1000000) (random 1 1000000); \
                 random -42; random 42; set b (random 1 1000000) (random 1 1000000); \
                 test \"$a\" = \"$b\"; and echo same");
            assert_eq!((ran.output.as_str(), ran.status), ("same\n", 0));
        }

        /// Verifies: REQ-SHELL-352. Technique: partition. Oracle: specification.
        #[test]
        fn choice_prints_one_of_the_words_after_it() {
            let ran = ran(
                "random choice only; for i in (string split , (string repeat -n 49 ,)); random choice a b c; end",
            );
            let mut lines = ran.output.lines();
            assert_eq!(lines.next(), Some("only"));
            let chosen: Vec<&str> = lines.collect();
            assert_eq!(chosen.len(), 50);
            assert!(
                chosen.iter().all(|word| ["a", "b", "c"].contains(word)),
                "{chosen:?}"
            );
        }
    }

    mod refusals {
        use super::ran;

        /// Verifies: REQ-SHELL-80. Technique: partition. Oracle: specification.
        #[test]
        fn words_that_are_no_numbers_are_refused_with_status_2() {
            for script in [
                "random x",
                "random 1 x",
                "random x 1",
                "random 1 x 3",
                "random 1 1 x",
                "random 1 -1 3",
            ] {
                let ran = ran(script);
                assert_eq!((ran.output.as_str(), ran.status), ("", 2), "{script}");
                assert!(
                    ran.errors.contains("invalid integer"),
                    "{script}: {}",
                    ran.errors
                );
            }
        }

        /// Verifies: REQ-SHELL-80. Technique: boundary. Oracle: specification.
        #[test]
        fn a_step_of_zero_is_refused() {
            let ran = ran("random 1 0 5");
            assert_eq!(ran.status, 2);
            assert!(
                ran.errors.contains("STEP must be a positive integer"),
                "{}",
                ran.errors
            );
        }

        /// Verifies: REQ-SHELL-80. Technique: boundary. Oracle: specification.
        #[test]
        fn four_numbers_are_too_many() {
            let ran = ran("random 1 2 3 4");
            assert_eq!(ran.status, 1);
            assert!(ran.errors.contains("too many arguments"), "{}", ran.errors);
        }

        /// Verifies: REQ-SHELL-80. Technique: boundary. Oracle: specification.
        #[test]
        fn a_choice_of_nothing_is_refused() {
            let ran = ran("random choice");
            assert_eq!(ran.status, 2);
            assert!(
                ran.errors.contains("nothing to choose from"),
                "{}",
                ran.errors
            );
        }

        /// Verifies: REQ-SHELL-80. Technique: partition. Oracle: specification.
        #[test]
        fn an_unknown_option_or_one_given_an_argument_is_refused() {
            for script in ["random -x", "random --help=yes"] {
                let ran = ran(script);
                assert_eq!(ran.status, 2, "{script}");
                assert!(!ran.errors.is_empty(), "{script}");
            }
        }

        /// Verifies: REQ-SHELL-364, REQ-SHELL-476. Technique: partition. Oracle: specification.
        /// `-h` and `--help` print the builtin's page, compiled in from
        /// `doc_src`.
        #[test]
        fn help_shows_the_command_s_help() {
            let ran = ran("random -h; random --help 1 2; echo $status");
            let page = crate::builtins::page("random").text;
            let shown = format!("{page}{page}0\n");
            assert_eq!((ran.output.as_str(), ran.status), (shown.as_str(), 0));
        }
    }
}
