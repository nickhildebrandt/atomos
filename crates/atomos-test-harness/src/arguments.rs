// SPDX-License-Identifier: Apache-2.0

//! Follows `libtest-mimic`: `src/args.rs`, `src/lib.rs`; changed for atomos,
//! the command line read by `atomos-arguments`' reader.
//!
//! The words a test program is started with: libtest's grammar as cargo,
//! a person and the CI hand it to every test program, declared once in
//! `atomos-arguments`' model and read by its reader, atomos's one way to
//! read options (the owner, 2026-12-23 06:59, D-20261223-0659-4).
//!
//! The options are libtest's own names, so that `cargo test -- ...` says
//! the same to a target of this harness as to one of libtest's: `--exact`,
//! `--ignored`, `--include-ignored`, `--list`, `--nocapture`, `-q` and
//! `--quiet`, `--format`, `--test-threads` with its variable
//! `RUST_TEST_THREADS`, `--skip`, and any number of filters. Read as glibc's
//! `getopt_long` reads them: `--test-threads=2` and `--test-threads 2`
//! alike, options among the filters, a long name by any prefix that names
//! it alone, `--` ending the options.

use std::ffi::{OsStr, OsString};
use std::num::NonZeroUsize;

use atomos_arguments::{
    Argument, Arity, Asked, Command, Environment, Error, Exit, Flag, FromArgument, Kind, Operand,
    Order, Program, Relation, Unreadable, choice, read,
};

/// The program's name in its help: the harness every test program of
/// atomos's that does not use libtest's runs on. A refusal names the
/// program as it was started, `argv[0]`, as GNU's programs do.
pub(crate) const NAME: &str = "atomos-test-harness";

/// `--exact`: a filter matches a name whole.
pub(crate) static EXACT: Flag = Flag::long(
    "exact",
    "match each FILTER and each --skip's FILTER against a test's whole name, not a part of it",
);

/// `--ignored`: the ignored tests alone.
pub(crate) static IGNORED: Flag = Flag::long("ignored", "run the ignored tests alone");

/// `--include-ignored`: the ignored tests as well.
pub(crate) static INCLUDE_IGNORED: Flag = Flag::long(
    "include-ignored",
    "run the ignored tests as well as the others",
);

/// `--list`: the names, and no run.
pub(crate) static LIST: Flag = Flag::long(
    "list",
    "list the tests the filters choose, a line each as 'NAME: test', and run none",
);

/// `--nocapture`: libtest's switch for what the harness always does.
pub(crate) static NOCAPTURE: Flag = Flag::long(
    "nocapture",
    "let each test's output through as it is written; this harness always does",
);

/// `--show-output`: libtest's switch for a passing test's output, which
/// this harness never holds back.
pub(crate) static SHOW_OUTPUT: Flag = Flag::long(
    "show-output",
    "show each passing test's output; this harness always does",
);

/// `--color=WHEN`: libtest's own colour policy, which atomos does not take:
/// its colours are atomos-output's one policy's (decision 0156), whose
/// word is `NO_COLOR`. Every value is refused, naming it.
pub(crate) static COLOUR: Flag = Flag::long(
    "color",
    "refused: the colours follow NO_COLOR, set and not empty for none, as every atomos \
     program's do (decision 0156)",
)
.takes(Argument::new("WHEN", Kind::Text).read_as::<Uncoloured>());

/// The colour a run is asked for by `--color`: never one, the one policy
/// deciding (decision 0156).
pub(crate) struct Uncoloured;

impl FromArgument for Uncoloured {
    fn from_argument(_word: &OsStr) -> Result<Self, Unreadable> {
        Err(Unreadable::because(
            "the colours follow NO_COLOR, set and not empty for none, as every atomos \
             program's do (decision 0156)",
        ))
    }
}

/// `-q`, `--quiet`: a character a test.
pub(crate) static QUIET: Flag =
    Flag::long("quiet", "say a character a test: --format=terse").short(b'q');

/// `--format=FORMAT`: a line or a character a test.
pub(crate) static FORMAT: Flag = Flag::long(
    "format",
    "say a line a test, or a character a test; given, it outweighs -q",
)
.takes(Argument::choice::<Format>("FORMAT"));

/// `--test-threads=N`: how many tests run at once.
pub(crate) static TEST_THREADS: Flag = Flag::long(
    "test-threads",
    "run at most N tests at once, 1 on the program's main thread; by default as many as the \
     machine has processors",
)
.takes(Argument::new("N", Kind::Number).read_as::<NonZeroUsize>())
.variable("RUST_TEST_THREADS");

/// `--skip=FILTER`: a test left out, given again for each.
pub(crate) static SKIP: Flag = Flag::long(
    "skip",
    "leave out each test whose name holds FILTER; given again for each",
)
.takes(Argument::new("FILTER", Kind::Text))
.repeated();

/// Every exit status a test program gives.
static PASSED: Exit = Exit {
    status: 0,
    meaning: "every test run passed, or the list was written",
};

/// A test failed: libtest's status, which cargo and the CI read.
static FAILURE: Exit = Exit {
    status: crate::FAILED,
    meaning: "a test failed",
};

/// The command line was refused: GNU's usage status, as atomos's programs
/// give it.
static REFUSED: Exit = Exit {
    status: 2,
    meaning: "the command line was refused",
};

/// The one command: options and the filters.
static ROOT: Command = Command {
    description: "Run the tests of a test program built by cargo, on the harness atomos's own \
                  targets of harness = false share, with libtest's options: what cargo test \
                  -- ... hands every test program.",
    flags: &[
        &EXACT,
        &IGNORED,
        &INCLUDE_IGNORED,
        &LIST,
        &NOCAPTURE,
        &SHOW_OUTPUT,
        &COLOUR,
        &QUIET,
        &FORMAT,
        &TEST_THREADS,
        &SKIP,
    ],
    operands: &[Operand::new(
        Argument::new("FILTER", Kind::Text),
        Arity::Any,
        "run only the tests whose name holds one of the filters",
    )],
    relations: &[Relation::Conflicts(&IGNORED, &INCLUDE_IGNORED)],
    exits: &[&PASSED, &FAILURE, &REFUSED],
    // libtest's grammar: its options among its filters whatever
    // `POSIXLY_CORRECT` says, as cargo's callers and the CI write them
    // (`cargo test NAME -- --exact`; REQ-ARG-7's one exception).
    order: Order::PermuteAlways,
    ..Command::named(NAME, "run a test program's tests as libtest's options ask")
};

/// A test program's command line.
pub(crate) static PROGRAM: Program = Program {
    root: &ROOT,
    usage: 2,
    exits: &[&PASSED, &FAILURE, &REFUSED],
};

/// How each test is said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    /// A line a test, its name and how it ended.
    Pretty,
    /// A character a test.
    Terse,
}

choice!(Format {
    ["pretty"] => Pretty,
    ["terse"] => Terse,
});

/// Which tests run, of those marked ignored and the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ignored {
    /// The others: an ignored test is said, and not run.
    Left,
    /// The ignored alone (`--ignored`).
    Only,
    /// Both (`--include-ignored`).
    Included,
}

/// What a test program's command line asks of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arguments {
    /// The filters: a test runs where its name holds one, or is one under
    /// `--exact`; none, and every test does.
    pub(crate) filters: Vec<OsString>,
    /// The `--skip` filters, each matched as the filters are.
    pub(crate) skipped: Vec<OsString>,
    /// `--exact`.
    pub(crate) exact: bool,
    /// The ignored tests.
    pub(crate) ignored: Ignored,
    /// `--list`.
    pub(crate) list: bool,
    /// How each test is said.
    pub(crate) format: Format,
    /// `--test-threads` or its variable.
    pub(crate) threads: Option<NonZeroUsize>,
}

/// What a test program's words ask.
#[derive(Debug)]
pub(crate) enum Reading {
    /// A run, or a list.
    Run(Arguments),
    /// The help: its text.
    Help(String),
    /// The version.
    Version,
}

impl Arguments {
    /// Whether the tests are only listed, and none run: what a target
    /// that prepares the machine for its tests asks before it does.
    #[must_use]
    pub const fn lists(&self) -> bool {
        self.list
    }

    /// Whether a filter of the command line names `name`, matched as a run
    /// matches it: its whole name under `--exact`, a part of it otherwise;
    /// none given names none. What a target asks that prepares a test it
    /// would leave out unless asked for it by name (Q-188).
    #[must_use]
    pub fn names(&self, name: &str) -> bool {
        self.filters.iter().any(|filter| self.matches(name, filter))
    }

    /// Whether `name` is chosen: held by a filter, or none given; and held
    /// by no `--skip`. What a target asks that prepares each test it runs
    /// before the run, and none it leaves out.
    #[must_use]
    pub fn chooses(&self, name: &str) -> bool {
        (self.filters.is_empty() || self.filters.iter().any(|filter| self.matches(name, filter)))
            && !self.skipped.iter().any(|filter| self.matches(name, filter))
    }

    /// Whether `filter` matches `name`: the whole name under `--exact`,
    /// else any part of it, the bytes of each compared.
    fn matches(&self, name: &str, filter: &OsString) -> bool {
        let name = name.as_bytes();
        let filter = filter.as_encoded_bytes();
        if self.exact {
            name == filter
        } else {
            filter.is_empty() || name.windows(filter.len()).any(|part| part == filter)
        }
    }
}

/// Reads `words`, a test program's words after its name, by [`PROGRAM`],
/// with `environment` standing for the flags not given; its options among
/// the filters whatever `POSIXLY_CORRECT` says, as the model declares.
///
/// # Errors
///
/// The reader's refusal, in GNU's words, with the status 2.
pub(crate) fn read_words(words: &[OsString], environment: &Environment) -> Result<Reading, Error> {
    Ok(match read(&PROGRAM, words, environment)? {
        Asked::Run(invocation) => {
            let given = |flag: &Flag| invocation.flag(flag);
            let ignored = if given(&IGNORED) {
                Ignored::Only
            } else if given(&INCLUDE_IGNORED) {
                Ignored::Included
            } else {
                Ignored::Left
            };
            let format = read_again(invocation.value::<Format>(&FORMAT), &FORMAT);
            Reading::Run(Arguments {
                filters: invocation.operands.clone(),
                skipped: read_again(invocation.values::<OsString>(&SKIP), &SKIP),
                exact: given(&EXACT),
                ignored,
                list: given(&LIST),
                // libtest's order: a format given outweighs `-q`.
                format: format.unwrap_or(if given(&QUIET) {
                    Format::Terse
                } else {
                    Format::Pretty
                }),
                threads: read_again(
                    invocation.value::<NonZeroUsize>(&TEST_THREADS),
                    &TEST_THREADS,
                ),
            })
        }
        Asked::Help(path) => Reading::Help(atomos_arguments::help(&PROGRAM, &path)),
        Asked::Version => Reading::Version,
    })
}

/// A value the reader has read already, read again as its flag's type: the
/// reader checked every argument so where it stood, and a word is always an
/// `OsString`. One that does not read again is the model at odds with
/// itself, a programming error said with the flag -- never a run fallen
/// back to a default.
fn read_again<T>(value: Result<T, Unreadable>, flag: &Flag) -> T {
    value
        .map_err(|unreadable| unreadable.reason)
        .unwrap_or_else(|why| {
            panic!(
                "the reader took {} as its type where it stood, and it does not read again: \
             {why}",
                flag.spelled()
            )
        })
}

#[cfg(test)]
mod tests {
    //! The model and its reading: every option cargo, a person and the CI
    //! hand a test program reaches its effect.

    use std::ffi::{OsStr, OsString};
    use std::num::NonZeroUsize;

    use atomos_arguments::{Environment, Refusal, Unreadable, faults};
    use proptest::prelude::{Strategy, prop_oneof};

    use super::{
        Arguments, Format, Ignored, PROGRAM, Reading, TEST_THREADS, read_again, read_words,
    };

    /// The words of `line`, split at its spaces.
    fn words(line: &str) -> Vec<OsString> {
        line.split_whitespace().map(OsString::from).collect()
    }

    /// What `line` asks of a run, with nothing in the environment.
    fn run_of(line: &str) -> Arguments {
        match read_words(&words(line), &Environment::default()) {
            Ok(Reading::Run(arguments)) => arguments,
            other => panic!("{line:?} asks no run: {other:?}"),
        }
    }

    /// Verifies: Q-188. Technique: decision-table -- the filter given or
    /// not, `--exact` or not, the whole name or a part of it. Oracle:
    /// specification.
    #[test]
    fn a_filter_names_a_test_by_its_whole_name_with_exact_and_by_a_part_without() {
        let name = "the_pairwise_variant_v7_holds_every_claim_it_makes";
        for (line, named) in [
            (format!("--exact {name}"), true),
            ("--exact v7_holds".to_owned(), false),
            (name.to_owned(), true),
            ("v7_holds".to_owned(), true),
            ("v8_holds".to_owned(), false),
            ("--exact v8_holds".to_owned(), false),
            ("--exact".to_owned(), false),
            (String::new(), false),
        ] {
            assert_eq!(run_of(&line).names(name), named, "{line:?}");
        }
    }

    /// A run of every test, said a line each, as nothing given asks.
    fn plain() -> Arguments {
        Arguments {
            filters: Vec::new(),
            skipped: Vec::new(),
            exact: false,
            ignored: Ignored::Left,
            list: false,
            format: Format::Pretty,
            threads: None,
        }
    }

    /// [`plain`], changed as `change` changes it.
    fn with(change: impl FnOnce(&mut Arguments)) -> Arguments {
        let mut arguments = plain();
        change(&mut arguments);
        arguments
    }

    /// A count of threads.
    fn threads(count: usize) -> Option<NonZeroUsize> {
        NonZeroUsize::new(count)
    }

    /// Verifies: REQ-TEST-854. Technique: syntax (the model's own check).
    /// Oracle: specification (`atomos_arguments::faults` finds nothing in
    /// a tree the reader may read).
    #[test]
    fn the_tree_holds_the_model_s_rules() {
        assert_eq!(faults(&PROGRAM), Vec::<String>::new());
    }

    /// Verifies: REQ-TEST-854. Technique: partition (each option of libtest's
    /// grammar alone, in each way `getopt_long` takes it, and none). Oracle:
    /// specification (libtest's options, as `--help` of a libtest program
    /// names them).
    #[test]
    fn each_option_reaches_its_effect() {
        let cases: [(&str, Arguments); 20] = [
            ("", plain()),
            ("--exact", with(|run| run.exact = true)),
            ("--ignored", with(|run| run.ignored = Ignored::Only)),
            (
                "--include-ignored",
                with(|run| run.ignored = Ignored::Included),
            ),
            ("--incl", with(|run| run.ignored = Ignored::Included)),
            ("--list", with(|run| run.list = true)),
            ("--nocapture", plain()),
            ("--show-output", plain()),
            ("-q", with(|run| run.format = Format::Terse)),
            ("--quiet", with(|run| run.format = Format::Terse)),
            ("--format terse", with(|run| run.format = Format::Terse)),
            ("--format=t", with(|run| run.format = Format::Terse)),
            ("--format=pretty", plain()),
            ("--test-threads 3", with(|run| run.threads = threads(3))),
            ("--test-threads=1", with(|run| run.threads = threads(1))),
            ("--skip slow", with(|run| run.skipped = words("slow"))),
            ("--skip=a --skip b", with(|run| run.skipped = words("a b"))),
            ("first", with(|run| run.filters = words("first"))),
            (
                "first second",
                with(|run| run.filters = words("first second")),
            ),
            ("-- --list", with(|run| run.filters = words("--list"))),
        ];
        for (line, expected) in cases {
            assert_eq!(run_of(line), expected, "{line:?}");
        }
    }

    /// Verifies: REQ-TEST-854, REQ-TEST-855. Technique: partition (each
    /// command line the CI hands a test program, by its source). Oracle:
    /// specification (what each line asks, as its source says it).
    #[test]
    fn the_ci_s_lines_are_read_as_they_ask() {
        let cases: [(&str, &str, Arguments); 9] = [
            (
                "ci/legacy.sh: a flake's run alone",
                "--exact a::b --nocapture --test-threads=1",
                Arguments {
                    filters: words("a::b"),
                    exact: true,
                    threads: threads(1),
                    ..plain()
                },
            ),
            (
                "ci/legacy.sh: coverage's skips",
                "--skip planted_property --skip planted::old",
                Arguments {
                    skipped: words("planted_property planted::old"),
                    ..plain()
                },
            ),
            (
                "ci/legacy.sh: the oracles' run",
                "--ignored oracle --skip slow",
                Arguments {
                    filters: words("oracle"),
                    skipped: words("slow"),
                    ignored: Ignored::Only,
                    ..plain()
                },
            ),
            (
                "atomos-ci verdict::alone",
                "--skip slow --test-threads 4 --nocapture a::b --exact --include-ignored",
                Arguments {
                    filters: words("a::b"),
                    skipped: words("slow"),
                    exact: true,
                    ignored: Ignored::Included,
                    threads: threads(4),
                    ..plain()
                },
            ),
            (
                "atomos-ci verdict::listing",
                "--list --format terse",
                Arguments {
                    list: true,
                    format: Format::Terse,
                    ..plain()
                },
            ),
            (
                "ci/legacy.sh tests_to_run: the ignored tests the gating list reads",
                "--list --ignored --format terse",
                Arguments {
                    list: true,
                    ignored: Ignored::Only,
                    format: Format::Terse,
                    ..plain()
                },
            ),
            (
                "ci/flakes.py: the list",
                "--list --include-ignored",
                Arguments {
                    list: true,
                    ignored: Ignored::Included,
                    ..plain()
                },
            ),
            (
                "atomos-ci programs::bound",
                "--test-threads 1 --skip=x first --exact",
                Arguments {
                    filters: words("first"),
                    skipped: words("x"),
                    exact: true,
                    threads: threads(1),
                    ..plain()
                },
            ),
            (
                "atomos-ci programs::bound, two tests",
                "second first --exact",
                Arguments {
                    filters: words("second first"),
                    exact: true,
                    ..plain()
                },
            ),
        ];
        for (source, line, expected) in cases {
            assert_eq!(run_of(line), expected, "{source}: {line:?}");
        }
    }

    /// Verifies: REQ-TEST-854. Technique: partition (`-q` with and without a
    /// format). Oracle: specification (libtest's `parse_opts`: a format
    /// given decides, `-q` alone is terse).
    #[test]
    fn a_format_given_outweighs_quiet() {
        assert_eq!(run_of("-q --format pretty").format, Format::Pretty);
        assert_eq!(run_of("--format pretty -q").format, Format::Pretty);
        assert_eq!(run_of("-q --format terse").format, Format::Terse);
    }

    /// Verifies: REQ-TEST-854. Technique: partition (the option, its
    /// variable, both, neither). Oracle: specification (libtest reads
    /// `RUST_TEST_THREADS` where `--test-threads` is not given).
    #[test]
    fn the_variable_stands_for_the_thread_count_not_given() {
        let environment = |value: &str| Environment {
            posixly_correct: false,
            variables: [("RUST_TEST_THREADS".to_owned(), OsString::from(value))]
                .into_iter()
                .collect(),
        };
        let threads_of =
            |line: &str, environment: &Environment| match read_words(&words(line), environment) {
                Ok(Reading::Run(arguments)) => arguments.threads,
                other => panic!("{line:?} asks no run: {other:?}"),
            };
        assert_eq!(threads_of("", &environment("2")), threads(2));
        assert_eq!(
            threads_of("--test-threads 5", &environment("2")),
            threads(5)
        );
        assert_eq!(threads_of("", &Environment::default()), None);
        assert!(read_words(&[], &environment("0")).is_err());
    }

    /// Verifies: REQ-TEST-854. Technique: partition (`POSIXLY_CORRECT`
    /// set and not). Oracle: specification (libtest reads its options
    /// among the filters whatever the environment says; the CI's
    /// `verdict::alone` hands `NAME --exact --include-ignored`).
    #[test]
    fn the_options_are_read_among_the_filters_under_posixly_correct() {
        for posixly_correct in [false, true] {
            let environment = Environment {
                posixly_correct,
                ..Environment::default()
            };
            let Ok(Reading::Run(arguments)) =
                read_words(&words("alone --exact --include-ignored"), &environment)
            else {
                panic!("no run asked, POSIXLY_CORRECT {posixly_correct}");
            };
            assert_eq!(arguments.filters, [OsString::from("alone")]);
            assert!(arguments.exact);
            assert_eq!(arguments.ignored, Ignored::Included);
        }
    }

    /// Verifies: REQ-TEST-854. Technique: partition (each refusal libtest
    /// gives its options, and one of the grammar's own). Oracle:
    /// specification (libtest refuses `--ignored` with
    /// `--include-ignored`, a thread count of 0 and an unknown format; GNU's
    /// reader an unknown option).
    #[test]
    fn what_libtest_refuses_is_refused_with_the_usage_status() {
        for line in [
            "--ignored --include-ignored",
            "--test-threads 0",
            "--test-threads many",
            "--format json",
            "--test-threads",
            "--logfile x",
            "-Z unstable-options",
            "--color never",
            "--color=always",
            "--bench",
        ] {
            let refused = read_words(&words(line), &Environment::default()).expect_err(line);
            assert_eq!(refused.status, 2, "{line:?}");
        }
        let refused = read_words(
            &words("--ignored --include-ignored"),
            &Environment::default(),
        )
        .expect_err("a conflict");
        assert_eq!(
            refused.refusal,
            Refusal::Conflict("--ignored".to_owned(), "--include-ignored".to_owned())
        );
    }

    /// Verifies: REQ-TEST-854. Technique: partition (each value libtest's
    /// `--color` takes). Oracle: specification (decision 0156: the colours
    /// are atomos-output's one policy's, whose word is `NO_COLOR`; the
    /// refusal names it, in GNU's words).
    #[test]
    fn a_colour_asked_on_the_command_line_is_refused_naming_the_one_policy() {
        for value in ["auto", "always", "never"] {
            let refused = read_words(&words(&format!("--color {value}")), &Environment::default())
                .expect_err(value);
            let report = String::from_utf8_lossy(&refused.report(OsStr::new("t"))).into_owned();
            assert_eq!(
                report,
                format!(
                    "t: invalid argument '{value}' for '--color': the colours follow NO_COLOR, \
                     set and not empty for none, as every atomos program's do (decision 0156)\n\
                     Try 't --help' for more information.\n"
                )
            );
        }
    }

    /// Verifies: REQ-TEST-854. Technique: fault-injection (a value read
    /// again that does not read). Oracle: specification (detect and say:
    /// the model at odds with itself is a programming error named with its
    /// flag, never a default).
    #[test]
    #[should_panic(expected = "the reader took --test-threads as its type")]
    fn a_value_that_does_not_read_again_is_said_never_defaulted() {
        let _never: Option<NonZeroUsize> = read_again(
            Err(Unreadable::because("not a decimal number")),
            &TEST_THREADS,
        );
    }

    /// Verifies: REQ-TEST-854. Technique: partition (the help, the version).
    /// Oracle: specification (the reader answers `--help` and `--version`
    /// where they stand, the help naming every option).
    #[test]
    fn the_help_names_every_option_and_the_version_is_asked() {
        let Ok(Reading::Help(text)) = read_words(&words("--help"), &Environment::default()) else {
            panic!("no help");
        };
        assert!(
            text.starts_with("Usage: atomos-test-harness [OPTION]... [FILTER]...\n"),
            "{text}"
        );
        for option in [
            "--exact",
            "--ignored",
            "--include-ignored",
            "--list",
            "--nocapture",
            "--show-output",
            "--color=WHEN",
            "NO_COLOR",
            "-q, --quiet",
            "--format=FORMAT",
            "--test-threads=N",
            "--skip=FILTER",
            "RUST_TEST_THREADS",
        ] {
            assert!(text.contains(option), "{option} in {text}");
        }
        assert!(matches!(
            read_words(&words("--version"), &Environment::default()),
            Ok(Reading::Version)
        ));
    }

    /// Verifies: REQ-TEST-855. Technique: partition (no filter, a part, the
    /// whole name, a skip, a skip under `--exact`, an empty filter).
    /// Oracle: specification (libtest's `filter_tests`: a part of the name
    /// matches, the whole under `--exact`, `--skip` likewise).
    #[test]
    fn a_name_is_chosen_by_the_filters_and_left_by_the_skips() {
        let name = "module::a_test";
        let cases: [(&str, bool); 9] = [
            ("", true),
            ("a_te", true),
            ("other", false),
            ("a_te other", true),
            ("--exact a_te", false),
            ("--exact module::a_test", true),
            ("--skip a_te", false),
            ("--exact --skip a_te", true),
            ("--skip other", true),
        ];
        for (line, chosen) in cases {
            assert_eq!(run_of(line).chooses(name), chosen, "{line:?}");
        }
        let empty = Arguments {
            filters: vec![OsString::new()],
            ..plain()
        };
        assert!(
            empty.chooses(name),
            "an empty filter is a part of every name"
        );
        assert!(run_of("").chooses(""));
        assert!(!run_of("x").chooses(""));
    }

    /// A word of a test program's command line: an option of libtest's,
    /// a value one takes, or a name's part.
    fn word() -> impl Strategy<Value = OsString> {
        prop_oneof![
            proptest::sample::select(vec![
                "--exact",
                "--ignored",
                "--include-ignored",
                "--list",
                "--nocapture",
                "-q",
                "--format",
                "terse",
                "--test-threads",
                "2",
                "0",
                "--skip",
                "--",
                "-",
            ])
            .prop_map(OsString::from),
            "[a-z_:]{0,4}".prop_map(OsString::from),
        ]
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-854, REQ-TEST-855. Technique: property.
        /// Oracle: invariant -- any words are read or refused, never a
        /// panic; where a run is read, a name is chosen exactly where
        /// `str`'s own matching says: held by a filter, or by none given,
        /// whole under `--exact`, and held by no skip.
        #[test]
        fn any_words_are_read_or_refused_and_a_run_chooses_as_str_matches(
            words in proptest::collection::vec(word(), 0..8),
            name in "[a-z_:]{0,8}",
        ) {
            if let Ok(Reading::Run(arguments)) = read_words(&words, &Environment::default()) {
                let text = |word: &OsString| word.to_str().map(str::to_owned);
                let filters: Vec<String> = arguments.filters.iter().filter_map(text).collect();
                let skipped: Vec<String> = arguments.skipped.iter().filter_map(text).collect();
                let holds = |filter: &String| {
                    if arguments.exact { name == *filter } else { name.contains(filter.as_str()) }
                };
                let chosen = (filters.is_empty() || filters.iter().any(holds))
                    && !skipped.iter().any(holds);
                proptest::prop_assert_eq!(arguments.chooses(&name), chosen);
            }
        }
    }

    /// Verifies: REQ-TEST-854. Technique: partition (whether the list is
    /// asked). Oracle: specification (`--list` asks a list).
    #[test]
    fn a_list_is_said_to_the_target() {
        assert!(run_of("--list").lists());
        assert!(!run_of("first").lists());
    }
}
