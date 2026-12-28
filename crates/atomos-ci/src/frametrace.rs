// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask trace`, `animation`, `latency` and `frame`: the fluidity
//! harness of the atomos Desktop (roadmap M22.31, decision 0225), as the
//! desktop's QEMU suites and a person run it. Its commands are declared
//! here in the tree of `cargo xtask` ([`crate::task::grammar`]); what each
//! does, and the exit status it ends with, is `atomos-frametrace`'s
//! ([`atomos_frametrace::command`]).
//!
//! In the guest, as root, it records -- `trace create`, `trace add`,
//! `trace write` -- and on the host it judges: `animation verify`,
//! `latency verify`, `trace verify` and `frame verify`. The exit status is
//! the harness's: 0 passed, 1 failed, 2 its input was wrong, and 75
//! (`EX_TEMPFAIL`) the host was too noisy to say anything, so that the job
//! runs again; a command line the tree refuses ends with the reader's 3.
//! It reads no repository, so that the one program copied into a test
//! guest records there.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::ExitCode;

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, FromArgument, Invocation, Kind, Operand, Relation,
    Unreadable,
};
use atomos_frametrace::batch::Policy;
use atomos_frametrace::command::{self, WRONG};
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::run::Settings;
use atomos_frametrace::tracefs;
use atomos_output::Output;

use crate::task::grammar::{AGAIN, DONE, FAILED, OUTPUT, PARTLY, USAGE};
use crate::task::{self, Misread};

/// What the recorder's commands exit with: 0 done, 2 tracefs or the file
/// could not be read or written, 3 the command line refused.
static RECORDER_EXITS: &[&Exit] = &[&DONE, &PARTLY, &USAGE];

/// What the judges exit with: 0 passed, 1 failed, 2 the input was wrong,
/// 3 the command line refused, 75 too noisy: run again.
static JUDGES_EXITS: &[&Exit] = &[&DONE, &FAILED, &PARTLY, &USAGE, &AGAIN];

/// `--tracefs`: where tracefs is mounted.
static TRACEFS: Flag = Flag::long("tracefs", "where tracefs is mounted")
    .takes(Argument::new("DIRECTORY", Kind::Path))
    .default(tracefs::ROOT);

/// `--buffer-kib`: the trace's buffer per CPU ([`tracefs::BUFFER_KIB`]).
static BUFFER_KIB: Flag = Flag::long("buffer-kib", "the trace's buffer per CPU, in KiB")
    .takes(Argument::new("COUNT", Kind::Number).read_as::<u32>())
    .default("65536");

/// `--trigger`: a reference animation asked for, by its name.
static TRIGGER: Flag = Flag::long(
    "trigger",
    "mark a reference animation asked for, by its name: 1 to 64 lower-case letters, digits and \
     hyphens",
)
.takes(Argument::new("NAME", Kind::Text).read_as::<Trigger>());

/// `--input`: the kind of input marked, or measured.
static INPUT: Flag =
    Flag::long("input", "the kind of input injected").takes(Argument::choice::<InputKind>("KIND"));

/// `--duration-ms`: how long the animation takes from its trigger.
static DURATION_MS: Flag = Flag::long(
    "duration-ms",
    "how long the animation takes from its trigger, in milliseconds: every blank in that time \
     without a new frame is dropped",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<u32>());

/// `--refresh-millihertz`: the mode's refresh rate.
static REFRESH_MILLIHERTZ: Flag = Flag::long(
    "refresh-millihertz",
    "the mode's refresh rate, in millihertz, which the blanks keep to a microsecond",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<u32>());

/// `--slack-baseline-us`: the last release's median slack.
static SLACK_BASELINE_US: Flag = Flag::long(
    "slack-baseline-us",
    "the last release's median slack, in microseconds, which the batch's may pass by a \
     millisecond at the most",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<u32>());

/// `--recorded`: dropped frames said, not failed.
static RECORDED: Flag = Flag::long(
    "recorded",
    "say dropped frames and fail on none (120 Hz until calibrated)",
);

/// `--records`: the compositor's frame records.
static RECORDS: Flag = Flag::long(
    "records",
    "the compositor's frame records, a JSON object a line",
)
.takes(Argument::new("FILE", Kind::Path));

/// One trace.
const ONE_TRACE: Operand = Operand::new(
    Argument::new("TRACE", Kind::Path),
    Arity::One,
    "a trace the harness wrote",
);

/// The traces of a batch.
const TRACES: Operand = Operand::new(
    Argument::new("TRACE", Kind::Path),
    Arity::Some,
    "a trace of one run",
);

/// `trace create`: the kernel's trace of the display set up and started.
pub static TRACE_CREATE: Command = Command {
    description: "In the guest, as root: the trace's events and probes set, its buffer sized and \
                  emptied, and the trace started, the start marked.",
    flags: &[&TRACEFS, &BUFFER_KIB],
    exits: RECORDER_EXITS,
    ..Command::named(
        "create",
        "Set up and start the kernel's trace of the display",
    )
};

/// `trace add`: a moment marked in the trace.
pub static TRACE_ADD: Command = Command {
    description: "In the guest, as root: --trigger marks a reference animation asked for, \
                  --input an input injected.",
    flags: &[&TRACEFS, &TRIGGER, &INPUT],
    relations: &[
        Relation::Conflicts(&TRIGGER, &INPUT),
        Relation::AtLeastOne(&[&TRIGGER, &INPUT]),
    ],
    exits: RECORDER_EXITS,
    ..Command::named(
        "add",
        "Mark a moment in the trace: an animation asked for, or an input",
    )
};

/// `trace write`: the trace stopped, written out, and what `create` set
/// taken away.
pub static TRACE_WRITE: Command = Command {
    description: "In the guest, as root: the trace is kept where -o names, and what create set \
                  is taken away even where something failed.",
    flags: &[&TRACEFS, &OUTPUT],
    relations: &[Relation::AtLeastOne(&[&OUTPUT])],
    exits: RECORDER_EXITS,
    ..Command::named(
        "write",
        "Stop the trace, write it out, and take away what create set",
    )
};

/// `trace verify`: a trace of a stretch of idle held to no flip at all.
pub static TRACE_VERIFY: Command = Command {
    operands: &[ONE_TRACE],
    exits: JUDGES_EXITS,
    ..Command::named(
        "verify",
        "Hold a trace of a stretch of idle to no flip at all",
    )
};

/// The noun `trace`.
pub static TRACE: Command = Command {
    commands: &[&TRACE_CREATE, &TRACE_ADD, &TRACE_WRITE, &TRACE_VERIFY],
    ..Command::named(
        "trace",
        "The kernel's trace of the display, recorded in a guest",
    )
};

/// `animation verify`: the runs of one reference animation judged.
pub static ANIMATION_VERIFY: Command = Command {
    flags: &[
        &DURATION_MS,
        &REFRESH_MILLIHERTZ,
        &SLACK_BASELINE_US,
        &RECORDED,
    ],
    operands: &[TRACES],
    relations: &[Relation::AtLeastOne(&[&DURATION_MS])],
    exits: JUDGES_EXITS,
    ..Command::named(
        "verify",
        "Judge the runs of one reference animation, a trace each",
    )
};

/// The noun `animation`.
pub static ANIMATION: Command = Command {
    commands: &[&ANIMATION_VERIFY],
    ..Command::named("animation", "A reference animation's runs")
};

/// `latency verify`: input to latch over the inputs marked.
pub static LATENCY_VERIFY: Command = Command {
    flags: &[&INPUT],
    operands: &[TRACES],
    relations: &[Relation::AtLeastOne(&[&INPUT])],
    exits: JUDGES_EXITS,
    ..Command::named(
        "verify",
        "Judge input to latch over the inputs the traces marked",
    )
};

/// The noun `latency`.
pub static LATENCY: Command = Command {
    commands: &[&LATENCY_VERIFY],
    ..Command::named("latency", "Input to latch, over the inputs marked")
};

/// `frame verify`: the compositor's frame records held to the trace.
pub static FRAME_VERIFY: Command = Command {
    flags: &[&RECORDS],
    operands: &[ONE_TRACE],
    relations: &[Relation::AtLeastOne(&[&RECORDS])],
    exits: JUDGES_EXITS,
    ..Command::named(
        "verify",
        "Hold the compositor's frame records to the trace of their run",
    )
};

/// The noun `frame`.
pub static FRAME: Command = Command {
    commands: &[&FRAME_VERIFY],
    ..Command::named("frame", "The compositor's frame records")
};

/// The kind of input a mark names or a latency is measured over, as the
/// command line names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    /// A key.
    Key,
    /// A pointer's motion.
    Motion,
}

atomos_arguments::choice!(InputKind { ["key"] => Key, ["motion"] => Motion });

impl From<InputKind> for Input {
    fn from(kind: InputKind) -> Self {
        match kind {
            InputKind::Key => Self::Key,
            InputKind::Motion => Self::Motion,
        }
    }
}

/// A trigger's mark, its name held to what a mark may carry where the
/// command line is read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Trigger(Marker);

impl FromArgument for Trigger {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let name = word
            .to_str()
            .ok_or_else(|| Unreadable::because("not UTF-8"))?;
        Marker::trigger(name)
            .map(Self)
            .map_err(|error| Unreadable::because(atomos_error::said(&error)))
    }
}

/// A command of the harness, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// Set the kernel's trace of the display up and start it.
    Start {
        /// Where tracefs is mounted.
        tracefs: PathBuf,
        /// The buffer per CPU, in KiB.
        buffer_kib: u32,
    },
    /// Mark a moment in the trace.
    Mark {
        /// Where tracefs is mounted.
        tracefs: PathBuf,
        /// What is marked.
        marker: Marker,
    },
    /// Stop the trace, write it into a file and take away what `create`
    /// set.
    Stop {
        /// Where tracefs is mounted.
        tracefs: PathBuf,
        /// The file the trace is written into.
        into: PathBuf,
    },
    /// Judge the runs of one reference animation, a trace each.
    Judge {
        /// The traces.
        traces: Vec<PathBuf>,
        /// The animation's duration from its trigger, and the mode's
        /// refresh rate if it is named.
        settings: Settings,
        /// Whether a dropped frame fails the batch.
        policy: Policy,
        /// The last release's median slack, which the batch's may pass by
        /// a millisecond at the most.
        slack_baseline_ns: Option<i64>,
    },
    /// Measure input to latch over the inputs marked in the traces.
    Latency {
        /// The traces.
        traces: Vec<PathBuf>,
        /// The kind of input.
        input: Input,
    },
    /// Count the flips of a stretch of idle.
    Idle {
        /// The trace.
        trace: PathBuf,
    },
    /// Hold the compositor's frame records to the trace of the same run.
    Compare {
        /// The trace.
        trace: PathBuf,
        /// The records, one JSON object a line.
        records: PathBuf,
    },
}

/// The task `invocation` names, one of this module's commands.
///
/// # Errors
///
/// [`Misread`]: the tree and the reading disagree.
pub fn asked(invocation: &Invocation) -> Result<Task, Misread> {
    let command = invocation.command();
    let tracefs = || task::required::<PathBuf>(invocation, &TRACEFS);
    Ok(if std::ptr::eq(command, &raw const TRACE_CREATE) {
        Task::Start {
            tracefs: tracefs()?,
            buffer_kib: task::required(invocation, &BUFFER_KIB)?,
        }
    } else if std::ptr::eq(command, &raw const TRACE_ADD) {
        let marker = match task::optional::<Trigger>(invocation, &TRIGGER)? {
            Some(Trigger(marker)) => marker,
            None => Marker::Input(task::required::<InputKind>(invocation, &INPUT)?.into()),
        };
        Task::Mark {
            tracefs: tracefs()?,
            marker,
        }
    } else if std::ptr::eq(command, &raw const TRACE_WRITE) {
        Task::Stop {
            tracefs: tracefs()?,
            into: task::required(invocation, &OUTPUT)?,
        }
    } else if std::ptr::eq(command, &raw const TRACE_VERIFY) {
        Task::Idle {
            trace: task::operand(invocation, 0)?,
        }
    } else if std::ptr::eq(command, &raw const ANIMATION_VERIFY) {
        let duration_ms: u32 = task::required(invocation, &DURATION_MS)?;
        Task::Judge {
            traces: task::operands(invocation, 0)?,
            settings: Settings {
                refresh_millihertz: task::optional(invocation, &REFRESH_MILLIHERTZ)?,
                ..Settings::lasting(i64::from(duration_ms) * 1_000_000)
            },
            policy: if invocation.flag(&RECORDED) {
                Policy::Recorded
            } else {
                Policy::Gated
            },
            slack_baseline_ns: task::optional::<u32>(invocation, &SLACK_BASELINE_US)?
                .map(|us| i64::from(us) * 1000),
        }
    } else if std::ptr::eq(command, &raw const LATENCY_VERIFY) {
        Task::Latency {
            traces: task::operands(invocation, 0)?,
            input: task::required::<InputKind>(invocation, &INPUT)?.into(),
        }
    } else {
        // `frame verify`, the last command of this module's tree.
        Task::Compare {
            trace: task::operand(invocation, 0)?,
            records: task::required(invocation, &RECORDS)?,
        }
    })
}

/// `task` run: the harness's exit status.
///
/// # Errors
///
/// What the harness could not do, or what it was given that is wrong.
fn ran(task: Task, output: &Output) -> Result<u8, command::Error> {
    match task {
        Task::Start {
            tracefs,
            buffer_kib,
        } => command::start(&tracefs, buffer_kib),
        Task::Mark { tracefs, marker } => command::mark(&tracefs, &marker),
        Task::Stop { tracefs, into } => command::stop(&tracefs, &into),
        Task::Judge {
            traces,
            settings,
            policy,
            slack_baseline_ns,
        } => command::judge(&traces, &settings, policy, slack_baseline_ns, output),
        Task::Latency { traces, input } => command::latency(&traces, input, output),
        Task::Idle { trace } => command::idle(&trace, output),
        Task::Compare { trace, records } => command::compare(&trace, &records, output),
    }
}

/// A command of the harness, as the tree read it: the harness's exit
/// status, an error said as it is and ending with 2, the harness's status
/// for input that is wrong.
pub(crate) fn run(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = task::output(invocation);
    output.listen();
    let asked = asked(invocation)?;
    Ok(match ran(asked, &output) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::from(WRONG)
        }
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use atomos_arguments::{Asked, Choice, Environment, Error, Refusal, Why};
    use atomos_frametrace::batch::Policy;
    use atomos_frametrace::marker::{Input, Marker};
    use atomos_frametrace::run::Settings;
    use atomos_frametrace::tracefs;

    use super::{InputKind, Task, Trigger, asked};
    use crate::task::grammar::{PROGRAM, VERBOSE};

    /// Verifies: CLI-021, a trigger's mark. Technique: error guessing -- a
    /// word that is no text. Oracle: specification (a mark's name is UTF-8,
    /// as the trace writes it).
    #[test]
    fn a_trigger_that_is_no_text_is_refused() {
        use std::os::unix::ffi::OsStrExt;

        use atomos_arguments::FromArgument;
        assert!(Trigger::from_argument(std::ffi::OsStr::from_bytes(b"frame\xff")).is_err());
    }

    /// `words`, after the program's name, read by the tree of `cargo
    /// xtask`: the task this module's handler reads of them, or the
    /// refusal.
    fn read(words: &[&str]) -> Result<Task, Error> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(&PROGRAM, &words, &Environment::default())? {
            Asked::Run(invocation) => {
                Ok(asked(&invocation)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
            }
            other => panic!("{words:?} asked {other:?}"),
        }
    }

    /// The refusal of `words`, with the usage status.
    fn refused(words: &[&str]) -> Refusal {
        match read(words) {
            Err(error) => {
                assert_eq!(error.status, 3, "{words:?}");
                error.refusal
            }
            Ok(task) => panic!("{words:?} read as {task:?}"),
        }
    }

    /// Verifies: REQ-ARG-6, the tree of `cargo xtask trace` (decision
    /// 0285). Technique: partition (each recorder's command, each flag
    /// given and left out). Oracle: specification (tracefs where the
    /// kernel mounts it and the buffer of [`tracefs::BUFFER_KIB`] where
    /// they are not named; a mark of a trigger or of an input).
    #[test]
    fn the_recorders_commands_read_with_tracefs_where_the_kernel_mounts_it() {
        let root = PathBuf::from(tracefs::ROOT);
        assert_eq!(
            read(&["trace", "create"]).ok(),
            Some(Task::Start {
                tracefs: root.clone(),
                buffer_kib: tracefs::BUFFER_KIB,
            })
        );
        assert_eq!(
            read(&["trace", "create", "--buffer-kib", "64", "--tracefs", "/t"]).ok(),
            Some(Task::Start {
                tracefs: PathBuf::from("/t"),
                buffer_kib: 64,
            })
        );
        assert_eq!(
            read(&["trace", "add", "--trigger", "workspace-switch"]).ok(),
            Some(Task::Mark {
                tracefs: root.clone(),
                marker: Marker::Trigger("workspace-switch".to_owned()),
            })
        );
        assert_eq!(
            read(&["trace", "add", "--input", "motion", "--tracefs", "/t"]).ok(),
            Some(Task::Mark {
                tracefs: PathBuf::from("/t"),
                marker: Marker::Input(Input::Motion),
            })
        );
        assert_eq!(
            read(&["trace", "write", "-o", "run.trace"]).ok(),
            Some(Task::Stop {
                tracefs: root,
                into: PathBuf::from("run.trace"),
            })
        );
    }

    /// Verifies: REQ-ARG-6, the trees of `animation`, `latency`, `trace
    /// verify` and `frame` (decision 0285). Technique: partition (each
    /// judge, its options before and after its operands, each optional
    /// flag given and left out), boundary (a duration of 0 and of
    /// `u32::MAX`). Oracle: specification (the duration and slack in
    /// nanoseconds, gated unless --recorded).
    #[test]
    fn the_judges_commands_read_with_their_options_anywhere() {
        assert_eq!(
            read(&[
                "animation",
                "verify",
                "a.trace",
                "--duration-ms",
                "334",
                "b.trace"
            ])
            .ok(),
            Some(Task::Judge {
                traces: vec![PathBuf::from("a.trace"), PathBuf::from("b.trace")],
                settings: Settings::lasting(334_000_000),
                policy: Policy::Gated,
                slack_baseline_ns: None,
            })
        );
        assert_eq!(
            read(&[
                "animation",
                "verify",
                "--recorded",
                "--refresh-millihertz",
                "120000",
                "--slack-baseline-us",
                "250",
                "--duration-ms",
                "105",
                "a.trace",
            ])
            .ok(),
            Some(Task::Judge {
                traces: vec![PathBuf::from("a.trace")],
                settings: Settings {
                    refresh_millihertz: Some(120_000),
                    ..Settings::lasting(105_000_000)
                },
                policy: Policy::Recorded,
                slack_baseline_ns: Some(250_000),
            })
        );
        for (word, nanoseconds) in [("0", 0), ("4294967295", 4_294_967_295_000_000)] {
            assert!(matches!(
                read(&["animation", "verify", "--duration-ms", word, "a"]),
                Ok(Task::Judge { settings, .. }) if settings == Settings::lasting(nanoseconds)
            ));
        }
        assert_eq!(
            read(&["latency", "verify", "a.trace", "--input", "key"]).ok(),
            Some(Task::Latency {
                traces: vec![PathBuf::from("a.trace")],
                input: Input::Key,
            })
        );
        assert_eq!(
            read(&["trace", "verify", "a.trace"]).ok(),
            Some(Task::Idle {
                trace: PathBuf::from("a.trace"),
            })
        );
        assert_eq!(
            read(&["frame", "verify", "--records", "r.jsonl", "a.trace"]).ok(),
            Some(Task::Compare {
                trace: PathBuf::from("a.trace"),
                records: PathBuf::from("r.jsonl"),
            })
        );
    }

    /// Verifies: REQ-ARG-3, REQ-ARG-6 (decision 0285: -v global, --help
    /// every command's). Technique: partition. Oracle: specification.
    #[test]
    fn verbose_is_the_roots_and_help_every_commands() {
        let words =
            |words: &[&str]| -> Vec<OsString> { words.iter().map(OsString::from).collect() };
        for (line, verbose) in [
            (&["-v", "trace", "verify", "a"][..], true),
            (&["trace", "verify", "a", "--verbose"][..], true),
            (&["trace", "verify", "a"][..], false),
        ] {
            match atomos_arguments::read(&PROGRAM, &words(line), &Environment::default()) {
                Ok(Asked::Run(invocation)) => {
                    assert_eq!(invocation.flag(&VERBOSE), verbose, "{line:?}");
                }
                other => panic!("{line:?}: {other:?}"),
            }
        }
        for line in [
            &["trace", "--help"][..],
            &["animation", "verify", "--help"][..],
            &["trace", "add", "--help", "--trigger"][..],
        ] {
            assert!(
                matches!(
                    atomos_arguments::read(&PROGRAM, &words(line), &Environment::default()),
                    Ok(Asked::Help(_))
                ),
                "{line:?}"
            );
        }
    }

    /// Verifies: REQ-ARG-6, the relations and checks of the harness's
    /// tree. Technique: partition (a refusal of each kind: a flag the
    /// command does not take, a number out of its type, a missing flag, a
    /// conflict, a word of no choice, a missing and an extra operand, a
    /// trigger's name no mark can carry). Oracle: specification (GNU's
    /// refusals, the usage status 3).
    #[test]
    fn a_command_line_that_does_not_read_is_refused_with_what_is_wrong() {
        assert!(matches!(
            refused(&["trace", "record"]),
            Refusal::UnknownCommand { .. }
        ));
        assert!(matches!(
            refused(&["trace", "create", "now"]),
            Refusal::ExtraOperand(_)
        ));
        assert!(matches!(
            refused(&["trace", "create", "-o", "x"]),
            Refusal::Scan(_)
        ));
        for out_of_range in ["-1", "4294967296", ""] {
            assert!(
                matches!(
                    refused(&["trace", "create", "--buffer-kib", out_of_range]),
                    Refusal::InvalidArgument { ref of, .. } if of == "--buffer-kib"
                ),
                "{out_of_range:?}"
            );
        }
        assert_eq!(
            refused(&["trace", "write"]),
            Refusal::Missing(vec!["--output".to_owned()])
        );
        assert!(matches!(
            refused(&["trace", "write", "-o", "a", "b"]),
            Refusal::ExtraOperand(_)
        ));
        assert_eq!(
            refused(&["trace", "add"]),
            Refusal::Missing(vec!["--trigger".to_owned(), "--input".to_owned()])
        );
        assert_eq!(
            refused(&["trace", "add", "--trigger", "a", "--input", "key"]),
            Refusal::Conflict("--trigger".to_owned(), "--input".to_owned())
        );
        assert!(matches!(
            refused(&["trace", "add", "--trigger", "Two Words"]),
            Refusal::InvalidArgument {
                why: Why::Unreadable(_),
                ..
            }
        ));
        assert!(matches!(
            refused(&["trace", "add", "--input", "wheel"]),
            Refusal::InvalidArgument {
                why: Why::Choices {
                    ambiguous: false,
                    ..
                },
                ..
            }
        ));
        assert_eq!(
            refused(&["animation", "verify", "a.trace"]),
            Refusal::Missing(vec!["--duration-ms".to_owned()])
        );
        assert_eq!(
            refused(&["animation", "verify", "--duration-ms", "334"]),
            Refusal::MissingOperand("TRACE")
        );
        assert_eq!(
            refused(&["latency", "verify", "a.trace"]),
            Refusal::Missing(vec!["--input".to_owned()])
        );
        assert_eq!(
            refused(&["trace", "verify"]),
            Refusal::MissingOperand("TRACE")
        );
        assert!(matches!(
            refused(&["trace", "verify", "a", "b"]),
            Refusal::ExtraOperand(_)
        ));
        assert_eq!(
            refused(&["frame", "verify", "a.trace"]),
            Refusal::Missing(vec!["--records".to_owned()])
        );
    }

    /// Verifies: REQ-ARG-4 (one word a value). Technique: exhaustive (both
    /// kinds of input). Oracle: specification (the words the harness's
    /// marks write, `Input`'s own reading of them).
    #[test]
    fn an_inputs_words_are_the_harnesss() {
        for (words, kind) in InputKind::NAMES.iter().zip(InputKind::VALUES) {
            assert_eq!(
                words.first().and_then(|word| word.parse::<Input>().ok()),
                Some(Input::from(*kind))
            );
        }
        assert_eq!(InputKind::VALUES.len(), 2);
    }
}
