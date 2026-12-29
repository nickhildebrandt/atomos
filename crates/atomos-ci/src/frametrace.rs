// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask frametrace`: the fluidity harness of the atomos Desktop
//! (roadmap M22.31, decision 0225), as the desktop's QEMU suites and a
//! person run it. Its grammar is here; what each command does, and the
//! exit status it ends with, is `atomos-frametrace`'s
//! ([`atomos_frametrace::command`]).
//!
//! In the guest, as root, it records -- `start`, `mark`, `stop` -- and on
//! the host it judges: `judge`, `latency`, `idle`, `compare`. The exit
//! status is the harness's: 0 passed, 1 failed, 2 the command or its input
//! was wrong, and 75 (`EX_TEMPFAIL`) the host was too noisy to say
//! anything, so that the job runs again. It reads no repository, so that
//! the one program copied into a test guest records there.

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_frametrace::batch::Policy;
use atomos_frametrace::command::{self, WRONG};
use atomos_frametrace::marker::{self, Input, Marker};
use atomos_frametrace::run::Settings;
use atomos_frametrace::tracefs;
use atomos_output::Output;

/// What `cargo xtask frametrace help` says.
pub const USAGE: &str = "\
usage: cargo xtask frametrace [-v|--verbose] <command> ...

commands, in the guest as root:
  start [--tracefs <dir>] [--buffer-kib <n>]
                     the kernel's trace of the display set up and started: tracefs where
                     the kernel mounts it unless named, the buffer per CPU in KiB
  mark [--tracefs <dir>] trigger <name> | input key|motion
                     a moment marked in the trace: a reference animation asked for, its
                     name 1 to 64 lower-case letters, digits and hyphens, or an input injected
  stop [--tracefs <dir>] --into <file>
                     the trace stopped, written into the file, and what start set taken away
commands, on the host:
  judge --duration-ms <n> [--refresh-millihertz <n>] [--recorded] [--slack-baseline-us <n>] <trace>...
                     the runs of one reference animation, a trace each:
                     --duration-ms, how long it takes from its trigger: every blank in that
                       time without a new frame is dropped
                     --refresh-millihertz, the mode's rate, which the blanks keep to a microsecond
                     --recorded, dropped frames said and not failed (120 Hz until calibrated)
                     --slack-baseline-us, the last release's median slack, which the batch's
                       may pass by a millisecond at the most
  latency --input key|motion <trace>...
                     input to latch, over the inputs marked in the traces
  idle <trace>       the flips of a stretch of idle, which must be none
  compare <trace> <records>
                     the compositor's frame records, a JSON object a line, held to the trace
                     of the same run
options of every command:
  -v, --verbose      everything each step logs, between the steps
  -h, --help         this, as help and help <command> say it

exit: 0 passed, 1 failed, 2 the command or its input was wrong, 75 too noisy: run again
";

/// The commands, by the words they are named with.
const COMMANDS: [&str; 7] = [
    "start", "mark", "stop", "judge", "latency", "idle", "compare",
];

/// A command line of the harness, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The command.
    pub task: Task,
    /// Whether everything each step logs is shown (`--verbose`).
    pub verbose: bool,
}

/// A command of the harness, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// What `help` asks: the usage.
    Help,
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
    /// Stop the trace, write it into a file and take away what `start`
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

/// Why a command line of the harness does not read: a usage error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No command.
    #[error("frametrace names no command (start, mark, stop, judge, latency, idle or compare)")]
    NoCommand,
    /// A command that is none.
    #[error("unknown frametrace command: {0}")]
    Command(String),
    /// An option, or a word, that the command does not take, or takes once.
    #[error("frametrace {command} does not take {word}")]
    Word {
        /// The command.
        command: &'static str,
        /// The word.
        word: String,
    },
    /// An option with nothing after it.
    #[error("{0} names nothing")]
    NoValue(&'static str),
    /// An option whose value is no number of its range.
    #[error("{option} takes a whole number from 0 to {}, not {value}", u32::MAX)]
    Number {
        /// The option.
        option: &'static str,
        /// What it was given.
        value: String,
    },
    /// What a command must be given, missing.
    #[error("frametrace {command} needs {what}")]
    Missing {
        /// The command.
        command: &'static str,
        /// What it needs.
        what: &'static str,
    },
    /// An input that is none.
    #[error("an input is key or motion, not {0}")]
    Input(String),
    /// A trigger's name a mark cannot carry.
    #[error(transparent)]
    Trigger(#[from] marker::Error),
}

/// The words after a command: its options' values, its flags, and the
/// rest in their order.
struct Words {
    /// The options given, each with its value.
    values: Vec<(&'static str, String)>,
    /// The flags given.
    flags: Vec<&'static str>,
    /// The words that are no option.
    rest: Vec<String>,
}

impl Words {
    /// `arguments` read for `command`, which takes the options `options`,
    /// each once with a value, and the flags `flags`, each once.
    fn read(
        command: &'static str,
        arguments: &[String],
        options: &[&'static str],
        flags: &[&'static str],
    ) -> Result<Self, Error> {
        let mut words = Self {
            values: Vec::new(),
            flags: Vec::new(),
            rest: Vec::new(),
        };
        let mut given = arguments.iter();
        while let Some(word) = given.next() {
            let unread = || Error::Word {
                command,
                word: word.clone(),
            };
            if !word.starts_with("--") {
                words.rest.push(word.clone());
            } else if let Some(option) = options.iter().find(|option| *option == word) {
                if words.values.iter().any(|(named, _)| named == option) {
                    return Err(unread());
                }
                let value = given.next().ok_or(Error::NoValue(option))?;
                words.values.push((option, value.clone()));
            } else if let Some(flag) = flags.iter().find(|flag| *flag == word) {
                if words.flags.contains(flag) {
                    return Err(unread());
                }
                words.flags.push(flag);
            } else {
                return Err(unread());
            }
        }
        Ok(words)
    }

    /// The value of `option`, if it was given.
    fn value(&self, option: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(named, _)| *named == option)
            .map(|(_, value)| value.as_str())
    }

    /// The number `option` was given, if it was.
    fn number(&self, option: &'static str) -> Result<Option<u32>, Error> {
        self.value(option)
            .map(|value| {
                value.parse().map_err(|_| Error::Number {
                    option,
                    value: value.to_owned(),
                })
            })
            .transpose()
    }

    /// Where tracefs is mounted: `--tracefs`, or where the kernel mounts it.
    fn tracefs(&self) -> PathBuf {
        PathBuf::from(self.value("--tracefs").unwrap_or(tracefs::ROOT))
    }

    /// The words that are no option, none of which `command` takes.
    fn none(&self, command: &'static str) -> Result<(), Error> {
        match self.rest.first() {
            Some(word) => Err(Error::Word {
                command,
                word: word.clone(),
            }),
            None => Ok(()),
        }
    }

    /// The words that are no option, as `command`'s traces: one at least.
    fn traces(&self, command: &'static str) -> Result<Vec<PathBuf>, Error> {
        if self.rest.is_empty() {
            return Err(Error::Missing {
                command,
                what: "a trace at least",
            });
        }
        Ok(self.rest.iter().map(PathBuf::from).collect())
    }

    /// The words that are no option, as exactly as many paths as `what`
    /// names.
    fn paths<const N: usize>(
        &self,
        command: &'static str,
        what: &'static str,
    ) -> Result<[PathBuf; N], Error> {
        if let Some(word) = self.rest.get(N) {
            return Err(Error::Word {
                command,
                word: word.clone(),
            });
        }
        let paths: Vec<PathBuf> = self.rest.iter().map(PathBuf::from).collect();
        paths
            .try_into()
            .map_err(|_| Error::Missing { command, what })
    }
}

/// The input `word` names: `key` or `motion`.
fn input(word: &str) -> Result<Input, Error> {
    word.parse().map_err(|_| Error::Input(word.to_owned()))
}

/// The marker `words` name: `trigger <name>` or `input key|motion`.
fn marker(words: &[String]) -> Result<Marker, Error> {
    let missing = |what| Error::Missing {
        command: "mark",
        what,
    };
    match words {
        [] => Err(missing("trigger <name> or input key|motion")),
        [kind] if kind == "trigger" => Err(missing("the trigger's name after trigger")),
        [kind] if kind == "input" => Err(missing("key or motion after input")),
        [kind, name] if kind == "trigger" => Ok(Marker::trigger(name)?),
        [kind, word] if kind == "input" => Ok(Marker::Input(input(word)?)),
        [kind, _, word, ..] if kind == "trigger" || kind == "input" => Err(Error::Word {
            command: "mark",
            word: word.clone(),
        }),
        [word, ..] => Err(Error::Word {
            command: "mark",
            word: word.clone(),
        }),
    }
}

/// `judge`'s words read.
fn judged(words: &Words) -> Result<Task, Error> {
    let duration_ms = words.number("--duration-ms")?.ok_or(Error::Missing {
        command: "judge",
        what: "--duration-ms <n>, the animation's duration from its trigger",
    })?;
    Ok(Task::Judge {
        traces: words.traces("judge")?,
        settings: Settings {
            refresh_millihertz: words.number("--refresh-millihertz")?,
            ..Settings::lasting(i64::from(duration_ms) * 1_000_000)
        },
        policy: if words.flags.contains(&"--recorded") {
            Policy::Recorded
        } else {
            Policy::Gated
        },
        slack_baseline_ns: words
            .number("--slack-baseline-us")?
            .map(|us| i64::from(us) * 1000),
    })
}

/// The command `command` names, its words `rest` read.
fn read_task(command: &str, rest: &[String]) -> Result<Task, Error> {
    match command {
        "start" => {
            let words = Words::read("start", rest, &["--tracefs", "--buffer-kib"], &[])?;
            words.none("start")?;
            Ok(Task::Start {
                tracefs: words.tracefs(),
                buffer_kib: words.number("--buffer-kib")?.unwrap_or(tracefs::BUFFER_KIB),
            })
        }
        "mark" => {
            let words = Words::read("mark", rest, &["--tracefs"], &[])?;
            Ok(Task::Mark {
                tracefs: words.tracefs(),
                marker: marker(&words.rest)?,
            })
        }
        "stop" => {
            let words = Words::read("stop", rest, &["--tracefs", "--into"], &[])?;
            words.none("stop")?;
            let into = words.value("--into").ok_or(Error::Missing {
                command: "stop",
                what: "--into <file>",
            })?;
            Ok(Task::Stop {
                tracefs: words.tracefs(),
                into: PathBuf::from(into),
            })
        }
        "judge" => judged(&Words::read(
            "judge",
            rest,
            &[
                "--duration-ms",
                "--refresh-millihertz",
                "--slack-baseline-us",
            ],
            &["--recorded"],
        )?),
        "latency" => {
            let words = Words::read("latency", rest, &["--input"], &[])?;
            let word = words.value("--input").ok_or(Error::Missing {
                command: "latency",
                what: "--input key|motion",
            })?;
            Ok(Task::Latency {
                traces: words.traces("latency")?,
                input: input(word)?,
            })
        }
        "idle" => {
            let [trace] = Words::read("idle", rest, &[], &[])?.paths("idle", "a trace")?;
            Ok(Task::Idle { trace })
        }
        "compare" => {
            let [trace, records] = Words::read("compare", rest, &[], &[])?
                .paths("compare", "a trace and the compositor's frame records")?;
            Ok(Task::Compare { trace, records })
        }
        other => Err(Error::Command(other.to_owned())),
    }
}

/// Whether `word` asks for everything each step logs.
fn is_verbose(word: &str) -> bool {
    matches!(word, "-v" | "--verbose")
}

/// Whether `word` asks for the usage.
fn is_help(word: &str) -> bool {
    matches!(word, "-h" | "--help")
}

/// The command line after `frametrace` read. `--verbose` and `--help` are
/// taken anywhere, as every command's; `help`, `help <command>` and
/// `<command> --help` ask for the usage, which says every command.
///
/// # Errors
///
/// A usage error, named.
pub fn read(arguments: &[String]) -> Result<Asked, Error> {
    let verbose = arguments.iter().any(|word| is_verbose(word));
    let helped = arguments.iter().any(|word| is_help(word));
    let words: Vec<String> = arguments
        .iter()
        .filter(|word| !is_verbose(word) && !is_help(word))
        .cloned()
        .collect();
    let task = match words.split_first() {
        None if helped => Task::Help,
        None => return Err(Error::NoCommand),
        Some((command, rest)) if command == "help" => {
            if let Some(word) = rest.get(1) {
                return Err(Error::Word {
                    command: "help",
                    word: word.clone(),
                });
            }
            match rest.first() {
                Some(named) if !COMMANDS.contains(&named.as_str()) => {
                    return Err(Error::Command(named.clone()));
                }
                _ => Task::Help,
            }
        }
        Some((command, _)) if helped => {
            if !COMMANDS.contains(&command.as_str()) {
                return Err(Error::Command(command.clone()));
            }
            Task::Help
        }
        Some((command, rest)) => read_task(command, rest)?,
    };
    Ok(Asked { task, verbose })
}

/// `task` run: the harness's exit status.
///
/// # Errors
///
/// What the harness could not do, or what it was given that is wrong.
fn ran(task: Task, output: &Output) -> Result<u8, command::Error> {
    match task {
        Task::Help => {
            output.answer(USAGE);
            Ok(0)
        }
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

/// `cargo xtask frametrace`, given the words after `frametrace`: the
/// harness's exit status, an error said as it is. A command line that does
/// not read ends with 2, the harness's status for a wrong command, after
/// the usage. The process's one display is made here, its verbosity the
/// command line's (CONTRIBUTING §6b).
#[expect(
    clippy::disallowed_methods,
    reason = "the harness's entry makes the process's one display, its verbosity its command line's (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
pub fn main(arguments: &[String]) -> ExitCode {
    let asked = read(arguments);
    let output = Output::new(asked.as_ref().is_ok_and(|asked| asked.verbose));
    output.listen();
    let ended = match asked {
        Ok(asked) => ran(asked.task, &output),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            output.relayed(USAGE);
            Ok(WRONG)
        }
    };
    match ended {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::from(WRONG)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_frametrace::batch::Policy;
    use atomos_frametrace::marker::{self, Input, Marker};
    use atomos_frametrace::run::Settings;
    use atomos_frametrace::tracefs;

    use super::{Asked, Error, Task, read};

    /// `words` read.
    fn read_words(words: &[&str]) -> Result<Asked, Error> {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        read(&words)
    }

    /// `words` read, as the task they name.
    fn tasked(words: &[&str]) -> Result<Task, Error> {
        read_words(words).map(|asked| asked.task)
    }

    #[test]
    fn the_recorder_s_commands_read_with_tracefs_where_the_kernel_mounts_it() {
        let root = PathBuf::from(tracefs::ROOT);
        assert_eq!(
            tasked(&["start"]),
            Ok(Task::Start {
                tracefs: root.clone(),
                buffer_kib: tracefs::BUFFER_KIB,
            })
        );
        assert_eq!(
            tasked(&["start", "--buffer-kib", "64", "--tracefs", "/t"]),
            Ok(Task::Start {
                tracefs: PathBuf::from("/t"),
                buffer_kib: 64,
            })
        );
        assert_eq!(
            tasked(&["mark", "trigger", "workspace-switch"]),
            Ok(Task::Mark {
                tracefs: root.clone(),
                marker: Marker::Trigger("workspace-switch".to_owned()),
            })
        );
        assert_eq!(
            tasked(&["mark", "input", "motion", "--tracefs", "/t"]),
            Ok(Task::Mark {
                tracefs: PathBuf::from("/t"),
                marker: Marker::Input(Input::Motion),
            })
        );
        assert_eq!(
            tasked(&["stop", "--into", "run.trace"]),
            Ok(Task::Stop {
                tracefs: root,
                into: PathBuf::from("run.trace"),
            })
        );
    }

    #[test]
    fn the_judges_commands_read_with_their_options_anywhere() {
        assert_eq!(
            tasked(&["judge", "a.trace", "--duration-ms", "334", "b.trace"]),
            Ok(Task::Judge {
                traces: vec![PathBuf::from("a.trace"), PathBuf::from("b.trace")],
                settings: Settings::lasting(334_000_000),
                policy: Policy::Gated,
                slack_baseline_ns: None,
            })
        );
        assert_eq!(
            tasked(&[
                "judge",
                "--recorded",
                "--refresh-millihertz",
                "120000",
                "--slack-baseline-us",
                "250",
                "--duration-ms",
                "105",
                "a.trace",
            ]),
            Ok(Task::Judge {
                traces: vec![PathBuf::from("a.trace")],
                settings: Settings {
                    refresh_millihertz: Some(120_000),
                    ..Settings::lasting(105_000_000)
                },
                policy: Policy::Recorded,
                slack_baseline_ns: Some(250_000),
            })
        );
        assert_eq!(
            tasked(&["latency", "a.trace", "--input", "key"]),
            Ok(Task::Latency {
                traces: vec![PathBuf::from("a.trace")],
                input: Input::Key,
            })
        );
        assert_eq!(
            tasked(&["idle", "a.trace"]),
            Ok(Task::Idle {
                trace: PathBuf::from("a.trace"),
            })
        );
        assert_eq!(
            tasked(&["compare", "a.trace", "r.jsonl"]),
            Ok(Task::Compare {
                trace: PathBuf::from("a.trace"),
                records: PathBuf::from("r.jsonl"),
            })
        );
    }

    #[test]
    fn verbose_and_help_are_every_command_s_wherever_they_stand() {
        assert_eq!(
            read_words(&["-v", "idle", "a.trace"]),
            Ok(Asked {
                task: Task::Idle {
                    trace: PathBuf::from("a.trace"),
                },
                verbose: true,
            })
        );
        assert_eq!(
            read_words(&["idle", "a.trace", "--verbose"]).map(|asked| asked.verbose),
            Ok(true)
        );
        assert_eq!(
            read_words(&["idle", "a.trace"]).map(|asked| asked.verbose),
            Ok(false)
        );
        let asks: [&[&str]; 7] = [
            &["help"],
            &["--help"],
            &["-h"],
            &["help", "judge"],
            &["judge", "--help"],
            &["-h", "mark", "trigger"],
            &["--verbose", "help"],
        ];
        for words in asks {
            assert_eq!(tasked(words), Ok(Task::Help), "{words:?}");
        }
    }

    #[test]
    fn a_command_line_that_does_not_read_is_refused_with_what_is_wrong() {
        let word = |command, word: &str| {
            Err(Error::Word {
                command,
                word: word.to_owned(),
            })
        };
        let missing = |command, what| Err(Error::Missing { command, what });
        assert_eq!(tasked(&[]), Err(Error::NoCommand));
        assert_eq!(tasked(&["-v"]), Err(Error::NoCommand));
        let unknown = Err(Error::Command("record".to_owned()));
        assert_eq!(tasked(&["record"]), unknown);
        assert_eq!(tasked(&["help", "record"]), unknown);
        assert_eq!(tasked(&["record", "--help"]), unknown);
        assert_eq!(tasked(&["help", "start", "stop"]), word("help", "stop"));
        assert_eq!(tasked(&["start", "now"]), word("start", "now"));
        assert_eq!(tasked(&["start", "--into", "x"]), word("start", "--into"));
        assert_eq!(
            tasked(&["start", "--tracefs", "/a", "--tracefs", "/b"]),
            word("start", "--tracefs")
        );
        assert_eq!(
            tasked(&["start", "--tracefs"]),
            Err(Error::NoValue("--tracefs"))
        );
        assert_eq!(
            tasked(&["start", "--buffer-kib", "-1"]),
            Err(Error::Number {
                option: "--buffer-kib",
                value: "-1".to_owned(),
            })
        );
        assert_eq!(tasked(&["stop"]), missing("stop", "--into <file>"));
        assert_eq!(tasked(&["stop", "--into", "a", "b"]), word("stop", "b"));
        assert_eq!(
            tasked(&["judge", "a.trace"]),
            missing(
                "judge",
                "--duration-ms <n>, the animation's duration from its trigger"
            )
        );
        assert_eq!(
            tasked(&["judge", "--duration-ms", "334"]),
            missing("judge", "a trace at least")
        );
        assert_eq!(
            tasked(&["judge", "--recorded", "--recorded"]),
            word("judge", "--recorded")
        );
        assert_eq!(
            tasked(&["latency", "a.trace"]),
            missing("latency", "--input key|motion")
        );
        assert_eq!(
            tasked(&["latency", "--input", "wheel", "a.trace"]),
            Err(Error::Input("wheel".to_owned()))
        );
        assert_eq!(tasked(&["idle"]), missing("idle", "a trace"));
        assert_eq!(tasked(&["idle", "a", "b"]), word("idle", "b"));
        assert_eq!(
            tasked(&["compare", "a.trace"]),
            missing("compare", "a trace and the compositor's frame records")
        );
    }

    #[test]
    fn a_mark_that_does_not_read_is_refused_with_what_it_lacks_or_has_too_many() {
        let word = |word: &str| {
            Err(Error::Word {
                command: "mark",
                word: word.to_owned(),
            })
        };
        let missing = |what| {
            Err(Error::Missing {
                command: "mark",
                what,
            })
        };
        assert_eq!(
            tasked(&["mark"]),
            missing("trigger <name> or input key|motion")
        );
        assert_eq!(
            tasked(&["mark", "trigger"]),
            missing("the trigger's name after trigger")
        );
        assert_eq!(
            tasked(&["mark", "input"]),
            missing("key or motion after input")
        );
        assert_eq!(
            tasked(&["mark", "trigger", "Two Words"]),
            Err(Error::Trigger(marker::Error::Name("Two Words".to_owned())))
        );
        assert_eq!(
            tasked(&["mark", "input", "wheel"]),
            Err(Error::Input("wheel".to_owned()))
        );
        assert_eq!(tasked(&["mark", "trigger", "a", "b"]), word("b"));
        assert_eq!(tasked(&["mark", "input", "key", "now"]), word("now"));
        assert_eq!(tasked(&["mark", "start"]), word("start"));
    }

    #[test]
    fn a_usage_error_names_what_is_wrong() {
        let said = |error: Error| error.to_string();
        assert_eq!(
            said(Error::Number {
                option: "--duration-ms",
                value: "x".to_owned(),
            }),
            "--duration-ms takes a whole number from 0 to 4294967295, not x"
        );
        assert_eq!(said(Error::NoValue("--into")), "--into names nothing");
        assert_eq!(
            said(Error::Word {
                command: "idle",
                word: "b".to_owned(),
            }),
            "frametrace idle does not take b"
        );
        assert_eq!(
            said(Error::Command("x".to_owned())),
            "unknown frametrace command: x"
        );
        assert_eq!(
            said(Error::Input("wheel".to_owned())),
            "an input is key or motion, not wheel"
        );
        assert!(said(Error::NoCommand).starts_with("frametrace names no command"));
    }
}
