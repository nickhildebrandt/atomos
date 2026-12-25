// SPDX-License-Identifier: Apache-2.0

//! The resolution phase: everything is looked up once, before anything is built.
//!
//! §14b in one file. A build starts by resolving every variable — a literal, a
//! file on the build machine, a command run there — and then renders the
//! configuration with the values. What comes out has nothing left to look up, and
//! everything after it only executes.
//!
//! ## Why it is a phase and not a convenience
//!
//! A value resolved late is a value that can be resolved differently twice in one
//! build: two modules reading the same variable would write two different files,
//! and nothing in the build would say which one the machine got. Resolving once,
//! at the start, makes that impossible rather than unlikely.
//!
//! It also settles the cache without any special handling. The variables are part
//! of what the configuration *is*, so a changed value changes the rendered text,
//! which changes the inputs of every step derived from it, which changes their
//! keys (§13). Nothing has to remember that a template read a variable.
//!
//! ## This is the one file that runs a command
//!
//! §15.7 grants exactly this and its conditions are the contract of this module:
//!
//! - **Never through a shell.** A program and an explicit argument list. The
//!   program is an absolute path, which the check step enforces, so which program
//!   ran does not depend on the `PATH` the build happened to have.
//! - **On the build machine**, in the configuration's own directory unless the
//!   declaration names another — the values an operator wants are the revision a
//!   source tree is at or the name of a branch, and neither exists in an image.
//! - **In a fixed environment**, so that what a command prints does not depend on
//!   the locale of the machine the build ran on.
//! - **In the build log**, by name and arguments: a value that came from
//!   somewhere is a value somebody will want to trace, and a command's output is
//!   an *input* recorded like a package version rather than a third exception to
//!   byte identity (§13).
//! - **Never on the target machine.** Nothing here runs at boot.
//!
//! ## The whole template language, and no less
//!
//! The configuration is rendered with Jinja's full expressiveness (Q-069):
//! loops over lists, conditions, nested tables, arithmetic, and the filters that
//! take a command's output apart — `split`, `lines`, `trim`, `int`, `replace`.
//! None of it costs determinism, because all of it happens here, once, before
//! anything is built; what the rest of the tool sees is the text it produced.
//!
//! A command's output and a file's contents are **text, unless they are a
//! number**: a whole or decimal number written the canonical way — no leading
//! zero, no `+`, nothing a number would not print as — becomes one, so that
//! arithmetic works on it and fails loudly on anything that is not one. The
//! canonical rule is what keeps `{{ revision }}` printing exactly what the
//! command printed: `0123` stays text, because the number 123 would print
//! differently.
//!
//! What this module does not do is render: that is
//! [`atomos_template`]'s, which knows no process and no filesystem.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use atomos_config::error::Location;
use atomos_config::schema::at;
use atomos_config::schema::variables::{Datum, From as Source, Variable};
use atomos_template::Value;
use atomos_yaml::Spanned;

/// The environment every command runs in.
///
/// Fixed for the same reason the package module fixes one: what a program prints
/// must not depend on the machine the build ran on. `PATH` is here even though
/// the program itself is named absolutely, because a program may start another.
const ENVIRONMENT: &[(&str, &str)] = &[
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    ("LC_ALL", "C.UTF-8"),
    ("LANG", "C.UTF-8"),
    // Nothing interactive, for anything that reads it: `git` in particular.
    ("GIT_TERMINAL_PROMPT", "0"),
];

/// What a variable was filled from, for the build log and the manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct Filled {
    /// The variable's name.
    pub name: String,
    /// Where the value came from, in the words a person would want: `a literal`,
    /// a path, or the command with its arguments.
    pub from: String,
    /// The value, as it reads in a log. Recorded because it is an input (§13).
    pub value: String,
}

/// Every variable, resolved.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Resolved {
    /// Name to value, for the renderer.
    pub values: BTreeMap<String, Value>,
    /// What each one came from, in name order, for the log.
    pub how: Vec<Filled>,
}

/// What can go wrong resolving or rendering.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file a variable reads could not be read.
    #[error(
        "the variable {name:?} reads {path}, which cannot be read: {because}\n  \
         expected: a file beside the configuration, or an absolute path\n  \
         it is read on the build machine, before anything is built (§14b)"
    )]
    Unreadable {
        /// The variable.
        name: String,
        /// The path, as resolved against the configuration's directory.
        path: String,
        /// What the operating system said.
        because: String,
    },

    /// A command could not be started.
    #[error(
        "the variable {name:?} runs {argv}, which could not be started: {because}\n  \
         expected: a program at that exact path, since §15.7 forbids a PATH lookup\n  \
         check the path, or install what it names"
    )]
    Unstartable {
        /// The variable.
        name: String,
        /// The command, as it was written.
        argv: String,
        /// What the operating system said.
        because: String,
    },

    /// A command was to run in a directory that is not one.
    #[error(
        "the variable {name:?} runs in {directory}, which is not a directory\n  \
         a command runs in the configuration's own directory unless `working_directory` \
         names another"
    )]
    Nowhere {
        /// The variable.
        name: String,
        /// The directory, as resolved against the configuration's.
        directory: String,
    },

    /// A command took longer than its variable gave it.
    #[error(
        "the variable {name:?} runs {argv}, which had not finished after {seconds} seconds \
         and was stopped\n  \
         a command that needs longer says so with `timeout:` on the variable -- `5min`, or \
         `unlimited` for no limit; one that waits on a network or a person belongs before the \
         build, writing a file the variable reads"
    )]
    Slow {
        /// The variable.
        name: String,
        /// The command, as it was written.
        argv: String,
        /// How long it was given.
        seconds: u64,
    },

    /// A command ran and failed.
    #[error(
        "the variable {name:?} ran {argv}, which failed: {status}\n  \
         it said: {said}\n  \
         a variable is resolved before anything is built, so nothing was built"
    )]
    Refused {
        /// The variable.
        name: String,
        /// The command, as it was written.
        argv: String,
        /// How it exited.
        status: String,
        /// What it wrote on standard error, trimmed and shortened.
        said: String,
    },

    /// Output that was asked to be read as YAML and is not.
    #[error(
        "the variable {name:?} reads what {from} gave as YAML, and it is not: {why}\n  \
         `parse: yaml` reads YAML and JSON; for text, leave it out"
    )]
    Unparsable {
        /// The variable.
        name: String,
        /// The command or the file, as the log names it.
        from: String,
        /// What the parser said.
        why: atomos_config::schema::variables::Unstructured,
    },

    /// More than any value a configuration holds.
    #[error(
        "the variable {name:?} reads {from}, which gave more than {} MiB. A value a \
         configuration holds is a version, a list, a table; this is not one, and reading on \
         would hold whatever it gives",
        LARGEST >> 20
    )]
    TooMuch {
        /// The variable.
        name: String,
        /// The file or the command, as the log names it.
        from: String,
    },

    /// A value that is not one a template can use.
    #[error("the variable {name:?} is {what}")]
    Unusable {
        /// The variable.
        name: String,
        /// What is wrong with it, in words.
        what: String,
    },
}

/// A variable that could not be filled, and where it is written.
///
/// Where, as every other error says it (§6): the file, the line and the column
/// of the thing that failed -- the path a file was read from, the program a
/// command ran -- so that the person reading it can go there.
#[derive(Debug, thiserror::Error)]
#[error("{path}:{at}: {error}")]
pub struct Unresolved {
    /// The configuration.
    pub path: String,
    /// Where in it.
    pub at: Location,
    /// What happened. Boxed, because it is four strings for the command that
    /// failed and the error travels the whole way out.
    pub error: Box<Error>,
}

/// Resolve every variable, in the directory the configuration at `path` lives
/// in.
///
/// # Errors
///
/// [`Unresolved`] naming the variable, what it was asked to do, what happened,
/// and where in `path` it is written.
pub fn resolve(
    path: &str,
    variables: &BTreeMap<String, Spanned<Variable>>,
    beside: &Path,
) -> Result<Resolved, Unresolved> {
    let mut resolved = Resolved::default();

    for (name, variable) in variables {
        let started = std::time::Instant::now();
        let (value, from) = filled(name, &variable.value, beside).map_err(|error| Unresolved {
            path: path.to_owned(),
            at: where_it_failed(variable, &error),
            error: Box::new(error),
        })?;
        let (said, took) = (said(&value), started.elapsed());
        tracing::info!("the variable {name}: {said}, from {from}, in {took:.0?}");
        resolved.how.push(Filled {
            name: name.clone(),
            from,
            value: said,
        });
        resolved.values.insert(name.clone(), value);
    }

    Ok(resolved)
}

/// The place in the file to send somebody to: the part of the variable that
/// failed when it has one of its own, and the variable when it does not.
fn where_it_failed(variable: &Spanned<Variable>, error: &Error) -> Location {
    let declared = &variable.value;
    let program = || declared.command.as_ref().and_then(|argv| argv.first());
    let part = match error {
        Error::Unreadable { .. } => declared.file.as_ref().map(at),
        Error::TooMuch { .. } => declared.file.as_ref().or_else(program).map(at),
        Error::Nowhere { .. } => declared.working_directory.as_ref().map(at),
        Error::Unparsable { .. } => declared.parse.as_ref().map(at),
        Error::Unstartable { .. }
        | Error::Slow { .. }
        | Error::Refused { .. }
        | Error::Unusable { .. } => program().map(at),
    };
    part.unwrap_or_else(|| at(variable))
}

/// One variable's value, and what it came from in the words the log uses.
fn filled(name: &str, variable: &Variable, beside: &Path) -> Result<(Value, String), Error> {
    // A variable with no source, or two, is refused by the check step; a
    // caller that skipped it gets the same refusal rather than a guess.
    let Some(source) = variable.from() else {
        return Err(Error::Unusable {
            name: name.to_owned(),
            what: "a variable without exactly one source, which the check step refuses".to_owned(),
        });
    };

    let structured = variable.parse.is_some();
    let read = |text: &str, from: &str| -> Result<Value, Error> {
        if !structured {
            return Ok(detected(text));
        }
        atomos_config::schema::variables::structured(text)
            .map(|datum| value_of(&datum))
            .map_err(|why| Error::Unparsable {
                name: name.to_owned(),
                from: from.to_owned(),
                why,
            })
    };

    Ok(match source {
        Source::Literal(datum) => (value_of(&datum), "a literal".to_owned()),
        Source::File(path) => {
            // Without a leading `./`, which beside a configuration named
            // without a directory would read `././VERSION` in the message.
            let whole = beside.join(path.strip_prefix("./").unwrap_or(&path));
            let from = format!("the file {path}");
            let read_text = text_of(name, &whole, &from)?;
            (read(&read_text, &from)?, from)
        }
        Source::Command {
            argv,
            working_directory,
            seconds,
        } => {
            let directory = working_directory
                .as_ref()
                .map_or_else(|| beside.to_path_buf(), |named| beside.join(named));
            let printed = ran_within(name, &argv, &directory, seconds.map(Duration::from_secs))?;
            let from = argv.join(" ");
            (read(&printed, &from)?, from)
        }
    })
}

/// The most a file or a command may give a variable: far past any version,
/// list or table a configuration holds, and far short of what hurts the
/// machine a build runs on. A command printing without end, or `/dev/zero`,
/// would otherwise be held until the memory runs out.
const LARGEST: u64 = 16 << 20;

/// What a file holds, as text, if it is a file and not too large to be a
/// value.
///
/// Opened without waiting: a named pipe opened for reading waits for
/// somebody to write, which may be never. And refused unless it is a regular
/// file, because a device or a pipe is read for as long as it gives.
fn text_of(name: &str, whole: &Path, from: &str) -> Result<String, Error> {
    use std::io::Read as _;

    use atomos_syscall::fs::{Mode, OFlags};

    let unreadable = |because: String| Error::Unreadable {
        name: name.to_owned(),
        path: whole.display().to_string(),
        because,
    };
    let failed = |error: std::io::Error| unreadable(error.to_string());
    let file = atomos_syscall::fs::open(
        whole,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|error| failed(error.into()))?;
    let is_a_file = file.metadata().map_err(failed)?.is_file();
    if !is_a_file {
        return Err(unreadable(
            "it is not a file but a device or a pipe, which gives for as long as it likes"
                .to_owned(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(LARGEST + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > LARGEST {
        return Err(Error::TooMuch {
            name: name.to_owned(),
            from: from.to_owned(),
        });
    }
    String::from_utf8(bytes).map_err(|_| unreadable("it is not UTF-8 text".to_owned()))
}

/// A value written in the file, as the renderer holds it.
fn value_of(datum: &Datum) -> Value {
    match datum {
        Datum::Truth(truth) => Value::Truth(*truth),
        Datum::Number(number) => Value::Number(*number),
        Datum::Decimal(number) => Value::Decimal(*number),
        Datum::Text(text) => Value::Text(text.clone()),
        Datum::List(values) => Value::List(values.iter().map(value_of).collect()),
        Datum::Table(values) => Value::Table(
            values
                .iter()
                .map(|(name, value)| (name.clone(), value_of(value)))
                .collect(),
        ),
    }
}

/// What a command printed or a file held: a number when it is written the way a
/// number prints, and text otherwise.
///
/// Trailing line breaks are not part of a value — every command ends its output
/// with one — and nothing else is trimmed. Canonical form is the rule because it
/// is the one that keeps rendering exact: a value that became a number prints as
/// the same characters it was read from, so `{{ revision }}` never differs from
/// what the command said.
fn detected(text: &str) -> Value {
    let trimmed = text.trim_end_matches(['\n', '\r']);
    if let Ok(number) = trimmed.parse::<i64>()
        && number.to_string() == trimmed
    {
        return Value::Number(number);
    }
    if trimmed.contains('.')
        && let Ok(number) = trimmed.parse::<f64>()
        && number.is_finite()
        && number.to_string() == trimmed
    {
        return Value::Decimal(number);
    }
    Value::Text(trimmed.to_owned())
}

/// A value as one line of a build log.
fn said(value: &Value) -> String {
    match value {
        Value::Text(text) if text.contains('\n') => {
            format!("{} lines of text", text.lines().count())
        }
        Value::Text(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Decimal(number) => number.to_string(),
        Value::Truth(truth) => truth.to_string(),
        Value::List(values) => format!("a list of {}", values.len()),
        Value::Table(values) => format!(
            "a table of {}",
            values.keys().cloned().collect::<Vec<_>>().join(", ")
        ),
    }
}

/// Read a command's two pipes on threads of their own while the caller waits:
/// a command that filled a pipe nobody read would stop, waiting for a reader,
/// and look like one that hangs. Each says which it was and what it read --
/// [`LARGEST`] and one byte more at most -- and adds to `too_much`, an
/// eventfd, when it got that far, so that the caller, waiting on it beside
/// the command's end, stops the command rather than waiting for it.
fn read_both(
    child: &mut std::process::Child,
    too_much: &std::sync::Arc<std::fs::File>,
) -> std::sync::mpsc::Receiver<(usize, Vec<u8>)> {
    use std::io::Read as _;

    let (said, heard) = std::sync::mpsc::channel();
    for (which, pipe) in [
        (
            0,
            child
                .stdout
                .take()
                .map(|pipe| Box::new(pipe) as Box<dyn std::io::Read + Send>),
        ),
        (1, child.stderr.take().map(|pipe| Box::new(pipe) as _)),
    ] {
        let said = said.clone();
        let too_much = std::sync::Arc::clone(too_much);
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(pipe) = pipe {
                let _ = std::io::Read::take(pipe, LARGEST + 1).read_to_end(&mut bytes);
            }
            if over(&bytes) {
                // A counter's write of one cannot overflow it; where it still
                // failed, the command is stopped at its deadline instead, and
                // what it printed is refused all the same.
                let _ = std::io::Write::write_all(&mut &*too_much, &1_u64.to_ne_bytes());
            }
            let _ = said.send((which, bytes));
        });
    }
    heard
}

/// A counter the readers tell, by writing it, that a command printed too
/// much (`eventfd(2)`), shared by both.
///
/// # Errors
///
/// What the kernel answered where it made none.
fn counter() -> Result<std::sync::Arc<std::fs::File>, std::io::Error> {
    let counter = atomos_syscall::event::eventfd(0, atomos_syscall::event::EventfdFlags::CLOEXEC)?;
    Ok(std::sync::Arc::new(std::fs::File::from(counter)))
}

/// Whether `bytes`, what a reader of [`read_both`] read, is more than a
/// command may print: it read [`LARGEST`] and one byte more at most.
fn over(bytes: &[u8]) -> bool {
    bytes.len() as u64 > LARGEST
}

/// What both pipes said, standard output first, if both ended by `deadline`
/// -- or whenever they end, with none.
fn heard_by(
    heard: &std::sync::mpsc::Receiver<(usize, Vec<u8>)>,
    deadline: Option<Instant>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut output: [Option<Vec<u8>>; 2] = [None, None];
    while output.iter().any(Option::is_none) {
        let (which, bytes) = match deadline {
            Some(deadline) => heard
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .ok()?,
            None => heard.recv().ok()?,
        };
        output[which] = Some(bytes);
    }
    let [stdout, stderr] = output.map(Option::unwrap_or_default);
    Some((stdout, stderr))
}

/// `program` with `arguments`, to be run in `directory` as a variable's
/// command runs: in the fixed environment, its input closed, its output
/// read, in a process group of its own.
#[expect(
    clippy::disallowed_methods,
    reason = "a variable's command, run by the engine in the sandbox's environment, a product's program and no test's"
)]
fn command_in(program: &str, arguments: &[String], directory: &Path) -> Command {
    let mut command = Command::new(program);
    command.args(arguments);
    command.current_dir(directory);
    // Nothing inherited: not the locale, not a variable somebody exported, not
    // the terminal. What a build does must not depend on the shell it started in.
    command.env_clear();
    for (variable, value) in ENVIRONMENT {
        command.env(variable, value);
    }
    // Closed rather than inherited, so a command that would ask a question reads
    // end-of-file and stops instead of waiting for somebody who is not there.
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    // A process group of its own, so that what it starts -- a helper in the
    // background, say -- is stopped with it rather than outliving the build.
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    command
}

/// How the wait for a command ended ([`waited`]).
enum Waited {
    /// It ended.
    Ended,
    /// Its readers said that it printed past the bound.
    TooMuch,
    /// The deadline came first.
    Late,
}

/// The command `child`'s end, by its pidfd -- opened while it is a child not
/// yet reaped, so that it names this command whatever reuses its ID -- or
/// its readers' word on `too_much` ([`read_both`]), whichever comes first,
/// waited on together until `deadline`: never a look again after a pause.
/// Where both came, the word: the command printed past the bound.
fn waited(
    child: &std::process::Child,
    too_much: &std::fs::File,
    deadline: Option<Instant>,
) -> Result<Waited, atomos_syscall_process::Errno> {
    use atomos_syscall::event::{PollFd, PollFlags};

    let pid = atomos_syscall_process::process::Pid::from_child(child.id())
        .ok_or(atomos_syscall_process::Errno::SRCH)?;
    let process =
        atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())?;
    let mut asked = [
        PollFd::new(&process, PollFlags::IN),
        PollFd::new(too_much, PollFlags::IN),
    ];
    atomos_syscall::event::poll_until(&mut asked, deadline)?;
    Ok(if !asked[1].revents().is_empty() {
        Waited::TooMuch
    } else if asked[0].revents().is_empty() {
        Waited::Late
    } else {
        Waited::Ended
    })
}

/// Run one command and take what it printed, given this long -- or, with
/// `None`, as long as it takes, which only a variable's `timeout: unlimited` asks for.
fn ran_within(
    name: &str,
    argv: &[String],
    directory: &Path,
    patience: Option<Duration>,
) -> Result<String, Error> {
    let (program, arguments) = argv.split_first().ok_or_else(|| Error::Unstartable {
        name: name.to_owned(),
        argv: String::new(),
        because: "an empty command, which the check step refuses".to_owned(),
    })?;

    // Said as what it is: a directory that is not there would otherwise be the
    // program that "could not be started".
    if !directory.is_dir() {
        return Err(Error::Nowhere {
            name: name.to_owned(),
            directory: directory.display().to_string(),
        });
    }
    let (command, place) = (argv.join(" "), directory.display());
    tracing::debug!("the variable {name}: running {command} in {place}");

    let mut command = command_in(program, arguments, directory);
    let unstartable = |error: std::io::Error| Error::Unstartable {
        name: name.to_owned(),
        argv: argv.join(" "),
        because: error.to_string(),
    };
    // The readers' word that it printed too much, made before it starts.
    let too_much = counter().map_err(unstartable)?;
    let mut child = command.spawn().map_err(unstartable)?;
    let group = atomos_syscall_process::process::Pid::from_child(child.id());
    // Everything in its group, the command included; quietly, because a group
    // whose every member has ended is the ordinary case.
    let stop_the_group = || {
        let _ = group.map(|group| {
            atomos_syscall_process::process::kill_process_group(
                group,
                atomos_syscall_process::process::Signal::KILL,
            )
        });
    };
    let slow = || Error::Slow {
        name: name.to_owned(),
        argv: argv.join(" "),
        seconds: patience.map_or(0, |patience| patience.as_secs()),
    };

    let heard = read_both(&mut child, &too_much);

    let deadline = patience.map(|patience| Instant::now() + patience);
    let status = match waited(&child, &too_much, deadline) {
        Ok(Waited::Ended) => child.wait().map_err(unstartable)?,
        // A command still printing past the bound is stopped here; whether
        // what it printed is too much is asked once it is all read, below.
        Ok(Waited::TooMuch) => {
            stop_the_group();
            child.wait().map_err(unstartable)?
        }
        late => {
            stop_the_group();
            let _ = child.wait();
            late.map_err(|errno| unstartable(errno.into()))?;
            return Err(slow());
        }
    };
    // The output against the same bound: a helper the command started can hold
    // its output open long after the command itself has ended.
    let heard = heard_by(&heard, deadline);
    // And nothing it started outlives it.
    stop_the_group();
    let Some((stdout, stderr)) = heard else {
        return Err(slow());
    };
    // Asked once everything is read, whether the command was stopped or
    // ended: one that printed a little past the bound ends before its reader
    // has said so, and what is read of it is cut off -- not an answer, and
    // refused for that before its exit status is looked at.
    if over(&stdout) || over(&stderr) {
        return Err(Error::TooMuch {
            name: name.to_owned(),
            from: argv.join(" "),
        });
    }
    let finished = std::process::Output {
        status,
        stdout,
        stderr,
    };

    if !finished.status.success() {
        let said = String::from_utf8_lossy(&finished.stderr)
            .trim()
            .chars()
            .take(400)
            .collect::<String>();
        return Err(Error::Refused {
            name: name.to_owned(),
            argv: argv.join(" "),
            status: finished.status.to_string(),
            said: if said.is_empty() {
                "nothing".to_owned()
            } else {
                said
            },
        });
    }

    String::from_utf8(finished.stdout).map_err(|_| Error::Unusable {
        name: name.to_owned(),
        what: "not text: the command printed bytes that are not UTF-8".to_owned(),
    })
}

/// Render a configuration with the resolved values.
///
/// The text that comes out is what is checked, what is planned, what is cached
/// and what a person can be shown (§14b) — `atomos render` prints it.
///
/// # Errors
///
/// [`atomos_template::Error`]: the line and column, what went wrong there, and
/// for a name nobody declared the names there are. Not one of this module's,
/// because nothing here went wrong: every variable was filled.
pub fn rendered(
    display: &str,
    source: &str,
    resolved: &Resolved,
) -> Result<String, atomos_template::Error> {
    // Nothing to render is nothing rendered: a configuration that uses no
    // template syntax does not depend on a template engine agreeing with YAML
    // about braces.
    if !["{{", "{%", "{#"]
        .iter()
        .any(|opening| source.contains(opening))
    {
        return Ok(source.to_owned());
    }

    let mut context = atomos_template::Context::new();
    for (name, value) in &resolved.values {
        context.set(name, value.clone());
    }
    atomos_template::render_yaml(display, source, &context)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{Error, ran_within};

    #[test]
    fn a_file_that_cannot_be_read_to_its_end_is_unreadable_and_says_why() {
        // A regular file by what the system says of it, and one whose first
        // byte is no byte: this process's memory at address zero.
        let Err(error) = super::text_of("memory", Path::new("/proc/self/mem"), "/proc/self/mem")
        else {
            panic!("address zero is mapped by nobody");
        };
        assert!(
            matches!(&error, Error::Unreadable { because, .. } if because.contains("error")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_pipe_the_command_was_not_given_is_heard_as_nothing() {
        let mut child = atomos_testkit::run::command("/usr/bin/true")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("started");
        let too_much = std::sync::Arc::new(std::fs::File::from(
            atomos_syscall::event::eventfd(0, atomos_syscall::event::EventfdFlags::CLOEXEC)
                .expect("an eventfd"),
        ));
        let heard = super::read_both(&mut child, &too_much);
        let _ = child.wait();
        assert_eq!(
            super::heard_by(&heard, None),
            Some((Vec::new(), Vec::new()))
        );
    }

    #[test]
    fn a_command_that_does_not_finish_is_stopped_and_named() {
        let started = std::time::Instant::now();
        let Err(error) = ran_within(
            "release",
            &["/usr/bin/sleep".to_owned(), "30".to_owned()],
            Path::new("/"),
            Some(Duration::from_millis(200)),
        ) else {
            panic!("thirty seconds is past two hundred milliseconds");
        };
        assert!(
            matches!(error, Error::Slow { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "and it was stopped rather than waited for"
        );
    }

    /// State transition, oracle the readers' word: a command that prints
    /// without end is stopped as soon as it printed past the bound --
    /// woken by its readers' word, long before its patience -- and one that
    /// printed past it and ended by itself is refused all the same.
    #[test]
    fn a_command_that_prints_too_much_is_stopped_at_once_and_refused() {
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        let started = std::time::Instant::now();
        let Err(error) = ran_within(
            "release",
            &["/usr/bin/yes".to_owned()],
            Path::new("/"),
            Some(patience),
        ) else {
            panic!("yes prints without end");
        };
        assert!(
            matches!(error, Error::TooMuch { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(started.elapsed() < patience, "woken by the readers' word");
        let Err(error) = ran_within(
            "release",
            &[
                "/usr/bin/head".to_owned(),
                "-c".to_owned(),
                (super::LARGEST + 1).to_string(),
                "/dev/zero".to_owned(),
            ],
            Path::new("/"),
            None,
        ) else {
            panic!("a byte past the bound");
        };
        assert!(
            matches!(error, Error::TooMuch { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_helper_that_holds_the_output_open_is_stopped_with_the_command() {
        // The command ends at once; what it left in the background keeps its
        // output open for half a minute, and the bound is on that too.
        let started = std::time::Instant::now();
        let Err(error) = ran_within(
            "release",
            &[
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                "/usr/bin/sleep 30 & echo 1.0".to_owned(),
            ],
            Path::new("/"),
            Some(Duration::from_millis(300)),
        ) else {
            panic!("its output was not finished within the bound");
        };
        assert!(
            matches!(error, Error::Slow { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn what_a_command_started_does_not_outlive_it() {
        use atomos_syscall::event::{PollFd, PollFlags, poll};
        use atomos_syscall::fs::{CWD, FileType, Mode, OFlags};
        let temporary = tempfile::Builder::new()
            .prefix("atomos-helper-")
            .tempdir()
            .expect("a directory of the test's own");
        // A named pipe whose write end the helper holds for as long as it
        // lives: its reader, opened before any writer, hears the last one
        // go as the pipe hanging up.
        let held = temporary.path().join("held");
        atomos_syscall::fs::mknodat(CWD, &held, FileType::Fifo, Mode::from_raw_mode(0o600), 0)
            .expect("a named pipe");
        let reader = atomos_syscall::fs::open(
            &held,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("its reader");
        let said = ran_within(
            "release",
            &[
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "exec 3>{}; /usr/bin/sleep 30 >/dev/null 2>&1 & echo 1.0",
                    held.display()
                ),
            ],
            Path::new("/"),
            Some(Duration::from_secs(10)),
        )
        .expect("the command itself finished");
        assert_eq!(said.trim(), "1.0");
        // Ended with the command's group: the helper's end of the pipe gone
        // with it.
        let waited = atomos_syscall::time::Timespec::from(Timeout::Answer.duration());
        let mut polled = [PollFd::new(&reader, PollFlags::IN)];
        let ready = poll(&mut polled, Some(&waited)).expect("polled");
        assert!(
            ready > 0 && polled[0].revents().contains(PollFlags::HUP),
            "the helper is still running"
        );
    }

    #[test]
    fn a_command_that_says_a_lot_is_read_to_the_end() {
        // More than a pipe holds, on both streams: read only after the command
        // finished, it would never finish.
        let said = ran_within(
            "loud",
            &[
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                "/usr/bin/yes x | /usr/bin/head -c 1000000; \
                 /usr/bin/yes y | /usr/bin/head -c 1000000 >&2"
                    .to_owned(),
            ],
            Path::new("/"),
            Some(Duration::from_secs(30)),
        )
        .expect("it finishes");
        assert_eq!(said.len(), 1_000_000);
    }

    #[test]
    fn a_command_given_no_limit_is_waited_for() {
        // `timeout: unlimited`: the operator said so, and the command takes its time.
        let said = ran_within(
            "slow",
            &[
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                "/usr/bin/sleep 0.3; echo done".to_owned(),
            ],
            Path::new("/"),
            None,
        )
        .expect("it finishes");
        assert_eq!(said.trim(), "done");
    }
}
