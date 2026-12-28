// SPDX-License-Identifier: Apache-2.0

//! What a program does with its command line before its work, the one way
//! every program reading by a tree does it: `--help` and `--version`
//! answered on standard output and the program ended with 0, a refused
//! command line said on standard error in GNU's words, with GNU's pointer
//! to `--help`, and the program ended with its usage status -- and anything
//! else handed to the program as the invocation it runs.
//!
//! [`invocation`] does it with the words, the environment and the two streams
//! it is given, as a test gives them; [`invoked`] with the process's own.

use std::ffi::{OsStr, OsString};
use std::fmt::Display;
use std::io::Write;
use std::ops::ControlFlow;

use crate::grammar::{Exit, Program};
use crate::help::help;
use crate::reader::{Asked, Environment, Error, Invocation, read};

/// 0, `EXIT_SUCCESS`: what was asked was done (the command line's
/// standard, its table of exit codes).
pub static SUCCESS: Exit = Exit {
    status: 0,
    meaning: "done, and what was asked holds",
};

/// 1, `EXIT_FAILURE`: what was asked could not be done.
pub static FAILURE: Exit = Exit {
    status: 1,
    meaning: "failed: what was asked could not be done",
};

/// 2: the command line was refused, and nothing was done -- the usage
/// status of the command line's standard (CLI-050).
pub static USAGE: Exit = Exit {
    status: 2,
    meaning: "usage: the command line is wrong; nothing was done",
};

/// The status a program ends with where standard output did not take its
/// help or its version: [`FAILURE`]'s, as gnulib's `close_stdout` ends a
/// GNU program whose last write failed.
const UNWRITTEN: u8 = FAILURE.status;

/// What `words`, the program's own after its name, ask of `program`, the
/// program called as `called` (`argv[0]`): the help of the command they
/// name, or the program's `version` line, written to `out` and 0 -- or
/// 1 where `out` refused them --; a refusal written to `error`
/// as [`Error::report`] words it, and the program's usage status; else the
/// invocation to run.
pub fn invocation(
    program: &Program,
    words: &[OsString],
    environment: &Environment,
    called: &OsStr,
    version: &dyn Display,
    out: &mut dyn Write,
    error: &mut dyn Write,
) -> ControlFlow<u8, Invocation> {
    let text = match read(program, words, environment) {
        Ok(Asked::Run(invocation)) => return ControlFlow::Continue(invocation),
        Ok(Asked::Help(path)) => help(program, &path),
        Ok(Asked::Version) => format!("{version}\n"),
        Err(refused) => return ControlFlow::Break(refused_into(&refused, called, error)),
    };
    let written = out.write_all(text.as_bytes()).and_then(|()| out.flush());
    ControlFlow::Break(if written.is_ok() { 0 } else { UNWRITTEN })
}

/// [`invocation`] for this process: its arguments after its name, its
/// environment as `program` reads it, called by its `argv[0]` -- or by the
/// tree's root name where it has none --, its help and version on its
/// standard output and its refusals on its standard error.
#[expect(
    clippy::disallowed_methods,
    reason = "a program's command line is answered on its own standard output and error, the streams the person or the unit that started it reads, as every GNU program answers its own (CONTRIBUTING.md 6b)"
)]
pub fn invoked(program: &Program, version: &dyn Display) -> ControlFlow<u8, Invocation> {
    invoked_with(program, version, &mut std::io::stderr().lock())
}

/// [`invoked`], its refusals written to `refusals` rather than plain on
/// standard error: a program whose own reader said a refused command line
/// at a priority of the journal says it there still, through a writer of
/// the journal's lines at that priority (the coordinator's ruling of
/// 2026-12-27, coretech-r14 item 5, until queue/04-argumentspieces brings
/// the one writer of a refusal's level).
#[expect(
    clippy::disallowed_methods,
    reason = "a program's command line is answered on its own standard output, the stream the person or the unit that started it reads, as every GNU program answers its own (CONTRIBUTING.md 6b)"
)]
pub fn invoked_with(
    program: &Program,
    version: &dyn Display,
    refusals: &mut dyn Write,
) -> ControlFlow<u8, Invocation> {
    let (called, words) = called_and_words(program, std::env::args_os());
    invocation(
        program,
        &words,
        &Environment::of_process(program),
        &called,
        version,
        &mut std::io::stdout().lock(),
        refusals,
    )
}

/// The name a process was called by, `arguments`' first -- the tree's
/// root name where it has none, as a process started with an empty
/// `argv` has --, and its words after it.
fn called_and_words(
    program: &Program,
    mut arguments: impl Iterator<Item = OsString>,
) -> (OsString, Vec<OsString>) {
    let called = arguments
        .next()
        .unwrap_or_else(|| OsString::from(program.root.name));
    (called, arguments.collect())
}

/// Writes `refused` to `error` for the program called as `called`; its
/// status. Where `error` refuses the words there is nowhere left to say
/// it, and the status is the refusal's all the same.
fn refused_into(refused: &Error, called: &OsStr, error: &mut dyn Write) -> u8 {
    let _unsayable = error
        .write_all(&refused.report(called))
        .and_then(|()| error.flush());
    refused.status
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::io::Write;
    use std::ops::ControlFlow;

    use super::{SUCCESS, USAGE, called_and_words, invocation, refused_into};
    use crate::grammar::{Argument, Arity, Command, Flag, Kind, Operand, Program};
    use crate::reader::{Environment, Error, Refusal};

    /// `-t, --tab`.
    static TAB: Flag = Flag::long("tab", "open a tab").short(b't');

    /// The tree of a program that takes a switch and files.
    static ROOT: Command = Command {
        flags: &[&TAB],
        operands: &[Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::Any,
            "a file to open",
        )],
        exits: &[&SUCCESS, &USAGE],
        ..Command::named("opener", "open files")
    };

    static PROGRAM: Program = Program {
        root: &ROOT,
        usage: 2,
        exits: &[&SUCCESS, &USAGE],
    };

    /// A stream that takes nothing.
    struct Full;

    impl Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What `words` come to, with what was written to each stream.
    fn answered(words: &[&str]) -> (ControlFlow<u8, Vec<OsString>>, String, String) {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        let (mut out, mut error) = (Vec::new(), Vec::new());
        let flow = invocation(
            &PROGRAM,
            &words,
            &Environment::default(),
            OsStr::new("./opener"),
            &"opener 1.0",
            &mut out,
            &mut error,
        );
        let flow = match flow {
            ControlFlow::Continue(invocation) => ControlFlow::Continue(invocation.operands),
            ControlFlow::Break(status) => ControlFlow::Break(status),
        };
        (
            flow,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&error).into_owned(),
        )
    }

    /// Verifies: REQ-ARG-15. Technique: partition -- a command line to run,
    /// the help, the version, a refusal. Oracle: specification (the GNU
    /// Coding Standards, 4.8.1 and 4.8.2: `--help` and `--version` on
    /// standard output and exit 0; a usage error on standard error, its
    /// status the program's).
    #[test]
    fn the_help_and_the_version_are_answered_a_refusal_said_and_the_rest_run() {
        let (flow, out, error) = answered(&["-t", "a", "b"]);
        assert_eq!(
            flow,
            ControlFlow::Continue(vec![OsString::from("a"), OsString::from("b")])
        );
        assert_eq!((out.as_str(), error.as_str()), ("", ""));

        let (flow, out, error) = answered(&["a", "--help"]);
        assert_eq!(flow, ControlFlow::Break(0));
        assert!(
            out.starts_with("Usage: opener [OPTION]... [FILE]...\n"),
            "{out}"
        );
        assert!(out.contains("  -t, --tab"), "{out}");
        assert_eq!(error, "");

        let (flow, out, error) = answered(&["--version"]);
        assert_eq!(flow, ControlFlow::Break(0));
        assert_eq!((out.as_str(), error.as_str()), ("opener 1.0\n", ""));

        let (flow, out, error) = answered(&["--tub"]);
        assert_eq!(flow, ControlFlow::Break(2));
        assert_eq!(out, "");
        assert_eq!(
            error,
            "./opener: unrecognized option '--tub'\nTry './opener --help' for more information.\n"
        );
    }

    /// Verifies: REQ-ARG-15. Technique: partition -- a stream that takes
    /// nothing, for an answer and for a refusal. Oracle: specification
    /// (gnulib's `close_stdout`: a failed write of the answer ends the
    /// program with `EXIT_FAILURE`; a refusal keeps its own status).
    #[test]
    fn an_answer_standard_output_refuses_ends_failed_and_a_refusal_keeps_its_status() {
        let mut error = Vec::new();
        let flow = invocation(
            &PROGRAM,
            &[OsString::from("--version")],
            &Environment::default(),
            OsStr::new("opener"),
            &"opener 1.0",
            &mut Full,
            &mut error,
        );
        assert!(matches!(flow, ControlFlow::Break(1)));
        assert_eq!(error, Vec::<u8>::new());
        let refused = Error {
            path: vec![&ROOT],
            refusal: Refusal::ExtraOperand(OsString::from("x")),
            status: 2,
        };
        assert_eq!(refused_into(&refused, OsStr::new("opener"), &mut Full), 2);
        let mut said = Vec::new();
        assert_eq!(refused_into(&refused, OsStr::new("opener"), &mut said), 2);
        assert_eq!(
            String::from_utf8_lossy(&said),
            "opener: extra operand 'x'\nTry 'opener --help' for more information.\n"
        );
    }

    /// Verifies: REQ-ARG-15. Technique: partition -- a process called by a
    /// name with words, and one started with an empty `argv`. Oracle:
    /// specification (POSIX `exec`: `argv[0]` is the name the process was
    /// called by, and may be absent; the tree's root name stands in).
    #[test]
    fn a_process_is_called_by_its_first_argument_or_else_by_its_tree() {
        let given = ["./opener", "-t", "a"].map(OsString::from);
        assert_eq!(
            called_and_words(&PROGRAM, given.into_iter()),
            (
                OsString::from("./opener"),
                vec![OsString::from("-t"), OsString::from("a")]
            )
        );
        assert_eq!(
            called_and_words(&PROGRAM, std::iter::empty()),
            (OsString::from("opener"), Vec::new())
        );
    }
}
