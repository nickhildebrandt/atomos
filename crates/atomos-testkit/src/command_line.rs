// SPDX-License-Identifier: Apache-2.0

//! A program's command line held to its tree in `atomos-arguments`' model
//! (the owner, 2026-12-23, D-20261223-0659-4: one way to read options in
//! all of atomos, GNU's), for every program of atomos:
//!
//! - a start line -- the words a unit, a D-Bus service file, a udev rule or
//!   another program starts it with -- read by the tree as a command to
//!   run, the invocation it reads given back for the test to look at
//!   ([`started`]): a start line the tree refuses is a program that does
//!   not start; a unit's command lines read as systemd reads them, by the
//!   one reader of unit files, `atomos-unit-file` ([`unit_commands`],
//!   [`unit_command`]) -- a D-Bus service file's `Exec=` too, one form
//!   with one reader (the coordinator's ruling of 2026-12-27) --, so that
//!   the words a test reads are the words the program receives;
//! - the program itself answering `--version`, `--help` and a word it does
//!   not know as every program of atomos answers them, before it does
//!   anything else ([`unanswered`]).
//!
//! Each says what breaks a rule in a sentence, so that a test asserts the
//! invocation or an empty list.

use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::Path;

use atomos_arguments::{Asked, Environment, Invocation, Program, read};
use atomos_journal::Priority;
use atomos_unit_file::Statement;
use atomos_unit_file::specifier::{UNKNOWN, Unit};

use crate::run::Run;

/// Why a start line is not read as the words its program receives.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// systemd does not read a unit's command line as written.
    #[error("{value:?} is not read by systemd as written: {cause}")]
    Unit {
        /// The command line.
        value: String,
        /// What systemd reads otherwise.
        cause: atomos_unit_file::command::Error,
    },
    /// systemd loads nothing of the unit file: a line of it it refuses.
    #[error("the unit file is not loaded by systemd: {refused}")]
    File {
        /// The line, and why.
        refused: atomos_unit_file::Refused,
    },
    /// A unit's command line holds a word only the machine fills in.
    #[error(
        "{value:?} holds a word only the machine fills in -- a variable, or a specifier of the \
         unit's name or of a person's directories --, so that its program receives another"
    )]
    FilledIn {
        /// The command line.
        value: String,
    },
}

/// Why words a program is started with start nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unstarted {
    /// The program's tree refuses them.
    #[error("{program} {words:?} is refused by its tree: {refusal}")]
    Refused {
        /// The program, its tree's root's name.
        program: &'static str,
        /// The words, after the program's name.
        words: Vec<OsString>,
        /// The refusal, in the words the program would say it in.
        refusal: String,
    },
    /// They ask for its help or its version.
    #[error("{program} {words:?} asks for the help or the version, and starts nothing")]
    Asked {
        /// The program, its tree's root's name.
        program: &'static str,
        /// The words, after the program's name.
        words: Vec<OsString>,
    },
}

/// The invocation `words`, a program's words after its name, start the
/// program of `line` with: what its tree reads them as, run as a unit or
/// another program runs it -- no variable of the environment standing for
/// a flag, and `POSIXLY_CORRECT` not set.
///
/// # Errors
///
/// Why the words start nothing: the tree refuses them, in the words the
/// program would say it in, or they ask for its help or its version.
pub fn started(line: &Program, words: &[impl AsRef<OsStr>]) -> Result<Invocation, Unstarted> {
    let words: Vec<OsString> = words
        .iter()
        .map(|word| word.as_ref().to_os_string())
        .collect();
    let program = line.root.name;
    match read(line, &words, &Environment::default()) {
        Ok(Asked::Run(invocation)) => Ok(invocation),
        Ok(Asked::Help(_) | Asked::Version) => Err(Unstarted::Asked { program, words }),
        Err(refused) => Err(Unstarted::Refused {
            program,
            refusal: String::from_utf8_lossy(&refused.refusal.text()).into_owned(),
            words,
        }),
    }
}

/// The commands of every command line `directive=value` of `text`, a unit
/// file's -- its statements read as systemd's parser reads them
/// (`atomos_unit_file::statements`), each value read as [`unit_command`]
/// reads it --, in order: each its prefixes, and the words its program
/// receives, the program first.
///
/// # Errors
///
/// A line systemd refuses the file for, or the first command line that is
/// not read as the words its program receives.
pub fn unit_commands(text: &str, directive: &str) -> Result<Vec<(String, Vec<String>)>, Error> {
    let mut commands = Vec::new();
    for statement in atomos_unit_file::statements(text) {
        match statement {
            Statement::Assigned(assignment) if assignment.key == directive => {
                commands.extend(unit_command(&assignment.value)?);
            }
            Statement::Refused(refused) => return Err(Error::File { refused }),
            _ => {}
        }
    }
    Ok(commands)
}

/// The commands of one command line of a unit's, `value`, as systemd reads
/// them (systemd.service(5) "Command lines": `atomos_unit_file::command`), one or
/// several parted by a lone `;`: each its prefixes and the words its
/// program receives, the program first -- for `@` without the process's
/// own name, which is no argument.
///
/// The unit is read as one whose name is not known, of a person's manager:
/// a specifier of the name or of a person's directories, which only the
/// machine resolves, is never guessed.
///
/// # Errors
///
/// What systemd reads otherwise than written -- an escape it does not
/// decode, a quote not closed, a specifier it does not know -- and a word
/// only the machine fills in: a variable, or a specifier of the unit's.
pub fn unit_command(value: &str) -> Result<Vec<(String, Vec<String>)>, Error> {
    let unknown = Unit {
        name: None,
        system: false,
    };
    let commands =
        atomos_unit_file::command::commands(value, &unknown).map_err(|cause| Error::Unit {
            value: value.to_owned(),
            cause,
        })?;
    commands
        .into_iter()
        .map(|command| {
            if command.words.iter().any(|word| word.contains(UNKNOWN)) {
                Err(Error::FilledIn {
                    value: value.to_owned(),
                })
            } else {
                Ok((command.prefixes, command.words))
            }
        })
        .collect()
}

/// Why a unit's start line does not start the program of a tree.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unrun {
    /// systemd does not read the unit's start lines as written.
    #[error(transparent)]
    Unread(#[from] Error),
    /// A start line names no program.
    #[error("a start line of the unit names no program")]
    NoProgram,
    /// A start line starts another program than the tree's.
    #[error("a start line starts {program}, not {name}")]
    Other {
        /// The program the line starts.
        program: String,
        /// The tree's root's name.
        name: &'static str,
    },
    /// The tree reads its words as no start.
    #[error(transparent)]
    Unstarted(#[from] Unstarted),
}

/// The invocations every command line `directive=` of `unit`, a unit
/// file's text, starts the program of `line` with: each line's program the
/// tree's -- a path whose last part is its root's name --, and the words
/// after it read by the tree as [`started`] reads them.
///
/// # Errors
///
/// What systemd does not read as written ([`unit_commands`]), a line that
/// starts no program or another one, or words the tree starts nothing with.
pub fn unit_started(unit: &str, directive: &str, line: &Program) -> Result<Vec<Invocation>, Unrun> {
    let name = line.root.name;
    unit_commands(unit, directive)?
        .into_iter()
        .map(|(_, words)| {
            let (program, words) = words.split_first().ok_or(Unrun::NoProgram)?;
            if !program.ends_with(&format!("/{name}")) {
                return Err(Unrun::Other {
                    program: program.clone(),
                    name,
                });
            }
            Ok(started(line, words)?)
        })
        .collect()
}

/// What breaks the rule in how `binary`, the program of `line`, answers its
/// command line: `--version` its one line (decision 0068), `--help` the
/// tree's help of its root, each on standard output and with 0, and a word
/// it does not know refused on standard error in GNU's words with the
/// tree's usage status -- each before it does anything else, which the
/// test gives it nothing to do with: no display, no credentials, no
/// socket. One sentence each; empty where nothing does.
#[must_use]
pub fn unanswered(binary: &Path, line: &Program) -> Vec<String> {
    unanswered_at(binary, line, None)
}

/// [`unanswered`] for a program that says a refused command line at
/// `level`, a priority of the journal (`atomos_output::invoked_with_refusals` over
/// `atomos_journal::Lines`): each of GNU's two lines an entry of the
/// catalogue's `command-line-refused`, as the journal's writer says it on a
/// standard error that is not the journal's stream; plain where `level` is
/// none.
#[must_use]
pub fn unanswered_at(binary: &Path, line: &Program, level: Option<Priority>) -> Vec<String> {
    let name = line.root.name;
    let called = binary.display().to_string();
    let unknown = "--atomos-no-such-option";
    let refused = format!(
        "{called}: unrecognized option '{unknown}'\nTry '{called} --help' for more information.\n"
    );
    let asked: [(&str, i32, String, String); 3] = [
        (
            "--version",
            0,
            format!("{}\n", atomos_version::Identity::of(name)),
            String::new(),
        ),
        (
            "--help",
            0,
            atomos_arguments::help(line, &[line.root]),
            String::new(),
        ),
        (
            unknown,
            i32::from(line.usage),
            String::new(),
            level.map_or_else(|| refused.clone(), |level| journalled(&refused, level)),
        ),
    ];
    let mut found = Vec::new();
    for (word, status, out, error) in asked {
        let ran = Run::new(binary)
            .args([word])
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("DISPLAY")
            .env_remove("CREDENTIALS_DIRECTORY")
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_PID")
            .env_remove("JOURNAL_STREAM")
            .output();
        let said = match ran {
            Ok(said) => said,
            Err(error) => {
                found.push(format!(
                    "{name} {word} did not end: {}",
                    atomos_error::said(&error)
                ));
                continue;
            }
        };
        let got = (
            said.status.code(),
            String::from_utf8_lossy(&said.stdout).into_owned(),
            String::from_utf8_lossy(&said.stderr).into_owned(),
        );
        if got != (Some(status), out.clone(), error.clone()) {
            found.push(format!(
                "{name} {word} ended {:?} saying {:?} and {:?} on its two streams, and is to \
                 end {status} saying {out:?} and {error:?}",
                got.0, got.1, got.2
            ));
        }
    }
    found
}

/// `text` as a program says it through `atomos_journal::Lines` at `level`
/// on a standard error that is not the journal's stream: each line an
/// entry of the catalogue's `command-line-refused`, written by the
/// journal's own writer, so that the test's oracle is the program's form.
fn journalled(text: &str, level: Priority) -> String {
    let mut said: Vec<u8> = Vec::new();
    {
        let mut lines = atomos_journal::command_line_refusals(&mut said, level);
        let _written = lines.write_all(text.as_bytes());
    }
    String::from_utf8_lossy(&said).into_owned()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_arguments::{
        Argument, Arity, Command, FAILURE, Flag, Kind, Operand, Program, SUCCESS, USAGE,
    };

    use super::{Error, Unstarted, started, unanswered, unit_command, unit_commands};

    /// `--tab`.
    static TAB: Flag = Flag::long("tab", "open a tab");

    /// A program that takes `--tab` and files.
    static ROOT: Command = Command {
        flags: &[&TAB],
        operands: &[Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::Any,
            "a file to open",
        )],
        exits: &[&SUCCESS, &FAILURE, &USAGE],
        ..Command::named("atomos-opener", "open files")
    };

    static LINE: Program = Program {
        root: &ROOT,
        usage: USAGE.status,
        exits: &[&SUCCESS, &FAILURE, &USAGE],
    };

    /// Verifies: REQ-ARG-17. Technique: partition -- a start line the tree
    /// reads, one it refuses, one that asks for the help and one for the
    /// version. Oracle: specification (a start line runs the program only
    /// where its tree reads it as a command to run).
    #[test]
    fn a_start_line_gives_its_invocation_and_each_other_is_said() {
        let invocation = started(&LINE, &["--tab", "a", "b"]).unwrap_or_else(|why| panic!("{why}"));
        assert!(invocation.flag(&TAB));
        assert_eq!(invocation.operands, ["a", "b"]);
        assert_eq!(
            started(&LINE, &["--tub"]).err(),
            Some(Unstarted::Refused {
                program: "atomos-opener",
                words: vec!["--tub".into()],
                refusal: "unrecognized option '--tub'".to_owned(),
            })
        );
        assert_eq!(
            started(&LINE, &["--tub"])
                .map_err(|why| why.to_string())
                .err()
                .as_deref(),
            Some("atomos-opener [\"--tub\"] is refused by its tree: unrecognized option '--tub'")
        );
        for asked in ["--help", "--version"] {
            assert_eq!(
                started(&LINE, &[asked]).err(),
                Some(Unstarted::Asked {
                    program: "atomos-opener",
                    words: vec![asked.into()],
                })
            );
        }
    }

    /// The commands `pairs` name, each its prefixes and its words.
    fn commands(pairs: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
        pairs
            .iter()
            .map(|(prefixes, words)| {
                (
                    (*prefixes).to_owned(),
                    words.iter().map(|word| (*word).to_owned()).collect(),
                )
            })
            .collect()
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each prefix, `@` and
    /// the name it gives the process, a plain word, both quotes, quotes
    /// inside a word, each escape decoded, `%%` and `$$`, `:` and `$$`, a
    /// lone `;` and `\;`, a tab, a line continued and a comment, and each
    /// way a line is not what its program receives. Oracle: specification
    /// (systemd.service(5) "Command lines": `@` hands the second word as
    /// the process's name, never as an argument; systemd.syntax(7)).
    #[test]
    fn a_unit_s_command_line_is_read_as_systemd_reads_it() {
        let unit = "[Service]\nExecStart=-@/usr/lib/atomos/atomos-x take \"a b\" 'c' \
                    d\\\"e 100%% $$HOME x \\; a\"b c\"d\tz\n# ExecStart=/bin/false\n\
                    ExecStartPre=+:|/bin/true $$a\nExecStartPost=/bin/a x ; /bin/b \\\n  y\n\
                    ExecStop = /bin/c\n";
        assert_eq!(
            unit_commands(unit, "ExecStart"),
            Ok(commands(&[(
                "-@",
                &[
                    "/usr/lib/atomos/atomos-x",
                    "a b",
                    "c",
                    "d\"e",
                    "100%",
                    "$HOME",
                    "x",
                    ";",
                    "ab cd",
                    "z",
                ],
            )]))
        );
        assert_eq!(
            unit_commands(unit, "ExecStartPre"),
            Ok(commands(&[("+:|", &["/bin/true", "$$a"])]))
        );
        assert_eq!(
            unit_commands(unit, "ExecStartPost"),
            Ok(commands(&[("", &["/bin/a", "x"]), ("", &["/bin/b", "y"])]))
        );
        assert_eq!(
            unit_commands(unit, "ExecStop"),
            Ok(commands(&[("", &["/bin/c"])]))
        );
        assert_eq!(
            unit_command("a\\n\\tb \\x41 %T"),
            Ok(commands(&[("", &["a\n\tb", "A", "/tmp"])]))
        );
        for (line, why) in [
            ("a \"b", "a \" it opens is never closed"),
            ("a \\q", "\\q is no escape systemd decodes"),
            ("take %z", "\"%z\" holds a specifier systemd does not know"),
            ("%n", "only the machine determines the program \"%n\""),
        ] {
            assert_eq!(
                unit_command(line)
                    .map_err(|error| match error {
                        Error::Unit { cause, .. } => cause.to_string(),
                        other => other.to_string(),
                    })
                    .err()
                    .as_deref(),
                Some(why),
                "{line}"
            );
        }
        for line in [
            "take %i",
            "take %n",
            "take %t",
            "echo $HOME",
            "echo ${HOME}",
        ] {
            assert_eq!(
                unit_command(line),
                Err(Error::FilledIn {
                    value: line.to_owned()
                }),
                "{line}"
            );
        }
        assert!(matches!(
            unit_commands("[Service]\nExecStart=a \"b\n", "ExecStart"),
            Err(Error::Unit { .. })
        ));
        // systemd loads nothing of a file whose header it refuses.
        assert!(matches!(
            unit_commands("[Service\nExecStart=/bin/a\n", "ExecStart"),
            Err(Error::File { .. })
        ));
    }

    /// Verifies: REQ-ARG-15. Technique: partition -- a program that
    /// answers nothing as it should, and one that cannot be started.
    /// Oracle: specification (the GNU Coding Standards, 4.8: `--version`
    /// and `--help` on standard output with 0, a usage error on standard
    /// error with the usage status). Every program holds the kept case.
    #[test]
    fn a_program_that_does_not_answer_as_its_tree_says_is_said_each_way() {
        let said = unanswered(Path::new("/bin/true"), &LINE);
        assert_eq!(said.len(), 3, "{said:?}");
        for (place, word) in ["--version", "--help", "--atomos-no-such-option"]
            .into_iter()
            .enumerate()
        {
            assert!(
                said[place].starts_with(&format!("atomos-opener {word} ended Some(0) saying")),
                "{said:?}"
            );
        }
        let gone = unanswered(Path::new("/nonexistent/atomos-opener"), &LINE);
        assert_eq!(gone.len(), 3, "{gone:?}");
        assert!(
            gone.iter().all(|line| line.contains(" did not end: ")),
            "{gone:?}"
        );
    }
}
