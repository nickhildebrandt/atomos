// SPDX-License-Identifier: Apache-2.0

//! An app's command line held to its tree in `atomos-arguments`' model
//! (the owner, 2026-12-23, D-20261223-0659-4: one way to read options in
//! all of atomos):
//!
//! - every start line of the app's -- each `Exec=` key of its desktop
//!   entry's template and of each D-Bus service file under its `data/` --
//!   read by the tree, the field codes a launcher fills given as it fills
//!   them ([`unread`]): a start line the tree refuses is an app that does
//!   not start;
//! - the switch the app's unit starts it with ([`APP_SERVICE`], declared
//!   once beside the help and the version) read by the tree as that switch
//!   ([`unserved`]): a unit whose start line the tree refuses is an app the
//!   bus cannot start, once the tree reads the app's words;
//! - the program itself answering `--version`, `--help` and a word it does
//!   not know as every program of atomos answers them, before it opens a
//!   display ([`unanswered`]).
//!
//! Each says what breaks a rule, one sentence each, so that a test asserts
//! the list empty.

use std::ffi::OsString;
use std::path::Path;

use atomos_arguments::{APP_SERVICE, APP_SERVICE_NAME, Asked, Environment, Program, read};
use atomos_testkit::run::Run;

/// The file a launcher hands for a field code of a file or a URL: one,
/// whichever the code -- a list of one is a list.
const FILE: &str = "/home/person/document";

/// What breaks the rule in the start lines of the app whose crate is
/// `crate_directory` and whose tree is `line`: each `Exec=` of every
/// desktop entry's template (`data/*.desktop.in`) and of every D-Bus
/// service file (`data/*.service` with a `[D-BUS Service]` group, unless
/// it names the unit the bus starts it by, `SystemdService=`), its
/// program the tree's -- by its name, or its path ending in it -- and its
/// words read by the tree as a command to run. A field code (the Desktop
/// Entry Specification, "The Exec key") is given as a launcher fills it:
/// `%f`, `%F`, `%u` and `%U` a file, `%%` a percent sign; any other is
/// said, as is a start file that cannot be read. One sentence each; empty
/// where nothing does.
#[must_use]
pub fn unread(line: &Program, crate_directory: &Path) -> Vec<String> {
    let data = crate_directory.join("data");
    let listed = std::fs::read_dir(&data).and_then(|entries| {
        entries
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<Vec<OsString>, _>>()
    });
    let mut names = match listed {
        Ok(names) => names,
        Err(error) => {
            return vec![format!(
                "the app's data {} cannot be read: {}",
                data.display(),
                atomos_error::said(&error)
            )];
        }
    };
    names.sort();
    let mut found = Vec::new();
    for name in names {
        let name = name.to_string_lossy().into_owned();
        let path = data.join(&name);
        if !(name.ends_with(".desktop.in") || name.ends_with(".service")) {
            continue;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                found.push(format!(
                    "{name} cannot be read: {}",
                    atomos_error::said(&error)
                ));
                continue;
            }
        };
        // A bus service file that names its unit (`SystemdService=`) is
        // started by that unit, never by its `Exec=`: the person's bus asks
        // the system's manager for it (decision 0228, amended 2026-12-26),
        // and its `Exec=/bin/false` starts nothing.
        if name.ends_with(".service")
            && (!text.lines().any(|row| row.trim() == "[D-BUS Service]")
                || text
                    .lines()
                    .any(|row| row.trim_start().starts_with("SystemdService=")))
        {
            continue;
        }
        for exec in text
            .lines()
            .map(str::trim)
            .filter_map(|row| row.strip_prefix("Exec"))
            .filter_map(|rest| rest.trim_start().strip_prefix('='))
        {
            found.extend(
                start_line(line, exec.trim())
                    .map(|why| format!("{name}: Exec={}: {why}", exec.trim())),
            );
        }
    }
    found
}

/// Why `exec`, the value of an `Exec` key, does not start the program of
/// `line` with words its tree reads as a command to run; none where it
/// does.
fn start_line(line: &Program, exec: &str) -> Option<String> {
    let mut words = exec.split_whitespace();
    let program = words.next().unwrap_or_default();
    let name = line.root.name;
    if program != name && !program.ends_with(&format!("/{name}")) {
        return Some(format!("it starts {program}, and the tree is {name}'s"));
    }
    let mut given = Vec::new();
    for word in words {
        match filled(word) {
            Ok(word) => given.push(word),
            Err(unfilled) => return Some(atomos_error::said(&unfilled)),
        }
    }
    match read(line, &given, &Environment::default()) {
        Ok(Asked::Run(_)) => None,
        Ok(Asked::Help(_) | Asked::Version) => {
            Some("it asks for the help or the version, and starts nothing".to_owned())
        }
        Err(refused) => Some(format!(
            "the tree refuses it: {}",
            String::from_utf8_lossy(&refused.refusal.text())
        )),
    }
}

/// A word of a start line that a launcher would not hand on as it stands.
#[derive(Debug, thiserror::Error)]
enum Unfilled {
    /// The word is quoted, which no start line of an app's is.
    #[error("its word {0} is quoted, which no start line here is")]
    Quoted(String),
    /// The word holds a field code other than a file's, a URL's or `%%`.
    #[error("its word {word} holds the field code %{code}, which the app is not started with")]
    Code {
        /// The word as written.
        word: String,
        /// The code's letter, none where the word ends with `%`.
        code: String,
    },
}

/// `word` with each field code filled as a launcher fills it: a file for
/// `%f`, `%F`, `%u` and `%U`, a percent sign for `%%`; quoting, which the
/// app's start lines do not use, and any other code refused.
fn filled(word: &str) -> Result<OsString, Unfilled> {
    if word.contains(['"', '\'', '\\']) {
        return Err(Unfilled::Quoted(word.to_owned()));
    }
    let mut out = String::new();
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            out.push(character);
            continue;
        }
        match characters.next() {
            Some('f' | 'F' | 'u' | 'U') => out.push_str(FILE),
            Some('%') => out.push('%'),
            code => {
                return Err(Unfilled::Code {
                    word: word.to_owned(),
                    code: code.map_or_default(String::from),
                });
            }
        }
    }
    Ok(OsString::from(out))
}

/// What breaks the rule in how `binary`, the program of `line`, answers its
/// command line: `--version` its one line, `--help` the tree's help of its
/// root, each on standard output and with 0, and a word it does not know
/// refused on standard error in GNU's words with the tree's usage status --
/// each before the program opens a display, which the test gives it none
/// of. One sentence each; empty where nothing does.
#[must_use]
pub fn unanswered(binary: &Path, line: &Program) -> Vec<String> {
    let name = line.root.name;
    let called = binary.display().to_string();
    let unknown = "--atomos-no-such-option";
    let asked: [(&str, i32, String, String); 3] = [
        (
            "--version",
            0,
            format!("{name} {}\n", atomos_version::STATED),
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
            format!(
                "{called}: unrecognized option '{unknown}'\nTry '{called} --help' for more \
                 information.\n"
            ),
        ),
    ];
    let mut found = Vec::new();
    for (word, status, out, error) in asked {
        let ran = Run::new(binary)
            .args([word])
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("DISPLAY")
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

/// What breaks the rule that the tree `line` takes the switch every app's
/// unit starts the app with -- [`APP_SERVICE`], the word the unit's writer
/// writes from the same declaration (decision 0239) --: read alone, it is
/// a command to run that names that switch. One sentence; empty where the
/// tree takes it. Asked of every app by the conformance check, so that an
/// app added is held to it without a line of its own.
#[must_use]
pub fn unserved(line: &Program) -> Vec<String> {
    let word = format!("--{APP_SERVICE_NAME}");
    let why = match read(line, &[OsString::from(&word)], &Environment::default()) {
        Ok(Asked::Run(invocation)) if invocation.flag(&APP_SERVICE) => return Vec::new(),
        // The help and the version are their own flags, which the switch's
        // name never reads as: what is left is a flag of the tree's own.
        Ok(Asked::Run(_) | Asked::Help(_) | Asked::Version) => {
            "the tree reads it as another word".to_owned()
        }
        Err(refused) => format!(
            "the tree refuses it: {}",
            String::from_utf8_lossy(&refused.refusal.text())
        ),
    };
    vec![format!(
        "{word}, the switch the app's unit starts it with: {why}"
    )]
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_arguments::{
        APP_SERVICE, Argument, Arity, Command, FAILURE, Flag, Kind, Operand, Program, SUCCESS,
        USAGE,
    };

    use super::{unanswered, unread, unserved};

    /// `--tab`.
    static TAB: Flag = Flag::long("tab", "open a tab");

    /// An app that takes `--tab` and files.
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

    /// An app that takes `--tab`, files, and the switch its unit starts it
    /// with.
    static SERVED_ROOT: Command = Command {
        flags: &[&TAB, &APP_SERVICE],
        operands: &[Operand::new(
            Argument::new("FILE", Kind::Path),
            Arity::Any,
            "a file to open",
        )],
        exits: &[&SUCCESS, &FAILURE, &USAGE],
        ..Command::named("atomos-opener", "open files")
    };

    static SERVED: Program = Program {
        root: &SERVED_ROOT,
        usage: USAGE.status,
        exits: &[&SUCCESS, &FAILURE, &USAGE],
    };

    /// A flag of the tree's own by the switch's name, not the switch.
    static OWN_SWITCH: Flag = Flag::long("gapplication-service", "a word of its own");

    /// An app that takes a flag of its own by the switch's name.
    static OWN_ROOT: Command = Command {
        flags: &[&OWN_SWITCH],
        exits: &[&SUCCESS, &FAILURE, &USAGE],
        ..Command::named("atomos-opener", "open files")
    };

    static OWN: Program = Program {
        root: &OWN_ROOT,
        usage: USAGE.status,
        exits: &[&SUCCESS, &FAILURE, &USAGE],
    };

    /// Verifies: REQ-ARG-16. Technique: partition -- a tree that takes the
    /// unit's switch, one that refuses it, one that reads its name as a
    /// flag of its own. Oracle: specification (decision 0239: every app's
    /// unit starts it with the one switch, which its tree takes).
    #[test]
    fn a_tree_that_does_not_take_the_unit_s_switch_is_said() {
        assert_eq!(unserved(&SERVED), Vec::<String>::new());
        assert_eq!(
            unserved(&OWN),
            [
                "--gapplication-service, the switch the app's unit starts it with: the tree reads \
                 it as another word"
            ]
        );
        assert_eq!(
            unserved(&LINE),
            [
                "--gapplication-service, the switch the app's unit starts it with: the tree \
                 refuses it: unrecognized option '--gapplication-service'"
            ]
        );
    }

    /// A crate whose `data/` holds `files`, each a name and its text.
    fn crate_with(files: &[(&str, &str)]) -> tempfile::TempDir {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::create_dir(directory.path().join("data"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (name, text) in files {
            std::fs::write(directory.path().join("data").join(name), text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        directory
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- start lines the tree
    /// reads (no word, a switch, each file code, one to a line as the
    /// specification allows, `%%`, a path to the program; a systemd unit,
    /// a bus service its unit starts and a file of no start line passed
    /// over) and lines and files that
    /// break the rule each way. Oracle: specification (the
    /// Desktop Entry Specification's `Exec` key and field codes; the
    /// D-Bus Specification's service files).
    #[test]
    fn every_start_line_is_read_by_the_tree_and_each_break_is_said() {
        let kept = crate_with(&[
            (
                "de.ts13.atomos.Opener.desktop.in",
                "[Desktop Entry]\nExec=atomos-opener %U\n\n[Desktop Action tab]\n\
                 Exec = atomos-opener --tab %f\n\n[Desktop Action all]\nExec=atomos-opener %F\n\n\
                 [Desktop Action address]\nExec=atomos-opener --tab %u\n\n\
                 [Desktop Action percent]\nExec=atomos-opener -- 100%%\n",
            ),
            (
                "de.ts13.atomos.Opener.service",
                "[D-BUS Service]\nName=de.ts13.atomos.Opener\nExec=/usr/bin/atomos-opener\n",
            ),
            (
                "atomos-opener.service",
                "[Unit]\n[Service]\nExecStart=/bin/false\n",
            ),
            (
                "de.ts13.atomos.Opener.Search.service",
                "[D-BUS Service]\nName=de.ts13.atomos.Opener.Search\nExec=/bin/false\n\
                 SystemdService=app-de.ts13.atomos.Opener.service\n",
            ),
            ("style.css", "Exec=nothing\n"),
        ]);
        assert_eq!(unread(&LINE, kept.path()), Vec::<String>::new());
        // `--tab=%%` is refused as a switch given an argument: the test of
        // a refusal by the tree. Every other way of breaking it is said.
        let broken = crate_with(&[
            (
                "a.desktop.in",
                "[Desktop Entry]\nExec=atomos-other\nExec=atomos-opener --help\n\
                 Exec=atomos-opener --tab=%%\nExec=atomos-opener \"%f\"\n\
                 Exec=atomos-opener %i\nExec=atomos-opener %\n",
            ),
            (
                "b.service",
                "[D-BUS Service]\nExec=/usr/bin/atomos-opener --gapplication-service\n",
            ),
        ]);
        std::fs::write(broken.path().join("data/c.desktop.in"), b"Exec=\xff\n")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = unread(&LINE, broken.path());
        let Some((unreadable, lines)) = said.split_last() else {
            panic!("nothing was said");
        };
        assert!(
            unreadable.starts_with("c.desktop.in cannot be read: "),
            "{said:?}"
        );
        assert_eq!(
            lines,
            [
                "a.desktop.in: Exec=atomos-other: it starts atomos-other, and the tree is \
                 atomos-opener's",
                "a.desktop.in: Exec=atomos-opener --help: it asks for the help or the version, \
                 and starts nothing",
                "a.desktop.in: Exec=atomos-opener --tab=%%: the tree refuses it: option \
                 '--tab' doesn't allow an argument",
                "a.desktop.in: Exec=atomos-opener \"%f\": its word \"%f\" is quoted, which no \
                 start line here is",
                "a.desktop.in: Exec=atomos-opener %i: its word %i holds the field code %i, \
                 which the app is not started with",
                "a.desktop.in: Exec=atomos-opener %: its word % holds the field code %, which \
                 the app is not started with",
                "b.service: Exec=/usr/bin/atomos-opener --gapplication-service: the tree \
                 refuses it: unrecognized option '--gapplication-service'",
            ]
        );
        let none =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = unread(&LINE, none.path());
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("the app's data "), "{said:?}");
    }

    /// Verifies: REQ-ARG-15. Technique: partition -- a program that
    /// answers nothing as it should, and one that cannot be started.
    /// Oracle: specification (the GNU Coding Standards, 4.8: `--version`
    /// and `--help` on standard output with 0, a usage error on standard
    /// error with the usage status). The kept case is the shell's today,
    /// and every app's once the own application library reads its words
    /// (05-uiapplication1).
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
