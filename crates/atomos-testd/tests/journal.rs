// SPDX-License-Identifier: Apache-2.0

//! The commands a claim's script reads the journal by, run as a script runs
//! them -- `atomos-testd journal-cursor`, `journal-says` and `read-journal`
//! -- each over a stand-in for `journalctl`, first on the path, that says
//! what a journal of the test's says: never the machine's own. Words its
//! tree refuses are refused in GNU's words with the usage status, 2.

use atomos_testkit::run::Run;

/// The stand-in, saying what `script` says, in a directory of its own put
/// first on the path.
struct Journal {
    /// Its directory, there until the test ends.
    _directory: tempfile::TempDir,
    /// The path the daemon is run with.
    path: String,
}

impl Journal {
    /// No journalctl anywhere on the path: a directory of nothing.
    fn nowhere() -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().display().to_string();
        Self {
            _directory: directory,
            path,
        }
    }

    fn saying(script: &str) -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        atomos_testkit::executable::write(
            directory.path().join("journalctl"),
            format!("#!/bin/sh\n{script}\n"),
            0o755,
        );
        let path = format!("{}:/usr/bin:/bin", directory.path().display());
        Self {
            _directory: directory,
            path,
        }
    }

    /// `atomos-testd` run with `arguments`: whether it ended with 0, and
    /// what it printed and complained of.
    fn asked(&self, arguments: &[&str]) -> (bool, String, String) {
        let (status, printed, said) = self.ended(arguments);
        (status == Some(0), printed, said)
    }

    /// `atomos-testd` run with `arguments`: its exit status, and what it
    /// printed and complained of.
    fn ended(&self, arguments: &[&str]) -> (Option<i32>, String, String) {
        let out = Run::new(PROGRAM)
            .args(arguments)
            .env("PATH", &self.path)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// What the program says to words of `command` its tree refuses for
/// `why`: GNU's line, and its pointer to the command's help.
fn refused(command: &str, why: &str) -> String {
    format!("{PROGRAM}: {why}\nTry '{PROGRAM} {command} --help' for more information.\n")
}

#[test]
fn journal_cursor_prints_where_the_journal_ends_and_fails_where_it_cannot_say() {
    let journal = Journal::saying("echo 'a line'; echo '-- cursor: s=1;i=2'");
    assert_eq!(
        journal.asked(&["journal-cursor"]),
        (true, "s=1;i=2\n".to_owned(), String::new())
    );
    assert_eq!(
        journal.ended(&["journal-cursor", "--boot"]),
        (
            Some(2),
            String::new(),
            refused("journal-cursor", "unrecognized option '--boot'")
        )
    );

    let none = Journal::saying("echo 'a line'");
    let (worked, printed, said) = none.asked(&["journal-cursor"]);
    assert!(!worked && printed.is_empty(), "{printed}");
    assert!(
        said.starts_with("journal-cursor: journalctl --quiet --show-cursor"),
        "{said}"
    );
    assert!(said.contains("said no cursor"), "{said}");
}

#[test]
fn journal_says_holds_quietly_where_the_line_is_there_and_says_why_where_it_is_not() {
    let journal = Journal::saying("echo 'kept 1234'");
    assert_eq!(
        journal.asked(&["journal-says", "--line", "kept 1234", "--", "--boot"]),
        (true, String::new(), String::new())
    );
    let (worked, printed, said) =
        journal.asked(&["journal-says", "--line", "kept 12345", "--", "--boot"]);
    assert!(!worked && printed.is_empty(), "{printed}");
    assert!(
        said.starts_with(
            "journal-says: journalctl --boot printed no line that is \"kept 12345\" within 0 s"
        ),
        "{said}"
    );
    // journalctl's words not after `--` are read as the daemon's own.
    assert_eq!(
        journal.ended(&["journal-says", "--line", "kept 1234", "--boot", "-o"]),
        (
            Some(2),
            String::new(),
            refused("journal-says", "unrecognized option '--boot'")
        )
    );
}

#[test]
fn read_journal_prints_a_whole_read_as_journalctl_did_and_nothing_of_one_that_never_was() {
    let journal = Journal::saying("echo \"read with $*\"; echo 'a warning' >&2");
    assert_eq!(
        journal.asked(&["read-journal", "--", "--boot", "--output=cat"]),
        (
            true,
            "read with --boot --output=cat\n".to_owned(),
            "a warning\n".to_owned()
        )
    );

    let failing = Journal::saying("echo 'No journal files were found.' >&2; exit 1");
    assert_eq!(
        failing.asked(&["read-journal", "--", "--boot"]),
        (
            false,
            String::new(),
            "No journal files were found.\n".to_owned()
        )
    );

    let (worked, printed, said) = Journal::nowhere().asked(&["read-journal", "--", "--boot"]);
    assert!(!worked && printed.is_empty(), "{printed}");
    assert!(
        said.starts_with("read-journal: journalctl could not be run: "),
        "{said}"
    );

    let skipping =
        Journal::saying("echo 'a line'; echo 'Journal file x is truncated, ignoring file.' >&2");
    let (worked, printed, said) = skipping.asked(&["read-journal", "--", "--boot"]);
    assert!(!worked && printed.is_empty(), "{printed}");
    assert!(
        said.starts_with(
            "read-journal: journalctl --boot left a journal file out in each of its 3 reads: \
             Journal file x is truncated, ignoring file."
        ),
        "{said}"
    );
}

#[test]
fn journal_after_holds_where_the_unit_says_the_line_after_the_command_and_says_why_where_not() {
    let directory = tempfile::tempdir().expect("a directory");
    let done = directory.path().join("done");
    // The cursor before; the unit's line only after it, and only once the
    // command has run.
    let journal = Journal::saying(&format!(
        "case \"$*\" in *--show-cursor*) echo '-- cursor: before'; exit 0;; esac; \
         case \"$*\" in *'--unit=unbound.service --after-cursor=before'*) ;; *) exit 0;; esac; \
         [ -e {done} ] && echo 'rpz: applied [feodo] 192.0.2.7/32 rpz-nxdomain'; true",
        done = done.display()
    ));
    let touch = format!("touch {}", done.display());
    let asked = |command: &[&str], unit: &str| {
        let mut arguments = vec![
            "journal-after",
            "--unit",
            unit,
            "--contains",
            "rpz: applied [feodo] 192.0.2.7/32",
            "--within",
            "3",
            "--",
            "timeout",
            "3",
        ];
        arguments.extend_from_slice(command);
        journal.asked(&arguments)
    };
    assert_eq!(
        asked(&["/bin/sh", "-c", &touch], "unbound.service"),
        (true, String::new(), String::new())
    );
    let (worked, _, said) = asked(&["/bin/sh", "-c", "exit 3"], "unbound.service");
    assert!(!worked);
    assert!(
        said.starts_with("journal-after: timeout 3 /bin/sh -c exit 3 exited with exit status: 3"),
        "{said}"
    );
    let (worked, _, said) = asked(&["/bin/sh", "-c", &touch], "named.service");
    assert!(!worked);
    assert!(
        said.contains("--unit=named.service --after-cursor=before printed no line holding"),
        "{said}"
    );
    assert_eq!(
        journal.ended(&["journal-after", "--unit", "unbound.service"]),
        (
            Some(2),
            String::new(),
            refused("journal-after", "missing command operand")
        )
    );
}
