// SPDX-License-Identifier: Apache-2.0

//! The credentials systemd handed the unit the daemon runs in, as
//! `read-credentials <default> <name>...`: the program of the unit
//! `updates:quorum_uncredentialed` starts, made as the units that ask a
//! cluster's etcd are (roadmap M5.244).
//!
//! Every file of the unit's credential directory -- `$CREDENTIALS_DIRECTORY`,
//! where systemd puts what it read for the unit as it started it
//! (systemd.exec(5)) -- opened, read to its end and let go, and said read by
//! its name; one that holds the unit's default -- what systemd hands in
//! place of a source that does not read (`SetCredential=`) -- said handed
//! its default instead, and not counted; every name it was told and found
//! no file of said not handed, and every file of a name it was not told
//! said handed undeclared; then how many of the names it was told it read.
//! What a credential holds is never said, nor kept: a name, a count, and
//! why a read failed -- the system's error -- alone, as one of them is a
//! client's private key; of each file no more than the default and one
//! byte is held, to be told from it, and wiped at once.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

/// The verb, as the daemon is run with it.
pub(crate) const VERB: &str = "read-credentials";

/// The variable systemd names the unit's credential directory in.
const DIRECTORY: &str = "CREDENTIALS_DIRECTORY";

/// `read-credentials <default> <name>...`: [`read`] of the directory
/// systemd named, said on its standard output, the unit's journal; a
/// success where every name was read and nothing else was handed. Told no
/// default or no name, its usage on its standard error, and a failure.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn read_credentials(arguments: &[String]) -> ExitCode {
    let Some((default, declared)) = arguments
        .split_first()
        .filter(|(_, names)| !names.is_empty())
    else {
        return crate::program::exited(VERB, Err(format!("usage: {VERB} <default> <name>...")));
    };
    let directory = std::env::var_os(DIRECTORY);
    let (said, handed) = read(directory.as_deref().map(Path::new), default, declared);
    print!("{said}");
    if handed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What the credential directory `directory` holds of `declared`, a line
/// each, and whether it was handed whole: each of its files read to its end
/// by its name -- `read <name>`, `<name> was handed its default, not its
/// file` where it holds `default` and nothing else, or `<name> could not
/// be read: <why>` -- in the order of their names; each of `declared` it
/// has no file of,
/// `<name> was not handed`; each it has and `declared` does not name,
/// `<name> was handed undeclared`; and last `<n> of <m> declared
/// credentials read`. Whole where every one of `declared` was read and
/// nothing else is there. No directory -- none named, or none there -- is
/// one that holds nothing, said first.
fn read(directory: Option<&Path>, default: &str, declared: &[String]) -> (String, bool) {
    let mut said = String::new();
    // Every file there, and those of them read to their end.
    let (mut found, mut read): (BTreeSet<String>, BTreeSet<String>) = Default::default();
    // Those of them that hold the default.
    let mut defaulted = 0;
    match directory.map(std::fs::read_dir) {
        None => said.push_str("no credential directory was named ($CREDENTIALS_DIRECTORY)\n"),
        Some(Err(why)) => {
            let _ = writeln!(said, "the credential directory: {why}");
        }
        Some(Ok(entries)) => {
            let mut files: Vec<(String, std::path::PathBuf)> = entries
                .filter_map(Result::ok)
                .map(|entry| {
                    (
                        entry.file_name().to_string_lossy().into_owned(),
                        entry.path(),
                    )
                })
                .collect();
            files.sort();
            for (name, path) in files {
                match read_through(&path, default.as_bytes()) {
                    Ok(false) => {
                        let _ = writeln!(said, "read {name}");
                        read.insert(name.clone());
                    }
                    Ok(true) => {
                        let _ = writeln!(said, "{name} was handed its default, not its file");
                        defaulted += 1;
                    }
                    Err(why) => {
                        let _ = writeln!(said, "{name} could not be read: {why}");
                    }
                }
                found.insert(name);
            }
        }
    }
    let declared: BTreeSet<&str> = declared.iter().map(String::as_str).collect();
    for name in declared.iter().filter(|name| !found.contains(**name)) {
        let _ = writeln!(said, "{name} was not handed");
    }
    let mut undeclared = 0;
    for name in found
        .iter()
        .filter(|name| !declared.contains(name.as_str()))
    {
        undeclared += 1;
        let _ = writeln!(said, "{name} was handed undeclared");
    }
    let counted = declared.iter().filter(|name| read.contains(**name)).count();
    let _ = writeln!(
        said,
        "{counted} of {} declared credentials read",
        declared.len()
    );
    let whole =
        counted == declared.len() && undeclared == 0 && defaulted == 0 && read.len() == found.len();
    (said, whole)
}

/// The file at `path` opened and read to its end, what it holds let go as
/// it is read: whether it holds `default` and nothing else. Its first
/// bytes, as many as `default` has and one more, are held to be told from
/// it, and wiped as soon as they are.
fn read_through(path: &Path, default: &[u8]) -> Result<bool, std::io::Error> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut head = Vec::with_capacity(default.len().saturating_add(1));
    let headed = (&mut file)
        .take(
            u64::try_from(default.len())
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_end(&mut head);
    let is_default = head == default;
    head.fill(0);
    headed?;
    std::io::copy(&mut file, &mut std::io::sink())?;
    Ok(is_default)
}

#[cfg(test)]
mod tests {
    //! Technique: equivalence partitioning of a credential directory --
    //! whole, a declared name missing, a name undeclared, a file that does
    //! not read, none at all. Oracle: systemd.exec(5), a credential a file
    //! of the directory by its name; and that what a file holds is never
    //! among what is said.

    use super::read;

    /// The names, as the claim declares them.
    fn declared(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A directory of the test's own holding `files`, each a name and what
    /// it holds.
    fn directory(files: &[(&str, &str)]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        for (name, held) in files {
            std::fs::write(directory.path().join(name), held).expect("written");
        }
        directory
    }

    /// What a file of the tests holds: never said.
    const HELD: &str = "-----BEGIN PRIVATE KEY----- never said";

    /// The default the unit hands in place of a source that does not read.
    const DEFAULT: &str = "not made yet";

    #[test]
    fn a_credential_handed_its_default_is_named_and_not_counted() {
        // The boundary about the default: it alone, it and one byte more,
        // one byte short of it.
        let at = directory(&[
            ("a.crt", DEFAULT),
            ("b.key", "not made yet."),
            ("c.crt", "not made ye"),
        ]);
        let (said, whole) = read(
            Some(at.path()),
            DEFAULT,
            &declared(&["a.crt", "b.key", "c.crt"]),
        );
        assert!(!whole);
        assert_eq!(
            said,
            "a.crt was handed its default, not its file\nread b.key\nread c.crt\n2 of 3 declared \
             credentials read\n"
        );
    }

    #[test]
    fn every_declared_credential_handed_is_read_by_its_name_and_counted() {
        let at = directory(&[("b.key", HELD), ("a.crt", HELD)]);
        let (said, whole) = read(Some(at.path()), DEFAULT, &declared(&["a.crt", "b.key"]));
        assert!(whole, "{said}");
        assert_eq!(
            said,
            "read a.crt\nread b.key\n2 of 2 declared credentials read\n"
        );
    }

    #[test]
    fn a_declared_credential_not_handed_is_named_and_the_whole_refused() {
        let at = directory(&[("a.crt", HELD)]);
        let (said, whole) = read(Some(at.path()), DEFAULT, &declared(&["a.crt", "b.key"]));
        assert!(!whole);
        assert_eq!(
            said,
            "read a.crt\nb.key was not handed\n1 of 2 declared credentials read\n"
        );
    }

    #[test]
    fn a_credential_handed_undeclared_is_named_and_the_whole_refused() {
        let at = directory(&[("a.crt", HELD), ("c.extra", HELD)]);
        let (said, whole) = read(Some(at.path()), DEFAULT, &declared(&["a.crt"]));
        assert!(!whole);
        assert_eq!(
            said,
            "read a.crt\nread c.extra\nc.extra was handed undeclared\n1 of 1 declared \
             credentials read\n"
        );
    }

    #[test]
    fn a_credential_that_does_not_read_is_named_with_why_and_not_counted() {
        let at = directory(&[("b.key", HELD)]);
        // A directory of the name: opened, and refused a read.
        std::fs::create_dir(at.path().join("a.crt")).expect("made");
        let (said, whole) = read(Some(at.path()), DEFAULT, &declared(&["a.crt", "b.key"]));
        assert!(!whole);
        assert!(said.starts_with("a.crt could not be read: "), "{said}");
        assert!(
            said.ends_with("read b.key\n1 of 2 declared credentials read\n"),
            "{said}"
        );
    }

    #[test]
    fn no_directory_is_one_that_holds_nothing() {
        let (said, whole) = read(None, DEFAULT, &declared(&["a.crt"]));
        assert!(!whole);
        assert_eq!(
            said,
            "no credential directory was named ($CREDENTIALS_DIRECTORY)\na.crt was not \
             handed\n0 of 1 declared credentials read\n"
        );
        let at = tempfile::tempdir().expect("a directory");
        let gone = at.path().join("gone");
        let (said, whole) = read(Some(&gone), DEFAULT, &declared(&["a.crt"]));
        assert!(!whole);
        assert!(said.starts_with("the credential directory: "), "{said}");
        assert!(said.ends_with("a.crt was not handed\n0 of 1 declared credentials read\n"));
    }

    #[test]
    fn what_a_credential_holds_is_never_said() {
        let at = directory(&[("a.crt", HELD), ("c.extra", HELD)]);
        std::fs::create_dir(at.path().join("d.dir")).expect("made");
        for names in [&["a.crt"][..], &["a.crt", "b.key", "d.dir"][..]] {
            let (said, _) = read(Some(at.path()), DEFAULT, &declared(names));
            assert!(!said.contains("PRIVATE"), "{said}");
            assert!(!said.contains("never said"), "{said}");
        }
    }
}
