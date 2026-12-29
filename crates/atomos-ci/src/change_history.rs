// SPDX-License-Identifier: Apache-2.0

//! A change's history as Git wrote it, for the lists' debts judged where
//! work lands (REQ-CI-6170): the files a commit changes against another,
//! each with its mode and object before and after ([`changed_between`]);
//! every commit of a history that changes a list, with its files
//! ([`changes_of`]); and the day each commit was written, its author's
//! time ([`authored`]). Each read as the commits are written, never as a
//! replacement makes them, by the one reader of Git's raw difference
//! ([`crate::repository::raw`]).

use std::path::Path;

use crate::repository::{Error, Malformed, RawChange, asked, raw, stamps};

/// One file a commit changes, as `git diff-tree --raw` says it: its path,
/// and its mode and object before and after -- zeros where it is not.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Changed {
    /// The file's path.
    pub path: String,
    /// Its mode and object before the change.
    pub before: (String, String),
    /// Its mode and object after it.
    pub after: (String, String),
}

impl From<RawChange> for Changed {
    fn from(change: RawChange) -> Self {
        Self {
            path: change.path,
            before: change.old,
            after: (change.mode, change.object),
        }
    }
}

/// Each file of Git's raw difference ([`raw`]) as a [`Changed`].
fn changed_files(changes: Vec<RawChange>) -> Vec<Changed> {
    changes.into_iter().map(Changed::from).collect()
}

impl Changed {
    /// The change that undoes it: the file put back as it was.
    #[must_use]
    pub fn undone(&self) -> Self {
        Self {
            path: self.path.clone(),
            before: self.after.clone(),
            after: self.before.clone(),
        }
    }
}

/// Every file the commit `to` changes against the commit `from`, each
/// once -- a rename as one file taken out and one put in -- read as the
/// commits are written, never as a replacement makes them.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn changed_between(root: &Path, from: &str, to: &str) -> Result<Vec<Changed>, Error> {
    let arguments = [
        "--no-replace-objects",
        "diff-tree",
        "-z",
        "-r",
        "--no-renames",
        "--raw",
        "--no-abbrev",
        from,
        to,
    ];
    let said = asked(root, &arguments, None)?;
    form(raw(&said).map(changed_files), &arguments)
}

/// Every commit of the history up to `stack` that changes one of `paths`,
/// the newest first, each with every file it changes -- a merge with
/// none -- read as the commits are written.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn changes_of(
    root: &Path,
    stack: &str,
    paths: &[&str],
) -> Result<Vec<(String, Vec<Changed>)>, Error> {
    let literal: Vec<String> = paths
        .iter()
        .map(|path| format!(":(literal){path}"))
        .collect();
    let mut arguments = vec![
        "--no-replace-objects",
        "log",
        "-z",
        "--no-renames",
        "--raw",
        "--no-abbrev",
        "--full-diff",
        "--format=%x01%H",
        stack,
        "--",
    ];
    arguments.extend(literal.iter().map(String::as_str));
    let said = asked(root, &arguments, None)?;
    form(logged(&said), &arguments)
}

/// `read`, an answer to `arguments` read, as this module's error says it.
///
/// # Errors
///
/// The answer was out of its form.
fn form<T>(read: Result<T, Malformed>, arguments: &[&str]) -> Result<T, Error> {
    read.map_err(|source| Error::Malformed {
        asked: format!("git {}", arguments.join(" ")),
        source,
    })
}

/// `said`, `log -z --raw --no-abbrev --format=%x01%H`'s answer, read: each
/// commit, the byte 1 before it, and the files it changes, by the one
/// reader of Git's raw difference ([`raw`]).
///
/// # Errors
///
/// An entry out of its form.
fn logged(said: &[u8]) -> Result<Vec<(String, Vec<Changed>)>, Malformed> {
    said.split(|byte| *byte == 1)
        .filter(|commit| !commit.is_empty())
        .map(|commit| {
            let (name, rest) = commit
                .iter()
                .position(|byte| *byte == 0)
                .map_or((commit, &[][..]), |at| (&commit[..at], &commit[at + 1..]));
            let rest = rest.strip_prefix(b"\n").unwrap_or(rest);
            Ok((
                String::from_utf8_lossy(name).trim().to_owned(),
                changed_files(raw(rest)?),
            ))
        })
        .collect()
}

/// When each of `commits`, each a commit's full object name and named
/// once, was written, in their order: its author's time, in seconds since
/// the epoch, which a rebase or a pick keeps -- the day a commit's rows
/// were written (decision 0412 point 6).
///
/// # Errors
///
/// Git could not be asked, refused -- a name that is no commit -- or
/// answered out of its form.
pub fn authored(root: &Path, commits: &[&str]) -> Result<Vec<u64>, Error> {
    if commits.is_empty() {
        return Ok(Vec::new());
    }
    // The commits as written, never as a replacement makes them, each once
    // in the order asked.
    let mut arguments = vec![
        "--no-replace-objects",
        "log",
        "--no-walk=unsorted",
        "--format=%H %at",
    ];
    arguments.extend(commits);
    arguments.push("--");
    times_of(commits, &asked(root, &arguments, None)?, &arguments)
}

/// `said`, Git's answer to `arguments` in the form of `log --format=%H
/// %at` for `commits`, read: the time of each, in their order.
///
/// # Errors
///
/// A line out of its form, or an answer that does not name each of
/// `commits` once, in their order.
fn times_of(commits: &[&str], said: &[u8], arguments: &[&str]) -> Result<Vec<u64>, Error> {
    let stamps = stamps(said, arguments)?;
    if !stamps
        .iter()
        .map(|(commit, _)| commit.as_str())
        .eq(commits.iter().copied())
    {
        return Err(Error::Malformed {
            asked: format!("git {}", arguments.join(" ")),
            source: Malformed::Unanswered(commits.join(" ")),
        });
    }
    Ok(stamps.into_iter().map(|(_, time)| time).collect())
}

#[cfg(test)]
mod tests {
    //! A change's history read from Git's answers.

    use super::Malformed;

    /// Verifies: REQ-CI-6170. Technique: equivalence partitions over Git's
    /// raw differences -- a file changed, added, taken out, a path with a
    /// space, a commit with files and one with none, and entries out of
    /// their form. Oracle: Git's documented `--raw -z` form (git-diff-tree
    /// (1), "Raw output format"): modes, objects and a status, then the
    /// path, each ended by a NUL.
    #[test]
    fn a_raw_difference_is_read_file_by_file() {
        let zero = "0".repeat(40);
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let said = format!(
            ":100644 100644 {a} {b} M\0x.rs\0:000000 100755 {zero} {b} A\0we ird\0\
             :100644 000000 {a} {zero} D\0gone\0"
        );
        let read = super::changed_files(super::raw(said.as_bytes()).expect("read"));
        let file = |path: &str, before: (&str, &str), after: (&str, &str)| super::Changed {
            path: path.to_owned(),
            before: (before.0.to_owned(), before.1.to_owned()),
            after: (after.0.to_owned(), after.1.to_owned()),
        };
        assert_eq!(
            read,
            [
                file("x.rs", ("100644", &a), ("100644", &b)),
                file("we ird", ("000000", &zero), ("100755", &b)),
                file("gone", ("100644", &a), ("000000", &zero)),
            ]
        );
        assert_eq!(
            read[0].undone(),
            file("x.rs", ("100644", &b), ("100644", &a))
        );
        assert_eq!(super::raw(b"").expect("read"), []);
        for wrong in [
            "M\0x.rs\0".to_owned(),
            format!(":100644 100644 {a} M\0x.rs\0"),
            format!(":100644 100644 {a} {b} M\0"),
        ] {
            assert!(
                matches!(super::raw(wrong.as_bytes()), Err(Malformed::Raw(_))),
                "{wrong}"
            );
        }
        let logged = format!("\u{1}{a}\0\n:100644 100644 {a} {b} M\0x.rs\0\u{1}{b}\0\u{1}{zero}\0");
        assert_eq!(
            super::logged(logged.as_bytes()).expect("read"),
            [
                (
                    a.clone(),
                    vec![file("x.rs", ("100644", &a), ("100644", &b))]
                ),
                (b.clone(), Vec::new()),
                (zero.clone(), Vec::new()),
            ]
        );
        assert!(super::logged(format!("\u{1}{a}\0:1 2\0x\0").as_bytes()).is_err());
        let error = super::form(super::raw(b"M\0x\0"), &["diff-tree"]).expect_err("refused");
        assert!(
            atomos_error::said(&error).contains("git diff-tree"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-6170. Technique: equivalence partitions over Git's
    /// answer against the commits asked for -- each named once in order,
    /// one left out, one in another order, one not asked for, a line out
    /// of its form. Oracle: specification -- every commit of a change is
    /// written on a day of its own (decision 0412 point 6), so an answer
    /// that does not name each, in order, is no answer.
    #[test]
    fn each_commit_asked_for_is_answered_with_its_time_in_order() {
        let asked = ["log", "--no-walk=unsorted"];
        assert_eq!(
            super::times_of(&["abc", "def"], b"abc 17\ndef 18\n", &asked).expect("read"),
            [17, 18]
        );
        for wrong in [
            b"abc 17\n".as_slice(),
            b"def 18\nabc 17\n",
            b"abc 17\ndef 18\nghi 19\n",
        ] {
            let error = super::times_of(&["abc", "def"], wrong, &asked).expect_err("refused");
            assert!(
                matches!(
                    &error,
                    super::Error::Malformed {
                        source: Malformed::Unanswered(commits),
                        ..
                    } if commits == "abc def"
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
        assert!(matches!(
            super::times_of(&["abc"], b"abc soon\n", &asked),
            Err(super::Error::Malformed {
                source: Malformed::Stamp(_),
                ..
            })
        ));
    }
}
