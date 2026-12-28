// SPDX-License-Identifier: Apache-2.0

//! The gate's own record of the mutation stage's verdicts: a file the gate
//! names to the stage ([`RECORD`]) and keeps where no commit reaches, a
//! line a verdict on a unit whose every mutant was caught, by its
//! [`Key`] ([`super::units`]):
//!
//! ```text
//! <key> <n> caught, <n> timed out, <n> unviable
//! ```
//!
//! The stage takes a unit as passed, and runs none of its mutants, only
//! where the record holds a verdict at the key the unit's tree gives; it
//! writes there each verdict it measured itself. Nothing a commit carries
//! counts -- a message is written by whoever commits, and a verdict there
//! could be written by hand -- and no key is ever said, so that none is
//! copied from a run into a record. A run the gate named no record to
//! takes no verdict and keeps none. A line out of its form is no verdict:
//! the unit it might have been runs again.

use std::fmt;

/// The variable that names the gate's record to the stage: set by the
/// gate alone (docs/ci.md, "Mutation").
pub const RECORD: &str = "ATOMOS_MUTATION_RECORD";

/// What a verdict is recorded for: Git's name of the key's text
/// ([`super::units::key`]) -- forty hexadecimal digits in a repository of
/// SHA-1, sixty-four in one of SHA-256, in lower case, as Git writes them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(String);

impl Key {
    /// The key `text` names, where it is Git's name of an object as Git
    /// writes one; none otherwise.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        (matches!(text.len(), 40 | 64)
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .then(|| Self(text.to_owned()))
    }

    /// Its text.
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A verdict as the gate's record holds it: every mutant of a unit's
/// change caught.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// What it is a verdict on.
    pub key: Key,
    /// The mutants a test told from the code.
    pub caught: usize,
    /// The mutants whose tests ran into their time: caught.
    pub timeout: usize,
    /// The mutants that did not compile: no mutants.
    pub unviable: usize,
}

/// A line of the record that is no verdict.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the line {0:?} is no verdict: a key of 40 or 64 hexadecimal digits, then `<n> caught, <n> \
     timed out, <n> unviable`"
)]
pub struct Misread(pub String);

impl Recorded {
    /// The verdict `text` -- a line of the record -- holds.
    ///
    /// # Errors
    ///
    /// [`Misread`]: it is out of its form; a count written otherwise than
    /// as a count is written, with a sign or a leading nought, among it.
    pub fn read(text: &str) -> Result<Self, Misread> {
        let misread = || Misread(text.to_owned());
        let (key, counts) = text.split_once(' ').ok_or_else(misread)?;
        let key = Key::read(key).ok_or_else(misread)?;
        let mut words = counts.split(", ");
        let mut count = |what: &str| {
            words
                .next()
                .and_then(|word| word.strip_suffix(what))
                .and_then(|figure| figure.strip_suffix(' '))
                .and_then(|figure| {
                    let read: usize = figure.parse().ok()?;
                    (read.to_string() == figure).then_some(read)
                })
        };
        let recorded = Self {
            key,
            caught: count("caught").ok_or_else(misread)?,
            timeout: count("timed out").ok_or_else(misread)?,
            unviable: count("unviable").ok_or_else(misread)?,
        };
        if words.next().is_some() {
            return Err(misread());
        }
        Ok(recorded)
    }

    /// Its line, as the record holds it.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{} {} caught, {} timed out, {} unviable",
            self.key, self.caught, self.timeout, self.unviable
        )
    }
}

/// The verdicts of the record `text`, each line that holds one; a line out
/// of its form is none.
#[must_use]
pub fn kept(text: &str) -> Vec<Recorded> {
    text.lines()
        .filter_map(|line| Recorded::read(line).ok())
        .collect()
}

/// The verdict of `record` at `key`, where it holds one.
#[must_use]
pub fn at<'a>(record: &'a [Recorded], key: &Key) -> Option<&'a Recorded> {
    record.iter().find(|verdict| verdict.key == *key)
}

/// `verdict` written to the end of the record at `path`, a line of its
/// own written at once, so that verdicts of units judged side by side
/// never run into each other.
///
/// # Errors
///
/// The record could not be opened or written.
pub fn written(path: &std::path::Path, verdict: &Recorded) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    std::fs::File::options()
        .append(true)
        .create(true)
        .open(path)?
        .write_all(format!("{}\n", verdict.written()).as_bytes())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Key, Misread, Recorded, at, kept, written};

    const SHA1: &str = "0123456789abcdef0123456789abcdef01234567";

    /// Verifies: REQ-CI-6101. Technique: equivalence partitioning of a
    /// record's line -- a verdict, each part missing, out of order or
    /// written otherwise, a key of each of Git's lengths and of neither.
    /// Oracle: the module's form, `<key> <n> caught, <n> timed out, <n>
    /// unviable`, and Git's names of objects.
    #[test]
    fn a_recorded_verdict_is_read_only_in_its_form() {
        let read = Recorded::read(&format!("{SHA1} 12 caught, 1 timed out, 3 unviable"))
            .expect("a verdict");
        assert_eq!(
            read,
            Recorded {
                key: Key::read(SHA1).expect("a key"),
                caught: 12,
                timeout: 1,
                unviable: 3,
            }
        );
        assert_eq!(
            read.written(),
            format!("{SHA1} 12 caught, 1 timed out, 3 unviable")
        );
        assert_eq!(read.key.as_text(), SHA1);
        assert!(Key::read(&"a".repeat(64)).is_some());
        for key in [
            "",
            &SHA1[..39],
            &SHA1.to_uppercase(),
            &format!("{}g", &SHA1[..39]),
            &"a".repeat(41),
        ] {
            assert_eq!(Key::read(key), None, "{key:?}");
        }
        for value in [
            String::new(),
            SHA1.to_owned(),
            format!("{SHA1} 12 caught, 1 timed out"),
            format!("{SHA1} 12 caught, 1 timed out, 3 unviable, 0 survived"),
            format!("{SHA1} 1 timed out, 12 caught, 3 unviable"),
            format!("{SHA1} 12 caught,1 timed out, 3 unviable"),
            format!("{SHA1} +12 caught, 1 timed out, 3 unviable"),
            format!("{SHA1} 012 caught, 1 timed out, 3 unviable"),
            format!("{SHA1}  12 caught, 1 timed out, 3 unviable"),
            format!("{SHA1} 12caught, 1 timed out, 3 unviable"),
            format!("{} 12 caught, 1 timed out, 3 unviable", &SHA1[..20]),
        ] {
            assert_eq!(
                Recorded::read(&value),
                Err(Misread(value.clone())),
                "{value:?}"
            );
        }
    }

    /// Verifies: REQ-CI-6101. Technique: state transitions of the record
    /// -- none, a verdict written, another written after it, a line out of
    /// its form between them. Oracle: the module's record -- each verdict
    /// written a line of its own at its end, read back by its key, a line
    /// out of its form no verdict; no verdict at a key it does not hold.
    #[test]
    fn the_record_keeps_each_verdict_written_and_gives_it_back_by_its_key() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("record");
        let verdict = |key: &str, caught| Recorded {
            key: Key::read(key).expect("a key"),
            caught,
            timeout: 0,
            unviable: 1,
        };
        let (one, two) = (verdict(SHA1, 3), verdict(&"b".repeat(40), 4));
        written(&path, &one).expect("written");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, b"forged\n"))
            .expect("a line out of its form");
        written(&path, &two).expect("written");
        let text = std::fs::read_to_string(&path).expect("read");
        assert_eq!(
            text,
            format!("{}\nforged\n{}\n", one.written(), two.written())
        );
        let record = kept(&text);
        assert_eq!(record, [one.clone(), two.clone()]);
        assert_eq!(at(&record, &one.key), Some(&one));
        assert_eq!(at(&record, &two.key), Some(&two));
        assert_eq!(
            at(&record, &Key::read(&"c".repeat(40)).expect("a key")),
            None
        );
        assert_eq!(kept(""), []);
        // A record that cannot be written: a directory in its place.
        assert!(written(directory.path(), &one).is_err());
    }

    proptest! {

        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6101. Technique: property (round trip) over
        /// every verdict. Oracle: one writer and one reader of one form --
        /// a verdict written reads back as itself.
        #[test]
        fn every_verdict_written_reads_back_as_itself(
            key in "[0-9a-f]{40}|[0-9a-f]{64}",
            caught in any::<usize>(),
            timeout in any::<usize>(),
            unviable in any::<usize>(),
        ) {
            let verdict = Recorded {
                key: Key::read(&key).expect("a key"),
                caught,
                timeout,
                unviable,
            };
            prop_assert_eq!(Recorded::read(&verdict.written()), Ok(verdict));
        }
    }
}
