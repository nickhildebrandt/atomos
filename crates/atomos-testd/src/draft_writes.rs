// SPDX-License-Identifier: Apache-2.0

//! `draft-writes`: how long an app's draft takes to be kept, written whole
//! in its store of unsaved work (`atomos-drafts`, D-20261224-1434-7) -- the
//! guest's half of
//! [measurement 0494](../../../docs/measurements/0494-a-draft-kept-beside-a-large-copy.md).
//!
//! It writes one version of one draft into a store at the directory it is
//! given, as an app keeps a document typed into: a text of the size it is
//! given, made from the round it is given so that each round's differs from
//! the one before, written whole. It says the write's time in the report it
//! is given, the round's own, written whole once the write is done --
//! nothing is said while a time is taken -- as a line `MARK <round>
//! <nanoseconds>`; it appends to no file (CONTRIBUTING.md §5d rule 52), the
//! harness reading the rounds' reports in turn. The harness calls it once a
//! round, its own shell pausing between the calls as a person types on: the
//! daemon waits for nothing.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use atomos_drafts::{Content, DraftName, Label, Store, Version};
use atomos_error::said;

/// What begins every line the subcommand says, so that the harness finds
/// them among the others.
pub(crate) const MARK: &str = "DRAFT-WRITE";

/// The draft's name.
const DRAFT: &str = "measured";

/// The label of the draft's one part: its text, as the Text Editor's.
const TEXT: &str = "text";

/// `draft-writes <store directory> <round> <bytes> <report>`.
pub(crate) fn draft_writes(arguments: &[String]) -> ExitCode {
    crate::program::exited("draft-writes", reported(arguments))
}

/// The arguments read, the round's version written, and its time written
/// to the round's report.
fn reported(arguments: &[String]) -> Result<(), String> {
    let [directory, round, bytes, report] = arguments else {
        return Err("asks <store directory> <round> <bytes> <report>".to_owned());
    };
    let round: u32 = round
        .parse()
        .map_err(|_| format!("{round:?} is no round"))?;
    let bytes: usize = bytes
        .parse()
        .map_err(|_| format!("{bytes:?} is no count of bytes"))?;
    let store = Store::in_directory(PathBuf::from(directory));
    let draft: DraftName = DRAFT.parse().map_err(|error| said(&error))?;
    let label: Label = TEXT.parse().map_err(|error| said(&error))?;
    let text = typed(round, bytes);
    let version = Version::new().with(label, Content::New(&text));
    let start = Instant::now();
    store
        .write(&draft, &version)
        .map_err(|error| said(&error))?;
    let time = start.elapsed();
    let line = format!("{MARK}\t{round}\t{}\n", time.as_nanos());
    std::fs::write(report, line).map_err(|error| format!("{report}: {}", said(&error)))
}

/// The text of round `round`: `bytes` of its last digit, so that every
/// version differs from the one before.
fn typed(round: u32, bytes: usize) -> Vec<u8> {
    let digit = b'0' + u8::try_from(round % 10).unwrap_or(0);
    vec![digit; bytes]
}

#[cfg(test)]
mod tests {
    use super::{MARK, reported, typed};

    /// `arguments` as the daemon is handed them.
    fn arguments(arguments: &[&str]) -> Vec<String> {
        arguments
            .iter()
            .map(|&argument| argument.to_owned())
            .collect()
    }

    /// Verifies: measurement 0494's guest half. Technique: state-based
    /// testing -- three rounds written into a store of the test's own,
    /// each with a report of its own. Oracle: specification -- a line a
    /// round, in order, each a time; the draft holds the last round's text.
    #[test]
    fn each_round_is_timed_and_its_version_kept() {
        let at = tempfile::TempDir::new().expect("a directory");
        let store = at.path().join("drafts");
        let mut said = String::new();
        for round in ["0", "1", "2"] {
            let report = at.path().join(format!("report-{round}"));
            reported(&arguments(&[
                &store.display().to_string(),
                round,
                "64",
                &report.display().to_string(),
            ]))
            .unwrap_or_else(|why| panic!("{why}"));
            said.push_str(&std::fs::read_to_string(&report).expect("the report"));
        }
        let rounds: Vec<(&str, &str, &str)> = said
            .lines()
            .map(|line| {
                let mut fields = line.split('\t');
                (
                    fields.next().unwrap_or_default(),
                    fields.next().unwrap_or_default(),
                    fields.next().unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(rounds.len(), 3, "{said}");
        for (round, (mark, number, nanoseconds)) in rounds.into_iter().enumerate() {
            assert_eq!((mark, number), (MARK, round.to_string().as_str()), "{said}");
            assert!(
                nanoseconds.parse::<u128>().is_ok_and(|time| time > 0),
                "{said}"
            );
        }
        let kept = atomos_drafts::Store::in_directory(store)
            .read(&"measured".parse().expect("a name"), 1 << 10)
            .expect("read")
            .expect("the draft");
        assert_eq!(
            kept.parts.first().map(|held| held.bytes.clone()),
            Some(vec![b'2'; 64])
        );
    }

    /// Verifies: measurement 0494's guest half. Technique: fault injection
    /// -- each argument missing or wrong, a store whose place is a file,
    /// and a report that cannot be written. Oracle: specification -- each
    /// refused, saying what it was.
    #[test]
    fn what_cannot_be_measured_is_refused() {
        let at = tempfile::TempDir::new().expect("a directory");
        let report = at.path().join("report").display().to_string();
        assert_eq!(
            reported(&arguments(&["/x", "3", "64"])),
            Err("asks <store directory> <round> <bytes> <report>".to_owned())
        );
        assert_eq!(
            reported(&arguments(&["/x", "three", "64", &report])),
            Err("\"three\" is no round".to_owned())
        );
        assert_eq!(
            reported(&arguments(&["/x", "3", "-1", &report])),
            Err("\"-1\" is no count of bytes".to_owned())
        );
        let file = at.path().join("a-file");
        std::fs::write(&file, b"").expect("a file");
        assert!(
            reported(&arguments(&[
                &file.join("drafts").display().to_string(),
                "1",
                "8",
                &report
            ]))
            .is_err()
        );
        let store = at.path().join("drafts").display().to_string();
        let unreportable = at.path().join("none").join("report");
        assert!(
            reported(&arguments(&[
                &store,
                "1",
                "8",
                &unreportable.display().to_string()
            ]))
            .is_err_and(|why| why.starts_with(&unreportable.display().to_string()))
        );
        assert!(!std::path::Path::new(&report).exists());
    }

    /// Verifies: measurement 0494's guest half. Technique: example-based
    /// testing. Oracle: specification -- each round's text its last digit,
    /// as long as asked.
    #[test]
    fn each_round_types_its_own_text() {
        assert_eq!(typed(0, 3), b"000");
        assert_eq!(typed(17, 2), b"77");
        assert_eq!(typed(4, 0), Vec::<u8>::new());
    }
}
