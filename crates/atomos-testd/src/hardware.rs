// SPDX-License-Identifier: Apache-2.0

//! `hardware-seen <unit> <record>` (docs/boot/testd.md, decision 0099): the
//! reader of the machine's hardware, started again in its unit, ends well
//! -- the machine recorded -- and what it recorded is what the same
//! reader reads of the machine here, outside the unit's confinement, line
//! for line. A confinement that hides from the reader what the machine has
//! -- its TPM, its firmware's variables, its disks -- makes a record the
//! machine contradicts, which the writer would hold every update to; this
//! is the claim that it does not, on every machine. The reading here is the reader's own
//! ([`atomos_hardware::inventory::Inventory::of`]), never a second one.

use std::path::Path;
use std::time::Duration;

use crate::answer::{Answer, output_within};

/// The kind it answers.
pub(crate) const KIND: &str = "hardware-seen";

/// How long the reader's unit is given to start and end: a oneshot that
/// reads a few files of the kernel's.
const PATIENCE: Duration = Duration::from_secs(60);

/// What the machine is asked by: the command that starts a unit and waits
/// for its end, followed by the unit, and how long it is given; the
/// journal, which says what the unit said once it is started
/// ([`crate::journal::said_since`]); and the root the reader reads the
/// machine under.
struct Asking<'a> {
    starting: &'a [&'a str],
    within: Duration,
    journal: crate::journal::Asking<'a>,
    root: &'a Path,
}

/// The machine's own: systemd's, given [`PATIENCE`], the journal's, and
/// `/`.
fn machine() -> Asking<'static> {
    Asking {
        starting: &["systemctl", "start"],
        within: PATIENCE,
        journal: crate::journal::Asking::machine(),
        root: Path::new("/"),
    }
}

/// `hardware-seen` asked with `fields`: none where they are not a unit and
/// a record.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [unit, record]) => Some(seen(unit, Path::new(record), &machine())),
        _ => None,
    }
}

/// The reader's `unit` started again and ended well, and its record at
/// `record` what the reader reads of the machine as `asking` asks it --
/// refused, the unit never started, where the record is no path of the
/// machine's tree: the daemon's working directory is no place a unit
/// records in.
fn seen(unit: &str, record: &Path, asking: &Asking<'_>) -> Answer {
    if !record.is_absolute() {
        return Answer::Failed(format!(
            "`{}` is no absolute path: a unit's record is a file of the machine's tree",
            record.display()
        ));
    }
    // Where the journal ends before the start: what the unit says is read
    // after it, every line of this start and no other, by no count of lines
    // -- a line said by datagram as the reader ended may come without its
    // unit, and is read by its writer (decision 0256 §1).
    let cursor = crate::journal::cursor(asking.journal.journalctl, crate::answer::PATIENCE);
    let said = || {
        cursor
            .as_deref()
            .map_err(Clone::clone)
            .and_then(|cursor| {
                crate::journal::said_since(asking.journal, unit, cursor, crate::answer::PATIENCE)
            })
            .map_or_else(
                |why| format!("its journal was not read: {why}"),
                |said| said.split_whitespace().collect::<Vec<_>>().join(" "),
            )
    };
    let mut starting = asking.starting.to_vec();
    starting.push(unit);
    match output_within(&starting, asking.within) {
        Ok(started) if started.worked => {}
        Ok(_) => return Answer::Failed(format!("{unit} did not end well: {}", said())),
        // Unstarted, or not ended within its patience: no answer.
        Err(why) => {
            return Answer::from(why).reworded(|why| format!("{unit} was not started: {why}"));
        }
    }
    let recorded = match std::fs::read_to_string(record) {
        Ok(recorded) => recorded,
        Err(error) => {
            return Answer::failed_by(
                error.kind(),
                format!(
                    "{unit} ended well and recorded nothing at {}: {}",
                    record.display(),
                    said()
                ),
            );
        }
    };
    let read = match atomos_hardware::inventory::Inventory::of(
        asking.root,
        atomos_hardware::cpuid::capabilities(),
    ) {
        Ok(read) => read.lines(),
        Err(error) => {
            return Answer::Failed(format!(
                "the machine was not read here: {}",
                atomos_error::said(&error)
            ));
        }
    };
    let only = |of: &str, not_in: &str| -> Vec<String> {
        of.lines()
            .filter(|line| !not_in.lines().any(|other| other == *line))
            .map(|line| format!("`{line}`"))
            .collect()
    };
    let (recorded_only, read_only) = (only(&recorded, &read), only(&read, &recorded));
    if recorded.lines().eq(read.lines()) {
        Answer::Ok
    } else if recorded_only.is_empty() && read_only.is_empty() {
        Answer::Failed(format!(
            "{unit} recorded the lines the machine shows, but not line for line: in another \
             order, or one of them more than once"
        ))
    } else {
        Answer::Failed(format!(
            "{unit} recorded {} where the machine shows {}: its confinement hides from the \
             reader what the machine has",
            or_nothing(&recorded_only),
            or_nothing(&read_only)
        ))
    }
}

/// The lines, apart by commas, or that there are none.
fn or_nothing(lines: &[String]) -> String {
    if lines.is_empty() {
        "nothing more".to_owned()
    } else {
        lines.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Asking, KIND, about, seen};
    use crate::answer::Answer;

    /// What the reader reads of this machine, as its record says it.
    fn this_machine() -> String {
        atomos_hardware::inventory::Inventory::of(
            Path::new("/"),
            atomos_hardware::cpuid::capabilities(),
        )
        .expect("this machine, read")
        .lines()
    }

    /// A `journalctl` that answers as journald would of a unit that said
    /// `own` under its unit and `unattributed`, JSON lines, under none: its
    /// cursor `before`, `--sync` written, the unit's lines read whole as
    /// JSON with nothing of them, and the unit's own after the cursor.
    fn journal(own: &str, unattributed: &str) -> (tempfile::TempDir, String) {
        crate::journal::tests::counting(
            "journalctl",
            &format!(
                "echo \"$*\" >> \"$(dirname \"$0\")/calls\"\n\
                 case \"$*\" in\n\
                 *--show-cursor*) echo '-- cursor: before';;\n\
                 --sync) ;;\n\
                 *_TRANSPORT=*) cat <<'EOF'\n{unattributed}EOF\n;;\n\
                 *--output=json*) ;;\n\
                 *) cat <<'EOF'\n{own}EOF\n;;\n\
                 esac"
            ),
        )
    }

    /// The machine asked with a unit that ends as `ended` says, and whose
    /// journal is `journalctl`, under `root`.
    fn asking<'a>(ended: &'a [&'a str], journalctl: &'a str, root: &'a Path) -> Asking<'a> {
        Asking {
            starting: ended,
            within: super::PATIENCE,
            journal: crate::journal::tests::asking(journalctl),
            root,
        }
    }

    fn asked(record: Option<&str>, ended: &[&str], root: &Path) -> Answer {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("inventory");
        if let Some(record) = record {
            std::fs::write(&at, record).expect("written");
        }
        let (_journal, journalctl) = journal("the unit said\n", "");
        seen("reader.service", &at, &asking(ended, &journalctl, root))
    }

    #[test]
    fn a_record_that_is_what_the_machine_shows_holds() {
        assert_eq!(
            asked(Some(&this_machine()), &["true"], Path::new("/")),
            Answer::Ok
        );
    }

    #[test]
    fn a_record_the_machine_contradicts_fails_naming_each_line() {
        // A TPM hidden from the reader: its capability missing from the
        // record, and the line the machine shows in its place.
        let read = this_machine();
        let hidden = read.replace("capabilities ", "capabilities hidden,");
        let Answer::Failed(why) = asked(Some(&hidden), &["true"], Path::new("/")) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service recorded `capabilities hidden,")
                && why.contains(" where the machine shows `capabilities ")
                && why.ends_with("its confinement hides from the reader what the machine has"),
            "{why}"
        );
        // A line more in the machine's reading than in the record.
        let short = read.split_once('\n').expect("more than one line").1;
        let Answer::Failed(why) = asked(Some(short), &["true"], Path::new("/")) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service recorded nothing more where the machine shows `"),
            "{why}"
        );
    }

    #[test]
    fn a_unit_that_fails_or_records_nothing_fails_with_what_it_said() {
        assert_eq!(
            asked(Some(&this_machine()), &["false"], Path::new("/")),
            Answer::Failed("reader.service did not end well: the unit said".to_owned())
        );
        let Answer::Failed(why) = asked(None, &["true"], Path::new("/")) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service ended well and recorded nothing at ")
                && why.ends_with(": the unit said"),
            "{why}"
        );
        let Answer::Failed(why) = asked(None, &["/nonexistent/starter"], Path::new("/")) else {
            panic!("held");
        };
        assert!(why.starts_with("reader.service was not started: "), "{why}");
        // Started, and never ended within its patience: no answer
        // (M3.226).
        let waiting = tempfile::tempdir().expect("a directory of the test's own");
        let (_journal, journalctl) = journal("the unit said\n", "");
        let waited = seen(
            "reader.service",
            &waiting.path().join("inventory"),
            &Asking {
                within: std::time::Duration::ZERO,
                ..asking(&["sh", "-c", "exec sleep 30"], &journalctl, Path::new("/"))
            },
        );
        let Answer::Silent(why) = waited else {
            panic!("a start that never ended was answered: {waited:?}");
        };
        assert_eq!(
            why,
            "reader.service was not started: sh -c exec sleep 30 reader.service did not answer \
             within 0 seconds"
        );
        // A journal that could not be asked says so in its place.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let unread = seen(
            "reader.service",
            &directory.path().join("inventory"),
            &asking(&["false"], "/nonexistent/journal", Path::new("/")),
        );
        let Answer::Failed(why) = unread else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service did not end well: its journal was not read: "),
            "{why}"
        );
    }

    /// Requirement: decision 0256 §1 and 0099 -- a reader that ends says
    /// its last lines by datagram, which may come without its unit.
    /// Technique: equivalence partitions -- a line under the unit, one of
    /// no unit by its writer, one of no unit by another. Oracle: the
    /// reason the claim gives, and the words the journal was asked.
    #[test]
    fn a_failed_start_says_every_line_after_the_cursor_and_those_of_no_unit_by_its_writer() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (journal_at, journalctl) = journal(
            "Starting reader.service\nreader.service: Main process exited\n",
            "{\"MESSAGE\":\"short of the floor: memory 16384 MiB\",\"SYSLOG_IDENTIFIER\":\"reader\",\
             \"_PID\":\"9\"}\n\
             {\"MESSAGE\":\"another's\",\"SYSLOG_IDENTIFIER\":\"other\",\"_PID\":\"10\"}\n",
        );
        let answer = seen(
            "reader.service",
            &directory.path().join("inventory"),
            &asking(&["false"], &journalctl, Path::new("/")),
        );
        assert_eq!(
            answer,
            Answer::Failed(
                "reader.service did not end well: Starting reader.service reader.service: Main \
                 process exited short of the floor: memory 16384 MiB (said as reader by process \
                 9, with no unit)"
                    .to_owned()
            )
        );
        let calls: Vec<String> = std::fs::read_to_string(journal_at.path().join("calls"))
            .expect("it was asked")
            .lines()
            .map(str::to_owned)
            .collect();
        // The cursor before the start, taken once the queue is written
        // (`journal::cursor`), the queue written again after the start, and
        // the unit's lines after the cursor by no count.
        assert_eq!(calls[0], "--sync", "{calls:?}");
        assert!(calls[1].contains("--show-cursor"), "{calls:?}");
        assert!(calls.contains(&"--sync".to_owned()), "{calls:?}");
        assert!(
            calls.contains(
                &"--boot --quiet --output=cat --unit=reader.service --after-cursor=before"
                    .to_owned()
            ),
            "{calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|words| words.contains("--unit") && words.contains("--lines")),
            "{calls:?}"
        );
    }

    /// Requirement: decision 0256 §1 -- the unit's lines after the cursor
    /// that could not be read are said so, never taken for none.
    /// Technique: error guessing. Oracle: the reason the claim gives.
    #[test]
    fn a_journal_that_will_not_read_the_unit_s_lines_says_so_in_their_place() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (_journal, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "case \"$*\" in\n\
             *--show-cursor*) echo '-- cursor: before';;\n\
             --sync) ;;\n\
             *) echo 'no journal files were found' >&2; exit 1;;\n\
             esac",
        );
        let Answer::Failed(why) = seen(
            "reader.service",
            &directory.path().join("inventory"),
            &asking(&["false"], &journalctl, Path::new("/")),
        ) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service did not end well: its journal was not read: ")
                && why.contains("--unit=reader.service --after-cursor=before exited with ")
                && why.contains("no journal files were found"),
            "{why}"
        );
    }

    #[test]
    fn a_machine_that_cannot_be_read_here_fails_saying_so() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let Answer::Failed(why) = asked(Some("memory 1\n"), &["true"], directory.path()) else {
            panic!("held");
        };
        assert!(why.starts_with("the machine was not read here: "), "{why}");
    }

    #[test]
    fn a_record_that_is_no_path_of_the_machine_s_tree_is_refused_before_any_unit_starts() {
        // Asked as the daemon asks every claim: a relative record would be
        // read from wherever the daemon runs, so nothing is started.
        assert_eq!(
            crate::answer::about(&crate::claim::Claim {
                id: "updates:hardware".to_owned(),
                live: false,
                origin: "administrators:1".to_owned(),
                kind: KIND.to_owned(),
                fields: vec!["reader.service".to_owned(), "inventory".to_owned()],
            }),
            Answer::Failed(
                "`inventory` is no absolute path: a unit's record is a file of the machine's tree"
                    .to_owned()
            )
        );
    }

    #[test]
    fn the_machine_is_asked_by_systemd_its_journal_and_its_root() {
        let asking = super::machine();
        assert_eq!(asking.starting, ["systemctl", "start"]);
        assert_eq!(asking.journal.journalctl, "journalctl");
        assert_eq!(asking.journal.systemctl, "systemctl");
        assert_eq!(asking.root, Path::new("/"));
    }

    #[test]
    fn a_record_of_the_machine_s_lines_in_another_order_or_twice_fails() {
        let read = this_machine();
        let mut reversed: Vec<&str> = read.lines().collect();
        reversed.reverse();
        let doubled = format!("{read}{}\n", read.lines().next().expect("a line"));
        for record in [reversed.join("\n"), doubled] {
            assert_eq!(
                asked(Some(&record), &["true"], Path::new("/")),
                Answer::Failed(
                    "reader.service recorded the lines the machine shows, but not line for \
                     line: in another order, or one of them more than once"
                        .to_owned()
                ),
                "{record}"
            );
        }
    }

    #[test]
    fn it_answers_its_kind_with_a_unit_and_a_record_alone() {
        assert_eq!(about(KIND, &["reader.service"]), None);
        assert_eq!(about("bpf-unheld", &["a", "b"]), None);
    }
}
