// SPDX-License-Identifier: Apache-2.0

//! `hardware-seen <unit> <record>` (docs/boot/testd.md, decision 0099): the
//! reader of the machine's hardware, started again in its unit, ends well
//! -- the machine recorded, and held to what the version that runs needs
//! where a manifest proves it -- and what it recorded is what the same
//! reader reads of the machine here, outside the unit's confinement, line
//! for line. A confinement that hides from the reader what the machine has
//! -- its TPM, its firmware's variables, its disks -- makes a record the
//! machine contradicts, which the writer would hold every update to; this
//! is the claim that it does not, on every machine, whether its version is
//! proven or not. The reading here is the reader's own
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
/// for its end, the one that says a unit's last lines of this boot, and the
/// root the reader reads the machine under -- each followed by the unit
/// where it takes one.
struct Asking<'a> {
    starting: &'a [&'a str],
    saying: &'a [&'a str],
    root: &'a Path,
}

/// The machine's own: systemd's, the journal's, and `/`.
fn machine() -> Asking<'static> {
    Asking {
        starting: &["systemctl", "start"],
        saying: &[
            "journalctl",
            "--boot",
            "--output=cat",
            "--lines=8",
            "--unit",
        ],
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
    let ran = |command: &[&str]| {
        let mut argv = command.to_vec();
        argv.push(unit);
        output_within(&argv, PATIENCE)
    };
    let said = || {
        ran(asking.saying).map_or_else(
            |why| format!("its journal was not read: {why}"),
            |ran| ran.printed.split_whitespace().collect::<Vec<_>>().join(" "),
        )
    };
    match ran(asking.starting) {
        Ok(started) if started.worked => {}
        Ok(_) => return Answer::Failed(format!("{unit} did not end well: {}", said())),
        Err(why) => return Answer::Failed(format!("{unit} was not started: {why}")),
    }
    let Ok(recorded) = std::fs::read_to_string(record) else {
        return Answer::Failed(format!(
            "{unit} ended well and recorded nothing at {}: {}",
            record.display(),
            said()
        ));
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
        // The lines both say: what was read, as the record holds it.
        Answer::Ok(crate::answer::content(&read))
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

    /// The machine asked with a unit that ends as `ended` says, and whose
    /// journal says what `echo` prints of it, under `root`.
    fn asking<'a>(ended: &'a [&'a str], root: &'a Path) -> Asking<'a> {
        Asking {
            starting: ended,
            saying: &["echo", "the unit said"],
            root,
        }
    }

    fn asked(record: Option<&str>, ended: &[&str], root: &Path) -> Answer {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("inventory");
        if let Some(record) = record {
            std::fs::write(&at, record).expect("written");
        }
        seen("reader.service", &at, &asking(ended, root))
    }

    #[test]
    fn a_record_that_is_what_the_machine_shows_holds() {
        assert_eq!(
            asked(Some(&this_machine()), &["true"], Path::new("/")),
            Answer::Ok(crate::answer::content(this_machine()))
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
            Answer::Failed(
                "reader.service did not end well: the unit said reader.service".to_owned()
            )
        );
        let Answer::Failed(why) = asked(None, &["true"], Path::new("/")) else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service ended well and recorded nothing at ")
                && why.ends_with(": the unit said reader.service"),
            "{why}"
        );
        let Answer::Failed(why) = asked(None, &["/nonexistent/starter"], Path::new("/")) else {
            panic!("held");
        };
        assert!(why.starts_with("reader.service was not started: "), "{why}");
        // A journal that could not be asked says so in its place.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let unread = seen(
            "reader.service",
            &directory.path().join("inventory"),
            &Asking {
                starting: &["false"],
                saying: &["/nonexistent/journal"],
                root: Path::new("/"),
            },
        );
        let Answer::Failed(why) = unread else {
            panic!("held");
        };
        assert!(
            why.starts_with("reader.service did not end well: its journal was not read: "),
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
        assert_eq!(
            asking.saying,
            [
                "journalctl",
                "--boot",
                "--output=cat",
                "--lines=8",
                "--unit"
            ]
        );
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
