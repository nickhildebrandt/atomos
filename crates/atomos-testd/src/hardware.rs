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
/// for its end, the one that names the unit's last run -- each followed by
/// the unit -- the journal's reader, which reads that run's lines, and the
/// root the reader reads the machine under.
struct Asking<'a> {
    starting: &'a [&'a str],
    naming: &'a [&'a str],
    journalctl: &'a str,
    root: &'a Path,
}

/// The machine's own: systemd's, the journal's, and `/`.
fn machine() -> Asking<'static> {
    Asking {
        starting: &["systemctl", "start"],
        naming: &["systemctl", "show", "--property=InvocationID", "--value"],
        journalctl: crate::journal::JOURNALCTL,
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
    let before = last_run(unit, asking).ok();
    let said = || {
        run_said(unit, asking, before.as_deref())
            .unwrap_or_else(|why| format!("its journal was not read: {why}"))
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

/// The invocation ID of `unit`'s last run, as `asking` asks systemd for
/// it -- or why there is none: systemd could not be asked, or named no run.
fn last_run(unit: &str, asking: &Asking<'_>) -> Result<String, String> {
    let mut naming = asking.naming.to_vec();
    naming.push(unit);
    let named = output_within(&naming, PATIENCE)?;
    let invocation = named.printed.trim();
    if named.worked && is_an_invocation(invocation) {
        Ok(invocation.to_owned())
    } else {
        Err(format!(
            "{} named no run of it: {}",
            naming.join(" "),
            crate::answer::shorten(named.said.trim())
        ))
    }
}

/// What `unit`'s last run said, as `asking` asks it: the run systemd names
/// (its invocation ID), and every line of it -- systemd's of the run and
/// the unit's own -- read once journald has stored what was written before
/// ([`crate::journal::read_synchronised`]), one line after another, apart
/// by spaces. An earlier run's lines are not this run's, and a line the
/// unit wrote is in, however late journald reads it from the unit's stream.
/// Where the run is the one systemd named `before` the start -- the start
/// failed before a run began, or joined one begun already -- it says so.
fn run_said(unit: &str, asking: &Asking<'_>, before: Option<&str>) -> Result<String, String> {
    let invocation = last_run(unit, asking)?;
    let (program, manager) = (
        format!("_SYSTEMD_INVOCATION_ID={invocation}"),
        format!("INVOCATION_ID={invocation}"),
    );
    let printed = crate::journal::read_synchronised(
        asking.journalctl,
        &["--boot", "--quiet", "--output=cat", &program, "+", &manager],
        PATIENCE,
    )?;
    let lines = printed.split_whitespace().collect::<Vec<_>>().join(" ");
    Ok(
        match (before == Some(invocation.as_str()), lines.is_empty()) {
            (false, false) => lines,
            (false, true) => format!("its run {invocation} said nothing"),
            (true, false) => format!(
                "no run of it began at the start; its run {invocation}, begun before, said: {lines}"
            ),
            (true, true) => format!(
                "no run of it began at the start; its run {invocation}, begun before, said nothing"
            ),
        },
    )
}

/// Whether `named` is an invocation ID as systemd writes one: 128 bits, in
/// 32 lowercase hexadecimal digits (sd-id128(3)).
fn is_an_invocation(named: &str) -> bool {
    named.len() == 32
        && named
            .bytes()
            .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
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

    use super::{Asking, KIND, about, is_an_invocation, seen};
    use crate::answer::Answer;
    use crate::journal::tests::counting;

    /// The reader's unit's last run, as systemd names it.
    const RUN: &str = "0123456789abcdef0123456789abcdef";

    /// A run of the unit before it.
    const EARLIER: &str = "fedcba9876543210fedcba9876543210";

    /// What the reader reads of this machine, as its record says it.
    fn this_machine() -> String {
        atomos_hardware::inventory::Inventory::of(
            Path::new("/"),
            atomos_hardware::cpuid::capabilities(),
        )
        .expect("this machine, read")
        .lines()
    }

    /// A line of the journal's stand-in: `text` of `run`, as the unit
    /// wrote it -- its field `_SYSTEMD_INVOCATION_ID` -- or, `of_systemd`,
    /// as systemd wrote it of the run -- its field `INVOCATION_ID`.
    fn line(run: &str, of_systemd: bool, text: &str) -> String {
        let field = if of_systemd {
            "INVOCATION_ID"
        } else {
            "_SYSTEMD_INVOCATION_ID"
        };
        format!("{field}={run} {text}\n")
    }

    /// A machine's systemd and journald, stood in for, each writing down
    /// the arguments it was run with, a run a line: `systemctl show` names
    /// the unit's last run `before` when first asked and `after` from then
    /// on; the journal holds `stored` and has yet to store `pending`, each
    /// a [`line`], until `--sync` stores it -- as journald does before it
    /// answers -- and a read prints the lines whose field is one of the
    /// matches it is given, in the order they were stored.
    struct Machine {
        systemd: tempfile::TempDir,
        journald: tempfile::TempDir,
        naming: String,
        journalctl: String,
    }

    impl Machine {
        fn new(before: &str, after: &str, stored: &str, pending: &str) -> Self {
            let (systemd, naming) = counting(
                "systemctl",
                &format!(
                    "echo \"$*\" >> \"$(dirname \"$0\")/asked\"\n\
                     if [ $n = 1 ]; then echo '{before}'; else echo '{after}'; fi"
                ),
            );
            let (journald, journalctl) = counting(
                "journalctl",
                "cd \"$(dirname \"$0\")\"\necho \"$*\" >> asked\n\
                 case \"$1\" in --sync) cat pending >> stored; : > pending; exit 0;; esac\n\
                 : > matches\nfor word in \"$@\"; do case \"$word\" in *_ID=*) \
                 echo \"$word\" >> matches;; esac; done\n\
                 while read -r field text; do grep -qxF -- \"$field\" matches && \
                 echo \"$text\"; done < stored\ntrue",
            );
            std::fs::write(journald.path().join("stored"), stored).expect("written");
            std::fs::write(journald.path().join("pending"), pending).expect("written");
            Self {
                systemd,
                journald,
                naming,
                journalctl,
            }
        }

        /// One whose unit's last run, begun at the start, said one line,
        /// stored.
        fn said() -> Self {
            Self::new(EARLIER, RUN, &line(RUN, false, "the unit said"), "")
        }

        /// The arguments systemd's stand-in and the journal's were run
        /// with, a run a line.
        fn asked(&self) -> (String, String) {
            let read = |directory: &tempfile::TempDir| {
                std::fs::read_to_string(directory.path().join("asked")).unwrap_or_default()
            };
            (read(&self.systemd), read(&self.journald))
        }
    }

    fn asked(record: Option<&str>, ended: &[&str], root: &Path) -> Answer {
        asked_of(&Machine::said(), record, ended, root)
    }

    /// What `machine` answers of a record `record`, its unit ending as
    /// `ended` says, read under `root`.
    fn asked_of(machine: &Machine, record: Option<&str>, ended: &[&str], root: &Path) -> Answer {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path().join("inventory");
        if let Some(record) = record {
            std::fs::write(&at, record).expect("written");
        }
        let naming = [machine.naming.as_str()];
        let asking = Asking {
            starting: ended,
            naming: &naming,
            journalctl: &machine.journalctl,
            root,
        };
        seen("reader.service", &at, &asking)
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
    }

    /// Requirement: a failed run is said by every line it wrote, however
    /// late journald stores them (the effect stage's failure of
    /// a9472066df: the reader's two lines of why were not in yet), and
    /// systemd's lines of the run beside them. Technique: state transition
    /// -- systemd's lines and the reader's first stored, its last two
    /// written and not stored yet. Oracle: journalctl(1), `--sync` and its
    /// matches, a `+` between two the disjunction of both.
    #[test]
    fn a_failed_run_is_said_by_its_lines_journald_stores_late_too() {
        let stored = [
            line(RUN, true, "reader.service: Failed with result 'exit-code'."),
            line(
                RUN,
                false,
                "atomos-update: the machine has 8192 MiB of memory",
            ),
        ]
        .concat();
        let pending = [
            line(
                RUN,
                false,
                "atomos-update: memory: 16384 MiB at the minimum",
            ),
            line(RUN, false, "atomos-update: disks: a local NVMe disk"),
        ]
        .concat();
        let machine = Machine::new(EARLIER, RUN, &stored, &pending);
        assert_eq!(
            asked_of(&machine, None, &["false"], Path::new("/")),
            Answer::Failed(
                "reader.service did not end well: reader.service: Failed with result \
                 'exit-code'. atomos-update: the machine has 8192 MiB of memory atomos-update: \
                 memory: 16384 MiB at the minimum atomos-update: disks: a local NVMe disk"
                    .to_owned()
            )
        );
        assert_eq!(
            machine.asked(),
            (
                "reader.service\nreader.service\n".to_owned(),
                format!(
                    "--sync\n--boot --quiet --output=cat _SYSTEMD_INVOCATION_ID={RUN} + \
                     INVOCATION_ID={RUN}\n"
                )
            )
        );
    }

    /// Requirement: the run said is the run systemd names after the start,
    /// never an earlier one, and a run begun before the start is said as
    /// such. Technique: equivalence partitions -- the journal holds an
    /// earlier run's lines and this run's; none of this run's; the run
    /// named before the start and after it is one. Oracle: the invocation
    /// IDs systemd names.
    #[test]
    fn the_run_said_is_the_one_systemd_names_after_the_start() {
        let earlier = line(EARLIER, false, "an earlier run's line");
        let machine = Machine::new(EARLIER, RUN, &earlier, &line(RUN, false, "this run's line"));
        assert_eq!(
            asked_of(&machine, None, &["false"], Path::new("/")),
            Answer::Failed("reader.service did not end well: this run's line".to_owned())
        );
        let silent = Machine::new(EARLIER, RUN, &earlier, "");
        assert_eq!(
            asked_of(&silent, None, &["false"], Path::new("/")),
            Answer::Failed(format!(
                "reader.service did not end well: its run {RUN} said nothing"
            ))
        );
        let unstarted = Machine::new(EARLIER, EARLIER, &earlier, "");
        assert_eq!(
            asked_of(&unstarted, None, &["false"], Path::new("/")),
            Answer::Failed(format!(
                "reader.service did not end well: no run of it began at the start; its run \
                 {EARLIER}, begun before, said: an earlier run's line"
            ))
        );
        let silent_before = Machine::new(RUN, RUN, &earlier, "");
        assert_eq!(
            asked_of(&silent_before, None, &["false"], Path::new("/")),
            Answer::Failed(format!(
                "reader.service did not end well: no run of it began at the start; its run \
                 {RUN}, begun before, said nothing"
            ))
        );
    }

    /// Requirement: where the run or its journal cannot be asked, the
    /// failure says so in place of the lines. Technique: equivalence
    /// partitions -- systemd names no run, names something else, cannot
    /// be asked; the journal cannot be read. Oracle: the commands' own
    /// words.
    #[test]
    fn a_run_or_a_journal_that_cannot_be_asked_is_said_in_place_of_the_lines() {
        for (named, said) in [
            ("", "named no run of it: "),
            ("not-an-id", "named no run of it: not-an-id"),
        ] {
            let Answer::Failed(why) = asked_of(
                &Machine::new(named, named, "", ""),
                None,
                &["false"],
                Path::new("/"),
            ) else {
                panic!("held");
            };
            assert!(
                why.starts_with("reader.service did not end well: its journal was not read: ")
                    && why.ends_with(said),
                "{named}: {why}"
            );
        }
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let named = Machine::said();
        for (naming, journalctl, said) in [
            (
                "/nonexistent/systemctl",
                "/nonexistent/journalctl",
                "/nonexistent/systemctl could not be run: ",
            ),
            (
                named.naming.as_str(),
                "/nonexistent/journalctl",
                "/nonexistent/journalctl could not be run: ",
            ),
        ] {
            let naming = [naming];
            let unread = seen(
                "reader.service",
                &directory.path().join("inventory"),
                &Asking {
                    starting: &["false"],
                    naming: &naming,
                    journalctl,
                    root: Path::new("/"),
                },
            );
            let Answer::Failed(why) = unread else {
                panic!("held");
            };
            assert!(
                why.starts_with(&format!(
                    "reader.service did not end well: its journal was not read: {said}"
                )),
                "{why}"
            );
        }
    }

    /// Requirement: a run is named by an invocation ID as systemd writes
    /// one. Technique: boundary values -- 32 digits and one fewer or more,
    /// lowercase hexadecimal and a digit beyond it or in uppercase. Oracle:
    /// sd-id128(3).
    #[test]
    fn an_invocation_is_32_lowercase_hexadecimal_digits() {
        assert!(is_an_invocation(RUN));
        assert!(is_an_invocation(EARLIER));
        for named in [
            &RUN[1..],
            &format!("{RUN}0"),
            &RUN.replace('a', "g"),
            &RUN.to_uppercase(),
            "",
        ] {
            assert!(!is_an_invocation(named), "{named}");
        }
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
            asking.naming,
            ["systemctl", "show", "--property=InvocationID", "--value"]
        );
        assert_eq!(asking.journalctl, "journalctl");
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
