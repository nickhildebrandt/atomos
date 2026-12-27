// SPDX-License-Identifier: Apache-2.0

//! The journal kept for `retention.security_evidence` days by the clock as the time
//! service set it (decision 0295), held to files in journald's own format:
//! the fixtures of `atomos_testkit::stepped` -- a boot set right, a boot a
//! year behind stepped forward, a boot nothing set and one set after it in
//! one file -- and journald's own of `atomos_testkit::journal_files`, of a
//! boot no record says was set. They hold the brief of 2026-12-22 -- a
//! clock set forward keeps the journal's record of it, and an entry older
//! than `retention.security_evidence` still goes -- and the rulings of 2026-12-23: a file
//! dated by its newest entry, a boot never set by the record that follows
//! it, and what cannot be dated held and said, never removed. Judged by the
//! moments the fixtures were written at, by construction
//! (`make-stepped.sh`), and decision 0207's step, which moves the wall
//! clock by its nanoseconds and the monotonic clock not at all.

mod common;

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_journal::reader::Reader;
use atomos_syscall_process::Errno;
use atomos_testkit::journal_files::{ACTIVE, UNSEALED};
use atomos_testkit::stepped::{
    EARLY, MIXED, MIXED_NEWEST, RAISED, SET, SET_AT, STEP, STEPPED, STEPPED_AT,
};
use atomos_time::program::{self, Directory, HELD, Keeper, Reading, Retained};
use atomos_time::record::Record;
use atomos_time::retention::{self, Clocks, DAY, Dated, Newest, Steerer, Unnumbered, Unreadable};

use common::directory::workspace;

/// The steerer the fixtures' records were written by: its account's
/// number, the one its name leads to (decision 0295).
const STEERER: Steerer = Steerer::numbered(retention::STEERER_NUMBER);

/// The machine's accounts, the steerer's among them, as `/etc/passwd`
/// holds them.
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                      atomos-time-steer:x:469:469:atomos-time-steer:/nonexistent:/usr/sbin/nologin\n";

/// The machine ID the fixtures were written under.
const MACHINE: &str = "0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c5";

/// The boot of [`STEPPED`], as its fixture names it.
const STEPPED_BOOT: &str = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0";

/// A second, in microseconds.
const SECOND: u64 = 1_000_000;

/// The moment [`UNSEALED`]'s oldest entry is stamped at (2026-12-16), as
/// journald named the file it archived.
const UNSEALED_AT: u64 = 0x0006_62b5_90ce_2375;

/// And its newest, a second later.
const UNSEALED_NEWEST: u64 = UNSEALED_AT + 1_000_551;

/// [`SET`]'s newest entry, a minute into its boot.
const SET_NEWEST: u64 = SET_AT + 59_500_000;

/// [`STEPPED`]'s newest, 30 s into its boot, after its step.
const STEPPED_NEWEST: u64 = STEPPED_AT + 11_800_000;

/// [`EARLY`]'s newest, 5 s into the boot a year behind, before its step.
const EARLY_NEWEST: u64 = RAISED + 4_600_000;

/// `bytes` written to `name` in `directory`.
fn put(directory: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.join(name);
    std::fs::write(&path, bytes).expect("written");
    path
}

/// The name journald gave the archive [`UNSEALED`] is, by its sequence,
/// its oldest entry's number and its stamp.
const UNSEALED_NAME: &str =
    "system@245f71371b704b20982b3c559762bc7d-0000000000000008-000662b590ce2375.journal";

/// Verifies: REQ-TIME-81, REQ-TIME-83, REQ-TIME-91. Technique: partition. Oracle: specification.
#[test]
fn a_journal_s_files_and_the_steerer_s_records_are_read_from_its_directory() {
    let workspace = workspace();
    let directory = workspace.path();
    put(directory, "system@set.journal", SET);
    put(directory, "system@stepped.journal", STEPPED);
    put(directory, "system@early.journal", EARLY);
    put(directory, "system.journal", ACTIVE);
    put(directory, "user-1000@aside.journal~", UNSEALED);
    put(directory, "system@damaged.journal", b"no journal at all");
    put(directory, UNSEALED_NAME, b"no journal either");
    put(directory, "notes", b"no journal's name");
    let mut clocks = Clocks::default();
    let (kept, unread) = retention::read(directory, Some(STEERER), &mut clocks);
    let names: Vec<(String, bool)> = kept
        .iter()
        .map(|file| {
            (
                file.path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .expect("a name")
                    .to_owned(),
                file.archived,
            )
        })
        .collect();
    // Listed in order of their names; the active one is journald's own, a
    // file that cannot be read is kept, known by its name where it says a
    // moment and never dated by it.
    assert_eq!(
        names,
        [
            ("system.journal".to_owned(), false),
            (UNSEALED_NAME.to_owned(), true),
            ("system@early.journal".to_owned(), true),
            ("system@set.journal".to_owned(), true),
            ("system@stepped.journal".to_owned(), true),
            ("user-1000@aside.journal~".to_owned(), true),
        ]
    );
    assert_eq!(
        kept[1].newest,
        Newest::Unread {
            named: UNSEALED_AT,
            why: Unreadable::Damaged
        }
    );
    assert_eq!(
        kept[1].began,
        retention::began_named(UNSEALED_NAME),
        "an unread archive begins where its name says"
    );
    assert!(kept[1].began.is_some());
    assert_eq!(kept[1].size, 17);
    assert_eq!(kept[3].size, u64::try_from(SET.len()).expect("a length"));
    assert_eq!(unread.len(), 2, "{unread:?}");
    assert!(
        unread[0].starts_with(&format!(
            "{} could not be read: ",
            directory.join(UNSEALED_NAME).display()
        )) && unread[0].ends_with(
            "; it is kept until a record of the time service after it in its sequence dates it"
        ),
        "{unread:?}"
    );
    assert!(
        unread[1].starts_with(&format!(
            "{} could not be read: ",
            directory.join("system@damaged.journal").display()
        )) && unread[1].ends_with("; it is kept"),
        "{unread:?}"
    );
    let dated = |index: usize| kept[index].dated(&kept, retention::Dating::Recorded(&clocks));
    // The boot a year behind's beginning, before its step, by the clock
    // the step set -- where another unit's line saying a step back at 9 s,
    // root's naming the steerer's unit in a stream's header at 9.1 s, or a
    // datagram under that unit at 9.2 s had counted, it would have been
    // dated by its stamp or by their steps.
    assert_eq!(
        dated(2),
        Some(Dated::Moved {
            stamp: EARLY_NEWEST,
            by: i128::from(STEP / 1000),
        })
    );
    // The set boot, and the stepped one after its step: by their stamps.
    assert_eq!(dated(3), Some(Dated::Stamped(SET_NEWEST)));
    assert_eq!(dated(4), Some(Dated::Stamped(STEPPED_NEWEST)));
    // A boot no record says was set, and no record follows: not dated.
    assert_eq!(dated(5), None);
    // How the boot a year behind was set, first.
    assert_eq!(
        clocks.first(&[0xb0; 16]),
        Some(retention::Setting {
            realtime: STEPPED_AT,
            stepped: Some(STEP),
        })
    );
}

/// Verifies: REQ-TIME-88. Technique: fault-injection. Oracle: specification.
#[test]
fn a_directory_that_cannot_be_listed_is_said() {
    let workspace = workspace();
    let missing = workspace.path().join("missing");
    let (kept, unread) = retention::read(&missing, Some(STEERER), &mut Clocks::default());
    assert_eq!(kept, Vec::<retention::Kept>::new());
    assert_eq!(unread.len(), 1);
    assert!(
        unread[0].starts_with(&format!("{} could not be listed: ", missing.display())),
        "{unread:?}"
    );
}

/// A machine's journald directories under `root`, its clock kept by the
/// steerer: the persistent one with this machine's journal -- the set
/// boot, a boot nothing set the clock of (2026-12-16), the boot a year
/// behind, and journald's active file, the boot a year behind's too, which
/// runs -- and the volatile one, which may be missing, without.
fn machine(root: &Path) -> (Retained, PathBuf) {
    std::fs::write(root.join("machine-id"), format!("{MACHINE}\n")).expect("written");
    let journal = root.join("persistent").join(MACHINE);
    std::fs::create_dir_all(&journal).expect("a directory");
    std::fs::create_dir(root.join("volatile")).expect("a directory");
    put(&journal, "system@set.journal", SET);
    put(&journal, "system@unset.journal", UNSEALED);
    put(&journal, "system@stepped.journal", STEPPED);
    put(&journal, "system.journal", STEPPED);
    let retained = Retained {
        days: 1,
        keeper: Keeper::Steerer,
        directories: vec![
            Directory {
                path: root.join("persistent"),
                required: true,
            },
            Directory {
                path: root.join("volatile"),
                required: false,
            },
        ],
        machine: root.join("machine-id"),
        accounts: put(root, "passwd", PASSWD.as_bytes()),
    };
    (retained, journal)
}

/// The names of the files left in `directory`, in order.
fn left(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("text")
        })
        .collect();
    names.sort();
    names
}

/// The kernel's answer of a clock set: synchronised, within 2 ms.
const SET_CLOCK: (bool, i64) = (false, 2_000);

/// And of one not set.
const UNSET_CLOCK: (bool, i64) = (true, 16_000_000);

/// What the retention says of the running boot a year behind.
fn the_step_said() -> String {
    format!(
        "<6>atomos-time: the running boot {STEPPED_BOOT}'s clock was set by the time service: \
         stepped by {STEP} nanoseconds, recorded at {} s since 1970",
        STEPPED_AT / SECOND
    )
}

/// The monotonic clock of every reading here: two minutes into the boot.
const MONOTONIC: u64 = 120 * SECOND;

/// The kernel as a test has it: whether the clock is synchronised, as
/// `answer` says, and the clocks read as `readings` say, one after the
/// other, the last again once all are read -- each question noted in turn.
struct Kernel {
    /// The answer to whether the clock is synchronised.
    answer: Result<(bool, i64), Errno>,
    /// The readings, in turn.
    readings: Vec<Reading>,
    /// What was asked, in order: `synchronisation` or `reading`.
    asked: Vec<&'static str>,
}

impl Kernel {
    /// One answering `answer`, its wall clock at `now` throughout.
    fn at(answer: Result<(bool, i64), Errno>, now: u64) -> Self {
        Self {
            answer,
            readings: vec![Reading {
                realtime: now,
                monotonic: MONOTONIC,
            }],
            asked: Vec::new(),
        }
    }
}

impl program::Clocks for Kernel {
    fn synchronisation(&mut self) -> Result<(bool, i64), Errno> {
        self.asked.push("synchronisation");
        self.answer
    }

    fn reading(&mut self) -> Result<Reading, Errno> {
        let read = self
            .asked
            .iter()
            .filter(|asked| **asked == "reading")
            .count();
        self.asked.push("reading");
        Ok(self.readings[read.min(self.readings.len() - 1)])
    }
}

/// The run of `retained` with `kernel`: its exit and what it said.
fn run_with(retained: &Retained, kernel: &mut Kernel) -> (ExitCode, String) {
    let mut said = Vec::new();
    let exit = program::retain_journal(retained, kernel, &mut said);
    (exit, String::from_utf8(said).expect("text"))
}

/// The run of `retained` at `now`, the kernel answering `clock`: its exit
/// and what it said.
fn run(retained: &Retained, clock: Result<(bool, i64), Errno>, now: u64) -> (ExitCode, String) {
    run_with(retained, &mut Kernel::at(clock, now))
}

/// Verifies: REQ-TIME-78, REQ-TIME-83, REQ-TIME-93, REQ-TIME-96, REQ-TIME-99. Technique: scenario. Oracle: specification.
#[test]
fn the_boot_a_year_behind_is_kept_and_what_is_older_than_the_days_kept_goes() {
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    put(&journal, "system@early.journal", EARLY);
    // Ten minutes after the step: by its stamps the boot a year behind's
    // beginning is 253 days old, by the clock as set ten minutes. The boot
    // of 2026-12-16, which no record dates, is held and said.
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 600 * SECOND);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(
        left(&journal),
        [
            "system.journal",
            "system@early.journal",
            "system@stepped.journal",
            "system@unset.journal"
        ],
        "{said}"
    );
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 3, "{said}");
    assert_eq!(lines[0], the_step_said());
    assert_eq!(
        lines[1],
        format!(
            "<6>atomos-time: removed {}: its newest entry was written {} s since 1970 (as \
             stamped), more than the security evidence's 1 days ago",
            journal.join("system@set.journal").display(),
            SET_NEWEST / SECOND
        )
    );
    assert_eq!(
        lines[2],
        format!(
            "<4>atomos-time: 1 archived files of the journal, {} bytes, are past the security evidence's 1 \
             days by their stamps and kept: their boots' clocks were never recorded set and no \
             record of the time service follows them yet, a clock that was ahead stamped them, \
             or they could not be read -- a file not read is never dated by its name, a stamp of \
             the clock journald had then. journald removes the oldest of its files itself once \
             all of them take its share, a tenth of its filesystem and at most 4 GiB, or 64 MiB \
             in memory, so they never fill it. What to do: they are dated once a later boot's \
             clock is set, a damaged one by a record of the time service after it; one that \
             could not be opened stays until it can be, or until journald's own share removes \
             it; remove them by hand only knowing when they were written. Kept: {} (stamped {} \
             s since 1970)",
            UNSEALED.len(),
            journal.join("system@unset.journal").display(),
            UNSEALED_NEWEST / SECOND
        )
    );
    // Two days on, the stepped boot's archives go too: its beginning by
    // the clock the step set, the rest by its newest entry's stamp, after
    // its step.
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(
        left(&journal),
        ["system.journal", "system@unset.journal"],
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "<6>atomos-time: removed {}: its newest entry was written {} s since 1970 (as \
             stamped), more than the security evidence's 1 days ago\n",
            journal.join("system@stepped.journal").display(),
            STEPPED_NEWEST / SECOND
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "<6>atomos-time: removed {}: its newest entry was written {} s since 1970 (stamped",
            journal.join("system@early.journal").display(),
            (EARLY_NEWEST + u64::try_from(STEP / 1000).expect("forward")) / SECOND
        )),
        "{said}"
    );
}

/// Verifies: REQ-TIME-90. Technique: scenario. Oracle: specification.
#[test]
fn an_active_file_of_an_earlier_boot_past_its_days_is_named_and_kept() {
    // Review 4: journald begins a new file only when it writes to one, so
    // the file of a person who no longer logs in stays active past its
    // days; the retention removes no file journald may write to, and says
    // what archives it.
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.keeper = Keeper::Nothing;
    put(&journal, "user-1000.journal", UNSEALED);
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(
        left(&journal),
        ["system.journal", "user-1000.journal"],
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "<4>atomos-time: 1 active files of the journal, {} bytes, are past the security evidence's 1 \
             days by their stamps and kept: journald has not archived them",
            UNSEALED.len()
        )) && said.contains(
            "What to do: journalctl --rotate archives them, and the next run removes them. \
             Kept: "
        ),
        "{said}"
    );
}

/// Verifies: REQ-TIME-94. Technique: decision-table. Oracle: specification.
#[test]
fn a_boot_recorded_set_is_judged_whatever_the_kernel_says() {
    // A machine offline for longer than the kernel holds its clock
    // synchronised still removes what has passed its days: the boot that
    // writes the journal now -- its system file's newest entry's -- was set,
    // and the steerer steps it no more.
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    let mut kernel = Kernel::at(Ok(UNSET_CLOCK), STEPPED_AT + 2 * DAY);
    let (exit, said) = run_with(&retained, &mut kernel);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert!(
        !kernel.asked.contains(&"synchronisation"),
        "{:?}",
        kernel.asked
    );
    assert_eq!(
        left(&journal),
        ["system.journal", "system@unset.journal"],
        "{said}"
    );
}

/// Verifies: REQ-TIME-94, REQ-TIME-99. Technique: decision-table, fault-injection. Oracle: specification.
#[test]
fn a_clock_not_yet_set_holds_the_journal_and_names_what_its_stamps_would_remove() {
    // Ruling of 2026-12-23 on review 1's third finding: the running boot
    // one nothing set the clock of, the kernel not told it is set -- every
    // file is kept, and what its stamps say has passed its days is named
    // with its room and what to do; the unit fails, and the claim with it.
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    put(&journal, "system.journal", ACTIVE);
    let (exit, said) = run(&retained, Ok(UNSET_CLOCK), STEPPED_AT + 400 * DAY);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(left(&journal).len(), 4);
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 2, "{said}");
    assert!(
        lines[0].starts_with(
            "<5>atomos-time: the running boot c298ab766dfb4538aaa5daf966032d95's \
             clock is not recorded set by the time service yet"
        ),
        "{said}"
    );
    let bytes = SET.len() + UNSEALED.len() + STEPPED.len();
    assert!(
        lines[1].starts_with(&format!(
            "<4>atomos-time: 3 archived files of the journal, {bytes} bytes, are past \
             the security evidence's 1 days by their stamps and kept: the clock is not set yet, so no \
             file of the journal is judged by it. journald removes the oldest of its files \
             itself once all of them take its share"
        )) && lines[1].contains(
            "What to do: let the machine reach a time server, or run on a hypervisor whose \
             clock it reads (atomos-time status says what it has heard). Kept: "
        ) && lines[1].contains(&format!(
            "{} (stamped {} s since 1970)",
            journal.join("system@set.journal").display(),
            SET_NEWEST / SECOND
        )),
        "{said}"
    );
    // Where its stamps say nothing has passed: said, and nothing fails.
    let (exit, said) = run(&retained, Ok(UNSET_CLOCK), SET_NEWEST);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert!(
        said.ends_with(
            "<5>atomos-time: the clock is not set yet: no file of the journal is judged by it\n"
        ),
        "{said}"
    );
    // A kernel that will not say: nothing judged, a failure.
    let (exit, said) = run(&retained, Err(Errno::PERM), SET_NEWEST);
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(
        said.contains("<3>atomos-time: the kernel would not say how the clock stands: "),
        "{said}"
    );
    assert_eq!(left(&journal).len(), 4);
}

/// Verifies: REQ-TIME-98. Technique: partition. Oracle: specification.
#[test]
fn a_machine_nothing_can_set_the_clock_of_is_judged_by_the_clock_as_it_runs() {
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.keeper = Keeper::Nothing;
    let mut kernel = Kernel::at(Err(Errno::PERM), STEPPED_AT + 2 * DAY);
    let (exit, said) = run_with(&retained, &mut kernel);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert!(
        !kernel.asked.contains(&"synchronisation"),
        "{:?}",
        kernel.asked
    );
    assert_eq!(left(&journal), ["system.journal"]);
    // Three removals, each as stamped; nothing said of a boot's clock.
    assert_eq!(said.lines().count(), 3, "{said}");
    assert_eq!(said.matches("(as stamped)").count(), 3, "{said}");
}

/// Verifies: REQ-TIME-91, REQ-TIME-230. Technique: fault-injection. Oracle: specification.
#[test]
fn a_file_unread_is_kept_and_said_and_one_that_cannot_go_fails_the_round() {
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    put(&journal, "system@damaged.journal", b"no journal at all");
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o555))
        .expect("made read-only");
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o755))
        .expect("made writable");
    assert_eq!(exit, ExitCode::FAILURE, "{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 5, "{said}");
    assert!(
        lines[0].starts_with(&format!(
            "<4>atomos-time: {} could not be read: ",
            journal.join("system@damaged.journal").display()
        )) && lines[0].ends_with("; it is kept"),
        "{said}"
    );
    assert_eq!(lines[1], the_step_said());
    for (line, name) in lines[2..4]
        .iter()
        .zip(["system@set.journal", "system@stepped.journal"])
    {
        assert!(
            line.starts_with(&format!(
                "<3>atomos-time: {} could not be removed: ",
                journal.join(name).display()
            )),
            "{said}"
        );
    }
    // What is held is said all the same.
    assert!(
        lines[4].starts_with("<4>atomos-time: 1 archived files"),
        "{said}"
    );
    assert_eq!(left(&journal).len(), 5);
}

/// Verifies: REQ-TIME-231. Technique: fault-injection. Oracle: specification.
#[test]
fn a_machine_without_its_id_judges_nothing() {
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.machine = workspace.path().join("no-machine-id");
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(
        said.starts_with("<3>atomos-time: the machine's ID, which names its journal's directory: "),
        "{said}"
    );
    assert_eq!(left(&journal).len(), 4);
}

#[test]
fn a_machine_whose_accounts_do_not_name_the_steerer_judges_nothing() {
    // Decision 0295: a record is the steerer's by its account's number
    // alone. Accounts that cannot be read, that name no steerer, or that
    // give it another number than older boots' records were taken by,
    // judge nothing and remove nothing.
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.accounts = workspace.path().join("no-passwd");
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(
        said.starts_with(&format!(
            "<3>atomos-time: the steerer, whose records date the journal: {} could not be read: ",
            retained.accounts.display()
        )) && said.ends_with("; nothing is judged\n"),
        "{said}"
    );
    retained.accounts = put(
        workspace.path(),
        "others",
        b"root:x:0:0:root:/root:/bin/bash\n",
    );
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::FAILURE);
    assert_eq!(
        said,
        format!(
            "<3>atomos-time: the steerer, whose records date the journal: {} has no account \
             atomos-time-steer, whose number the time service's records are taken by; nothing \
             is judged\n",
            retained.accounts.display()
        )
    );
    retained.accounts = put(
        workspace.path(),
        "renumbered",
        b"atomos-time-steer:x:470:470::/:/usr/sbin/nologin\n",
    );
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::FAILURE);
    assert_eq!(
        said,
        format!(
            "<3>atomos-time: the steerer, whose records date the journal: {} gives the account \
             atomos-time-steer the number 470, not 469, the number its name leads to and older \
             boots' records were taken by; nothing is judged\n",
            retained.accounts.display()
        )
    );
    assert_eq!(left(&journal).len(), 4);
}

#[test]
fn a_record_is_the_steerer_s_by_its_unit_its_stream_and_its_account_s_number() {
    // Decision 0295 as amended 2026-12-26: the steerer's unit alone is no
    // proof -- a stream's header names any unit, from a writer of root's
    // that ended. Read by another number, the stepped boot's records are
    // nobody's; by none, nothing is read; by the steerer's, the step it
    // made is its first setting, and the lines of root's and of a datagram
    // under its unit before it are not; by root's, root's line is.
    let workspace = workspace();
    let directory = workspace.path();
    put(directory, "system@stepped.journal", STEPPED);
    let first = |steerer: Option<Steerer>| {
        let mut clocks = Clocks::default();
        let (_, unread) = retention::read(directory, steerer, &mut clocks);
        assert_eq!(unread, Vec::<String>::new());
        clocks.first(&[0xb0; 16])
    };
    // Root's line, its header naming the steerer's unit, at 9.1 s: taken
    // by root's number alone, which no steerer has.
    assert_eq!(
        first(Some(Steerer::numbered(0))),
        Some(retention::Setting {
            realtime: RAISED + 8_700_000,
            stepped: Some(-172_800_000_000_000),
        }),
        "root's number"
    );
    assert_eq!(first(Some(Steerer::numbered(470))), None, "another's");
    assert_eq!(first(None), None, "no steerer");
    assert_eq!(
        first(Some(STEERER)),
        Some(retention::Setting {
            realtime: STEPPED_AT,
            stepped: Some(STEP),
        })
    );
    assert_eq!(Steerer::in_passwd(PASSWD), Ok(STEERER));
    assert_eq!(
        Steerer::in_passwd("a line that is no entry\natomos-time-steer:x:469:469::/:/bin/sh\n"),
        Ok(STEERER),
        "a line that is no entry is passed"
    );
    assert_eq!(
        Steerer::in_passwd("atomos-time:x:823:823::/:/bin/sh\n"),
        Err(Unnumbered::Absent)
    );
    // Boundary of the kept number: one beside it is another's.
    assert_eq!(
        Steerer::in_passwd("atomos-time-steer:x:470:470::/:/bin/sh\n"),
        Err(Unnumbered::Renumbered(470))
    );
}

/// Verifies: REQ-TIME-87, REQ-TIME-97. Technique: scenario. Oracle: specification.
#[test]
fn the_records_of_one_directory_date_the_files_of_the_other() {
    // The boot's beginning archived in memory, its step's record on the
    // pool: dated by the record, it is kept ten minutes after the step --
    // where it would have gone by its stamps, 253 days old -- and goes two
    // days on, dated by the clock the step set.
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    std::fs::remove_file(journal.join("system@unset.journal")).expect("removed");
    let volatile = workspace.path().join("volatile").join(MACHINE);
    std::fs::create_dir(&volatile).expect("a directory");
    put(&volatile, "system@early.journal", EARLY);
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 600 * SECOND);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(left(&volatile), ["system@early.journal"], "{said}");
    // Without the pool's directory, no record dates it, and no running
    // boot is named (review 3's second finding): the kernel says the clock
    // is set, and still it is held, never judged by its stamps.
    let mut alone = retained.clone();
    alone.directories.remove(0);
    let (exit, said) = run(&alone, Ok(SET_CLOCK), STEPPED_AT + 600 * SECOND);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(left(&volatile), ["system@early.journal"], "{said}");
    assert!(
        said.starts_with(
            "<4>atomos-time: the boot that writes the journal could not be named -- no active \
             system.journal was read: a file of a boot never recorded set is dated only by a \
             record that follows it\n"
        ),
        "{said}"
    );
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert!(left(&volatile).is_empty(), "{said}");
    let written =
        u64::try_from(i128::from(EARLY_NEWEST) + i128::from(STEP / 1000)).expect("a moment");
    assert!(
        said.contains(&format!(
            "<6>atomos-time: removed {}: its newest entry was written {} s since 1970 (stamped {} \
             s since 1970, {} s later by the clock its boot's time service set), more than \
             the security evidence's 1 days ago\n",
            volatile.join("system@early.journal").display(),
            written / SECOND,
            EARLY_NEWEST / SECOND,
            STEP / 1_000_000_000
        )),
        "{said}"
    );
}

/// Verifies: REQ-TIME-232. Technique: scenario. Oracle: specification.
#[test]
fn a_directory_named_twice_has_each_file_removed_once() {
    // Both of a machine's directories read before either is judged: a
    // file gone by the time it is removed -- journald's own bound on its
    // share of the disk took it, or here the same directory named twice
    // -- is said nowhere and fails nothing.
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.keeper = Keeper::Nothing;
    retained.directories = vec![retained.directories[0].clone(); 2];
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(left(&journal), ["system.journal"]);
    assert_eq!(said.lines().count(), 3, "{said}");
}

/// Verifies: REQ-TIME-233. Technique: scenario. Oracle: specification.
#[test]
fn an_archive_without_an_entry_is_left_to_journald_and_said_nowhere() {
    // An archive whose header counts no entry -- one journald made and put
    // away before it wrote to it -- has no newest entry to be dated by:
    // journald removes such a file itself, so the retention neither keeps
    // it among the files it judges nor names it. SET's header made a fresh
    // file's, as journald writes one: its tail entry's boot (offsets 56 to
    // 72), its entries counted, numbered, timed and linked as none (152 to
    // 208), and its tail entry array's offset, count and tail entry (256 to
    // 272); the objects stay unlinked.
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.keeper = Keeper::Nothing;
    let mut empty = SET.to_vec();
    empty[56..72].fill(0);
    empty[152..208].fill(0);
    empty[256..272].fill(0);
    put(&journal, "system@empty.journal", &empty);
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(
        left(&journal),
        ["system.journal", "system@empty.journal"],
        "{said}"
    );
    assert!(!said.contains("system@empty.journal"), "{said}");
    assert_eq!(said.lines().count(), 3, "{said}");
}

/// Verifies: REQ-TIME-88. Technique: fault-injection. Oracle: specification.
#[test]
fn a_directory_the_journal_must_be_in_and_is_not_is_warned_of() {
    // Review 3's third finding: the pool's directory hidden -- by a
    // sandbox, or never made -- is said, where memory's, gone once journald
    // moved the journal to the pool, is not.
    let workspace = workspace();
    let (mut retained, _) = machine(workspace.path());
    retained.keeper = Keeper::Nothing;
    retained.directories[0].path = workspace.path().join("hidden");
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(
        said,
        format!(
            "<4>atomos-time: {}/{MACHINE} is not there, where this machine's journal is kept: \
             nothing of it is judged\n",
            workspace.path().join("hidden").display()
        )
    );
}

/// Verifies: REQ-TIME-91, REQ-TIME-92. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_file_that_cannot_be_read_is_never_removed_by_the_moment_its_name_says() {
    // The security review of 2026-12-23: a name says a stamp of the clock
    // journald had then -- perhaps a wrong one -- and a file may fail to
    // open for a while only (EMFILE, EIO, a permission). Partition: could
    // not be opened, damaged; each under the clock as it runs and as the
    // steerer recorded it. Each is kept, and named past its days with why;
    // a damaged one no record after it bounds is no other.
    for keeper in [Keeper::Nothing, Keeper::Steerer] {
        let workspace = workspace();
        let (mut retained, journal) = machine(workspace.path());
        retained.keeper = keeper;
        for name in [
            "system@set.journal",
            "system@unset.journal",
            "system@stepped.journal",
        ] {
            std::fs::remove_file(journal.join(name)).expect("removed");
        }
        put(&journal, UNSEALED_NAME, b"no journal at all");
        let closed = put(&journal, OPENED_NAME, SET);
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000))
            .expect("made unreadable");
        let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 400 * DAY);
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o644))
            .expect("made readable");
        assert_eq!(exit, ExitCode::from(HELD), "{keeper:?}: {said}");
        assert_eq!(
            left(&journal),
            ["system.journal", OPENED_NAME, UNSEALED_NAME],
            "{keeper:?}: {said}"
        );
        assert!(
            said.contains(&format!(
                "{} could not be read: it could not be opened: ",
                journal.join(OPENED_NAME).display()
            )) && said.contains(&format!(
                "{} (named {} s since 1970; it could not be opened)",
                journal.join(OPENED_NAME).display(),
                OPENED_AT / SECOND
            )) && said.contains(&format!(
                "{} (named {} s since 1970; it is damaged)",
                journal.join(UNSEALED_NAME).display(),
                UNSEALED_AT / SECOND
            )) && said.contains("or they could not be read"),
            "{keeper:?}: {said}"
        );
        assert!(
            !said.contains("atomos-time: removed "),
            "{keeper:?}: {said}"
        );
    }
}

/// An archive's name of the sequence of [`UNSEALED`], begun at
/// [`OPENED_AT`] (2026-12-16), which a test makes a file that cannot be
/// opened.
const OPENED_NAME: &str =
    "system@245f71371b704b20982b3c559762bc7d-0000000000000001-000662b590ce0000.journal";

/// The moment [`OPENED_NAME`] says.
const OPENED_AT: u64 = 0x0006_62b5_90ce_0000;

/// Verifies: REQ-TIME-95. Technique: fault-injection, partition. Oracle: specification.
///
/// Faults of the clocks injected through the kernel the run asks (the
/// test's `Kernel`): the wall clock stepped ten seconds forward, and ten
/// back, between the judgement and the reading before the first removal;
/// against them a slew of half a millisecond over a second, which is no
/// fault.
#[test]
fn a_clock_stepped_after_the_judgement_removes_nothing_in_that_run() {
    // The security review of 2026-12-23: the moment judged by is read
    // after the clock is known set, and the wall clock beside the monotonic
    // one again before each removal -- stepped either way in between,
    // nothing is removed, and that is said; slewed, the run goes on.
    // Partition: a step forward and one back of ten seconds; a slew of
    // half a millisecond over a second.
    let now = STEPPED_AT + 2 * DAY;
    let judged = Reading {
        realtime: now,
        monotonic: MONOTONIC,
    };
    // The monotonic clock moved a millisecond meanwhile: the step said is
    // what the wall clock moved beyond it.
    for (by, words) in [(10_i64, "9999"), (-10, "-10001")] {
        let workspace = workspace();
        let (retained, journal) = machine(workspace.path());
        let moved = u64::try_from(i64::try_from(now).expect("a moment") + by * 1_000_000)
            .expect("a moment");
        let mut kernel = Kernel {
            answer: Ok(SET_CLOCK),
            readings: vec![
                judged,
                Reading {
                    realtime: moved,
                    monotonic: MONOTONIC + 1_000,
                },
            ],
            asked: Vec::new(),
        };
        let (exit, said) = run_with(&retained, &mut kernel);
        assert_eq!(exit, ExitCode::from(HELD), "{by}: {said}");
        assert_eq!(left(&journal).len(), 4, "{by}: {said}");
        assert!(!said.contains("atomos-time: removed "), "{by}: {said}");
        assert!(
            said.contains(&format!(
                "<5>atomos-time: the clock was stepped by {words} milliseconds since the \
                 journal was judged: nothing more is removed in this run, and the next judges \
                 it by the clock as it is then\n"
            )),
            "{by}: {said}"
        );
    }
    // Slewed: the two clocks drift apart by what a slew moves them.
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    let mut kernel = Kernel {
        answer: Ok(SET_CLOCK),
        readings: vec![
            judged,
            Reading {
                realtime: now + SECOND + 500,
                monotonic: MONOTONIC + SECOND,
            },
        ],
        asked: Vec::new(),
    };
    let (exit, said) = run_with(&retained, &mut kernel);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(
        left(&journal),
        ["system.journal", "system@unset.journal"],
        "{said}"
    );
}

/// Verifies: REQ-TIME-94. Technique: fault-injection. Oracle: specification.
#[test]
fn the_moment_judged_by_is_read_only_after_the_clock_is_known_set() {
    // The security review of 2026-12-23: never a moment read before the
    // kernel said the clock is set: a machine whose journal records no
    // setting yet, so that the kernel is asked first -- and the file of the
    // boot no record dates held, as the steerer's machine holds it.
    let unrecorded = workspace();
    let (retained, journal) = machine(unrecorded.path());
    for name in ["system.journal", "system@stepped.journal"] {
        std::fs::remove_file(journal.join(name)).expect("removed");
    }
    let mut kernel = Kernel::at(Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    let (exit, said) = run_with(&retained, &mut kernel);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(kernel.asked[..2], ["synchronisation", "reading"], "{said}");
    // A kernel that will not say the time, at the judgement or before a
    // removal: nothing more judged or removed, a failure.
    for (readable, what) in [
        (0, "the kernel would not say the time: "),
        (1, "the kernel would not say the time before a removal: "),
    ] {
        let workspace = workspace();
        let (retained, journal) = machine(workspace.path());
        let mut said = Vec::new();
        let exit = program::retain_journal(
            &retained,
            &mut Silent {
                readable,
                now: STEPPED_AT + 2 * DAY,
            },
            &mut said,
        );
        let said = String::from_utf8(said).expect("text");
        assert_eq!(exit, ExitCode::FAILURE, "{said}");
        assert!(said.contains(&format!("<3>atomos-time: {what}")), "{said}");
        assert_eq!(left(&journal).len(), 4, "{said}");
    }
}

/// A kernel that says the clock is set, and the time only `readable`
/// times, at `now`.
struct Silent {
    /// How many readings it answers.
    readable: usize,
    /// The wall clock's moment in them.
    now: u64,
}

impl program::Clocks for Silent {
    fn synchronisation(&mut self) -> Result<(bool, i64), Errno> {
        Ok(SET_CLOCK)
    }

    fn reading(&mut self) -> Result<Reading, Errno> {
        let Some(left) = self.readable.checked_sub(1) else {
            return Err(Errno::PERM);
        };
        self.readable = left;
        Ok(Reading {
            realtime: self.now,
            monotonic: MONOTONIC,
        })
    }
}

/// Verifies: REQ-TIME-96. Technique: partition. Oracle: specification.
#[test]
fn a_running_boot_found_right_is_said_synchronised_and_never_stepped() {
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    put(&journal, "system.journal", SET);
    let (_, said) = run(&retained, Ok(SET_CLOCK), SET_AT);
    assert!(
        said.starts_with(&format!(
            "<6>atomos-time: the running boot e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0's clock was set \
             by the time service: found right and said synchronised at {} s since 1970\n",
            (SET_AT + 19_500_000) / SECOND
        )),
        "{said}"
    );
}

/// Verifies: REQ-TIME-79. Technique: scenario. Oracle: specification.
#[test]
fn a_file_a_boot_never_set_began_goes_by_its_newest_entry_of_a_set_boot() {
    // The ruling of 2026-12-23 on review 2: a file is dated by its newest
    // entry. Its oldest stamped a year back by a clock nothing set; its
    // newest written by the clock the boot after set: kept ten minutes
    // after that, removed two days after -- where by its oldest entry it
    // had gone at once.
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    for name in [
        "system@set.journal",
        "system@unset.journal",
        "system@stepped.journal",
    ] {
        std::fs::remove_file(journal.join(name)).expect("removed");
    }
    put(&journal, "system@mixed.journal", MIXED);
    let (exit, said) = run(&retained, Ok(SET_CLOCK), MIXED_NEWEST + 600 * SECOND);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(left(&journal), ["system.journal", "system@mixed.journal"]);
    let (exit, said) = run(&retained, Ok(SET_CLOCK), MIXED_NEWEST + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(left(&journal), ["system.journal"], "{said}");
    assert!(
        said.ends_with(&format!(
            "<6>atomos-time: removed {}: its newest entry was written {} s since 1970 (as \
             stamped), more than the security evidence's 1 days ago\n",
            journal.join("system@mixed.journal").display(),
            MIXED_NEWEST / SECOND
        )),
        "{said}"
    );
}

/// The variable that makes this test's own run, in [`a_root_s_stream_that_names_the_steerer_s_unit_records_nothing`],
/// the writer that says a record on the stream it was handed and ends.
const FORGER: &str = "ATOMOS_TIME_FORGER";

/// The variable that makes it the reader, in the held journald's
/// namespace, that reads the journal there by the retention and writes
/// what it recorded into the file it names.
const RECORDS_READ: &str = "ATOMOS_TIME_RECORDS_READ";

/// The oracle's own name, as `--exact` takes it.
const FORGED: &str = "a_root_s_stream_that_names_the_steerer_s_unit_records_nothing";

/// Decision 0295 as amended 2026-12-26, on journald itself: a stream of
/// root's whose header names the steerer's unit, its line said by a
/// process that ended while journald was held
/// ([`atomos_testkit::held_journald`]), is filed under the steerer's unit
/// -- and carries its writer's own number, which the socket gave journald:
/// read by the steerer's account's number it records nothing, read by the
/// writer's it would. Technique: fault injection of the race. Oracle:
/// journald's own files, read by the retention.
#[test]
#[ignore = "an oracle: needs systemd-journald, journalctl, systemd-notify, unshare and timeout, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_root_s_stream_that_names_the_steerer_s_unit_records_nothing() {
    if std::env::var_os(FORGER).is_some() {
        eprintln!("<5>atomos-time: the clock stepped by 1000 nanoseconds");
        return;
    }
    if let Some(answers) = std::env::var_os(RECORDS_READ) {
        let machine = std::fs::read_to_string("/etc/machine-id").expect("the machine's ID");
        let directory = Path::new("/var/log/journal").join(machine.trim());
        let recorded = |steerer: Steerer| {
            let mut clocks = Clocks::default();
            let (kept, unread) = retention::read(&directory, Some(steerer), &mut clocks);
            assert!(!kept.is_empty() && unread.is_empty(), "{unread:?}");
            clocks != Clocks::default()
        };
        // The line as journald filed it, for the failure to show.
        let filed = atomos_testkit::run::command("journalctl")
            .args([
                "--quiet",
                "--all",
                "--output=export",
                "--output-fields=_SYSTEMD_UNIT,_TRANSPORT,_UID,_PID,MESSAGE",
                "SYSLOG_IDENTIFIER=atomos-time",
            ])
            .output()
            .expect("journalctl runs");
        std::fs::write(
            answers,
            format!(
                "by the steerer's number: {}\nby the writer's: {}\n{FILED}{}{}",
                recorded(STEERER),
                recorded(Steerer::numbered(0)),
                String::from_utf8_lossy(&filed.stdout),
                String::from_utf8_lossy(&filed.stderr)
            ),
        )
        .expect("the answers written");
        return;
    }
    let program = std::env::current_exe().expect("this test's program");
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let answers = scratch.path().join("answers");
    let reader = format!("{RECORDS_READ}={}", answers.display());
    let mut journald = atomos_testkit::held_journald::Held::started(&[
        std::ffi::OsStr::new("env"),
        reader.as_ref(),
        program.as_os_str(),
        "--exact".as_ref(),
        FORGED.as_ref(),
        "--ignored".as_ref(),
    ]);
    journald.stop();
    // The header as systemd writes it for a unit's standard error, written
    // by root -- this test, root in journald's namespace -- naming the
    // steerer's unit; connected once journald is stopped, as
    // [`atomos_testkit::held_journald::Held::stop`] says why.
    let mut stream =
        std::os::unix::net::UnixStream::connect(journald.streams()).expect("journald's stream");
    std::io::Write::write_all(
        &mut stream,
        b"atomos-time\natomos-time-steer.service\n6\n1\n0\n0\n0\n",
    )
    .expect("the stream's header");
    // Uncaptured, so that the line reaches the stream.
    let wrote = atomos_testkit::run::command(&program)
        .args(["--exact", FORGED, "--ignored", "--nocapture"])
        .env(FORGER, "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(std::os::fd::OwnedFd::from(
            stream,
        )))
        .status()
        .expect("the writer runs");
    assert!(wrote.success(), "the writer ended {wrote:?}");
    let _ = journald.released();
    let answered = std::fs::read_to_string(&answers).expect("the reader's answers");
    let (recorded, filed) = answered
        .split_once(FILED)
        .expect("the reader's answers and the line as filed");
    assert_eq!(
        recorded, "by the steerer's number: false\nby the writer's: true\n",
        "the line as journald filed it:\n{filed}"
    );
}

/// Parts the reader's answers from the line as journald filed it.
const FILED: &str = "-- filed --\n";

/// The unit journald gives the steerer's lines, in `_SYSTEMD_UNIT=`.
const STEERER_UNIT: &[u8] = b"atomos-time-steer.service";

/// Verifies: REQ-TIME-81. Technique: decision-table. Oracle: specification.
///
/// Every line of the fixtures [`MIXED`], [`SET`] and [`STEPPED`] is a row of
/// two conditions: U, journald gave it to the steerer -- the unit
/// `atomos-time-steer.service` in `_SYSTEMD_UNIT=`, come by its stream
/// (`stdout` in `_TRANSPORT=`) from the steerer's account ([`STEERER`]'s
/// number in `_UID=`), decision 0295 as amended 2026-12-26; W, its message
/// holds the steerer's words of a record (`Record::read`). The outcome: it
/// is taken as a record of the clock only where U and W. The fixtures hold
/// every row: a kernel's line or another unit's (U0 W0); a step back in the
/// steerer's words said by another unit, by root's stream under the
/// steerer's unit, or by a datagram under it (U0 W1); the steerer's refusal
/// of a step (U1 W0); the steerer's step and states (U1 W1). MC/DC: U
/// decides alone between such a step back and the steerer's step (U0 W1
/// against U1 W1), W between the steerer's refusal and its step (U1 W0
/// against U1 W1). Judged by the clocks the retention reads from the three
/// files, which are those the U1 W1 lines alone make, and by how the boot a
/// year behind was first set: by the steerer's step, never by a step back
/// said before it by another.
#[test]
fn only_a_line_journald_gives_the_steerer_s_unit_is_a_record() {
    let workspace = workspace();
    let directory = workspace.path();
    let mut wanted = Clocks::default();
    let mut rows = BTreeSet::new();
    for (name, bytes) in [
        ("system@mixed.journal", MIXED),
        ("system@set.journal", SET),
        ("system@stepped.journal", STEPPED),
    ] {
        put(directory, name, bytes);
        let mut reader = Reader::open(bytes).expect("a journal file");
        for index in 0..reader.entries() {
            let entry = reader.entry_offset(index).expect("an entry");
            let unit = reader.field(entry, "_SYSTEMD_UNIT").expect("its unit");
            let transport = reader.field(entry, "_TRANSPORT").expect("its transport");
            let user = reader.field(entry, "_UID").expect("its user");
            let message = reader.field(entry, "MESSAGE").expect("its message");
            let steerer = unit.as_deref() == Some(STEERER_UNIT)
                && transport.as_deref() == Some(b"stdout".as_slice())
                && user.as_deref() == Some(retention::STEERER_NUMBER.to_string().as_bytes());
            let record = message.and_then(|message| Record::read(&message).ok());
            rows.insert((steerer, record.is_some()));
            if let (true, Some(record)) = (steerer, record) {
                wanted.recorded(reader.stamp(entry).expect("its stamp"), record);
            }
        }
    }
    assert_eq!(
        rows,
        BTreeSet::from([(false, false), (false, true), (true, false), (true, true)])
    );
    let mut clocks = Clocks::default();
    let (kept, unread) = retention::read(directory, Some(STEERER), &mut clocks);
    assert_eq!(kept.len(), 3, "{unread:?}");
    assert!(unread.is_empty(), "{unread:?}");
    assert_eq!(clocks, wanted);
    assert_eq!(
        clocks.first(&[0xb0; 16]),
        Some(retention::Setting {
            realtime: STEPPED_AT,
            stepped: Some(STEP),
        })
    );
}

/// Verifies: REQ-TIME-81. Technique: fault-injection. Oracle: specification.
///
/// Faults injected into [`STEPPED`]'s bytes where its steerer's lines are
/// given their unit: the field's name made `XSYSTEMD_UNIT`, a field any
/// process may write to its own lines, and the unit's name made another's
/// (`atomos-time-steeR.service`). Either way no line of the file is one
/// journald gave the steerer's unit any more, and no record of the clock is
/// taken from it -- whether the file is then read, or said damaged and
/// kept. Unaltered, the same file records the step.
#[test]
fn a_line_whose_unit_was_altered_is_no_record() {
    let field = [b"_SYSTEMD_UNIT=".as_slice(), STEERER_UNIT].concat();
    let found: Vec<usize> = STEPPED
        .windows(field.len())
        .enumerate()
        .filter(|(_, window)| *window == field.as_slice())
        .map(|(at, _)| at)
        .collect();
    assert!(!found.is_empty(), "the steerer's unit in the fixture");
    // The field's first byte; the `r` of `steer` in the unit's name.
    let steer_r = field.len() - ".service".len() - 1;
    assert_eq!(field[steer_r], b'r');
    for (at, byte) in [(0, b'X'), (steer_r, b'R')] {
        let workspace = workspace();
        let mut altered = STEPPED.to_vec();
        for start in &found {
            altered[start + at] = byte;
        }
        put(workspace.path(), "system@stepped.journal", &altered);
        let mut clocks = Clocks::default();
        let (_, unread) = retention::read(workspace.path(), Some(STEERER), &mut clocks);
        assert_eq!(clocks, Clocks::default(), "{at}: {unread:?}");
        assert!(!clocks.set(&[0xb0; 16]), "{at}");
    }
    let workspace = workspace();
    put(workspace.path(), "system@stepped.journal", STEPPED);
    let mut clocks = Clocks::default();
    retention::read(workspace.path(), Some(STEERER), &mut clocks);
    assert!(clocks.set(&[0xb0; 16]));
}

/// A machine's two journald directories under `root`, each holding this
/// machine's journal directory, empty, its clock kept by the steerer, whose
/// account its accounts number ([`PASSWD`]), and its journal one day: the
/// pool's named first, memory's last. With the journal directories of the
/// pool and of memory.
fn two_directories(root: &Path) -> (Retained, PathBuf, PathBuf) {
    std::fs::write(root.join("machine-id"), format!("{MACHINE}\n")).expect("written");
    let pool = root.join("persistent").join(MACHINE);
    let memory = root.join("volatile").join(MACHINE);
    for at in [&pool, &memory] {
        std::fs::create_dir_all(at).expect("a directory");
    }
    let retained = Retained {
        days: 1,
        keeper: Keeper::Steerer,
        directories: vec![
            Directory {
                path: root.join("persistent"),
                required: true,
            },
            Directory {
                path: root.join("volatile"),
                required: false,
            },
        ],
        machine: root.join("machine-id"),
        accounts: put(root, "passwd", PASSWD.as_bytes()),
    };
    (retained, pool, memory)
}

/// Whether `directory` holds a file named `name`.
fn holds(directory: &Path, name: &str) -> bool {
    left(directory).iter().any(|file| file == name)
}

/// Verifies: REQ-TIME-87. Technique: partition. Oracle: specification.
///
/// Partition of where the boot a year behind's beginning ([`EARLY`]) and
/// the file holding its step's record ([`STEPPED`]) lie: the beginning in
/// memory and the record on the pool; the beginning on the pool and the
/// record in memory, which is read after it; both on the pool; both in
/// memory. In every class the beginning is dated by the record: kept ten
/// minutes after the step, where its stamps say it is 253 days old, and
/// removed two days on, dated by the clock the step set -- neither of
/// which it would be were a directory judged before the other was read:
/// undated, it would wait.
#[test]
fn the_records_of_either_directory_date_the_files_of_either() {
    let written =
        u64::try_from(i128::from(EARLY_NEWEST) + i128::from(STEP / 1000)).expect("a moment");
    for (class, early_in_memory, record_in_memory) in [
        (
            "the beginning in memory, the record on the pool",
            true,
            false,
        ),
        (
            "the beginning on the pool, the record in memory",
            false,
            true,
        ),
        ("both on the pool", false, false),
        ("both in memory", true, true),
    ] {
        let workspace = workspace();
        let (retained, pool, memory) = two_directories(workspace.path());
        let early_at = if early_in_memory { &memory } else { &pool };
        let record_at = if record_in_memory { &memory } else { &pool };
        put(early_at, "system@early.journal", EARLY);
        put(record_at, "system@stepped.journal", STEPPED);
        let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 600 * SECOND);
        assert_eq!(exit, ExitCode::SUCCESS, "{class}: {said}");
        assert!(holds(early_at, "system@early.journal"), "{class}: {said}");
        let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
        assert_eq!(exit, ExitCode::SUCCESS, "{class}: {said}");
        assert!(!holds(early_at, "system@early.journal"), "{class}: {said}");
        assert!(
            said.contains(&format!(
                "<6>atomos-time: removed {}: its newest entry was written {} s since 1970 \
                 (stamped {} s since 1970, {} s later by the clock its boot's time service \
                 set)",
                early_at.join("system@early.journal").display(),
                written / SECOND,
                EARLY_NEWEST / SECOND,
                STEP / 1_000_000_000
            )),
            "{class}: {said}"
        );
    }
}

/// Verifies: REQ-TIME-89. Technique: decision-table. Oracle: specification.
///
/// Conditions of a file's name: A, it holds journald's `@`; E, it ends as
/// journald ends the name of a file of the journal, `.journal` or, for a
/// file put aside, `.journal~`. Each file holds [`SET`], whose newest entry
/// is two days old where one day is kept, judged by its stamps. The
/// outcome: removed only where A and E.
///
/// | row | name                     | A | E         | outcome               |
/// | 1   | `system@a.journal`       | 1 | .journal  | removed               |
/// | 2   | `system@a.journal~`      | 1 | .journal~ | removed               |
/// | 3   | `user-1000.journal`      | 0 | .journal  | kept (active, named)  |
/// | 4   | `system.journal~`        | 0 | .journal~ | kept                  |
/// | 5   | `system@a.journal.saved` | 1 | neither   | kept                  |
/// | 6   | `notes`                  | 0 | neither   | kept                  |
///
/// MC/DC: A decides alone in rows 1 and 3 and in rows 2 and 4; E in rows
/// 1 and 5 and in rows 2 and 5.
#[test]
fn only_a_name_with_journald_s_at_and_its_ending_is_removed() {
    let workspace = workspace();
    let (mut retained, journal, _) = two_directories(workspace.path());
    retained.keeper = Keeper::Nothing;
    for name in [
        "system@a.journal",
        "system@a.journal~",
        "user-1000.journal",
        "system.journal~",
        "system@a.journal.saved",
        "notes",
    ] {
        put(&journal, name, SET);
    }
    let (exit, said) = run(&retained, Ok(SET_CLOCK), SET_NEWEST + 2 * DAY);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(
        left(&journal),
        [
            "notes",
            "system.journal~",
            "system@a.journal.saved",
            "user-1000.journal"
        ],
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "Kept: {} (stamped {} s since 1970)",
            journal.join("user-1000.journal").display(),
            SET_NEWEST / SECOND
        )),
        "{said}"
    );
}

/// Verifies: REQ-TIME-89. Technique: syntax. Oracle: specification.
///
/// Names drawn from the productions systemd 257 names the files of a
/// journal by: an active file `<kind>.journal`; an archive
/// `<kind>@<sequence>-<number>-<stamp>.journal` (`journal_file_archive`);
/// a file put aside `<kind>@<stamp>-<random>.journal~`, of an active file
/// or of an archive (`journal_file_dispose`). And each made malformed by
/// one production broken: the ending cut short (`.journa`), doubled
/// (`.journal~~`), followed (`.journal.1`) or of another case
/// (`.JOURNAL`), and a file put aside without its `@`. Each holds [`SET`],
/// past its days by its stamps; the running boot's is the active
/// `system.journal`. Only the archives and the files put aside are
/// removed; the active files and every malformed name stay.
#[test]
fn the_names_journald_puts_files_away_by_are_removed_and_no_other() {
    let archive = "system@245f71371b704b20982b3c559762bc7d-0000000000000008-000662b590ce2375";
    let removed = [
        format!("{archive}.journal"),
        "user-1000@000662b590ce2375-1a2b3c4d5e6f7081.journal~".to_owned(),
        format!("{archive}@000662b590ce2399-1a2b3c4d5e6f7081.journal~"),
    ];
    let kept = [
        "system.journal".to_owned(),
        "user-1000.journal".to_owned(),
        format!("{archive}.journa"),
        format!("{archive}.journal~~"),
        format!("{archive}.journal.1"),
        format!("{archive}.JOURNAL"),
        "user-1000.journal~".to_owned(),
    ];
    let workspace = workspace();
    let (mut retained, journal, _) = two_directories(workspace.path());
    retained.keeper = Keeper::Nothing;
    for name in removed.iter().chain(&kept) {
        put(&journal, name, SET);
    }
    let (exit, said) = run(&retained, Ok(SET_CLOCK), SET_NEWEST + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    let mut wanted = kept.to_vec();
    wanted.sort();
    assert_eq!(left(&journal), wanted, "{said}");
    for name in &removed {
        assert!(
            said.contains(&format!("removed {}: ", journal.join(name).display())),
            "{name}: {said}"
        );
    }
}

/// Verifies: REQ-TIME-94. Technique: state-transition. Oracle: specification.
///
/// The states a run of the retention ends in where the steerer keeps the
/// clock: H, held -- the running boot not recorded set, the clock marked
/// unsynchronised: the kernel asked, then the moment read, and nothing
/// judged; K, judged by the kernel's word -- the running boot not recorded
/// set, the clock marked synchronised: the kernel asked, then the moment
/// read; R, judged by the record -- the running boot recorded set: the
/// moment read, the kernel never asked. Between runs the machine moves:
/// the kernel marks the clock synchronised or not, and a boot recorded set
/// ([`STEPPED`]) or one not ([`ACTIVE`]) writes the journal. Seven runs on
/// one machine, H K R H R K H, take every transition among the three states
/// once: H to K (the clock marked synchronised), K to R (a boot recorded
/// set), R to H (a boot not recorded set, the clock unsynchronised), H to
/// R, R to K, K to H (the clock marked unsynchronised). Each run finds an
/// archive past its days ([`SET`]): removed where judged, after one more
/// reading of the clocks; named and kept where held.
#[test]
fn every_transition_between_held_and_judged_is_taken() {
    let workspace = workspace();
    let (retained, pool, _) = two_directories(workspace.path());
    let now = STEPPED_AT + 2 * DAY;
    for (run_number, (state, running, clock)) in [
        ("H", ACTIVE, UNSET_CLOCK),
        ("K", ACTIVE, SET_CLOCK),
        ("R", STEPPED, UNSET_CLOCK),
        ("H", ACTIVE, UNSET_CLOCK),
        ("R", STEPPED, SET_CLOCK),
        ("K", ACTIVE, SET_CLOCK),
        ("H", ACTIVE, UNSET_CLOCK),
    ]
    .into_iter()
    .enumerate()
    {
        put(&pool, "system.journal", running);
        put(&pool, "system@set.journal", SET);
        // What each state asks of the kernel, in order, how its run ends,
        // and whether the archive goes.
        let (asked, exit, removed): (&[&str], ExitCode, bool) = match state {
            "H" => (&["synchronisation", "reading"], ExitCode::from(HELD), false),
            "K" => (
                &["synchronisation", "reading", "reading"],
                ExitCode::SUCCESS,
                true,
            ),
            _ => (&["reading", "reading"], ExitCode::SUCCESS, true),
        };
        let mut kernel = Kernel::at(Ok(clock), now);
        let (ended, said) = run_with(&retained, &mut kernel);
        assert_eq!(kernel.asked, asked, "run {run_number}, {state}: {said}");
        assert_eq!(ended, exit, "run {run_number}, {state}: {said}");
        assert_eq!(
            !holds(&pool, "system@set.journal"),
            removed,
            "run {run_number}, {state}: {said}"
        );
    }
}

/// Verifies: REQ-TIME-97. Technique: fault-injection. Oracle: specification.
///
/// Faults injected into memory's `system.journal`, the file the running
/// boot is named from, while the pool's is the boot a year behind's,
/// recorded set: its bytes not a journal's, and its mode letting no one
/// open it. Either way no running boot is named, and that is said -- never
/// the pool's earlier boot, whose setting would then be said. Unharmed,
/// memory's file names its own boot.
#[test]
fn a_running_boot_is_never_named_from_an_earlier_boot_s_file() {
    for fault in ["none", "damaged", "unopenable"] {
        let workspace = workspace();
        let (retained, _) = machine(workspace.path());
        let memory = workspace.path().join("volatile").join(MACHINE);
        std::fs::create_dir(&memory).expect("a directory");
        let bytes = if fault == "damaged" {
            b"no journal at all".as_slice()
        } else {
            SET
        };
        let system = put(&memory, "system.journal", bytes);
        if fault == "unopenable" {
            std::fs::set_permissions(&system, std::fs::Permissions::from_mode(0o000))
                .expect("made unreadable");
        }
        let (_, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 600 * SECOND);
        std::fs::set_permissions(&system, std::fs::Permissions::from_mode(0o644))
            .expect("made readable");
        assert!(!said.contains(&the_step_said()), "{fault}: {said}");
        let unnamed = said.contains(
            "<4>atomos-time: the boot that writes the journal could not be named -- no active \
             system.journal was read",
        );
        assert_eq!(unnamed, fault != "none", "{fault}: {said}");
        if fault == "none" {
            assert!(
                said.contains(
                    "<6>atomos-time: the running boot e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0's clock \
                     was set by the time service: found right"
                ),
                "{fault}: {said}"
            );
        }
    }
}
