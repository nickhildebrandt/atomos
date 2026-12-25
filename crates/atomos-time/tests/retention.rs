// SPDX-License-Identifier: Apache-2.0

//! The journal kept for `retention.security_evidence` days by the clock as the time
//! service set it (decision 0295), held to files in journald's own format:
//! the fixtures of `atomos_testkit::stepped` -- a boot set right, a boot a
//! year behind stepped forward, a boot nothing set and one set after it in
//! one file -- and journald's own of `atomos_testkit::journal_files`, of a
//! boot no record says was set. Requirement: the brief of 2026-12-22 -- a
//! clock set forward keeps the journal's record of it, and an entry older
//! than `retention.security_evidence` still goes -- and the rulings of 2026-12-23: a file
//! dated by its newest entry, a boot never set by the record that follows
//! it, and what cannot be dated held and said, never removed. Oracle: the
//! moments the fixtures were written at, by construction
//! (`make-stepped.sh`), and decision 0207's step, which moves the wall
//! clock by its nanoseconds and the monotonic clock not at all.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_journal::message::Message;
use atomos_journal::message::time::{
    CLOCK_STATE_UNREADABLE, JOURNAL_FILE_NOT_REMOVED, JOURNAL_FILE_REMOVED, JOURNAL_FILES_HELD,
    JOURNAL_RETENTION_DEFERRED, JOURNAL_UNREAD, MACHINE_ID_UNREADABLE, RUNNING_BOOT_CLOCK_SET,
    RUNNING_BOOT_UNDATED,
};
use atomos_journal::{Priority, Recording};
use atomos_syscall_process::Errno;
use atomos_testkit::journal_files::{ACTIVE, UNSEALED};
use atomos_testkit::stepped::{
    EARLY, MIXED, MIXED_NEWEST, RAISED, SET, SET_AT, STEP, STEPPED, STEPPED_AT,
};
use atomos_time::program::{self, Directory, HELD, Keeper, Reading, Retained};
use atomos_time::retention::{self, Clocks, DAY, Dated, Newest, Unreadable};

use common::directory::workspace;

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
    let (kept, unread) = retention::read(directory, &mut clocks);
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
    // the step set -- where another unit's line saying a step back at 9 s
    // had counted, it would have been dated by its stamp.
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

#[test]
fn a_directory_that_cannot_be_listed_is_said() {
    let workspace = workspace();
    let missing = workspace.path().join("missing");
    let (kept, unread) = retention::read(&missing, &mut Clocks::default());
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

/// The messages `said` holds, each with its priority, in order.
fn told(said: &Recording) -> Vec<(Priority, &'static str)> {
    said.entries
        .iter()
        .map(|entry| {
            (
                entry.priority,
                entry.message.map_or("-", |message| message.name),
            )
        })
        .collect()
}

/// The numbers `text` holds after `path`, where it names it -- else none:
/// the data an entry said on the retention's stream carries in its text
/// alone, as whole numbers with their signs.
fn numbers_after(text: &str, path: &Path) -> Option<Vec<i128>> {
    let (_, after) = text.split_once(&path.display().to_string())?;
    let mut numbers = Vec::new();
    let mut digits = String::new();
    for character in after.chars().chain([' ']) {
        if character.is_ascii_digit() || (character == '-' && digits.is_empty()) {
            digits.push(character);
        } else {
            if let Ok(number) = digits.parse() {
                numbers.push(number);
            }
            digits.clear();
        }
    }
    Some(numbers)
}

/// The numbers the entry of `message` in `said` that names `path` holds
/// after it; none where no entry of it names it.
fn of_file(said: &Recording, message: &Message, path: &Path) -> Option<Vec<i128>> {
    said.of(message)
        .iter()
        .find_map(|entry| numbers_after(&entry.text, path))
}

/// The numbers of the removal of `path`: its newest entry's moment, in
/// seconds since 1970, how it was told -- as stamped, or its stamp and by
/// how much later -- and the days kept.
fn removal(said: &Recording, path: &Path) -> Option<Vec<i128>> {
    of_file(said, &JOURNAL_FILE_REMOVED, path)
}

/// That the retention said how the running boot a year behind was set: by
/// its step, recorded then.
fn the_step_said(said: &Recording) {
    let [entry] = said.of(&RUNNING_BOOT_CLOCK_SET)[..] else {
        panic!("one setting: {said:?}");
    };
    assert_eq!(entry.priority, Priority::Info);
    let (_, after) = entry.text.split_once(STEPPED_BOOT).expect("the boot named");
    assert_eq!(
        numbers_after(after, Path::new(""))
            .expect("numbers")
            .into_iter()
            .filter(|number| *number != 1970)
            .collect::<Vec<_>>(),
        [i128::from(STEP), i128::from(STEPPED_AT / SECOND)],
        "{entry:?}"
    );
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
fn run_with(retained: &Retained, kernel: &mut Kernel) -> (ExitCode, Recording) {
    let mut said = Recording::default();
    let exit = program::retain_journal(retained, kernel, &mut said);
    (exit, said)
}

/// The run of `retained` at `now`, the kernel answering `clock`: its exit
/// and what it said.
fn run(retained: &Retained, clock: Result<(bool, i64), Errno>, now: u64) -> (ExitCode, Recording) {
    run_with(retained, &mut Kernel::at(clock, now))
}

#[test]
fn the_boot_a_year_behind_is_kept_and_what_is_older_than_the_days_kept_goes() {
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    put(&journal, "system@early.journal", EARLY);
    // Ten minutes after the step: by its stamps the boot a year behind's
    // beginning is 253 days old, by the clock as set ten minutes. The boot
    // of 2026-12-16, which no record dates, is held and said.
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 600 * SECOND);
    assert_eq!(exit, ExitCode::from(HELD), "{said:?}");
    assert_eq!(
        left(&journal),
        [
            "system.journal",
            "system@early.journal",
            "system@stepped.journal",
            "system@unset.journal"
        ],
        "{said:?}"
    );
    assert_eq!(
        told(&said),
        [
            (Priority::Info, RUNNING_BOOT_CLOCK_SET.name),
            (Priority::Info, JOURNAL_FILE_REMOVED.name),
            (Priority::Warning, JOURNAL_FILES_HELD.name)
        ],
        "{said:?}"
    );
    the_step_said(&said);
    // Its newest entry's moment, as stamped, and the day kept.
    assert_eq!(
        removal(&said, &journal.join("system@set.journal")),
        Some(vec![i128::from(SET_NEWEST / SECOND), 1970, 1]),
        "{said:?}"
    );
    // The file held, by its stamp; and before it its number, its bytes and
    // the day kept.
    let held = &said.of(&JOURNAL_FILES_HELD)[0].text;
    assert_eq!(
        numbers_after(held, &journal.join("system@unset.journal")),
        Some(vec![i128::from(UNSEALED_NEWEST / SECOND), 1970]),
        "{said:?}"
    );
    assert_eq!(
        numbers_after(&format!("|{held}"), Path::new("|")).map(|numbers| numbers[..3].to_vec()),
        Some(vec![
            1,
            i128::try_from(UNSEALED.len()).expect("a length"),
            1
        ]),
        "{said:?}"
    );
    // Two days on, the stepped boot's archives go too: its beginning by
    // the clock the step set, the rest by its newest entry's stamp, after
    // its step.
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::from(HELD), "{said:?}");
    assert_eq!(
        left(&journal),
        ["system.journal", "system@unset.journal"],
        "{said:?}"
    );
    assert_eq!(
        removal(&said, &journal.join("system@stepped.journal")),
        Some(vec![i128::from(STEPPED_NEWEST / SECOND), 1970, 1]),
        "{said:?}"
    );
    // Moved by the step: its newest entry's moment by the clock the step
    // set, its stamp, and how much later that is.
    assert_eq!(
        removal(&said, &journal.join("system@early.journal")),
        Some(vec![
            i128::from((EARLY_NEWEST + u64::try_from(STEP / 1000).expect("forward")) / SECOND),
            1970,
            i128::from(EARLY_NEWEST / SECOND),
            1970,
            i128::from(STEP / 1_000_000_000),
            1
        ]),
        "{said:?}"
    );
}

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
    assert_eq!(exit, ExitCode::from(HELD), "{said:?}");
    assert_eq!(
        left(&journal),
        ["system.journal", "user-1000.journal"],
        "{said:?}"
    );
    // One held, the active file of an earlier boot, named with its stamp.
    let held = said.of(&JOURNAL_FILES_HELD);
    assert_eq!(held.len(), 1, "{said:?}");
    assert_eq!(
        numbers_after(&held[0].text, &journal.join("user-1000.journal")),
        Some(vec![i128::from(UNSEALED_NEWEST / SECOND), 1970]),
        "{said:?}"
    );
}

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
    assert_eq!(exit, ExitCode::from(HELD), "{said:?}");
    assert!(
        !kernel.asked.contains(&"synchronisation"),
        "{:?}",
        kernel.asked
    );
    assert_eq!(
        left(&journal),
        ["system.journal", "system@unset.journal"],
        "{said:?}"
    );
}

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
    assert_eq!(exit, ExitCode::from(HELD), "{said:?}");
    assert_eq!(left(&journal).len(), 4);
    assert_eq!(
        told(&said),
        [
            (Priority::Notice, RUNNING_BOOT_UNDATED.name),
            (Priority::Warning, JOURNAL_FILES_HELD.name)
        ],
        "{said:?}"
    );
    assert!(
        said.entries[0]
            .text
            .contains("c298ab766dfb4538aaa5daf966032d95"),
        "{said:?}"
    );
    let bytes = SET.len() + UNSEALED.len() + STEPPED.len();
    let held = &said.entries[1].text;
    assert_eq!(
        numbers_after(&format!("|{held}"), Path::new("|")).map(|numbers| numbers[..3].to_vec()),
        Some(vec![3, i128::try_from(bytes).expect("a length"), 1]),
        "{said:?}"
    );
    assert_eq!(
        numbers_after(held, &journal.join("system@set.journal"))
            .map(|numbers| numbers[..2].to_vec()),
        Some(vec![i128::from(SET_NEWEST / SECOND), 1970]),
        "{said:?}"
    );
    // Where its stamps say nothing has passed: said, and nothing fails.
    let (exit, said) = run(&retained, Ok(UNSET_CLOCK), SET_NEWEST);
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert_eq!(
        told(&said).last(),
        Some(&(Priority::Notice, JOURNAL_RETENTION_DEFERRED.name)),
        "{said:?}"
    );
    // A kernel that will not say: nothing judged, a failure.
    let (exit, said) = run(&retained, Err(Errno::PERM), SET_NEWEST);
    assert_eq!(exit, ExitCode::FAILURE);
    assert_eq!(said.of(&CLOCK_STATE_UNREADABLE).len(), 1, "{said:?}");
    assert_eq!(
        said.of(&CLOCK_STATE_UNREADABLE)[0].priority,
        Priority::Error
    );
    assert_eq!(left(&journal).len(), 4);
}

#[test]
fn a_machine_nothing_can_set_the_clock_of_is_judged_by_the_clock_as_it_runs() {
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.keeper = Keeper::Nothing;
    let mut kernel = Kernel::at(Err(Errno::PERM), STEPPED_AT + 2 * DAY);
    let (exit, said) = run_with(&retained, &mut kernel);
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert!(
        !kernel.asked.contains(&"synchronisation"),
        "{:?}",
        kernel.asked
    );
    assert_eq!(left(&journal), ["system.journal"]);
    // Three removals, each as stamped; nothing said of a boot's clock.
    assert_eq!(said.said(), [JOURNAL_FILE_REMOVED.name; 3], "{said:?}");
    for name in [
        "system@set.journal",
        "system@stepped.journal",
        "system@unset.journal",
    ] {
        assert_eq!(
            removal(&said, &journal.join(name)).map(|numbers| numbers.len()),
            Some(3),
            "{name}: {said:?}"
        );
    }
}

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
    assert_eq!(exit, ExitCode::FAILURE, "{said:?}");
    assert_eq!(
        told(&said),
        [
            (Priority::Warning, JOURNAL_UNREAD.name),
            (Priority::Info, RUNNING_BOOT_CLOCK_SET.name),
            (Priority::Error, JOURNAL_FILE_NOT_REMOVED.name),
            (Priority::Error, JOURNAL_FILE_NOT_REMOVED.name),
            // What is held is said all the same.
            (Priority::Warning, JOURNAL_FILES_HELD.name)
        ],
        "{said:?}"
    );
    assert!(
        of_file(
            &said,
            &JOURNAL_UNREAD,
            &journal.join("system@damaged.journal")
        )
        .is_some(),
        "{said:?}"
    );
    the_step_said(&said);
    for name in ["system@set.journal", "system@stepped.journal"] {
        assert!(
            of_file(&said, &JOURNAL_FILE_NOT_REMOVED, &journal.join(name)).is_some(),
            "{name}: {said:?}"
        );
    }
    assert_eq!(left(&journal).len(), 5);
}

#[test]
fn a_machine_without_its_id_judges_nothing() {
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.machine = workspace.path().join("no-machine-id");
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::FAILURE);
    assert_eq!(
        told(&said),
        [(Priority::Error, MACHINE_ID_UNREADABLE.name)],
        "{said:?}"
    );
    assert_eq!(left(&journal).len(), 4);
}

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
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert_eq!(left(&volatile), ["system@early.journal"], "{said:?}");
    // Without the pool's directory, no record dates it, and no running
    // boot is named (review 3's second finding): the kernel says the clock
    // is set, and still it is held, never judged by its stamps.
    let mut alone = retained.clone();
    alone.directories.remove(0);
    let (exit, said) = run(&alone, Ok(SET_CLOCK), STEPPED_AT + 600 * SECOND);
    assert_eq!(exit, ExitCode::from(HELD), "{said:?}");
    assert_eq!(left(&volatile), ["system@early.journal"], "{said:?}");
    assert_eq!(
        told(&said).first(),
        Some(&(Priority::Warning, RUNNING_BOOT_UNDATED.name)),
        "{said:?}"
    );
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert!(left(&volatile).is_empty(), "{said:?}");
    let written =
        u64::try_from(i128::from(EARLY_NEWEST) + i128::from(STEP / 1000)).expect("a moment");
    assert_eq!(
        removal(&said, &volatile.join("system@early.journal")),
        Some(vec![
            i128::from(written / SECOND),
            1970,
            i128::from(EARLY_NEWEST / SECOND),
            1970,
            i128::from(STEP / 1_000_000_000),
            1
        ]),
        "{said:?}"
    );
}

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
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert_eq!(left(&journal), ["system.journal"]);
    assert_eq!(said.said(), [JOURNAL_FILE_REMOVED.name; 3], "{said:?}");
}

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
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert_eq!(
        left(&journal),
        ["system.journal", "system@empty.journal"],
        "{said:?}"
    );
    assert!(
        said.entries
            .iter()
            .all(|entry| !entry.text.contains("system@empty.journal")),
        "{said:?}"
    );
    assert_eq!(said.said(), [JOURNAL_FILE_REMOVED.name; 3], "{said:?}");
}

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
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert_eq!(
        told(&said),
        [(Priority::Warning, JOURNAL_UNREAD.name)],
        "{said:?}"
    );
    assert!(
        of_file(
            &said,
            &JOURNAL_UNREAD,
            &workspace.path().join("hidden").join(MACHINE)
        )
        .is_some(),
        "{said:?}"
    );
}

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
        assert_eq!(exit, ExitCode::from(HELD), "{keeper:?}: {said:?}");
        assert_eq!(
            left(&journal),
            ["system.journal", OPENED_NAME, UNSEALED_NAME],
            "{keeper:?}: {said:?}"
        );
        // Each unread said, and each held with the moment its name says.
        assert!(
            of_file(&said, &JOURNAL_UNREAD, &journal.join(OPENED_NAME)).is_some(),
            "{keeper:?}: {said:?}"
        );
        for (name, at) in [(OPENED_NAME, OPENED_AT), (UNSEALED_NAME, UNSEALED_AT)] {
            assert_eq!(
                of_file(&said, &JOURNAL_FILES_HELD, &journal.join(name))
                    .map(|numbers| numbers[..2].to_vec()),
                Some(vec![i128::from(at / SECOND), 1970]),
                "{keeper:?}: {said:?}"
            );
        }
        assert!(
            said.of(&JOURNAL_FILE_REMOVED).is_empty(),
            "{keeper:?}: {said:?}"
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
    for (by, said_by) in [(10_i64, 9_999), (-10, -10_001)] {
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
        assert_eq!(exit, ExitCode::from(HELD), "{by}: {said:?}");
        assert_eq!(left(&journal).len(), 4, "{by}: {said:?}");
        assert!(said.of(&JOURNAL_FILE_REMOVED).is_empty(), "{by}: {said:?}");
        let deferred = said.of(&JOURNAL_RETENTION_DEFERRED);
        assert_eq!(deferred.len(), 1, "{by}: {said:?}");
        assert_eq!(deferred[0].priority, Priority::Notice);
        assert_eq!(
            numbers_after(&format!("|{}", deferred[0].text), Path::new("|")),
            Some(vec![said_by]),
            "{by}: {said:?}"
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
    assert_eq!(exit, ExitCode::from(HELD), "{said:?}");
    assert_eq!(
        left(&journal),
        ["system.journal", "system@unset.journal"],
        "{said:?}"
    );
}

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
    assert_eq!(exit, ExitCode::from(HELD), "{said:?}");
    assert_eq!(
        kernel.asked[..2],
        ["synchronisation", "reading"],
        "{said:?}"
    );
    // A kernel that will not say the time, at the judgement or before a
    // removal: nothing more judged or removed, a failure.
    for readable in [0, 1] {
        let workspace = workspace();
        let (retained, journal) = machine(workspace.path());
        let mut said = Recording::default();
        let exit = program::retain_journal(
            &retained,
            &mut Silent {
                readable,
                now: STEPPED_AT + 2 * DAY,
            },
            &mut said,
        );
        assert_eq!(exit, ExitCode::FAILURE, "{said:?}");
        assert_eq!(
            told(&said).last(),
            Some(&(Priority::Error, CLOCK_STATE_UNREADABLE.name)),
            "{readable}: {said:?}"
        );
        assert_eq!(left(&journal).len(), 4, "{said:?}");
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

#[test]
fn a_running_boot_found_right_is_said_synchronised_and_never_stepped() {
    let workspace = workspace();
    let (retained, journal) = machine(workspace.path());
    put(&journal, "system.journal", SET);
    let (_, said) = run(&retained, Ok(SET_CLOCK), SET_AT);
    // Found right: no step, and the moment it was said synchronised.
    let setting = &said.of(&RUNNING_BOOT_CLOCK_SET)[0].text;
    let (_, after) = setting
        .split_once("e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0")
        .expect("the boot named");
    assert_eq!(
        numbers_after(after, Path::new("")),
        Some(vec![i128::from((SET_AT + 19_500_000) / SECOND), 1970]),
        "{said:?}"
    );
    assert_eq!(told(&said)[0].1, RUNNING_BOOT_CLOCK_SET.name);
}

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
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert_eq!(left(&journal), ["system.journal", "system@mixed.journal"]);
    let (exit, said) = run(&retained, Ok(SET_CLOCK), MIXED_NEWEST + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said:?}");
    assert_eq!(left(&journal), ["system.journal"], "{said:?}");
    assert_eq!(
        removal(&said, &journal.join("system@mixed.journal")),
        Some(vec![i128::from(MIXED_NEWEST / SECOND), 1970, 1]),
        "{said:?}"
    );
}
