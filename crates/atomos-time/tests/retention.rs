// SPDX-License-Identifier: Apache-2.0

//! The journal kept for `journal.keep` days by the clock as the time
//! service set it (decision 0295), held to files in journald's own format:
//! the fixtures of `atomos_testkit::stepped` -- a boot set right, a boot a
//! year behind stepped forward, a boot nothing set and one set after it in
//! one file -- and journald's own of `atomos_testkit::journal_files`, of a
//! boot no record says was set. Requirement: the brief of 2026-12-22 -- a
//! clock set forward keeps the journal's record of it, and an entry older
//! than `journal.keep` still goes -- and the rulings of 2026-12-23: a file
//! dated by its newest entry, a boot never set by the record that follows
//! it, and what cannot be dated held and said, never removed. Oracle: the
//! moments the fixtures were written at, by construction
//! (`make-stepped.sh`), and decision 0207's step, which moves the wall
//! clock by its nanoseconds and the monotonic clock not at all.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_syscall_process::Errno;
use atomos_testkit::journal_files::{ACTIVE, UNSEALED};
use atomos_testkit::stepped::{
    EARLY, MIXED, MIXED_NEWEST, RAISED, SET, SET_AT, STEP, STEPPED, STEPPED_AT,
};
use atomos_time::program::{self, Directory, HELD, Keeper, Retained};
use atomos_time::retention::{self, Clocks, DAY, Dated, Newest};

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
    // file that cannot be read is judged by its name where it says a
    // moment.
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
    assert_eq!(kept[1].newest, Newest::Named(UNSEALED_AT));
    assert_eq!(kept[1].size, 17);
    assert_eq!(kept[3].size, u64::try_from(SET.len()).expect("a length"));
    assert_eq!(unread.len(), 2, "{unread:?}");
    assert!(
        unread[0].starts_with(&format!(
            "{} could not be read: ",
            directory.join(UNSEALED_NAME).display()
        )) && unread[0].ends_with("; it is dated by its name"),
        "{unread:?}"
    );
    assert!(
        unread[1].starts_with(&format!(
            "{} could not be read: ",
            directory.join("system@damaged.journal").display()
        )) && unread[1].ends_with("; it is kept"),
        "{unread:?}"
    );
    let dated = |index: usize| kept[index].dated(retention::Dating::Recorded(&clocks));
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

/// What the retention says of the running boot a year behind.
fn the_step_said() -> String {
    format!(
        "<6>atomos-time: the running boot {STEPPED_BOOT}'s clock was set by the time service: \
         stepped by {STEP} nanoseconds, recorded at {} s since 1970",
        STEPPED_AT / SECOND
    )
}

/// The run of `retained` at `now`, the kernel answering `clock`: its exit
/// and what it said.
fn run(retained: &Retained, clock: Result<(bool, i64), Errno>, now: u64) -> (ExitCode, String) {
    let mut said = Vec::new();
    let exit = program::retain_journal(retained, &mut || clock, now, &mut said);
    (exit, String::from_utf8(said).expect("text"))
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
             stamped), more than journal.keep's 1 days ago",
            journal.join("system@set.journal").display(),
            SET_NEWEST / SECOND
        )
    );
    assert_eq!(
        lines[2],
        format!(
            "<4>atomos-time: 1 archived files of the journal, {} bytes, are past journal.keep's 1 \
             days by their stamps and kept: their boots' clocks were never recorded set and no \
             record of the time service follows them yet, or a clock that was ahead stamped them. \
             journald removes the oldest of its \
             files itself once all of them take its share, a tenth of its filesystem and at \
             most 4 GiB, or 64 MiB in memory, so they never fill it. What to do: they are dated \
             once a later boot's clock is set; remove them by hand only knowing when they were \
             written. Kept: {} (stamped {} s since 1970)",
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
             stamped), more than journal.keep's 1 days ago\n",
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
            "<4>atomos-time: 1 active files of the journal, {} bytes, are past journal.keep's 1 \
             days by their stamps and kept: journald has not archived them",
            UNSEALED.len()
        )) && said.contains(
            "What to do: journalctl --rotate archives them, and the next run removes them. \
             Kept: "
        ),
        "{said}"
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
    let mut asked = 0;
    let mut clock = || {
        asked += 1;
        Ok(UNSET_CLOCK)
    };
    let mut said = Vec::new();
    let exit = program::retain_journal(&retained, &mut clock, STEPPED_AT + 2 * DAY, &mut said);
    let said = String::from_utf8(said).expect("text");
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(asked, 0);
    assert_eq!(
        left(&journal),
        ["system.journal", "system@unset.journal"],
        "{said}"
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
             journal.keep's 1 days by their stamps and kept: the clock is not set yet, so no \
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

#[test]
fn a_machine_nothing_can_set_the_clock_of_is_judged_by_the_clock_as_it_runs() {
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.keeper = Keeper::Nothing;
    let mut asked = 0;
    let mut clock = || {
        asked += 1;
        Err(Errno::PERM)
    };
    let mut said = Vec::new();
    let exit = program::retain_journal(&retained, &mut clock, STEPPED_AT + 2 * DAY, &mut said);
    let said = String::from_utf8(said).expect("text");
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(asked, 0);
    assert_eq!(left(&journal), ["system.journal"]);
    // Three removals, each as stamped; nothing said of a boot's clock.
    assert_eq!(said.lines().count(), 3, "{said}");
    assert_eq!(said.matches("(as stamped)").count(), 3, "{said}");
}

#[test]
fn a_machine_whose_clock_chrony_keeps_is_judged_by_the_stamps_once_the_kernel_says_it_is_set() {
    // Review 1's first finding: chrony records nothing, so no boot is ever
    // recorded set; by the stamps once the kernel says the clock is set,
    // and held while it does not.
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.keeper = Keeper::Chrony;
    put(&journal, "system.journal", ACTIVE);
    let (exit, said) = run(&retained, Ok(UNSET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::from(HELD), "{said}");
    assert_eq!(left(&journal).len(), 4);
    let (exit, said) = run(&retained, Ok(SET_CLOCK), STEPPED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(left(&journal), ["system.journal"], "{said}");
    assert_eq!(said.matches("(as stamped)").count(), 3, "{said}");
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
             journal.keep's 1 days ago\n",
            volatile.join("system@early.journal").display(),
            written / SECOND,
            EARLY_NEWEST / SECOND,
            STEP / 1_000_000_000
        )),
        "{said}"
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
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(left(&journal), ["system.journal"]);
    assert_eq!(said.lines().count(), 3, "{said}");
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
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(
        left(&journal),
        ["system.journal", "system@empty.journal"],
        "{said}"
    );
    assert!(!said.contains("system@empty.journal"), "{said}");
    assert_eq!(said.lines().count(), 3, "{said}");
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

#[test]
fn a_file_that_cannot_be_read_goes_by_the_moment_its_name_says() {
    // As journald's own vacuum dates it: a damaged archive is no file kept
    // for ever.
    let workspace = workspace();
    let (mut retained, journal) = machine(workspace.path());
    retained.keeper = Keeper::Nothing;
    for name in [
        "system@set.journal",
        "system@unset.journal",
        "system@stepped.journal",
    ] {
        std::fs::remove_file(journal.join(name)).expect("removed");
    }
    put(&journal, UNSEALED_NAME, b"no journal at all");
    let (exit, said) = run(&retained, Err(Errno::PERM), UNSEALED_AT + 2 * DAY);
    assert_eq!(exit, ExitCode::SUCCESS, "{said}");
    assert_eq!(left(&journal), ["system.journal"], "{said}");
    assert!(
        said.ends_with(&format!(
            "<6>atomos-time: removed {}: its newest entry was written {} s since 1970 (as its \
             name says: it could not be read), more than journal.keep's 1 days ago\n",
            journal.join(UNSEALED_NAME).display(),
            UNSEALED_AT / SECOND
        )),
        "{said}"
    );
}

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
             stamped), more than journal.keep's 1 days ago\n",
            journal.join("system@mixed.journal").display(),
            MIXED_NEWEST / SECOND
        )),
        "{said}"
    );
}
