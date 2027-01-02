// SPDX-License-Identifier: Apache-2.0

//! The disk itself, as a job reaches it: by the descriptors an app hands
//! over ([`Anchored`]), on the kernel the tests run on. Each call of it,
//! held to what the kernel says it did, and to what it must not reach: a
//! path outside what was handed, the handed folder itself, a link or `..`
//! on the way. Then a copy of a real tree run as its helper runs it
//! ([`running::perform`]) to its end -- held to what the kernel says of
//! the copy (its bytes, its permissions, its times to the nanosecond and
//! its links) -- and to each of the ways it ends otherwise: refused before
//! a byte, failed, cancelled and stopped by the session's end, then gone
//! on with.

mod common;

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_operations::copying::{Control, End, Settings};
use atomos_operations::executor;
use atomos_operations::journal::{self, Boot, Cause, Checkpoint, Outcome, Owner, Record};
use atomos_operations::journal_store::Journals;
use atomos_operations::recovery::{self, State};
use atomos_operations::running::{self, Handed, Helpers, Operation, Ran, Request, Runner};
use atomos_operations::storage::{Anchored, Copied, Kind, Rename, Storage};
use atomos_operations::work::{Conflict, Kind as WorkKind, Work};
use atomos_syscall::fs::OFlags;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use tempfile::TempDir;

use common::places::directory;

const BOOT: Boot = Boot([3; 16]);

#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).expect("written");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("its mode");
}

/// `path` opened as an app hands a folder over: for reading, and -- to
/// hold the job to what it checks -- not refused where it is no folder.
fn handed(path: &Path) -> OwnedFd {
    OwnedFd::from(File::open(path).expect("opened"))
}

/// The files beneath `root`, handed as one folder.
fn at(root: &Path) -> Anchored {
    Anchored::new(vec![(root.to_owned(), handed(root))])
}

/// A source tree beneath `at`: a folder with a file of several of
/// `copy_file_range`'s calls, an empty one, a folder in it and a link,
/// and a file beside it; their times set to the nanosecond.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn source_tree(at: &Path) -> Vec<PathBuf> {
    let album = at.join("album");
    fs::create_dir_all(album.join("inner")).expect("folders");
    write(&album.join("large"), &vec![7; 3 << 20], 0o640);
    write(&album.join("empty"), b"", 0o600);
    write(&album.join("inner/deep"), b"deep", 0o755);
    std::os::unix::fs::symlink("../elsewhere", album.join("link")).expect("a link");
    fs::set_permissions(album.join("inner"), fs::Permissions::from_mode(0o750)).expect("its mode");
    let cover = at.join("cover.png");
    write(&cover, b"cover", 0o644);
    let then = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789);
    for path in [album.join("large"), album.join("inner"), cover.clone()] {
        File::open(&path)
            .expect("opened")
            .set_times(fs::FileTimes::new().set_modified(then).set_accessed(then))
            .expect("its times");
    }
    vec![album, cover]
}

/// What the kernel says of everything beneath `root`: each path's kind,
/// permissions, bytes or link, and modification time.
fn found_beneath(root: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut waiting = vec![root.to_owned()];
    while let Some(path) = waiting.pop() {
        let meta = fs::symlink_metadata(&path).expect("there");
        let what = if meta.is_dir() {
            waiting.extend(
                fs::read_dir(&path)
                    .expect("listed")
                    .map(|item| item.expect("an item").path()),
            );
            format!("folder {:o} {}", meta.mode() & 0o777, meta.mtime_nsec())
        } else if meta.is_symlink() {
            format!("link {}", fs::read_link(&path).expect("read").display())
        } else {
            format!(
                "file {:o} {} {:?}",
                meta.mode() & 0o777,
                meta.mtime_nsec(),
                fs::read(&path).expect("read")
            )
        };
        found.push((path.strip_prefix(root).expect("beneath").to_owned(), what));
    }
    found.sort();
    found
}

/// A program standing in for the helper, in `place`: it writes what the
/// service granted its run beneath the destination -- its last argument
/// -- to `told`, and ends.
fn telling(place: &Path, told: &Path) -> Helpers {
    let path = place.join("telling");
    let text = format!(
        "#!/bin/sh\nprintf %s \"$4\" > '{}'\nexit 3\n",
        told.display()
    );
    write(&path, text.as_bytes(), 0o755);
    Helpers { program: path }
}

/// A work begun as the service begins it, its journal in `journals`.
fn journal_begun(journals: &Path, work: &Work) -> Journal {
    let journals = Journals::new(journals.to_owned());
    let record = Record::Begun {
        boot: BOOT,
        token: 1,
        owner: Owner::Person,
        work: work.clone(),
    };
    journals
        .begin("0000000000000001", &record.framed().expect("a record"))
        .expect("begun");
    Journal {
        path: journals.path("0000000000000001"),
        work: work.clone(),
        journals,
    }
}

/// A work's journal, and the work.
struct Journal {
    path: PathBuf,
    work: Work,
    journals: Journals,
}

impl Journal {
    /// What it says.
    fn state(&self) -> State {
        let read = journal::read(&fs::read(&self.path).expect("read")).expect("a journal");
        recovery::state(&read.records).expect("a state")
    }

    /// Its records.
    fn records(&self) -> Vec<Record> {
        journal::read(&fs::read(&self.path).expect("read"))
            .expect("read")
            .records
    }

    /// The work run as its helper runs it, its folders handed as the app
    /// opens them: how it ended.
    fn run(&self, control: &Control, resumed: Option<bool>) -> End {
        match self.ran(control, resumed, None) {
            Ran::Ended(end) => end,
            Ran::Broken(why) => panic!("broken: {why}"),
        }
    }

    /// The work run by `runner`, or as its helper runs it where none, its
    /// folders handed as the app opens them: how it ran.
    fn ran(&self, control: &Control, resumed: Option<bool>, runner: Option<&dyn Runner>) -> Ran {
        self.ran_as(Operation::Copy, control, resumed, runner)
    }

    /// The same, of `operation`, the app having proven all a copy does.
    fn ran_as(
        &self,
        operation: Operation,
        control: &Control,
        resumed: Option<bool>,
        runner: Option<&dyn Runner>,
    ) -> Ran {
        let WorkKind::Copy(copy) = &self.work.kind;
        let journal = self.journals.opened("0000000000000001").expect("opened");
        let destination = handed(&copy.destination);
        let folders: Vec<OwnedFd> = copy.folders().into_iter().map(handed).collect();
        let folders: Vec<BorrowedFd<'_>> = folders.iter().map(OwnedFd::as_fd).collect();
        let handed = Handed {
            journal: journal.as_fd(),
            destination: destination.as_fd(),
            folders: &folders,
            proven: running::DESTINATION,
        };
        let request = Request {
            operation,
            resumed,
            settings: Settings {
                streams: executor::streams(0),
                barrier: Some(Duration::from_millis(1)),
            },
            boot: BOOT,
        };
        match runner {
            Some(runner) => runner.run(&handed, &request, control),
            None => running::perform(&handed, &request, control),
        }
    }
}

/// Verifies: REQ-OPS-8, REQ-OPS-11. Technique: scenario. Oracle:
/// observation (the kernel's word on the copy).
#[test]
fn a_tree_is_copied_whole_with_its_permissions_times_and_links_and_nothing_staged_is_left() {
    let place = directory();
    let sources = source_tree(&place.path().join("src"));
    let destination = place.path().join("Pictures");
    fs::create_dir(&destination).expect("made");
    let work = common::works::copy(&sources, destination.clone(), Conflict::Refuse);
    let journal = journal_begun(&place.path().join("journals"), &work);
    let control = Control::default();
    assert_eq!(journal.run(&control, None), End::Ended(Outcome::Finished));
    for source in &sources {
        let copy = destination.join(source.file_name().expect("a name"));
        assert_eq!(
            found_beneath(&copy),
            found_beneath(source),
            "{}",
            copy.display()
        );
    }
    let names: Vec<_> = fs::read_dir(&destination)
        .expect("listed")
        .map(|item| item.expect("an item").file_name())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    let progress = control.progress();
    assert_eq!(
        (progress.done, progress.total),
        (3 * (1 << 20) + 9, 3 * (1 << 20) + 9)
    );
    assert!(progress.finishing);
    let records = journal.records();
    assert!(records.contains(&Record::Published), "{records:?}");
    assert_eq!(records.last(), Some(&Record::Ended(Outcome::Finished)));
}

/// Verifies: REQ-OPS-9. Technique: decision-table. Oracle: specification.
#[test]
fn a_taken_name_is_replaced_whole_where_asked_and_refused_before_a_byte_otherwise() {
    let place = directory();
    let sources = source_tree(&place.path().join("src"));
    let destination = place.path().join("Pictures");
    fs::create_dir_all(destination.join("album")).expect("made");
    write(&destination.join("album/old"), b"old", 0o600);
    let refused = common::works::copy(&sources, destination.clone(), Conflict::Refuse);
    let journal = journal_begun(&place.path().join("journals"), &refused);
    let End::Ended(Outcome::Failed(why)) = journal.run(&Control::default(), None) else {
        panic!("not refused");
    };
    assert!(why.ends_with("album exists already"), "{why}");
    assert!(destination.join("album/old").exists());
    assert!(!destination.join("cover.png").exists());
    let replaced = common::works::copy(&sources, destination.clone(), Conflict::Replace);
    let journal = journal_begun(&place.path().join("again"), &replaced);
    assert_eq!(
        journal.run(&Control::default(), None),
        End::Ended(Outcome::Finished)
    );
    assert_eq!(
        found_beneath(&destination.join("album")),
        found_beneath(&sources[0])
    );
    assert_eq!(fs::read_dir(&destination).expect("listed").count(), 2);
}

/// Verifies: REQ-OPS-8. Technique: partition (each refusal before a
/// byte). Oracle: specification.
#[test]
fn what_a_copy_cannot_take_fails_it_before_a_byte_is_written() {
    let place = directory();
    let root = place.path();
    fs::create_dir(root.join("folder")).expect("made");
    write(&root.join("file"), b"f", 0o600);
    for (sources, destination, said) in [
        (vec![root.join("folder")], root.join("file"), "is no folder"),
        (vec![root.join("missing")], root.to_owned(), "reading"),
        (
            vec![PathBuf::from("/dev/null")],
            root.to_owned(),
            "which is not copied",
        ),
        (
            vec![root.to_owned()],
            root.join("folder"),
            "which is copied into it",
        ),
    ] {
        let work = common::works::copy(&sources, destination.clone(), Conflict::Replace);
        let journals = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        let journal = journal_begun(journals.path(), &work);
        let End::Ended(Outcome::Failed(why)) = journal.run(&Control::default(), None) else {
            panic!("{said}: not refused");
        };
        assert!(why.contains(said), "{said}: {why}");
        if destination.is_dir() {
            assert!(
                !fs::read_dir(&destination).expect("listed").any(|item| item
                    .expect("an item")
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".atomos-partial-")),
                "{said}"
            );
        }
    }
}

/// Verifies: REQ-OPS-10, REQ-OPS-12. Technique: state-transition. Oracle:
/// specification.
#[test]
fn a_cancel_removes_what_was_written_and_a_stop_keeps_it_for_the_resumption() {
    let place = directory();
    let sources = source_tree(&place.path().join("src"));
    let destination = place.path().join("Pictures");
    fs::create_dir(&destination).expect("made");
    let work = common::works::copy(&sources, destination.clone(), Conflict::Refuse);
    // Cancelled: nothing of it stays.
    let journal = journal_begun(&place.path().join("one"), &work);
    let control = Control::default();
    control.cancel();
    assert_eq!(journal.run(&control, None), End::Ended(Outcome::Cancelled));
    assert_eq!(fs::read_dir(&destination).expect("listed").count(), 0);
    // Stopped: its staging kept, and gone on with to its end.
    let journal = journal_begun(&place.path().join("two"), &work);
    let control = Control::default();
    control.stop();
    assert_eq!(journal.run(&control, None), End::Interrupted);
    assert_eq!(
        recovery::disposition(&journal.state(), BOOT),
        recovery::Disposition::Ask(recovery::Interruption::SessionEnd)
    );
    assert_eq!(
        journal.run(&Control::default(), Some(false)),
        End::Ended(Outcome::Finished)
    );
    assert_eq!(
        found_beneath(&destination.join("album")),
        found_beneath(&sources[0])
    );
    // A source changed since: the work fails rather than mix two.
    let journal = journal_begun(&place.path().join("three"), &work);
    let control = Control::default();
    control.stop();
    fs::remove_dir_all(&destination).expect("emptied");
    fs::create_dir(&destination).expect("made");
    assert_eq!(journal.run(&control, None), End::Interrupted);
    write(&sources[1], b"changed cover", 0o644);
    let End::Ended(Outcome::Failed(why)) = journal.run(&Control::default(), Some(false)) else {
        panic!("not refused");
    };
    assert!(why.ends_with("changed since the copy began"), "{why}");
    assert_eq!(fs::read_dir(&destination).expect("listed").count(), 0);
    // An ended work run again only removes what its staging left.
    assert_eq!(
        journal.run(&Control::default(), None),
        End::Ended(Outcome::Failed(why))
    );
    // Its destination another folder since: the work fails rather than
    // write elsewhere.
    write(&sources[1], b"cover", 0o644);
    let journal = journal_begun(&place.path().join("four"), &work);
    let control = Control::default();
    control.stop();
    assert_eq!(journal.run(&control, None), End::Interrupted);
    // Moved away, the folder itself is kept, so that the new one is
    // another inode.
    let moved_away = place.path().join("moved");
    moved(
        Name::path(&destination),
        Name::path(&moved_away),
        Existing::Refused,
    )
    .expect("moved");
    fs::create_dir(&destination).expect("made again");
    // Recorded as failed, and nothing removed in the folder handed: what
    // it staged is in the other.
    let End::Left(why) = journal.run(&Control::default(), Some(false)) else {
        panic!("not refused");
    };
    assert!(
        why.ends_with("is another folder than the copy began in"),
        "{why}"
    );
    assert_eq!(
        journal.records().last(),
        Some(&Record::Ended(Outcome::Failed(why)))
    );
}

/// `path`'s inode.
fn inode(path: &Path) -> u64 {
    fs::symlink_metadata(path).expect("there").ino()
}

/// `path`'s modification time set to `seconds` after the epoch.
fn dated(path: &Path, seconds: u64) {
    File::open(path)
        .expect("opened")
        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
        .expect("its time");
}

/// What a run of `journal`'s work, stopped before it wrote, recorded --
/// its identities -- then `records` after them, as an earlier run would
/// have left them.
fn left_off(journal: &Journal, records: &[Record]) {
    let control = Control::default();
    control.stop();
    assert_eq!(journal.run(&control, None), End::Interrupted);
    let framed: Vec<u8> = records
        .iter()
        .flat_map(|record| record.framed().expect("a record"))
        .collect();
    journal
        .journals
        .append("0000000000000001", &framed)
        .expect("appended");
}

/// Verifies: REQ-OPS-8, REQ-OPS-12, REQ-OPS-5. Technique: state-transition,
/// with the partitions of the item a checkpoint passes or is in (whole,
/// changed, gone, the file it was in the middle of written after the
/// source last changed or before). Oracle: what the kernel says of the
/// copy, and the inodes of what was passed over -- run by the confined
/// helper too, which is granted cutting the file it goes on with.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_resumption_passes_over_what_is_whole_and_writes_again_what_is_not() {
    let helpers = Helpers {
        program: PathBuf::from(env!("CARGO_BIN_EXE_atomos-operations")),
    };
    // Each case run as the helper runs it, in the test's process, and the
    // file gone on with run once more by the confined helper itself.
    for (goes_on, confined) in [(true, false), (false, false), (true, true)] {
        let place = directory();
        let sources = source_tree(&place.path().join("src"));
        let destination = place.path().join("Pictures");
        fs::create_dir(&destination).expect("made");
        let work = common::works::copy(&sources, destination.clone(), Conflict::Refuse);
        let journal = journal_begun(&place.path().join("journals"), &work);
        // What an earlier run wrote, its folders kept read-only already:
        // `empty` whole, `inner/deep` of the source's size but another
        // time, half of `large`, no `link` and no cover.
        let staging = destination.join(".atomos-partial-0000000000000001-0");
        fs::create_dir_all(staging.join("inner")).expect("folders");
        write(&staging.join("empty"), b"", 0o600);
        File::open(staging.join("empty"))
            .expect("opened")
            .set_modified(
                fs::symlink_metadata(sources[0].join("empty"))
                    .expect("there")
                    .modified()
                    .expect("its time"),
            )
            .expect("its time");
        write(&staging.join("inner/deep"), b"DEEP", 0o600);
        dated(&staging.join("inner/deep"), 1_500_000_000);
        write(&staging.join("large"), &vec![7; 1 << 20], 0o600);
        // Written after the source last changed, or before.
        dated(
            &staging.join("large"),
            if goes_on {
                1_800_000_000
            } else {
                1_600_000_000
            },
        );
        for folder in [staging.join("inner"), staging.clone()] {
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).expect("its mode");
        }
        let (empty, large) = (inode(&staging.join("empty")), inode(&staging.join("large")));
        left_off(
            &journal,
            &[
                Record::Checkpoint(Checkpoint {
                    items: 4,
                    offset: 1 << 20,
                    bytes: 4 + (1 << 20),
                }),
                Record::Interrupted(Cause::SessionEnd),
            ],
        );
        // The service grants the run cutting the file it goes on with.
        let told = place.path().join("granted");
        let stand_in = telling(place.path(), &told);
        assert!(matches!(
            journal.ran(&Control::default(), Some(false), Some(&stand_in)),
            Ran::Broken(_)
        ));
        assert_eq!(
            fs::read_to_string(&told).expect("told"),
            running::DESTINATION.bits().to_string()
        );
        assert_eq!(
            journal.ran(
                &Control::default(),
                Some(false),
                confined.then_some(&helpers as &dyn Runner)
            ),
            Ran::Ended(End::Ended(Outcome::Finished))
        );
        assert_eq!(
            found_beneath(&destination.join("album")),
            found_beneath(&sources[0])
        );
        assert_eq!(
            found_beneath(&destination.join("cover.png")),
            found_beneath(&sources[1])
        );
        assert_eq!(inode(&destination.join("album/empty")), empty);
        assert_eq!(inode(&destination.join("album/large")) == large, goes_on);
    }
}

/// Verifies: REQ-OPS-12, REQ-OPS-15. Technique: state-transition. Oracle:
/// specification -- what an ended work staged is removed, read-only or
/// not, in the folder it began in alone, and its journal says so.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn what_an_ended_work_staged_is_removed_in_its_own_folder_alone() {
    let place = directory();
    let sources = source_tree(&place.path().join("src"));
    let destination = place.path().join("Pictures");
    fs::create_dir(&destination).expect("made");
    let work = common::works::copy(&sources, destination.clone(), Conflict::Refuse);
    let journal = journal_begun(&place.path().join("journals"), &work);
    let staging = destination.join(".atomos-partial-0000000000000001-0");
    let make = || {
        fs::create_dir_all(staging.join("inner")).expect("folders");
        write(&staging.join("inner/deep"), b"deep", 0o444);
        for folder in [staging.join("inner"), staging.clone()] {
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).expect("its mode");
        }
    };
    make();
    left_off(&journal, &[Record::Ended(Outcome::Cancelled)]);
    // Another folder where the work's was: nothing removed, and said.
    let elsewhere = place.path().join("elsewhere");
    moved(
        Name::path(&destination),
        Name::path(&elsewhere),
        Existing::Refused,
    )
    .expect("moved");
    fs::create_dir(&destination).expect("made");
    let End::Left(why) = journal.run(&Control::default(), None) else {
        panic!("not left");
    };
    assert!(
        why.ends_with("is another folder than the copy began in"),
        "{why}"
    );
    // Its own folder again: what it staged, read-only, is removed.
    fs::remove_dir(&destination).expect("removed");
    moved(
        Name::path(&elsewhere),
        Name::path(&destination),
        Existing::Refused,
    )
    .expect("moved back");
    assert!(staging.exists());
    assert_eq!(
        journal.run(&Control::default(), None),
        End::Ended(Outcome::Cancelled)
    );
    assert_eq!(fs::read_dir(&destination).expect("listed").count(), 0);
}

/// Verifies: REQ-OPS-5, REQ-OPS-16. Technique: error guessing (a
/// journal of no work, a program that cannot start, a helper that ends
/// unasked, one that panics, one that says nothing) and a cancel handed
/// on to the helper. Oracle: specification -- broken, saying why, a
/// panic by the helper's end as any other end (coretech-r67); or
/// cancelled, nothing of it left.
#[test]
fn a_job_with_no_journal_or_no_helper_is_broken_and_a_helper_is_handed_the_cancel() {
    let place = directory();
    let sources = source_tree(&place.path().join("src"));
    let destination = place.path().join("Pictures");
    fs::create_dir(&destination).expect("made");
    let work = common::works::copy(&sources, destination.clone(), Conflict::Refuse);
    let journal = journal_begun(&place.path().join("journals"), &work);
    let helpers = Helpers {
        program: PathBuf::from(env!("CARGO_BIN_EXE_atomos-operations")),
    };
    // A run begun anew is granted no cutting.
    let told = place.path().join("granted");
    assert!(matches!(
        journal.ran(
            &Control::default(),
            None,
            Some(&telling(place.path(), &told))
        ),
        Ran::Broken(_)
    ));
    assert_eq!(
        fs::read_to_string(&told).expect("told"),
        running::DESTINATION
            .difference(atomos_syscall::landlock::AccessFs::TRUNCATE)
            .bits()
            .to_string()
    );
    // Asked to remove what an ended work staged while its work goes on, a
    // job refuses.
    let Ran::Broken(why) = journal.ran_as(Operation::Clean, &Control::default(), None, None) else {
        panic!("not broken");
    };
    assert_eq!(
        why,
        "it was asked to remove what an ended work staged, and its journal says the work goes on"
    );
    let control = Control::default();
    control.cancel();
    assert_eq!(
        journal.ran(&control, None, Some(&helpers)),
        Ran::Ended(End::Ended(Outcome::Cancelled))
    );
    assert_eq!(fs::read_dir(&destination).expect("listed").count(), 0);
    // After its end, a helper started to remove what it staged runs, and
    // ends so.
    assert_eq!(
        journal.ran_as(Operation::Clean, &Control::default(), None, Some(&helpers)),
        Ran::Ended(End::Ended(Outcome::Cancelled))
    );
    let missing = Helpers {
        program: place.path().join("missing"),
    };
    let Ran::Broken(why) = journal.ran(&Control::default(), None, Some(&missing)) else {
        panic!("not broken");
    };
    assert!(
        why.starts_with("the copy's helper could not be started: "),
        "{why}"
    );
    // A helper that reads its request and ends, and one that says
    // nothing until it ends unread: each broken, saying how. Its request
    // comes on its channel, descriptor 1, one message.
    let script = |name: &str, text: &str| {
        let path = place.path().join(name);
        write(&path, format!("#!/bin/sh\n{text}\n").as_bytes(), 0o755);
        Helpers { program: path }
    };
    let ends = script("ends", "/usr/bin/head -c 30 <&1 >/dev/null; exit 3");
    let Ran::Broken(why) = journal.ran(&Control::default(), None, Some(&ends)) else {
        panic!("not broken");
    };
    assert_eq!(
        why,
        "the copy's helper ended before it answered: it exited with 3"
    );
    // One that panics: nothing on its channel, its end said as any
    // other's -- the crash is the crash handler's to take.
    let panics = script("panics", "/usr/bin/head -c 30 <&1 >/dev/null; exit 101");
    let Ran::Broken(why) = journal.ran(&Control::default(), None, Some(&panics)) else {
        panic!("not broken");
    };
    assert_eq!(
        why,
        "the copy's helper ended before it answered: it exited with 101"
    );
    let silent = script("silent", "/usr/bin/sleep 0.3");
    let Ran::Broken(why) = journal.ran(&Control::default(), None, Some(&silent)) else {
        panic!("not broken");
    };
    assert_eq!(
        why,
        "the copy's helper ended before it answered: it exited with 0"
    );
    fs::write(&journal.path, b"").expect("emptied");
    assert_eq!(
        journal.ran(&Control::default(), None, None),
        Ran::Broken("its journal could not be read, or its files not held".to_owned())
    );
    // Nor is a helper started for it: the service reads what to grant
    // from the journal.
    fs::remove_file(&told).expect("removed");
    assert_eq!(
        journal.ran(
            &Control::default(),
            None,
            Some(&telling(place.path(), &told))
        ),
        Ran::Broken("its journal could not be read, or its files not held".to_owned())
    );
    assert!(!told.exists(), "no helper started");
}

/// Verifies: REQ-OPS-11. Technique: partition. Oracle: observation.
#[test]
fn the_disk_reads_makes_and_copies_what_the_kernel_says_it_did() {
    let place = directory();
    let root = place.path();
    let disk = at(root);
    write(&root.join("file"), b"0123456789", 0o640);
    let file = disk.entry(&root.join("file")).expect("there");
    assert_eq!(
        (file.kind, file.permissions, file.size),
        (Kind::File, 0o640, 10)
    );
    assert_eq!(
        disk.entry(&root.join("missing"))
            .map(drop)
            .map_err(|error| error.kind()),
        Err(ErrorKind::NotFound)
    );
    assert_eq!(disk.entry(root).expect("there").kind, Kind::Folder);
    let devices = Anchored::new(vec![(PathBuf::from("/dev"), handed(Path::new("/dev")))]);
    assert_eq!(
        devices.entry(Path::new("/dev/null")).expect("there").kind,
        Kind::Other
    );
    let identity = disk.identity(&root.join("file")).expect("there");
    assert_eq!((identity.inode, identity.size), (file.inode, 10));
    assert_eq!(identity, disk.identity(&root.join("file")).expect("there"));
    // A folder, made once, private to the person.
    disk.make_folder(&root.join("made")).expect("made");
    assert_eq!(
        disk.make_folder(&root.join("made"))
            .map_err(|error| error.kind()),
        Err(ErrorKind::AlreadyExists)
    );
    disk.make_folder(&root.join("made/inner")).expect("made");
    assert_eq!(
        fs::metadata(root.join("made/inner")).expect("there").mode() & 0o777,
        0o700
    );
    let mut names = disk.names(root).expect("listed");
    names.sort();
    assert_eq!(names, ["file", "made"]);
    assert_eq!(disk.names(&root.join("made")).expect("listed"), ["inner"]);
    disk.make_link(Path::new("file"), &root.join("link"))
        .expect("linked");
    assert_eq!(
        disk.link_target(&root.join("link")).expect("read"),
        Path::new("file")
    );
    disk.make_link(Path::new("../file"), &root.join("made/link"))
        .expect("linked");
    assert_eq!(
        disk.link_target(&root.join("made/link")).expect("read"),
        Path::new("../file")
    );
    assert_eq!(
        disk.entry(&root.join("link")).expect("there").kind,
        Kind::Link
    );
    // A copy in parts, stopped, gone on with from where it was, and one
    // the kernel cannot make between two file systems' files.
    let mut seen = Vec::new();
    assert_eq!(
        disk.copy_file(&root.join("file"), &root.join("copy"), 0, &mut |at| {
            seen.push(at);
            false
        })
        .expect("copied"),
        Copied::Stopped
    );
    assert_eq!(seen, [10]);
    write(&root.join("copy"), b"0123xxxxxxxxxx", 0o600);
    assert_eq!(
        disk.copy_file(&root.join("file"), &root.join("copy"), 4, &mut |_| true)
            .expect("copied"),
        Copied::Whole
    );
    assert_eq!(fs::read(root.join("copy")).expect("read"), b"0123456789");
    let own = Path::new("/proc/self/cmdline");
    let process = Anchored::new(vec![
        (PathBuf::from("/proc/self"), handed(Path::new("/proc/self"))),
        (root.to_owned(), handed(root)),
    ]);
    process
        .copy_file(own, &root.join("arguments"), 0, &mut |_| true)
        .expect("copied");
    assert_eq!(
        fs::read(root.join("arguments")).expect("read"),
        fs::read(own).expect("read")
    );
    assert_eq!(
        disk.copy_file(root, &root.join("x"), 0, &mut |_| true)
            .map_err(|error| error.kind()),
        Err(ErrorKind::InvalidInput)
    );
}

/// Verifies: REQ-OPS-11. Technique: partition. Oracle: observation.
#[test]
fn the_disk_keeps_renames_removes_and_syncs_what_the_kernel_says_it_did() {
    let place = directory();
    let root = place.path();
    let disk = at(root);
    write(&root.join("file"), b"0123456789", 0o640);
    write(&root.join("copy"), b"0123456789", 0o600);
    fs::create_dir_all(root.join("a/b")).expect("made");
    write(&root.join("a/b/deep"), b"deep", 0o600);
    disk.make_link(Path::new("file"), &root.join("link"))
        .expect("linked");
    let file = disk.entry(&root.join("file")).expect("there");
    // Kept: permissions and times to the nanosecond; a link's times alone;
    // a folder's both.
    let mut kept = file;
    kept.permissions = 0o604;
    kept.modified = (1_600_000_000, 5);
    disk.keep(&root.join("copy"), &kept).expect("kept");
    let meta = fs::metadata(root.join("copy")).expect("there");
    assert_eq!(
        (meta.mode() & 0o777, meta.mtime(), meta.mtime_nsec()),
        (0o604, 1_600_000_000, 5)
    );
    let mut link = disk.entry(&root.join("link")).expect("there");
    link.modified = (1_500_000_000, 0);
    disk.keep(&root.join("link"), &link).expect("kept");
    assert_eq!(
        fs::symlink_metadata(root.join("link"))
            .expect("there")
            .mtime(),
        1_500_000_000
    );
    assert_eq!(
        fs::metadata(root.join("file")).expect("there").mode() & 0o777,
        0o640
    );
    let mut folder = disk.entry(&root.join("a/b")).expect("there");
    folder.permissions = 0o750;
    disk.keep(&root.join("a/b"), &folder).expect("kept");
    assert_eq!(
        fs::metadata(root.join("a/b")).expect("there").mode() & 0o777,
        0o750
    );
    // A file is refused a free rename: it takes its name by an empty file
    // made there, which a taken name refuses with what holds it kept, and
    // a rename over that one.
    assert_eq!(
        disk.rename(&root.join("copy"), &root.join("moved"), Rename::Free)
            .map_err(|error| error.kind()),
        Err(ErrorKind::InvalidInput)
    );
    let held = fs::read(root.join("file")).expect("read");
    assert_eq!(
        disk.make_file(&root.join("file"))
            .map_err(|error| error.kind()),
        Err(ErrorKind::AlreadyExists)
    );
    assert_eq!(fs::read(root.join("file")).expect("read"), held);
    let made = disk.make_file(&root.join("moved")).expect("made");
    let meta = fs::metadata(root.join("moved")).expect("there");
    assert_eq!(
        (made.kind, made.size, made.device, made.inode),
        (Kind::File, 0, meta.dev(), meta.ino())
    );
    assert_eq!(meta.mode() & 0o777, 0o600);
    disk.rename(&root.join("copy"), &root.join("moved"), Rename::Over)
        .expect("renamed over the empty one");
    assert!(!root.join("copy").exists());
    // A folder takes a free name, and is refused a taken one, what holds
    // it kept.
    fs::create_dir(root.join("folder")).expect("made");
    disk.rename(&root.join("folder"), &root.join("named"), Rename::Free)
        .expect("renamed");
    fs::create_dir(root.join("taken")).expect("made");
    fs::write(root.join("taken/kept"), b"kept").expect("written");
    assert_eq!(
        disk.rename(&root.join("named"), &root.join("taken"), Rename::Free)
            .map_err(|error| error.kind()),
        Err(ErrorKind::AlreadyExists)
    );
    assert_eq!(fs::read(root.join("taken/kept")).expect("read"), b"kept");
    assert!(root.join("named").is_dir());
    disk.rename(&root.join("moved"), &root.join("file"), Rename::Exchange)
        .expect("swapped");
    assert_eq!(fs::read(root.join("moved")).expect("read"), b"0123456789");
    assert_eq!(
        fs::metadata(root.join("file")).expect("there").mode() & 0o777,
        0o604
    );
    // Removed: a tree, a file, and nothing.
    disk.remove(&root.join("a")).expect("removed");
    disk.remove(&root.join("moved")).expect("removed");
    disk.remove(&root.join("nothing"))
        .expect("as good as removed");
    assert!(!root.join("a").exists() && !root.join("moved").exists());
    // Synced, and a file appended to and synced.
    disk.sync(root).expect("synced");
    assert!(disk.syncs_whole(root).expect("asked"));
    disk.sync_file(&root.join("file")).expect("synced");
    disk.append(&root.join("file"), b"ab").expect("appended");
    assert_eq!(fs::read(root.join("file")).expect("read"), b"0123456789ab");
    // One stream to a disk that rotates or can be taken out, more to one
    // that cannot or is not known.
    let streams = executor::streams(fs::metadata(root).expect("there").dev()).get();
    assert!(streams == 1 || streams == 4, "{streams}");
    assert_eq!(executor::streams(0).get(), 4);
}

/// Verifies: REQ-OPS-13. Technique: boundary values of the depth a link is
/// planted at beneath a folder handed -- each folder of `a/b/c/file` in
/// turn taken away and a link to a copy outside put at its name -- and a
/// climb that stays within. Oracle: open(2): every name is opened with
/// `O_NOFOLLOW`, and `..` is refused before anything is opened
/// (`atomos_syscall::fs::open_beneath`), so nothing outside is read,
/// written or listed.
#[test]
fn a_link_planted_at_any_depth_beneath_a_folder_handed_leads_nowhere() {
    let place = directory();
    let root = place.path().join("handed");
    let copy = place.path().join("copy");
    let names = ["a", "b", "c"];
    let deep: PathBuf = names.iter().collect();
    for depth in 0..names.len() {
        fs::create_dir_all(root.join(&deep)).expect("made");
        fs::create_dir_all(copy.join(&deep)).expect("made");
        write(&root.join(&deep).join("file"), b"inside", 0o600);
        write(&copy.join(&deep).join("file"), b"outside", 0o600);
        let planted: PathBuf = names[..=depth].iter().collect();
        fs::remove_dir_all(root.join(&planted)).expect("taken away");
        std::os::unix::fs::symlink(copy.join(&planted), root.join(&planted)).expect("a link");
        let disk = at(&root);
        let file = root.join(&deep).join("file");
        assert!(disk.entry(&file).is_err(), "depth {depth}");
        assert!(disk.names(&root.join(&deep)).is_err(), "depth {depth}");
        assert!(
            disk.copy_file(&file, &root.join("taken"), 0, &mut |_| true)
                .is_err(),
            "depth {depth}"
        );
        assert!(disk.make_folder(&root.join(&deep).join("made")).is_err());
        assert!(!copy.join(&deep).join("made").exists(), "depth {depth}");
        assert_eq!(
            fs::read(copy.join(&deep).join("file")).expect("read"),
            b"outside"
        );
        fs::remove_dir_all(&root).expect("taken away");
        fs::remove_dir_all(&copy).expect("taken away");
    }
    // A climb refused even where it would end within.
    fs::create_dir_all(root.join("inner")).expect("made");
    write(&root.join("inner/file"), b"inside", 0o600);
    let disk = at(&root);
    let refused = disk
        .entry(&root.join("inner/../inner/file"))
        .expect_err("refused");
    assert_eq!(
        refused.raw_os_error(),
        Some(atomos_syscall_process::Errno::XDEV.raw_os_error())
    );
    assert_eq!(
        disk.entry(&root.join("inner/./file")).expect("there").size,
        6
    );
}

/// Verifies: REQ-OPS-13. Technique: partition (each way out of what was
/// handed). Oracle: specification (nothing beyond the descriptors is
/// reached).
#[test]
fn nothing_beyond_the_folders_handed_is_reached_by_a_path_a_link_or_dot_dot() {
    let place = directory();
    let root = place.path().join("handed");
    fs::create_dir_all(root.join("inner")).expect("made");
    let outside = place.path().join("outside");
    fs::create_dir(&outside).expect("made");
    write(&outside.join("secret"), b"secret", 0o600);
    std::os::unix::fs::symlink(&outside, root.join("escape")).expect("a link");
    let disk = at(&root);
    // A path of no folder handed.
    let refused = disk.entry(&outside.join("secret")).expect_err("refused");
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
    let said = atomos_error::said(&refused);
    assert!(said.ends_with("is nothing the job was handed"), "{said}");
    // The folder handed itself is neither replaced nor removed.
    let refused = disk.remove(&root).expect_err("refused");
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
    let said = atomos_error::said(&refused);
    assert!(
        said.ends_with("is what the job was handed itself"),
        "{said}"
    );
    // A link on the way, and `..` out of it, lead nowhere.
    assert!(disk.entry(&root.join("escape/secret")).is_err());
    assert!(disk.names(&root.join("escape")).is_err());
    assert!(
        disk.entry(&root.join("inner/../../outside/secret"))
            .is_err()
    );
    assert!(
        disk.copy_file(
            &root.join("escape/secret"),
            &root.join("taken"),
            0,
            &mut |_| true
        )
        .is_err()
    );
    assert!(!root.join("taken").exists());
    // A link removed is the link alone.
    disk.remove(&root.join("escape")).expect("removed");
    assert_eq!(fs::read(outside.join("secret")).expect("read"), b"secret");
    // A file handed, as a journal is, is appended to itself.
    let journal = root.join("journal");
    write(&journal, b"one", 0o600);
    // Opened as the service opens a journal for its helper.
    let opened = atomos_syscall::fs::open(
        &journal,
        OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW,
        atomos_syscall::fs::Mode::empty(),
    )
    .expect("opened");
    let file = Anchored::new(vec![(PathBuf::from("journal"), opened)]);
    file.append(Path::new("journal"), b"two").expect("appended");
    assert_eq!(fs::read(&journal).expect("read"), b"onetwo");
    assert_eq!(file.entry(Path::new("journal")).expect("there").size, 6);
}
