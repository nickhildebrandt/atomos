// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The replacement's tests: a file's content replaced whole and a name
//! moved, at every step a crash may cut, on each file system's way, and the
//! seams its callers' tests reach it by.

use std::cell::{Cell, RefCell};
use std::error::Error as _;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use proptest::prelude::{any, prop, proptest};

use super::{
    Attributes, Batch, Existing, FUSE_SUPER_MAGIC, KERNEL, Kernel, MOVING_PREFIX,
    MSDOS_SUPER_MAGIC, Name, Observer, Owner, Permissions, Replacement, STAGING_PREFIX, Staged,
    Staging, Step, Uncommitted, Unflushed, Unowned, directory_of, directory_synced,
    directory_synced_with, exchanged, exchanged_with, file_system_of, injected, moved,
    moved_across, moved_across_with, moved_durably, moved_durably_with, moved_with, moving_name,
    one_name, replace, staged_in, unnamed_refused, without_unnamed_files,
};
use crate::Errno;
use crate::file::renameat2;

/// Both ways a replacement is staged: unnamed, and under a name of its
/// own.
const STAGINGS: [Kernel; 2] = [KERNEL, WITHOUT_UNNAMED_FILES];

/// A kernel, or a file system, without `O_TMPFILE`.
const WITHOUT_UNNAMED_FILES: Kernel = Kernel {
    unnamed: |_, _| Err(Errno::OPNOTSUPP),
    ..KERNEL
};

/// A file system without `O_TMPFILE` whose rename knows no
/// `RENAME_NOREPLACE`, as NFS, 9p and FUSE answer.
const WITHOUT_NOREPLACE: Kernel = Kernel {
    renamed: |from_at, from, to_at, to, flags| {
        if flags & libc::RENAME_NOREPLACE == 0 {
            renameat2(from_at, from, to_at, to, flags)
        } else {
            Err(Errno::INVAL)
        }
    },
    ..WITHOUT_UNNAMED_FILES
};

/// A file system whose rename knows no `RENAME_EXCHANGE`, as NFS, 9p
/// and FUSE answer; an exchange asks it of nothing else.
const WITHOUT_EXCHANGE: Kernel = Kernel {
    renamed: |_, _, _, _, flags| {
        assert_eq!(flags, libc::RENAME_EXCHANGE);
        Err(Errno::INVAL)
    },
    ..KERNEL
};

thread_local! {
    /// What the recording kernel and observer of this thread's test
    /// were told, in order.
    static TOLD: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// A kernel whose syncs are recorded in [`TOLD`], a file's or a
/// directory's.
const RECORDING: Kernel = Kernel {
    synced: |file| {
        let kind = if file.metadata()?.is_dir() {
            "the directory synced"
        } else {
            "the file synced"
        };
        TOLD.with(|told| told.borrow_mut().push(kind.to_owned()));
        file.sync_all()
    },
    ..KERNEL
};

/// An observer that records each step in [`TOLD`].
struct Steps;

impl Observer for Steps {
    fn before(&mut self, step: Step, _: &mut Replacement) -> Result<(), io::Error> {
        TOLD.with(|told| told.borrow_mut().push(format!("{step:?}")));
        Ok(())
    }
}

/// An observer that stops a commit before `at`, as a crash there
/// would: nothing the commit would undo is undone.
struct CrashBefore {
    /// The step it stops before.
    at: Step,
    /// The steps it was told of.
    told: Vec<Step>,
}

impl Observer for CrashBefore {
    fn before(&mut self, step: Step, replacement: &mut Replacement) -> Result<(), io::Error> {
        self.told.push(step);
        if step == self.at {
            // A crash runs no destructor: a name of its own stays.
            replacement.staging = Staging::Settled;
            return Err(io::Error::other("crashed"));
        }
        Ok(())
    }
}

/// A directory of the test's own.
fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-replacement-")
        .tempdir()
        .expect("a directory")
}

/// The names in `directory`, in order.
fn names(directory: &Path) -> Vec<OsString> {
    let mut names: Vec<OsString> = fs::read_dir(directory)
        .expect("listed")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    names.sort();
    names
}

/// No content: an empty file.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the writer's type, which a replacement's content is written by"
)]
fn nothing(_: &File) -> Result<(), io::Error> {
    Ok(())
}

/// The name of a replacement's own its staging holds, where it holds
/// one.
fn own_name(staging: &Staging) -> Option<&OsString> {
    match staging {
        Staging::Named(name) => Some(name),
        Staging::Unnamed | Staging::Settled => None,
    }
}

/// The replacement a taken name handed back, or the commit's error.
fn handed_back(committed: Result<(), Uncommitted>) -> Result<Box<Replacement>, io::Error> {
    match committed {
        Err(Uncommitted::Taken(replacement)) => Ok(replacement),
        Err(Uncommitted::Failed(error)) => Err(error),
        Ok(()) => Err(io::Error::other("committed")),
    }
}

/// The replacement of `path`, the kernel asked as `kernel` does.
fn staged(
    path: &Path,
    attributes: Attributes,
    existing: Existing,
    kernel: Kernel,
) -> Result<Replacement, io::Error> {
    Replacement::staged(path, attributes, existing, (kernel, STAGING_PREFIX))
}

/// `contents` put at `path`, the kernel asked as `kernel` does.
fn replaced(
    path: &Path,
    contents: &[u8],
    attributes: Attributes,
    existing: Existing,
    kernel: Kernel,
) -> Result<(), io::Error> {
    let replacement = staged(path, attributes, existing, kernel)?;
    replacement.file().write_all(contents)?;
    replacement.commit()
}

/// Verifies: REQ-FILE-1. Technique: fault injection -- the directory's
/// sync refused, after the name was given, both stagings; and every
/// other step's failure. Oracle: specification -- the target holds the
/// new content, and the commit answers an [`Unflushed`], which no other
/// failure is.
#[test]
fn a_directory_not_synced_after_the_name_is_said_as_the_content_in_place() {
    let unsynced = |kernel: Kernel| Kernel {
        synced: |file| {
            if file.metadata()?.is_dir() {
                Err(io::ErrorKind::StorageFull.into())
            } else {
                file.sync_all()
            }
        },
        ..kernel
    };
    for kernel in STAGINGS {
        let directory = scratch();
        let target = directory.path().join("kept");
        fs::write(&target, b"the old").expect("the old content");
        let said = replaced(
            &target,
            b"the new",
            Attributes::mode(0o600),
            Existing::Replaced,
            unsynced(kernel),
        )
        .expect_err("not synced");
        assert!(Unflushed::is(&said), "{said:?}");
        assert_eq!(said.kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::read(&target).expect("the target"), b"the new");
    }
    // A failure before the name is no such thing.
    let directory = scratch();
    let refused = replaced(
        &directory.path().join("kept"),
        b"the new",
        Attributes::mode(0o600),
        Existing::Replaced,
        Kernel {
            synced: |_| Err(io::ErrorKind::StorageFull.into()),
            ..KERNEL
        },
    )
    .expect_err("not synced");
    assert!(!Unflushed::is(&refused), "{refused:?}");
}

/// Verifies: REQ-FILE-1. Technique: fault injection -- on FAT, the
/// file's sync under its name refused.
/// Oracle: specification -- the target holds the new content, and the
/// commit answers an [`Unflushed`]: the name may not survive a power
/// cut ([`MSDOS_SUPER_MAGIC`]).
#[test]
fn a_file_on_fat_not_synced_under_its_name_is_said_as_the_content_in_place() {
    thread_local! {
        /// The files' syncs this thread's test asked for.
        static FILES_SYNCED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    let fat_unsynced = Kernel {
        unnamed: WITHOUT_UNNAMED_FILES.unnamed,
        file_system: |_| Ok(MSDOS_SUPER_MAGIC),
        // A file's alone: the directory is never reached.
        synced: |file| {
            // The first, before the name, made; the second refused.
            let synced = FILES_SYNCED.with(|count| count.replace(count.get() + 1));
            if synced == 0 {
                file.sync_all()
            } else {
                Err(io::ErrorKind::StorageFull.into())
            }
        },
        ..KERNEL
    };
    for existing in [Existing::Replaced, Existing::Refused] {
        FILES_SYNCED.with(|count| count.set(0));
        let directory = scratch();
        let target = directory.path().join("unlock");
        let said = replaced(
            &target,
            b"the new",
            Attributes::mode(0o600),
            existing,
            fat_unsynced,
        )
        .expect_err("not synced under its name");
        assert!(Unflushed::is(&said), "{existing:?}: {said:?}");
        assert_eq!(said.kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::read(&target).expect("the target"), b"the new");
    }
}

/// Verifies: REQ-FILE-2. Technique: partition -- a file and a directory
/// moved, over nothing and over a file, durably and not, on FAT and
/// elsewhere; and the file system not told. Oracle: specification -- a
/// durable move on FAT syncs what it moved under its new name, nothing
/// elsewhere, and a plain move syncs nothing anywhere nor asks the file
/// system; a durable move whose sync fails answers an [`Unflushed`],
/// the name given ([`MSDOS_SUPER_MAGIC`]).
#[test]
fn a_durable_move_on_fat_syncs_what_it_moved_under_its_new_name() {
    type Mover = fn(Kernel, Name<'_>, Name<'_>, Existing) -> Result<(), io::Error>;
    let fat = Kernel {
        file_system: |_| Ok(MSDOS_SUPER_MAGIC),
        ..RECORDING
    };
    let durably: Mover = moved_durably_with;
    let plainly: Mover = moved_with;
    for (kernel, mover, told) in [
        (RECORDING, durably, Vec::new()),
        (
            fat,
            durably,
            vec!["the file synced", "the directory synced", "the file synced"],
        ),
        (fat, plainly, Vec::new()),
    ] {
        TOLD.with(|told| told.borrow_mut().clear());
        let directory = scratch();
        let (staged, placed) = (directory.path().join("a"), directory.path().join("b"));
        let elsewhere = directory.path().join("c");
        // A file over nothing, a directory over nothing, a file over a file.
        for (a_directory, to, existing) in [
            (false, &placed, Existing::Refused),
            (true, &elsewhere, Existing::Refused),
            (false, &placed, Existing::Replaced),
        ] {
            if a_directory {
                fs::create_dir(&staged).expect("a directory");
            } else {
                fs::write(&staged, b"over").expect("written");
            }
            mover(kernel, Name::path(&staged), Name::path(to), existing).expect("moved");
        }
        assert_eq!(TOLD.with(RefCell::take), told);
        assert_eq!(fs::read(&placed).expect("read"), b"over");
    }
    let unasked = Kernel {
        file_system: |_| Err(Errno::IO),
        ..KERNEL
    };
    let directory = scratch();
    let (staged, placed) = (directory.path().join("a"), directory.path().join("b"));
    fs::write(&staged, b"moved").expect("written");
    let said = moved_durably_with(
        unasked,
        Name::path(&staged),
        Name::path(&placed),
        Existing::Refused,
    )
    .expect_err("not asked");
    assert!(Unflushed::is(&said), "{said:?}");
    assert_eq!(fs::read(&placed).expect("read"), b"moved");
    // A plain move asks the file system nothing.
    moved_with(
        unasked,
        Name::path(&placed),
        Name::path(&staged),
        Existing::Refused,
    )
    .expect("moved");
    // And the one the ESP's movers call, as the kernel answers.
    moved_durably(Name::path(&staged), Name::path(&placed), Existing::Refused)
        .expect("moved durably");
    assert_eq!(fs::read(&placed).expect("read"), b"moved");
}

/// Verifies: REQ-FILE-2. Technique: fault injection -- this thread's
/// moves made as on FAT (`injected::on_fat`), a file and a directory
/// moved plainly and durably, the sync of a durable move refused, and
/// again once the test lets FAT go.
/// Oracle: FAT's rename (Linux 6.12, `vfat_rename`) -- a power cut keeps
/// what a durable move gave a name and empties what a plain one gave it,
/// and one whose sync failed is named and said unflushed; a
/// replacement meets FAT's lack of unnamed files; nothing of it is left
/// once it is let go ([`MSDOS_SUPER_MAGIC`]).
#[test]
fn on_fat_a_power_cut_keeps_what_a_durable_move_named_and_empties_a_plain_one() {
    let directory = scratch();
    let (staged, plainly, durably) = (
        directory.path().join("a"),
        directory.path().join("b"),
        directory.path().join("c"),
    );
    let kept = |path: &Path| injected::kept_at_a_power_cut(path).expect("asked");
    let opened = File::open(directory.path()).expect("opened");
    let real = file_system_of(opened.as_fd()).expect("asked");
    assert_ne!(real, MSDOS_SUPER_MAGIC);
    let fat = injected::on_fat();
    assert_eq!(
        file_system_of(opened.as_fd()).expect("asked"),
        MSDOS_SUPER_MAGIC
    );
    assert!(unnamed_refused(), "FAT has no unnamed file");
    for a_directory in [true, false] {
        if a_directory {
            fs::create_dir(&staged).expect("a directory");
        } else {
            fs::write(&staged, b"moved").expect("written");
        }
        assert!(kept(&staged), "never moved");
        moved(Name::path(&staged), Name::path(&plainly), Existing::Refused).expect("moved");
        assert!(!kept(&plainly), "a plain move, a directory: {a_directory}");
        moved_durably(
            Name::path(&plainly),
            Name::path(&durably),
            Existing::Refused,
        )
        .expect("moved durably");
        assert!(kept(&durably), "a durable move, a directory: {a_directory}");
        if a_directory {
            fs::remove_dir(&durably).expect("removed");
        }
    }
    // The sync under the new name refused, as a disk pulled out answers:
    // named, said unflushed, and not kept.
    let refused = injected::syncs_on_fat_refused();
    let said = moved_durably(Name::path(&durably), Name::path(&staged), Existing::Refused)
        .expect_err("not synced");
    assert!(Unflushed::is(&said), "{said:?}");
    assert!(!kept(&staged));
    drop(refused);
    moved_durably(Name::path(&staged), Name::path(&durably), Existing::Refused)
        .expect("moved durably");
    assert!(kept(&durably), "synced once the refusal is let go");
    moved(
        Name::path(&durably),
        Name::path(&plainly),
        Existing::Refused,
    )
    .expect("moved");
    assert!(!kept(&plainly));
    drop(fat);
    assert!(kept(&plainly), "forgotten once FAT is let go");
    assert_eq!(file_system_of(opened.as_fd()).expect("asked"), real);
    assert!(!unnamed_refused());
    moved(Name::path(&plainly), Name::path(&staged), Existing::Refused).expect("moved");
    assert!(kept(&staged), "elsewhere a plain move is no FAT's");
    assert_eq!(fs::read(&staged).expect("read"), b"moved");
}

/// Verifies: REQ-FILE-1. Technique: error guessing -- a link planted at
/// the target's name, to a file beside it, both stagings. Oracle:
/// rename(2) -- a name is replaced, never followed: the target is a
/// file of the new content, and the file the link named is as it was.
/// (The writer's own name is made `O_CREAT | O_EXCL | O_NOFOLLOW`, so a
/// link planted there refuses it rather than lead it elsewhere.)
#[test]
fn a_link_at_the_target_s_name_is_replaced_and_never_followed() {
    for kernel in STAGINGS {
        let directory = scratch();
        let elsewhere = directory.path().join("elsewhere");
        fs::write(&elsewhere, b"not the writer's").expect("a file elsewhere");
        let target = directory.path().join("kept");
        std::os::unix::fs::symlink(&elsewhere, &target).expect("a link in its place");
        replaced(
            &target,
            b"the new",
            Attributes::mode(0o600),
            Existing::Replaced,
            kernel,
        )
        .expect("replaced");
        assert!(
            fs::symlink_metadata(&target)
                .expect("the target")
                .file_type()
                .is_file()
        );
        assert_eq!(fs::read(&target).expect("the target"), b"the new");
        assert_eq!(
            fs::read(&elsewhere).expect("elsewhere"),
            b"not the writer's"
        );
    }
}

/// Verifies: REQ-FILE-1, REQ-FILE-2. Technique: fault injection, state
/// transition -- a crash before every step of both stagings and both
/// answers to a file there. Oracle: the invariant -- the target holds
/// the old content or the new, whole, and anything else left is a
/// whole copy of the new under a name of the replacement's own.
#[test]
fn a_crash_before_any_step_leaves_the_old_content_or_the_new_whole() {
    let old = b"the old content, which a reader may meet".repeat(512);
    let new = b"the new one".repeat(4096);
    for kernel in STAGINGS {
        for existing in [Existing::Replaced, Existing::Refused] {
            for at in [
                Step::Own,
                Step::Mode,
                Step::SyncFile,
                Step::Link,
                Step::Place,
                Step::SyncDirectory,
            ] {
                let directory = scratch();
                let target = directory.path().join("settings");
                let before = (existing == Existing::Replaced).then(|| {
                    fs::write(&target, &old).expect("the old content");
                });
                let replacement =
                    staged(&target, Attributes::mode(0o640), existing, kernel).expect("staged");
                replacement.file().write_all(&new).expect("written");
                let unnamed = own_name(&replacement.staging).is_none();
                let mut crash = CrashBefore {
                    at,
                    told: Vec::new(),
                };
                let stopped = replacement.commit_observed(&mut crash);
                let held = fs::read(&target).ok();
                let case = format!("unnamed: {unnamed}, {existing:?}, a crash before {at:?}");
                if crash.told.contains(&at) {
                    let crashed = stopped.expect_err("stopped");
                    assert_eq!(crashed.to_string(), "crashed", "{case}");
                    let old_or_new = match before {
                        Some(()) => held.as_deref() == Some(&old[..]),
                        None => held.is_none(),
                    } || held.as_deref() == Some(&new[..]);
                    assert!(old_or_new, "{case}: the target is torn");
                } else {
                    // A step this staging never makes: the commit ran
                    // through.
                    assert!(stopped.is_ok(), "{case}");
                    assert_eq!(held.as_deref(), Some(&new[..]), "{case}");
                }
                for name in names(directory.path()) {
                    if name != "settings" {
                        assert!(
                            name.to_string_lossy().starts_with(STAGING_PREFIX),
                            "{case}: {name:?} is no name of a replacement's own"
                        );
                        let left = fs::read(directory.path().join(&name)).expect("read");
                        if unnamed {
                            assert_eq!(left, new, "{case}: an unnamed file is named whole");
                        }
                    }
                }
            }
        }
    }
}

/// Verifies: REQ-FILE-2. Technique: state transition -- the steps of
/// each staging and the syncs the kernel is asked for, in the order
/// they are made. Oracle: specification -- the file synced before any
/// name is given it, and the directory after the target's.
#[test]
fn the_file_is_synced_before_it_is_named_and_the_directory_after() {
    let order = |link: bool| {
        let mut steps = vec!["Own", "Mode", "SyncFile", "the file synced"];
        if link {
            steps.push("Link");
        }
        steps.extend(["Place", "SyncDirectory", "the directory synced"]);
        steps
    };
    let named = Kernel {
        unnamed: WITHOUT_UNNAMED_FILES.unnamed,
        ..RECORDING
    };
    for (kernel, existing, steps) in [
        (RECORDING, Existing::Replaced, order(true)),
        (RECORDING, Existing::Refused, order(false)),
        (named, Existing::Replaced, order(false)),
        (named, Existing::Refused, order(false)),
    ] {
        TOLD.with(|told| told.borrow_mut().clear());
        let directory = scratch();
        let target = directory.path().join("record");
        let replacement =
            staged(&target, Attributes::mode(0o600), existing, kernel).expect("staged");
        replacement.file().write_all(b"a record").expect("written");
        replacement.commit_observed(&mut Steps).expect("committed");
        assert_eq!(TOLD.with(RefCell::take), steps, "{existing:?}");
        assert_eq!(fs::read(&target).expect("read"), b"a record");
        assert_eq!(names(directory.path()), ["record"]);
    }
}

/// Verifies: REQ-FILE-1, REQ-FILE-2. Technique: fault injection -- a
/// file on FAT whose write-back after its name fails. Oracle:
/// specification -- the name given is said as in place and unsynced
/// ([`Unflushed`]), never as a replacement that failed.
#[test]
fn on_fat_a_named_file_whose_write_back_fails_is_in_place_unflushed() {
    let failing = Kernel {
        file_system: |_| Ok(MSDOS_SUPER_MAGIC),
        synced: |file| {
            if file.metadata()?.is_dir() {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
        },
        ..KERNEL
    };
    let directory = scratch();
    let opened = File::open(directory.path()).expect("opened");
    let mut batch = Batch::asking(failing);
    let replacement = batch
        .replacement_in(
            opened.as_fd(),
            OsStr::new("named"),
            (Attributes::masked(0o644), Existing::Refused),
            STAGING_PREFIX,
        )
        .expect("staged");
    replacement.file().write_all(b"new").expect("written");
    let synced = batch.synced().expect("synced");
    let Err(Uncommitted::Failed(error)) = replacement.commit_in(&synced, OsStr::new("named"))
    else {
        panic!("named, and its write-back failed");
    };
    assert!(Unflushed::is(&error));
    assert_eq!(
        fs::read(directory.path().join("named")).expect("in place"),
        b"new"
    );
}

/// Verifies: REQ-FILE-2. Technique: state transition -- the syncs of
/// a replacement on FAT, as `statfs(2)` names it, by itself and of a
/// batch. Oracle: specification -- the file synced again after its name
/// is given and before the directory, where FAT's rename leaves the
/// name's clusters and length to the file's own write-back.
#[test]
fn on_fat_the_file_is_synced_again_once_it_is_named() {
    let fat = Kernel {
        file_system: |_| Ok(MSDOS_SUPER_MAGIC),
        ..RECORDING
    };
    for existing in [Existing::Replaced, Existing::Refused] {
        TOLD.with(|told| told.borrow_mut().clear());
        let directory = scratch();
        let target = directory.path().join("machine.id");
        let replacement =
            staged(&target, Attributes::masked(0o600), existing, fat).expect("staged");
        replacement.file().write_all(b"an ID").expect("written");
        replacement.commit_observed(&mut Steps).expect("committed");
        let told = TOLD.with(RefCell::take);
        let place = told
            .iter()
            .position(|step| step == "Place")
            .expect("placed");
        assert_eq!(
            told[place + 1..],
            ["the file synced", "SyncDirectory", "the directory synced"],
            "{existing:?}: {told:?}"
        );
    }
    // One of a batch: synced again once named, its directory left to
    // the batch's owner.
    TOLD.with(|told| told.borrow_mut().clear());
    let directory = scratch();
    let opened = File::open(directory.path()).expect("opened");
    let mut batch = Batch::asking(fat);
    let replacement = batch
        .replacement_in(
            opened.as_fd(),
            OsStr::new("copied"),
            (Attributes::masked(0o644), Existing::Refused),
            STAGING_PREFIX,
        )
        .expect("staged");
    replacement.file().write_all(b"a copy").expect("written");
    let synced = batch.synced().expect("synced");
    replacement
        .commit_in(&synced, OsStr::new("copied"))
        .map_err(|_| "uncommitted")
        .expect("named");
    assert_eq!(TOLD.with(RefCell::take), ["the file synced"]);
    assert_eq!(
        fs::read(directory.path().join("copied")).expect("read"),
        b"a copy"
    );
}

/// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: equivalence
/// partitioning -- a file there, none there; replaced and refused;
/// both stagings. Oracle: specification -- the content after, and the
/// directory holding the target's name alone.
#[test]
fn a_file_there_is_replaced_or_refused_as_its_caller_asks() {
    for kernel in STAGINGS {
        let directory = scratch();
        let target = directory.path().join("state");
        let mode = Attributes::mode(0o644);
        replaced(&target, b"first", mode, Existing::Refused, kernel).expect("a free name");
        assert_eq!(fs::read(&target).expect("read"), b"first");
        replaced(&target, b"second", mode, Existing::Replaced, kernel).expect("replaced");
        assert_eq!(fs::read(&target).expect("read"), b"second");
        let refused = replaced(&target, b"third", mode, Existing::Refused, kernel)
            .expect_err("the name is taken");
        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).expect("read"), b"second");
        assert_eq!(names(directory.path()), ["state"]);
    }
}

/// Verifies: REQ-FILE-1, REQ-FILE-3, REQ-FILE-4. Technique: equivalence
/// partitioning -- a file system whose rename knows no
/// `RENAME_NOREPLACE`, the name free and taken. Oracle: specification
/// -- the content linked in where the name is free, refused where it is
/// taken, and the name of its own gone either way.
#[test]
fn a_rename_without_noreplace_is_made_a_second_name_that_a_taken_one_refuses() {
    let directory = scratch();
    let target = directory.path().join("key");
    let mode = Attributes::mode(0o600);
    replaced(
        &target,
        b"first",
        mode,
        Existing::Refused,
        WITHOUT_NOREPLACE,
    )
    .expect("a free name");
    assert_eq!(fs::read(&target).expect("read"), b"first");
    assert_eq!(names(directory.path()), ["key"]);
    let refused = replaced(
        &target,
        b"second",
        mode,
        Existing::Refused,
        WITHOUT_NOREPLACE,
    )
    .expect_err("a taken name");
    assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&target).expect("read"), b"first");
    assert_eq!(names(directory.path()), ["key"]);
    // Replaced, it is renamed over as everywhere.
    replaced(
        &target,
        b"third",
        mode,
        Existing::Replaced,
        WITHOUT_NOREPLACE,
    )
    .expect("replaced");
    assert_eq!(fs::read(&target).expect("read"), b"third");
}

/// Verifies: REQ-FILE-4, REQ-FILE-1, REQ-FILE-6. Technique:
/// fault-injection -- on a file system without `RENAME_NOREPLACE`, the
/// fallback's removal of the old name refused once the new one is given:
/// a replacement committed, one committed under a name of its caller's,
/// and a move. Oracle: specification -- the replacement says its new
/// content in place ([`Unflushed`]) with the kernel's answer under it, and
/// leaves no name of its own; the move answers the kernel's refusal, what
/// it moved under both names. Escape: ESC-55.
#[test]
fn a_fallback_that_cannot_take_the_old_name_away_says_the_new_one_given() {
    let kept = Kernel {
        unlinked: |_, _, _| Err(Errno::IO),
        ..WITHOUT_NOREPLACE
    };
    let answered = |error: &io::Error| {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Unflushed>())
            .and_then(|unflushed| unflushed.source.raw_os_error())
    };
    let directory = scratch();
    let target = directory.path().join("key");
    let said = replaced(
        &target,
        b"the new",
        Attributes::mode(0o600),
        Existing::Refused,
        kept,
    )
    .expect_err("its own name kept");
    assert_eq!(answered(&said), Some(libc::EIO), "{said:?}");
    assert_eq!(fs::read(&target).expect("read"), b"the new");
    assert_eq!(names(directory.path()), ["key"]);
    // Under a name of its caller's: failed, nothing handed back.
    let replacement = staged(
        &directory.path().join("copy"),
        Attributes::mode(0o600),
        Existing::Refused,
        kept,
    )
    .expect("staged");
    replacement.file().write_all(b"a copy").expect("written");
    let said = handed_back(replacement.commit_as(OsStr::new("copy")))
        .expect_err("failed, not handed back");
    assert_eq!(answered(&said), Some(libc::EIO), "{said:?}");
    assert_eq!(names(directory.path()), ["copy", "key"]);
    // A move: what it moved under both names.
    let (from, to) = (
        directory.path().join("moving"),
        directory.path().join("moved"),
    );
    fs::write(&from, b"moved").expect("made");
    let error = moved_with(kept, Name::path(&from), Name::path(&to), Existing::Refused)
        .expect_err("its old name kept");
    assert_eq!(error.raw_os_error(), Some(libc::EIO));
    assert_eq!(
        fs::metadata(&from).expect("still named").ino(),
        fs::metadata(&to).expect("named").ino()
    );
}

/// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- a name
/// of its own beginning with the caller's prefix, a replacement asked
/// with one where the file system has unnamed files, and one of those
/// killed between its two names. Oracle: specification.
#[test]
fn a_name_of_its_own_begins_with_the_prefix_its_caller_sweeps_by() {
    let directory = scratch();
    let target = directory.path().join("archive.zip");
    let replacement = Replacement::staged(
        &target,
        Attributes::mode(0o600),
        Existing::Replaced,
        (WITHOUT_UNNAMED_FILES, ".atomos-archive-"),
    )
    .expect("staged");
    let name = own_name(&replacement.staging).expect("staged under a name");
    let name = name.to_string_lossy().into_owned();
    let digits = name.strip_prefix(".atomos-archive-").expect("its prefix");
    assert_eq!(digits.len(), 16, "{name}");
    drop(replacement);
    let replacement = Replacement::beside_with_prefix(
        &target,
        Attributes::mode(0o600),
        Existing::Replaced,
        ".atomos-archive-",
    )
    .expect("staged");
    replacement.file().write_all(b"PK").expect("written");
    replacement.commit().expect("committed");
    assert_eq!(names(directory.path()), ["archive.zip"]);
    // Unnamed, and killed once linked under a name of its own: that
    // name begins with the prefix too.
    let replacement = Replacement::staged(
        &target,
        Attributes::mode(0o600),
        Existing::Replaced,
        (KERNEL, ".atomos-archive-"),
    )
    .expect("staged");
    let mut crash = CrashBefore {
        at: Step::Place,
        told: Vec::new(),
    };
    replacement
        .commit_observed(&mut crash)
        .expect_err("crashed");
    let left = names(directory.path());
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(
        left.iter().any(|name| {
            let name = name.to_string_lossy();
            name.starts_with(".atomos-archive-") && name.len() == 32
        }),
        "{left:?}"
    );
}

/// Verifies: REQ-FILE-2. Technique: equivalence partitioning -- a
/// directory named by its path, by its open descriptor, and a name that
/// holds a file. Oracle: specification -- `fsync(2)` of the directory
/// itself, opened for reading, once a call; a file is no directory.
#[test]
fn a_directory_is_synced_by_its_path_or_its_descriptor_and_a_file_is_refused() {
    let directory = scratch();
    let held = File::open(directory.path()).expect("opened");
    TOLD.with(|told| told.borrow_mut().clear());
    directory_synced_with(RECORDING, Name::path(directory.path())).expect("synced by its path");
    directory_synced_with(RECORDING, Name::directory(held.as_fd()))
        .expect("synced by its descriptor");
    assert_eq!(
        TOLD.with(|told| told.borrow().clone()),
        ["the directory synced", "the directory synced"]
    );
    fs::write(directory.path().join("file"), b"").expect("written");
    let refused = directory_synced(Name::in_directory(held.as_fd(), "file"))
        .expect_err("a file is no directory");
    assert_eq!(refused.kind(), io::ErrorKind::NotADirectory);
    let absent =
        directory_synced(Name::path(&directory.path().join("absent"))).expect_err("nothing there");
    assert_eq!(absent.kind(), io::ErrorKind::NotFound);
    directory_synced(Name::path(directory.path())).expect("synced as the kernel answers");
}

/// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: fault injection -- a
/// batch whose `syncfs(2)` fails once, through the thread's failing
/// syncs, asked again once the kernel would answer none; a replacement
/// by itself whose file's sync fails once, then one that succeeds.
/// Oracle: specification (assurance-r6-1; syncfs(2): an error is said
/// once) -- the batch's failure is final, no proof is made, and its
/// replacements dropped leave every target as it was and nothing of
/// their own.
#[test]
fn a_failed_sync_is_final_for_its_batch_and_its_replacement() {
    let directory = scratch();
    fs::write(directory.path().join("kept"), b"old").expect("written");
    let held = File::open(directory.path()).expect("opened");
    let mut batch = Batch::new();
    let staged = batch
        .replacement_in(
            held.as_fd(),
            OsStr::new("kept"),
            (Attributes::mode(0o600), Existing::Replaced),
            STAGING_PREFIX,
        )
        .expect("staged");
    staged.file().write_all(b"new").expect("written");
    let failing = super::injected::syncs_failing(0, 1);
    let first = batch.synced().expect_err("the write-back failed");
    assert_eq!(first.raw_os_error(), Some(libc::EIO));
    let again = batch.synced().expect_err("final");
    assert_eq!(again.raw_os_error(), Some(libc::EIO));
    drop(failing);
    // Its syncs succeeding again, the batch's failure stands.
    let still = batch.synced().map(|_| ()).expect_err("still final");
    assert_eq!(still.raw_os_error(), Some(libc::EIO));
    drop(staged);
    assert_eq!(
        fs::read(directory.path().join("kept")).expect("read"),
        b"old"
    );
    assert_eq!(names(directory.path()), ["kept"]);
    // By itself: its file's sync failed, the old kept and nothing left;
    // the next write, its syncs passing, replaces it whole.
    let failing = super::injected::syncs_failing(0, 1);
    let target = directory.path().join("kept");
    let failed = replace(
        &target,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(b"lost"),
    )
    .expect_err("its sync failed");
    assert_eq!(failed.raw_os_error(), Some(libc::EIO));
    assert_eq!(fs::read(&target).expect("read"), b"old");
    assert_eq!(names(directory.path()), ["kept"]);
    // One passed, the next failing: the directory's, after the name.
    drop(failing);
    let failing = super::injected::syncs_failing(1, 1);
    let unflushed = replace(
        &target,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(b"named"),
    )
    .expect_err("its directory's sync failed");
    assert!(Unflushed::is(&unflushed), "{unflushed:?}");
    drop(failing);
    replace(
        &target,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(b"whole"),
    )
    .expect("replaced");
    assert_eq!(fs::read(&target).expect("read"), b"whole");
}

/// Verifies: REQ-FILE-1. Technique: fault injection -- a crash asked
/// of the second commit that comes to a step. Oracle: specification --
/// the first passes it whole, the second stops before it, the third
/// runs whole, the crash asked once.
#[test]
fn a_crash_is_asked_of_a_later_commit_that_comes_to_its_step() {
    let directory = scratch();
    let crash = super::injected::crash_after(Step::Place, 1);
    let written = |name: &str| {
        replace(
            &directory.path().join(name),
            Attributes::mode(0o600),
            Existing::Replaced,
            nothing,
        )
    };
    written("first").expect("passed");
    assert!(written("second").is_err());
    written("third").expect("the crash asked once");
    drop(crash);
    // The second, linked under a name of its own before it stopped, is
    // there under that name alone.
    let (staged, named): (Vec<OsString>, Vec<OsString>) = names(directory.path())
        .into_iter()
        .partition(|name| name.to_string_lossy().starts_with(STAGING_PREFIX));
    assert_eq!(named, ["first", "third"]);
    assert_eq!(staged.len(), 1, "{staged:?}");
}

/// Verifies: REQ-FILE-2. Technique: equivalence partitioning -- the
/// syncs of a replacement by itself, of a batch of two and of a
/// directory, counted on this thread, and none counted where nothing
/// counts. Oracle: specification -- a replacement syncs its file and
/// its directory; a batch one `syncfs(2)` for its file system.
#[test]
fn the_syncs_of_a_thread_s_writes_are_counted_where_a_test_counts_them() {
    let directory = scratch();
    replace(
        &directory.path().join("uncounted"),
        Attributes::mode(0o600),
        Existing::Replaced,
        nothing,
    )
    .expect("replaced");
    let counted = super::injected::syncs_counted();
    assert_eq!(counted.syncs(), 0);
    replace(
        &directory.path().join("alone"),
        Attributes::mode(0o600),
        Existing::Replaced,
        nothing,
    )
    .expect("replaced");
    assert_eq!(counted.taken(), 2);
    let held = File::open(directory.path()).expect("opened");
    let mut batch = Batch::new();
    let staged: Vec<Replacement> = ["one", "two"]
        .into_iter()
        .map(|name| {
            batch
                .replacement_in(
                    held.as_fd(),
                    OsStr::new(name),
                    (Attributes::mode(0o600), Existing::Refused),
                    STAGING_PREFIX,
                )
                .expect("staged")
        })
        .collect();
    let synced = batch.synced().expect("synced");
    for (replacement, name) in staged.into_iter().zip(["one", "two"]) {
        replacement
            .commit_in(&synced, OsStr::new(name))
            .map_err(|_| "uncommitted")
            .expect("committed");
    }
    directory_synced(Name::directory(held.as_fd())).expect("synced");
    assert_eq!(counted.syncs(), 2);
}

/// Verifies: REQ-FILE-3. Technique: boundary value -- modes the umask
/// would take bits of, the set-ID and sticky bits, none at all.
/// Oracle: specification -- the mode stated, whatever the umask.
#[test]
fn the_file_has_the_mode_its_caller_states_whatever_the_umask() {
    for kernel in STAGINGS {
        for mode in [0o600, 0o644, 0o666, 0o755, 0o2750, 0o1777, 0o000, 0o7777] {
            let directory = scratch();
            let target = directory.path().join("moded");
            replaced(
                &target,
                b"x",
                Attributes::mode(mode),
                Existing::Replaced,
                kernel,
            )
            .expect("replaced");
            let metadata = fs::symlink_metadata(&target).expect("there");
            assert_eq!(metadata.permissions().mode() & 0o7777, mode, "{mode:o}");
        }
    }
}

/// Verifies: REQ-FILE-3. Technique: equivalence partitioning -- a
/// person's document, both stagings. Oracle: specification, open(2)'s
/// -- the mode a file `File::create` makes in the same directory, the
/// requested bits less the process's umask.
#[test]
fn a_masked_mode_is_the_one_a_new_file_is_made_with() {
    for kernel in STAGINGS {
        let directory = scratch();
        let created = directory.path().join("created");
        File::create(&created).expect("made as open(2) makes it");
        let expected = fs::metadata(&created).expect("there").permissions().mode() & 0o7777;
        let target = directory.path().join("document");
        let masked = Attributes::masked(0o666);
        assert_eq!(masked.permissions, Permissions::Masked(0o666));
        replaced(&target, b"a person's", masked, Existing::Replaced, kernel).expect("replaced");
        let mode = fs::metadata(&target).expect("there").permissions().mode() & 0o7777;
        assert_eq!(mode, expected);
    }
}

/// Verifies: REQ-FILE-3. Technique: equivalence partitioning -- the
/// writer's own owner, the owner stated as what the file is made with,
/// and a user no one is. Oracle: specification -- the owner and group
/// the file has, or the refusal named, and then the target as it was.
#[test]
fn the_file_has_the_owner_its_caller_states_or_is_refused_named() {
    let directory = scratch();
    let own = fs::metadata(directory.path()).expect("the directory");
    let target = directory.path().join("owned");
    for owner in [
        Owner::Writer,
        Owner::Of {
            user: own.uid(),
            group: own.gid(),
        },
    ] {
        let attributes = Attributes {
            permissions: Permissions::Exactly(0o640),
            owner,
        };
        replace(&target, attributes, Existing::Replaced, |mut file| {
            file.write_all(b"owned")
        })
        .expect("replaced");
        let metadata = fs::metadata(&target).expect("there");
        assert_eq!((metadata.uid(), metadata.gid()), (own.uid(), own.gid()));
    }
    // The kernel's own call, given the owner the file has.
    let file = File::open(&target).expect("opened");
    (KERNEL.owned)(&file, own.uid(), own.gid()).expect("given its own owner");
    // A user no one is: asked of the kernel before the mode, and given
    // where the writer may give files away ...
    let stranger = Attributes {
        permissions: Permissions::Exactly(0o600),
        owner: Owner::Of {
            user: 65_534,
            group: 65_534,
        },
    };
    let giving = Kernel {
        owned: |_, user, group| {
            TOLD.with(|told| told.borrow_mut().push(format!("given to {user}:{group}")));
            Ok(())
        },
        ..KERNEL
    };
    let replacement = staged(&target, stranger, Existing::Replaced, giving).expect("staged");
    replacement.file().write_all(b"given").expect("written");
    replacement.commit_observed(&mut Steps).expect("committed");
    assert_eq!(
        TOLD.with(RefCell::take),
        [
            "Own",
            "given to 65534:65534",
            "Mode",
            "SyncFile",
            "Link",
            "Place",
            "SyncDirectory"
        ]
    );
    // ... and refused, named, where it may not, the target as it was.
    let refusing = Kernel {
        owned: |_, _, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ..KERNEL
    };
    let error =
        replaced(&target, b"new", stranger, Existing::Replaced, refusing).expect_err("refused");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let unowned = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Unowned>())
        .expect("the owner named");
    assert_eq!((unowned.user, unowned.group), (65_534, 65_534));
    assert_eq!(
        error.to_string(),
        "the new content could not be given to user 65534 and group 65534"
    );
    assert_eq!(fs::read(&target).expect("read"), b"given");
    assert_eq!(names(directory.path()), ["owned"]);
}

/// Verifies: REQ-FILE-4. Technique: fault injection -- the content's
/// writer fails, and a replacement dropped before its commit. Oracle:
/// specification -- the target as it was, and no file of the
/// replacement's left.
#[test]
fn a_replacement_that_fails_leaves_the_target_and_no_file_of_its_own() {
    for kernel in STAGINGS {
        let directory = scratch();
        let target = directory.path().join("kept");
        fs::write(&target, b"as it was").expect("the old content");
        let replacement =
            staged(&target, Attributes::mode(0o600), Existing::Replaced, kernel).expect("staged");
        replacement.file().write_all(b"half of").expect("written");
        drop(replacement);
        assert_eq!(fs::read(&target).expect("read"), b"as it was");
        assert_eq!(names(directory.path()), ["kept"]);

        let unwritable = replace(&target, Attributes::mode(0o600), Existing::Replaced, |_| {
            Err(io::Error::other("the writer failed"))
        })
        .expect_err("the writer's error");
        assert_eq!(unwritable.to_string(), "the writer failed");
        assert_eq!(fs::read(&target).expect("read"), b"as it was");
        assert_eq!(names(directory.path()), ["kept"]);
    }
}

/// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- a name
/// in a directory, a bare name, the root, a name of no file, a
/// directory that is not there. Oracle: specification -- the
/// directory a path names a file in, and the refusals.
#[test]
fn a_path_is_a_name_in_a_directory_or_refused() {
    assert_eq!(directory_of(Path::new("a-name-alone")), Path::new("."));
    assert_eq!(directory_of(Path::new("/a-name")), Path::new("/"));
    assert_eq!(directory_of(Path::new("in/a-name")), Path::new("in"));
    for refused in ["/", "/etc/..", ""] {
        let error = Replacement::beside(
            Path::new(refused),
            Attributes::mode(0o600),
            Existing::Replaced,
        )
        .expect_err("no name");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{refused:?}");
    }
    let directory = scratch();
    let missing = directory.path().join("absent").join("file");
    let error = replace(
        &missing,
        Attributes::mode(0o600),
        Existing::Replaced,
        nothing,
    )
    .expect_err("no directory");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let empty = directory.path().join("empty");
    replace(&empty, Attributes::mode(0o600), Existing::Refused, nothing).expect("made");
    assert_eq!(fs::read(&empty).expect("read"), b"");
}

/// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- the
/// errors open(2) gives an `O_TMPFILE`. Oracle: specification --
/// open(2)'s ERRORS: EOPNOTSUPP, EISDIR and EINVAL say the file system
/// or kernel has none; any other is the directory's refusal.
#[test]
fn a_file_system_without_unnamed_files_is_written_under_a_name() {
    for errno in [Errno::OPNOTSUPP, Errno::ISDIR, Errno::INVAL] {
        assert!(without_unnamed_files(errno), "{errno:?}");
    }
    for errno in [Errno::ACCESS, Errno::NOENT, Errno::PERM, Errno::EXIST] {
        assert!(!without_unnamed_files(errno), "{errno:?}");
    }
    let private = (0o600, STAGING_PREFIX);
    // The directory's refusal of an unnamed file is answered, never
    // written around under a name.
    let directory = scratch();
    let refusing = Kernel {
        unnamed: |_, _| Err(Errno::ACCESS),
        ..KERNEL
    };
    let opened = File::open(directory.path()).expect("opened");
    let error = staged_in(&opened, refusing, private).expect_err("refused");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(names(directory.path()), Vec::<OsString>::new());
    // A directory that is gone takes no new name.
    let gone = directory.path().join("gone");
    fs::create_dir(&gone).expect("made");
    let opened = File::open(&gone).expect("opened");
    fs::remove_dir(&gone).expect("removed");
    let error = staged_in(&opened, WITHOUT_UNNAMED_FILES, private).expect_err("no new file");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

/// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: equivalence
/// partitioning -- a process whose descriptors have no names, as one
/// without `/proc` has none. Oracle: specification -- the content
/// written under a name of its own, put in place, and nothing left.
#[test]
fn a_process_without_named_descriptors_writes_under_a_name_of_its_own() {
    let directory = scratch();
    let target = directory.path().join("unlinkable");
    let nameless = Kernel {
        descriptors: "/nonexistent/fd",
        ..KERNEL
    };
    let replacement = staged(
        &target,
        Attributes::mode(0o600),
        Existing::Replaced,
        nameless,
    )
    .expect("staged");
    assert!(matches!(replacement.staging, Staging::Named(_)));
    replacement.file().write_all(b"named").expect("written");
    replacement.commit().expect("committed");
    assert_eq!(fs::read(&target).expect("read"), b"named");
    assert_eq!(names(directory.path()), ["unlinkable"]);
}

/// Verifies: REQ-FILE-4. Technique: fault injection -- the directory
/// removed under a replacement before it is named. Oracle:
/// specification -- the kernel's refusal answered, and nothing named.
#[test]
fn a_directory_gone_before_the_commit_is_answered() {
    for kernel in STAGINGS {
        let directory = scratch();
        let inner = directory.path().join("inner");
        fs::create_dir(&inner).expect("made");
        let replacement = staged(
            &inner.join("file"),
            Attributes::mode(0o600),
            Existing::Replaced,
            kernel,
        )
        .expect("staged");
        if let Staging::Named(name) = &replacement.staging {
            fs::remove_file(inner.join(name)).expect("its name taken away");
        }
        fs::remove_dir(&inner).expect("removed");
        let error = replacement
            .commit()
            .expect_err("no directory to name it in");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(names(directory.path()), Vec::<OsString>::new());
    }
}

/// Verifies: REQ-FILE-1. Technique: state transition -- the file read
/// back before the commit. Oracle: specification -- what was written.
#[test]
fn the_new_content_reads_back_before_it_is_committed() {
    for kernel in STAGINGS {
        let directory = scratch();
        let target = directory.path().join("checked");
        let replacement =
            staged(&target, Attributes::mode(0o600), Existing::Replaced, kernel).expect("staged");
        let mut file = replacement.file();
        file.write_all(b"verified before it is named")
            .expect("written");
        file.seek(SeekFrom::Start(0)).expect("rewound");
        let mut read = String::new();
        file.read_to_string(&mut read).expect("read");
        assert_eq!(read, "verified before it is named");
        assert!(!target.exists(), "named before its commit");
        replacement.commit().expect("committed");
        assert_eq!(
            fs::read(&target).expect("read"),
            b"verified before it is named"
        );
    }
}

/// The magic number of tmpfs, `statfs(2)`.
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// A directory of the test's own in memory: tmpfs, which every Linux
/// system has at `/dev/shm`.
fn in_memory() -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix("atomos-replacement-")
        .tempdir_in("/dev/shm")
        .expect("a directory in memory");
    let opened = File::open(directory.path()).expect("opened");
    assert_eq!(
        (KERNEL.file_system)(opened.as_fd()),
        Ok(TMPFS_MAGIC),
        "/dev/shm is tmpfs"
    );
    directory
}

/// A kernel whose syncs, each file system's and each file's, are
/// recorded in [`TOLD`], and whose file systems are what `magic` says.
const fn batch_recording(magic: fn(BorrowedFd<'_>) -> Result<i64, Errno>) -> Kernel {
    Kernel {
        synced_whole: |directory| {
            TOLD.with(|told| told.borrow_mut().push("the file system synced".to_owned()));
            crate::file::syncfs(directory)
        },
        file_system: magic,
        ..RECORDING
    }
}

/// Verifies: REQ-FILE-2. Technique: state transition -- a batch of
/// three files on one file system, synced and named, and the same on
/// FUSE. Oracle: specification -- one `syncfs(2)` for the file system
/// before any name, no file's or directory's own sync but on FUSE, and
/// each file named whole.
#[test]
fn a_batch_syncs_each_file_system_once_before_its_first_name() {
    for (magic, each) in [
        (KERNEL.file_system, Vec::new()),
        (
            (|_| Ok(FUSE_SUPER_MAGIC)) as fn(BorrowedFd<'_>) -> Result<i64, Errno>,
            vec!["the file synced"; 3],
        ),
    ] {
        TOLD.with(|told| told.borrow_mut().clear());
        let directory = scratch();
        let opened = File::open(directory.path()).expect("opened");
        let mut batch = Batch::asking(batch_recording(magic));
        let mut staged = Vec::new();
        for name in ["a", "b", "c"] {
            let replacement = batch
                .replacement_in(
                    opened.as_fd(),
                    OsStr::new(name),
                    (Attributes::masked(0o644), Existing::Refused),
                    ".atomos-files-",
                )
                .expect("staged");
            replacement
                .file()
                .write_all(name.as_bytes())
                .expect("written");
            staged.push((name, replacement));
        }
        assert_eq!(
            TOLD.with(RefCell::take),
            Vec::<String>::new(),
            "nothing synced yet"
        );
        let synced = batch.synced().expect("synced");
        for (name, replacement) in staged {
            assert!(
                !directory.path().join(name).exists(),
                "named before the sync"
            );
            replacement
                .commit_in(&synced, OsStr::new(name))
                .map_err(|_| "uncommitted")
                .expect("committed");
        }
        let mut told = vec!["the file system synced"];
        told.extend(each);
        assert_eq!(TOLD.with(RefCell::take), told);
        assert_eq!(names(directory.path()), ["a", "b", "c"]);
        for name in ["a", "b", "c"] {
            assert_eq!(
                fs::read(directory.path().join(name)).expect("read"),
                name.as_bytes()
            );
        }
    }
}

/// Verifies: REQ-FILE-2. Technique: equivalence partitioning -- a file
/// system held twice, a replacement the batch does not hold, a file
/// system that cannot be told of or synced, an empty batch. Oracle:
/// specification -- one device per file system, the replacement synced
/// by itself, and the kernel's errors answered.
#[test]
fn a_batch_holds_each_file_system_once_and_answers_the_kernel() {
    let directory = scratch();
    let opened = File::open(directory.path()).expect("opened");
    let mut batch = Batch::asking(batch_recording(KERNEL.file_system));
    assert_eq!(batch.holds(opened.as_fd()).ok(), Some(false));
    assert_eq!(batch.holds(opened.as_fd()).ok(), Some(false));
    assert_eq!(batch.devices.len(), 1);
    let elsewhere = in_memory();
    let alone = Replacement::staged(
        &elsewhere.path().join("alone"),
        Attributes::mode(0o600),
        Existing::Refused,
        (RECORDING, STAGING_PREFIX),
    )
    .expect("staged");
    let synced = batch.synced().expect("synced");
    alone
        .commit_in(&synced, OsStr::new("alone"))
        .map_err(|_| "uncommitted")
        .expect("committed");
    assert_eq!(
        TOLD.with(RefCell::take),
        ["the file system synced", "the file synced"]
    );
    assert_eq!(names(elsewhere.path()), ["alone"]);
    // A file system that cannot be told of, or synced, is answered.
    let mut untold = Batch::asking(Kernel {
        file_system: |_| Err(Errno::IO),
        ..KERNEL
    });
    assert_eq!(
        untold
            .holds(opened.as_fd())
            .map_err(|error| error.raw_os_error()),
        Err(Some(libc::EIO))
    );
    let mut unsynced = Batch::asking(Kernel {
        synced_whole: |_| Err(Errno::IO),
        ..KERNEL
    });
    unsynced.holds(opened.as_fd()).expect("held");
    assert_eq!(
        unsynced
            .synced()
            .map(|_| ())
            .map_err(|error| error.raw_os_error()),
        Err(Some(libc::EIO))
    );
    assert!(
        Batch::new().synced().is_ok(),
        "an empty batch syncs nothing"
    );
    // A replacement in an open directory, by itself.
    let direct = Replacement::in_directory(
        opened.as_fd(),
        OsStr::new("direct"),
        (Attributes::mode(0o600), Existing::Refused),
        STAGING_PREFIX,
    )
    .expect("staged");
    direct.file().write_all(b"direct").expect("written");
    direct.commit().expect("committed");
    assert_eq!(
        fs::read(directory.path().join("direct")).expect("read"),
        b"direct"
    );
}

/// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- the
/// three ways a name is given (the unnamed file linked, the file of its
/// own name renamed, the fallback's second name), each replacing and
/// refusing. Oracle: specification -- the file the name holds after the
/// commit is the file the replacement held, by its device and inode.
#[test]
fn the_file_named_is_the_file_the_replacement_held() {
    for kernel in [KERNEL, WITHOUT_UNNAMED_FILES, WITHOUT_NOREPLACE] {
        for existing in [Existing::Replaced, Existing::Refused] {
            let directory = scratch();
            let target = directory.path().join("laid");
            let replacement =
                staged(&target, Attributes::mode(0o644), existing, kernel).expect("staged");
            replacement.file().write_all(b"a fixture").expect("written");
            let held = replacement.file().metadata().expect("its status");
            replacement.commit().expect("committed");
            let named = fs::symlink_metadata(&target).expect("named");
            assert_eq!(
                (named.dev(), named.ino()),
                (held.dev(), held.ino()),
                "{existing:?}"
            );
            assert_eq!(names(directory.path()), ["laid"], "{existing:?}");
        }
    }
}

/// Verifies: REQ-FILE-1. Technique: fault injection through the
/// feature `fault-injection` -- a crash asked before each step of a
/// commit by the program's own call, `replace`, under both stagings.
/// Oracle: the invariant -- the commit ends in the injected error, the
/// target is the old content or the new, whole, a file left is a whole
/// copy under a name of the replacement's own or none, and the
/// thread's next commit runs whole.
#[test]
fn a_crash_a_test_asks_for_stops_its_thread_s_next_commit_once() {
    for refused in [false, true] {
        for at in Step::ALL {
            let directory = scratch();
            let target = directory.path().join("state");
            fs::write(&target, b"old").expect("the old content");
            let unnamed = refused.then(super::injected::unnamed_files_refused);
            let crash = super::injected::crash_before(at);
            let ended = replace(
                &target,
                Attributes::mode(0o600),
                Existing::Replaced,
                |file| (&*file).write_all(b"new"),
            );
            let case = format!("a crash before {at:?}, unnamed files refused: {refused}");
            let reached = at != Step::Link || !refused;
            if reached {
                assert_eq!(
                    ended.map_err(|error| error.to_string()),
                    Err(format!("a crash injected before the step {at:?}")),
                    "{case}"
                );
            } else {
                // A step this staging never makes: the commit ran through.
                assert!(ended.is_ok(), "{case}");
            }
            let held = fs::read(&target).expect("the target");
            assert!(held == b"old" || held == b"new", "{case}: {held:?}");
            for name in names(directory.path()) {
                if name != "state" {
                    assert!(name.to_string_lossy().starts_with(STAGING_PREFIX), "{case}");
                    assert_eq!(
                        fs::read(directory.path().join(&name)).expect("read"),
                        b"new",
                        "{case}"
                    );
                }
            }
            drop(crash);
            drop(unnamed);
            replace(
                &target,
                Attributes::mode(0o600),
                Existing::Replaced,
                |file| (&*file).write_all(b"newer"),
            )
            .expect("the next commit runs whole");
            assert_eq!(fs::read(&target).expect("read"), b"newer", "{case}");
        }
    }
}

/// Verifies: REQ-FILE-1. Technique: state transition -- a crash asked
/// for once is spent by the commit it stops, the staging asked for
/// ends with what asked for it, and another thread is never asked.
/// Oracle: specification -- the stagings and the commits' answers.
#[test]
fn what_a_test_injects_is_its_own_thread_s_until_it_is_dropped() {
    let directory = scratch();
    let staging = |name: &str| {
        let replacement = Replacement::beside(
            &directory.path().join(name),
            Attributes::mode(0o600),
            Existing::Refused,
        )
        .expect("staged");
        own_name(&replacement.staging).is_some()
    };
    assert!(
        !staging("unnamed"),
        "where the file system has unnamed files"
    );
    let refused = super::injected::unnamed_files_refused();
    assert!(staging("named"));
    std::thread::scope(|scope| {
        scope
            .spawn(|| assert!(!staging("another thread's")))
            .join()
            .expect("joined");
    });
    drop(refused);
    assert!(!staging("unnamed again"));
    let crash = super::injected::crash_before(Step::Place);
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                replace(
                    &directory.path().join("other"),
                    Attributes::mode(0o600),
                    Existing::Refused,
                    nothing,
                )
                .expect("another thread's commit runs whole");
            })
            .join()
            .expect("joined");
    });
    let first = replace(
        &directory.path().join("first"),
        Attributes::mode(0o600),
        Existing::Refused,
        nothing,
    );
    assert!(first.is_err(), "the crash asked for");
    replace(
        &directory.path().join("second"),
        Attributes::mode(0o600),
        Existing::Refused,
        nothing,
    )
    .expect("spent by the first");
    drop(crash);
    let crash = super::injected::crash_before(Step::Place);
    drop(crash);
    replace(
        &directory.path().join("third"),
        Attributes::mode(0o600),
        Existing::Refused,
        nothing,
    )
    .expect("dropped before any commit");
    assert!(directory.path().join("third").exists());
    assert!(!directory.path().join("first").exists());
}

/// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: equivalence
/// partitioning -- a name taken, a free one, one in no directory; both
/// stagings, and a file system without `RENAME_NOREPLACE`. Oracle:
/// specification -- the replacement handed back whole where the name
/// is taken, named under the next one, and the kernel's other refusals
/// answered.
#[test]
fn a_name_taken_hands_the_replacement_back_whole() {
    for kernel in [KERNEL, WITHOUT_UNNAMED_FILES, WITHOUT_NOREPLACE] {
        let directory = scratch();
        fs::write(directory.path().join("report.txt"), b"someone's").expect("taken");
        let replacement = Replacement::staged(
            &directory.path().join("report.txt"),
            Attributes::masked(0o644),
            Existing::Refused,
            (kernel, ".atomos-files-"),
        )
        .expect("staged");
        replacement.file().write_all(b"the copy").expect("written");
        let replacement = handed_back(replacement.commit_as(OsStr::new("report.txt")))
            .expect("a taken name hands the replacement back");
        replacement
            .commit_as(OsStr::new("report (copy).txt"))
            .map_err(|_| "uncommitted")
            .expect("named");
        assert_eq!(names(directory.path()), ["report (copy).txt", "report.txt"]);
        assert_eq!(
            fs::read(directory.path().join("report (copy).txt")).expect("read"),
            b"the copy"
        );
        assert_eq!(
            fs::read(directory.path().join("report.txt")).expect("read"),
            b"someone's"
        );
        let replacement = Replacement::staged(
            &directory.path().join("x"),
            Attributes::masked(0o644),
            Existing::Refused,
            (kernel, ".atomos-files-"),
        )
        .expect("staged");
        let error = handed_back(replacement.commit_as(OsStr::new("absent/x")))
            .expect_err("a path, no one name, is refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(names(directory.path()), ["report (copy).txt", "report.txt"]);
    }
    assert_eq!(
        handed_back(Ok(()))
            .map(drop)
            .map_err(|error| error.to_string()),
        Err("committed".to_owned())
    );
}

/// Verifies: REQ-FILE-4. Technique: state transition -- the
/// directory's content at its sync, on a file system without
/// `RENAME_NOREPLACE`, both stagings. Oracle: specification -- the
/// name of the writer's own is gone before the directory is synced, so
/// that its removal is on the disk with the target's name.
#[test]
fn the_fallbacks_own_name_is_gone_before_the_directory_is_synced() {
    thread_local! {
        /// The names the directory held when it was synced.
        static AT_SYNC: RefCell<Vec<Vec<OsString>>> = const { RefCell::new(Vec::new()) };
    }
    let listing = Kernel {
        synced: |file| {
            if file.metadata()?.is_dir() {
                let path = format!("/proc/thread-self/fd/{}", file.as_raw_fd());
                AT_SYNC.with(|at| at.borrow_mut().push(names(Path::new(&path))));
            }
            file.sync_all()
        },
        ..WITHOUT_NOREPLACE
    };
    for kernel in [
        listing,
        Kernel {
            unnamed: KERNEL.unnamed,
            ..listing
        },
    ] {
        let directory = scratch();
        let target = directory.path().join("kept");
        replaced(
            &target,
            b"once",
            Attributes::mode(0o600),
            Existing::Refused,
            kernel,
        )
        .expect("named");
        assert_eq!(AT_SYNC.with(RefCell::take), [["kept"]]);
    }
}

thread_local! {
    /// Where the test's kernel puts what a writer between the
    /// fallback's two calls does.
    static BETWEEN: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
}

/// A file system without `RENAME_NOREPLACE` on which, as the move asks
/// for it, a writer takes the name the move is to take.
const TAKEN_BETWEEN: Kernel = Kernel {
    renamed: |_, _, _, _, flags| {
        // Asked only without replacing: the fallback that follows makes
        // no rename of its own where the name is taken.
        assert_ne!(flags & libc::RENAME_NOREPLACE, 0, "asked to replace");
        BETWEEN.with(|between| {
            let taken = between.borrow().clone().expect("a name to take");
            fs::write(taken, b"another writer's").expect("taken");
        });
        Err(Errno::INVAL)
    },
    ..KERNEL
};

/// A file system without `RENAME_NOREPLACE` on which, between the
/// directory's two calls, a writer puts a file into the one made.
const FILLED_BETWEEN: Kernel = Kernel {
    renamed: |from_at, from, to_at, to, flags| {
        if flags & libc::RENAME_NOREPLACE != 0 {
            return Err(Errno::INVAL);
        }
        BETWEEN.with(|between| {
            let filled = between.borrow().clone().expect("a directory to fill");
            fs::write(filled.join("theirs"), b"another writer's").expect("filled");
        });
        renameat2(from_at, from, to_at, to, flags)
    },
    ..KERNEL
};

/// What `name` in `directory` holds: a file's content, a link's
/// target, a directory's names.
fn held(directory: &Path, name: &str) -> String {
    let path = directory.join(name);
    let metadata = fs::symlink_metadata(&path).expect("there");
    if metadata.is_symlink() {
        format!(
            "a link to {}",
            fs::read_link(&path).expect("read").display()
        )
    } else if metadata.is_dir() {
        format!("a directory of {:?}", names(&path))
    } else {
        String::from_utf8_lossy(&fs::read(&path).expect("read")).into_owned()
    }
}

/// A file, a link and a directory of content in `directory`.
fn movables(directory: &Path) -> [(&'static str, String); 3] {
    fs::write(directory.join("file"), b"a file's").expect("made");
    std::os::unix::fs::symlink("elsewhere", directory.join("link")).expect("made");
    fs::create_dir(directory.join("folder")).expect("made");
    fs::write(directory.join("folder").join("inside"), b"kept").expect("made");
    ["file", "link", "folder"].map(|name| (name, held(directory, name)))
}

/// Verifies: REQ-FILE-4, REQ-FILE-5. Technique: equivalence
/// partitioning -- a file, a link and a directory; a free name and a
/// taken one; replaced and refused; on the disk's file system and on
/// tmpfs, with `RENAME_NOREPLACE` and with a file system that refuses
/// it. Oracle: specification -- what was at the old name is at the new,
/// whole; a taken name refuses the move and both stay as they were.
#[test]
fn a_move_takes_a_free_name_and_refuses_a_taken_one() {
    for place in [scratch(), in_memory()] {
        for kernel in [KERNEL, WITHOUT_NOREPLACE] {
            let directory = tempfile::tempdir_in(place.path()).expect("a directory");
            let at = directory.path();
            let opened = File::open(at).expect("opened");
            for (name, was) in movables(at) {
                let moved_to = format!("{name} moved");
                moved_with(
                    kernel,
                    Name::in_directory(opened.as_fd(), name),
                    Name::path(&at.join(&moved_to)),
                    Existing::Refused,
                )
                .expect("moved");
                assert_eq!(held(at, &moved_to), was, "{name}");
                assert!(fs::symlink_metadata(at.join(name)).is_err(), "{name} stays");
                // A taken name refuses it.
                fs::write(at.join("taken"), b"taken").expect("made");
                let error = moved_with(
                    kernel,
                    Name::in_directory(opened.as_fd(), &moved_to),
                    Name::in_directory(opened.as_fd(), "taken"),
                    Existing::Refused,
                )
                .expect_err("taken");
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{name}");
                assert_eq!(held(at, &moved_to), was, "{name}");
                assert_eq!(held(at, "taken"), "taken", "{name}");
                fs::remove_file(at.join("taken")).expect("removed");
            }
            assert_eq!(
                names(at),
                ["file moved", "folder moved", "link moved"],
                "nothing of the fallback's left"
            );
            // What is not there is not moved.
            let error = moved_with(
                kernel,
                Name::path(&at.join("absent")),
                Name::path(&at.join("anywhere")),
                Existing::Refused,
            )
            .expect_err("absent");
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
    }
    // Replaced, a file is renamed over another, as rename(2) moves.
    let directory = scratch();
    let at = directory.path();
    fs::write(at.join("old"), b"old").expect("made");
    fs::write(at.join("new"), b"new").expect("made");
    moved(
        Name::path(&at.join("new")),
        Name::path(&at.join("old")),
        Existing::Replaced,
    )
    .expect("moved");
    assert_eq!(names(at), ["old"]);
    assert_eq!(held(at, "old"), "new");
}

/// Verifies: REQ-FILE-6, REQ-FILE-8. Technique: equivalence
/// partitioning -- each pair of a file, a link and a directory, in one
/// directory and across two, on the disk's file system and on tmpfs.
/// Oracle: specification -- rename(2), `RENAME_EXCHANGE`: what each
/// name held is at the other's, nothing else in either directory
/// changed.
#[test]
fn two_names_exchange_what_they_hold() {
    for place in [scratch(), in_memory()] {
        let directory = tempfile::tempdir_in(place.path()).expect("a directory");
        let at = directory.path();
        let held_before = movables(at);
        for ((one, held_one), (other, held_other)) in [
            (&held_before[0], &held_before[1]),
            (&held_before[1], &held_before[2]),
            (&held_before[2], &held_before[0]),
        ] {
            exchanged(Name::path(&at.join(one)), Name::path(&at.join(other))).expect("exchanged");
            assert_eq!(&held(at, one), held_other);
            assert_eq!(&held(at, other), held_one);
            // Again, and each is back.
            exchanged(Name::path(&at.join(one)), Name::path(&at.join(other))).expect("exchanged");
            assert_eq!(&held(at, one), held_one);
        }
        assert_eq!(names(at), ["file", "folder", "link"]);
        // Across two directories, each named in its open directory.
        let beside = tempfile::tempdir_in(place.path()).expect("a directory");
        fs::write(beside.path().join("there"), b"from beside").expect("made");
        let (here, there) = (
            File::open(at).expect("opened"),
            File::open(beside.path()).expect("opened"),
        );
        exchanged(
            Name::in_directory(here.as_fd(), "file"),
            Name::in_directory(there.as_fd(), "there"),
        )
        .expect("exchanged");
        assert_eq!(held(at, "file"), "from beside");
        assert_eq!(held(beside.path(), "there"), "a file's");
    }
}

/// Verifies: REQ-FILE-6, REQ-FILE-8. Technique: equivalence
/// partitioning -- the second name free, the first name free, the two
/// on different file systems. Oracle: specification -- rename(2),
/// `RENAME_EXCHANGE`: `ENOENT` where either name holds nothing, `EXDEV`
/// across file systems, and what each held stays at its name.
#[test]
fn an_exchange_with_a_name_that_holds_nothing_is_refused_and_changes_nothing() {
    let directory = scratch();
    let at = directory.path();
    fs::write(at.join("file"), b"kept").expect("made");
    for (one, other) in [("file", "absent"), ("absent", "file")] {
        let error = exchanged(Name::path(&at.join(one)), Name::path(&at.join(other)))
            .expect_err("nothing to exchange with");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(names(at), ["file"]);
        assert_eq!(held(at, "file"), "kept");
    }
    // Across two file systems, the disk's and tmpfs, in either order.
    let memory = in_memory();
    let there = memory.path().join("there");
    fs::write(&there, b"in memory").expect("made");
    for (one, other) in [
        (at.join("file"), there.clone()),
        (there.clone(), at.join("file")),
    ] {
        let error = exchanged(Name::path(&one), Name::path(&other))
            .expect_err("no rename joins two file systems");
        assert_eq!(error.kind(), io::ErrorKind::CrossesDevices);
        assert_eq!(held(at, "file"), "kept");
        assert_eq!(held(memory.path(), "there"), "in memory");
    }
    // A name no C string holds is refused before the kernel is asked.
    for (one, other) in [("fi\0le", "file"), ("file", "fi\0le")] {
        let error =
            exchanged(Name::path(&at.join(one)), Name::path(&at.join(other))).expect_err("no name");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    assert_eq!(held(at, "file"), "kept");
}

/// Verifies: REQ-FILE-8. Technique: fault injection -- a file system
/// whose rename refuses `RENAME_EXCHANGE`, each pair of a file, a link
/// and a directory. Oracle: specification -- rename(2): `EINVAL` for a
/// flag the file system does not take, said as
/// [`io::ErrorKind::InvalidInput`], and no other way tried: both names
/// hold what they held.
#[test]
fn a_file_system_that_cannot_exchange_is_said_and_nothing_changes() {
    let directory = scratch();
    let at = directory.path();
    let held_before = movables(at);
    for ((one, held_one), (other, held_other)) in [
        (&held_before[0], &held_before[1]),
        (&held_before[1], &held_before[2]),
        (&held_before[2], &held_before[0]),
    ] {
        let error = exchanged_with(
            WITHOUT_EXCHANGE,
            Name::path(&at.join(one)),
            Name::path(&at.join(other)),
        )
        .expect_err("no exchange there");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(&held(at, one), held_one);
        assert_eq!(&held(at, other), held_other);
    }
    assert_eq!(names(at), ["file", "folder", "link"]);
}

/// Verifies: REQ-FILE-4, REQ-FILE-5. Technique: fault injection -- on
/// a file system that refuses `RENAME_NOREPLACE`, on the disk's file
/// system and on tmpfs, another writer takes the name between the
/// move's asking and its fallback, and fills the directory the fallback
/// made before it is renamed over. Oracle: specification -- the move
/// refused, the other writer's file whole, and what was to be moved at
/// its old name.
#[test]
fn a_name_taken_between_the_fallbacks_calls_is_refused() {
    for place in [scratch(), in_memory()] {
        let directory = tempfile::tempdir_in(place.path()).expect("a directory");
        let at = directory.path();
        let opened = File::open(at).expect("opened");
        for (name, was) in movables(at) {
            let to = format!("{name} moved");
            BETWEEN.with(|between| *between.borrow_mut() = Some(at.join(&to)));
            let error = moved_with(
                TAKEN_BETWEEN,
                Name::in_directory(opened.as_fd(), name),
                Name::in_directory(opened.as_fd(), &to),
                Existing::Refused,
            )
            .expect_err("taken between");
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{name}");
            assert_eq!(held(at, &to), "another writer's", "{name}");
            assert_eq!(held(at, name), was, "{name}");
            fs::remove_file(at.join(&to)).expect("removed");
        }
        // The directory the fallback made, filled before the rename
        // over it: the rename fails, and the other writer's file stays.
        BETWEEN.with(|between| *between.borrow_mut() = Some(at.join("folder moved")));
        let error = moved_with(
            FILLED_BETWEEN,
            Name::in_directory(opened.as_fd(), "folder"),
            Name::in_directory(opened.as_fd(), "folder moved"),
            Existing::Refused,
        )
        .expect_err("filled between");
        // Taken, as the flag says it: the file system answers EEXIST
        // or ENOTEMPTY, POSIX allowing either, tmpfs the second.
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(held(at, "folder"), "a directory of [\"inside\"]");
        assert_eq!(held(at, "folder moved"), "a directory of [\"theirs\"]");
        // An empty one the fallback made is taken away again where the
        // rename fails.
        let refusing = Kernel {
            renamed: |_, _, _, _, flags| {
                Err(if flags & libc::RENAME_NOREPLACE == 0 {
                    Errno::ACCESS
                } else {
                    Errno::INVAL
                })
            },
            ..KERNEL
        };
        let error = moved_with(
            refusing,
            Name::in_directory(opened.as_fd(), "folder"),
            Name::in_directory(opened.as_fd(), "folder again"),
            Existing::Refused,
        )
        .expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!at.join("folder again").exists());
        assert_eq!(held(at, "folder"), "a directory of [\"inside\"]");
    }
}

/// Verifies: REQ-FILE-4. Technique: equivalence partitioning -- a file
/// and a link; over a file and onto a free name; a name of the moving
/// prefix an earlier move left, a file and a directory; a rename that
/// fails after the link. Oracle: specification -- what was at `from` is
/// at `to`, the same inode, `from` gone and no moving name left; a
/// failure leaves `from` and `to` as they were and nothing a later move
/// trips on.
#[test]
fn a_move_across_directories_links_renames_within_and_leaves_no_moving_name() {
    let place = scratch();
    let (staged, tree) = (place.path().join("staged"), place.path().join("tree"));
    fs::create_dir(&staged).expect("made");
    fs::create_dir(&tree).expect("made");
    // A file over a file there, keeping its inode.
    fs::write(staged.join("file"), b"new").expect("made");
    fs::write(tree.join("file"), b"old").expect("made");
    let inode = fs::metadata(staged.join("file")).expect("there").ino();
    moved_across(&staged.join("file"), &tree.join("file")).expect("moved");
    assert_eq!(fs::read(tree.join("file")).expect("read"), b"new");
    assert_eq!(fs::metadata(tree.join("file")).expect("there").ino(), inode);
    // A link onto a free name.
    std::os::unix::fs::symlink("elsewhere", staged.join("link")).expect("made");
    moved_across(&staged.join("link"), &tree.join("link")).expect("moved");
    assert_eq!(held(&tree, "link"), "a link to elsewhere");
    assert!(names(&staged).is_empty(), "{:?}", names(&staged));
    assert_eq!(names(&tree), ["file", "link"]);
    // A moving name an earlier move left is taken away first.
    fs::write(staged.join("file"), b"newer").expect("made");
    fs::write(tree.join(moving_name(OsStr::new("file"))), b"left").expect("left");
    moved_across(&staged.join("file"), &tree.join("file")).expect("moved");
    assert_eq!(fs::read(tree.join("file")).expect("read"), b"newer");
    assert_eq!(names(&tree), ["file", "link"]);
    // A rename that fails after the link: both as they were, and no
    // moving name left for the next move to meet.
    fs::write(staged.join("file"), b"newest").expect("made");
    let refusing = Kernel {
        renamed: |_, _, _, _, _| Err(Errno::ACCESS),
        ..KERNEL
    };
    let error =
        moved_across_with(refusing, &staged.join("file"), &tree.join("file")).expect_err("refused");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(fs::read(staged.join("file")).expect("read"), b"newest");
    assert_eq!(fs::read(tree.join("file")).expect("read"), b"newer");
    assert_eq!(names(&tree), ["file", "link"]);
    moved_across(&staged.join("file"), &tree.join("file")).expect("moved");
    assert_eq!(fs::read(tree.join("file")).expect("read"), b"newest");
    // A moving name that is a directory cannot be taken away: refused,
    // both as they were.
    fs::write(staged.join("file"), b"last").expect("made");
    fs::create_dir(tree.join(moving_name(OsStr::new("file")))).expect("in the way");
    let error = moved_across(&staged.join("file"), &tree.join("file")).expect_err("refused");
    assert_eq!(error.raw_os_error(), Some(libc::EISDIR));
    assert_eq!(fs::read(staged.join("file")).expect("read"), b"last");
    assert_eq!(fs::read(tree.join("file")).expect("read"), b"newest");
    // Nothing at `from`: refused, `to` as it was.
    fs::remove_dir(tree.join(moving_name(OsStr::new("file")))).expect("taken away");
    let error = moved_across(&staged.join("gone"), &tree.join("file")).expect_err("refused");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(names(&tree), ["file", "link"]);
}

/// Verifies: REQ-FILE-4. Technique: boundary value analysis -- a target
/// name of 1, 247, 248 and 255 bytes, the last the most a name may have
/// (`NAME_MAX`). Oracle: specification (archreview-r143 R143-8) -- each is
/// moved, as its moving name has one length whatever the target's, and
/// the same target's moving name is the same at each move.
#[test]
fn a_move_across_directories_takes_a_target_name_of_any_length() {
    let place = scratch();
    let (staged, tree) = (place.path().join("staged"), place.path().join("tree"));
    fs::create_dir(&staged).expect("made");
    fs::create_dir(&tree).expect("made");
    for length in [1, 247, 248, 255] {
        let name = "n".repeat(length);
        fs::write(staged.join(&name), name.as_bytes()).expect("made");
        moved_across(&staged.join(&name), &tree.join(&name)).expect("moved");
        assert_eq!(fs::read(tree.join(&name)).expect("read"), name.as_bytes());
        let moving = moving_name(OsStr::new(&name));
        assert_eq!(moving.len(), MOVING_PREFIX.len() + 16, "{length}");
        assert_eq!(moving, moving_name(OsStr::new(&name)));
    }
    assert_ne!(moving_name(OsStr::new("a")), moving_name(OsStr::new("b")));
    assert_eq!(names(&tree).len(), 4);
}

/// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- one name,
/// none, `.`, `..`, a name with a `/` beneath and one above, given to a
/// replacement in a directory, to `commit_as` and to `commit_in`. Oracle:
/// specification (archreview-r143 R143-8) -- each but the one name is
/// refused as invalid input, nothing named outside the directory or
/// beneath it, and no staged file left.
#[test]
fn a_replacement_in_a_directory_takes_one_name_and_refuses_a_path() {
    let place = scratch();
    let inner = place.path().join("inner");
    fs::create_dir(&inner).expect("made");
    fs::create_dir(inner.join("below")).expect("made");
    let directory = File::open(&inner).expect("opened");
    let given = (Attributes::mode(0o600), Existing::Replaced);
    let refused = ["", ".", "..", "below/file", "../file", "/file"];
    for name in refused {
        assert_eq!(
            one_name(OsStr::new(name)).expect_err(name).kind(),
            io::ErrorKind::InvalidInput
        );
        let made = Replacement::in_directory(directory.as_fd(), OsStr::new(name), given, ".kept-");
        assert_eq!(
            made.expect_err(name).kind(),
            io::ErrorKind::InvalidInput,
            "{name}"
        );
        let replacement =
            Replacement::in_directory(directory.as_fd(), OsStr::new("file"), given, ".kept-")
                .expect("one name");
        let Err(Uncommitted::Failed(error)) = replacement.commit_as(OsStr::new(name)) else {
            panic!("{name}: committed as a path");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}");
        let mut batch = Batch::new();
        let batched = batch
            .replacement_in(directory.as_fd(), OsStr::new("file"), given, ".kept-")
            .expect("one name");
        let synced = batch.synced().expect("synced");
        let Err(Uncommitted::Failed(error)) = batched.commit_in(&synced, OsStr::new(name)) else {
            panic!("{name}: committed in its batch as a path");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}");
    }
    assert_eq!(names(&inner), ["below"]);
    assert_eq!(names(&inner.join("below")), Vec::<OsString>::new());
    assert_eq!(names(place.path()), ["inner"]);
    let replacement =
        Replacement::in_directory(directory.as_fd(), OsStr::new("file"), given, ".kept-")
            .expect("one name");
    replacement
        .commit_as(OsStr::new("file"))
        .map_err(|_| ())
        .expect("named");
    assert_eq!(names(&inner), ["below", "file"]);
}

/// The call of a replacement the class test fails, and how.
#[derive(Debug, Clone, Copy)]
struct Fault {
    /// Which call fails, counted from 1 in the order they are asked.
    at: usize,
    /// What it answers.
    errno: Errno,
    /// Whether every call after it fails alike: a disk full or gone for
    /// good, rather than once.
    persists: bool,
}

thread_local! {
    /// The fault [`INJECTING`] makes for this thread's test, where it
    /// makes one.
    static FAULT: Cell<Option<Fault>> = const { Cell::new(None) };
    /// The calls [`INJECTING`] was asked since the fault was set.
    static ASKED: Cell<usize> = const { Cell::new(0) };
    /// The call the fault was met at, where it was met.
    static MET: Cell<Option<&'static str>> = const { Cell::new(None) };
    /// The kernel [`INJECTING`] asks where it fails nothing: the file
    /// system the test's replacement lies on.
    static BENEATH: Cell<Kernel> = const { Cell::new(GIVING) };
}

/// The next call, `call`, counted, and failed where [`FAULT`] says.
fn asked(call: &'static str) -> Result<(), Errno> {
    let count = ASKED.get() + 1;
    ASKED.set(count);
    match FAULT.get() {
        Some(fault) if count == fault.at => {
            MET.set(Some(call));
            Err(fault.errno)
        }
        Some(fault) if fault.persists && count > fault.at => Err(fault.errno),
        _ => Ok(()),
    }
}

/// A kernel whose every call is counted, and failed where [`FAULT`]
/// says; one not failed is asked of [`BENEATH`].
const INJECTING: Kernel = Kernel {
    unnamed: |directory, mode| {
        asked("open(O_TMPFILE)")?;
        (BENEATH.get().unnamed)(directory, mode)
    },
    descriptors: KERNEL.descriptors,
    renamed: |from_at, from, to_at, to, flags| {
        asked(if flags & libc::RENAME_NOREPLACE == 0 {
            "renameat2"
        } else {
            "renameat2(RENAME_NOREPLACE)"
        })?;
        (BENEATH.get().renamed)(from_at, from, to_at, to, flags)
    },
    unlinked: |at, path, flags| {
        asked("unlinkat")?;
        (BENEATH.get().unlinked)(at, path, flags)
    },
    synced: |file| {
        asked(if file.metadata()?.is_dir() {
            "fsync(directory)"
        } else {
            "fsync(file)"
        })?;
        (BENEATH.get().synced)(file)
    },
    synced_whole: |directory| {
        asked("syncfs")?;
        (BENEATH.get().synced_whole)(directory)
    },
    file_system: |directory| {
        asked("fstatfs")?;
        (BENEATH.get().file_system)(directory)
    },
    owned: |file, user, group| {
        asked("fchown")?;
        (BENEATH.get().owned)(file, user, group)
    },
};

/// The kernel, answering the owner's call as it answers a writer that
/// may give files away, without giving the file away: the call reached
/// by a test that does not run as root.
const GIVING: Kernel = Kernel {
    owned: |_, _, _| Ok(()),
    ..KERNEL
};

/// The file systems the class test's replacements lie on, each by how it
/// stages, names and syncs: unnamed files; none, which stages under a
/// name of its own; none and no `RENAME_NOREPLACE` either, which names by
/// the fallback (NFS, 9p); FAT, which syncs the file again under its name;
/// and FUSE, which names by the fallback and syncs each file of a batch.
const LYING_ON: [(&str, Kernel); 5] = [
    ("unnamed files", GIVING),
    (
        "no unnamed files",
        Kernel {
            unnamed: WITHOUT_UNNAMED_FILES.unnamed,
            ..GIVING
        },
    ),
    (
        "no RENAME_NOREPLACE",
        Kernel {
            unnamed: WITHOUT_NOREPLACE.unnamed,
            renamed: WITHOUT_NOREPLACE.renamed,
            ..GIVING
        },
    ),
    (
        "FAT",
        Kernel {
            unnamed: WITHOUT_UNNAMED_FILES.unnamed,
            file_system: |_| Ok(MSDOS_SUPER_MAGIC),
            ..GIVING
        },
    ),
    (
        "FUSE",
        Kernel {
            unnamed: WITHOUT_NOREPLACE.unnamed,
            renamed: WITHOUT_NOREPLACE.renamed,
            file_system: |_| Ok(FUSE_SUPER_MAGIC),
            ..GIVING
        },
    ),
];

/// What the class test's replacements in `directory` are given: a mode
/// the umask would change, and the directory's user with a group the file
/// is not made with, so that the owner's call and the mode's are each
/// made.
fn given(directory: &Path) -> Result<Attributes, io::Error> {
    let status = fs::metadata(directory)?;
    Ok(Attributes {
        permissions: Permissions::Exactly(0o640),
        owner: Owner::Of {
            user: status.uid(),
            group: status.gid().wrapping_add(1),
        },
    })
}

/// `content` written into `file` -- its first half, the write asked of
/// [`INJECTING`] as a call of its own, and the rest -- so that a write
/// failed leaves a file cut short.
fn written_through(mut file: &File, content: &[u8]) -> Result<(), io::Error> {
    let (first, rest) = content.split_at(content.len() / 2);
    file.write_all(first)?;
    asked("write")?;
    file.write_all(rest)
}

/// `content` put at `target` through [`INJECTING`]: by itself, or as one
/// of a batch, whose replacement a taken name hands back and which is
/// then dropped.
fn replaced_through(
    target: &Path,
    content: &[u8],
    existing: Existing,
    batched: bool,
) -> Result<(), io::Error> {
    let given = given(directory_of(target))?;
    if !batched {
        let replacement = staged(target, given, existing, INJECTING)?;
        written_through(replacement.file(), content)?;
        return replacement.commit();
    }
    let directory = File::open(directory_of(target))?;
    let name = target.file_name().unwrap_or_default();
    let mut batch = Batch::asking(INJECTING);
    let replacement =
        batch.replacement_in(directory.as_fd(), name, (given, existing), STAGING_PREFIX)?;
    written_through(replacement.file(), content)?;
    let synced = batch.synced()?;
    match replacement.commit_in(&synced, name) {
        Ok(()) => Ok(()),
        Err(Uncommitted::Taken(replacement)) => {
            drop(replacement);
            Err(io::ErrorKind::AlreadyExists.into())
        }
        Err(Uncommitted::Failed(error)) => Err(error),
    }
}

/// Whether `error` or a cause under it is the kernel's `errno`.
fn carries(error: &io::Error, errno: Errno) -> bool {
    let raw = Some(errno.raw_os_error());
    let mut cause: Option<&(dyn std::error::Error + 'static)> = error.source();
    let mut found = error.raw_os_error() == raw;
    while let Some(inner) = cause {
        found |= inner
            .downcast_ref::<io::Error>()
            .is_some_and(|inner| inner.raw_os_error() == raw);
        cause = inner.source();
    }
    found
}

/// The most calls of one replacement the class test fails in turn: one
/// that still meets its failure past it asks without end. The bound is
/// some three times the nine calls of the longest case, one of a batch on
/// FUSE.
const CALLS_BOUND: usize = 32;

/// The old content of the class test's target.
const OLD: &[u8] = b"the old content, whole";

/// The new content the class test's replacement writes.
const NEW: &[u8] = b"the new content, whole, and longer than the old";

/// The content of the replacement after it, the failure lifted.
const NEXT: &[u8] = b"the next replacement's";

/// One case of the class test.
#[derive(Debug, Clone, Copy)]
struct Case {
    /// What the failed call answers.
    errno: Errno,
    /// Whether every call after it fails alike.
    persists: bool,
    /// Whether the target holds an old content.
    old: bool,
    /// What happens to a file at the target's name.
    existing: Existing,
    /// Whether the replacement is one of a batch.
    batched: bool,
}

/// Every case of the class test on one file system.
fn cases() -> impl Iterator<Item = Case> {
    [Errno::NOSPC, Errno::IO].into_iter().flat_map(|errno| {
        [false, true].into_iter().flat_map(move |persists| {
            [true, false].into_iter().flat_map(move |old| {
                [Existing::Replaced, Existing::Refused]
                    .into_iter()
                    .flat_map(move |existing| {
                        [false, true].map(move |batched| Case {
                            errno,
                            persists,
                            old,
                            existing,
                            batched,
                        })
                    })
            })
        })
    })
}

/// The names in `directory` but the class test's target's, each taken
/// away so that the next call failed starts from the target alone.
fn others_cleared(directory: &Path) -> Vec<OsString> {
    let others: Vec<OsString> = names(directory)
        .into_iter()
        .filter(|name| name != "kept")
        .collect();
    for name in &others {
        fs::remove_file(directory.join(name)).expect("cleared");
    }
    others
}

/// The class test's `case` run in `directory` with its `at`-th call
/// failed: what is wrong after it, and the call the failure was met at,
/// where it was.
fn failed_at(
    directory: &Path,
    at: usize,
    Case {
        errno,
        persists,
        old,
        existing,
        batched,
    }: Case,
) -> (Vec<String>, Option<&'static str>) {
    let target = directory.join("kept");
    if old {
        fs::write(&target, OLD).expect("the old content");
    } else if target.exists() {
        fs::remove_file(&target).expect("no target");
    }
    FAULT.set(Some(Fault {
        at,
        errno,
        persists,
    }));
    ASKED.set(0);
    MET.set(None);
    let result = replaced_through(&target, NEW, existing, batched);
    FAULT.set(None);
    let met = MET.take();
    let held = fs::read(&target).ok();
    let shown = held.as_deref().map(String::from_utf8_lossy);
    let mut wrong = Vec::new();
    match (&result, met) {
        (Ok(()), Some(call)) => wrong.push(format!("{call} failed, and the commit succeeded")),
        (Ok(()), None) => {
            if held.as_deref() != Some(NEW) {
                wrong.push(format!("committed, the target {shown:?}"));
            }
        }
        (Err(error), met) => {
            // The new content where the commit says it is in place, else
            // the target as it was.
            let in_place = Unflushed::is(error);
            let expected = if in_place {
                Some(NEW)
            } else {
                old.then_some(OLD)
            };
            if held.as_deref() != expected {
                wrong.push(format!(
                    "{error:?} (in place: {in_place}), the target {shown:?}"
                ));
            }
            let taken = existing == Existing::Refused
                && old
                && error.kind() == io::ErrorKind::AlreadyExists;
            match met {
                Some(call) if !carries(error, errno) => {
                    wrong.push(format!("{call} failed, said as {error:?}"));
                }
                None if !taken => wrong.push(format!("failed with nothing failed: {error:?}")),
                _ => {}
            }
        }
    }
    // The new content, wherever it is in place, has its mode.
    let mode = fs::metadata(&target)
        .map(|status| status.mode() & 0o7777)
        .ok();
    if held.as_deref() == Some(NEW) && mode != Some(0o640) {
        wrong.push(format!("the new content of mode {mode:?}"));
    }
    let left = others_cleared(directory);
    if !left.is_empty() {
        wrong.push(format!("left in the directory: {left:?}"));
    }
    match replaced_through(&target, NEXT, Existing::Replaced, batched) {
        Ok(()) if fs::read(&target).ok().as_deref() == Some(NEXT) => {}
        next => wrong.push(format!("the next replacement: {next:?}")),
    }
    let left = others_cleared(directory);
    if !left.is_empty() {
        wrong.push(format!("left after the next: {left:?}"));
    }
    (wrong, met)
}

/// Verifies: REQ-FILE-4, REQ-FILE-1. Technique: fault-injection -- each
/// call of the replacement's [`Kernel`] seam and the content's write
/// failed in turn, the n-th for n = 1, 2, ... until a replacement runs
/// whole without meeting the failure (bounded by [`CALLS_BOUND`]): once,
/// and from then on; `ENOSPC` and `EIO`; on each file system of
/// [`LYING_ON`], the fallback of one without `RENAME_NOREPLACE` and the
/// calls after it among them; over an old target and none; replaced and
/// refused; by itself and batched. The calls outside the seam -- the named
/// staging's `openat(2)`, the `linkat(2)` of an unnamed file and of the
/// fallback, the `unlinkat(2)` of a dropped replacement's own name, and
/// `fchmod(2)` and `fstat(2)` -- are failed by the N-th system call layer
/// of the writers' tests (roadmap M0.702). Oracle: specification -- after
/// each, the failure lifted: the target as it was, or the new content
/// whole, with its mode, where the commit succeeded or says it in place
/// ([`Unflushed`]); the error carrying what the kernel answered; no name
/// of the replacement's own in the directory; the next replacement whole,
/// leaving nothing; and every call of the seam failed. Escape: ESC-54.
#[test]
fn a_replacement_failed_at_any_call_leaves_the_target_whole_and_nothing_of_its_own() {
    let mut wrong: Vec<String> = Vec::new();
    let mut failed = std::collections::BTreeSet::new();
    for (lying_on, beneath) in LYING_ON {
        BENEATH.set(beneath);
        for case in cases() {
            let directory = scratch();
            let ended =
                (1..=CALLS_BOUND).find(|&at| {
                    let (faults, met) = failed_at(directory.path(), at, case);
                    wrong.extend(faults.into_iter().map(|fault| {
                        format!("{lying_on}, {case:?}, call {at} ({met:?}): {fault}")
                    }));
                    failed.extend(met);
                    met.is_none()
                });
            if ended.is_none() {
                wrong.push(format!("{lying_on}, {case:?}: met at call {CALLS_BOUND}"));
            }
        }
    }
    BENEATH.set(GIVING);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(
        failed.into_iter().collect::<Vec<_>>(),
        [
            "fchown",
            "fstatfs",
            "fsync(directory)",
            "fsync(file)",
            "open(O_TMPFILE)",
            "renameat2",
            "renameat2(RENAME_NOREPLACE)",
            "syncfs",
            "unlinkat",
            "write",
        ]
    );
}

proptest! {
    // Each case writes, syncs and names a file, and syncs its
    // directory, up to five times: a few dozen cover the sequences as
    // well as the tier's count would, at a fraction of the disk's time.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: property --
    /// replacements of generated contents in sequence. Oracle: the
    /// invariant -- the file holds the last content committed, whole,
    /// and its directory its name alone.
    #[test]
    fn the_file_holds_the_last_content_committed_whole(
        contents in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..8192), 1..6),
        unnamed in prop::bool::ANY,
    ) {
        let kernel = if unnamed { KERNEL } else { WITHOUT_UNNAMED_FILES };
        let directory = scratch();
        let target = directory.path().join("sequence");
        for content in &contents {
            replaced(&target, content, Attributes::mode(0o600), Existing::Replaced, kernel)
                .expect("replaced");
            assert_eq!(&fs::read(&target).expect("read"), content);
        }
        assert_eq!(names(directory.path()), ["sequence"]);
    }
}

/// The names in `directory`, in order.
fn named_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// A directory to make unnamed files in, and one to name them in.
fn two_directories() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let top = tempfile::tempdir().expect("a directory of the test's own");
    let (made, kept) = (top.path().join("staging"), top.path().join("ab"));
    fs::create_dir_all(&made).expect("made");
    fs::create_dir_all(&kept).expect("made");
    (top, made, kept)
}

/// Verifies: REQ-FILE-7. Technique: partition -- a kernel that makes
/// unnamed files and one that does not. Oracle: specification -- the
/// file made in one directory is the one named in the other, whole,
/// and nothing else is left in either.
#[test]
fn an_unnamed_file_is_named_in_another_directory_whole_and_leaves_nothing_behind() {
    for (kernel, unnamed) in [(KERNEL, true), (WITHOUT_UNNAMED_FILES, false)] {
        let (_top, made, kept) = two_directories();
        let made_file = Staged::made(&made, 0o644, (kernel, "writing-")).expect("made");
        let inode = made_file.file().metadata().expect("its file").ino();
        let staged = named_in(&made);
        made_file.file().write_all(b"whole").expect("written");
        let target = kept.join("abcd");
        made_file.named(&target, Existing::Replaced).expect("named");
        assert_eq!(fs::read(&target).expect("read"), b"whole");
        assert_eq!(
            fs::metadata(&target).expect("there").ino(),
            inode,
            "the file written"
        );
        assert_eq!(
            named_in(&made),
            Vec::<String>::new(),
            "nothing left where it was made"
        );
        assert_eq!(named_in(&kept), ["abcd"]);
        // Unnamed where the file system has unnamed files; else under a
        // name of its own, its caller's prefix first.
        assert_eq!(
            staged
                .iter()
                .map(|name| name.starts_with("writing-"))
                .collect::<Vec<_>>(),
            if unnamed { Vec::new() } else { vec![true] }
        );
    }
}

/// Verifies: REQ-FILE-7, REQ-FILE-6. Technique: partition,
/// decision-table -- both stagings, a name taken, replaced or refused. Oracle:
/// specification -- the target holds the new content or, refused, its
/// old, and no name of the file's own is left.
#[test]
fn a_name_taken_is_replaced_within_its_directory_or_refused() {
    for kernel in STAGINGS {
        let (_top, made, kept) = two_directories();
        let target = kept.join("abcd");
        fs::write(&target, b"cut sh").expect("a file a crash left");
        let unnamed = Staged::made(&made, 0o644, (kernel, "writing-")).expect("made");
        unnamed.file().write_all(b"refused").expect("written");
        let refused = unnamed
            .named(&target, Existing::Refused)
            .expect_err("taken");
        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).expect("read"), b"cut sh");
        let unnamed = Staged::made(&made, 0o644, (kernel, "writing-")).expect("made");
        unnamed.file().write_all(b"whole").expect("written");
        unnamed
            .named(&target, Existing::Replaced)
            .expect("replaced");
        assert_eq!(fs::read(&target).expect("read"), b"whole");
        assert_eq!(
            named_in(&kept),
            ["abcd"],
            "no name of its own left beside it"
        );
        assert_eq!(named_in(&made), Vec::<String>::new());
    }
}

/// Verifies: REQ-FILE-7. Technique: partition, decision-table -- a
/// file made beside its name, the name free, taken and replaced, taken
/// and refused, and dropped. Oracle: specification -- the name holds
/// the whole file or, refused, what it held, and no name of the
/// file's own is left in the directory.
#[test]
fn a_file_made_beside_its_name_is_renamed_within_its_directory() {
    let (_top, _made, kept) = two_directories();
    let target = kept.join("abcd");
    let beside = Staged::beside(&kept, 0o644, "writing-").expect("made");
    assert_eq!(named_in(&kept).len(), 1, "under a name of its own");
    assert!(named_in(&kept)[0].starts_with("writing-"));
    beside.file().write_all(b"whole").expect("written");
    beside.named(&target, Existing::Refused).expect("named");
    assert_eq!(fs::read(&target).expect("read"), b"whole");
    assert_eq!(named_in(&kept), ["abcd"]);
    let refused = Staged::beside(&kept, 0o644, "writing-").expect("made");
    refused.file().write_all(b"other").expect("written");
    let error = refused
        .named(&target, Existing::Refused)
        .expect_err("taken");
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&target).expect("read"), b"whole");
    assert_eq!(named_in(&kept), ["abcd"], "its own name taken away");
    let replacing = Staged::beside(&kept, 0o644, "writing-").expect("made");
    replacing.file().write_all(b"again").expect("written");
    replacing
        .named(&target, Existing::Replaced)
        .expect("replaced");
    assert_eq!(fs::read(&target).expect("read"), b"again");
    assert_eq!(named_in(&kept), ["abcd"]);
    drop(Staged::beside(&kept, 0o644, "writing-").expect("made"));
    assert_eq!(named_in(&kept), ["abcd"], "dropped, and gone");
    let error =
        Staged::beside(&kept.join("none"), 0o644, "writing-").expect_err("made in no directory");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

/// Verifies: REQ-FILE-7. Technique: partition -- the directory a link
/// to another. Oracle: specification -- nothing is made through it, so
/// that a caller that refuses links need not look first.
#[test]
fn a_file_is_never_made_beside_its_name_through_a_linked_directory() {
    let (top, _made, kept) = two_directories();
    let linked = top.path().join("linked");
    std::os::unix::fs::symlink(&kept, &linked).expect("a link");
    let error = Staged::beside(&linked, 0o644, "writing-").expect_err("made through a link");
    // The kernel refuses a link where a directory alone is asked for
    // before it would refuse it as a link (do_open: O_DIRECTORY).
    assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
    assert_eq!(named_in(&kept), Vec::<String>::new());
}

/// Verifies: REQ-FILE-7. Technique: partition -- both stagings, the
/// file dropped unnamed. Oracle: specification -- nothing is left.
#[test]
fn an_unnamed_file_dropped_before_it_is_named_is_gone() {
    for kernel in STAGINGS {
        let (_top, made, _kept) = two_directories();
        let unnamed = Staged::made(&made, 0o644, (kernel, "writing-")).expect("made");
        unnamed.file().write_all(b"half").expect("written");
        drop(unnamed);
        assert_eq!(named_in(&made), Vec::<String>::new());
    }
}

/// Verifies: REQ-FILE-7. Technique: fault injection -- the rename over
/// a name taken fails. Oracle: specification -- the target as it was,
/// and the file's own name taken away.
#[test]
fn a_replacement_that_fails_takes_its_own_name_away_and_leaves_the_target() {
    let (_top, made, kept) = two_directories();
    let target = kept.join("abcd");
    fs::write(&target, b"old").expect("there");
    let failing = Kernel {
        renamed: |_, _, _, _, _| Err(Errno::IO),
        ..KERNEL
    };
    let unnamed = Staged::made(&made, 0o644, (failing, "writing-")).expect("made");
    unnamed.file().write_all(b"new").expect("written");
    let failed = unnamed
        .named(&target, Existing::Replaced)
        .expect_err("the rename fails");
    assert_eq!(failed.raw_os_error(), Some(libc::EIO));
    assert_eq!(fs::read(&target).expect("read"), b"old");
    assert_eq!(named_in(&kept), ["abcd"]);
    assert!(
        Staged::in_directory(&made.join("nowhere"), 0o644, "writing-").is_err(),
        "no directory to make it in"
    );
}
