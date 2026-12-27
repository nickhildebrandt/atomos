// SPDX-License-Identifier: Apache-2.0

//! `atomos-backup mark <pool>`: the directory of each dataset's moment
//! marker made once, where no account can rename, replace or fill it --
//! run by the pool's mark unit as the snapshots' account, which reaches
//! past the dataset's root's permissions (`CAP_DAC_OVERRIDE`) and may mark
//! a file immutable (`CAP_LINUX_IMMUTABLE`), right before each snapshot.
//!
//! **Why immutable.** A dataset's root is its service's own where the
//! dataset is that service's state directory (decision 0094: mounted at
//! the path the service knows, its owner at its root, nothing between),
//! and the owner of a directory renames whatever stands in it: a service
//! that moved the marker's directory away while its snapshot was taken
//! would make the snapshot carry no marker, and its restore be refused
//! (attack-r5-1). An immutable directory is renamed, removed and changed
//! by nobody -- root neither -- until a holder of `CAP_LINUX_IMMUTABLE`
//! takes the flag away, and no service holds it. Inside it the marker,
//! the snapshots' account's own file, which the snapshot writes in place
//! (`O_TRUNC`, no entry made) at each moment: it lies inside the encrypted
//! dataset, under ZFS's MACs with the data, which is what a restore needs
//! of it.
//!
//! Made once: a directory there that is the snapshots' account's is the
//! backup's, and only finished where a stop cut its making short -- its
//! marker made, then the flag set. Whatever else stands there -- a link, a
//! file, a directory of another account's, put there before the backup's
//! was made -- is moved aside, never followed or removed, and said. A
//! dataset whose directory cannot be made is said, and its snapshots carry
//! no marker, so that a restore refuses that one alone; the program ends 0
//! all the same, so that the pool's snapshot unit, which requires this
//! one, takes the pool's other datasets. A program that cannot make
//! `CAP_LINUX_IMMUTABLE` ineffective -- as it starts, or after the call
//! that sets a directory's flag, the only call it is effective for, raised
//! and lowered by the one way (`set_effective_capabilities`) -- marks
//! nothing more, says why and ends 1: never one dataset's failure.
//!
//! `atomos-backup moment <pool> <snapshot>`, which the snapshot runs right
//! before it takes the pool's snapshots, writes each marker: through the
//! dataset's root and the directory opened by descriptor, never through a
//! link, the directory held to being the backup's -- the snapshots'
//! account's, immutable -- and the marker to being its regular file. A
//! marker it cannot write -- its dataset full, its directory not the
//! backup's, as where its mark failed and a service put its own there,
//! whose link would carry the write into another dataset's marker -- is
//! said, and that dataset's snapshot carries none; the others are written,
//! and the program ends 1.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;

use atomos_backup_moment::keeping::{DATASETS, MARKER_DIRECTORY, MOMENT_MARKER, SETTINGS};
use atomos_error::said;
use atomos_journal::message::backup::{
    BACKUP_IMAGE_UNREAD, MARKER_CAPABILITY_KEPT, MARKER_DIRECTORY_MADE,
    MARKER_DIRECTORY_MOVED_ASIDE, MARKER_DIRECTORY_UNMADE, MARKER_UNWRITTEN,
};
use atomos_journal::{Journal, Priority};
use atomos_syscall::fs::{self, AtFlags, FileType, InodeFlags, Mode, OFlags};
use atomos_syscall::thread::{self, CapabilitySet, CapabilitySets};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{self, Existing, Name};

/// How often the directory's place is looked at before the program gives
/// up on the dataset: more than once only where something stood in it --
/// moved aside, and the directory made in its place -- or is renamed into
/// it again as it is made, a service racing the backup, which the place
/// then refuses until the next snapshot.
const TRIES: usize = 3;

/// What became of a dataset's directory.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Directory {
    /// It was the backup's already, whole.
    Kept,
    /// It is made now, or finished.
    Made,
    /// It could not be made: why.
    Unmade(String),
    /// `CAP_LINUX_IMMUTABLE` could not be made ineffective after its flag
    /// was asked for: what the kernel answered. No dataset's failure: the
    /// program marks nothing more and ends.
    Raised(Errno),
}

/// Why a directory was not made immutable ([`immutable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unflagged {
    /// The flag was not set, `CAP_LINUX_IMMUTABLE` left as it was: what
    /// the kernel answered.
    Flag(Errno),
    /// `CAP_LINUX_IMMUTABLE` stayed effective: the lowering after the
    /// flag's call refused, what the kernel answered.
    Lowering(Errno),
}

/// The name of the marker's file inside its directory.
fn marker_file() -> &'static str {
    MOMENT_MARKER
        .strip_prefix(MARKER_DIRECTORY)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(MOMENT_MARKER)
}

/// `atomos-backup mark <pool>`: each dataset of the pool's key given its
/// marker's directory, each said in `journal`.
pub(crate) fn marked(pool: &str, journal: &mut dyn Journal) -> i32 {
    // `CAP_LINUX_IMMUTABLE`, which the unit hands the account ambient, is
    // effective from here only around the call that sets the flag.
    if !lowered_first(pool, lower_immutable(), journal) {
        return 1;
    }
    let owner = atomos_syscall::process::geteuid().as_raw();
    marked_by(
        Path::new(&format!("{DATASETS}/{pool}")),
        (pool, owner),
        immutable,
        journal,
    )
}

/// The pool `pool`'s datasets as the list `list` names them, each of the
/// pool's key given its marker's directory, `owner`'s and made immutable
/// by `immutable`, each said in `journal`.
fn marked_by(
    list: &Path,
    (pool, owner): (&str, u32),
    immutable: fn(&OwnedFd, InodeFlags) -> Result<(), Unflagged>,
    journal: &mut dyn Journal,
) -> i32 {
    let named = list.display();
    let listed = std::fs::read_to_string(list)
        .map_err(|error| format!("{named}: {}", said(&error)))
        .and_then(|text| crate::listed::datasets(&text).map_err(|why| format!("{named}: {why}")));
    let listed = match listed {
        Ok(listed) => listed,
        Err(why) => {
            image_unread(journal, why);
            return 1;
        }
    };
    for dataset in listed.iter().filter(|dataset| dataset.pool_key) {
        let place = format!("{}/{MARKER_DIRECTORY}", dataset.path.trim_end_matches('/'));
        match made(Path::new(&dataset.path), owner, immutable, journal) {
            Directory::Kept => {}
            Directory::Made => journal.say(Priority::Info, &MARKER_DIRECTORY_MADE, &place),
            Directory::Unmade(why) => journal.say(
                Priority::Error,
                &MARKER_DIRECTORY_UNMADE,
                format!("{place} of {pool}/{}: {why}", dataset.name),
            ),
            Directory::Raised(errno) => {
                capability_kept(
                    journal,
                    format!(
                        "{pool}: after the flag of {place} of {pool}/{}: {}",
                        dataset.name,
                        said(&errno)
                    ),
                );
                return 1;
            }
        }
    }
    0
}

/// `atomos-backup moment <pool> <snapshot>`: each dataset of the pool's
/// key given the moment marker of the snapshot `snapshot` about to be
/// taken, each it could not given said in `journal`.
pub(crate) fn written(pool: &str, snapshot: &str, journal: &mut dyn Journal) -> i32 {
    let owner = atomos_syscall::process::geteuid().as_raw();
    written_by(
        (
            Path::new(&format!("{DATASETS}/{pool}")),
            Path::new(SETTINGS),
        ),
        (pool, snapshot, owner),
        is_immutable,
        journal,
    )
}

/// The pool `pool`'s datasets as the list `list` names them, each of the
/// pool's key given the marker of `snapshot` for the machine `settings`
/// names, through a directory `owner`'s that `sealed` finds immutable.
fn written_by(
    (list, settings): (&Path, &Path),
    (pool, snapshot, owner): (&str, &str, u32),
    sealed: fn(&OwnedFd) -> Result<bool, Errno>,
    journal: &mut dyn Journal,
) -> i32 {
    let read = |path: &Path| {
        std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {}", path.display(), said(&error)))
    };
    let machine = read(settings).and_then(|text| {
        crate::listed::setting(&text, "machine")
            .map(str::to_owned)
            .ok_or_else(|| format!("{} names no machine", settings.display()))
    });
    let listed = read(list).and_then(|text| {
        crate::listed::datasets(&text).map_err(|why| format!("{}: {why}", list.display()))
    });
    let (machine, listed) = match (machine, listed) {
        (Ok(machine), Ok(listed)) => (machine, listed),
        (Err(why), _) | (_, Err(why)) => {
            image_unread(journal, why);
            return 1;
        }
    };
    let mut unwritten = 0;
    for dataset in listed.iter().filter(|dataset| dataset.pool_key) {
        let live = format!("{pool}/{}", dataset.name);
        let marker = format!(
            "{}\n",
            crate::judged::marker_line(&machine, &live, snapshot)
        );
        if let Err(why) = marked_in(Path::new(&dataset.path), owner, sealed, &marker) {
            unwritten += 1;
            journal.say(
                Priority::Error,
                &MARKER_UNWRITTEN,
                format!(
                    "the moment marker of {live} cannot be written in {}: {why}; its snapshot \
                     carries none, and a restore refuses it alone",
                    dataset.path
                ),
            );
        }
    }
    i32::from(unwritten > 0)
}

/// Whether `directory` is immutable: what the program asks of the kernel.
#[expect(
    clippy::disallowed_methods,
    reason = "the backup marker reads and sets the immutable flag of a marker's directory alone (ci/owners.tsv)"
)]
fn is_immutable(directory: &OwnedFd) -> Result<bool, Errno> {
    fs::ioctl_getflags(directory).map(|flags| flags.contains(InodeFlags::IMMUTABLE))
}

/// `line` written as the marker below `root`, a dataset's mountpoint:
/// through the directory `owner`'s that `sealed` finds immutable, into its
/// regular file, `owner`'s too, never through a link.
fn marked_in(
    root: &Path,
    owner: u32,
    sealed: fn(&OwnedFd) -> Result<bool, Errno>,
    line: &str,
) -> Result<(), String> {
    use std::io::Write as _;
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let opened = fs::openat(fs::CWD, root, directory, Mode::empty())
        .map_err(|errno| format!("its dataset cannot be opened: {}", said(&errno)))?;
    let place = fs::openat(&opened, MARKER_DIRECTORY, directory, Mode::empty())
        .map_err(|errno| format!("its directory cannot be opened: {}", said(&errno)))?;
    let status = fs::fstat(&place)
        .map_err(|errno| format!("its directory cannot be looked at: {}", said(&errno)))?;
    if status.st_uid != owner {
        return Err(format!(
            "its directory is the user {}'s, not the backup's",
            status.st_uid
        ));
    }
    if !sealed(&place)
        .map_err(|errno| format!("its directory's flags cannot be read: {}", said(&errno)))?
    {
        return Err("its directory is not immutable: not the one the backup made".to_owned());
    }
    let file = marker_file();
    // Emptied only once it is known for the backup's.
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NOCTTY;
    let marker = fs::openat(&place, file, flags, Mode::empty())
        .map_err(|errno| format!("its {file} cannot be opened: {}", said(&errno)))?;
    let status = fs::fstat(&marker)
        .map_err(|errno| format!("its {file} cannot be looked at: {}", said(&errno)))?;
    if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile || status.st_uid != owner {
        return Err(format!("its {file} is not the backup's file"));
    }
    let mut marker = std::fs::File::from(marker);
    marker
        .set_len(0)
        .and_then(|()| marker.write_all(line.as_bytes()))
        .map_err(|error| format!("its {file} cannot be written: {}", said(&error)))
}

/// `directory` made immutable: what the program asks of the kernel, with
/// `CAP_LINUX_IMMUTABLE` effective for that call alone where the program
/// holds it -- where it does not, the kernel refuses the flag (`EPERM`).
///
/// # Errors
///
/// [`Unflagged::Lowering`] where the capability could not be made
/// ineffective again, whatever became of the flag; otherwise
/// [`Unflagged::Flag`].
fn immutable(directory: &OwnedFd, flags: InodeFlags) -> Result<(), Unflagged> {
    immutable_by(directory, flags, (thread::capabilities, effective))
}

/// What reads the thread's capabilities: [`thread::capabilities`], or a
/// test's stand-in.
type ReadCapabilities = fn() -> Result<CapabilitySets, Errno>;

/// What makes the thread's effective set: [`effective`], or a test's
/// stand-in.
type SetEffective = fn(CapabilitySet) -> Result<(), Errno>;

/// [`immutable`] by `read`, which reads the thread's capabilities, and
/// `set`, which makes its effective set: the seam a test refuses a
/// lowering through.
#[expect(
    clippy::disallowed_methods,
    reason = "the backup marker reads and sets the immutable flag of a marker's directory alone (ci/owners.tsv)"
)]
fn immutable_by(
    directory: &OwnedFd,
    flags: InodeFlags,
    (read, set): (ReadCapabilities, SetEffective),
) -> Result<(), Unflagged> {
    let held = read().map_err(Unflagged::Flag)?;
    if held.permitted.contains(CapabilitySet::LINUX_IMMUTABLE) {
        set(held.effective | CapabilitySet::LINUX_IMMUTABLE).map_err(Unflagged::Flag)?;
    }
    let flagged = fs::ioctl_setflags(directory, flags | InodeFlags::IMMUTABLE);
    set(held.effective - CapabilitySet::LINUX_IMMUTABLE).map_err(Unflagged::Lowering)?;
    flagged.map_err(Unflagged::Flag)
}

/// The thread's `CAP_LINUX_IMMUTABLE` made ineffective -- still permitted,
/// for the call that sets the flag ([`immutable`]) -- and every other
/// capability's effectiveness left as it is.
///
/// # Errors
///
/// What the kernel answered.
fn lower_immutable() -> Result<(), Errno> {
    let held = thread::capabilities()?;
    effective(held.effective - CapabilitySet::LINUX_IMMUTABLE)
}

/// The thread's effective set made `set`, by the one way
/// (`set_effective_capabilities`), which refuses a capability not
/// permitted.
#[expect(
    clippy::disallowed_methods,
    reason = "the backup marker raises CAP_LINUX_IMMUTABLE for the immutable flag of a marker's directory alone (ci/owners.tsv)"
)]
fn effective(set: CapabilitySet) -> Result<(), Errno> {
    thread::set_effective_capabilities(set)
}

/// Whether the program marks the pool `pool`'s datasets after `lowering`,
/// what [`lower_immutable`] answered as it started: not where it was
/// refused, which is said in `journal` with why.
fn lowered_first(pool: &str, lowering: Result<(), Errno>, journal: &mut dyn Journal) -> bool {
    match lowering {
        Ok(()) => true,
        Err(errno) => {
            capability_kept(journal, format!("{pool}: {}", said(&errno)));
            false
        }
    }
}

/// The marker's directory below `root`, a dataset's mountpoint, made
/// `owner`'s and immutable by `immutable`, or found so; what stood in its
/// place moved aside and said in `journal`.
fn made(
    root: &Path,
    owner: u32,
    immutable: fn(&OwnedFd, InodeFlags) -> Result<(), Unflagged>,
    journal: &mut dyn Journal,
) -> Directory {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let opened = match fs::openat(fs::CWD, root, flags, Mode::empty()) {
        Ok(opened) => opened,
        Err(errno) => {
            return Directory::Unmade(format!("its dataset cannot be opened: {}", said(&errno)));
        }
    };
    for _ in 0..TRIES {
        match fs::statat(&opened, MARKER_DIRECTORY, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {
                let mode = Mode::from_raw_mode(0o755);
                match fs::mkdirat(&opened, MARKER_DIRECTORY, mode) {
                    // Made, or made by a racer this instant: looked at
                    // again either way.
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(errno) => {
                        return Directory::Unmade(format!("it cannot be made: {}", said(&errno)));
                    }
                }
            }
            Err(errno) => {
                return Directory::Unmade(format!(
                    "its place cannot be looked at: {}",
                    said(&errno)
                ));
            }
            Ok(status)
                if FileType::from_raw_mode(status.st_mode) == FileType::Directory
                    && status.st_uid == owner =>
            {
                return finished(&opened, owner, immutable);
            }
            Ok(status) => {
                let aside = aside();
                let (from, to) = (
                    Name::in_directory(opened.as_fd(), MARKER_DIRECTORY),
                    Name::in_directory(opened.as_fd(), &aside),
                );
                if let Err(error) = replacement::moved(from, to, Existing::Refused) {
                    return Directory::Unmade(format!(
                        "what stands in its place cannot be moved aside: {}",
                        said(&error)
                    ));
                }
                journal.say(
                    Priority::Warning,
                    &MARKER_DIRECTORY_MOVED_ASIDE,
                    format!(
                        "{}: a {} of the user {} stood there, moved aside to {}",
                        root.join(MARKER_DIRECTORY).display(),
                        kind(status.st_mode),
                        status.st_uid,
                        root.join(&aside).display()
                    ),
                );
            }
        }
    }
    Directory::Unmade("something stood in its place again each time it was moved aside".to_owned())
}

/// The kind of file `mode` says, as a line says it.
fn kind(mode: u32) -> &'static str {
    match FileType::from_raw_mode(mode) {
        FileType::RegularFile => "file",
        FileType::Directory => "directory",
        FileType::Symlink => "link",
        _ => "special file",
    }
}

/// The name what stood in the marker's place is moved to: beside it,
/// named for the moment.
fn aside() -> String {
    let nanoseconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    format!("{MARKER_DIRECTORY}-aside-{nanoseconds}")
}

/// The backup's directory below `root`, `owner`'s, finished: its marker
/// made and the directory made immutable where a stop cut its making
/// short, or found whole. The directory is held to being `owner`'s once
/// more by the descriptor it is finished through: a service that put a
/// directory of its own in the place between the look and the open would
/// otherwise have it made immutable as the backup's, which nobody could
/// move aside after.
#[expect(
    clippy::disallowed_methods,
    reason = "the backup marker reads and sets the immutable flag of a marker's directory alone (ci/owners.tsv)"
)]
fn finished(
    root: &OwnedFd,
    owner: u32,
    immutable: fn(&OwnedFd, InodeFlags) -> Result<(), Unflagged>,
) -> Directory {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let directory = match fs::openat(root, MARKER_DIRECTORY, flags, Mode::empty()) {
        Ok(directory) => directory,
        Err(errno) => return Directory::Unmade(format!("it cannot be opened: {}", said(&errno))),
    };
    match fs::fstat(&directory) {
        Ok(status) if status.st_uid == owner => {}
        Ok(status) => {
            return Directory::Unmade(format!(
                "a directory of the user {} was put in its place as it was opened",
                status.st_uid
            ));
        }
        Err(errno) => {
            return Directory::Unmade(format!("it cannot be looked at: {}", said(&errno)));
        }
    }
    let flags = match fs::ioctl_getflags(&directory) {
        Ok(flags) => flags,
        Err(errno) => {
            return Directory::Unmade(format!("its flags cannot be read: {}", said(&errno)));
        }
    };
    let file = marker_file();
    if flags.contains(InodeFlags::IMMUTABLE) {
        return match fs::statat(&directory, file, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(status)
                if FileType::from_raw_mode(status.st_mode) == FileType::RegularFile
                    && status.st_uid == owner =>
            {
                Directory::Kept
            }
            _ => Directory::Unmade(format!(
                "it is immutable, and its {file} is not the backup's file"
            )),
        };
    }
    let created = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NOCTTY;
    if let Err(errno) = fs::openat(&directory, file, created, Mode::from_raw_mode(0o644)) {
        return Directory::Unmade(format!("its {file} cannot be made: {}", said(&errno)));
    }
    match immutable(&directory, flags) {
        Ok(()) => Directory::Made,
        Err(Unflagged::Flag(errno)) => {
            Directory::Unmade(format!("it cannot be made immutable: {}", said(&errno)))
        }
        Err(Unflagged::Lowering(errno)) => Directory::Raised(errno),
    }
}

/// Says that what the image tells the backup could not be read, an error:
/// `why` what and why -- the one place the message is said (C-WARNINGS-2).
#[track_caller]
fn image_unread(journal: &mut dyn Journal, why: impl std::fmt::Display) {
    journal.say(Priority::Error, &BACKUP_IMAGE_UNREAD, why);
}

/// Says that the backup's marks were not made as a capability could not be
/// lowered, an error: `why` where and why -- the one place the message is
/// said (C-WARNINGS-2).
#[track_caller]
fn capability_kept(journal: &mut dyn Journal, why: impl std::fmt::Display) {
    journal.say(Priority::Error, &MARKER_CAPABILITY_KEPT, why);
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{MetadataExt as _, symlink};

    use atomos_journal::Recording;
    use atomos_journal::message::backup::{
        BACKUP_IMAGE_UNREAD, MARKER_CAPABILITY_KEPT, MARKER_DIRECTORY_MADE,
        MARKER_DIRECTORY_MOVED_ASIDE, MARKER_DIRECTORY_UNMADE, MARKER_UNWRITTEN,
    };
    use atomos_syscall::fs::InodeFlags;
    use atomos_syscall::thread::{CapabilitySet, CapabilitySets};
    use atomos_syscall_process::Errno;

    use super::{
        Directory, Unflagged, finished, immutable_by, lower_immutable, lowered_first, made, marked,
        marked_by, written, written_by,
    };

    /// Partition: the lowering as the program starts allowed or refused.
    /// Oracle: coretech-r115 A-R1 -- a refused lowering marks nothing and
    /// is said with why; an allowed one says nothing.
    #[test]
    fn a_refused_lowering_marks_nothing_and_is_said() {
        let mut journal = Recording::default();
        assert!(lowered_first("data", Ok(()), &mut journal));
        assert!(
            journal.of(&MARKER_CAPABILITY_KEPT).is_empty(),
            "{journal:?}"
        );
        assert!(!lowered_first("data", Err(Errno::PERM), &mut journal));
        let said = journal.of(&MARKER_CAPABILITY_KEPT);
        assert_eq!(said.len(), 1);
        assert!(said[0].text.starts_with("data: "), "{said:?}");
    }

    /// Partition: the lowering by a thread that holds no
    /// `CAP_LINUX_IMMUTABLE`, as every test runs. Oracle: capabilities(7)
    /// -- its effective set is a subset of its permitted one, so the one
    /// way allows it and leaves the set as it was.
    #[test]
    fn a_thread_without_the_capability_lowers_it_and_keeps_its_set() {
        let before = atomos_syscall::thread::capabilities().expect("read");
        assert_eq!(lower_immutable(), Ok(()));
        let after = atomos_syscall::thread::capabilities().expect("read again");
        assert_eq!(
            after.effective,
            before.effective - CapabilitySet::LINUX_IMMUTABLE
        );
        assert_eq!(after.permitted, before.permitted);
    }

    /// What the tests make immutable: nothing, as a holder of no
    /// `CAP_LINUX_IMMUTABLE` -- every test -- may make nothing so; the
    /// flag itself is the guest's claim (crates/atomos-cli/tests/qemu).
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature of what the program hands `made`"
    )]
    fn held(_: &OwnedFd, _: InodeFlags) -> Result<(), Unflagged> {
        Ok(())
    }

    fn owner() -> u32 {
        atomos_syscall::process::geteuid().as_raw()
    }

    /// What no test may reach: a directory made immutable that is not the
    /// backup's.
    fn never(_: &OwnedFd, _: InodeFlags) -> Result<(), Unflagged> {
        panic!("a directory not the backup's was to be made immutable")
    }

    /// Partition: the directory swapped for another's between the look and
    /// the open -- here, one the account finishing it does not own.
    /// Oracle: the owner read by the descriptor it is finished through;
    /// nothing made in it, nothing made immutable.
    #[test]
    fn a_directory_swapped_in_before_it_is_finished_is_never_made_immutable() {
        let root = tempfile::tempdir().expect("a dataset");
        let directory = root.path().join(".atomos-backup");
        std::fs::create_dir(&directory).expect("a directory of another's");
        let opened = OwnedFd::from(std::fs::File::open(root.path()).expect("opened"));
        let another = owner().wrapping_add(1);
        let Directory::Unmade(why) = finished(&opened, another, never) else {
            panic!("finished as the backup's");
        };
        assert_eq!(
            why,
            format!(
                "a directory of the user {} was put in its place as it was opened",
                owner()
            )
        );
        assert!(!directory.join("moment").exists());
    }

    /// State: the place empty, then the backup's directory whole, then
    /// one a stop left without its marker. Oracle: the directory and its
    /// marker the snapshot writes, the account's own.
    #[test]
    fn the_directory_is_made_once_and_finished_where_a_stop_left_it() {
        let root = tempfile::tempdir().expect("a dataset");
        let mut journal = Recording::default();
        assert_eq!(
            made(root.path(), owner(), held, &mut journal),
            Directory::Made
        );
        let directory = root.path().join(".atomos-backup");
        let marker = directory.join("moment");
        assert!(std::fs::metadata(&directory).expect("made").is_dir());
        assert_eq!(
            std::fs::metadata(&marker).expect("made").mode() & 0o777,
            0o644
        );
        assert_eq!(
            made(root.path(), owner(), held, &mut journal),
            Directory::Made
        );
        std::fs::remove_file(&marker).expect("a stop before the marker");
        assert_eq!(
            made(root.path(), owner(), held, &mut journal),
            Directory::Made
        );
        assert!(marker.is_file());
        assert_eq!(journal.entries, Vec::new());
    }

    /// Partition: a link, a file and a directory of another kind in the
    /// place. Oracle: what stood there is kept beside it, unread and
    /// unfollowed, and said; the backup's is made.
    #[test]
    fn what_else_stands_in_the_place_is_moved_aside_never_followed() {
        let elsewhere = tempfile::tempdir().expect("elsewhere");
        for planted in ["link", "file"] {
            let root = tempfile::tempdir().expect("a dataset");
            let place = root.path().join(".atomos-backup");
            match planted {
                "link" => symlink(elsewhere.path(), &place).expect("linked"),
                _ => std::fs::write(&place, b"planted").expect("written"),
            }
            let mut journal = Recording::default();
            assert_eq!(
                made(root.path(), owner(), held, &mut journal),
                Directory::Made
            );
            assert!(std::fs::symlink_metadata(&place).expect("made").is_dir());
            let said = journal.of(&MARKER_DIRECTORY_MOVED_ASIDE);
            assert_eq!(said.len(), 1);
            assert!(
                said[0].text.contains(&format!("a {planted} of the user")),
                "{}",
                said[0].text
            );
            let moved: Vec<_> = std::fs::read_dir(root.path())
                .expect("listed")
                .map(|entry| entry.expect("an entry").file_name())
                .filter(|name| name.to_string_lossy().starts_with(".atomos-backup-aside-"))
                .collect();
            assert_eq!(moved.len(), 1);
            assert!(
                std::fs::read_dir(elsewhere.path())
                    .expect("listed")
                    .next()
                    .is_none(),
                "nothing written through the link"
            );
        }
    }

    /// Partition: a directory of another account's in the place -- here
    /// one the test says is not its own. Oracle: it is moved aside.
    #[test]
    fn a_directory_of_another_account_s_is_moved_aside() {
        let root = tempfile::tempdir().expect("a dataset");
        std::fs::create_dir(root.path().join(".atomos-backup")).expect("planted");
        std::fs::write(root.path().join(".atomos-backup/moment"), b"x").expect("written");
        let mut journal = Recording::default();
        let other = owner().wrapping_add(1);
        // Each made by the test is its own, so each is another's to the
        // account it names: moved aside every time, and given up on.
        assert_eq!(
            made(root.path(), other, held, &mut journal),
            Directory::Unmade(
                "something stood in its place again each time it was moved aside".to_owned()
            )
        );
        // Moved aside, made, moved aside again: three looks.
        assert_eq!(journal.of(&MARKER_DIRECTORY_MOVED_ASIDE).len(), 2);
        assert!(
            journal.of(&MARKER_DIRECTORY_MOVED_ASIDE)[0]
                .text
                .contains("a directory of the user")
        );
    }

    /// Partition: the immutable flag refused, as it is to an account
    /// without the capability; a dataset that is no directory; one whose
    /// place cannot be written. Oracle: the kernel's refusals, said.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn what_cannot_be_made_is_said_with_why() {
        let root = tempfile::tempdir().expect("a dataset");
        let refused = made(
            root.path(),
            owner(),
            super::immutable,
            &mut Recording::default(),
        );
        assert!(
            matches!(&refused, Directory::Unmade(why) if why.starts_with("it cannot be made immutable: ")),
            "{refused:?}"
        );
        let file = root.path().join("plain");
        std::fs::write(&file, b"x").expect("written");
        assert!(matches!(
            made(&file, owner(), held, &mut Recording::default()),
            Directory::Unmade(why) if why.starts_with("its dataset cannot be opened: ")
        ));
        if atomos_syscall::process::geteuid().is_root() {
            return;
        }
        let closed = tempfile::tempdir().expect("a dataset");
        let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o500);
        std::fs::set_permissions(closed.path(), permissions).expect("closed");
        let unmade = made(closed.path(), owner(), held, &mut Recording::default());
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(closed.path(), open).expect("opened again");
        assert!(
            matches!(&unmade, Directory::Unmade(why) if why.starts_with("it cannot be made: ")),
            "{unmade:?}"
        );
    }

    /// What the tests find immutable: every directory, as the backup's
    /// directory is on a machine.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature of what the program hands `written_by`"
    )]
    fn sealed(_: &OwnedFd) -> Result<bool, Errno> {
        Ok(true)
    }

    /// What the tests find not immutable: a directory made by another
    /// than the backup.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature of what the program hands `written_by`"
    )]
    fn unsealed(_: &OwnedFd) -> Result<bool, Errno> {
        Ok(false)
    }

    /// A dataset with the backup's directory and its marker made, its
    /// marker holding `held`.
    fn dataset(held: &str) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a dataset");
        std::fs::create_dir(root.path().join(".atomos-backup")).expect("made");
        std::fs::write(root.path().join(".atomos-backup/moment"), held).expect("written");
        root
    }

    /// The image's list naming `datasets` as the pool's key's, and its
    /// settings naming the machine `files`.
    fn image(datasets: &[(&str, &std::path::Path)]) -> tempfile::TempDir {
        let image = tempfile::tempdir().expect("an image");
        let list = datasets
            .iter()
            .map(|(name, path)| format!("{name} {} pool\n", path.display()))
            .collect::<Vec<_>>()
            .concat();
        std::fs::write(image.path().join("list"), list).expect("written");
        std::fs::write(image.path().join("settings"), "machine=files\n").expect("written");
        image
    }

    /// State: two datasets whose directories are the backup's, one marker
    /// holding a longer line before. Oracle: the marker's line as the
    /// check holds it (`judged::marker_line`), and nothing of the line
    /// before left.
    #[test]
    fn each_marker_is_written_whole_through_the_backup_s_directory() {
        let (srv, notes) = (dataset(&"x".repeat(200)), dataset(""));
        let laid = image(&[("srv", srv.path()), ("notes", notes.path())]);
        let mut journal = Recording::default();
        let paths = (laid.path().join("list"), laid.path().join("settings"));
        assert_eq!(
            written_by(
                (&paths.0, &paths.1),
                ("data", "atomos-20261229T030000Z", owner()),
                sealed,
                &mut journal
            ),
            0
        );
        for (name, root) in [("srv", &srv), ("notes", &notes)] {
            assert_eq!(
                std::fs::read_to_string(root.path().join(".atomos-backup/moment"))
                    .expect("the marker"),
                format!("atomos-backup files data/{name}@atomos-20261229T030000Z\n")
            );
        }
        assert_eq!(journal.entries, Vec::new());
    }

    /// Partition: a directory not immutable, one of another account's, a
    /// link where the marker belongs -- a service's own put there, which
    /// would carry the write into another dataset's marker --, no
    /// directory, beside a dataset whose marker is written. Oracle: each
    /// said with why, the link's target untouched, the other written, the
    /// program's failure.
    #[test]
    fn a_marker_that_is_not_the_backup_s_is_never_written_and_is_said_alone() {
        let whole = dataset("");
        let other = dataset("another dataset's marker\n");
        let linked = tempfile::tempdir().expect("a dataset");
        std::fs::create_dir(linked.path().join(".atomos-backup")).expect("made");
        symlink(
            other.path().join(".atomos-backup/moment"),
            linked.path().join(".atomos-backup/moment"),
        )
        .expect("linked");
        let missing = tempfile::tempdir().expect("a dataset");
        let laid = image(&[
            ("whole", whole.path()),
            ("linked", linked.path()),
            ("missing", missing.path()),
        ]);
        let paths = (laid.path().join("list"), laid.path().join("settings"));
        let mut journal = Recording::default();
        assert_eq!(
            written_by(
                (&paths.0, &paths.1),
                ("data", "atomos-20261229T030000Z", owner()),
                sealed,
                &mut journal
            ),
            1
        );
        assert_eq!(
            std::fs::read_to_string(other.path().join(".atomos-backup/moment")).expect("read"),
            "another dataset's marker\n"
        );
        assert_eq!(
            std::fs::read_to_string(whole.path().join(".atomos-backup/moment")).expect("read"),
            "atomos-backup files data/whole@atomos-20261229T030000Z\n"
        );
        let said: Vec<String> = journal
            .of(&MARKER_UNWRITTEN)
            .iter()
            .map(|entry| entry.text.clone())
            .collect();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].starts_with("the moment marker of data/linked cannot be written in "));
        assert!(
            said[0].contains(": its moment cannot be opened: "),
            "{said:?}"
        );
        assert!(
            said[1].contains(": its directory cannot be opened: "),
            "{said:?}"
        );

        // Not immutable, or another account's: the backup made neither.
        for (sealed, owner, why) in [
            (
                unsealed as fn(&OwnedFd) -> Result<bool, Errno>,
                owner(),
                "is not immutable",
            ),
            (sealed, owner().wrapping_add(1), "not the backup's"),
        ] {
            let mut journal = Recording::default();
            let laid = image(&[("whole", whole.path())]);
            let paths = (laid.path().join("list"), laid.path().join("settings"));
            assert_eq!(
                written_by(
                    (&paths.0, &paths.1),
                    ("data", "atomos-20261230T030000Z", owner),
                    sealed,
                    &mut journal
                ),
                1
            );
            assert!(
                journal.of(&MARKER_UNWRITTEN)[0].text.contains(why),
                "{why}: {:?}",
                journal.of(&MARKER_UNWRITTEN)
            );
        }
        assert_eq!(
            std::fs::read_to_string(whole.path().join(".atomos-backup/moment")).expect("read"),
            "atomos-backup files data/whole@atomos-20261229T030000Z\n",
            "never written where it is not the backup's"
        );
    }

    /// Partition: no list, and settings that name no machine. Oracle: the
    /// program's word that it read nothing, and its failure.
    #[test]
    fn markers_without_their_list_or_machine_are_said_and_fail() {
        let mut journal = Recording::default();
        assert_eq!(
            written(
                "no-such-pool-of-a-test",
                "atomos-20261229T030000Z",
                &mut journal
            ),
            1
        );
        let laid = image(&[]);
        std::fs::write(laid.path().join("settings"), "hub=keeper\n").expect("written");
        let paths = (laid.path().join("list"), laid.path().join("settings"));
        assert_eq!(
            written_by(
                (&paths.0, &paths.1),
                ("data", "atomos-20261229T030000Z", owner()),
                sealed,
                &mut journal
            ),
            1
        );
        let said = journal.of(&BACKUP_IMAGE_UNREAD);
        assert_eq!(said.len(), 2);
        assert!(said[1].text.ends_with("names no machine"), "{said:?}");
    }

    /// Partition: the program's own ask of the kernel, by a holder of no
    /// `CAP_LINUX_IMMUTABLE`, as every test runs. Oracle: `ioctl_iflags(2)`,
    /// `EPERM` without the capability.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test takes away the immutable flag where it ran with the capability (ci/owners.tsv)"
    )]
    fn the_flag_is_asked_of_the_kernel_which_refuses_it_without_the_capability() {
        let root = tempfile::tempdir().expect("a directory");
        let directory = atomos_syscall::fs::openat(
            atomos_syscall::fs::CWD,
            root.path(),
            atomos_syscall::fs::OFlags::RDONLY | atomos_syscall::fs::OFlags::DIRECTORY,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("opened");
        assert_eq!(super::is_immutable(&directory), Ok(false));
        let asked = super::immutable(&directory, InodeFlags::empty());
        if asked.is_ok() {
            // Run with the capability after all: the flag taken away again,
            // so that the directory can go, and the test fails below.
            atomos_syscall::fs::ioctl_setflags(&directory, InodeFlags::empty())
                .expect("taken away again");
        }
        assert_eq!(asked, Err(Unflagged::Flag(Errno::PERM)));
    }

    /// Partition: a list that is not there. Oracle: the program's word
    /// that it read nothing, and its failure.
    #[test]
    fn a_pool_with_no_list_is_said_and_fails() {
        let mut journal = Recording::default();
        assert_eq!(marked("no-such-pool-of-a-test", &mut journal), 1);
        assert_eq!(journal.of(&BACKUP_IMAGE_UNREAD).len(), 1);
    }

    /// Partition: a pool's list with a dataset of the pool's key, one of
    /// the early key and one whose directory cannot be made; the directory
    /// made, then kept. Oracle: the list's keys -- the early key's datasets
    /// are never put back and carry no marker.
    #[test]
    fn each_dataset_of_the_pool_s_key_gets_its_directory_and_is_said() {
        let list = tempfile::NamedTempFile::new().expect("a list");
        let kept = tempfile::tempdir().expect("a dataset");
        let early = tempfile::tempdir().expect("another");
        let gone = kept.path().join("gone");
        std::fs::write(
            list.path(),
            format!(
                "srv {} pool\njournal {} early\nlost {} pool\n",
                kept.path().display(),
                early.path().display(),
                gone.display()
            ),
        )
        .expect("written");
        let mut journal = Recording::default();
        assert_eq!(
            marked_by(list.path(), ("data", owner()), held, &mut journal),
            0
        );
        assert_eq!(journal.of(&MARKER_DIRECTORY_MADE).len(), 1);
        assert_eq!(
            journal.of(&MARKER_DIRECTORY_MADE)[0].text,
            format!("{}/.atomos-backup", kept.path().display())
        );
        assert!(
            journal.of(&MARKER_DIRECTORY_UNMADE)[0]
                .text
                .contains("of data/lost: ")
        );
        assert!(!early.path().join(".atomos-backup").exists());
        std::fs::write(list.path(), b"srv /srv vault\n").expect("written");
        assert_eq!(
            marked_by(list.path(), ("data", owner()), held, &mut journal),
            1
        );
        assert_eq!(journal.of(&BACKUP_IMAGE_UNREAD).len(), 1);
    }

    /// A thread that holds `CAP_LINUX_IMMUTABLE` permitted, none
    /// effective: what the seam reads in place of the kernel.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature of the capabilities' read `immutable_by` is handed"
    )]
    fn permitted() -> Result<CapabilitySets, Errno> {
        Ok(CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::LINUX_IMMUTABLE,
            inheritable: CapabilitySet::empty(),
        })
    }

    /// The effective set's setter that raises and refuses every lowering:
    /// the kernel's `EPERM` for a set without `CAP_LINUX_IMMUTABLE`.
    fn refusing_the_lowering(set: CapabilitySet) -> Result<(), Errno> {
        if set.contains(CapabilitySet::LINUX_IMMUTABLE) {
            Ok(())
        } else {
            Err(Errno::PERM)
        }
    }

    /// The program's [`super::immutable`], its capability calls by the
    /// seam: raised, then the lowering after the flag's call refused.
    fn lowering_refused(directory: &OwnedFd, flags: InodeFlags) -> Result<(), Unflagged> {
        immutable_by(directory, flags, (permitted, refusing_the_lowering))
    }

    /// Partition: a lowering refused after the flag's call, the flag
    /// refused too (no test holds the capability) or not. Oracle:
    /// coretech-r116 -- a refused lowering, wherever it falls, ends the
    /// program, 1 and said with why, and is never a dataset's failure.
    #[test]
    fn a_lowering_refused_after_the_flag_ends_the_program_and_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let opened = atomos_syscall::fs::openat(
            atomos_syscall::fs::CWD,
            directory.path(),
            atomos_syscall::fs::OFlags::RDONLY | atomos_syscall::fs::OFlags::DIRECTORY,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("opened");
        assert_eq!(
            lowering_refused(&opened, InodeFlags::empty()),
            Err(Unflagged::Lowering(Errno::PERM))
        );
        let list = tempfile::NamedTempFile::new().expect("a list");
        let first = tempfile::tempdir().expect("a dataset");
        let second = tempfile::tempdir().expect("another");
        std::fs::write(
            list.path(),
            format!(
                "srv {} pool\nhome {} pool\n",
                first.path().display(),
                second.path().display()
            ),
        )
        .expect("written");
        let mut journal = Recording::default();
        assert_eq!(
            marked_by(
                list.path(),
                ("data", owner()),
                lowering_refused,
                &mut journal
            ),
            1
        );
        let said = journal.of(&MARKER_CAPABILITY_KEPT);
        assert_eq!(said.len(), 1, "{journal:?}");
        assert!(
            said[0].text.starts_with("data: after the flag of "),
            "{said:?}"
        );
        assert!(said[0].text.contains("of data/srv: "), "{said:?}");
        assert!(
            journal.of(&MARKER_DIRECTORY_UNMADE).is_empty(),
            "{journal:?}"
        );
        assert!(journal.of(&MARKER_DIRECTORY_MADE).is_empty(), "{journal:?}");
        assert!(!second.path().join(".atomos-backup").exists());
    }
}
