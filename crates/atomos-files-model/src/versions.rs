// SPDX-License-Identifier: GPL-3.0-or-later

//! Earlier versions of a file or folder (roadmap M22.23; the owner,
//! 2026-12-18): what the snapshots of the ZFS dataset it lies in kept of
//! it, read by Files itself from the dataset's snapshot directory, by the
//! person's own rights as the file had them when each snapshot was taken.
//!
//! **Where they come from.** A machine the backup reaches takes a snapshot
//! of each of its datasets every day and keeps it two weeks (Q-454), named
//! [`atomos_backup_moment::SNAPSHOT_PREFIX`] and its moment. ZFS shows every
//! snapshot of a dataset read-only beneath the dataset's root, at
//! [`SNAPSHOTS`], and mounts one as it is looked into; what lies there has
//! the owner, group and mode it had at the moment, and the kernel lets the
//! person read it by those, as it let them then. Nothing here holds a
//! privilege the person does not hold: a version that was not theirs to read
//! then stays unreadable, and is counted, never shown
//! ([`Versions::withheld`]). A snapshot of another name -- an operator's own
//! -- is no version: its moment is unknown.
//!
//! **Whose.** Versions are offered only within a dataset whose root is the
//! person's -- a home -- so that Files never lists what a shared dataset's
//! snapshots kept of others' files ([`Unkept::NotYours`]). An encrypted
//! dataset's snapshots are read only while its key is loaded, which is
//! while it is mounted: a locked home is no place Files reaches at all.
//!
//! **Which.** A file's versions are the snapshots it lies in by its path,
//! newest first, one for each content it had: consecutive snapshots that
//! kept the same file -- the same object, size, modification and change --
//! are one version, read from the newest of them, which is kept longest,
//! and a version the same as the file now is none. A folder's versions are
//! every snapshot it lies in, since what changed below it does not change
//! the folder itself. A file deleted since is found through its folder's
//! versions; a file renamed since, under its former name there.
//!
//! **What is done with one** is Files's own: a version opens read-only in
//! its app as any file opens, a folder's version is browsed, "Restore"
//! copies it beside the file now under a name kept free
//! ([`crate::conflict`]), and "Replace" puts the file now in the trash and
//! copies the version to its place ([`replace`]) -- one file copied, never
//! a dataset rolled back.

use std::ffi::{OsStr, OsString};
use std::fs::{self, Metadata};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_backup_moment::Moment;
use atomos_mounts::Mount;
use atomos_syscall::fs::{Access, AtFlags, CWD, StatxFlags};
use atomos_syscall_process::Errno;
use atomos_trash::Trash;
use atomos_trash::directory::Trashed;

use crate::conflict::Appendix;
use crate::operation::{self, Bounds, Outcome, Progress, Stopped};

/// Where ZFS shows a dataset's snapshots beneath its root: its control
/// directory's `snapshot`, one directory a snapshot, each mounted as it is
/// looked into.
pub const SNAPSHOTS: &str = ".zfs/snapshot";

/// The directory ZFS shows at a dataset's root, which holds
/// [`SNAPSHOTS`].
const CONTROL: &str = ".zfs";

/// The file system a dataset is mounted as, as the mount table names it.
pub(crate) const ZFS: &str = "zfs";

/// The most snapshots of a dataset read for one listing: more than a
/// decade of daily ones; the newest are read where there are more.
pub(crate) const MOST_SNAPSHOTS: usize = 4096;

/// The most entries of a folder's version counted for its size.
pub const MOST_ENTRIES: usize = 100_000;

/// Why no versions are offered of a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unkept {
    /// It lies on no ZFS dataset shown whole: another file system, or a
    /// part of a dataset mounted elsewhere, whose snapshots are not beneath
    /// it.
    NoDataset,
    /// It lies on a dataset whose root is not the person's: a shared one,
    /// whose snapshots kept others' files too.
    NotYours,
    /// It lies in a version already: a snapshot shows no snapshots.
    AVersion,
}

/// What a version is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A file, its size in bytes.
    File {
        /// Its size, in bytes.
        bytes: u64,
    },
    /// A folder, how many entries it held.
    Folder {
        /// The entries it held, up to [`MOST_ENTRIES`].
        entries: usize,
    },
}

/// An earlier version of a file or folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The moment of the snapshot it is read from: the newest that kept it
    /// so.
    pub moment: Moment,
    /// The moment of the oldest snapshot that kept it so, consecutive with
    /// [`Version::moment`]: since when it was so, as far as the snapshots
    /// say.
    pub since: Moment,
    /// Where it lies, read-only: beneath the snapshot's directory.
    pub path: PathBuf,
    /// What it is, and how large.
    pub kind: Kind,
    /// When it was last modified, in seconds of the Unix clock.
    pub modified: i64,
}

/// The versions of a place, and what the snapshots say beside them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Versions {
    /// The versions, newest first.
    pub versions: Vec<Version>,
    /// How many versions there are that were not the person's to read when
    /// they were kept, and are not shown.
    pub withheld: usize,
    /// The moment of the dataset's oldest snapshot: since when versions are
    /// kept, none where the dataset has no snapshot of the backup's yet.
    pub kept_from: Option<Moment>,
    /// Whether the place is its dataset's root: its versions are browsed,
    /// and what is in them copied back, never the root whole, which has no
    /// folder of the dataset's to be copied into.
    pub root: bool,
}

/// Where a place in a version is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Present {
    /// The place it was kept from, as it is named now.
    pub path: PathBuf,
    /// The moment of the snapshot it lies in.
    pub moment: Moment,
}

/// Why versions could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// None are offered of the place.
    #[error("no earlier versions are kept of the place: {0:?}")]
    Unkept(Unkept),
    /// The place, its dataset or its snapshots could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// What could not be read.
        path: PathBuf,
        /// Why.
        #[source]
        source: Errno,
    },
}

/// The versions of `path` -- a file or a folder, there now or deleted --
/// for the person `uid`, from the snapshots of the dataset it lies in, the
/// mount table `mounts` telling the datasets.
///
/// # Errors
///
/// [`Error::Unkept`] where none are offered of the place, and
/// [`Error::Unread`] where the place, its dataset or its snapshot directory
/// could not be read.
pub fn of(path: &Path, uid: u32, mounts: &[Mount]) -> Result<Versions, Error> {
    let (dataset, relative) = yours(path, uid, mounts)?;
    let snapshots = snapshots(&dataset.point)?;
    let present = fs::symlink_metadata(path).ok();
    let mut versions = Versions {
        kept_from: snapshots.last().map(|(moment, _)| moment.clone()),
        root: relative.as_os_str().is_empty(),
        ..Versions::default()
    };
    let now = present
        .as_ref()
        .and_then(|present| kind_of(path, present).map(|kind| Identity::of(present, &kind)));
    // Each kept state, newest first: whether the newest snapshot of its
    // run was shown, so that an older one of the same run says since when.
    let mut previous: Option<(Identity, bool)> = None;
    for (moment, directory) in &snapshots {
        let kept = beneath(directory, &relative);
        let metadata = match fs::symlink_metadata(&kept) {
            Ok(metadata) => metadata,
            // Not there then, or behind a folder that was not the person's
            // to enter, which says nothing of whether it was there.
            Err(error)
                if matches!(
                    Errno::from_io_error(&error),
                    Some(Errno::NOENT | Errno::NOTDIR | Errno::ACCESS)
                ) =>
            {
                previous = None;
                continue;
            }
            Err(error) => return Err(unread(&kept)(error)),
        };
        let Some(kind) = within(directory, &relative)
            .unwrap_or(false)
            .then(|| kind_of(&kept, &metadata))
            .flatten()
        else {
            // Not a file or folder, or reached through a link that leads
            // out of the snapshot -- to the folder as it is now, or another
            // dataset: no version of the place either way.
            previous = None;
            continue;
        };
        let identity = Identity::of(&metadata, &kind);
        let file = matches!(kind, Kind::File { .. });
        if let Some((same, shown)) = &previous
            && file
            && *same == identity
        {
            // An older snapshot of the same version: it was so since then.
            if *shown && let Some(version) = versions.versions.last_mut() {
                version.since = moment.clone();
            }
            continue;
        }
        let current = file && now.as_ref() == Some(&identity);
        let readable = readable(&kept, &kind);
        previous = Some((identity, readable && !current));
        if current {
            continue;
        }
        if !readable {
            versions.withheld += 1;
            continue;
        }
        versions.versions.push(Version {
            moment: moment.clone(),
            since: moment.clone(),
            path: kept,
            kind,
            modified: metadata.mtime(),
        });
    }
    Ok(versions)
}

/// Whether versions of `path` are offered to the person `uid`, the mount
/// table `mounts` telling the datasets: where it lies on a dataset shown
/// whole whose root is theirs, and in no version -- without reading a
/// snapshot, so that a menu may ask it as a place is shown.
///
/// # Errors
///
/// As [`of`], [`Error::Unkept`] with why none are offered.
pub fn offered(path: &Path, uid: u32, mounts: &[Mount]) -> Result<(), Error> {
    yours(path, uid, mounts).map(|_| ())
}

/// Whether `path` lies in the snapshot directory of a dataset `mounts`
/// names -- the directory of snapshots itself, or a version in it: what is
/// there is read-only, and changing it would change a snapshot, which is
/// the backup's.
#[must_use]
pub fn in_snapshots(path: &Path, mounts: &[Mount]) -> bool {
    let Some(path) = shown(path) else {
        return false;
    };
    mounts
        .iter()
        .filter(|mount| is_dataset(mount))
        .any(|mount| {
            path.strip_prefix(&mount.point)
                .is_ok_and(|below| below.starts_with(CONTROL))
        })
}

/// Where `path` is now, where it lies in a version: the place beneath the
/// dataset's root it was kept from, and the moment of its snapshot. None
/// where it lies in no version of a dataset `mounts` names.
#[must_use]
pub fn present(path: &Path, mounts: &[Mount]) -> Option<Present> {
    let path = shown(path)?;
    let snapshots = Path::new(SNAPSHOTS);
    mounts
        .iter()
        .filter(|mount| is_dataset(mount))
        .find_map(|mount| {
            let below = path.strip_prefix(&mount.point).ok()?;
            let rest = below.strip_prefix(snapshots).ok()?;
            let mut parts = rest.components();
            // None for the directory of snapshots itself.
            let Some(Component::Normal(name)) = parts.next() else {
                return None;
            };
            let moment = Moment::of_snapshot(name.to_str()?)?;
            Some(Present {
                path: mount.point.join(parts.as_path()),
                moment,
            })
        })
}

/// What [`replace`] did: the file now, put in the trash, and the version
/// copied to its place.
#[derive(Debug)]
pub struct Replaced {
    /// The file that was there, in the trash.
    pub trashed: Trashed,
    /// The copy of the version, at the file's place.
    pub copied: Outcome,
}

/// Why [`replace`] stopped.
#[derive(Debug, thiserror::Error)]
pub enum Unreplaced {
    /// The file now could not be put in the trash: nothing was changed.
    #[error("the file now could not be put in the trash")]
    Trash(#[source] atomos_trash::Error),
    /// The file now is in the trash, and the copy of the version stopped.
    #[error("the file now is in the trash, and the version was not copied whole")]
    Copy {
        /// The file now, in the trash, boxed: where it is names its trash
        /// whole, and the error stays small.
        trashed: Box<Trashed>,
        /// What the copy did before it stopped, boxed: a stopped copy
        /// carries its whole outcome, and the error stays small.
        #[source]
        stopped: Box<Stopped>,
    },
}

/// Puts `present` in `trash`, deleted at `deleted`, then copies `version`
/// into its folder, where its name is then free: the file now is kept in
/// the trash first, as "Replace" promises, and the version takes its place.
///
/// # Errors
///
/// [`Unreplaced::Trash`] where the file now could not be put in the
/// trash, nothing changed then; [`Unreplaced::Copy`] where the copy
/// stopped after the file now went to the trash.
#[expect(
    clippy::too_many_arguments,
    reason = "a copy's own appendix, bounds, cancellation and progress beside what is replaced"
)]
pub fn replace(
    version: &Path,
    present: &Path,
    trash: &Trash,
    deleted: &jiff::civil::DateTime,
    appendix: &Appendix<'_>,
    bounds: &Bounds,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&Progress),
) -> Result<Replaced, Unreplaced> {
    let folder = present.parent().unwrap_or(present).to_path_buf();
    let trashed = trash.put(present, deleted).map_err(Unreplaced::Trash)?;
    match operation::copy(
        &[version.to_path_buf()],
        &folder,
        appendix,
        bounds,
        cancel,
        progress,
    ) {
        Ok(copied) => Ok(Replaced { trashed, copied }),
        Err(stopped) => Err(Unreplaced::Copy {
            trashed: Box::new(trashed),
            stopped: Box::new(stopped),
        }),
    }
}

/// What a state of a file is known by across snapshots: the object, what
/// it is, its size, and when it was modified and changed -- ZFS changes the
/// last whenever anything of the file changes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    /// The object's number.
    inode: u64,
    /// What it is and how large.
    kind: Kind,
    /// Its modification, in nanoseconds.
    modified: (i64, i64),
    /// Its change, in nanoseconds.
    changed: (i64, i64),
}

impl Identity {
    /// The identity `metadata` says, of `kind`.
    fn of(metadata: &Metadata, kind: &Kind) -> Self {
        Self {
            inode: metadata.ino(),
            kind: *kind,
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

/// The dataset `path` lies on and the path beneath its root, where its
/// root is the person `uid`'s ([`dataset_of`]).
fn yours<'a>(path: &Path, uid: u32, mounts: &'a [Mount]) -> Result<(&'a Mount, PathBuf), Error> {
    let (dataset, relative) = dataset_of(path, mounts)?;
    let root = fs::symlink_metadata(&dataset.point).map_err(unread(&dataset.point))?;
    if root.uid() != uid {
        return Err(Error::Unkept(Unkept::NotYours));
    }
    Ok((dataset, relative))
}

/// The dataset `path` lies on, by the mount `mounts` names for the file
/// system the kernel finds it on -- the place's own, or its folder's where
/// it is deleted -- and the path beneath the dataset's root.
fn dataset_of<'a>(path: &Path, mounts: &'a [Mount]) -> Result<(&'a Mount, PathBuf), Error> {
    let path = normal(path).ok_or(Error::Unkept(Unkept::NoDataset))?;
    let asked = mount_id(&path)
        .or_else(|| path.parent().and_then(mount_id))
        .ok_or(Error::Unkept(Unkept::NoDataset))?;
    let mount = mounts
        .iter()
        .find(|mount| mount.id == asked)
        .ok_or(Error::Unkept(Unkept::NoDataset))?;
    if mount.kind == ZFS && mount.source.as_bytes().contains(&b'@') {
        return Err(Error::Unkept(Unkept::AVersion));
    }
    if !is_dataset(mount) {
        return Err(Error::Unkept(Unkept::NoDataset));
    }
    let relative = path
        .strip_prefix(&mount.point)
        .map_err(|_| Error::Unkept(Unkept::NoDataset))?
        .to_path_buf();
    if relative.starts_with(CONTROL) {
        return Err(Error::Unkept(Unkept::AVersion));
    }
    Ok((mount, relative))
}

/// Whether `mount` is a ZFS dataset shown whole: no snapshot, and its
/// root the dataset's.
fn is_dataset(mount: &Mount) -> bool {
    mount.kind == ZFS && !mount.source.as_bytes().contains(&b'@') && mount.root == Path::new("/")
}

/// The identifier of the mount the kernel finds `path` on.
fn mount_id(path: &Path) -> Option<u64> {
    atomos_syscall::fs::statx(CWD, path, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MNT_ID)
        .ok()
        .map(|status| status.stx_mnt_id)
}

/// Whether the folder that holds `relative` in the snapshot `directory` is
/// in the snapshot, its links resolved: a folder of the path that was a
/// link when the snapshot was taken may lead out of it. None where the
/// kernel cannot say.
fn within(directory: &Path, relative: &Path) -> Option<bool> {
    let Some(folder) = relative
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
    else {
        return Some(true);
    };
    let snapshot = fs::canonicalize(directory).ok()?;
    let reached = fs::canonicalize(directory.join(folder)).ok()?;
    Some(reached.starts_with(snapshot))
}

/// Where the kernel finds `path`, a place shown, its own link resolved
/// too: a link to the snapshots, or into one, is where it leads. Where it
/// is not there, [`normal`].
fn shown(path: &Path) -> Option<PathBuf> {
    fs::canonicalize(path).ok().or_else(|| normal(path))
}

/// `path` with its folders' links resolved and nothing relative left in
/// it: where the kernel finds it. Its last part is kept as it is named, so
/// that a deleted file, or a link, is named for itself.
fn normal(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let folder = fs::canonicalize(path.parent()?).ok()?;
    (name != OsStr::new("..")).then(|| folder.join(name))
}

/// The backup's snapshots of the dataset whose root is `root`: each moment
/// with the snapshot's directory, newest first, [`MOST_SNAPSHOTS`] at the
/// most.
fn snapshots(root: &Path) -> Result<Vec<(Moment, PathBuf)>, Error> {
    let directory = root.join(SNAPSHOTS);
    let listed = match fs::read_dir(&directory) {
        Ok(listed) => listed,
        Err(error) if Errno::from_io_error(&error) == Some(Errno::NOENT) => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(unread(&directory)(error)),
    };
    let mut snapshots: Vec<(Moment, PathBuf)> = listed
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name: OsString = entry.file_name();
            Some((Moment::of_snapshot(name.to_str()?)?, entry.path()))
        })
        .collect();
    snapshots.sort_by(|one, other| other.0.cmp(&one.0));
    snapshots.truncate(MOST_SNAPSHOTS);
    Ok(snapshots)
}

/// Where `relative` lies beneath the snapshot's directory `directory`:
/// the snapshot itself, entered, where `relative` is the dataset's root --
/// so that it is mounted as a folder in it is.
fn beneath(directory: &Path, relative: &Path) -> PathBuf {
    if relative.as_os_str().is_empty() {
        directory.join(".")
    } else {
        directory.join(relative)
    }
}

/// What `metadata`, of `path`, is as a version: a file with its size, a
/// folder with its entries; none for a link, a device, a pipe or a socket,
/// which no version offers.
fn kind_of(path: &Path, metadata: &Metadata) -> Option<Kind> {
    if metadata.is_file() {
        Some(Kind::File {
            bytes: metadata.len(),
        })
    } else if metadata.is_dir() {
        let entries = fs::read_dir(path).map_or(0, |listed| listed.take(MOST_ENTRIES).count());
        Some(Kind::Folder { entries })
    } else {
        None
    }
}

/// Whether the person may read the version at `path` as it was kept: a
/// file's contents, a folder's entries and the files in it.
fn readable(path: &Path, kind: &Kind) -> bool {
    let access = match kind {
        Kind::File { .. } => Access::READ_OK,
        Kind::Folder { .. } => Access::READ_OK | Access::EXEC_OK,
    };
    atomos_syscall::fs::accessat(CWD, path, access, AtFlags::empty()).is_ok()
}

/// What makes a failure to read `path` an [`Error::Unread`].
fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |error| Error::Unread {
        path: path.to_path_buf(),
        source: Errno::from_io_error(&error).unwrap_or(Errno::IO),
    }
}
