// SPDX-License-Identifier: Apache-2.0

//! One trash directory (the Trash Specification 1.0's "trash directory"):
//! the home trash, `$XDG_DATA_HOME/Trash`, or a top directory's,
//! `$topdir/.Trash/$uid` where the administrator made `$topdir/.Trash`
//! (a directory, not a link, its sticky bit set) and `$topdir/.Trash-$uid`
//! where not -- each with its `files` and its `info`.
//!
//! **Nothing in a trash is followed.** The directory a trash is in is
//! opened by its path, the person's or the mount's; every name below it --
//! `Trash`, `.Trash`, `$uid`, `.Trash-$uid`, `files`, `info` and each name
//! in them -- is reached from its directory's descriptor through no link
//! (`O_NOFOLLOW`, one name at a time: `openat2`'s resolution is refused
//! under systemd's `RestrictSUIDSGID=`, which an app's unit carries), and
//! what is checked of it -- the sticky bit, the owner -- is checked of the
//! directory opened, never of a name looked at before. A link planted as
//! the trash or in it sends nothing elsewhere (CVE-2026-40354's class).
//!
//! **A file is put in as the specification orders it**: its information
//! file is written first, whole, into a file of `info` no name reaches
//! yet, and given a name free there by the one way a name gets content
//! (`atomos_syscall_process::replacement`, CONTRIBUTING §5d rule 52):
//! synced, then named where nothing has the name -- so that two programs
//! putting a file in at once never share one, and no reader meets a
//! record cut short -- and `info` synced; only then is the file placed in
//! `files` under the same name, never over what is there. On a file system without unnamed files the record is written
//! under a staging name first ([`STAGING`] and the writer's process),
//! which opening the trash takes away once its writer is gone.
//! A crash between the two leaves an information file whose file is still
//! in its place, which a reader passes over, and never a file in the trash
//! whose origin nobody knows. The file is placed by a rename, synced under
//! its new name where it lies on FAT -- a removable disk's file system more
//! often than not, whose rename leaves the new name's first cluster and
//! length to that write-back (`replacement::moved_durably`) -- and then
//! the folder it left and the one it came to are synced, in that order, so
//! that a power cut after the put leaves it whole in the trash; a restore
//! alike, before its information goes.
//!
//! **A file is restored never over what is at its place**, and an undo
//! restores only while the entry's information still says the place and
//! the deletion date it put there: a name in the trash is taken again once
//! what had it is gone.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Component, Path, PathBuf};

use atomos_syscall::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fstat, mkdirat, open_beneath, openat, statat,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, Replacement, Uncommitted, Unflushed, directory_synced,
    moved_durably,
};
use jiff::civil::DateTime;

use crate::info::{self, Info};
use crate::{ATTEMPTS, Error, Step, names};

/// The mode a trash's directories are made with: their owner's alone, for
/// what a person deleted is theirs to see.
pub(crate) const PRIVATE: u32 = 0o700;

/// The sticky bit (`S_ISVTX`), which an administrator's `$topdir/.Trash`
/// must carry.
const STICKY: u32 = 0o1000;

/// How the name of an information file a writer has not named yet begins,
/// on a file system without unnamed files: this prefix, the writer's
/// process ID and `-`.
pub const STAGING: &str = ".atomos-trash-";

/// Which of the specification's trash directories a [`Directory`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The home trash, `$XDG_DATA_HOME/Trash`.
    Home,
    /// A top directory's shared trash, `$topdir/.Trash/$uid`.
    Shared,
    /// A top directory's trash of the person's own, `$topdir/.Trash-$uid`.
    Own,
}

/// Whether a trash that is not there is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Making {
    /// Made where it is not there: a file is put in.
    Made,
    /// Taken only where it is there: the trash is listed or emptied.
    Found,
}

/// A trash directory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Directory {
    /// The directory a relative path of its information is from: the
    /// top directory, or for the home trash the data directory.
    top: PathBuf,
    /// The trash directory.
    root: PathBuf,
    /// Which it is.
    kind: Kind,
    /// The person's user ID, which a top directory's trash is named and
    /// owned by.
    uid: u32,
}

/// A trash directory's `files` and `info`, open.
#[derive(Debug)]
pub struct Opened {
    /// `files`, where the files put in the trash are.
    pub files: OwnedFd,
    /// `info`, where their information files are.
    pub info: OwnedFd,
}

/// A file put in a trash: where it was, its name there, and the deletion
/// date its information file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trashed {
    /// The trash it is in.
    pub directory: Directory,
    /// Its name in the trash's `files`, and with [`info::SUFFIX`] its
    /// information file's in `info`.
    pub name: OsString,
    /// Where it was.
    pub original: PathBuf,
    /// When it was put in the trash, in local time, to the second.
    pub deleted: DateTime,
}

impl Trashed {
    /// Where it is now.
    #[must_use]
    pub fn file(&self) -> PathBuf {
        self.directory.files().join(&self.name)
    }

    /// Its information file.
    #[must_use]
    pub fn info_file(&self) -> PathBuf {
        self.directory.info_file(&self.name)
    }
}

/// One thing in a trash, as a listing finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The trash it is in.
    pub directory: Directory,
    /// Its name in the trash's `files`.
    pub name: OsString,
    /// Its information, where its information file is there and reads.
    pub info: Option<Info>,
    /// Where it was, absolute, where its information says.
    pub original: Option<PathBuf>,
}

impl Entry {
    /// Its path in the trash's `files`.
    #[must_use]
    pub fn file(&self) -> PathBuf {
        self.directory.files().join(&self.name)
    }

    /// The path of its information file, there or not.
    #[must_use]
    pub fn info_file(&self) -> PathBuf {
        self.directory.info_file(&self.name)
    }
}

/// What a restore goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Basis {
    /// A record of a put: the entry's information must still say the
    /// place and this deletion date, and no folder on the way is made.
    Record(DateTime),
    /// An entry as the trash was listed: the folders on the way made where
    /// they are gone.
    Listing,
}

impl Directory {
    /// The home trash: `Trash` in the person's data directory `data_home`
    /// (`$XDG_DATA_HOME`, `~/.local/share` where it is not set), the
    /// person `uid`.
    #[must_use]
    pub fn home(data_home: &Path, uid: u32) -> Self {
        Self {
            top: data_home.to_owned(),
            root: data_home.join("Trash"),
            kind: Kind::Home,
            uid,
        }
    }

    /// The trash of the top directory `top` for the person `uid`, as the
    /// specification chooses it: `$topdir/.Trash/$uid` where `.Trash` is a
    /// directory, no link, with its sticky bit set, and `$uid` in it is
    /// there as the person's directory or, `making`, is made; else
    /// `$topdir/.Trash-$uid`, there as the person's directory or, `making`,
    /// made. A `.Trash` that fails a check is passed over for
    /// `.Trash-$uid`, as the specification's method (1) says ("the
    /// implementation MUST NOT use this directory for either trashing or
    /// undeleting files"). None where neither can be had:
    /// the top directory keeps no trash for the person.
    #[must_use]
    pub fn top(top: &Path, uid: u32, making: Making) -> Option<Self> {
        let shared = Self::of_kind(top, uid, Kind::Shared);
        if shared.trash_directory(making).is_ok() {
            return Some(shared);
        }
        let own = Self::of_kind(top, uid, Kind::Own);
        own.trash_directory(making).is_ok().then_some(own)
    }

    /// Every trash of the top directory `top` for the person `uid` that is
    /// there and passes its checks, none made: `$topdir/.Trash/$uid` and
    /// `$topdir/.Trash-$uid` both, where both are -- a person's own trash
    /// made before the administrator made `.Trash` holds files still.
    pub(crate) fn found(top: &Path, uid: u32) -> Vec<Self> {
        [Kind::Shared, Kind::Own]
            .into_iter()
            .map(|kind| Self::of_kind(top, uid, kind))
            .filter(|directory| directory.trash_directory(Making::Found).is_ok())
            .collect()
    }

    /// The top directory `top`'s trash of `kind` for the person `uid`.
    fn of_kind(top: &Path, uid: u32, kind: Kind) -> Self {
        let root = match kind {
            Kind::Shared => top.join(".Trash").join(uid.to_string()),
            Kind::Home | Kind::Own => top.join(format!(".Trash-{uid}")),
        };
        Self {
            top: top.to_owned(),
            root,
            kind,
            uid,
        }
    }

    /// Which of the specification's trash directories it is.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The directory a relative path of its information is from.
    #[must_use]
    pub fn top_directory(&self) -> &Path {
        &self.top
    }

    /// The trash directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The trash's `files`.
    #[must_use]
    pub fn files(&self) -> PathBuf {
        self.root.join("files")
    }

    /// The trash's `info`.
    #[must_use]
    pub fn info(&self) -> PathBuf {
        self.root.join("info")
    }

    /// The information file of `name` in `files`.
    fn info_file(&self, name: &OsStr) -> PathBuf {
        let mut info_name = name.to_owned();
        info_name.push(info::SUFFIX);
        self.info().join(info_name)
    }

    /// Puts the file at the absolute `path` in this trash (the module's
    /// words), `deleted` the local time its information says.
    ///
    /// # Errors
    ///
    /// [`Error::Relative`], [`Error::Unnamed`], [`Error::OtherFileSystem`]
    /// for a file this trash's `files` cannot take by a rename,
    /// [`Error::NoFreeName`], and what the system said.
    pub fn put(&self, path: &Path, deleted: &DateTime) -> Result<Trashed, Error> {
        let (original, folder, name) = open_containing_folder(path, Step::Put)?;
        self.put_at(folder.as_fd(), &name, &original, deleted)
    }

    /// Puts the file `name` in the open `folder` in this trash, renamed
    /// into its `files` (the module's words), its information saying
    /// `original` and `deleted`.
    ///
    /// # Errors
    ///
    /// [`Error::Relative`] where `original` is not absolute,
    /// [`Error::OtherFileSystem`] for a file this trash's `files` cannot
    /// take, [`Error::NoFreeName`] past [`ATTEMPTS`] names, and what the
    /// system said.
    pub fn put_at(
        &self,
        folder: BorrowedFd<'_>,
        name: &OsStr,
        original: &Path,
        deleted: &DateTime,
    ) -> Result<Trashed, Error> {
        if !original.is_absolute() {
            return Err(Error::Relative {
                path: original.to_owned(),
            });
        }
        let original: PathBuf = original.components().collect();
        let original = match self.kind {
            Kind::Home => original,
            Kind::Shared | Kind::Own => self.below_top(original)?,
        };
        let deleted = whole_second(*deleted);
        let status = atomos_syscall::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(system_failure(Step::Put, &original))?;
        let opened = self.opened(Making::Made, Step::Put)?;
        let files = self.files();
        let trash =
            atomos_syscall::fs::fstat(&opened.files).map_err(system_failure(Step::Put, &files))?;
        if status.st_dev != trash.st_dev {
            return Err(Error::OtherFileSystem { path: original });
        }
        let text = Info {
            path: self.said(&original),
            deleted,
        }
        .text()
        .map_err(io::Error::other)
        .map_err(system_failure(Step::Put, &original))?;
        // An information file handed back by a name taken, for the next.
        let mut staged: Option<Replacement> = None;
        for attempt in 1..=ATTEMPTS {
            let candidate = names::candidate(name, attempt);
            let mut info_name = candidate.clone();
            info_name.push(info::SUFFIX);
            // The information whole and named in `info`, both on the disk,
            // before the file is placed -- the specification's order
            // survives a crash -- and never under a name another writer has
            // taken: the one way a name gets content (CONTRIBUTING §5d rule
            // 52).
            let committed = staged
                .take()
                .map_or_else(|| written(opened.info.as_fd(), &info_name, &text), Ok)
                .map_err(Uncommitted::Failed)
                .and_then(|replacement| replacement.commit_as(&info_name));
            match committed {
                Ok(()) => {}
                Err(Uncommitted::Taken(replacement)) => {
                    staged = Some(*replacement);
                    continue;
                }
                Err(Uncommitted::Failed(error)) => {
                    return Err(system_failure(Step::Put, &self.info().join(&info_name))(
                        error,
                    ));
                }
            }
            let in_place = moved_durably(
                Name::in_directory(folder, name),
                Name::in_directory(opened.files.as_fd(), &candidate),
                Existing::Refused,
            );
            // Moved, also where its sync under the new name failed after
            // (`Unflushed`): its information stays with it.
            if in_place.as_ref().is_err_and(|error| !Unflushed::is(error)) {
                // The information of a file that is not in the trash goes
                // again; a failure to take it away leaves an information
                // file without its file, which every reader passes over.
                let _ = atomos_syscall::fs::unlinkat(&opened.info, &info_name, AtFlags::empty());
            }
            match in_place {
                Ok(()) => {
                    // The name gone with the folder the file left, and then
                    // the new name on the disk with `files`, each by the one
                    // directory sync, which opens the folder for reading --
                    // also one handed in as `O_PATH` (the portal's).
                    directory_synced(Name::directory(folder))
                        .map_err(system_failure(Step::Put, &original))?;
                    directory_synced(Name::directory(opened.files.as_fd()))
                        .map_err(system_failure(Step::Put, &files))?;
                    return Ok(Trashed {
                        directory: self.clone(),
                        name: candidate,
                        original,
                        deleted,
                    });
                }
                // A file of that name is in `files` without its
                // information: it is left, and another name taken.
                Err(error)
                    if error.kind() == io::ErrorKind::AlreadyExists && !Unflushed::is(&error) => {}
                Err(error) => return Err(system_failure(Step::Put, &original)(error)),
            }
        }
        Err(Error::NoFreeName { path: original })
    }

    /// What an information file of this trash says of `original`: the
    /// absolute path in the home trash, the path relative to the top
    /// directory in a top directory's, as the specification recommends --
    /// absolute where `original` is not below it.
    fn said(&self, original: &Path) -> PathBuf {
        match self.kind {
            Kind::Home => original.to_owned(),
            Kind::Shared | Kind::Own => original
                .strip_prefix(&self.top)
                .ok()
                .filter(|relative| !relative.as_os_str().is_empty())
                .map_or_else(|| original.to_owned(), Path::to_owned),
        }
    }

    /// `original`, a file to be put in this top directory's trash, as its
    /// information says it: below the top directory, its folder's links
    /// resolved as the top directory was found ([`crate::Trash::for_file`]).
    ///
    /// # Errors
    ///
    /// [`Error::OtherFileSystem`] where it is not below the top directory.
    fn below_top(&self, original: PathBuf) -> Result<PathBuf, Error> {
        if original.starts_with(&self.top) {
            return Ok(original);
        }
        original
            .parent()
            .and_then(|folder| std::fs::canonicalize(folder).ok())
            .zip(original.file_name())
            .map(|(folder, name)| folder.join(name))
            .filter(|resolved| resolved.starts_with(&self.top))
            .ok_or(Error::OtherFileSystem { path: original })
    }

    /// Where an information file of this trash says a file was: a relative
    /// path from its top directory, or an absolute one -- in a top
    /// directory's trash only one below it, as the specification keeps an
    /// absolute path to the home trash. A path that climbs out with `..`, or
    /// a top directory's that names a place outside it, says nowhere: a
    /// crafted disk's information sends no restore elsewhere.
    fn absolute(&self, said: &Path) -> Option<PathBuf> {
        let climbs = said
            .components()
            .any(|component| component == std::path::Component::ParentDir);
        let place = self.top.join(said);
        let inside = self.kind == Kind::Home || place.starts_with(&self.top);
        (!climbs && inside).then_some(place)
    }

    /// Puts what was put in this trash as `trashed` back where it was,
    /// never over what is there, and only while its information file still
    /// says that place and `trashed`'s deletion date (an undo's restore):
    /// where it is now.
    ///
    /// # Errors
    ///
    /// [`Error::NotInTrash`] where `trashed` names no file of this trash,
    /// [`Error::Replaced`] where its information says otherwise or is gone,
    /// [`Error::Occupied`] where something is at its place, and what the
    /// system said -- `NotFound` where the folder it was in is gone.
    pub fn restore(&self, trashed: &Trashed) -> Result<PathBuf, Error> {
        if trashed.directory != *self {
            return Err(Error::NotInTrash {
                path: trashed.file(),
            });
        }
        self.restored(
            &trashed.original,
            &trashed.name,
            Basis::Record(trashed.deleted),
        )
    }

    /// Puts `entry` back where its information says it was, never over
    /// what is there, the folders on the way made where they are gone: where
    /// it is now.
    ///
    /// # Errors
    ///
    /// [`Error::NoInfo`] where its information does not say where it was,
    /// and those of [`Directory::restore`].
    pub fn restore_entry(&self, entry: &Entry) -> Result<PathBuf, Error> {
        if entry.directory != *self {
            return Err(Error::NotInTrash { path: entry.file() });
        }
        let original = entry
            .original
            .as_ref()
            .ok_or_else(|| Error::NoInfo { path: entry.file() })?;
        self.restored(original, &entry.name, Basis::Listing)
    }

    /// Puts the trash's `name` back at `original` as `basis` says.
    fn restored(&self, original: &Path, name: &OsStr, basis: Basis) -> Result<PathBuf, Error> {
        let file = self.files().join(name);
        if !is_single_name(name) {
            return Err(Error::NotInTrash { path: file });
        }
        let mut info_name = name.to_owned();
        info_name.push(info::SUFFIX);
        let opened = self.opened(Making::Found, Step::Restore)?;
        let making = match basis {
            Basis::Record(deleted) => {
                let said = read_information(opened.info.as_fd(), &info_name)
                    .and_then(|said| Some((self.absolute(&said.path)?, said.deleted)));
                if said != Some((original.to_owned(), deleted)) {
                    return Err(Error::Replaced { path: file });
                }
                Making::Found
            }
            Basis::Listing => Making::Made,
        };
        let (folder, own_name) = self.destination(original, making)?;
        match moved_durably(
            Name::in_directory(opened.files.as_fd(), name),
            Name::in_directory(folder.as_fd(), &own_name),
            Existing::Refused,
        ) {
            Ok(()) => {}
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists && !Unflushed::is(&error) =>
            {
                return Err(Error::Occupied {
                    path: original.to_owned(),
                });
            }
            Err(error) => return Err(system_failure(Step::Restore, original)(error)),
        }
        // `files` the name left, then the folder it came to, both on the
        // disk before its information goes.
        directory_synced(Name::directory(opened.files.as_fd()))
            .map_err(system_failure(Step::Restore, &file))?;
        directory_synced(Name::directory(folder.as_fd()))
            .map_err(system_failure(Step::Restore, original))?;
        self.forgotten(&opened, name, Step::Restore)?;
        Ok(original.to_owned())
    }

    /// The open folder `original` is restored into, and its name there: in
    /// the home trash by its path, its folders made where `making` says so;
    /// in a top directory's reached from the top directory one name at a
    /// time through no link, its folders made there alike -- so that a
    /// crafted disk's information makes or enters no folder outside it.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] for a place that names no file in a folder below
    /// a top directory, [`Error::Unusable`] for a link or no folder on the
    /// way, and what the system said.
    fn destination(&self, original: &Path, making: Making) -> Result<(OwnedFd, OsString), Error> {
        if self.kind == Kind::Home {
            if making == Making::Made
                && let Some(parent) = original.parent()
            {
                std::fs::create_dir_all(parent).map_err(system_failure(Step::Restore, parent))?;
            }
            let (_, folder, name) = open_containing_folder(original, Step::Restore)?;
            return Ok((folder, name));
        }
        let placed = original
            .strip_prefix(&self.top)
            .ok()
            .and_then(|relative| Some((relative.parent()?, relative.file_name()?)));
        let Some((below, name)) = placed else {
            return Err(Error::Unnamed {
                path: original.to_owned(),
            });
        };
        let folder = open_directory_following_links(&self.top)
            .and_then(|top| {
                open_below(top.as_fd(), below, making).map_err(|failure| failure.below(&self.top))
            })
            .map_err(|failure| failure.said(Step::Restore))?;
        Ok((folder, name.to_owned()))
    }

    /// The first `bounds` things in this trash, by their names, each with
    /// its information; nothing where the trash is not there.
    ///
    /// # Errors
    ///
    /// What the system said, and [`Error::TooMany`] for a `files` that
    /// holds more than [`crate::MOST_ENTRIES`] names.
    pub fn list(&self, bounds: usize) -> Result<(Vec<Entry>, bool), Error> {
        let Some(opened) = self.existing(Step::List)? else {
            return Ok((Vec::new(), false));
        };
        let names = self.names(&opened, Step::List)?;
        let truncated = names.len() > bounds;
        let entries = names
            .into_iter()
            .take(bounds)
            .map(|name| {
                let mut info_name = name.clone();
                info_name.push(info::SUFFIX);
                let info = read_information(opened.info.as_fd(), &info_name);
                let original = info.as_ref().and_then(|info| self.absolute(&info.path));
                Entry {
                    directory: self.clone(),
                    name,
                    info,
                    original,
                }
            })
            .collect();
        Ok((entries, truncated))
    }

    /// The names in this trash's `files`, in their order.
    ///
    /// # Errors
    ///
    /// What the system said, and [`Error::TooMany`] past
    /// [`crate::MOST_ENTRIES`].
    pub fn names(&self, opened: &Opened, step: Step) -> Result<Vec<OsString>, Error> {
        self.names_at_most(opened, step, crate::MOST_ENTRIES)
    }

    /// [`Directory::names`], `most` names read at most.
    fn names_at_most(
        &self,
        opened: &Opened,
        step: Step,
        most: usize,
    ) -> Result<Vec<OsString>, Error> {
        let files = self.files();
        let mut names = Vec::new();
        for entry in Dir::read_from(&opened.files).map_err(system_failure(step, &files))? {
            let entry = entry.map_err(system_failure(step, &files))?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name != "." && name != ".." {
                if names.len() == most {
                    return Err(Error::TooMany { step, path: files });
                }
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Takes away the information file of `name`, whose file has left
    /// `files` -- restored, or deleted for good by its caller: there or
    /// not, it is gone after.
    ///
    /// # Errors
    ///
    /// [`Error::NotInTrash`] for a name that is no name in `files`, and what
    /// the system said.
    pub fn forget(&self, opened: &Opened, name: &OsStr) -> Result<(), Error> {
        self.forgotten(opened, name, Step::Delete)
    }

    /// [`Directory::forget`], a failure said as one of `step`.
    fn forgotten(&self, opened: &Opened, name: &OsStr, step: Step) -> Result<(), Error> {
        if !is_single_name(name) {
            return Err(Error::NotInTrash {
                path: self.files().join(name),
            });
        }
        let mut info_name = name.to_owned();
        info_name.push(info::SUFFIX);
        match atomos_syscall::fs::unlinkat(&opened.info, &info_name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(system_failure(step, &self.info().join(&info_name))(error)),
        }
    }

    /// This trash's `files` and `info`, open through no link; nothing where
    /// the trash, or one of them, is not there.
    ///
    /// # Errors
    ///
    /// What the system said, and [`Error::Unusable`] for a trash that fails
    /// its checks.
    pub fn existing(&self, step: Step) -> Result<Option<Opened>, Error> {
        match self.opened(Making::Found, step) {
            Ok(opened) => Ok(Some(opened)),
            Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// This trash's `files` and `info`, open through no link; made, each its
    /// owner's alone, where `making` says so.
    fn opened(&self, making: Making, step: Step) -> Result<Opened, Error> {
        let root = self
            .trash_directory(making)
            .map_err(|failure| failure.said(step))?;
        let opened = Opened {
            files: open_subdirectory_for(
                root.as_fd(),
                OsStr::new("files"),
                &self.files(),
                making,
                step,
            )?,
            info: open_subdirectory_for(
                root.as_fd(),
                OsStr::new("info"),
                &self.info(),
                making,
                step,
            )?,
        };
        swept(&opened.info);
        Ok(opened)
    }

    /// The trash directory, open through no link, checked as the
    /// specification asks of its kind; made where `making` says so.
    fn trash_directory(&self, making: Making) -> Result<OwnedFd, Unopened> {
        let top = match (self.kind, making) {
            (Kind::Home, Making::Made) => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(PRIVATE)
                    .create(&self.top)
                    .map_err(|source| Unopened::Io(self.top.clone(), source))?;
                open_directory_following_links(&self.top)?
            }
            _ => open_directory_following_links(&self.top)?,
        };
        match self.kind {
            Kind::Home => open_subdirectory(top.as_fd(), OsStr::new("Trash"), &self.root, making),
            Kind::Shared => {
                let shared = self.top.join(".Trash");
                let administered =
                    open_subdirectory(top.as_fd(), OsStr::new(".Trash"), &shared, Making::Found)?;
                let status = directory_status(administered.as_fd(), &shared)?;
                if status.st_mode & STICKY == 0 {
                    return Err(Unopened::Unusable(shared));
                }
                let uid = OsString::from(self.uid.to_string());
                let own = open_subdirectory(administered.as_fd(), &uid, &self.root, making)?;
                self.owned(own)
            }
            Kind::Own => {
                let name = OsString::from(format!(".Trash-{}", self.uid));
                let own = open_subdirectory(top.as_fd(), &name, &self.root, making)?;
                self.owned(own)
            }
        }
    }

    /// `directory`, where it is the person's: a top directory's trash of
    /// another's -- or made on a file system that gives every file one
    /// owner, as FAT does -- is no trash of theirs.
    fn owned(&self, directory: OwnedFd) -> Result<OwnedFd, Unopened> {
        let status = directory_status(directory.as_fd(), &self.root)?;
        if status.st_uid != self.uid {
            return Err(Unopened::Unusable(self.root.clone()));
        }
        Ok(directory)
    }
}

/// Why a trash directory was not opened.
#[derive(Debug)]
enum Unopened {
    /// The system said why.
    Io(PathBuf, io::Error),
    /// It failed the specification's checks.
    Unusable(PathBuf),
}

impl Unopened {
    /// The same, its path -- one relative to `top` -- said from `top`.
    fn below(self, top: &Path) -> Self {
        match self {
            Self::Io(path, source) => Self::Io(top.join(path), source),
            Self::Unusable(path) => Self::Unusable(top.join(path)),
        }
    }

    /// The trash's error, `step` what it was doing.
    fn said(self, step: Step) -> Error {
        match self {
            Self::Io(path, source) => Error::Io { step, path, source },
            Self::Unusable(path) => Error::Unusable { step, path },
        }
    }
}

/// opens the directory at `path` as its path says it, links in the path followed (a
/// data directory or a mount point is the person's or the system's), read-only, close-on-exec
/// and as a directory; the system's refusal is [`Unopened::Io`].
fn open_directory_following_links(path: &Path) -> Result<OwnedFd, Unopened> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY;
    openat(CWD, path, flags, Mode::empty())
        .map_err(|errno| Unopened::Io(path.to_path_buf(), errno.into()))
}

/// opens the directory `name` in the open directory `folder` through no link; where
/// `making` is [`Making::Made`], it is first made with the mode [`PRIVATE`], one there already
/// being no error. A link or anything not a directory there is [`Unopened::Unusable`], any
/// other refusal [`Unopened::Io`]; `path` is only what these name.
fn open_subdirectory(
    folder: BorrowedFd<'_>,
    name: &OsStr,
    path: &Path,
    making: Making,
) -> Result<OwnedFd, Unopened> {
    open_or_make(folder, name, path, making, Mode::from_raw_mode(PRIVATE))
}

/// the same as [`open_subdirectory`], its failure said as the crate's [`Error`] of
/// `step`.
fn open_subdirectory_for(
    folder: BorrowedFd<'_>,
    name: &OsStr,
    path: &Path,
    making: Making,
    step: Step,
) -> Result<OwnedFd, Error> {
    open_subdirectory(folder, name, path, making).map_err(|unopened| unopened.said(step))
}

/// the status of the open `directory`; the system's refusal is [`Unopened::Io`]
/// naming `path`.
fn directory_status(directory: BorrowedFd<'_>, path: &Path) -> Result<Stat, Unopened> {
    fstat(directory).map_err(|errno| Unopened::Io(path.to_path_buf(), errno.into()))
}

/// the information file `name` in the open `info` directory, read through the one bounded read
/// (`atomos_syscall_process::bounded`).
///
/// It is `Some` only where the entry is a regular file reached through no link, at most
/// [`Info::LONGEST`] bytes long, UTF-8 text, and [`Info::read`] takes it; `None` otherwise. No
/// link, device or FIFO is ever opened as one, and opening never waits on a FIFO.
fn read_information(info: BorrowedFd<'_>, name: &OsStr) -> Option<Info> {
    let regular = |status: &Stat| FileType::from_raw_mode(status.st_mode) == FileType::RegularFile;
    // A first look at the entry itself, so that no link, device or FIFO is opened.
    statat(info, name, AtFlags::SYMLINK_NOFOLLOW)
        .ok()
        .filter(regular)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = File::from(openat(info, name, flags, Mode::empty()).ok()?);
    // The entry may have been replaced since the look: what was opened is looked at again.
    fstat(&file).ok().filter(regular)?;
    let longest = u64::try_from(Info::LONGEST).ok()?;
    Info::read(&bounded::read_text(file, longest).ok()?).ok()
}

/// whether `name` is exactly one name in a directory: not empty, no `/`, no NUL
/// byte, not `.` or `..`.
fn is_single_name(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && !bytes.contains(&b'/')
        && !bytes.contains(&0)
        && name != "."
        && name != ".."
}

/// for the absolute `path` of a file, the path normalised (no `.` component, no
/// repeated `/`), its folder opened as [`open_directory_following_links`] opens it, and its
/// last name.
///
/// A path not absolute is [`Error::Relative`]; one with no folder or no last name (`/`, or a
/// path ending in `..`) is [`Error::Unnamed`]; the folder's failure is said as `step`.
pub(crate) fn open_containing_folder(
    path: &Path,
    step: Step,
) -> Result<(PathBuf, OwnedFd, OsString), Error> {
    if !path.is_absolute() {
        return Err(Error::Relative {
            path: path.to_path_buf(),
        });
    }
    let normal: PathBuf = path.components().collect();
    let folder = normal.parent().map(Path::to_path_buf);
    let name = normal.file_name().map(OsStr::to_os_string);
    let (Some(folder), Some(name)) = (folder, name) else {
        return Err(Error::Unnamed { path: normal });
    };
    let opened = open_directory_following_links(&folder).map_err(|unopened| unopened.said(step))?;
    Ok((normal, opened, name))
}

/// `time` cut to its whole second, as the specification's `DeletionDate` has no
/// fraction of a second.
fn whole_second(time: DateTime) -> DateTime {
    // Setting the fraction of a valid time to zero always gives a valid time; the original is
    // kept only where jiff would refuse anyway.
    time.with().subsec_nanosecond(0).build().unwrap_or(time)
}

/// The information file `text`, written whole into a file of the open
/// `info` that no name reaches yet -- or, on a file system without unnamed
/// files, one under this process's staging name ([`staging_prefix`]),
/// which [`swept`] takes away where its writer is gone -- to be named
/// `info_name` or another.
fn written(info: BorrowedFd<'_>, info_name: &OsStr, text: &str) -> Result<Replacement, io::Error> {
    let replacement = Replacement::in_directory(
        info,
        info_name,
        (Attributes::mode(0o600), Existing::Refused),
        &staging_prefix(),
    )?;
    let mut writer: &File = replacement.file();
    writer.write_all(text.as_bytes())?;
    Ok(replacement)
}

/// How the name begins that an information file is written under before it
/// is named, where its file system has no unnamed files: the trash's own
/// prefix and this process's ID, so that [`swept`] leaves a living writer's
/// alone.
fn staging_prefix() -> String {
    format!("{STAGING}{}-", std::process::id())
}

/// Takes away from the open `info` every information file a writer left
/// under its staging name ([`staging_prefix`]), stopped before it named
/// it, where that writer's process is gone. No staging file is ever listed:
/// a listing reads `files`. A file that cannot be read or taken away is
/// left; a writer in another process namespace, whose process this one
/// cannot see, loses its put to a sweep, which then fails whole.
fn swept(info: &OwnedFd) {
    let own = std::process::id();
    for entry in Dir::read_from(info).into_iter().flatten().flatten() {
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        let writer = name
            .to_str()
            .and_then(|name| name.strip_prefix(STAGING))
            .and_then(|rest| rest.split_once('-'))
            .and_then(|(process, _)| process.parse::<u32>().ok());
        let gone =
            |process: u32| process != own && !Path::new("/proc").join(process.to_string()).exists();
        if writer.is_some_and(gone) {
            let _ = atomos_syscall::fs::unlinkat(info, name, AtFlags::empty());
        }
    }
}

/// for `step` and `path`, a closure turning a system error into [`Error::Io`].
fn system_failure<E: Into<io::Error>>(step: Step, path: &Path) -> impl FnOnce(E) -> Error + use<E> {
    let path = path.to_path_buf();
    move |source| Error::Io {
        step,
        path,
        source: source.into(),
    }
}

/// the directory at the relative `path` below the open directory `top`, opened by the one
/// opener beneath a directory, [`open_beneath`], following no link.
///
/// Every component of `path` must be a normal name: `..`, `.` or a root is
/// [`Unopened::Unusable`] before anything is made, and so is a link or anything not a
/// directory on the way. The whole path is opened at once. Where a folder on it is missing
/// and `making` is [`Making::Made`], the path is then walked name by name, each missing
/// folder made first, with the mode `0o777` less the process's umask, and opened by the
/// opener from the one before; otherwise a missing one is [`Unopened::Io`] of the kind
/// `NotFound`. A path of `PATH_MAX` bytes or more is [`Unopened::Io`] before anything is
/// made, as the opener refuses it. An empty `path` is `top` itself, duplicated. So no folder
/// is made or entered outside `top`, whatever a stranger crafted on the disk.
fn open_below(top: BorrowedFd<'_>, path: &Path, making: Making) -> Result<OwnedFd, Unopened> {
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(Unopened::Unusable(path.to_path_buf()));
    }
    // The names alone, each parted from the next by one `/`, as the opener takes them.
    let names: PathBuf = path.components().collect();
    if names.as_os_str().is_empty() {
        return top_itself(top);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY;
    match open_beneath(top, names.as_os_str().as_bytes(), flags, Mode::empty()) {
        Err(errno) if errno == Errno::NOENT && making == Making::Made => {}
        opened => return opened.map_err(|errno| refusal(&names, errno)),
    }
    // A folder made on the way is the person's, not the trash's: the umask decides its mode.
    let mode = Mode::from_raw_mode(0o777);
    let mut current = top_itself(top)?;
    let mut reached = PathBuf::new();
    for name in &names {
        reached.push(name);
        current = open_or_make(current.as_fd(), name, &reached, making, mode)?;
    }
    Ok(current)
}

/// the open directory `top` itself, a descriptor of its own: `.` in it.
fn top_itself(top: BorrowedFd<'_>) -> Result<OwnedFd, Unopened> {
    openat(top, ".", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
        .map_err(|errno| Unopened::Io(PathBuf::new(), errno.into()))
}

/// opens the directory `name` in the open directory `folder` by the one opener beneath a
/// directory, through no link, first making it with `mode` where `making` is
/// [`Making::Made`], one there already being no error. A link or anything not a directory
/// there is [`Unopened::Unusable`], any other refusal [`Unopened::Io`]; `path` is only what
/// these name.
fn open_or_make(
    folder: BorrowedFd<'_>,
    name: &OsStr,
    path: &Path,
    making: Making,
    mode: Mode,
) -> Result<OwnedFd, Unopened> {
    if matches!(making, Making::Made)
        && let Err(errno) = mkdirat(folder, name, mode)
        && errno != Errno::EXIST
    {
        return Err(Unopened::Io(path.to_path_buf(), errno.into()));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY;
    open_beneath(folder, name.as_bytes(), flags, Mode::empty())
        .map_err(|errno| refusal(path, errno))
}

/// What the opener's `errno` for `path` is to the trash: a link or anything not a directory
/// on the way -- refused by `O_NOFOLLOW` (`ELOOP`) or by a name that must be a directory
/// (`ENOTDIR`) -- is [`Unopened::Unusable`], any other refusal [`Unopened::Io`].
fn refusal(path: &Path, errno: Errno) -> Unopened {
    if errno == Errno::LOOP || errno == Errno::NOTDIR {
        Unopened::Unusable(path.to_path_buf())
    } else {
        Unopened::Io(path.to_path_buf(), errno.into())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File};
    use std::io;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    use atomos_syscall::fs::{FileType, fstat};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::replacement::{Name, directory_synced};
    use jiff::civil::date;
    use proptest::prelude::*;

    use super::{Directory, Kind};
    use super::{
        Making, PRIVATE, Unopened, directory_status, is_single_name, open_below,
        open_containing_folder, open_directory_following_links, open_subdirectory,
        open_subdirectory_for, read_information, staging_prefix, swept, system_failure,
        whole_second,
    };
    use crate::info::Info;
    use crate::{Error, Step};

    /// Verifies: a trash's `files` is read for a bounded number of names,
    /// so that a crafted disk holds no listing up without end.
    /// Technique: boundary value analysis -- as many names as the bound, and
    /// one more. Oracle: the names up to it, [`Error::TooMany`] past it.
    #[test]
    fn a_trash_holding_more_names_than_its_bound_says_so() {
        let scratch = sure(tempfile::tempdir());
        let home = Directory::home(scratch.path(), 1000);
        let opened = sure(home.opened(Making::Made, Step::Put));
        for name in ["b", "a"] {
            let _ = sure(File::create(home.files().join(name)));
        }
        assert_eq!(sure(home.names_at_most(&opened, Step::List, 2)), ["a", "b"]);
        let _ = sure(File::create(home.files().join("c")));
        assert!(matches!(
            home.names_at_most(&opened, Step::List, 2),
            Err(Error::TooMany {
                step: Step::List,
                ..
            })
        ));
    }

    /// What a test's step answered, or the test fails saying why.
    fn sure<T, E: std::error::Error>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: the Trash Specification 1.0's `Path` key: absolute for
    /// the home trash, relative to the top directory for a top directory's.
    /// Technique: equivalence partitioning -- each kind, and a path not
    /// below the top directory. Oracle: the specification.
    #[test]
    fn a_path_is_said_absolute_at_home_and_relative_to_a_top_directory() {
        let home = Directory::home(Path::new("/home/ada/.local/share"), 1000);
        assert_eq!(home.kind(), Kind::Home);
        assert_eq!(
            home.said(Path::new("/home/ada/a.txt")),
            Path::new("/home/ada/a.txt")
        );
        let mut top = Directory::home(Path::new("/media/ada/stick"), 1000);
        top.kind = Kind::Own;
        assert_eq!(
            top.said(Path::new("/media/ada/stick/dir/a.txt")),
            Path::new("dir/a.txt")
        );
        assert_eq!(
            top.said(Path::new("/elsewhere/a.txt")),
            Path::new("/elsewhere/a.txt")
        );
        assert_eq!(
            top.absolute(Path::new("dir/a.txt")).as_deref(),
            Some(Path::new("/media/ada/stick/dir/a.txt"))
        );
        assert_eq!(top.absolute(Path::new("/elsewhere/a.txt")), None);
        assert_eq!(
            top.absolute(Path::new("/media/ada/stick/dir/a.txt"))
                .as_deref(),
            Some(Path::new("/media/ada/stick/dir/a.txt"))
        );
        assert_eq!(
            home.absolute(Path::new("/elsewhere/a.txt")).as_deref(),
            Some(Path::new("/elsewhere/a.txt"))
        );
        assert_eq!(top.absolute(Path::new("dir/../../a.txt")), None);
    }

    /// An information file as section 6 of the specification lays it out.
    const INFORMATION: &str =
        "[Trash Info]\nPath=/home/ada/notes.txt\nDeletionDate=2026-12-27T10:00:00\n";

    /// A fresh temporary directory, or the test failed with its error said.
    fn temporary() -> tempfile::TempDir {
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The value of a step of a test's setup, or the test failed with its error said.
    fn done<T>(result: Result<T, io::Error>) -> T {
        result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The directory a helper opened, or the test failed with its refusal said.
    fn opened(result: Result<OwnedFd, Unopened>) -> OwnedFd {
        result
            .unwrap_or_else(|unopened| panic!("{}", atomos_error::said(&unopened.said(Step::Put))))
    }

    /// The device and inode of an open file, which tell whether two are the same.
    fn identity(file: &OwnedFd) -> (u64, u64) {
        let status = fstat(file)
            .unwrap_or_else(|errno| panic!("{}", atomos_error::said(&io::Error::from(errno))));
        (status.st_dev, status.st_ino)
    }

    /// The directory at `path`, opened by helper 1 for a test.
    fn open(path: &Path) -> OwnedFd {
        opened(open_directory_following_links(path))
    }

    /// An information file `INFORMATION` padded with an ignored line to `length` bytes.
    fn padded(length: usize) -> String {
        let line = "Padding=";
        let room = length - INFORMATION.len() - line.len() - 1;
        format!("{INFORMATION}{line}{}\n", "x".repeat(room))
    }

    /// Verifies: a data directory reached through a link is opened, as section 5 places the
    /// home trash by the person's own setting: "Its name and location are
    /// `$XDG_DATA_HOME/Trash`". Technique: equivalence partitioning. Oracle: the
    /// specification's sentence.
    #[test]
    fn a_data_directory_is_opened_through_links() {
        let dir = temporary();
        done(fs::create_dir(dir.path().join("data")));
        done(symlink(dir.path().join("data"), dir.path().join("link")));
        let through = open(&dir.path().join("link"));
        assert_eq!(
            identity(&through),
            identity(&open(&dir.path().join("data")))
        );
    }

    /// Verifies: a missing or non-directory path is the system's answer, as section 5 asks a
    /// refusal be told: "it MUST clearly warn the user that the trashing has failed."
    /// Technique: error guessing. Oracle: the specification's sentence.
    #[test]
    fn a_path_that_is_no_directory_is_the_systems_answer() {
        let dir = temporary();
        let missing = open_directory_following_links(&dir.path().join("missing"));
        assert!(matches!(
            missing,
            Err(Unopened::Io(_, error)) if error.kind() == io::ErrorKind::NotFound
        ));
        done(fs::write(dir.path().join("file"), "x"));
        let file = open_directory_following_links(&dir.path().join("file"));
        assert!(matches!(file, Err(Unopened::Io(..))));
    }

    /// Verifies: a missing trash directory is made private and one there already is no error,
    /// as section 5 asks: "When trashing a file, if an $topdir/.Trash-$uid directory does not
    /// exist, the implementation MUST immediately create it, without any warnings or delays
    /// for the user." Technique: equivalence partitioning. Oracle: the specification's
    /// sentence.
    #[test]
    fn a_missing_directory_is_made_private_and_a_present_one_opened() {
        let dir = temporary();
        let top = open(dir.path());
        let path = dir.path().join(".Trash-1000");
        let name = OsStr::new(".Trash-1000");
        let first = opened(open_subdirectory(top.as_fd(), name, &path, Making::Made));
        let mode = done(fs::metadata(&path)).permissions().mode() & 0o777;
        assert_eq!(mode, PRIVATE);
        let again = opened(open_subdirectory(top.as_fd(), name, &path, Making::Made));
        assert_eq!(identity(&first), identity(&again));
    }

    /// Verifies: a link where a trash directory belongs is refused, made or found, as section
    /// 5 asks: "The implementation also MUST check that this directory is not a symbolic link."
    /// Technique: error guessing. Oracle: the specification's sentence.
    #[test]
    fn a_link_in_place_of_a_directory_is_unusable() {
        let dir = temporary();
        let outside = temporary();
        done(symlink(outside.path(), dir.path().join(".Trash")));
        let top = open(dir.path());
        let path = dir.path().join(".Trash");
        for making in [Making::Made, Making::Found] {
            let result = open_subdirectory(top.as_fd(), OsStr::new(".Trash"), &path, making);
            assert!(matches!(result, Err(Unopened::Unusable(_))));
        }
    }

    /// Verifies: a file where a directory belongs is unusable and a missing one not found
    /// is not made, as section 6 asks: "A trash directory contains two subdirectories, named
    /// info and files." Technique: error guessing. Oracle: the specification's sentence.
    #[test]
    fn a_file_is_unusable_and_a_missing_directory_not_found() {
        let dir = temporary();
        done(fs::write(dir.path().join("files"), "x"));
        let top = open(dir.path());
        let files = open_subdirectory(
            top.as_fd(),
            OsStr::new("files"),
            &dir.path().join("files"),
            Making::Made,
        );
        assert!(matches!(files, Err(Unopened::Unusable(_))));
        let info = open_subdirectory(
            top.as_fd(),
            OsStr::new("info"),
            &dir.path().join("info"),
            Making::Found,
        );
        assert!(matches!(
            info,
            Err(Unopened::Io(_, error)) if error.kind() == io::ErrorKind::NotFound
        ));
        assert!(!dir.path().join("info").exists());
    }

    /// Verifies: a refusal is said as the crate's error of the step, as section 5 asks: "the
    /// implementation SHOULD report the failed check to the administrator, and MAY also report
    /// it to the user." Technique: equivalence partitioning. Oracle: the specification's
    /// sentence.
    #[test]
    fn a_refusal_is_said_as_the_steps_error() {
        let dir = temporary();
        done(fs::write(dir.path().join("info"), "x"));
        let top = open(dir.path());
        let path = dir.path().join("info");
        let result = open_subdirectory_for(
            top.as_fd(),
            OsStr::new("info"),
            &path,
            Making::Found,
            Step::List,
        );
        assert!(matches!(
            result,
            Err(Error::Unusable {
                step: Step::List,
                ..
            })
        ));
    }

    /// Verifies: the status of an open directory tells its type and owner, which the checks of
    /// section 5 read: "If this directory is present, the implementation MUST, by default,
    /// check for the 'sticky bit'." Technique: equivalence partitioning. Oracle: the
    /// specification's sentence.
    #[test]
    fn the_status_of_a_directory_tells_its_type_and_owner() {
        let dir = temporary();
        let top = open(dir.path());
        let status = directory_status(top.as_fd(), dir.path()).unwrap_or_else(|unopened| {
            panic!("{}", atomos_error::said(&unopened.said(Step::List)))
        });
        assert_eq!(FileType::from_raw_mode(status.st_mode), FileType::Directory);
        assert_eq!(status.st_uid, done(fs::metadata(dir.path())).uid());
    }

    /// Verifies: a regular information file is read, as section 6 lays it out: "Its first line
    /// must be [Trash Info]." Technique: equivalence partitioning. Oracle: the specification's
    /// sentence.
    #[test]
    fn a_regular_information_file_is_read() {
        let dir = temporary();
        done(fs::write(
            dir.path().join("notes.txt.trashinfo"),
            INFORMATION,
        ));
        let info = open(dir.path());
        let read = read_information(info.as_fd(), OsStr::new("notes.txt.trashinfo"));
        let read = read.unwrap_or_else(|| panic!("the information file was not read"));
        assert_eq!(read.path.as_path(), Path::new("/home/ada/notes.txt"));
        assert_eq!(read.deleted, date(2026, 12, 27).at(10, 0, 0, 0));
    }

    /// Verifies: an information file reached through a link, a directory, a socket, a missing
    /// one and a malformed one are none, as section 6 says: "The $trash/info directory
    /// contains an 'information file' for every file and directory in $trash/files."
    /// Technique: error guessing. Oracle: the specification's sentence.
    #[test]
    fn only_a_regular_file_reached_through_no_link_is_information() {
        let dir = temporary();
        done(fs::write(dir.path().join("real"), INFORMATION));
        done(symlink(
            dir.path().join("real"),
            dir.path().join("l.trashinfo"),
        ));
        done(fs::create_dir(dir.path().join("d.trashinfo")));
        let _listener = done(UnixListener::bind(dir.path().join("s.trashinfo")));
        done(fs::write(
            dir.path().join("m.trashinfo"),
            "[Trash Entry]\nPath=/x\n",
        ));
        let info = open(dir.path());
        for name in [
            "l.trashinfo",
            "d.trashinfo",
            "s.trashinfo",
            "missing",
            "m.trashinfo",
        ] {
            assert!(
                read_information(info.as_fd(), OsStr::new(name)).is_none(),
                "{name}"
            );
        }
    }

    /// Verifies: an information file that is no UTF-8 text is none, its Path being
    /// "characters escaped as in URLs (as defined by RFC 2396, section 2)" by section 6.
    /// Technique: error guessing. Oracle: the specification's sentence.
    #[test]
    fn an_information_file_of_other_bytes_is_none() {
        let dir = temporary();
        let mut bytes = INFORMATION.as_bytes().to_vec();
        bytes.extend_from_slice(b"Comment=\xff\xfe\n");
        done(fs::write(dir.path().join("b.trashinfo"), bytes));
        let info = open(dir.path());
        assert!(read_information(info.as_fd(), OsStr::new("b.trashinfo")).is_none());
    }

    /// Verifies: an information file of the longest length is read and one byte longer is
    /// not, other lines being ignored as section 6 asks: "The implementation MUST ignore any
    /// other lines in this file". Technique: boundary value analysis. Oracle: the
    /// specification's sentence.
    #[test]
    fn an_information_file_longer_than_the_longest_is_none() {
        let dir = temporary();
        done(fs::write(
            dir.path().join("a.trashinfo"),
            padded(Info::LONGEST),
        ));
        done(fs::write(
            dir.path().join("b.trashinfo"),
            padded(Info::LONGEST + 1),
        ));
        let info = open(dir.path());
        assert!(read_information(info.as_fd(), OsStr::new("a.trashinfo")).is_some());
        assert!(read_information(info.as_fd(), OsStr::new("b.trashinfo")).is_none());
    }

    /// Verifies: `.`, `..`, the empty name and a NUL byte are no single name, as section 7
    /// says: "The character '/' is not allowed in the directory name (even as %2F), since all
    /// these directories must be direct children of the 'files' directory." Technique:
    /// boundary value analysis. Oracle: the specification's sentence.
    #[test]
    fn the_names_of_no_entry_are_no_single_name() {
        for name in ["", ".", "..", "/", "a\0b"] {
            assert!(!is_single_name(OsStr::new(name)), "{name:?}");
        }
        for name in ["...", ".profile", "notes.txt", "a b"] {
            assert!(is_single_name(OsStr::new(name)), "{name}");
        }
        assert!(is_single_name(&OsString::from_vec(vec![0xff, 0xfe])));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: a name holding `/` is never a single name, as section 7 says: "The
        /// character '/' is not allowed in the directory name (even as %2F), since all these
        /// directories must be direct children of the 'files' directory." Technique:
        /// property-based testing. Oracle: the specification's sentence.
        #[test]
        fn a_name_holding_a_slash_is_never_single(
            before in "[a-z.]{0,8}",
            after in "[a-z.]{0,8}",
        ) {
            let name = format!("{before}/{after}");
            prop_assert!(!is_single_name(OsStr::new(&name)));
        }

        /// Verifies: every other name is a single name, as section 6 leaves names to the
        /// implementation: "The names of files in this directory are to be determined by the
        /// implementation". Technique: property-based testing. Oracle: the specification's
        /// sentence.
        #[test]
        fn a_name_without_slash_or_nul_is_single(name in "[^/\\x00]{1,40}") {
            prop_assume!(name != "." && name != "..");
            prop_assert!(is_single_name(OsStr::new(&name)));
        }

        /// Verifies: a time is cut to its whole second, its second kept, as section 6 asks:
        /// "The date and time are to be in the YYYY-MM-DDThh:mm:ss format (see RFC 3339)."
        /// Technique: property-based testing. Oracle: the specification's sentence.
        #[test]
        fn a_time_is_cut_to_its_whole_second(
            second in 0_i8..60,
            fraction in 0_i32..1_000_000_000,
        ) {
            let time = date(2026, 12, 27).at(23, 59, second, fraction);
            prop_assert_eq!(whole_second(time), date(2026, 12, 27).at(23, 59, second, 0));
        }
    }

    /// Verifies: an absolute path is normalised, its folder opened and its name split off, as
    /// section 6 asks of Path: "as either an absolute pathname (starting with the slash
    /// character '/') or a relative pathname (starting with any other character)". Technique:
    /// equivalence partitioning. Oracle: the specification's sentence.
    #[test]
    fn an_absolute_path_is_normalised_and_split() {
        let dir = temporary();
        let mut crooked = dir.path().as_os_str().to_owned();
        crooked.push("//./notes.txt");
        let (normal, folder, name) = open_containing_folder(Path::new(&crooked), Step::Put)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(normal, dir.path().join("notes.txt"));
        assert_eq!(name, OsString::from("notes.txt"));
        assert_eq!(identity(&folder), identity(&open(dir.path())));
    }

    /// Verifies: a relative path, `/` and a path ending in `..` are refused, and a missing
    /// folder is said as the step, as section 6 says a relative Path "MUST not include a '..'
    /// directory". Technique: error guessing. Oracle: the specification's sentence.
    #[test]
    fn a_path_without_folder_or_name_is_refused() {
        let relative = open_containing_folder(Path::new("notes.txt"), Step::Put);
        assert!(matches!(relative, Err(Error::Relative { .. })));
        let root = open_containing_folder(Path::new("/"), Step::Put);
        assert!(matches!(root, Err(Error::Unnamed { .. })));
        let up = open_containing_folder(Path::new("/home/.."), Step::Put);
        assert!(matches!(up, Err(Error::Unnamed { .. })));
        let dir = temporary();
        let missing = open_containing_folder(&dir.path().join("gone/notes.txt"), Step::Restore);
        assert!(matches!(
            missing,
            Err(Error::Io {
                step: Step::Restore,
                ..
            })
        ));
    }

    /// Verifies: the end of a second is cut, not rounded into the next, as section 6 asks:
    /// "The date and time are to be in the YYYY-MM-DDThh:mm:ss format (see RFC 3339)."
    /// Technique: boundary value analysis. Oracle: the specification's sentence.
    #[test]
    fn the_last_instant_of_a_day_stays_in_its_second() {
        let late = date(2026, 12, 31).at(23, 59, 59, 999_999_999);
        assert_eq!(whole_second(late), date(2026, 12, 31).at(23, 59, 59, 0));
    }

    /// Verifies: an information file a writer left under its staging name is taken away
    /// where its writer is gone, and a living writer's, this process's and every other file
    /// are left. Technique: equivalence partitioning -- a gone writer's, a living one's
    /// (process 1), this process's, a name no writer's, an entry's information. Oracle:
    /// `/proc`'s processes.
    #[test]
    fn a_gone_writer_s_staging_file_is_swept_and_every_other_kept() {
        let dir = temporary();
        let gone = ".atomos-trash-4294967295-0123456789abcdef";
        let own = format!("{}0123456789abcdef", staging_prefix());
        let kept = [
            own.as_str(),
            ".atomos-trash-1-0123456789abcdef",
            ".atomos-trash-x-0123456789abcdef",
            "notes.txt.trashinfo",
        ];
        for name in kept.iter().chain([&gone]) {
            done(fs::write(dir.path().join(name), INFORMATION));
        }
        swept(&open(dir.path()));
        assert!(!dir.path().join(gone).exists());
        for name in kept {
            assert!(dir.path().join(name).exists(), "{name}");
        }
    }

    /// Verifies: the folder a file left has its entries synced also where it is handed in as
    /// `O_PATH`, as the portal hands it, so that on FAT a power cut after a put leaves the file
    /// at its new name alone, never at its old one too. Technique: equivalence partitioning --
    /// a folder opened for reading, one opened as a path alone. Oracle: the one directory sync's
    /// words: it opens the folder for reading itself.
    #[test]
    fn a_folder_handed_as_a_path_alone_has_its_entries_synced() {
        let dir = temporary();
        let readable = open(dir.path());
        let only_a_path = done(
            atomos_syscall::fs::openat(
                atomos_syscall::fs::CWD,
                dir.path(),
                atomos_syscall::fs::OFlags::PATH | atomos_syscall::fs::OFlags::DIRECTORY,
                atomos_syscall::fs::Mode::empty(),
            )
            .map_err(io::Error::from),
        );
        for folder in [&readable, &only_a_path] {
            done(directory_synced(Name::directory(folder.as_fd())));
        }
    }

    /// Verifies: a system error is said with its step and path, as section 5 asks: "it MUST
    /// clearly warn the user that the trashing has failed." Technique: equivalence
    /// partitioning. Oracle: the specification's sentence.
    #[test]
    fn a_system_error_is_said_with_its_step_and_path() {
        let path = Path::new("/home/ada/notes.txt");
        let failure = system_failure(Step::Restore, path)(Errno::NOENT);
        let Error::Io {
            step,
            path: named,
            source,
        } = failure
        else {
            panic!("a system error was not said as Error::Io");
        };
        assert_eq!(step, Step::Restore);
        assert_eq!(named, PathBuf::from(path));
        assert_eq!(source.kind(), io::ErrorKind::NotFound);
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        let failure = system_failure(Step::Delete, path)(denied);
        assert!(matches!(
            failure,
            Error::Io {
                step: Step::Delete,
                ..
            }
        ));
    }

    /// Verifies: an empty path below the top is the top itself, as section 6 says a relative
    /// Path "is to be from the directory in which the trash directory resides". Technique:
    /// boundary value analysis. Oracle: the specification's sentence.
    #[test]
    fn an_empty_path_is_the_top_itself() {
        let dir = temporary();
        let top = open(dir.path());
        let same = opened(open_below(top.as_fd(), Path::new(""), Making::Found));
        assert_eq!(identity(&same), identity(&top));
    }

    /// Verifies: a top that is no directory is no top: the empty path below it, the top
    /// itself, is refused as the system refused it. Technique: error guessing -- a regular
    /// file's descriptor handed as the top. Oracle: openat(2): a relative path from a
    /// descriptor that is not a directory fails with ENOTDIR.
    #[test]
    fn a_top_that_is_no_directory_is_refused_as_the_system_said() {
        let dir = temporary();
        let path = dir.path().join("file");
        done(fs::write(&path, "x"));
        let file = OwnedFd::from(done(File::open(&path)));
        let result = open_below(file.as_fd(), Path::new(""), Making::Found);
        assert!(
            matches!(
                &result,
                Err(Unopened::Io(_, error)) if error.kind() == io::ErrorKind::NotADirectory
            ),
            "{result:?}"
        );
    }

    /// Verifies: missing folders below the top are made, as section 6 restores to a relative
    /// Path that "is to be from the directory in which the trash directory resides".
    /// Technique: equivalence partitioning. Oracle: the specification's sentence.
    #[test]
    fn missing_folders_below_the_top_are_made() {
        let dir = temporary();
        let top = open(dir.path());
        let deep = opened(open_below(top.as_fd(), Path::new("a/b/c"), Making::Made));
        assert_eq!(identity(&deep), identity(&open(&dir.path().join("a/b/c"))));
        let found = opened(open_below(top.as_fd(), Path::new("a/b"), Making::Found));
        assert_eq!(identity(&found), identity(&open(&dir.path().join("a/b"))));
        // The same folder by a path of doubled and trailing slashes, as an information file
        // may say it: its names are what is opened.
        let slashed = opened(open_below(top.as_fd(), Path::new("a//b/"), Making::Found));
        assert_eq!(identity(&slashed), identity(&found));
    }

    /// Verifies: a path below the top of `PATH_MAX` bytes or more is refused before any
    /// folder of it is made, as the one opener beneath a directory refuses it, though each of
    /// its names is short enough to be made one by one. Technique: boundary value analysis --
    /// seventeen names of 250 bytes, 4266 bytes in all. Oracle: the kernel's `PATH_MAX`,
    /// 4096 bytes, as [`crate::info::PATH_MAX`] says it.
    #[test]
    fn a_path_of_path_max_bytes_is_refused_before_anything_is_made() {
        let dir = temporary();
        let top = open(dir.path());
        let name = "a".repeat(250);
        let path: PathBuf = std::iter::repeat_n(name.as_str(), 17).collect();
        assert!(path.as_os_str().len() >= crate::info::PATH_MAX);
        let result = open_below(top.as_fd(), &path, Making::Made);
        let too_long = Some(Errno::NAMETOOLONG.raw_os_error());
        assert!(matches!(
            result,
            Err(Unopened::Io(_, error)) if error.raw_os_error() == too_long
        ));
        assert!(!dir.path().join(&name).exists());
    }

    /// Verifies: a missing folder is not found where none is to be made, as section 6 asks
    /// the original location be taken from the information file. Technique: equivalence
    /// partitioning. Oracle: the specification's sentence: "A filename in the $trash/files
    /// directory MUST NEVER be used to recover the original filename; use the info file".
    #[test]
    fn a_missing_folder_is_not_found_where_none_is_made() {
        let dir = temporary();
        let top = open(dir.path());
        let result = open_below(top.as_fd(), Path::new("a/b"), Making::Found);
        assert!(matches!(
            result,
            Err(Unopened::Io(_, error)) if error.kind() == io::ErrorKind::NotFound
        ));
        assert!(!dir.path().join("a").exists());
    }

    /// Verifies: `..`, `.` and a root are refused before anything is made, as section 6 says
    /// a relative Path "MUST not include a '..' directory". Technique: error guessing. Oracle:
    /// the specification's sentence.
    #[test]
    fn a_path_leaving_the_top_is_refused() {
        let dir = temporary();
        let top = open(dir.path());
        for path in ["a/../b", "..", ".", "./a", "/a"] {
            let result = open_below(top.as_fd(), Path::new(path), Making::Made);
            assert!(matches!(result, Err(Unopened::Unusable(_))), "{path}");
        }
        assert!(!dir.path().join("a").exists());
        assert!(!dir.path().join("b").exists());
    }

    /// Verifies: a link or a file on the way is refused and nothing is made outside the top,
    /// as section 5 asks of a trash's own directory: "The implementation also MUST check that
    /// this directory is not a symbolic link." Technique: error guessing -- a link and a file
    /// at the first name and below an existing folder, the last name or one before it, each
    /// where folders are made and where they are only found (the one whole-path open a
    /// restore into an existing folder takes), and a folder beyond the link that following
    /// it would reach. Oracle: the specification's sentence.
    #[test]
    fn a_link_or_file_on_the_way_is_refused() {
        let dir = temporary();
        let outside = temporary();
        done(fs::create_dir(outside.path().join("there")));
        done(symlink(outside.path(), dir.path().join("link")));
        done(fs::write(dir.path().join("file"), "x"));
        done(fs::create_dir(dir.path().join("real")));
        done(symlink(outside.path(), dir.path().join("real/link")));
        done(fs::write(dir.path().join("real/file"), "x"));
        let top = open(dir.path());
        for making in [Making::Made, Making::Found] {
            for path in [
                "link/new",
                "link/there",
                "file/new",
                "link",
                "real/link/new",
                "real/link/there",
                "real/link",
                "real/file/new",
            ] {
                let result = open_below(top.as_fd(), Path::new(path), making);
                assert!(
                    matches!(result, Err(Unopened::Unusable(_))),
                    "{path}, {making:?}"
                );
            }
        }
        let beyond: Vec<OsString> = done(fs::read_dir(outside.path()))
            .map(|entry| done(entry).file_name())
            .collect();
        assert_eq!(beyond, [OsString::from("there")]);
        assert!(
            done(fs::read_dir(outside.path().join("there")))
                .next()
                .is_none()
        );
    }

    /// Verifies: a folder made below the top is made with the full mode less the umask, so at
    /// least the owner's, not as a trash's private directory, since it is the person's, where
    /// section 4 says: "Original location - the name and location that a file (currently in
    /// the trash) had prior to getting trashed." Technique: equivalence partitioning. Oracle:
    /// the specification's sentence.
    #[test]
    fn a_folder_made_below_the_top_lets_the_umask_decide() {
        let dir = temporary();
        let top = open(dir.path());
        let _made = opened(open_below(top.as_fd(), Path::new("restored"), Making::Made));
        let mode = done(fs::metadata(dir.path().join("restored")))
            .permissions()
            .mode();
        assert_eq!(mode & 0o700, 0o700);
    }
}
