// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A kept place -- a directory whose files outlive a start: a unit's state
//! directory, the ESP's atomos directory, a place a program is handed --
//! reached through one handle, [`Directory`], whose one write is the one
//! replacement ([`crate::replacement`], CONTRIBUTING §5d rule 52). The
//! handle holds the directory's open descriptor and hands out neither a
//! [`Path`] of the directory nor a writable file of a name in it, and takes
//! a name as one name, never a path beneath or above it: a name is read
//! through a [`Reader`], which has no write, and given new content through
//! a [`Staged`] replacement -- written whole beside it, given its owner and
//! mode, synced, and only then given the name, the directory synced last
//! -- or taken away whole. A directory beneath it is a handle again. The
//! handle is held as it is kept ([`Keeping`], the default) or to read the
//! files beneath it alone ([`Reading`]): opened by its path, it lists,
//! writes, syncs and locks nothing, and asks no reading of the directory
//! itself.
//!
//! What the construction holds: what the handle gives -- a [`Reader`], a
//! [`Staged`] replacement's [`Content`], a directory beneath it -- has no
//! call that cuts a kept file short and writes it again in place -- the
//! write a power cut stops half way, which the program's next start reads
//! as a file cut short or empty (REQ-FILE-1). No `OpenOptions`, no
//! `File::create`, no `std::fs::write` and no append reaches a name through
//! it; a kept journal that grows by appending is `atomos-append`'s form,
//! not this handle's.
//!
//! What it does not hold: the handle shows where it is, for a message --
//! its [`Display`](fmt::Display), [`Directory::shown`], its `Debug` --
//! and that text, opened as a path, reaches a kept file as a literal does;
//! and a program that writes a kept place's path again by hand, as a
//! literal, and opens a file there itself goes round the handle. Both are
//! review's to hold (decision 0279 §2: a scan of literal text is no check
//! admitted anew); the path lives in the unit that hands the place
//! (`StateDirectory=`, read as `$STATE_DIRECTORY`), in the handle's own
//! table (the ESP's atomos directory, [`ESP`]), or in the one place a
//! program is told it ([`Directory::handed`]), and the shown text in
//! messages alone.
//!
//! A replacement a stop cut short leaves at most a file of its own name
//! beside the kept one, beginning with the prefix its writer chose; the
//! writer's next start takes such files away ([`Directory::swept`]) --
//! but on FAT, whose rename a cut power stops with both names on one chain
//! of clusters, where PID 1 forgets them before the volume is mounted, by
//! atomos's own FAT code (decision 0067).

use std::ffi::{CString, OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use crate::Errno;
use crate::file::{At, fstatfs, mkdirat, openat, unlinkat};
use crate::locked::Locked;
use crate::replacement::{
    Attributes, Batch, Existing, MSDOS_SUPER_MAGIC, Name, Replacement, Synced, Uncommitted,
    directory_synced, one_name,
};

/// atomos's own directory on an ESP, beneath the volume's root: what the
/// machine keeps of itself before a pool is imported -- its ID, the GUID of
/// each pool it created, the versions an update does not try again
/// (`atomos_init::esp`). Spelt as atomos's FAT writer lays it, an
/// eight-and-three name in capitals, which every unit names too
/// (`atomos_image_names::ESP_DIRECTORY`, which a test of PID 1's holds it
/// to): the kernel's FAT driver names a directory as its first lookup
/// spelt it.
pub const ESP: &str = "EFI/ATOMOS";

/// What the name of a file the running machine writes on an ESP begins
/// with until it takes its own: every writer of the ESP stages under it --
/// atomos's own directory and every directory beneath it, systemd-boot's
/// entries -- so that PID 1, which forgets each name of this form there
/// before the volume is mounted (`atomos_init::esp::STAGED_IN`), forgets
/// what any of them left; never taken away through the kernel's driver, as
/// a rename a cut power stopped leaves it on the clusters of the name it
/// was given (decision 0067). No dot before it: a name atomos's own FAT
/// writer writes too.
pub const ESP_STAGING: &str = "atomos-staging-";

/// The variable systemd hands a unit its state directories in
/// (`StateDirectory=`, systemd.exec(5)): their paths, a colon between two.
const STATE_DIRECTORY: &str = "STATE_DIRECTORY";

/// The flags a kept place handed by its path is opened with: to read its
/// names and sync it. Through a symbolic link at its name's end, as systemd
/// hands a unit of a dynamic user its state directory (`/var/lib/<name>`, a
/// link into `/var/lib/private`).
const HANDED: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

/// The flags a kept place held to have the files beneath it read alone
/// ([`Reading`]) is opened with: by its path, a directory, through a
/// symbolic link at its name's end as [`HANDED`].
const BY_ITS_PATH: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;

/// The flags a directory beneath a kept place is opened with: as
/// [`HANDED`], and never through a symbolic link at its name's end, which
/// would lead out of the place.
const BENEATH: libc::c_int = HANDED | libc::O_NOFOLLOW;

/// The flags a kept file is opened with to be read: for reading alone,
/// never through a symbolic link, never waiting at a pipe.
const READ: libc::c_int = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;

/// A kept place: an open directory whose files outlive a start, read and
/// given new content through this handle alone (the module's words).
///
/// It shows where it is, for a message ([`fmt::Display`]), and hands out no
/// path of it:
///
/// ```compile_fail
/// # fn main() -> std::io::Result<()> {
/// use std::ffi::OsStr;
/// use std::io::Write as _;
/// use std::path::Path;
///
/// use atomos_syscall_process::kept::Directory;
/// use atomos_syscall_process::replacement::{Attributes, Existing};
///
/// let kept = Directory::handed(Path::new("/var/lib/kept"))?;
/// let (name, given) = (OsStr::new("kept"), (Attributes::mode(0o600), Existing::Replaced));
/// std::fs::write(Path::new(&kept).join(name), b"in place")?;
/// # Ok(())
/// # }
/// ```
///
/// where the same, but for the write by its path, compiles:
///
/// ```no_run
/// # fn main() -> std::io::Result<()> {
/// use std::ffi::OsStr;
/// use std::io::Write as _;
/// use std::path::Path;
///
/// use atomos_syscall_process::kept::Directory;
/// use atomos_syscall_process::replacement::{Attributes, Existing};
///
/// let kept = Directory::handed(Path::new("/var/lib/kept"))?;
/// let (name, given) = (OsStr::new("kept"), (Attributes::mode(0o600), Existing::Replaced));
/// kept.replace(name, given, ".kept-", |content| content.write_all(b"whole"))?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Directory<Kind = Keeping> {
    /// The directory, open for reading its names and syncing it -- or, for
    /// [`Reading`], by its path alone.
    descriptor: File,
    /// Where it is, as a message shows it.
    shown: String,
    /// What it is held for.
    kind: PhantomData<Kind>,
}

/// A kept place held to be kept, the default: its names read, a name given
/// new content or taken away, the directory synced and locked -- the
/// handle as every writer of a kept place holds it, and every reader whose
/// profile grants the directory itself.
#[derive(Debug)]
pub enum Keeping {}

/// A kept place held to have the files beneath it read, and nothing else:
/// opened by its path alone (`O_PATH`), so that it is no reading of the
/// directory itself, so that a program that reads two files of a place is
/// granted those two and not the directory's names (decision 0411, Rule 6:
/// a narrower description stays narrower). It lists no name, writes nothing
/// and is no lock: those are [`Keeping`]'s alone,
///
/// ```compile_fail,E0599
/// # fn main() -> std::io::Result<()> {
/// use std::path::Path;
///
/// use atomos_syscall_process::kept::Directory;
///
/// let read = Directory::reading_on_esp(Path::new("/efi"))?;
/// read.names()?;
/// # Ok(())
/// # }
/// ```
///
/// where the same, but for a name read, compiles:
///
/// ```no_run
/// # fn main() -> std::io::Result<()> {
/// use std::ffi::OsStr;
/// use std::path::Path;
///
/// use atomos_syscall_process::kept::Directory;
///
/// let read = Directory::reading_on_esp(Path::new("/efi"))?;
/// read.read(OsStr::new("pools.id"))?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub enum Reading {}

impl<Kind> fmt::Display for Directory<Kind> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.shown)
    }
}

/// `name` as the kernel reads it, where it is one name in the directory:
/// `.`, `..` and a name with a `/` are refused, as they would reach above
/// or beneath the place.
fn c(name: &OsStr) -> Result<CString, io::Error> {
    Ok(CString::new(one_name(name)?.as_bytes())?)
}

/// The kernel's open flags as the call takes them.
const fn flags(flags: libc::c_int) -> u32 {
    flags.cast_unsigned()
}

impl<Kind> Directory<Kind> {
    /// Where `name` in it is, as a message shows it: text to be shown, no
    /// path to be opened.
    #[must_use]
    pub fn shown<'a>(&'a self, name: &'a OsStr) -> Shown<'a> {
        Shown {
            directory: &self.shown,
            name,
        }
    }

    /// The file `name` in it, opened to be read.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`io::ErrorKind::NotFound`] where it is
    /// not there, `ELOOP` for a symbolic link.
    pub fn open(&self, name: &OsStr) -> Result<Reader, io::Error> {
        Ok(Reader {
            file: Opened::Free(File::from(openat(self.at(), &c(name)?, flags(READ), 0)?)),
        })
    }

    /// The file `name` in it, opened to be read as [`open`](Self::open)
    /// opens it and held to being a regular file, before a byte of it is
    /// read: how a key kept there is opened, a named pipe in its place
    /// refused at once by its kind, never waited on
    /// ([`crate::file::regular`]'s judgement).
    ///
    /// # Errors
    ///
    /// Those of [`open`](Self::open); [`crate::file::Irregular`], of kind
    /// [`io::ErrorKind::InvalidInput`], where a directory, a named pipe or
    /// a device is there.
    pub fn regular(&self, name: &OsStr) -> Result<Reader, io::Error> {
        let file = File::from(openat(self.at(), &c(name)?, flags(READ), 0)?);
        Ok(Reader {
            file: Opened::Free(crate::file::held_regular(file)?),
        })
    }

    /// What the file `name` in it holds, whole.
    ///
    /// # Errors
    ///
    /// Those of [`open`](Self::open), and what reading it answered.
    pub fn read(&self, name: &OsStr) -> Result<Vec<u8>, io::Error> {
        let mut read = Vec::new();
        self.open(name)?.read_to_end(&mut read)?;
        Ok(read)
    }

    /// The directory as a call made in it takes it.
    fn at(&self) -> At<'_> {
        At::Directory(self.descriptor.as_fd())
    }
}

impl Directory<Reading> {
    /// atomos's own directory ([`ESP`]) on the ESP mounted at `mount`, held
    /// to have the files beneath it read alone: as
    /// [`Directory::on_esp`] holds it, but by its path (`O_PATH`), no
    /// reading of the directory itself.
    ///
    /// # Errors
    ///
    /// What the kernel answered opening it: [`io::ErrorKind::NotFound`]
    /// where the volume holds no such directory, or none is mounted there;
    /// [`io::ErrorKind::NotADirectory`] where a file is there.
    pub fn reading_on_esp(mount: &Path) -> Result<Self, io::Error> {
        let path = mount.join(ESP);
        Ok(Self {
            descriptor: File::from(openat(
                At::WorkingDirectory,
                &CString::new(path.as_os_str().as_bytes())?,
                flags(BY_ITS_PATH),
                0,
            )?),
            shown: path.display().to_string(),
            kind: PhantomData,
        })
    }
}

impl Directory {
    /// The unit's state directory, which systemd made and hands it
    /// (`StateDirectory=`): `variable`, the value of `$STATE_DIRECTORY` as
    /// the program read it at its start -- none where it was not set. The
    /// place a service keeps its own state in.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::NotFound`] where systemd named none -- the program
    /// started outside its unit -- [`io::ErrorKind::InvalidInput`] where it
    /// named several, and what the kernel answered opening it.
    pub fn state(variable: Option<&OsStr>) -> Result<Self, io::Error> {
        let Some(variable) = variable.filter(|named| !named.is_empty()) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "systemd named no state directory ({STATE_DIRECTORY}): the program keeps its \
                     state in the place its unit hands it"
                ),
            ));
        };
        if variable.as_bytes().contains(&b':') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "systemd named several state directories ({STATE_DIRECTORY} is {}): the \
                     program keeps its state in one",
                    variable.to_string_lossy()
                ),
            ));
        }
        Self::handed(Path::new(variable))
    }

    /// atomos's own directory ([`ESP`]) on the ESP mounted at `mount`: the
    /// running machine's at `/efi`, PID 1's where it mounted the volume.
    ///
    /// # Errors
    ///
    /// What the kernel answered opening it: [`io::ErrorKind::NotFound`]
    /// where the volume holds no such directory, or none is mounted there.
    pub fn on_esp(mount: &Path) -> Result<Self, io::Error> {
        Self::handed(&mount.join(ESP))
    }

    /// The kept place at `path`, where a program is told its place rather
    /// than handed it by its unit: a person's own data directory, which
    /// their session names; a place of another program's that this one
    /// lays files in; a test's directory.
    ///
    /// # Errors
    ///
    /// What the kernel answered opening it: [`io::ErrorKind::NotFound`],
    /// [`io::ErrorKind::NotADirectory`]. A symbolic link at its name's end
    /// is followed, as systemd hands a dynamic user's state directory.
    pub fn handed(path: &Path) -> Result<Self, io::Error> {
        Ok(Self {
            descriptor: File::from(openat(
                At::WorkingDirectory,
                &CString::new(path.as_os_str().as_bytes())?,
                flags(HANDED),
                0,
            )?),
            shown: path.display().to_string(),
            kind: PhantomData,
        })
    }

    /// The directory `name` beneath it, as a handle again.
    ///
    /// # Errors
    ///
    /// What the kernel answered opening it: [`io::ErrorKind::NotFound`]
    /// where it is not there, [`io::ErrorKind::NotADirectory`] where it is
    /// a file or a symbolic link.
    pub fn directory(&self, name: &OsStr) -> Result<Self, io::Error> {
        Ok(Self {
            descriptor: File::from(openat(self.at(), &c(name)?, flags(BENEATH), 0)?),
            shown: self.shown(name).to_string(),
            kind: PhantomData,
        })
    }

    /// The directory `name` beneath it, made with `mode` (less the umask)
    /// where it is not there, and this one synced after -- also where it
    /// was there, as a writer cut off after making it may not have synced
    /// its name -- so that it outlives a cut power: as a handle again.
    ///
    /// # Errors
    ///
    /// What the kernel answered making, syncing or opening it.
    pub fn made_directory(&self, name: &OsStr, mode: u32) -> Result<Self, io::Error> {
        match mkdirat(self.at(), &c(name)?, mode) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
        self.synced()?;
        self.directory(name)
    }

    /// A new content for `name` in it, staged beside it -- unnamed, or
    /// under a name of its own beginning with `prefix` -- to be written
    /// and committed (`Replacement::in_directory`).
    ///
    /// # Errors
    ///
    /// What the kernel answered staging it.
    pub fn staged(
        &self,
        name: &OsStr,
        (attributes, existing): (Attributes, Existing),
        prefix: &str,
    ) -> Result<Staged, io::Error> {
        Ok(Staged {
            replacement: Replacement::in_directory(
                self.descriptor.as_fd(),
                name,
                (attributes, existing),
                prefix,
            )?,
        })
    }

    /// `contents` written as `name`'s new content in it, put in place as
    /// `existing` says, and on the disk with the directory before this
    /// returns ([`replacement::replace`](crate::replacement::replace)).
    ///
    /// # Errors
    ///
    /// Those of [`staged`](Self::staged), what `contents` answered, and
    /// those of [`Staged::commit`].
    pub fn replace(
        &self,
        name: &OsStr,
        (attributes, existing): (Attributes, Existing),
        prefix: &str,
        contents: impl FnOnce(&mut Content<'_>) -> Result<(), io::Error>,
    ) -> Result<(), io::Error> {
        let staged = self.staged(name, (attributes, existing), prefix)?;
        contents(&mut staged.content())?;
        staged.commit()
    }

    /// A new content for `name` in it, one of `batch`'s, staged beside it
    /// as [`staged`](Self::staged) stages one, to be committed once the
    /// batch is synced ([`Staged::commit_in`]); the directory is synced
    /// after the batch's names are given ([`synced`](Self::synced)).
    ///
    /// # Errors
    ///
    /// What the kernel answered staging it.
    pub fn batched(
        &self,
        batch: &mut Batch,
        name: &OsStr,
        (attributes, existing): (Attributes, Existing),
        prefix: &str,
    ) -> Result<Staged, io::Error> {
        Ok(Staged {
            replacement: batch.replacement_in(
                self.descriptor.as_fd(),
                name,
                (attributes, existing),
                prefix,
            )?,
        })
    }

    /// The file `name` in it taken away, and the directory synced after,
    /// so that it stays away after a cut power.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`io::ErrorKind::NotFound`] where it is
    /// not there.
    pub fn removed(&self, name: &OsStr) -> Result<(), io::Error> {
        unlinkat(self.at(), &c(name)?, 0)?;
        self.synced()
    }

    /// The names in it, in no order.
    ///
    /// # Errors
    ///
    /// What the kernel answered reading it.
    pub fn names(&self) -> Result<Vec<OsString>, io::Error> {
        // Read through the descriptor's own name: a path of this module's
        // and a number, the directory this handle holds and no other.
        let reached = format!(
            "/proc/thread-self/fd/{}",
            self.descriptor.as_fd().as_raw_fd()
        );
        std::fs::read_dir(reached)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }

    /// Every file in it whose name begins with `prefix` -- a replacement's
    /// own name, which a writer stopped between its two names left --
    /// taken away, the directory synced after; the names taken away.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::Unsupported`] on FAT, whose staged names PID 1
    /// forgets before the volume is mounted (decision 0067), and what the
    /// kernel answered reading the directory or taking a name away.
    pub fn swept(&self, prefix: &str) -> Result<Vec<OsString>, io::Error> {
        self.swept_on(prefix, |directory| Ok(fstatfs(directory)?.f_type))
    }

    /// [`swept`](Self::swept), the file system it is on told by
    /// `file_system`, `statfs(2)`'s magic number.
    fn swept_on(
        &self,
        prefix: &str,
        file_system: fn(BorrowedFd<'_>) -> Result<i64, Errno>,
    ) -> Result<Vec<OsString>, io::Error> {
        if file_system(self.descriptor.as_fd())? == MSDOS_SUPER_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "{} is on FAT, where a name a replacement left is forgotten by PID 1 before \
                     the volume is mounted, never taken away through the kernel's driver \
                     (decision 0067)",
                    self.shown
                ),
            ));
        }
        let swept: Vec<OsString> = self
            .names()?
            .into_iter()
            .filter(|name| name.as_bytes().starts_with(prefix.as_bytes()))
            .collect();
        for name in &swept {
            unlinkat(self.at(), &c(name)?, 0)?;
        }
        if !swept.is_empty() {
            self.synced()?;
        }
        Ok(swept)
    }

    /// The directory synced: every name given or taken away in it on the
    /// disk ([`directory_synced`]).
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::IO`] where writing back failed.
    pub fn synced(&self) -> Result<(), io::Error> {
        directory_synced(Name::directory(self.descriptor.as_fd()))
    }

    /// The directory held against every other writer of its place that
    /// holds it so, until what this returns is dropped: an exclusive lock
    /// (`flock(2)`) on the directory itself, which hands out nothing of it.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn exclusive(&self) -> Result<Held, io::Error> {
        Ok(Held {
            _locked: Locked::exclusive(File::from(self.descriptor.as_fd().try_clone_to_owned()?))?,
        })
    }

    /// The directory held as [`Directory::exclusive`] holds it, where no
    /// other open of it holds it now; never waited for. A lock belongs to
    /// the open directory (`flock(2)`): another [`Directory`] handed the
    /// same place is another open, and this one, or what it handed out,
    /// is the same.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::WouldBlock`] where another open holds it, as
    /// `flock(2)` with `LOCK_NB` says it; what the kernel answered
    /// otherwise.
    pub fn try_exclusive(&self) -> Result<Held, io::Error> {
        Ok(Held {
            _locked: Locked::try_exclusive(File::from(
                self.descriptor.as_fd().try_clone_to_owned()?,
            ))?,
        })
    }

    /// Whether `other` is this very directory, whatever names led to each
    /// -- one file on one device (`fstat(2)`) --: two places that are one
    /// hold one lock, which each would wait on the other for.
    ///
    /// # Errors
    ///
    /// What the kernel answered asking either for its status.
    pub fn is(&self, other: &Self) -> Result<bool, io::Error> {
        let (one, two) = (self.descriptor.metadata()?, other.descriptor.metadata()?);
        Ok(one.dev() == two.dev() && one.ino() == two.ino())
    }
}

/// A kept file opened to be read: read, sought in, measured and locked, and
/// never written -- it has no write, and its descriptor is the kernel's
/// read-only one:
///
/// ```compile_fail
/// # fn main() -> std::io::Result<()> {
/// use std::ffi::OsStr;
/// use std::io::{Read as _, Write as _};
/// use std::path::Path;
///
/// use atomos_syscall_process::kept::Directory;
///
/// let kept = Directory::handed(Path::new("/var/lib/kept"))?;
/// let mut reader = kept.open(OsStr::new("kept"))?;
/// reader.write_all(b"in place")?;
/// # Ok(())
/// # }
/// ```
///
/// where the same, but for the write, compiles:
///
/// ```no_run
/// # fn main() -> std::io::Result<()> {
/// use std::ffi::OsStr;
/// use std::io::{Read as _, Write as _};
/// use std::path::Path;
///
/// use atomos_syscall_process::kept::Directory;
///
/// let kept = Directory::handed(Path::new("/var/lib/kept"))?;
/// let mut reader = kept.open(OsStr::new("kept"))?;
/// reader.read_to_end(&mut Vec::new())?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Reader {
    /// The file, open for reading alone.
    file: Opened,
}

/// A kept file opened to be read, as a [`Reader`] holds it.
#[derive(Debug)]
enum Opened {
    /// Held by no lock.
    Free(File),
    /// Held under an exclusive lock.
    Held(Locked),
}

impl Reader {
    /// The file.
    fn file(&self) -> &File {
        match &self.file {
            Opened::Free(file) => file,
            Opened::Held(held) => held.file(),
        }
    }

    /// What the kernel says of the file.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn metadata(&self) -> Result<std::fs::Metadata, io::Error> {
        self.file().metadata()
    }

    /// The file held against every other that holds it so, for as long as
    /// what this returns -- the reader again -- is: an exclusive lock
    /// (`flock(2)`).
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn exclusive(self) -> Result<Self, io::Error> {
        match self.file {
            Opened::Free(file) => Ok(Self {
                file: Opened::Held(Locked::exclusive(file)?),
            }),
            held @ Opened::Held(_) => Ok(Self { file: held }),
        }
    }
}

impl Read for Reader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut file = self.file();
        file.read(buffer)
    }
}

impl Seek for Reader {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let mut file = self.file();
        file.seek(position)
    }
}

/// A kept place held under its exclusive lock ([`Directory::exclusive`]),
/// until it is dropped: it hands out nothing of the directory.
#[derive(Debug)]
#[must_use = "dropped, the lock is let go"]
pub struct Held {
    /// The lock.
    _locked: Locked,
}

/// Where a name in a kept place is, as a message shows it
/// ([`Directory::shown`]): it shows, and is no path, so that no call that
/// opens a path takes it as it is. Its text is the path, for the person
/// who reads the message; that text made a path again and opened is
/// review's to refuse, as a literal is (the module's "What it does not
/// hold"):
///
/// ```compile_fail
/// # fn main() -> std::io::Result<()> {
/// use std::ffi::OsStr;
/// use std::path::Path;
///
/// use atomos_syscall_process::kept::Directory;
///
/// let kept = Directory::handed(Path::new("/var/lib/kept"))?;
/// let shown = kept.shown(OsStr::new("kept"));
/// std::fs::write(shown, b"in place")?;
/// # Ok(())
/// # }
/// ```
///
/// where the same, but for the write by it, compiles:
///
/// ```no_run
/// # fn main() -> std::io::Result<()> {
/// use std::ffi::OsStr;
/// use std::path::Path;
///
/// use atomos_syscall_process::kept::Directory;
///
/// let kept = Directory::handed(Path::new("/var/lib/kept"))?;
/// let shown = kept.shown(OsStr::new("kept"));
/// assert_eq!(shown.to_string(), "/var/lib/kept/kept");
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Shown<'a> {
    /// Where the place is, as it was handed.
    directory: &'a str,
    /// The name in it.
    name: &'a OsStr,
}

impl fmt::Display for Shown<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}",
            self.directory,
            self.name.to_string_lossy()
        )
    }
}

/// A kept file's new content, staged beside it until it is committed: a
/// [`Replacement`] whose file is written through [`Content`] alone.
#[derive(Debug)]
pub struct Staged {
    /// The replacement.
    replacement: Replacement,
}

impl Staged {
    /// The new content, to be written.
    #[must_use]
    pub fn content(&self) -> Content<'_> {
        Content {
            file: self.replacement.file(),
        }
    }

    /// The new content put in place, durable once this returns
    /// ([`Replacement::commit`]).
    ///
    /// # Errors
    ///
    /// Those of [`Replacement::commit`]: [`io::ErrorKind::AlreadyExists`]
    /// where the name holds a file and [`Existing::Refused`] was asked.
    pub fn commit(self) -> Result<(), io::Error> {
        self.replacement.commit()
    }

    /// A batched content put in place under `name`, once `synced` proves
    /// its batch on the disk ([`Replacement::commit_in`]); its name on the
    /// disk once its directory is synced.
    ///
    /// # Errors
    ///
    /// Those of [`commit`](Self::commit).
    pub fn commit_in(self, synced: &Synced<'_>, name: &OsStr) -> Result<(), io::Error> {
        match self.replacement.commit_in(synced, name) {
            Ok(()) => Ok(()),
            Err(Uncommitted::Taken(_)) => Err(io::ErrorKind::AlreadyExists.into()),
            Err(Uncommitted::Failed(error)) => Err(error),
        }
    }
}

/// A kept file's new content being written: written and sought in, and
/// nothing else -- its file is the replacement's, never the kept one's.
#[derive(Debug)]
pub struct Content<'a> {
    /// The replacement's file.
    file: &'a File,
}

impl Write for Content<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.file.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for Content<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file.seek(position)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::path::Path;

    use super::{Directory, ESP};
    use crate::Errno;
    use crate::file::Irregular;
    use crate::replacement::{Attributes, Batch, Existing, STAGING_PREFIX, Step, injected};

    /// The prefix the tests' writers stage under.
    const PREFIX: &str = ".kept-";

    /// A directory of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-kept-")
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

    /// `contents` given `name` in `kept` by the handle's one write,
    /// replacing what is there.
    fn written(kept: &Directory, name: &str, contents: &[u8]) -> io::Result<()> {
        kept.replace(
            OsStr::new(name),
            (Attributes::mode(0o600), Existing::Replaced),
            PREFIX,
            |content| content.write_all(contents),
        )
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-2. Technique: fault injection -- a
    /// crash before each step of a write through the handle, on a file
    /// system with unnamed files and as on one without; then the next
    /// start's sweep. Oracle: specification -- the old content or the whole
    /// new one, beside at most one file of the writer's prefix, which the
    /// sweep takes away.
    #[test]
    fn a_crash_at_any_step_of_a_write_through_the_handle_leaves_the_old_or_the_whole_new() {
        for unnamed in [true, false] {
            for step in Step::ALL {
                let directory = scratch();
                let kept = Directory::handed(directory.path()).expect("handed");
                written(&kept, "state", b"old").expect("the first written");
                let refused = (!unnamed).then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let ended = written(&kept, "state", b"new and longer");
                drop(crash);
                drop(refused);
                let case = format!("unnamed {unnamed}, crashed before {step:?}");
                // A name of its own is given no link: no such step stops it.
                assert_eq!(ended.is_err(), unnamed || step != Step::Link, "{case}");
                let read = kept.read(OsStr::new("state")).expect("read");
                assert!(
                    read == b"old" || read == b"new and longer",
                    "{case}: {read:?}"
                );
                let left = names(directory.path());
                assert!(left.len() <= 2, "{case}: {left:?}");
                let staged: Vec<&OsString> = left
                    .iter()
                    .filter(|name| name.as_os_str() != "state")
                    .collect();
                for name in &staged {
                    assert!(
                        name.to_string_lossy().starts_with(PREFIX),
                        "{case}: {name:?}"
                    );
                }
                // The next start.
                let swept = kept.swept(PREFIX).expect("swept");
                assert_eq!(swept.len(), staged.len(), "{case}");
                assert_eq!(names(directory.path()), ["state"], "{case}");
                assert!(
                    kept.swept(PREFIX).expect("swept again").is_empty(),
                    "{case}"
                );
            }
        }
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-3. Technique: equivalence
    /// partitioning -- a name made, replaced, refused where it is taken,
    /// read back whole, and its mode as stated. Oracle: specification.
    #[test]
    fn a_kept_file_is_given_its_content_whole_and_read_back_by_the_handle() {
        let directory = scratch();
        let kept = Directory::handed(directory.path()).expect("handed");
        written(&kept, "state", b"first").expect("written");
        written(&kept, "state", b"second").expect("replaced");
        assert_eq!(kept.read(OsStr::new("state")).expect("read"), b"second");
        let refused = kept
            .replace(
                OsStr::new("state"),
                (Attributes::mode(0o644), Existing::Refused),
                PREFIX,
                |content| content.write_all(b"third"),
            )
            .expect_err("a name taken");
        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(directory.path().join("state")).expect("read"),
            b"second"
        );
        let mode = fs::metadata(directory.path().join("state"))
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o600);
        // Streamed, sought back and written over before its commit.
        let staged = kept
            .staged(
                OsStr::new("streamed"),
                (Attributes::mode(0o640), Existing::Refused),
                PREFIX,
            )
            .expect("staged");
        let mut content = staged.content();
        content.write_all(b"xxxx").expect("written");
        content.seek(SeekFrom::Start(0)).expect("sought");
        content.write_all(b"done").expect("written over");
        content.flush().expect("flushed");
        staged.commit().expect("committed");
        assert_eq!(kept.read(OsStr::new("streamed")).expect("read"), b"done");
        // A contents that fails leaves the target as it was.
        let failed = kept
            .replace(
                OsStr::new("state"),
                (Attributes::mode(0o600), Existing::Replaced),
                PREFIX,
                |_| Err(io::Error::other("no content")),
            )
            .expect_err("failed");
        assert_eq!(failed.to_string(), "no content");
        assert_eq!(names(directory.path()), ["state", "streamed"]);
    }

    /// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- a file
    /// read whole, sought in, measured and locked; one not there; a
    /// symbolic link refused. Oracle: specification -- a reader opened for
    /// reading alone, whose descriptor the kernel refuses a write to.
    #[test]
    fn a_kept_file_is_read_through_a_reader_that_never_writes() {
        let directory = scratch();
        let kept = Directory::handed(directory.path()).expect("handed");
        written(&kept, "state", b"held").expect("written");
        let mut reader = kept.open(OsStr::new("state")).expect("opened");
        reader.seek(SeekFrom::Start(2)).expect("sought");
        let mut read = String::new();
        reader.read_to_string(&mut read).expect("read");
        assert_eq!(read, "ld");
        assert_eq!(reader.metadata().expect("measured").len(), 4);
        let mut held = reader.exclusive().expect("locked");
        let mut whole = String::new();
        held.seek(SeekFrom::Start(0)).expect("sought");
        held.read_to_string(&mut whole).expect("read");
        assert_eq!(whole, "held");
        // Held: another's exclusive lock of it is refused meanwhile.
        let other = fs::File::open(directory.path().join("state")).expect("opened");
        assert!(crate::locked::Locked::try_exclusive(other).is_err());
        let held = held.exclusive().expect("held still");
        assert_eq!(held.metadata().expect("measured").len(), 4);
        drop(held);
        let other = fs::File::open(directory.path().join("state")).expect("opened");
        assert!(crate::locked::Locked::try_exclusive(other).is_ok());
        let absent = kept.open(OsStr::new("absent")).expect_err("not there");
        assert_eq!(absent.kind(), io::ErrorKind::NotFound);
        symlink(
            directory.path().join("state"),
            directory.path().join("link"),
        )
        .expect("linked");
        let linked = kept.read(OsStr::new("link")).expect_err("a link");
        assert_eq!(linked.raw_os_error(), Some(Errno::LOOP.raw_os_error()));
    }

    /// Verifies: REQ-VAULT-249. Technique: fault-injection -- in the place
    /// of a kept file read as a key, a named pipe nobody writes and a
    /// directory; and nothing. Oracle: specification (`fifo(7)`): a regular
    /// file opens through the handle and reads, the pipe and the directory
    /// are refused by their kind at once -- the pipe without waiting for a
    /// writer --, nothing is the kernel's `NotFound`.
    #[test]
    fn a_kept_file_read_as_a_key_is_held_to_a_regular_file_by_its_kind() {
        let directory = scratch();
        let kept = Directory::handed(directory.path()).expect("handed");
        written(&kept, "key", b"held").expect("written");
        let mut read = String::new();
        kept.regular(OsStr::new("key"))
            .expect("a regular file")
            .read_to_string(&mut read)
            .expect("read");
        assert_eq!(read, "held");
        atomos_testkit::told::pipe(&directory.path().join("pipe"));
        fs::create_dir(directory.path().join("beneath")).expect("made");
        for (name, kind) in [
            ("pipe", Irregular::NamedPipe),
            ("beneath", Irregular::Directory),
        ] {
            let refused = kept.regular(OsStr::new(name)).expect_err("refused");
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{name}");
            assert_eq!(Irregular::of(&refused), Some(kind), "{name}");
        }
        let absent = kept.regular(OsStr::new("absent")).expect_err("not there");
        assert_eq!(absent.kind(), io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-FILE-2. Technique: equivalence partitioning -- a
    /// directory beneath made, made again, opened, a link beneath refused,
    /// a file taken away, the place held and synced. Oracle: specification.
    #[test]
    fn a_directory_beneath_a_kept_place_is_a_kept_place_again() {
        let directory = scratch();
        let kept = Directory::handed(directory.path()).expect("handed");
        let beneath = kept
            .made_directory(OsStr::new("beneath"), 0o700)
            .expect("made");
        written(&beneath, "inner", b"inside").expect("written");
        assert_eq!(
            fs::read(directory.path().join("beneath/inner")).expect("read"),
            b"inside"
        );
        let again = kept
            .made_directory(OsStr::new("beneath"), 0o700)
            .expect("there already");
        assert_eq!(again.read(OsStr::new("inner")).expect("read"), b"inside");
        assert_eq!(
            again.to_string(),
            format!("{}/beneath", directory.path().display())
        );
        assert_eq!(
            again.shown(OsStr::new("inner")).to_string(),
            format!("{}/beneath/inner", directory.path().display())
        );
        let opened = kept.directory(OsStr::new("beneath")).expect("opened");
        assert_eq!(opened.names().expect("listed"), [OsString::from("inner")]);
        opened.removed(OsStr::new("inner")).expect("taken away");
        assert_eq!(
            names(&directory.path().join("beneath")),
            Vec::<OsString>::new()
        );
        let absent = opened.removed(OsStr::new("inner")).expect_err("not there");
        assert_eq!(absent.kind(), io::ErrorKind::NotFound);
        written(&kept, "file", b"").expect("written");
        // A name is one name in the place: a path beneath or above it, `.`
        // and `..` refused by every call that takes one (R143-8).
        for name in ["file/beneath", "..", ".", "../outside", ""] {
            let name = OsStr::new(name);
            let refused = [
                kept.made_directory(name, 0o700).map(drop),
                kept.directory(name).map(drop),
                kept.open(name).map(drop),
                kept.removed(name),
                written(&kept, name.to_str().unwrap_or_default(), b"x"),
            ];
            for refused in refused {
                assert_eq!(
                    refused.expect_err("a path").kind(),
                    io::ErrorKind::InvalidInput,
                    "{}",
                    name.display()
                );
            }
        }
        assert_eq!(
            names(directory.path()),
            [OsString::from("beneath"), OsString::from("file")]
        );
        symlink(
            directory.path().join("beneath"),
            directory.path().join("link"),
        )
        .expect("linked");
        // `O_DIRECTORY` with `O_NOFOLLOW` refuses the link as no directory.
        let linked = kept.directory(OsStr::new("link")).expect_err("a link");
        assert_eq!(linked.kind(), io::ErrorKind::NotADirectory);
        let held = kept.exclusive().expect("held");
        let other = fs::File::open(directory.path()).expect("opened");
        assert!(crate::locked::Locked::try_exclusive(other).is_err());
        drop(held);
        kept.synced().expect("synced");
    }

    /// Verifies: REQ-SYSCALL-74. Technique: state-transition -- a kept
    /// place free, held through one open of it, asked for through another,
    /// and let go while the first open stays, so that only the lock's own
    /// release frees it. Oracle: specification (`flock(2)` with `LOCK_NB`):
    /// taken at once where nobody holds it, refused as `EWOULDBLOCK` without
    /// a wait where another open does, and taken again once that one is
    /// dropped; two opens of one place told one place, a place beneath
    /// another.
    #[test]
    fn a_kept_place_is_held_at_once_where_nobody_holds_it_and_refused_where_one_does() {
        let directory = scratch();
        let kept = Directory::handed(directory.path()).expect("handed");
        let other = Directory::handed(directory.path()).expect("handed again");
        assert!(kept.is(&other).expect("told"));
        let beneath = kept
            .made_directory(OsStr::new("beneath"), 0o700)
            .expect("made");
        assert!(!kept.is(&beneath).expect("told"));
        let held = kept.try_exclusive().expect("nobody holds it");
        let refused = other.try_exclusive().expect_err("held by the first");
        assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
        drop(held);
        let again = other.try_exclusive().expect("let go");
        drop(again);
    }

    /// Verifies: REQ-FILE-2. Technique: equivalence partitioning -- the
    /// batch's replacements staged in a kept place, the batch synced and
    /// each committed, one where its name is taken. Oracle: specification.
    #[test]
    fn a_batch_of_kept_files_is_named_once_its_data_is_on_the_disk() {
        let directory = scratch();
        let kept = Directory::handed(directory.path()).expect("handed");
        written(&kept, "taken", b"before").expect("written");
        let mut batch = Batch::new();
        let staged: Vec<_> = ["one", "taken"]
            .into_iter()
            .map(|name| {
                let staged = kept
                    .batched(
                        &mut batch,
                        OsStr::new(name),
                        (Attributes::mode(0o600), Existing::Refused),
                        PREFIX,
                    )
                    .expect("staged");
                staged
                    .content()
                    .write_all(name.as_bytes())
                    .expect("written");
                (name, staged)
            })
            .collect();
        let synced = batch.synced().expect("synced");
        let committed: Vec<Result<(), io::ErrorKind>> = staged
            .into_iter()
            .map(|(name, staged)| {
                staged
                    .commit_in(&synced, OsStr::new(name))
                    .map_err(|error| error.kind())
            })
            .collect();
        assert_eq!(committed, [Ok(()), Err(io::ErrorKind::AlreadyExists)]);
        kept.synced().expect("the names synced");
        assert_eq!(kept.read(OsStr::new("one")).expect("read"), b"one");
        assert_eq!(kept.read(OsStr::new("taken")).expect("read"), b"before");
        // One staged under a name of its own where the directory is gone
        // is the kernel's error (an unnamed file the kernel still makes).
        let gone = scratch();
        let held = Directory::handed(gone.path()).expect("handed");
        fs::remove_dir(gone.path()).expect("removed");
        let named = injected::unnamed_files_refused();
        let unstaged = held
            .batched(
                &mut Batch::new(),
                OsStr::new("x"),
                (Attributes::mode(0o600), Existing::Refused),
                PREFIX,
            )
            .expect_err("gone");
        assert_eq!(unstaged.kind(), io::ErrorKind::NotFound);
        let unwritten = held
            .staged(
                OsStr::new("x"),
                (Attributes::mode(0o600), Existing::Refused),
                PREFIX,
            )
            .expect_err("gone");
        assert_eq!(unwritten.kind(), io::ErrorKind::NotFound);
        drop(named);
        let failed = scratch();
        let failing = Directory::handed(failed.path()).expect("handed");
        let staged = failing
            .batched(
                &mut batch,
                OsStr::new("x"),
                (Attributes::mode(0o600), Existing::Refused),
                PREFIX,
            )
            .expect("staged");
        let synced = batch.synced().expect("synced");
        let refused = staged
            .commit_in(&synced, OsStr::new("x/y"))
            .expect_err("a path, no one name");
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
    }

    /// Verifies: REQ-FILE-2. Technique: equivalence partitioning -- the
    /// state directory systemd hands: none, an empty one, several, one;
    /// the ESP's atomos directory on a mount; a handed path that holds a
    /// file. Oracle: specification -- systemd.exec(5)'s `$STATE_DIRECTORY`,
    /// a colon between two paths.
    #[test]
    fn a_kept_place_is_opened_from_what_its_program_is_handed() {
        let directory = scratch();
        for named in [None, Some(OsStr::new(""))] {
            let refused = Directory::state(named).expect_err("none named");
            assert_eq!(refused.kind(), io::ErrorKind::NotFound);
            assert!(
                refused.to_string().contains("STATE_DIRECTORY"),
                "{refused:?}"
            );
        }
        let several = format!(
            "{}:{}",
            directory.path().display(),
            directory.path().display()
        );
        let refused = Directory::state(Some(OsStr::new(&several))).expect_err("several");
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        assert!(refused.to_string().contains(&several), "{refused:?}");
        let state = Directory::state(Some(directory.path().as_os_str())).expect("one");
        written(&state, "kept", b"kept").expect("written");
        assert_eq!(
            fs::read(directory.path().join("kept")).expect("read"),
            b"kept"
        );
        // A dynamic user's state directory, a link into systemd's private
        // place, is followed.
        let linked = directory.path().join("linked");
        symlink(directory.path(), &linked).expect("linked");
        let followed = Directory::state(Some(linked.as_os_str())).expect("followed");
        assert_eq!(followed.read(OsStr::new("kept")).expect("read"), b"kept");
        let esp = scratch();
        let absent = Directory::on_esp(esp.path()).expect_err("no atomos directory");
        assert_eq!(absent.kind(), io::ErrorKind::NotFound);
        fs::create_dir_all(esp.path().join(ESP)).expect("made");
        let on_esp = Directory::on_esp(esp.path()).expect("opened");
        written(&on_esp, "machine.id", b"id").expect("written");
        assert_eq!(
            fs::read(esp.path().join(ESP).join("machine.id")).expect("read"),
            b"id"
        );
        let file = Directory::handed(&directory.path().join("kept")).expect_err("a file");
        assert_eq!(file.kind(), io::ErrorKind::NotADirectory);
        let nul = Directory::handed(Path::new("a\0b")).expect_err("a NUL");
        assert_eq!(nul.kind(), io::ErrorKind::InvalidInput);
        let nul = state.open(OsStr::new("a\0b")).expect_err("a NUL");
        assert_eq!(nul.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(state.to_string(), directory.path().display().to_string());
    }

    /// Verifies: M4.9. Technique: equivalence partitioning -- atomos's
    /// directory on an ESP there and not, a file beneath it there and not.
    /// Oracle: specification -- proc(5)'s `fdinfo`, whose `flags` are the
    /// descriptor's open flags in octal, and open(2)'s `O_PATH`.
    ///
    /// A kept place held to be read is opened by its path, no reading of
    /// the directory itself, and reads the files beneath it as the keeping
    /// handle does.
    #[test]
    fn a_kept_place_held_to_be_read_is_opened_by_its_path_and_reads_what_is_beneath() {
        let esp = scratch();
        let absent = Directory::reading_on_esp(esp.path()).expect_err("no atomos directory");
        assert_eq!(absent.kind(), io::ErrorKind::NotFound);
        fs::create_dir_all(esp.path().join(ESP)).expect("made");
        fs::write(esp.path().join(ESP).join("pools.id"), b"data 7\n").expect("written");
        let read = Directory::reading_on_esp(esp.path()).expect("opened");
        let info = fs::read_to_string(format!(
            "/proc/thread-self/fdinfo/{}",
            read.descriptor.as_raw_fd()
        ))
        .expect("the descriptor's info");
        let opened = info
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .map(|flags| i64::from_str_radix(flags.trim(), 8).expect("octal"))
            .expect("its flags");
        assert_eq!(
            opened & i64::from(libc::O_PATH | libc::O_DIRECTORY),
            i64::from(libc::O_PATH | libc::O_DIRECTORY),
            "{info}"
        );
        assert_eq!(
            read.read(OsStr::new("pools.id")).expect("read"),
            b"data 7\n"
        );
        let gone = read.open(OsStr::new("members.id")).expect_err("not there");
        assert_eq!(gone.kind(), io::ErrorKind::NotFound);
        assert_eq!(read.to_string(), esp.path().join(ESP).display().to_string());
        let file = Directory::reading_on_esp(&esp.path().join(ESP).join("pools.id"))
            .expect_err("no directory beneath a file");
        assert_eq!(file.kind(), io::ErrorKind::NotADirectory);
    }

    /// Verifies: REQ-FILE-4. Technique: equivalence partitioning -- a sweep
    /// on FAT, told by its magic number, and one whose directory cannot be
    /// read. Oracle: specification -- decision 0067: a staged name on FAT
    /// is never taken away through the kernel's driver.
    #[test]
    fn a_sweep_on_fat_takes_nothing_away_and_says_why() {
        let directory = scratch();
        let kept = Directory::handed(directory.path()).expect("handed");
        let staged = directory.path().join(format!("{STAGING_PREFIX}0"));
        fs::write(&staged, b"").expect("written");
        let refused = kept
            .swept_on(STAGING_PREFIX, |_| Ok(super::MSDOS_SUPER_MAGIC))
            .expect_err("on FAT");
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
        assert!(refused.to_string().contains("decision 0067"), "{refused:?}");
        assert!(staged.exists());
        let unasked = kept
            .swept_on(STAGING_PREFIX, |_| Err(Errno::IO))
            .expect_err("unasked");
        assert_eq!(unasked.raw_os_error(), Some(Errno::IO.raw_os_error()));
        let swept = kept.swept(STAGING_PREFIX).expect("swept");
        assert_eq!(swept, [OsString::from(format!("{STAGING_PREFIX}0"))]);
        fs::create_dir(&staged).expect("a directory of the prefix");
        let unswept = kept.swept(STAGING_PREFIX).expect_err("a directory");
        assert_eq!(unswept.kind(), io::ErrorKind::IsADirectory);
        assert_eq!(
            fs::metadata(directory.path()).expect("there").ino(),
            kept.descriptor.metadata().expect("held").ino()
        );
    }
}
