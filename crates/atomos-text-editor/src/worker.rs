// SPDX-License-Identifier: GPL-3.0-or-later

//! Work done on GIO's pool of threads, off the main thread: what it came
//! to, its panic an error like the work's own; the one way such work
//! reads a small file a document's settings or a folder's ignore rules
//! come from ([`regular_file`]); the look at a document's file before it
//! is read ([`examine`]); and the program's own files -- its session,
//! its print settings -- replaced whole there. The drafts are the store
//! of unsaved work's ([`crate::drafts`]).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{Attributes, Existing, Replacement};
use atomos_text_editor_model::encoding;

/// The mode of every file the program keeps for itself: its owner's alone
/// (upstream's were not, #44).
const PRIVATE: u32 = 0o600;

/// What a piece of work on GIO's pool came to, as `gio::spawn_blocking`
/// answers it: the work's own outcome, or, where the work panicked, an
/// error that says so.
///
/// # Errors
///
/// The work's own error, or one saying that the worker panicked.
pub fn joined<T>(
    answer: Result<Result<T, std::io::Error>, Box<dyn std::any::Any + Send>>,
) -> Result<T, std::io::Error> {
    answer.unwrap_or_else(|_| Err(std::io::Error::other("the worker panicked")))
}

/// Whether a symbolic link at a file's path is followed to what it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// The link is followed, as `EditorConfig`'s own reader does.
    Followed,
    /// The link is as no file, as Git takes a `.gitignore` that is a link
    /// since its version 2.32.
    Refused,
}

/// The bytes of the file at `path`, read through the one bounded read
/// (`atomos_syscall_process::bounded`) and refused where it holds more than
/// `limit`: none where there is no such file, or it is no regular file --
/// opening a FIFO would wait for a writer, holding the worker for good. A
/// link is followed to what it names where `link` says so, and else is as
/// no file; a link that loops, followed, is an error. The file is opened
/// without waiting and without becoming a controlling terminal, and its
/// type read of what was opened, so that a FIFO put in its place after a
/// look at its name holds nothing either. What the bytes are -- UTF-8 text
/// or not -- is the caller's to say.
///
/// # Errors
///
/// Where the file is there but cannot be opened, asked about, or read, or
/// holds more than `limit` bytes (`InvalidData`, saying the bound).
pub fn regular_file(
    path: &std::path::Path,
    limit: usize,
    link: Link,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    use atomos_syscall::fs::{Mode, OFlags};

    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY;
    let flags = match link {
        Link::Followed => flags,
        Link::Refused => flags | OFlags::NOFOLLOW,
    };
    let file = match atomos_syscall::fs::open(path, flags, Mode::empty()) {
        Ok(opened) => std::fs::File::from(opened),
        Err(atomos_syscall_process::Errno::NOENT) => return Ok(None),
        Err(atomos_syscall_process::Errno::LOOP) if link == Link::Refused => return Ok(None),
        Err(errno) => return Err(errno.into()),
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let limit = u64::try_from(limit).unwrap_or(u64::MAX);
    Ok(Some(
        bounded::read(file, limit).map_err(|error| error.at(path))?,
    ))
}

/// What a file is that is no regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A directory.
    Folder,
    /// A named pipe (FIFO), which reading waits on for a writer.
    Pipe,
    /// A socket, which cannot be opened (`open(2)`'s `ENXIO`).
    Socket,
    /// A character or block device: a terminal, a disk.
    Device,
}

impl Kind {
    /// The kind of an open file of `file_type`, `None` for a regular file:
    /// a socket is never opened.
    fn of(file_type: std::fs::FileType) -> Option<Self> {
        use std::os::unix::fs::FileTypeExt as _;

        if file_type.is_file() {
            None
        } else if file_type.is_dir() {
            Some(Self::Folder)
        } else if file_type.is_fifo() {
            Some(Self::Pipe)
        } else {
            Some(Self::Device)
        }
    }
}

/// What a look at a file finds before it is read whole ([`examine`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Examined {
    /// A regular file: its first bytes, at most the model's
    /// [`encoding::HEAD`], and whether all of it is UTF-8.
    Regular {
        /// The file's first bytes.
        head: Vec<u8>,
        /// Whether every byte of it is UTF-8.
        utf8: bool,
    },
    /// No regular file, but this.
    Other(Kind),
}

/// How many bytes a look reads at a time.
const SLICE: usize = 64 * 1024;

/// Looks at the file at `path`, a link followed, before it is read whole:
/// its kind, read of what was opened -- opened without waiting and without
/// becoming a controlling terminal, so that a FIFO holds no worker, as
/// [`regular_file`] opens a file --, nothing that is no regular file read;
/// then its first bytes, and whether all of it is UTF-8, read in slices
/// and no further than the first byte that is not once the first bytes
/// are read.
///
/// # Errors
///
/// Where the file is not there, or cannot be opened, asked about, or read.
pub fn examine(path: &std::path::Path) -> Result<Examined, std::io::Error> {
    use std::io::Read as _;

    use atomos_syscall::fs::{Mode, OFlags};

    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY;
    let mut file = match atomos_syscall::fs::open(path, flags, Mode::empty()) {
        Ok(opened) => std::fs::File::from(opened),
        Err(atomos_syscall_process::Errno::NXIO) if is_socket(path) => {
            return Ok(Examined::Other(Kind::Socket));
        }
        Err(errno) => return Err(errno.into()),
    };
    if let Some(kind) = Kind::of(file.metadata()?.file_type()) {
        return Ok(Examined::Other(kind));
    }
    let mut head = Vec::new();
    let mut check = encoding::Utf8Check::new();
    let mut slice = Vec::with_capacity(SLICE);
    loop {
        slice.clear();
        // Read whole, a slice at a time, an interrupted read read again.
        (&mut file)
            .take(u64::try_from(SLICE).unwrap_or(u64::MAX))
            .read_to_end(&mut slice)?;
        if slice.is_empty() {
            break;
        }
        head.extend(slice.iter().take(encoding::HEAD.saturating_sub(head.len())));
        check.feed(&slice);
        if !check.holds() && head.len() == encoding::HEAD {
            break;
        }
    }
    Ok(Examined::Regular {
        head,
        utf8: check.finish(),
    })
}

/// Whether `path` names a socket, which `open(2)` refuses with `ENXIO`.
fn is_socket(path: &std::path::Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;

    std::fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
}

atomos_error::error! {
    /// A directory of the program's own that others than its owner may reach,
    /// there already: a departure from the plan, said and never set back
    /// (CONTRIBUTING §3, "A state is set once"; D-20261223-0423-2).
    #[error(
        "{} has the mode {mode:o}: others than its owner may reach what the program keeps there, \
         and it is never set back",
        directory.display()
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Exposed {
        /// The directory.
        pub directory: PathBuf,
        /// Its mode.
        pub mode: u32,
    }
}

/// Makes `directory` and its parents where missing, each its owner's alone
/// as it is made (0700). One there already keeps the mode it was given --
/// a state is set once, where it arises -- and where that mode lets others
/// than its owner reach it, it is answered as [`Exposed`], for its caller
/// to say; what is kept there is its owner's alone all the same, each file
/// written 0600.
///
/// # Errors
///
/// The error of making the directory or reading its mode.
pub fn made_private(directory: &Path) -> Result<Option<Exposed>, std::io::Error> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let mode = std::fs::symlink_metadata(directory)?.permissions().mode() & 0o7777;
    Ok((mode & 0o077 != 0).then(|| Exposed {
        directory: directory.to_owned(),
        mode,
    }))
}

/// `contents` made the whole content of the file at `path`, on GIO's pool,
/// readable and writable by its owner alone: a reader finds the old
/// content or the new, never part of one, and the new survives a power cut
/// once this answers ([`Replacement`]).
///
/// # Errors
///
/// The replacement's error, the file at `path` as it was, or one saying
/// that the worker panicked.
pub async fn replaced_privately(path: PathBuf, contents: Vec<u8>) -> Result<(), std::io::Error> {
    let replaced = gio::spawn_blocking(move || {
        let replacement =
            Replacement::beside(&path, Attributes::mode(PRIVATE), Existing::Replaced)?;
        replacement.file().write_all(&contents)?;
        replacement.commit()
    })
    .await;
    joined(replaced)
}

/// `error` as the GIO error the program's documents carry: said whole, by
/// GIO's code for what failed -- the system's error number as GIO reads
/// one (`g_io_error_from_errno`), else the error's kind -- so that the
/// journal, which says a GIO error by its code alone, keeps what failed: a
/// full disk `G_IO_ERROR_NO_SPACE`, never GIO's failure without a kind.
#[must_use]
#[expect(
    clippy::needless_pass_by_value,
    reason = "taken as map_err hands it over, so that a caller names the function alone"
)]
pub fn gio_error(error: std::io::Error) -> glib::Error {
    let code = error
        .raw_os_error()
        .map_or_else(|| code_of(error.kind()), gio::io_error_from_errno);
    glib::Error::new(code, &atomos_error::said(&error))
}

/// GIO's code for an error of `kind` that carries no number of the
/// system's: the one GIO gives the number the kind stands for
/// (`g_io_error_from_errno`; a name too long, `std`'s `InvalidFilename`,
/// `G_IO_ERROR_FILENAME_TOO_LONG`), or the kind's own where it stands for
/// none, else GIO's failure without a kind.
fn code_of(kind: std::io::ErrorKind) -> gio::IOErrorEnum {
    use std::io::ErrorKind;

    use gio::IOErrorEnum;

    match kind {
        ErrorKind::NotFound => IOErrorEnum::NotFound,
        ErrorKind::PermissionDenied => IOErrorEnum::PermissionDenied,
        ErrorKind::AlreadyExists => IOErrorEnum::Exists,
        ErrorKind::StorageFull => IOErrorEnum::NoSpace,
        ErrorKind::ReadOnlyFilesystem => IOErrorEnum::ReadOnly,
        ErrorKind::IsADirectory => IOErrorEnum::IsDirectory,
        ErrorKind::NotADirectory => IOErrorEnum::NotDirectory,
        ErrorKind::DirectoryNotEmpty => IOErrorEnum::NotEmpty,
        ErrorKind::InvalidFilename => IOErrorEnum::FilenameTooLong,
        ErrorKind::InvalidInput => IOErrorEnum::InvalidArgument,
        ErrorKind::InvalidData => IOErrorEnum::InvalidData,
        ErrorKind::TimedOut => IOErrorEnum::TimedOut,
        ErrorKind::WouldBlock => IOErrorEnum::WouldBlock,
        ErrorKind::ResourceBusy => IOErrorEnum::Busy,
        ErrorKind::Unsupported => IOErrorEnum::NotSupported,
        ErrorKind::BrokenPipe => IOErrorEnum::BrokenPipe,
        _ => IOErrorEnum::Failed,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{gio_error, joined, made_private, replaced_privately};

    /// Verifies: REQ-SEC-250 with REQ-FILE-1. Technique: decision table --
    /// each kind of `std`'s that GIO has a code for, by the system's number
    /// the kind stands for, and the kinds that stand for none. Oracle:
    /// GIO's own reading of the number (`g_io_error_from_errno`), and the
    /// header's names for the rest (`gioenums.h`).
    #[test]
    fn an_error_of_a_kind_alone_keeps_the_code_gio_gives_its_number() {
        use atomos_syscall_process::Errno;
        use gio::IOErrorEnum;

        for errno in [
            Errno::NOENT,
            Errno::ACCESS,
            Errno::PERM,
            Errno::EXIST,
            Errno::NOSPC,
            Errno::ISDIR,
            Errno::NOTDIR,
            Errno::NOTEMPTY,
            Errno::NAMETOOLONG,
            Errno::INVAL,
            Errno::TIMEDOUT,
            Errno::AGAIN,
            Errno::BUSY,
            Errno::PIPE,
            Errno::OPNOTSUPP,
        ] {
            let kind = std::io::Error::from(errno).kind();
            assert_eq!(
                gio_error(std::io::Error::from(kind)).kind::<IOErrorEnum>(),
                Some(gio::io_error_from_errno(errno.raw_os_error())),
                "{errno:?}, {kind:?}"
            );
        }
        for (kind, code) in [
            (
                std::io::ErrorKind::ReadOnlyFilesystem,
                IOErrorEnum::ReadOnly,
            ),
            (std::io::ErrorKind::InvalidData, IOErrorEnum::InvalidData),
            (std::io::ErrorKind::Other, IOErrorEnum::Failed),
        ] {
            assert_eq!(
                gio_error(std::io::Error::from(kind)).kind::<IOErrorEnum>(),
                Some(code),
                "{kind:?}"
            );
        }
    }

    /// Verifies: REQ-SEC-250 with REQ-FILE-1. Technique: equivalence
    /// partitioning -- an error of the system's by its number, one of a
    /// kind alone, and one of neither. Oracle: GIO's codes
    /// (`g_io_error_from_errno`, `gioenums.h`): a full disk keeps
    /// `G_IO_ERROR_NO_SPACE`, which the journal says, its text withheld.
    #[test]
    fn a_full_disk_keeps_gio_s_code_for_no_space() {
        let full = gio_error(std::io::Error::from(atomos_syscall_process::Errno::NOSPC));
        assert_eq!(
            full.kind::<gio::IOErrorEnum>(),
            Some(gio::IOErrorEnum::NoSpace)
        );
        assert_eq!(
            atomos_desktop_kit::journal::said(&full),
            "G_IO_ERROR_NO_SPACE (its text withheld)"
        );
        let kind_alone = gio_error(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert_eq!(
            kind_alone.kind::<gio::IOErrorEnum>(),
            Some(gio::IOErrorEnum::NoSpace)
        );
        let neither = gio_error(std::io::Error::other("the worker panicked"));
        assert_eq!(
            neither.kind::<gio::IOErrorEnum>(),
            Some(gio::IOErrorEnum::Failed)
        );
    }

    /// The work's outcome is handed on as it is; a panic is said as an
    /// error of its own.
    #[test]
    fn a_panic_of_the_work_is_said_as_an_error() {
        assert_eq!(joined(Ok(Ok(3))).ok(), Some(3));
        let refused = joined::<()>(Ok(Err(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        ))));
        assert_eq!(
            refused.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        let panicked = joined::<()>(Err(Box::new("lost")));
        assert_eq!(
            panicked.err().map(|error| atomos_error::said(&error)),
            Some("the worker panicked".to_owned())
        );
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-3 for the program's own files.
    /// Technique: equivalence partitioning -- a file made, replaced, and a
    /// directory in its place. Oracle: specification -- whole and its
    /// owner's alone; a directory is not written over, and the refusal is
    /// said in the system's words, by GIO's code for the system's number.
    #[test]
    fn a_file_of_the_program_is_replaced_whole_and_private() {
        let directory = tempfile::TempDir::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = directory.path().join("kept");
        let context = glib::MainContext::new();
        for contents in [&b"first"[..], b"second, longer than the first"] {
            context
                .block_on(replaced_privately(path.clone(), contents.to_vec()))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let read = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(read, contents);
            let mode = std::fs::metadata(&path)
                .map_or(0, |metadata| metadata.permissions().mode() & 0o7777);
            assert_eq!(mode, 0o600, "the owner's alone");
        }
        let in_the_way = directory.path().join("in the way");
        std::fs::create_dir_all(in_the_way.join("inside"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = context
            .block_on(replaced_privately(in_the_way.clone(), b"x".to_vec()))
            .map(|()| "replaced")
            .expect_err("a directory is not written over");
        assert!(in_the_way.join("inside").is_dir());
        let message = atomos_error::said(&refused);
        let number = refused
            .raw_os_error()
            .unwrap_or_else(|| panic!("the system's refusal, by number: {message}"));
        let said = gio_error(refused);
        assert_eq!(
            said.kind::<gio::IOErrorEnum>(),
            Some(gio::io_error_from_errno(number))
        );
        assert_ne!(
            said.kind::<gio::IOErrorEnum>(),
            Some(gio::IOErrorEnum::Failed)
        );
        assert_eq!(said.message(), message);
    }

    /// Requirement: the program's own directories are made their owner's
    /// alone, and one there already open to others is answered for its
    /// caller to say, and never set right (CONTRIBUTING §3, "A state is set
    /// once"; D-20261223-0423-2). Technique: equivalence partitioning -- a
    /// directory made with its parents, one there already its owner's
    /// alone, one open to its group. Oracle: specification -- 0700 as made;
    /// the mode found kept.
    #[test]
    fn a_directory_of_the_program_is_made_private_and_one_open_is_said() {
        let scratch = tempfile::TempDir::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let drafts = scratch.path().join("data").join("drafts");
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).map_or(0, |metadata| metadata.permissions().mode() & 0o7777)
        };
        for _ in 0..2 {
            let answer = made_private(&drafts)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(answer, None);
            assert_eq!(mode(&drafts), 0o700);
            assert_eq!(mode(&scratch.path().join("data")), 0o700);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test's own folder, given another hand's mode"
        )]
        std::fs::set_permissions(&drafts, std::fs::Permissions::from_mode(0o770))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let exposed = made_private(&drafts)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .unwrap_or_else(|| panic!("open to its group"));
        assert_eq!(exposed.mode, 0o770);
        assert_eq!(
            exposed.to_string(),
            format!(
                "{} has the mode 770: others than its owner may reach what the program keeps \
                 there, and it is never set back",
                drafts.display()
            )
        );
        assert_eq!(mode(&drafts), 0o770);
    }

    #[test]
    fn a_file_past_its_limit_is_refused_naming_it() {
        // Requirement: roadmap M3.403 -- a bounded read's refusal says the
        // bound and the file. Technique: a file one byte past the limit.
        // Oracle: the refusal names the file's path and the bound.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(".editorconfig");
        std::fs::write(&path, b"12345").expect("written");
        let refused =
            super::regular_file(&path, 4, super::Link::Followed).expect_err("past its limit");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            refused.to_string(),
            format!(
                "{} holds more than the 4 bytes it is read to",
                path.display()
            )
        );
    }
}
