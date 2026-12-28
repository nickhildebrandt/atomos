// SPDX-License-Identifier: Apache-2.0

//! A file of the kernel's text -- in procfs, sysfs or a control group's
//! directory -- read whole within a bound, and what reading it met, said by
//! its kind: the readers of waiting ([`crate::pressure`],
//! [`crate::processes`], [`crate::usage`], [`crate::cgroups`],
//! [`crate::network`], [`crate::storage`]) each read their files through
//! [`read`], so that a file that is gone, refused, larger than the kernel
//! writes it or no text is said the same way by each.
//!
//! **Gone is not refused.** A process, thread or control group that ended
//! between its listing and its reading leaves its files answering
//! `ENOENT` or `ESRCH`, a device `ENODEV`: [`Error::Gone`], which a walk
//! passes over. A file the reader may not read answers `EACCES` or `EPERM`:
//! [`Error::Refused`], which a walk counts. Neither is a count of nought.
//!
//! **Bounded.** The kernel writes each of these files within a size its
//! own code fixes -- a line per processor at most --, and a file that says
//! more is no file of the kernel's ([`Error::TooLarge`]), never read on.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;

/// What reading a file of the kernel's met.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What it belongs to is gone: a process, a thread or a control group
    /// that ended, a device taken away (`ENOENT`, `ESRCH`, `ENODEV`).
    #[error("{} is gone", path.display())]
    Gone {
        /// The file.
        path: PathBuf,
    },
    /// The reader may not read it (`EACCES`, `EPERM`): another account's
    /// process's, or root's alone.
    #[error("{} may not be read", path.display())]
    Refused {
        /// The file.
        path: PathBuf,
    },
    /// It could not be read for another reason.
    #[error("{} cannot be read", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        #[source]
        source: std::io::Error,
    },
    /// It says more than the kernel writes there.
    #[error("{} says more than {bound} bytes, which the kernel never writes there", path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The most the kernel writes there.
        bound: usize,
    },
    /// What it says is not what the kernel writes there.
    #[error("{}: {why}", path.display())]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What it says, and why it is not the kernel's.
        why: Unlike,
    },
}

impl Error {
    /// The error of reading `path` that `source` says, by its kind.
    #[must_use]
    pub fn of(path: &Path, source: std::io::Error) -> Self {
        let path = path.to_path_buf();
        match Errno::from_io_error(&source) {
            Some(Errno::NOENT | Errno::SRCH | Errno::NODEV) => Self::Gone { path },
            Some(Errno::ACCESS | Errno::PERM) => Self::Refused { path },
            _ => Self::File { path, source },
        }
    }

    /// Whether what it belongs to is gone ([`Error::Gone`]).
    #[must_use]
    pub const fn is_gone(&self) -> bool {
        matches!(self, Self::Gone { .. })
    }

    /// Whether the kernel answered that what it belongs to is not in use
    /// now (`EBUSY`): a frequency policy whose processors are all offline
    /// keeps its directory and files, and answers so (cpufreq.c, `show`).
    #[must_use]
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::File { source, .. } if Errno::from_io_error(source) == Some(Errno::BUSY))
    }

    /// `why` said of `path`'s text ([`Error::Malformed`]).
    #[must_use]
    pub fn malformed(path: &Path, why: impl Into<Unlike>) -> Self {
        Self::Malformed {
            path: path.to_path_buf(),
            why: why.into(),
        }
    }
}

/// What a text of the kernel's says that is not the form the kernel writes
/// it in, and where: the refusal of every reader of waiting's texts, which
/// [`Error::Malformed`] says with the file it was read from.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Unlike(String);

impl From<String> for Unlike {
    fn from(why: String) -> Self {
        Self(why)
    }
}

impl From<&str> for Unlike {
    fn from(why: &str) -> Self {
        Self(why.to_owned())
    }
}

/// The text of the kernel's file at `path`, whole, where it says at most
/// `bound` bytes.
///
/// # Errors
///
/// [`Error::Gone`], [`Error::Refused`] or [`Error::File`] where it cannot
/// be opened or read, [`Error::TooLarge`] where it says more than `bound`
/// bytes, [`Error::Malformed`] where it is no UTF-8.
pub fn read(path: &Path, bound: usize) -> Result<String, Error> {
    String::from_utf8(read_bytes(path, bound)?)
        .map_err(|_| Error::malformed(path, "it is no UTF-8"))
}

/// The bytes of the kernel's file at `path`, whole, where it says at most
/// `bound` bytes: for a file whose text holds a name the kernel writes as
/// it was given -- a thread's command (`prctl(PR_SET_NAME)` takes any
/// bytes, and `execve` cuts a name at 15 bytes, within a character),
/// a control group's path.
///
/// # Errors
///
/// [`Error::Gone`], [`Error::Refused`] or [`Error::File`] where it cannot
/// be opened or read, [`Error::TooLarge`] where it says more than `bound`
/// bytes.
pub fn read_bytes(path: &Path, bound: usize) -> Result<Vec<u8>, Error> {
    let file = std::fs::File::open(path).map_err(|source| Error::of(path, source))?;
    let mut bytes = Vec::new();
    let most = u64::try_from(bound).unwrap_or(u64::MAX).saturating_add(1);
    file.take(most)
        .read_to_end(&mut bytes)
        .map_err(|source| Error::of(path, source))?;
    if bytes.len() > bound {
        return Err(Error::TooLarge {
            path: path.to_path_buf(),
            bound,
        });
    }
    Ok(bytes)
}

/// `text` as the kernel writes an unsigned count: decimal digits alone --
/// never the leading `+` that `str::parse` takes too --, within `T`.
#[must_use]
pub fn count<T: std::str::FromStr>(text: &str) -> Option<T> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// `text` as the kernel writes a signed integer: decimal digits, a `-`
/// before them where it is below nought, never a `+`.
#[must_use]
pub fn integer(text: &str) -> Option<i64> {
    count::<u64>(text.strip_prefix('-').unwrap_or(text))?;
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    //! The reader held to a file of each kind on a stand-in directory.

    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{Error, count, integer, read, read_bytes};

    /// Verifies: REQ-OBSERVE-383. Technique: syntax, boundary. Oracle:
    /// specification (the kernel writes a count as digits alone and a
    /// signed integer with a `-` at most: a `+`, a space, nothing or a
    /// number past its type is refused).
    #[test]
    fn a_count_is_digits_alone_and_an_integer_a_minus_at_most() {
        assert_eq!(count::<u64>("18446744073709551615"), Some(u64::MAX));
        assert_eq!(count::<u32>("4294967296"), None);
        for refused in ["+1", "-1", "", " 1", "1 ", "0x1", "1.0"] {
            assert_eq!(count::<u64>(refused), None, "{refused}");
        }
        assert_eq!(integer("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(integer("42"), Some(42));
        for refused in ["+1", "--1", "-", "", "-+1", "9223372036854775808"] {
            assert_eq!(integer(refused), None, "{refused}");
        }
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, boundary. Oracle:
    /// specification (a file read whole within its bound; one byte more
    /// refused).
    #[test]
    fn a_file_is_read_whole_within_its_bound_and_refused_past_it() {
        let at = tempfile::tempdir().expect("a directory");
        let file = at.path().join("loadavg");
        std::fs::write(&file, "0.00 0.01 0.05 1/230 4242\n").expect("laid");
        assert_eq!(
            read(&file, 26).expect("read"),
            "0.00 0.01 0.05 1/230 4242\n"
        );
        let refused = read(&file, 25).expect_err("too large");
        assert!(matches!(&refused, Error::TooLarge { bound: 25, .. }));
        assert_eq!(
            refused.to_string(),
            format!(
                "{} says more than 25 bytes, which the kernel never writes there",
                file.display()
            )
        );
        std::fs::write(&file, b"\xff\n").expect("laid");
        let malformed = read(&file, 26).expect_err("no text");
        assert_eq!(
            malformed.to_string(),
            format!("{}: it is no UTF-8", file.display())
        );
        // Read as bytes, the same file is what it says.
        assert_eq!(read_bytes(&file, 2).expect("read"), b"\xff\n");
        assert!(matches!(
            read_bytes(&file, 1),
            Err(Error::TooLarge { bound: 1, .. })
        ));
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification (open(2): `ENOENT` for a file gone, `EACCES`
    /// refused, `EISDIR` for neither).
    #[test]
    fn a_file_gone_refused_or_unreadable_is_said_by_its_kind() {
        let at = tempfile::tempdir().expect("a directory");
        let gone = read(&at.path().join("gone"), 64).expect_err("gone");
        assert!(gone.is_gone(), "{gone:?}");
        assert_eq!(
            gone.to_string(),
            format!("{} is gone", at.path().join("gone").display())
        );
        // A directory opens and fails at the read: neither gone nor refused.
        let directory = read(at.path(), 64).expect_err("a directory");
        assert!(matches!(&directory, Error::File { .. }), "{directory:?}");
        assert!(!directory.is_gone());
        assert_eq!(
            directory.to_string(),
            format!("{} cannot be read", at.path().display())
        );
        assert!(std::error::Error::source(&directory).is_some());
        for (number, refused) in [
            (Errno::ACCESS, true),
            (Errno::PERM, true),
            (Errno::SRCH, false),
        ] {
            let said = Error::of(
                Path::new("/proc/1/task/1/stat"),
                std::io::Error::from_raw_os_error(number.raw_os_error()),
            );
            assert_eq!(matches!(said, Error::Refused { .. }), refused, "{number:?}");
        }
        // An inactive frequency policy's `EBUSY`: busy, and neither gone
        // nor refused.
        let busy = Error::of(
            Path::new("/sys/devices/system/cpu/cpufreq/policy3/scaling_cur_freq"),
            std::io::Error::from_raw_os_error(Errno::BUSY.raw_os_error()),
        );
        assert!(busy.is_busy() && !busy.is_gone(), "{busy:?}");
        assert!(!directory.is_busy() && !gone.is_busy());
        assert!(
            Error::of(
                Path::new("/sys/block/vda/stat"),
                std::io::Error::from_raw_os_error(Errno::NODEV.raw_os_error())
            )
            .is_gone()
        );
        assert_eq!(
            Error::of(
                Path::new("/proc/1/io"),
                std::io::Error::from_raw_os_error(Errno::ACCESS.raw_os_error())
            )
            .to_string(),
            "/proc/1/io may not be read"
        );
    }
}
