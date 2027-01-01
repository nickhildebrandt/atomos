// SPDX-License-Identifier: Apache-2.0

//! A sealed memory file: bytes one process hands another beside a record
//! of its channel, which neither the sender nor anyone it shares the file
//! with can change once it is sealed (`memfd_create(2)`, `F_ADD_SEALS` of
//! `fcntl(2)`).
//!
//! The sender makes it by atomos's one maker of a sealed memory file
//! (`atomos_syscall::fs::memfd_sealed`), which writes the bytes and seals
//! it against writing, growing, shrinking and further seals ([`SEALS`]),
//! and against ever being executed: the kernel
//! refuses the write seal while a writable mapping is left, so a sealed
//! file's bytes are fixed. The receiver takes it as untrusted: a file
//! without all four seals, of no memory file, or longer than the
//! receiver's bound is refused before a byte of it is read ([`read`]); one
//! that passes is read once, whole, and its length checked against what
//! was read.

use std::fs::File;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt as _;

// The seals a sealed memory file has: no write, no growth, no shrinking,
// and no seal added or taken after -- atomos-syscall's, which its one
// maker adds.
use atomos_syscall::fs::{SEALS, SealFlags, Unsealed, fcntl_get_seals, fstat, memfd_sealed};
use atomos_syscall_process::Errno;

atomos_error::error! {
    /// Why a sealed memory file was not made or read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The kernel refused a call.
        #[error("the memory file failed")]
        Kernel(#[source] Errno),
        /// The file lacks one of [`SEALS`], or takes no seals: no memory file
        /// sealed by its sender.
        #[error("a file without every seal")]
        Unsealed,
        /// The file is longer than the receiver's bound.
        #[error("a memory file of {length} bytes, more than the {most} taken")]
        TooLong {
            /// Its length.
            length: usize,
            /// The bound.
            most: usize,
        },
    }
}

/// A memory file named `name` (as `/proc` shows it) holding `bytes`,
/// sealed with [`SEALS`].
///
/// # Errors
///
/// The kernel's refusal to make, write or seal it.
pub fn sealed(name: &str, bytes: &[u8]) -> Result<OwnedFd, Error> {
    let file = memfd_sealed(name, bytes).map_err(|unsealed| match unsealed {
        Unsealed::Made(errno) | Unsealed::Sealed(errno) => Error::Kernel(errno),
        Unsealed::Written(error) => Error::from(error),
    })?;
    Ok(OwnedFd::from(file))
}

/// The bytes of `file`, a memory file sealed with [`SEALS`] of at most
/// `most` bytes.
///
/// # Errors
///
/// A file without every seal or longer than `most`, refused before it is
/// read, or the kernel's refusal to say or read it.
pub fn read(file: OwnedFd, most: usize) -> Result<Vec<u8>, Error> {
    check(file.as_fd())?;
    // A length is never negative; the most a `usize` holds is past every
    // bound.
    let length =
        usize::try_from(fstat(&file).map_err(Error::Kernel)?.st_size).unwrap_or(usize::MAX);
    if length > most {
        return Err(Error::TooLong { length, most });
    }
    let file = File::from(file);
    let mut bytes = vec![0_u8; length];
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

/// Nothing, where `file` is a memory file sealed with [`SEALS`]: what a
/// receiver holds a descriptor named as a sealed memory file to before it
/// keeps it, so that no later mapping of it reads bytes its sender may
/// still change.
///
/// # Errors
///
/// [`Error::Unsealed`] where it lacks a seal or takes none, or the
/// kernel's refusal to say.
pub fn check(file: BorrowedFd<'_>) -> Result<(), Error> {
    // A file that takes no seals (`EINVAL`) has none of them; any other
    // refusal is the kernel's, said as it came.
    let seals = match fcntl_get_seals(file) {
        Err(Errno::INVAL) => SealFlags::empty(),
        other => other.map_err(Error::Kernel)?,
    };
    held(seals)
}

/// Nothing, where `seals` hold every one of [`SEALS`].
fn held(seals: SealFlags) -> Result<(), Error> {
    if seals.contains(SEALS) {
        Ok(())
    } else {
        Err(Error::Unsealed)
    }
}

impl From<std::io::Error> for Error {
    /// `error` as the kernel's number, `EIO` where it carries none.
    fn from(error: std::io::Error) -> Self {
        Self::Kernel(Errno::from_io_error(&error).unwrap_or(Errno::IO))
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, OwnedFd};

    use atomos_syscall::fs::{MemfdFlags, Mode, OFlags, SealFlags, memfd_create, open};
    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, SEALS, check, held, read, sealed};

    /// A memory file holding `bytes`, made with `flags` and sealed with
    /// nothing more: open to every seal where `flags` allow sealing, sealed
    /// against sealing alone where they do not.
    fn unsealed(bytes: &[u8], flags: MemfdFlags) -> OwnedFd {
        let file = memfd_create("test", flags).expect("made");
        let mut file = File::from(file);
        file.write_all(bytes).expect("written");
        OwnedFd::from(file)
    }

    /// Verifies: REQ-WEBPROTOCOL-9. Technique: partition. Oracle: observation.
    /// A sealed memory file's bytes are fixed once sealed.
    #[test]
    fn a_sealed_file_is_read_back_whole_and_cannot_be_written() {
        let file = sealed("atomos-test", b"a favicon").expect("sealed");
        let copy = file.try_clone().expect("cloned");
        let mut writable = File::from(copy);
        assert!(
            writable.write_all(b"changed").is_err(),
            "a sealed file takes no write"
        );
        assert_eq!(read(file, 9), Ok(b"a favicon".to_vec()));
    }

    /// Verifies: REQ-WEBPROTOCOL-9. Technique: partition. Oracle: specification.
    /// The receiver maps only a file its sender sealed.
    #[test]
    fn a_file_without_every_seal_is_refused_before_it_is_read() {
        for missing in [
            SealFlags::WRITE,
            SealFlags::GROW,
            SealFlags::SHRINK,
            SealFlags::SEAL,
        ] {
            assert_eq!(
                held(SEALS.difference(missing)),
                Err(Error::Unsealed),
                "{missing:?} left off"
            );
        }
        assert_eq!(held(SEALS | SealFlags::EXEC), Ok(()));
        for flags in [MemfdFlags::ALLOW_SEALING, MemfdFlags::empty()] {
            let file = unsealed(b"bytes", flags);
            assert_eq!(read(file, 5), Err(Error::Unsealed), "{flags:?}");
        }
        let unsealable = OwnedFd::from(tempfile::tempfile().expect("a file"));
        assert_eq!(read(unsealable, 5), Err(Error::Unsealed));
    }

    /// Verifies: REQ-WEBPROTOCOL-9. Technique: partition. Oracle: specification.
    /// The check a receiver makes before it keeps a descriptor named as a
    /// sealed file passes a file with every seal, refuses one without any
    /// of them, and says the kernel's refusal as it came.
    #[test]
    fn the_seals_are_checked_without_a_read() {
        assert_eq!(
            check(sealed("checked", b"x").expect("sealed").as_fd()),
            Ok(())
        );
        for flags in [MemfdFlags::ALLOW_SEALING, MemfdFlags::empty()] {
            let file = unsealed(b"x", flags);
            assert_eq!(check(file.as_fd()), Err(Error::Unsealed), "{flags:?}");
        }
        let path = open("/proc", OFlags::PATH, Mode::empty()).expect("opened");
        assert_eq!(check(path.as_fd()), Err(Error::Kernel(Errno::BADF)));
    }

    /// Verifies: REQ-WEBPROTOCOL-9. Technique: boundary. Oracle: specification.
    /// The receiver's bound holds before any byte is read.
    #[test]
    fn a_file_longer_than_the_bound_is_refused_at_its_length() {
        assert_eq!(
            read(sealed("bound", &[1; 8]).expect("sealed"), 8),
            Ok(vec![1; 8])
        );
        assert_eq!(
            read(sealed("bound", &[1; 9]).expect("sealed"), 8),
            Err(Error::TooLong { length: 9, most: 8 })
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-9. Technique: fault-injection. Oracle: observation.
    /// The kernel's refusals are passed on as they came.
    #[test]
    fn a_descriptor_that_is_no_file_is_said_as_the_kernel_said_it() {
        let (socket, _) = std::os::unix::net::UnixStream::pair().expect("a pair");
        assert_eq!(read(OwnedFd::from(socket), 8), Err(Error::Unsealed));
        // An `O_PATH` descriptor names a file and is no handle to ask.
        let path = open("/proc", OFlags::PATH, Mode::empty()).expect("opened");
        assert_eq!(read(path, 8), Err(Error::Kernel(Errno::BADF)));
        assert_eq!(
            sealed("a\0name", b"").map(drop),
            Err(Error::Kernel(Errno::INVAL))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-9. Technique: partition. Oracle: specification.
    /// A failed write or read of the file is the kernel's refusal.
    #[test]
    fn an_error_of_input_and_output_is_said_by_its_number() {
        assert_eq!(
            Error::from(std::io::Error::from_raw_os_error(
                Errno::NOSPC.raw_os_error()
            )),
            Error::Kernel(Errno::NOSPC)
        );
        assert_eq!(
            Error::from(std::io::Error::other("no number")),
            Error::Kernel(Errno::IO)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-WEBPROTOCOL-9. Technique: property. Oracle: relation.
        /// What is sealed is what is read.
        #[test]
        fn every_sealed_file_reads_back_as_it_was_written(
            bytes in proptest::collection::vec(any::<u8>(), 0..4096)
        ) {
            let file = sealed("property", &bytes).expect("sealed");
            prop_assert_eq!(read(file, bytes.len()), Ok(bytes));
        }
    }
}
