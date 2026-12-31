// SPDX-License-Identifier: Apache-2.0

//! What PID 1 writes of the slot it booted from (decision 0061, amended
//! 2026-12-27): the record of the verified layer's device, and why the
//! running machine could not be told of its slot. What the machine is
//! told beside it, and the one reading of an `os-release`, are the boot
//! disk's (`atomos_boot_disk::slot`).
//!
//! - **The verified layer's device** ([`layer`]): through the overlay, a
//!   file of the image says an anonymous device overlayfs makes for its
//!   lower layer -- and so does a file copied up out of it, with its inode,
//!   once copied up (measured 2026-12-27; how such a file is told
//!   from the image's is open, to the coordinator). PID 1 reads it of a
//!   file of the image while the writable layer is empty and records it
//!   for a program that maps a file of the image only where it is the
//!   verified layer's (decision 0061, amended 2026-12-27; SC-20).

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// Why the running machine could not be told of its slot: never a reason to
/// stop the boot, and said as a warning.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the kernel's or of the image's that could not be read.
    #[error("{path} could not be read: {why}")]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
    /// A file or a link in the new root that could not be made.
    #[error("{path} could not be written: {why}")]
    Unwritten {
        /// The file or the link.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
    /// A file of the image's that is no regular file where one was to be.
    #[error("{path} is no regular file")]
    Irregular {
        /// The file.
        path: PathBuf,
    },
    /// Numbers of a device that are none.
    #[error("the kernel gives the partition's numbers as {numbers:?}")]
    Unnumbered {
        /// What it gives.
        numbers: String,
    },
    /// `/run` in the new root, not mounted.
    #[error("/run could not be mounted in the new root: {why}")]
    Unmounted {
        /// What the kernel said.
        why: std::io::Error,
    },
}

/// The file of the image by which the verified layer's device is read
/// through the overlay `/` -- before anything is written into the writable
/// layer, so that it is surely the image's: a regular file every image
/// carries, which PID 1 never writes (decision 0061, amended 2026-12-27).
pub const LAYER_WITNESS: &str = "usr/lib/os-release";

/// What a program that maps a file of the image is told of the verified
/// layer (`atomos_syscall_process::mapping::VERIFIED_LAYER`): the device `witness`, the
/// metadata of [`LAYER_WITNESS`] as the overlay says it while its writable
/// layer is empty, is said by -- which every file of that layer says, and
/// a file copied up out of it too (measured 2026-12-27; open, to the
/// coordinator). Nothing where the witness is no
/// regular file: a directory says the overlay's own device, which every
/// file of the root would match.
#[must_use]
pub fn layer(witness: &std::fs::Metadata) -> Option<String> {
    witness
        .is_file()
        .then(|| atomos_syscall_process::mapping::layer_record(witness.dev()))
}

/// The record PID 1 writes for a program that maps a file of the image
/// ([`layer`]): that of `witness`, the metadata of [`LAYER_WITNESS`] read
/// through the overlay before anything was written into it, written to
/// `path` ([`recorded`]) -- the record's place in the new root's `/run`.
/// Never a reason to stop the boot: without the record, every file of the
/// image is read rather than mapped.
///
/// # Errors
///
/// [`Error::Unread`] where the witness could not be read,
/// [`Error::Irregular`] where it is no regular file, and
/// [`Error::Unwritten`] where the record was not written.
pub fn told_of_the_layer(
    witness: Result<std::fs::Metadata, std::io::Error>,
    path: &Path,
) -> Result<String, Error> {
    let witness = witness.map_err(|why| Error::Unread {
        path: PathBuf::from(LAYER_WITNESS),
        why,
    })?;
    let record = layer(&witness).ok_or_else(|| Error::Irregular {
        path: PathBuf::from(LAYER_WITNESS),
    })?;
    recorded(path, &record)?;
    Ok(record)
}

/// `record` written to `path`, new -- a record is written once, never
/// over another -- as a file of root's that every process reads and none
/// other writes, in a directory of the same, whatever the process's mask.
///
/// # Errors
///
/// [`Error::Unwritten`] for the directory not made or not moded, or the
/// file already there or not made, moded or written.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the record, new, and its directory, given the modes every process reads \
              them with whatever the process's mask"
)]
pub fn recorded(path: &Path, record: &str) -> Result<(), Error> {
    let unwritten = |at: &Path| {
        let at = at.to_owned();
        move |why| Error::Unwritten { path: at, why }
    };
    // A path with no directory names none to make: the empty path, which
    // can be neither moded nor written.
    let directory = path.parent().unwrap_or_else(|| Path::new(""));
    std::fs::create_dir_all(directory)
        .and_then(|()| std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)))
        .map_err(unwritten(directory))?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .and_then(|mut file| {
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            file.write_all(record.as_bytes())
        })
        .map_err(unwritten(path))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};

    use super::{Error, LAYER_WITNESS, layer, recorded, told_of_the_layer};

    /// Verifies: SC-20. Technique: partition. Oracle: specification
    /// (decision 0061, amended 2026-12-27).
    ///
    /// A regular file is recorded by the device it says, as the kernel
    /// shows a device's numbers and `atomos_syscall_process::mapping` reads them back; a
    /// directory, which the overlay says by its own device, is no witness,
    /// and nothing is recorded. The witness is the image's own `os-release`.
    #[test]
    fn the_verified_layer_is_recorded_by_a_regular_file_s_device_alone() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let file = directory.path().join("os-release");
        std::fs::write(&file, b"ID=debian\n").expect("a file");
        let witness = std::fs::metadata(&file).expect("its metadata");
        assert_eq!(
            layer(&witness),
            Some(format!(
                "{}:{}\n",
                atomos_syscall::fs::major(witness.dev()),
                atomos_syscall::fs::minor(witness.dev())
            ))
        );
        assert_eq!(
            layer(&std::fs::metadata(directory.path()).expect("its metadata")),
            None
        );
        assert_eq!(LAYER_WITNESS, "usr/lib/os-release");
    }

    /// Verifies: SC-20. Technique: decision-table. Oracle: specification
    /// (decision 0061, amended 2026-12-27).
    ///
    /// The record is written once, as a file of its writer's every process
    /// reads and none other writes, in a directory of the same, whatever
    /// the mask; a witness unread or no regular file, or a record already
    /// there or with no directory to be made, leave none written, and say
    /// which file and why.
    #[test]
    fn the_verified_layer_s_record_is_written_once_for_every_reader_and_said() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let witness = directory.path().join("os-release");
        std::fs::write(&witness, b"ID=debian\n").expect("a file");
        let status = std::fs::metadata(&witness);
        let device = status.as_ref().expect("its metadata").dev();
        let path = directory.path().join("run/atomos/verified-layer");
        let numbers = format!(
            "{}:{}",
            atomos_syscall::fs::major(device),
            atomos_syscall::fs::minor(device)
        );
        assert_eq!(
            told_of_the_layer(status, &path).expect("told"),
            format!("{numbers}\n")
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("the record"),
            format!("{numbers}\n")
        );
        let mode = |path: &Path| std::fs::metadata(path).expect("its metadata").mode() & 0o7777;
        assert_eq!(mode(&path), 0o644);
        assert_eq!(mode(path.parent().expect("its directory")), 0o755);
        assert!(matches!(
            told_of_the_layer(std::fs::metadata(&witness), &path),
            Err(Error::Unwritten { path: failed, why })
                if failed == path && why.kind() == std::io::ErrorKind::AlreadyExists
        ));
        assert!(matches!(
            told_of_the_layer(std::fs::metadata(directory.path().join("missing")), &path),
            Err(Error::Unread { path: failed, .. }) if failed == Path::new(LAYER_WITNESS)
        ));
        assert!(matches!(
            told_of_the_layer(std::fs::metadata(directory.path()), &path),
            Err(Error::Irregular { path: failed }) if failed == Path::new(LAYER_WITNESS)
        ));
        assert_eq!(
            atomos_error::said(&Error::Irregular {
                path: PathBuf::from(LAYER_WITNESS)
            }),
            "usr/lib/os-release is no regular file"
        );
        let under_a_file = witness.join("atomos/verified-layer");
        assert!(matches!(
            recorded(&under_a_file, "0:27\n"),
            Err(Error::Unwritten { path: failed, .. }) if failed == witness.join("atomos")
        ));
        assert!(!under_a_file.exists());
        assert!(matches!(
            recorded(Path::new("/"), "0:27\n"),
            Err(Error::Unwritten { path: failed, .. }) if failed == Path::new("")
        ));
    }
}
