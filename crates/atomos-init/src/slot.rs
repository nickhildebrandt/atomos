// SPDX-License-Identifier: Apache-2.0

//! What PID 1 writes of the verified layer for the programs that map a
//! file of the image: the record [`atomos_boot_disk::slot::layer`] makes of
//! the witness, written once into the new root's `/run`. Kept to PID 1:
//! no other program writes the record, and no other crate may call this.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_boot_disk::slot::{Error, LAYER_WITNESS, layer};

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
pub(crate) fn told_of_the_layer(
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
fn recorded(path: &Path, record: &str) -> Result<(), Error> {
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

    use atomos_boot_disk::slot::{Error, LAYER_WITNESS};

    use super::{recorded, told_of_the_layer};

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
