// SPDX-License-Identifier: Apache-2.0

//! The kernel's efivarfs, one call each: a variable's file made or opened
//! to be written -- never truncated, which efivarfs does not do: each
//! write replaces the variable whole --, removed, and its inode's flags
//! read and set through a descriptor open for reading, which an immutable
//! file still gives.

use std::path::Path;

use atomos_syscall::fs::{InodeFlags, Mode, OFlags};
use atomos_syscall_process::Errno;

use crate::variables::{Flagged, Opened, Store};

/// The permissions a variable's file is made with, as systemd makes them:
/// root writes it, and everybody reads it, as efivarfs lets every process
/// read slowly.
const MODE: u32 = 0o644;

/// The kernel's efivarfs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Efivarfs;

impl Store for Efivarfs {
    fn made(&self, file: &Path) -> Result<Option<Box<dyn Opened>>, std::io::Error> {
        match atomos_syscall::fs::open(
            file,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(MODE),
        ) {
            Ok(made) => Ok(Some(Box::new(std::fs::File::from(made)))),
            Err(Errno::EXIST) => Ok(None),
            Err(errno) => Err(errno.into()),
        }
    }

    fn opened(&self, file: &Path) -> Result<Box<dyn Opened>, std::io::Error> {
        let opened = atomos_syscall::fs::open(
            file,
            OFlags::WRONLY | OFlags::CREATE,
            Mode::from_raw_mode(MODE),
        )?;
        Ok(Box::new(std::fs::File::from(opened)))
    }

    fn unlinked(&self, file: &Path) -> Result<bool, std::io::Error> {
        match std::fs::remove_file(file) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "an inode's flags -- the immutable flag efivarfs lays on a variable -- are read and set by the firmware's variables' one place alone (roadmap M8.67)"
    )]
    fn flags(&self, file: &Path) -> Result<Option<Flagged>, std::io::Error> {
        let opened = match std::fs::File::open(file) {
            Ok(opened) => opened,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let flags = atomos_syscall::fs::ioctl_getflags(&opened)?;
        Ok(Some((Box::new(opened), flags)))
    }
}

impl Opened for std::fs::File {
    fn wrote(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        std::io::Write::write_all(self, bytes)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "an inode's flags -- the immutable flag efivarfs lays on a variable -- are read and set by the firmware's variables' one place alone (roadmap M8.67)"
    )]
    fn flagged(&self, flags: InodeFlags) -> Result<(), std::io::Error> {
        atomos_syscall::fs::ioctl_setflags(self, flags).map_err(std::io::Error::from)
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::fs::InodeFlags;

    use super::Efivarfs;
    use crate::variables::{Opened as _, Store as _};

    #[test]
    fn a_file_is_made_once_opened_written_flagged_and_removed() {
        // Requirement: each of efivarfs's calls is one call of the kernel's,
        // whatever the file system. Technique: example on the test's own
        // file system, which takes the same calls -- every outcome but the
        // kernel's own rules of efivarfs, which the stand-in holds.
        // Oracle: open(2) with O_EXCL, unlink(2), ioctl_iflags(2).
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory
            .path()
            .join("AtomosTest-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        assert!(Efivarfs.flags(&file).expect("asked").is_none(), "no file");
        let mut made = Efivarfs.made(&file).expect("made").expect("new");
        made.wrote(&[7, 0, 0, 0, 1]).expect("written");
        assert!(
            Efivarfs.made(&file).expect("asked").is_none(),
            "there already"
        );
        Efivarfs
            .opened(&file)
            .expect("opened")
            .wrote(&[7, 0, 0, 0, 2])
            .expect("written");
        assert_eq!(std::fs::read(&file).expect("read"), [7, 0, 0, 0, 2]);
        let permissions = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&file).expect("there").permissions(),
        );
        assert_eq!(permissions & 0o7777 & !0o022, 0o644 & !0o022);
        let (through, flags) = Efivarfs.flags(&file).expect("read").expect("there");
        assert!(!flags.contains(InodeFlags::IMMUTABLE));
        through.flagged(flags).expect("taken back unchanged");
        assert!(Efivarfs.unlinked(&file).expect("removed"));
        assert!(!Efivarfs.unlinked(&file).expect("asked"));
        // Where the directory is not there, or is a file, each is said.
        let nowhere = directory.path().join("nowhere").join("x");
        assert!(Efivarfs.made(&nowhere).is_err());
        assert!(Efivarfs.opened(&nowhere).is_err());
        std::fs::write(file.with_extension("plain"), b"x").expect("written");
        let beneath = file.with_extension("plain").join("x");
        assert!(Efivarfs.flags(&beneath).is_err());
        assert!(Efivarfs.unlinked(&beneath).is_err());
        // A file whose file system keeps no flags: a pipe.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let pipe = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        assert!(pipe.flagged(InodeFlags::empty()).is_err());
        // A variable not there has no flags to ask.
        let absent = directory.path().join("absent");
        assert!(Efivarfs.flags(&absent).expect("asked").is_none());
    }
}
