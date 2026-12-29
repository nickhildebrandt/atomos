// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A file's handle, `name_to_handle_at(2)`: the file system's own lasting
//! name for a file, the same however it is reached and whatever it is
//! renamed to, which fanotify(7) names a directory by.
//!
//! Asking for a handle needs no privilege; opening a file by one
//! (`open_by_handle_at(2)`) needs `CAP_DAC_READ_SEARCH`, and atomos makes
//! no such call: a handle is compared, never opened. So it is asked for
//! as a file's identifier (`AT_HANDLE_FID`), the very bytes fanotify(7)
//! reports, which every file system that reports to fanotify gives --
//! overlayfs among them, which opens nothing by a handle.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;

/// A file's handle: the file system's type of handle and its bytes, at
/// most [`FileHandle::LONGEST`] of them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileHandle {
    kind: i32,
    bytes: Vec<u8>,
}

impl FileHandle {
    /// The most bytes a handle has (`MAX_HANDLE_SZ`).
    pub const LONGEST: usize = raw::fs::HANDLE_BYTES;

    /// A handle of its type and bytes, as an event of fanotify(7) carries
    /// one; none where the bytes are longer than any handle is.
    #[must_use]
    pub fn new(kind: i32, bytes: &[u8]) -> Option<Self> {
        (bytes.len() <= Self::LONGEST).then(|| Self {
            kind,
            bytes: bytes.to_vec(),
        })
    }

    /// The handle of the file `file` is open on, and the identifier of the
    /// mount it was reached through.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::OPNOTSUPP`] where the file
    /// system has no handles.
    pub fn of(file: impl AsFd) -> Result<(Self, i32), Errno> {
        // `AT_HANDLE_FID` (Linux 6.5): the handle that names the file, as
        // fanotify(7) reports it, which a file system that cannot open a
        // file by its handle -- overlayfs, as a rule -- gives too.
        let (handle, mount) =
            raw::fs::name_to_handle_at(file.as_fd(), libc::AT_HANDLE_FID.cast_unsigned())?;
        let length = usize::try_from(handle.length)
            .unwrap_or(usize::MAX)
            .min(Self::LONGEST);
        Ok((
            Self {
                kind: handle.kind,
                bytes: handle.bytes[..length].to_vec(),
            },
            mount,
        ))
    }

    /// The file system's type of handle (`handle_type`).
    #[must_use]
    pub const fn kind(&self) -> i32 {
        self.kind
    }

    /// The handle's bytes (`f_handle`).
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use std::mem::offset_of;
    use std::os::fd::AsFd;

    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::FileHandle;
    use crate::fs::{Mode, OFlags};
    use crate::raw::fs::{HANDLE_BYTES, Handle};

    /// The directory at `path`, opened for a handle.
    fn opened(path: &std::path::Path) -> std::os::fd::OwnedFd {
        crate::fs::open(path, OFlags::PATH, Mode::empty()).expect("opened")
    }

    #[test]
    fn the_room_for_a_handle_is_the_c_library_s_header_and_the_longest_handle() {
        assert_eq!(
            offset_of!(Handle, length),
            offset_of!(libc::file_handle, handle_bytes)
        );
        assert_eq!(
            offset_of!(Handle, kind),
            offset_of!(libc::file_handle, handle_type)
        );
        assert_eq!(
            offset_of!(Handle, bytes),
            std::mem::size_of::<libc::file_handle>()
        );
        assert_eq!(
            HANDLE_BYTES,
            usize::try_from(libc::MAX_HANDLE_SZ).expect("positive")
        );
    }

    #[test]
    fn a_file_keeps_its_handle_when_it_is_renamed_and_another_has_its_own() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let first = directory.path().join("first");
        let second = directory.path().join("second");
        std::fs::create_dir(&first).expect("made");
        std::fs::create_dir(&second).expect("made");
        let (handle, mount) = FileHandle::of(opened(&first)).expect("a handle");
        assert_ne!(handle.bytes(), &[] as &[u8]);
        assert!(handle.bytes().len() <= FileHandle::LONGEST);
        let renamed = directory.path().join("renamed");
        moved(Name::path(&first), Name::path(&renamed), Existing::Refused).expect("renamed");
        let (again, mount_again) = FileHandle::of(opened(&renamed)).expect("a handle");
        assert_eq!(again, handle);
        assert_eq!(mount_again, mount);
        let (other, _) = FileHandle::of(opened(&second)).expect("a handle");
        assert_ne!(other, handle);
        assert_eq!(
            FileHandle::new(handle.kind(), handle.bytes()),
            Some(handle.clone())
        );
    }

    #[test]
    fn a_handle_longer_than_any_is_none_and_a_pipe_has_an_identifier_of_its_own() {
        assert_eq!(FileHandle::new(1, &[0; FileHandle::LONGEST + 1]), None);
        assert!(FileHandle::new(1, &[0; FileHandle::LONGEST]).is_some());
        // A pipe opens by no handle, and is named by an identifier all the
        // same (`AT_HANDLE_FID`): the same for both its ends, another for
        // another pipe.
        let (reading, writing) = std::io::pipe().expect("a pipe");
        let (other, _) = std::io::pipe().expect("a pipe");
        let named = |file: &dyn AsFd| FileHandle::of(file.as_fd()).map(|(handle, _)| handle);
        let one = named(&reading).expect("an identifier");
        assert_eq!(named(&writing), Ok(one.clone()));
        assert_ne!(named(&other), Ok(one));
    }
}
