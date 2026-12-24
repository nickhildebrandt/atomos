// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `fs::openat2` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A file opened beneath a directory: `openat2(2)`, the one call of it,
//! which atomos-syscall's `fs::openat2` makes with its typed flag sets, and
//! which the CI's driver makes to read and write each file it mends beneath
//! the repository's root through no symbolic link ([`OpenHow::READ_BENEATH`],
//! [`OpenHow::WRITE_BENEATH`], decision 0200).

use std::ffi::CStr;
use std::os::fd::{BorrowedFd, OwnedFd};

use crate::{Errno, raw};

/// How [`openat2`] opens, the kernel's `struct open_how`: its `O_*` flags,
/// the mode a file it makes is given, and its `RESOLVE_*` flags, each as
/// the C library's bits, in the widths the C library gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenHow {
    /// `O_*`: how the file is opened.
    pub flags: u32,
    /// The permission bits of a file `O_CREAT` makes.
    pub mode: u32,
    /// `RESOLVE_*`: how the path is walked.
    pub resolve: u64,
}

/// How a path is walked beneath a directory alone and through no symbolic
/// link: no name of the path, the file's own included, may be a link or a
/// link of `/proc`, and none may lead above the directory.
const BENEATH: u64 =
    libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;

impl OpenHow {
    /// A file there already, for reading, reached beneath the directory
    /// alone and through no symbolic link (`RESOLVE_BENEATH`,
    /// `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`); never a controlling
    /// terminal, and closed when the process executes a program, as every
    /// file [`openat2`] opens.
    pub const READ_BENEATH: Self = Self {
        flags: (libc::O_RDONLY | libc::O_NOCTTY).cast_unsigned(),
        mode: 0,
        resolve: BENEATH,
    };

    /// A file there already, cut to nothing for writing, reached as
    /// [`OpenHow::READ_BENEATH`] reaches it.
    pub const WRITE_BENEATH: Self = Self {
        flags: (libc::O_WRONLY | libc::O_TRUNC | libc::O_NOCTTY).cast_unsigned(),
        mode: 0,
        resolve: BENEATH,
    };
}

/// `openat2(2)`: `path` opened in `directory` -- the working directory
/// where it is none -- as `how` says, and closed when the process executes
/// a program (`O_CLOEXEC`), whatever `how` says: no caller can ask for a
/// descriptor a program the process starts inherits.
///
/// # Errors
///
/// What the kernel answered: `ELOOP` for a symbolic link on a path walked
/// with `RESOLVE_NO_SYMLINKS`, `EXDEV` for one that leads above the
/// directory with `RESOLVE_BENEATH`.
pub fn openat2(
    directory: Option<BorrowedFd<'_>>,
    path: &CStr,
    how: OpenHow,
) -> Result<OwnedFd, Errno> {
    raw::fs::openat2(
        directory,
        path,
        &[
            u64::from(how.flags | libc::O_CLOEXEC.cast_unsigned()),
            u64::from(how.mode),
            how.resolve,
        ],
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsFd as _;

    use super::{OpenHow, openat2};
    use crate::Errno;

    #[test]
    fn openat2_s_how_is_the_kernel_s_open_how() {
        use std::mem::{offset_of, size_of};

        use linux_raw_sys::general::open_how;
        assert_eq!(size_of::<open_how>(), size_of::<[u64; 3]>());
        assert_eq!(
            [
                offset_of!(open_how, flags),
                offset_of!(open_how, mode),
                offset_of!(open_how, resolve)
            ],
            [0, 8, 16]
        );
    }

    /// The flags [`OpenHow::READ_BENEATH`] and [`OpenHow::WRITE_BENEATH`]
    /// name, as the kernel's headers define them.
    #[test]
    fn reading_and_writing_beneath_is_the_kernel_s_flags_by_name() {
        use linux_raw_sys::general as kernel;
        let beneath = u64::from(
            kernel::RESOLVE_BENEATH | kernel::RESOLVE_NO_SYMLINKS | kernel::RESOLVE_NO_MAGICLINKS,
        );
        assert_eq!(
            OpenHow::READ_BENEATH,
            OpenHow {
                flags: kernel::O_RDONLY | kernel::O_NOCTTY,
                mode: 0,
                resolve: beneath,
            }
        );
        assert_eq!(
            OpenHow::WRITE_BENEATH,
            OpenHow {
                flags: kernel::O_WRONLY | kernel::O_TRUNC | kernel::O_NOCTTY,
                mode: 0,
                resolve: beneath,
            }
        );
    }

    /// Technique: equivalence partitioning over where the file stands to
    /// the directory: beneath it, at a path through a linked directory,
    /// itself a link, above it, not there; and the working directory.
    /// Oracle: openat2(2) -- the file opened for reading and writing, and
    /// every other one refused as the kernel refuses it, nothing written:
    /// a path the kernel read otherwise than written, its NUL missing or
    /// another before it, would open another file or none.
    ///
    /// Verifies: SC-1
    #[test]
    fn a_file_is_opened_beneath_the_directory_through_no_link() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("root");
        std::fs::create_dir_all(root.join("inner")).expect("made");
        std::fs::write(root.join("inner/file"), "read").expect("written");
        std::fs::write(directory.path().join("outside"), "kept").expect("written");
        std::os::unix::fs::symlink(directory.path(), root.join("linked")).expect("linked");
        std::os::unix::fs::symlink("../outside", root.join("file-link")).expect("linked");
        let opened = std::fs::File::open(&root).expect("the root");
        let open = |path: &str, how: OpenHow| {
            openat2(
                Some(opened.as_fd()),
                &CString::new(path).expect("no NUL"),
                how,
            )
        };
        let mut file =
            std::fs::File::from(open("inner/file", OpenHow::READ_BENEATH).expect("beneath"));
        let mut read = String::new();
        file.read_to_string(&mut read).expect("read");
        assert_eq!(read, "read");
        let mut file =
            std::fs::File::from(open("inner/file", OpenHow::WRITE_BENEATH).expect("beneath"));
        file.write_all(b"written").expect("written");
        assert_eq!(
            std::fs::read_to_string(root.join("inner/file")).expect("read"),
            "written"
        );
        for how in [OpenHow::READ_BENEATH, OpenHow::WRITE_BENEATH] {
            for (path, refused) in [
                ("linked/outside", Errno::LOOP),
                ("file-link", Errno::LOOP),
                ("../outside", Errno::XDEV),
                ("inner/none", Errno::NOENT),
            ] {
                assert_eq!(open(path, how).map(drop), Err(refused), "{path}");
            }
        }
        assert_eq!(
            std::fs::read_to_string(directory.path().join("outside")).expect("read"),
            "kept"
        );
        // The working directory where none is named: a path from it.
        let absolute = CString::new(root.join("inner/file").display().to_string()).expect("no NUL");
        let how = OpenHow {
            resolve: 0,
            ..OpenHow::READ_BENEATH
        };
        assert!(openat2(None, &absolute, how).is_ok());
    }

    /// Technique: partition (flags that ask nothing of `O_CLOEXEC`); oracle:
    /// proc(5)'s `fdinfo` -- the open file's flags, `O_CLOEXEC` among them
    /// -- and the function's contract that every file it opens is closed when
    /// the process executes a program.
    #[test]
    fn a_file_opened_is_closed_on_exec_whatever_it_was_asked() {
        let how = OpenHow {
            flags: libc::O_RDONLY.cast_unsigned(),
            mode: 0,
            resolve: 0,
        };
        let file = openat2(None, c"/dev/null", how).expect("opened");
        let information = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(&file)
        ))
        .expect("its information");
        let flags = information
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok())
            .expect("its flags");
        assert_ne!(flags & libc::O_CLOEXEC.cast_unsigned(), 0, "{flags:o}");
    }
}
