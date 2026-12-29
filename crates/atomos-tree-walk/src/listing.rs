// SPDX-License-Identifier: Apache-2.0

//! A directory's entries, read from its descriptor: their names and types
//! as getdents64(2) writes them, the type asked of the file system by
//! `fstatat(2)`, not following a link, where it writes none (`DT_UNKNOWN`).

use std::ffi::CStr;
use std::os::fd::AsFd;

use atomos_syscall::fs::{AtFlags, Dir, FileType};
use atomos_syscall::malformed::Unreadable;

/// One entry of a directory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// Its name: never `.` or `..`, never empty, no `/` and no NUL.
    pub name: Vec<u8>,
    /// Its type, as the file system wrote it or was asked; none for an
    /// entry gone before it could be asked.
    pub kind: Option<FileType>,
}

impl Entry {
    /// Whether it is a directory: a link to one is no directory.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.kind == Some(FileType::Directory)
    }
}

/// The entries of the directory `directory` is open on, in the order the
/// file system lists them, `.` and `..` left out: read through a copy of
/// the descriptor, so from its offset on, which the reading moves -- a
/// directory opened to be read is read whole, and one that may be read and
/// not searched (`r--`) too.
///
/// # Errors
///
/// What the kernel answered -- `ENOTDIR` for a file that is no directory,
/// and any failure to copy the descriptor or to read the directory to its
/// end -- or bytes it wrote that are no directory's records.
pub fn entries(directory: impl AsFd) -> Result<Vec<Entry>, Unreadable> {
    let directory = directory.as_fd();
    let mut read = Vec::new();
    for entry in Dir::from_owned(atomos_syscall::io::dup(directory)?) {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let kind = entry.file_type().or_else(|| kind_of(directory, name));
        read.push(Entry {
            name: name.to_bytes().to_vec(),
            kind,
        });
    }
    Ok(read)
}

/// The type of the entry `name` of `directory`, asked of the file system,
/// not following a link: none where it is gone, or `name` is no name.
#[must_use]
pub fn kind_of(directory: impl AsFd, name: &CStr) -> Option<FileType> {
    atomos_syscall::fs::statat(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW)
        .ok()
        .map(|status| FileType::from_raw_mode(status.st_mode))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::fd::OwnedFd;

    use atomos_syscall::fs::FileType;
    use atomos_syscall_process::Errno;

    use super::{Entry, entries, kind_of};

    /// Verifies: R18.2. Technique: partition. Oracle: observation.
    ///
    /// A directory's entries are each read once with their type, a link as a
    /// link, `.` and `..` left out. Inputs: equivalence partitioning over the
    /// kinds of entry. Judged by: getdents64(2) and lstat(2)'s types.
    #[test]
    fn a_directory_s_entries_are_read_with_their_types() {
        let tree = tempfile::tempdir().expect("a tree");
        fs::create_dir(tree.path().join("folder")).expect("a folder");
        fs::write(tree.path().join("file"), b"").expect("a file");
        std::os::unix::fs::symlink("folder", tree.path().join("link")).expect("a link");
        let opened = OwnedFd::from(fs::File::open(tree.path()).expect("opened"));
        let mut read = entries(&opened).expect("read");
        read.sort_by(|one, other| one.name.cmp(&other.name));
        assert_eq!(
            read,
            [
                Entry {
                    name: b"file".to_vec(),
                    kind: Some(FileType::RegularFile)
                },
                Entry {
                    name: b"folder".to_vec(),
                    kind: Some(FileType::Directory)
                },
                Entry {
                    name: b"link".to_vec(),
                    kind: Some(FileType::Symlink)
                },
            ]
        );
        assert_eq!(
            read.iter().filter(|entry| entry.is_directory()).count(),
            1,
            "a link to a folder is no folder"
        );
        assert_eq!(kind_of(&opened, c"link"), Some(FileType::Symlink));
        assert_eq!(kind_of(&opened, c"gone"), None);
        assert_eq!(
            entries(&opened).map(|read| read.len()),
            Ok(0),
            "the descriptor's offset is at the end"
        );
        let file = OwnedFd::from(fs::File::open(tree.path().join("file")).expect("opened"));
        assert_eq!(
            entries(&file).map(drop),
            Err(atomos_syscall::malformed::Unreadable::Kernel(Errno::NOTDIR))
        );
    }
}
