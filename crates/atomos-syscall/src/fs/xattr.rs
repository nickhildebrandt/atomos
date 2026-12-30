// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The calls follow rustix 1.1.6's `fs::xattr` by Dan Gohman and the rustix
// contributors, under the MIT licence or the Apache License 2.0 (ATTRIBUTION.md); reading an
// answer whole is atomos's own (decision 0125).

//! A file's extended attributes, xattr(7): read whole, listed by name, set
//! and removed; the `l` forms act on a symbolic link itself.
//!
//! A value and a list are read whole: the call is asked how long the
//! answer is, a buffer that long is read into, and where the answer grew in
//! between (`ERANGE`), asked again. rustix leaves that to its caller, and a
//! caller that handed it a buffer of no length -- the C library's way of
//! asking the length -- read every attribute back empty once rustix 1.1.6
//! stopped taking it as the question (atomos-engine's sandbox, 2026-12-16).
//! Here no caller sizes a buffer.

use atomos_syscall_process::Errno;

use crate::path::Argument;
use crate::raw;

/// How often an answer that keeps growing is asked again before
/// [`Errno::RANGE`] is handed on: a value grows only by another writer,
/// and one that writes faster than this reads is not waited out.
const ATTEMPTS: usize = 8;

/// An answer read whole: `read` asked into a buffer of the length `read`
/// says with no buffer, again where it grew in between.
fn whole(mut read: impl FnMut(&mut [u8]) -> Result<usize, Errno>) -> Result<Vec<u8>, Errno> {
    for _ in 0..ATTEMPTS {
        let wanted = read(&mut [])?;
        if wanted == 0 {
            return Ok(Vec::new());
        }
        let mut answer = vec![0_u8; wanted];
        match read(&mut answer) {
            Ok(length) => {
                answer.truncate(length);
                return Ok(answer);
            }
            Err(Errno::RANGE) => {}
            Err(error) => return Err(error),
        }
    }
    Err(Errno::RANGE)
}

/// The names of a list as listxattr(2) writes it: each ends with a NUL.
fn names(list: &[u8]) -> Vec<Vec<u8>> {
    list.split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

/// `getxattr(2)`: an attribute's value, read whole, a symbolic link
/// followed.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NODATA`] where the file has no such
/// attribute.
pub fn getxattr(path: impl Argument, name: impl Argument) -> Result<Vec<u8>, Errno> {
    path.with_c_str(|path| {
        name.with_c_str(|name| whole(|value| raw::fs::getxattr(path, name, value, false)))
    })
}

/// `lgetxattr(2)`: [`getxattr`] of a symbolic link itself.
///
/// # Errors
///
/// What the kernel answered.
pub fn lgetxattr(path: impl Argument, name: impl Argument) -> Result<Vec<u8>, Errno> {
    path.with_c_str(|path| {
        name.with_c_str(|name| whole(|value| raw::fs::getxattr(path, name, value, true)))
    })
}

/// `listxattr(2)`: the names of a file's attributes, a symbolic link
/// followed, in the order the file system keeps them.
///
/// # Errors
///
/// What the kernel answered.
pub fn listxattr(path: impl Argument) -> Result<Vec<Vec<u8>>, Errno> {
    path.with_c_str(|path| whole(|list| raw::fs::listxattr(path, list, false)))
        .map(|list| names(&list))
}

/// `llistxattr(2)`: [`listxattr`] of a symbolic link itself.
///
/// # Errors
///
/// What the kernel answered.
pub fn llistxattr(path: impl Argument) -> Result<Vec<Vec<u8>>, Errno> {
    path.with_c_str(|path| whole(|list| raw::fs::listxattr(path, list, true)))
        .map(|list| names(&list))
}

/// `setxattr(2)`: an attribute set, made where it is not there, a
/// symbolic link followed.
///
/// # Errors
///
/// What the kernel answered: [`Errno::OPNOTSUPP`] where the file system
/// keeps no such attributes.
pub fn setxattr(path: impl Argument, name: impl Argument, value: &[u8]) -> Result<(), Errno> {
    path.with_c_str(|path| name.with_c_str(|name| raw::fs::setxattr(path, name, value, false)))
}

/// `lsetxattr(2)`: [`setxattr`] on a symbolic link itself.
///
/// # Errors
///
/// What the kernel answered.
pub fn lsetxattr(path: impl Argument, name: impl Argument, value: &[u8]) -> Result<(), Errno> {
    path.with_c_str(|path| name.with_c_str(|name| raw::fs::setxattr(path, name, value, true)))
}

/// `removexattr(2)`: an attribute removed, a symbolic link followed.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NODATA`] where it is not there.
pub fn removexattr(path: impl Argument, name: impl Argument) -> Result<(), Errno> {
    path.with_c_str(|path| name.with_c_str(|name| raw::fs::removexattr(path, name, false)))
}

/// `lremovexattr(2)`: [`removexattr`] on a symbolic link itself.
///
/// # Errors
///
/// What the kernel answered.
pub fn lremovexattr(path: impl Argument, name: impl Argument) -> Result<(), Errno> {
    path.with_c_str(|path| name.with_c_str(|name| raw::fs::removexattr(path, name, true)))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use atomos_syscall_process::Errno;

    use super::{ATTEMPTS, names, whole};

    /// A directory whose file system keeps user attributes: the target
    /// directory's, under `CARGO_TARGET_TMPDIR`'s parent, where the
    /// crate is built -- tmpfs keeps them too since Linux 6.6.
    fn directory() -> tempfile::TempDir {
        tempfile::tempdir().expect("a directory")
    }

    #[test]
    fn an_attribute_is_set_read_whole_listed_and_removed() {
        let directory = directory();
        let path = directory.path().join("file");
        std::fs::write(&path, b"x").expect("written");
        let long = vec![7_u8; 3000];
        super::setxattr(&path, "user.atomos", &[1, 2, 3]).expect("set");
        super::setxattr(&path, "user.long", &long).expect("set");
        super::setxattr(&path, "user.empty", &[]).expect("set");
        assert_eq!(super::getxattr(&path, "user.atomos"), Ok(vec![1, 2, 3]));
        assert_eq!(super::getxattr(&path, "user.long"), Ok(long));
        assert_eq!(super::getxattr(&path, "user.empty"), Ok(Vec::new()));
        let mut listed = super::listxattr(&path).expect("listed");
        listed.sort();
        assert_eq!(
            listed,
            [
                b"user.atomos".to_vec(),
                b"user.empty".to_vec(),
                b"user.long".to_vec()
            ]
        );
        super::removexattr(&path, "user.atomos").expect("removed");
        assert_eq!(super::getxattr(&path, "user.atomos"), Err(Errno::NODATA));
        assert_eq!(super::removexattr(&path, "user.atomos"), Err(Errno::NODATA));
        assert_eq!(
            super::getxattr(directory.path().join("nothing"), "user.x"),
            Err(Errno::NOENT)
        );
        assert_eq!(
            super::listxattr(directory.path().join("nothing")),
            Err(Errno::NOENT)
        );
    }

    #[test]
    fn a_link_s_own_attributes_are_its_and_not_its_target_s() {
        // A symbolic link takes no user attributes (xattr(7)), so the `l`
        // forms are held to a trusted one's refusal and to the target's
        // list, which a link has none of.
        let directory = directory();
        let path = directory.path().join("file");
        std::fs::write(&path, b"x").expect("written");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("linked");
        super::setxattr(&link, "user.through", b"y").expect("set through the link");
        assert_eq!(super::getxattr(&path, "user.through"), Ok(b"y".to_vec()));
        assert_eq!(super::lgetxattr(&link, "user.through"), Err(Errno::NODATA));
        assert_eq!(super::llistxattr(&link), Ok(Vec::new()));
        assert_eq!(super::lsetxattr(&link, "user.own", b"z"), Err(Errno::PERM));
        assert_eq!(super::lremovexattr(&link, "user.through"), Err(Errno::PERM));
        // On a file, the `l` forms are the plain ones.
        super::lsetxattr(&path, "user.plain", b"p").expect("set");
        assert_eq!(super::lgetxattr(&path, "user.plain"), Ok(b"p".to_vec()));
        assert_eq!(super::llistxattr(&path).expect("listed").len(), 2);
        super::lremovexattr(&path, "user.plain").expect("removed");
    }

    #[test]
    fn an_answer_that_grew_between_the_question_and_the_read_is_asked_again() {
        // The first length is one short; the second read finds it fits.
        let asked = Cell::new(0);
        let read = whole(|buffer| {
            asked.set(asked.get() + 1);
            match (asked.get(), buffer.len()) {
                (1, 0) => Ok(2),
                (2, 2) => Err(Errno::RANGE),
                (3, 0) => Ok(3),
                (4, 3) => {
                    buffer.copy_from_slice(b"abc");
                    Ok(3)
                }
                other => panic!("asked {other:?}"),
            }
        });
        assert_eq!(read, Ok(b"abc".to_vec()));
        // One that never stops growing is given up on, said as the kernel
        // said it.
        let given_up = whole(|buffer| {
            if buffer.is_empty() {
                Ok(1)
            } else {
                Err(Errno::RANGE)
            }
        });
        assert_eq!(given_up, Err(Errno::RANGE));
        let counted = Cell::new(0);
        let _ = whole(|buffer| {
            counted.set(counted.get() + usize::from(buffer.is_empty()));
            if buffer.is_empty() {
                Ok(1)
            } else {
                Err(Errno::RANGE)
            }
        });
        assert_eq!(counted.get(), ATTEMPTS);
        // Any other refusal of the read is handed on at once.
        assert_eq!(
            whole(|buffer| if buffer.is_empty() {
                Ok(1)
            } else {
                Err(Errno::NODATA)
            }),
            Err(Errno::NODATA)
        );
    }

    #[test]
    fn a_list_is_split_at_its_nuls() {
        assert_eq!(
            names(b"user.a\0trusted.b\0"),
            [b"user.a".to_vec(), b"trusted.b".to_vec()]
        );
        assert_eq!(names(b""), Vec::<Vec<u8>>::new());
        assert_eq!(names(b"\0\0x"), [b"x".to_vec()]);
    }
}
