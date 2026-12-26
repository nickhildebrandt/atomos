// SPDX-License-Identifier: Apache-2.0

//! A directory of the home walked into the names index: listed by several
//! threads at once, every directory opened beneath the home and on the
//! file system of the home or of a dataset beneath it, and its identity
//! learnt on the way.
//!
//! Each directory is opened by its path from the home by [`Home`] --
//! beneath it, following no symbolic link, and kept only on the home's own
//! mount or a granted dataset's -- so that a directory renamed or swapped
//! for a link while it is walked is never left by: such a path fails, and
//! the change that made it is told by the feed. A dataset is walked into;
//! a directory where any other file system is mounted is held closed: its
//! changes are no change of a file system the feed is told of. Its entries
//! are read with getdents64(2), their types as the file system writes them
//! beside the names (statx(2) asked where it writes none), and its identity
//! with `fstatfs(2)` and `name_to_handle_at(2)`: a handle names a
//! directory on its own file system alone.
//!
//! The threads list; the caller's thread alone changes the index, in the
//! order the listings arrive, each listing's names in their own order, so
//! the index a walk makes is the same whatever order the directories are
//! listed in and whatever order a directory lists its names in.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use atomos_syscall::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use atomos_syscall::malformed::Unreadable;
use atomos_syscall_process::Errno;

use crate::changes::Present;
use crate::exclusion::{CACHE_TAG, excluded, is_cache_tag};
use crate::home::{Home, identity};
use crate::names::{Identity, Kind, Names, Node, ROOT};

/// What a walk met.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Walked {
    /// The directories listed.
    pub listed: usize,
    /// The directories held closed: tagged as caches, or other file
    /// systems' mount points.
    pub closed: usize,
    /// The directories that could not be listed: not readable, gone while
    /// the walk went on, or another directory than the one expected.
    pub unlisted: usize,
    /// The first directory that could not be opened or read -- its path
    /// beneath the home, empty for the home itself -- and what the kernel
    /// answered: said, so that a walk that lists nothing says why.
    pub first_unlisted: Option<(Vec<u8>, Errno)>,
    /// The directories listed that hold a file [`CACHE_TAG`] without the
    /// signature -- not yet written, as a rule: to be asked again.
    pub unsigned: Vec<Node>,
}

/// One directory to list: its node, its path beneath the home, and the
/// identity of the directory it is to be, where that is known.
#[derive(Debug)]
struct Task {
    node: Node,
    path: Vec<u8>,
    expected: Option<Identity>,
}

/// Whether a directory is tagged as a cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    /// It holds no regular file [`CACHE_TAG`].
    None,
    /// It holds one that starts with the signature.
    Signed,
    /// It holds one that does not.
    Unsigned,
}

/// What a directory's reading gave: its names, its identity, its tag.
#[derive(Debug)]
struct Reading {
    names: Listing,
    handle: Identity,
    tag: Tag,
}

/// A directory's names, each with whether it is a directory.
type Listing = Vec<(Vec<u8>, bool)>;

/// What listing a directory found.
#[derive(Debug)]
enum Found {
    /// Its names, each with whether it is a directory, its identity, and
    /// whether it holds a tag without the signature.
    Listed {
        names: Listing,
        handle: Identity,
        unsigned: bool,
    },
    /// It is tagged as a cache, or another file system is mounted on it.
    Closed { handle: Option<Identity> },
    /// It could not be opened or read, and what the kernel answered; or
    /// it was another directory than the one expected, or what the kernel
    /// wrote of it no records as it writes them, and none.
    Unlisted(Option<Errno>),
}

/// The work the threads share: the directories waiting, and whether the
/// walk is over.
#[derive(Debug, Default)]
struct Queue {
    waiting: VecDeque<Task>,
    over: bool,
}

/// The directory `from` of `names` walked: its contents listed anew from
/// `home`, every directory beneath it too, by `threads` threads at once
/// (one at least). Where `expected` says the identity of the directory
/// `from` is to be, one of another identity at its path is not listed: the
/// directory moved, and its change says where.
pub fn walk(
    home: &Home,
    names: &mut Names,
    from: Node,
    expected: Option<&Identity>,
    threads: usize,
) -> Walked {
    let mut walked = Walked::default();
    if names.kind(from) != Some(Kind::Directory) {
        return walked;
    }
    let queue = Mutex::new(Queue::default());
    let ready = Condvar::new();
    let (sender, receiver) = mpsc::channel::<(Node, Found)>();
    lock(&queue).waiting.push_back(Task {
        node: from,
        path: names.path(from),
        expected: expected.cloned(),
    });
    std::thread::scope(|scope| {
        for _ in 0..threads.max(1) {
            let sender = sender.clone();
            let (queue, ready) = (&queue, &ready);
            scope.spawn(move || {
                loop {
                    let task = {
                        let mut shared = lock(queue);
                        loop {
                            if let Some(task) = shared.waiting.pop_front() {
                                break Some(task);
                            }
                            if shared.over {
                                break None;
                            }
                            shared = ready.wait(shared).unwrap_or_else(PoisonError::into_inner);
                        }
                    };
                    let Some(task) = task else { return };
                    // The receiver outlives every task: it waits for each.
                    let _ = sender.send((task.node, listed(home, &task)));
                }
            });
        }
        drop(sender);
        let mut outstanding = 1_usize;
        while outstanding > 0
            && let Ok((node, found)) = receiver.recv()
        {
            outstanding -= 1;
            // What `from` held is taken away once it is listed anew; one
            // not listed keeps it, for its changes to say what became of
            // it.
            if node == from && !matches!(found, Found::Unlisted(_)) {
                names.clear(from);
            }
            let tasks = taken_in(names, node, found, &mut walked);
            outstanding += tasks.len();
            let mut shared = lock(&queue);
            shared.waiting.extend(tasks);
            drop(shared);
            ready.notify_all();
        }
        lock(&queue).over = true;
        ready.notify_all();
    });
    walked
}

/// The queue held, whatever a thread that panicked left it as: a listing
/// does nothing a panic could leave half done.
fn lock(queue: &Mutex<Queue>) -> MutexGuard<'_, Queue> {
    queue.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a directory's listing does to the index: its names held, its
/// handle known; the directories among them, to be listed next.
fn taken_in(names: &mut Names, node: Node, found: Found, walked: &mut Walked) -> Vec<Task> {
    match found {
        Found::Listed {
            names: mut listed,
            handle,
            unsigned,
        } => {
            walked.listed += 1;
            if unsigned {
                walked.unsigned.push(node);
            }
            names.set_handle(node, handle);
            listed.sort();
            let path = names.path(node);
            let mut tasks = Vec::new();
            for (name, directory) in listed {
                if excluded(names, node, &name) {
                    continue;
                }
                let kind = if directory {
                    Kind::Directory
                } else {
                    Kind::File
                };
                let Some(child) = names.insert(node, &name, kind) else {
                    continue;
                };
                if directory {
                    let mut child_path = path.clone();
                    if !child_path.is_empty() {
                        child_path.push(b'/');
                    }
                    child_path.extend_from_slice(&name);
                    tasks.push(Task {
                        node: child,
                        path: child_path,
                        expected: None,
                    });
                }
            }
            tasks
        }
        Found::Closed { handle } => {
            walked.closed += 1;
            if node != ROOT {
                names.set_kind(node, Kind::Closed);
            }
            if let Some(handle) = handle {
                names.set_handle(node, handle);
            }
            Vec::new()
        }
        Found::Unlisted(answered) => {
            walked.unlisted += 1;
            walked.first_unlisted = walked
                .first_unlisted
                .take()
                .or_else(|| answered.map(|errno| (names.path(node), errno)));
            Vec::new()
        }
    }
}

/// The directory of `task` listed.
fn listed(home: &Home, task: &Task) -> Found {
    match read(home, &task.path) {
        Ok(reading)
            if task
                .expected
                .as_ref()
                .is_some_and(|expected| *expected != reading.handle) =>
        {
            Found::Unlisted(None)
        }
        Ok(Reading {
            handle,
            tag: Tag::Signed,
            ..
        }) => Found::Closed {
            handle: Some(handle),
        },
        Ok(Reading { names, handle, tag }) => Found::Listed {
            names,
            handle,
            unsigned: tag == Tag::Unsigned,
        },
        Err(error) => unread(&error),
    }
}

/// What a directory the kernel refused, or whose listing is no records as
/// the kernel writes them, is found as: one another file system is mounted
/// on closed, any other unlisted -- with what the kernel answered, where it
/// refused.
fn unread(error: &Unreadable) -> Found {
    match error {
        Unreadable::Kernel(Errno::XDEV) => Found::Closed { handle: None },
        Unreadable::Kernel(errno) => Found::Unlisted(Some(*errno)),
        Unreadable::Malformed(_) => Found::Unlisted(None),
    }
}

/// The directory at `path` beneath `home` read: its names, each with
/// whether it is a directory, its identity, and its tag; what the kernel
/// refused, or a listing that is no directory's entries, where it is not.
fn read(home: &Home, path: &[u8]) -> Result<Reading, Unreadable> {
    let (directory, handle) = opened_with_handle(home, path)?;
    let mut names = Vec::new();
    for entry in Dir::read_from(&directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let kind = entry.file_type().or_else(|| asked_type(&directory, name));
        names.push((name.to_bytes().to_vec(), kind == Some(FileType::Directory)));
    }
    let holds_tag = names
        .iter()
        .any(|(name, directory)| name == CACHE_TAG && !directory);
    let tag = if holds_tag {
        tag(&directory)
    } else {
        Tag::None
    };
    Ok(Reading { names, handle, tag })
}

/// The directory at `path` beneath `home` opened, and its identity.
fn opened_with_handle(home: &Home, path: &[u8]) -> Result<(OwnedFd, Identity), Errno> {
    let directory = home.opened(path)?;
    let identity = identity(&directory)?;
    Ok((directory, identity))
}

/// The directory at `path` beneath `home`, opened, and its identity: none
/// where it is not there, or not to be reached beneath the home on the
/// file system of the home or of a dataset.
#[must_use]
pub fn directory(home: &Home, path: &[u8]) -> Option<(OwnedFd, Identity)> {
    opened_with_handle(home, path).ok()
}

/// What the name `name` of `directory` is now, as a change is settled
/// by it: none where it is not there.
#[must_use]
pub fn present(directory: &OwnedFd, name: &[u8]) -> Option<Present> {
    let name = CString::new(name).ok()?;
    if asked_type(directory, &name)? != FileType::Directory {
        return Some(Present::File);
    }
    let entry = atomos_syscall::fs::openat(
        directory,
        &name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    );
    Some(Present::Directory(
        entry.and_then(|entry| identity(&entry)).ok(),
    ))
}

/// The type of the entry `name` of `directory`, asked of the file system
/// where its listing did not say it; none where it is gone.
fn asked_type(directory: &OwnedFd, name: &CStr) -> Option<FileType> {
    atomos_syscall::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .ok()
        .map(|status| FileType::from_raw_mode(status.st_mode))
}

/// Whether `directory` is tagged as a cache: a regular file [`CACHE_TAG`]
/// in it, read without following a link and without waiting on a pipe a
/// rename put there since, starts with the specification's signature.
#[must_use]
pub fn tag(directory: &OwnedFd) -> Tag {
    if asked_type(directory, c"CACHEDIR.TAG") != Some(FileType::RegularFile) {
        return Tag::None;
    }
    if first_bytes(directory).is_ok_and(|first| is_cache_tag(&first)) {
        Tag::Signed
    } else {
        Tag::Unsigned
    }
}

/// The first bytes of the file [`CACHE_TAG`] in `directory`, as many as
/// the signature has and more.
fn first_bytes(directory: &OwnedFd) -> Result<Vec<u8>, Errno> {
    let tag = atomos_syscall::fs::openat(
        directory,
        c"CACHEDIR.TAG",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let mut first = vec![0_u8; 64];
    let mut length = 0;
    while length < first.len() {
        match atomos_syscall::io::read(&tag, &mut first[length..])? {
            0 => break,
            read => length += read,
        }
    }
    first.truncate(length);
    Ok(first)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::fd::OwnedFd;

    use atomos_syscall::malformed::{Malformed, Unreadable};
    use atomos_syscall_process::Errno;

    use super::{Found, Walked, unread, walk};
    use crate::exclusion::CACHE_SIGNATURE;
    use crate::home::Home;
    use crate::names::{Kind, Names, ROOT};

    #[test]
    fn a_directory_unread_is_closed_where_another_file_system_is_mounted_and_else_unlisted() {
        // Requirement (syscallsound): a listing that is no records as the
        // kernel writes them is passed over as unlisted, with no answer of
        // the kernel's, as a refusal is with its own. Technique: one of
        // each kind of unread. Oracle: the walk's own kinds of what it found.
        assert!(matches!(
            unread(&Unreadable::Kernel(Errno::XDEV)),
            Found::Closed { handle: None }
        ));
        assert!(matches!(
            unread(&Unreadable::Kernel(Errno::ACCESS)),
            Found::Unlisted(Some(Errno::ACCESS))
        ));
        assert!(matches!(
            unread(&Unreadable::Malformed(Malformed::Record {
                at: 24,
                length: 4
            })),
            Found::Unlisted(None)
        ));
    }

    #[test]
    fn a_full_index_takes_what_it_holds_and_passes_over_the_rest() {
        let home = tempfile::tempdir().expect("a home");
        for name in ["a", "b", "c"] {
            fs::write(home.path().join(name), b"").expect("written");
        }
        let mut names = Names::new();
        names.most_nodes = 3;
        let opened = Home::new(OwnedFd::from(
            fs::File::open(home.path()).expect("the home"),
        ));
        assert_eq!(walk(&opened, &mut names, ROOT, None, 2).listed, 1);
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn a_home_tagged_as_a_cache_holds_nothing_and_stays_a_directory() {
        let home = tempfile::tempdir().expect("a home");
        fs::write(home.path().join("CACHEDIR.TAG"), CACHE_SIGNATURE).expect("tagged");
        fs::write(home.path().join("cached"), b"").expect("written");
        let mut names = Names::new();
        let opened = Home::new(OwnedFd::from(
            fs::File::open(home.path()).expect("the home"),
        ));
        assert_eq!(
            walk(&opened, &mut names, ROOT, None, 1),
            Walked {
                closed: 1,
                ..Walked::default()
            }
        );
        assert!(names.is_empty());
        assert_eq!(names.kind(ROOT), Some(Kind::Directory));
    }
}
