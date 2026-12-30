// SPDX-License-Identifier: Apache-2.0

//! What the scheduler keeps on disk for a file it fetches, every name beside
//! the file's place and starting with a dot and its SHA-256 -- a file
//! arriving in the cache, as `atomos_cache::arriving` lays it out -- which
//! nothing counts or hands over, and which a collection takes away once it
//! is a day old and only holding its lock:
//!
//! - `.<sha256>.lock`, the file's lock ([`Lock`], the cache's): whoever
//!   holds it is the one writer of every other name below, from the first
//!   byte to the rename -- another build that wants the file waits for it
//!   to be released, then finds the file in its place or goes on from where
//!   the holder stopped. Never two writers of one partial file.
//! - `.<sha256>.<first byte>.partial`, a range's bytes as they arrive.
//! - `.<sha256>.joining`, a file of several ranges being joined: a file of
//!   its own, written whole and hashed on the way, so that the ranges stay
//!   as they were where the join fails.
//!
//! Every name is opened without following a link, and marked as written
//! now when it is opened. What is kept is the file as it is on disk, hashed
//! there after its last byte -- not the bytes as they arrived, which a
//! second writer could have changed since -- and renamed into its place
//! only while its lock is still held; known afterwards by its device, inode
//! and size ([`Identity`]), so that whoever has it later opens that file
//! and no other that took its name.

use std::fs::File;
use std::io::{BufWriter, Read as _, Seek as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use atomos_cache::arriving::still_named;
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::replacement::{Existing, Name, moved};

use super::range::{self, Span};
use super::{CHUNK, Error, Wanted};

pub(super) use atomos_cache::arriving::Lock;

/// The lock of `wanted`, taken -- its directory made where it is not:
/// none where another holds it.
pub(super) fn locked(wanted: &Wanted) -> Result<Option<Lock>, Error> {
    let path = beside(wanted, "lock");
    path.parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| Lock::taken(&path))
        .map_err(|error| io(&path, error))
}

/// A file kept, as the system knows it: which file of which device, and how
/// long. What was renamed into a place after its hash held is the file with
/// that identity, and no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    device: u64,
    inode: u64,
    size: u64,
}

impl Identity {
    /// The identity of `file`, at `path`.
    pub(super) fn of(file: &File, path: &Path) -> Result<Self, Error> {
        let metadata = file.metadata().map_err(|error| io(path, error))?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
        })
    }
}

/// The file at `into` opened, where it is still the file kept as
/// `identity`: none where its name now holds another or nothing.
pub(super) fn identified(into: &Path, identity: Identity) -> Option<File> {
    let file = read_only(into)?;
    (Identity::of(&file, into).ok()? == identity).then_some(file)
}

/// The partial file of `wanted`'s range from `start`.
pub(super) fn partial(wanted: &Wanted, start: u64) -> PathBuf {
    beside(wanted, &format!("{start}.partial"))
}

/// The name `.<sha256>.<ending>` beside `wanted`'s place.
fn beside(wanted: &Wanted, ending: &str) -> PathBuf {
    wanted
        .into
        .with_file_name(format!(".{}.{ending}", wanted.sha256))
}

/// The file at `path`, made with its directory where it is not, to be read
/// and written -- cut to nothing first where `truncated` says -- never
/// through a link, and marked as written now: a partial file a build goes
/// on with is a day old to no collection.
pub(super) fn created(path: &Path, truncated: bool) -> Result<File, Error> {
    let mut flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW;
    if truncated {
        flags |= OFlags::TRUNC;
    }
    path.parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| {
            let file = atomos_syscall::fs::open(path, flags, Mode::from_raw_mode(0o644))
                .map(File::from)?;
            file.set_modified(SystemTime::now())?;
            Ok(file)
        })
        .map_err(|error| io(path, error))
}

/// The file at `path`, to be read, never through a link.
fn read_only(path: &Path) -> Option<File> {
    atomos_syscall::fs::open(path, OFlags::RDONLY | OFlags::NOFOLLOW, Mode::empty())
        .map(File::from)
        .ok()
}

/// The file `file`, at `path`, hashed as it is on disk -- its first
/// `wanted.size` bytes, which it must hold -- and renamed into `wanted`'s
/// place where it is the file named and `lock` is still held: what it is
/// known by from now on, or the file it is.
///
/// A lock no longer held was taken from under its holder -- by hand, or by
/// what keeps to no protocol -- and another may be writing the same names:
/// nothing is kept, and the file is said not to be had, never handed out.
pub(super) fn verified(
    file: &mut File,
    path: &Path,
    wanted: &Wanted,
    lock: &Lock,
) -> Result<Hashed, Error> {
    let mut hasher = atomos_cryptography::digest::Hashing::content();
    hashed_prefix(file, wanted.size, &mut hasher, path)?;
    let found = atomos_hexadecimal::encode(hasher.finish());
    if found != wanted.sha256 {
        return Ok(Hashed::Other(found));
    }
    if !lock.held() {
        return Err(io(
            &wanted.into,
            std::io::Error::other(
                "its lock was taken from under its holder: nothing written under it is kept",
            ),
        ));
    }
    let identity = Identity::of(file, path)?;
    // Moved: the file was written over time, a fetch cut short gone on with
    // by the next build, which no replacement of one process's outlives.
    // What its place holds is not the file named, or it would not have been
    // fetched: replaced by it.
    moved(
        Name::path(&path),
        Name::path(&wanted.into),
        Existing::Replaced,
    )
    .map_err(|error| io(&wanted.into, error))?;
    Ok(Hashed::Kept(identity))
}

/// Every name the scheduler writes for `wanted`, but its lock: each range's
/// of either cut -- one range, or several -- and the file being joined.
fn written(wanted: &Wanted) -> impl Iterator<Item = PathBuf> + '_ {
    let starts: std::collections::BTreeSet<u64> = range::split(wanted.size, u64::MAX)
        .into_iter()
        .chain(range::split(wanted.size, 0))
        .map(|span| span.start)
        .collect();
    starts
        .into_iter()
        .map(|start| partial(wanted, start))
        .chain(std::iter::once(beside(wanted, "joining")))
}

/// Every partial file of `wanted` but the one from `but`, taken away.
pub(super) fn discard_others(wanted: &Wanted, but: u64) {
    let kept = partial(wanted, but);
    for path in written(wanted) {
        if path != kept {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Every partial file of `wanted`, taken away.
pub(super) fn discard(wanted: &Wanted) {
    for path in written(wanted) {
        let _ = std::fs::remove_file(path);
    }
}

/// How many bytes the partial files of `wanted` hold: what another build
/// holding its lock has written so far, which grows while it is alive.
pub(super) fn progress(wanted: &Wanted) -> u64 {
    written(wanted)
        .filter_map(|path| std::fs::symlink_metadata(path).ok())
        .map(|metadata| metadata.len())
        .sum()
}

/// Whether `wanted` is in its place at its size: what a file asked for
/// ahead is not fetched for. Its hash is held when it is had.
pub(super) fn present(wanted: &Wanted) -> bool {
    std::fs::symlink_metadata(&wanted.into)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == wanted.size)
}

/// The file in `wanted`'s place, opened, where it is the file named: a file
/// itself rather than a link, its size, then its hash, read through the
/// hash rather than into memory. One that is not is taken away -- holding
/// the file's lock, and only where its place still holds the file looked
/// at, so that a file another build has just kept there stays.
pub(super) fn held(wanted: &Wanted) -> Option<File> {
    let mut file = read_only(&wanted.into)?;
    let metadata = file.metadata().ok()?;
    let mut hasher = atomos_cryptography::digest::Hashing::content();
    let fits = metadata.is_file()
        && metadata.len() == wanted.size
        && hasher.update_from(&mut file).is_ok()
        && atomos_hexadecimal::encode(hasher.finish()) == wanted.sha256;
    if !fits {
        if let Ok(Some(_lock)) = locked(wanted)
            && still_named(&file, &wanted.into)
        {
            let _ = std::fs::remove_file(&wanted.into);
        }
        return None;
    }
    file.rewind().ok()?;
    Some(file)
}

/// The first `length` bytes of `file`, the partial file at `path`, through
/// `hasher`: or why not, where it cannot be read or is shorter than it was.
pub(super) fn hashed_prefix(
    file: &mut File,
    length: u64,
    hasher: &mut atomos_cryptography::digest::Hashing,
    path: &Path,
) -> Result<(), Error> {
    let copied = file
        .rewind()
        .and_then(|()| hasher.update_from(&mut file.take(length)))
        .map_err(|error| io(path, error))?;
    if copied != length {
        return Err(io(
            path,
            std::io::Error::other("the partial file is shorter than it was"),
        ));
    }
    Ok(())
}

/// What a file hashed whole came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Hashed {
    /// The file named, kept in its place: the file with this identity.
    Kept(Identity),
    /// Another file, whose SHA-256 is this.
    Other(String),
}

/// The ranges `spans` of `wanted`, each whole in its partial file, written
/// into a file of their own, then hashed as it is on disk and kept in its
/// place where it is the file named and `lock` is still held ([`verified`]),
/// or said as the file it is. The partial files are taken away either way.
pub(super) fn joined(wanted: &Wanted, spans: &[Span], lock: &Lock) -> Result<Hashed, Error> {
    let path = beside(wanted, "joining");
    let mut joining = BufWriter::with_capacity(CHUNK, created(&path, true)?);
    for span in spans {
        let from = partial(wanted, span.start);
        let mut part = read_only(&from)
            .ok_or_else(|| io(&from, std::io::Error::from(std::io::ErrorKind::NotFound)))?
            .take(span.len());
        // A failure either side -- the range read, the file joined written
        // -- is said with the range whose join it ended.
        let copied = std::io::copy(&mut part, &mut joining).map_err(|error| io(&from, error))?;
        if copied != span.len() {
            return Err(io(
                &from,
                std::io::Error::other("the partial file is shorter than its range"),
            ));
        }
    }
    joining.flush().map_err(|error| io(&path, error))?;
    let (mut file, _) = joining.into_parts();
    let hashed = verified(&mut file, &path, wanted, lock)?;
    discard(wanted);
    Ok(hashed)
}

/// The system's `error` at `path`, as the scheduler's.
pub(super) fn io(path: &Path, error: std::io::Error) -> Error {
    Error::Io {
        path: path.to_owned(),
        source: Arc::new(error),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Read as _;
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use super::super::range::Span;
    use super::super::{Error, Wanted};
    use super::{
        Hashed, created, discard, discard_others, hashed_prefix, held, identified, joined, locked,
        partial, present, progress, verified,
    };

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-fetch-files-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    fn wanted_of(directory: &Path, content: &[u8]) -> Wanted {
        let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(content));
        Wanted {
            sources: vec!["http://archive.test/a.deb".to_owned()],
            into: directory.join(format!("{sha256}.deb")),
            sha256,
            size: content.len() as u64,
            need: 0,
        }
    }

    /// Two days: long past the day after which a collection takes what a
    /// writer left.
    const TWO_DAYS: Duration = Duration::from_hours(48);

    #[test]
    fn a_files_lock_is_the_caches_beside_its_place_and_its_directory_is_made() {
        let directory = scratch();
        let mut wanted = wanted_of(directory.path(), b"locked");
        wanted.into = directory.path().join("pool/a.deb");
        let first = locked(&wanted).expect("looked").expect("free");
        let path = directory
            .path()
            .join(format!("pool/.{}.lock", wanted.sha256));
        assert!(path.exists() && first.held());
        assert!(
            locked(&wanted).expect("looked").is_none(),
            "held by the first"
        );
        drop(first);
        assert!(!path.exists(), "its name goes before it is let go");
        // A name that is a link: said with its path.
        let elsewhere = directory.path().join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("a link");
        assert!(matches!(locked(&wanted), Err(Error::Io { path: said, .. }) if said == path));
        assert!(!elsewhere.exists(), "nothing made through the link");
    }

    #[test]
    fn ranges_are_joined_into_a_file_of_their_own_and_kept_where_they_are_the_file() {
        let directory = scratch();
        let content = b"0123456789".to_vec();
        let wanted = wanted_of(directory.path(), &content);
        let lock = locked(&wanted).expect("looked").expect("free");
        let spans = [Span { start: 0, end: 4 }, Span { start: 4, end: 10 }];
        std::fs::write(partial(&wanted, 0), &content[..4]).expect("the first range");
        // A later range holding more than its range: only its range is
        // joined.
        std::fs::write(partial(&wanted, 4), b"456789 and more").expect("the second");
        assert_eq!(progress(&wanted), 19);
        let Hashed::Kept(identity) = joined(&wanted, &spans, &lock).expect("joined") else {
            panic!("the file not kept");
        };
        assert_eq!(std::fs::read(&wanted.into).expect("kept"), content);
        assert_eq!(progress(&wanted), 0, "nothing left beside it");
        let mut read = Vec::new();
        identified(&wanted.into, identity)
            .expect("the file kept")
            .read_to_end(&mut read)
            .expect("read");
        assert_eq!(read, content);
        // Another file under its name is not the one kept.
        std::fs::remove_file(&wanted.into).expect("taken");
        std::fs::write(&wanted.into, &content).expect("the same bytes, another file");
        assert!(identified(&wanted.into, identity).is_none());

        // Ranges that are not the file: nothing kept, nothing left.
        std::fs::remove_file(&wanted.into).expect("taken");
        std::fs::write(partial(&wanted, 0), b"abcd").expect("the first range");
        std::fs::write(partial(&wanted, 4), &content[4..]).expect("the second");
        assert_eq!(
            joined(&wanted, &spans, &lock).expect("joined"),
            Hashed::Other(atomos_hexadecimal::encode(
                atomos_cryptography::digest::content(b"abcd456789")
            ))
        );
        assert!(!present(&wanted) && progress(&wanted) == 0);
        // A range shorter than it is, or not there: said with its path.
        std::fs::write(partial(&wanted, 0), b"012").expect("short");
        std::fs::write(partial(&wanted, 4), &content[4..]).expect("the second");
        assert!(matches!(
            joined(&wanted, &spans, &lock),
            Err(Error::Io { path, .. }) if path == partial(&wanted, 0)
        ));
        discard(&wanted);
        assert!(matches!(
            joined(&wanted, &spans, &lock),
            Err(Error::Io { path, .. }) if path == partial(&wanted, 0)
        ));
    }

    #[test]
    fn what_another_writer_changed_on_disk_after_the_bytes_arrived_is_never_kept() {
        let directory = scratch();
        let content = b"the bytes as they arrived".to_vec();
        let wanted = wanted_of(directory.path(), &content);
        let lock = locked(&wanted).expect("looked").expect("free");
        let path = partial(&wanted, 0);
        std::fs::write(&path, &content).expect("arrived");
        let mut file = created(&path, false).expect("opened");
        // A second writer, through the same name, cut it and began anew:
        // hashed as it is on disk, it is another file.
        std::fs::write(&path, vec![0u8; content.len()]).expect("written over");
        assert!(matches!(
            verified(&mut file, &path, &wanted, &lock),
            Ok(Hashed::Other(found)) if found != wanted.sha256
        ));
        assert!(!present(&wanted));
        // The right bytes, but the lock taken from under its holder: not
        // kept, and said with the place.
        std::fs::write(&path, &content).expect("the right bytes");
        std::fs::remove_file(directory.path().join(format!(".{}.lock", wanted.sha256)))
            .expect("the lock taken away by hand");
        assert!(matches!(
            verified(&mut file, &path, &wanted, &lock),
            Err(Error::Io { path: said, source })
                if said == wanted.into && source.to_string().contains("taken from under its holder")
        ));
        assert!(!present(&wanted) && path.exists(), "nothing renamed");
        // Shorter than the file named: said with the partial file.
        drop(lock);
        let lock = locked(&wanted).expect("looked").expect("free");
        std::fs::write(&path, &content[..3]).expect("short");
        assert!(matches!(
            verified(&mut file, &path, &wanted, &lock),
            Err(Error::Io { path: said, .. }) if said == path
        ));
        // Its place in a directory that is not there: said with the place.
        std::fs::write(&path, &content).expect("whole");
        let mut elsewhere = wanted.clone();
        elsewhere.into = directory.path().join("missing/a.deb");
        assert!(matches!(
            verified(&mut file, &path, &elsewhere, &lock),
            Err(Error::Io { path: said, .. }) if said == elsewhere.into
        ));
    }

    #[test]
    fn a_partial_file_opened_is_marked_as_written_now_and_never_through_a_link() {
        let directory = scratch();
        let wanted = wanted_of(directory.path(), b"0123456789");
        let path = partial(&wanted, 0);
        // Left by a build two days ago, and gone on with now.
        std::fs::write(&path, b"01234").expect("left");
        File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(SystemTime::now() - TWO_DAYS))
            .expect("aged");
        let file = created(&path, false).expect("opened");
        let changed = file.metadata().and_then(|metadata| metadata.modified());
        assert!(changed.expect("read") > SystemTime::now() - TWO_DAYS / 2);
        assert_eq!(file.metadata().expect("read").len(), 5, "kept as it was");
        std::fs::remove_file(&path).expect("taken");
        let target = directory.path().join("target");
        std::os::unix::fs::symlink(&target, &path).expect("a link");
        assert!(matches!(created(&path, false), Err(Error::Io { .. })));
        assert!(!target.exists());
        std::fs::remove_file(&path).expect("taken");
        // Every partial file but one taken away.
        for start in [0, 2] {
            std::fs::write(partial(&wanted, start), b"x").expect("a partial file");
        }
        discard_others(&wanted, 2);
        assert!(!partial(&wanted, 0).exists() && partial(&wanted, 2).exists());
    }

    #[test]
    fn a_file_in_its_place_that_is_not_the_one_named_is_taken_away_only_under_its_lock() {
        let directory = scratch();
        let content = b"the file named";
        let wanted = wanted_of(directory.path(), content);
        std::fs::write(&wanted.into, b"another file!!").expect("a file of its size");
        // Another build holds the file's lock -- and may be about to put
        // the file there: left.
        let holder = locked(&wanted).expect("looked").expect("free");
        assert!(held(&wanted).is_none());
        assert!(wanted.into.exists(), "left while another holds the lock");
        drop(holder);
        // Nobody holds it: taken away.
        assert!(held(&wanted).is_none());
        assert!(!wanted.into.exists());
        // The file named: held, and read from its start.
        std::fs::write(&wanted.into, content).expect("kept");
        let mut read = Vec::new();
        held(&wanted)
            .expect("the file named")
            .read_to_end(&mut read)
            .expect("read");
        assert_eq!(read, content);
    }

    #[test]
    fn what_a_partial_file_holds_is_hashed_only_where_it_reads_and_is_as_long_as_it_was() {
        let directory = scratch();
        let path = directory.path().join("partial");
        std::fs::write(&path, b"0123456789").expect("written");
        let mut hasher = atomos_cryptography::digest::Hashing::content();
        let mut file = File::open(&path).expect("opened");
        hashed_prefix(&mut file, 4, &mut hasher, &path).expect("the first four bytes");
        assert_eq!(
            atomos_hexadecimal::encode(hasher.finish()),
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"0123"))
        );
        // Shorter than it was when it was looked at.
        let mut hasher = atomos_cryptography::digest::Hashing::content();
        assert!(matches!(
            hashed_prefix(&mut file, 11, &mut hasher, &path),
            Err(Error::Io { path: said, source }) if said == path && source.to_string().contains("shorter")
        ));
        // Opened to be written alone: it cannot be read.
        let mut written = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("opened to write");
        assert!(matches!(
            hashed_prefix(&mut written, 4, &mut hasher, &path),
            Err(Error::Io { path: said, .. }) if said == path
        ));
    }
}
