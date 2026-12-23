// SPDX-License-Identifier: Apache-2.0

//! A file arriving in a place of the cache: written beside its place under
//! names of its own that start with a dot and its stem -- `.<stem>.lock`,
//! its lock, and `.<stem>.<rest>` for each of its writer's other files --
//! and renamed into its place once it is whole. The fetch scheduler
//! writes a package or a download so, its SHA-256 the stem
//! (`atomos_oci::fetch`).
//!
//! **One holder of a stem's names.** The lock ([`Lock`]) is held by the
//! one writer of the stem's names, from its first byte to the rename, and
//! whoever takes a name of the stem away does so holding it: the writer,
//! done; the cache's collection ([`crate::collection`]), taking away what
//! writers left behind long ago. So a writer's files are never taken from
//! under it --
//! nor its lock, which would let a second writer begin on the same names --
//! and a collection never takes a file a later writer goes on with.
//!
//! **The protocol.** `.<stem>.lock` is opened -- made where it is not,
//! never through a link -- and `flock(2)` taken on it without waiting; it
//! is held only where the name still names the file opened, since one who
//! took the name away before letting go made way for a lock of a new file.
//! Its time of change is set as it is taken. It is let go by taking its
//! name away first, then closing it: whoever opens the name after makes a
//! lock of their own.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::locked::{Locked, Untaken};

/// The lock of one stem's names, held.
#[derive(Debug)]
pub struct Lock {
    file: Locked,
    path: PathBuf,
}

impl Lock {
    /// The lock at `path` -- `.<stem>.lock` -- taken: none where another
    /// holds it. A name taken away, or given to another file, between its
    /// opening and its locking -- by its holder, letting go -- is no lock:
    /// the next look opens the name anew.
    ///
    /// # Errors
    ///
    /// What the system said where it cannot be opened, made, locked or
    /// marked as taken: a name that is a link among them.
    pub fn taken(path: &Path) -> Result<Option<Self>, std::io::Error> {
        let file = atomos_syscall::fs::open(
            path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map(File::from)?;
        Self::locked(file, path)
    }

    /// The lock at `path` taken, waited for as long as another holds it:
    /// for one writer of a stem's names at a time where the others are to
    /// wait for what it writes rather than write it too. A lock whose name
    /// its holder took away as it let go is opened anew by name; one whose
    /// holder was killed is let go by the kernel, and its name, left behind,
    /// is the next holder's. `waiting` is told once, before the first wait,
    /// where another holds it then.
    ///
    /// # Errors
    ///
    /// As [`Lock::taken`].
    pub fn waited(path: &Path, waiting: impl FnOnce()) -> Result<Self, std::io::Error> {
        if let Some(lock) = Self::taken(path)? {
            return Ok(lock);
        }
        waiting();
        loop {
            let file = atomos_syscall::fs::open(
                path,
                OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o644),
            )
            .map(File::from)?;
            let file = Locked::exclusive(file)?;
            if still_named(file.file(), path) {
                file.file().set_modified(SystemTime::now())?;
                return Ok(Self {
                    file,
                    path: path.to_owned(),
                });
            }
        }
    }

    /// `file`, opened at `path`, locked: none where another holds it, or
    /// where the name no longer names it once it is locked.
    fn locked(file: File, path: &Path) -> Result<Option<Self>, std::io::Error> {
        let file = match Locked::try_exclusive(file) {
            Err(Untaken::Held(_)) => return Ok(None),
            locked => locked?,
        };
        if !still_named(file.file(), path) {
            return Ok(None);
        }
        file.file().set_modified(SystemTime::now())?;
        Ok(Some(Self {
            file,
            path: path.to_owned(),
        }))
    }

    /// Whether it is still held: its name still names its file. Only a
    /// holder takes the name away, so a lock whose name is gone or another
    /// file's was taken from under its holder -- by hand, or by what does
    /// not keep to the protocol -- and nothing written under it may be
    /// renamed into a place.
    #[must_use]
    pub fn held(&self) -> bool {
        still_named(self.file.file(), &self.path)
    }
}

impl Drop for Lock {
    /// Its name taken away while it is held, then let go by name, after
    /// this.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether `path` still names `file`: not where the name was taken away,
/// or given to another file, since it was opened.
#[must_use]
pub fn still_named(file: &File, path: &Path) -> bool {
    let (Ok(opened), Ok(named)) = (file.metadata(), std::fs::symlink_metadata(path)) else {
        return false;
    };
    opened.dev() == named.dev() && opened.ino() == named.ino()
}

/// The stem of an arriving file's `name`: what is between its leading dot
/// and the next one -- `.<stem>.<rest>` -- where it has both.
fn stem(name: &[u8]) -> Option<&[u8]> {
    let rest = name.strip_prefix(b".")?;
    let end = rest.iter().position(|&byte| byte == b'.')?;
    Some(&rest[..end]).filter(|stem| !stem.is_empty())
}

/// Take away the arriving files of `folder` its writers left behind: each
/// stem's files a day old ([`crate::abandoned_by`] at `now`), only while
/// holding the stem's lock, and each looked at again under it -- a stem
/// whose lock a writer holds is left as it is, and a file written since it
/// was first looked at stays. A file of the folder that is not an arriving
/// file's is not this function's.
pub(crate) fn abandoned(folder: &Path, now: SystemTime) {
    taken_away(folder, &left(folder, now), now);
}

/// The arriving files of `folder` a day old at `now`, by their stem.
fn left(folder: &Path, now: SystemTime) -> BTreeMap<Vec<u8>, Vec<PathBuf>> {
    let mut stems: BTreeMap<Vec<u8>, Vec<PathBuf>> = BTreeMap::new();
    for (path, metadata) in crate::children(folder) {
        let name = path
            .file_name()
            .map(|name| name.as_encoded_bytes().to_vec());
        if let Some(stem) = name.as_deref().and_then(stem)
            && metadata.is_file()
            && crate::abandoned_by(&metadata, now)
        {
            stems.entry(stem.to_vec()).or_default().push(path);
        }
    }
    stems
}

/// The files of `stems`, in `folder`, taken away each holding its stem's
/// lock, where it is still a day old at `now`.
fn taken_away(folder: &Path, stems: &BTreeMap<Vec<u8>, Vec<PathBuf>>, now: SystemTime) {
    for (stem, paths) in stems {
        let mut name = b".".to_vec();
        name.extend_from_slice(stem);
        name.extend_from_slice(b".lock");
        let lock = folder.join(std::ffi::OsStr::from_bytes(&name));
        let Ok(Some(lock)) = Lock::taken(&lock) else {
            continue;
        };
        for path in paths.iter().filter(|path| **path != lock.path) {
            let still = std::fs::symlink_metadata(path)
                .is_ok_and(|metadata| metadata.is_file() && crate::abandoned_by(&metadata, now));
            if still {
                let _ = std::fs::remove_file(path);
            }
        }
        drop(lock);
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::time::{Duration, SystemTime};

    use atomos_testkit::timeout::Timeout;

    use super::{Lock, abandoned, left, stem, still_named, taken_away};

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-cache-arriving-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// `path`'s time of change set `ago` back.
    fn aged(path: &std::path::Path, ago: Duration) {
        let file = File::options().write(true).open(path).expect("opened");
        let when = SystemTime::now()
            .checked_sub(ago)
            .expect("a clock past the epoch");
        file.set_modified(when).expect("set");
    }

    const TWO_DAYS: Duration = Duration::from_hours(48);

    /// Whether the kernel lists a lock of `path`'s file as waited for:
    /// `<n>: -> FLOCK ADVISORY WRITE <pid> <major>:<minor>:<inode> ...`.
    fn waited_for(path: &std::path::Path) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(inode) = std::fs::metadata(path).map(|metadata| metadata.ino().to_string()) else {
            return false;
        };
        std::fs::read_to_string("/proc/locks").is_ok_and(|locks| {
            locks.lines().any(|line| {
                let mut fields = line.split_whitespace().skip(1);
                fields.next() == Some("->")
                    && fields.nth(4).and_then(|file| file.rsplit(':').next()) == Some(&inode)
            })
        })
    }

    /// Until [`waited_for`] holds of `path`, a test's answer at most.
    fn until_waited_for(path: &std::path::Path, what: &str) {
        let by = std::time::Instant::now() + Timeout::Answer.duration();
        while !waited_for(path) {
            assert!(std::time::Instant::now() < by, "{what}");
            #[expect(
                clippy::disallowed_methods,
                reason = "no event says a process waits on a lock: /proc/locks is read every 1 ms until it shows the waiter"
            )]
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Requirement: a writer that waits for a stem's lock gets it once its
    /// holder lets go -- not before -- whether the holder took its name away
    /// as it let go, or was killed and left it. Technique: state
    /// transitions of the lock, a waiter on a thread of its own and the
    /// holder's open file closed as the kernel closes a killed process's.
    #[test]
    fn a_waiter_gets_the_lock_once_its_holder_lets_go_or_is_killed() {
        use std::sync::mpsc;
        let directory = scratch();
        let path = directory.path().join(".stem.lock");
        let waiting = |path: std::path::PathBuf| {
            let (told, heard) = mpsc::channel();
            let waiter = std::thread::spawn(move || {
                let mut told_waiting = false;
                let lock = Lock::waited(&path, || told_waiting = true).expect("waited for");
                assert!(told_waiting, "told that it waits");
                told.send(()).expect("told");
                lock
            });
            (heard, waiter)
        };

        // Let go by its holder, who takes the name away first.
        let holder = Lock::taken(&path).expect("looked").expect("free");
        let (heard, waiter) = waiting(path.clone());
        until_waited_for(&path, "the waiter waits while the lock is held");
        assert_eq!(heard.try_recv(), Err(mpsc::TryRecvError::Empty));
        drop(holder);
        heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("the waiter holds it once it was let go");
        let lock = waiter.join().expect("the waiter");
        assert!(lock.held(), "held under the name opened anew");
        drop(lock);

        // Killed: its file closed by the kernel, the name left behind.
        let killed = atomos_syscall_process::locked::Locked::exclusive(
            File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .expect("opened"),
        )
        .expect("locked");
        let (heard, waiter) = waiting(path.clone());
        until_waited_for(
            &path,
            "the waiter waits while the killed one's process lives",
        );
        assert_eq!(heard.try_recv(), Err(mpsc::TryRecvError::Empty));
        drop(killed);
        heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("the waiter holds it once the kernel let it go");
        assert!(waiter.join().expect("the waiter").held());

        // Free: taken at once, and nobody is told of a wait.
        let free = Lock::waited(&directory.path().join(".free.lock"), || {
            panic!("no wait for a lock nobody holds")
        });
        assert!(free.expect("taken").held());
    }

    #[test]
    fn a_lock_is_held_by_one_at_a_time_marked_as_taken_and_its_name_goes_with_it() {
        let directory = scratch();
        let path = directory.path().join(".stem.lock");
        // Left by a writer that was killed, days ago.
        std::fs::write(&path, b"").expect("left behind");
        aged(&path, TWO_DAYS);
        let first = Lock::taken(&path).expect("looked").expect("free");
        let changed = std::fs::metadata(&path).and_then(|metadata| metadata.modified());
        let hour_ago = SystemTime::now()
            .checked_sub(Duration::from_hours(1))
            .expect("a clock past the epoch");
        assert!(changed.expect("read") > hour_ago, "marked as taken now");
        assert!(first.held());
        assert!(
            Lock::taken(&path).expect("looked").is_none(),
            "held by the first"
        );
        drop(first);
        assert!(!path.exists(), "its name goes before it is let go");
        let again = Lock::taken(&path).expect("looked").expect("free again");
        // Its name taken from under it, or given to another file: no
        // longer held.
        std::fs::remove_file(&path).expect("taken by hand");
        assert!(!again.held());
        std::fs::write(&path, b"").expect("another file of that name");
        assert!(!again.held());
        drop(again);
        // A name opened, then taken away and made anew before the lock was
        // taken: no lock.
        let opened = File::create(&path).expect("an old name");
        assert!(still_named(&opened, &path));
        std::fs::remove_file(&path).expect("taken away");
        assert!(!still_named(&opened, &path));
        assert!(
            Lock::locked(opened, &path).expect("locked").is_none(),
            "a lock of a file its name no longer names is none"
        );
        // A name that is a link is not followed.
        let elsewhere = directory.path().join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("a link");
        assert_eq!(
            Lock::taken(&path)
                .map(|_| ())
                .map_err(|error| error.raw_os_error()),
            Err(Some(atomos_syscall_process::Errno::LOOP.raw_os_error())),
            "refused as a link (ELOOP)"
        );
        assert!(!elsewhere.exists(), "nothing made through the link");
    }

    #[test]
    fn a_stem_is_between_the_leading_dot_and_the_next() {
        assert_eq!(stem(b".abc.lock"), Some(&b"abc"[..]));
        assert_eq!(stem(b".abc.0.partial"), Some(&b"abc"[..]));
        for none in [&b"abc.deb"[..], b".abc", b"..lock", b""] {
            assert_eq!(stem(none), None, "{none:?}");
        }
    }

    #[test]
    fn a_collection_takes_a_stems_old_files_only_holding_its_lock_and_never_a_held_ones() {
        let directory = scratch();
        let folder = directory.path();
        let name = |name: &str| folder.join(name);
        // Stem a: abandoned -- its lock and a range a day old, no holder.
        // Stem b: the same, but a writer holds its lock (taken days after
        // it was left, as a later build that goes on with it does).
        // Stem c: a range written an hour ago, its old lock unheld.
        for file in [
            ".a.lock",
            ".a.0.partial",
            ".b.lock",
            ".b.0.partial",
            ".c.lock",
            ".c.0.partial",
        ] {
            std::fs::write(name(file), b"bytes").expect("written");
            aged(&name(file), TWO_DAYS);
        }
        aged(&name(".c.0.partial"), Duration::from_hours(1));
        // Not arriving files: an entry, and a name with no stem.
        for file in ["kept.deb", ".nostem"] {
            std::fs::write(name(file), b"bytes").expect("written");
            aged(&name(file), TWO_DAYS);
        }
        let holder = Lock::taken(&name(".b.lock"))
            .expect("looked")
            .expect("free");
        aged(&name(".b.lock"), TWO_DAYS);
        abandoned(folder, SystemTime::now());
        assert!(!name(".a.lock").exists() && !name(".a.0.partial").exists());
        assert!(holder.held(), "a held lock is never taken away");
        assert!(name(".b.0.partial").exists(), "nor what its holder writes");
        assert!(name(".c.0.partial").exists(), "written within the day");
        assert!(
            !name(".c.lock").exists(),
            "a lock nobody holds holds nothing"
        );
        assert!(name("kept.deb").exists() && name(".nostem").exists());
        drop(holder);
        // Written again between its listing and its lock: it stays.
        std::fs::write(name(".d.0.partial"), b"bytes").expect("written");
        aged(&name(".d.0.partial"), TWO_DAYS);
        let listed = left(folder, SystemTime::now());
        std::fs::write(name(".d.0.partial"), b"more bytes").expect("written again");
        taken_away(folder, &listed, SystemTime::now());
        assert!(name(".d.0.partial").exists(), "written since it was listed");
        // A folder that is not there: nothing done.
        abandoned(&name("missing"), SystemTime::now());
    }
}
