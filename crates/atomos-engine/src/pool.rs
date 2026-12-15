// SPDX-License-Identifier: Apache-2.0

//! The pool: every Debian package the build machine has fetched, kept once
//! under the SHA-256 the archive's signed index gives it, for every build and
//! every project ([the packages](../../../docs/build/packages.md)).
//!
//! A file is named by what it is, `<sha256>.deb`, so the name is the check:
//! two builds, two projects or two archives that want the same bytes find the
//! same file, and a name that held other bytes would be a file nobody can
//! have asked for. It is still held to that hash whenever it is handed over --
//! what is cached is verified, not trusted (§13) -- and fetched again when it
//! is not.
//!
//! What a step's programs install from is handed to them from here: each file
//! a copy of its own in the directory apt reads, under the name apt looks for
//! it by, in a directory that is the build's own -- a clone that shares the
//! pool file's blocks where the filesystem can, so it costs nothing, and never
//! a second name for the pool's file, which one build's programs could then
//! change under every other build. The large packages the step wants are
//! fetched first, each alone, and then the rest **at once** -- from the one
//! configured mirror, over several connections -- rather than one after
//! another; those already here are checked while the others arrive.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use atomos_oci::archive::ALONE;

use crate::run::Download;
use crate::upstream::Unfetched;

/// The directory, inside the package cache, the pool is.
pub const DIRECTORY: &str = "pool";

/// What a pool's file ends with, and the only files of it that count towards
/// the cache's ceiling (Q-213).
pub const ENDING: &str = ".deb";

/// How many packages are fetched at once: the most connections a build opens
/// to the one mirror. A package of a few hundred kilobytes is mostly a round
/// trip rather than a transfer, and one connection spends most of its time
/// waiting on them; past four the round trips overlap already, and the
/// mirror is somebody else's
/// ([measurement 0085](../../../docs/measurements/0085-packages-fetched-at-once.md)).
pub const CONNECTIONS: usize = 4;

/// Why a package could not be handed over.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It could not be fetched.
    #[error("{url} could not be fetched")]
    Unfetched {
        /// Where it was asked for.
        url: String,
        /// Why not.
        #[source]
        source: Unfetched,
    },
    /// What was fetched is not the file the verified index names.
    #[error("{url} is not the file the index this build verified names")]
    NotNamed {
        /// Where it was fetched from.
        url: String,
    },
    /// What was asked for is not a package the pool can keep or hand over:
    /// its hash or the name apt looks for it under cannot be a file's name.
    #[error("{file} ({sha256}) cannot be a file of the pool or of apt's archives")]
    Unnameable {
        /// The name apt looks for it under.
        file: String,
        /// Its SHA-256, as given.
        sha256: String,
    },
    /// A package kept that cannot be marked used, which is never handed
    /// over unmarked: what keeps a collection beside the build from taking
    /// it.
    #[error(transparent)]
    Unmarked(#[from] atomos_cache::Error),
    /// A file could not be written, handed over or read.
    #[error("{}", path.display())]
    Io {
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// One package a step's programs are about to install from, as the index
/// this build verified names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Where the archive has it.
    pub url: String,
    /// The name apt looks for it under in its archives.
    pub file: String,
    /// The SHA-256 of its `.deb`, in lower-case hexadecimal.
    pub sha256: String,
    /// Its size, in bytes.
    pub size: u64,
}

/// What handing some packages over took.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Handed {
    /// How many were fetched.
    pub fetched: usize,
    /// How many bytes those were.
    pub bytes: u64,
    /// How many were in the pool already.
    pub kept: usize,
}

/// What became of one package, by its place in the order given: the bytes
/// fetched for it, nothing for one the pool had, or why it could not be had.
type Outcome = (usize, Result<Option<u64>, Error>);

/// The pool, on a directory.
#[derive(Debug, Clone)]
pub struct Pool {
    directory: PathBuf,
}

/// Temporary names only have to be unique: within this process by the
/// sequence, across processes by the process's id.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl Pool {
    /// The pool kept in `directory`, made when something is first kept.
    #[must_use]
    pub fn at(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    /// Hand `packages` over into `archives`, each a copy of its own of its
    /// file in the pool, never a link to it, under the name apt looks for it
    /// by: fetched by `download` first where the pool has not got it, and
    /// held to its hash. First each one of
    /// at least [`ALONE`], alone -- `download` gives it a connection of its
    /// own -- then the smaller ones, at most [`CONNECTIONS`] at once, the
    /// largest of them first.
    ///
    /// # Errors
    ///
    /// Of the packages that could not be had or handed over, the first in
    /// the order given. Once one fails no other is started: a build that is
    /// going to fail does not fetch what it will not use (§13).
    pub fn hand_over(
        &self,
        packages: &[Package],
        download: &Download<'_>,
        archives: &Path,
    ) -> Result<Handed, Error> {
        let mut order: Vec<usize> = (0..packages.len()).collect();
        order.sort_by_key(|&index| std::cmp::Reverse(packages[index].size));
        let (alone, at_once): (Vec<usize>, Vec<usize>) = order
            .into_iter()
            .partition(|&index| packages[index].size >= ALONE);
        let stopped = AtomicBool::new(false);
        let outcomes: Mutex<Vec<Outcome>> = Mutex::new(Vec::new());
        for (indices, connections) in [(alone, 1), (at_once, CONNECTIONS)] {
            let next = AtomicUsize::new(0);
            let work = || {
                while !stopped.load(Ordering::Relaxed) {
                    let Some(&index) = indices.get(next.fetch_add(1, Ordering::Relaxed)) else {
                        break;
                    };
                    let outcome = self.one(&packages[index], download, archives);
                    stopped.fetch_or(outcome.is_err(), Ordering::Relaxed);
                    outcomes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((index, outcome));
                }
            };
            std::thread::scope(|scope| {
                for _ in 1..connections.min(indices.len()) {
                    scope.spawn(work);
                }
                work();
            });
        }
        let mut outcomes = outcomes
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        outcomes.sort_by_key(|(index, _)| *index);
        let mut handed = Handed::default();
        for (_, outcome) in outcomes {
            match outcome? {
                Some(bytes) => {
                    handed.fetched += 1;
                    handed.bytes += bytes;
                }
                None => handed.kept += 1,
            }
        }
        Ok(handed)
    }

    /// One package: in the pool, held to its hash -- fetched first if it is
    /// not -- and handed into `archives`. Answers how many bytes were
    /// fetched, or nothing for a package the pool had.
    fn one(
        &self,
        package: &Package,
        download: &Download<'_>,
        archives: &Path,
    ) -> Result<Option<u64>, Error> {
        if !nameable(package) {
            return Err(Error::Unnameable {
                file: package.file.clone(),
                sha256: package.sha256.clone(),
            });
        }
        let kept = self.directory.join(format!("{}{ENDING}", package.sha256));
        let handed = archives.join(&package.file);
        if let Some(mut file) = held(&kept, package) {
            // Used now: what keeps a collection beside the build from
            // taking it, and the last of them to go under a cap. One that
            // cannot be marked is an error, never handed over unmarked --
            // never in a cache a lease was taken on, which is this
            // account's.
            atomos_cache::marked_used(&file, &kept)?;
            // From the file that was held to the hash, not from its name
            // again: what is handed over is what was checked.
            hand(&handed, |target| clone(&mut file, target))?;
            Ok(None)
        } else {
            let bytes =
                download(&package.url, package.size).map_err(|source| Error::Unfetched {
                    url: package.url.clone(),
                    source,
                })?;
            if bytes.len() as u64 != package.size
                || crate::manifest::digest(&bytes) != package.sha256
            {
                return Err(Error::NotNamed {
                    url: package.url.clone(),
                });
            }
            self.keep(&kept, &bytes)?;
            hand(&handed, |target| std::io::Write::write_all(target, &bytes))?;
            tracing::debug!("fetched {}: {} bytes", package.url, bytes.len());
            Ok(Some(bytes.len() as u64))
        }
    }

    /// Write `bytes` as `kept`, whole or not at all: to a file beside it
    /// whose name starts with a dot -- which nothing counts or hands over --
    /// then over it.
    fn keep(&self, kept: &Path, bytes: &[u8]) -> Result<(), Error> {
        let io = |path: &Path| {
            let path = path.to_owned();
            move |source| Error::Io { path, source }
        };
        std::fs::create_dir_all(&self.directory).map_err(io(&self.directory))?;
        let fresh = self.directory.join(format!(
            ".{}.{}.{}.atomos",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed),
            kept.file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
        ));
        std::fs::write(&fresh, bytes)
            .and_then(|()| std::fs::rename(&fresh, kept))
            .map_err(|source| {
                let _ = std::fs::remove_file(&fresh);
                Error::Io {
                    path: kept.to_owned(),
                    source,
                }
            })
    }
}

/// Whether a package's hash and file name can name files: sixty-four
/// lower-case hexadecimal digits, and a `.deb` name with no directory in it.
fn nameable(package: &Package) -> bool {
    package.sha256.len() == 64
        && package
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && !package.file.contains('/')
        && package.file.len() > ENDING.len()
        && package.file.ends_with(ENDING)
        && !package.file.starts_with('.')
}

/// The file at `kept`, opened, if it is the package: a file itself rather
/// than a link to one -- nothing in the pool is followed anywhere -- its
/// size, then its hash, read through the hash rather than into memory.
fn held(kept: &Path, package: &Package) -> Option<std::fs::File> {
    let mut file = rustix::fs::open(
        kept,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() != package.size {
        return None;
    }
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    std::io::copy(&mut file, &mut hasher).ok()?;
    (hex::encode(hasher.finish()) == package.sha256).then_some(file)
}

/// Put a package at `handed`, a file of this build's own, written by `fill`.
/// A file there already is replaced; a directory is not taken away.
///
/// Never a second name for the pool's file: the programs that read `handed`
/// own what they see, and through a link one build's program -- a maintainer
/// script -- could change the file every other build is handed next, in the
/// time between apt holding it to its hash and dpkg unpacking it.
fn hand(
    handed: &Path,
    fill: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<(), Error> {
    let io = |source| Error::Io {
        path: handed.to_owned(),
        source,
    };
    match std::fs::symlink_metadata(handed) {
        Ok(_) => std::fs::remove_file(handed).map_err(io)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io(error)),
    }
    let mut written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(handed)
        .map_err(io)?;
    fill(&mut written).map_err(|source| {
        let _ = std::fs::remove_file(handed);
        io(source)
    })
}

/// Copy `source` into `target`: a clone sharing its blocks where the
/// filesystem keeps blocks shared until one side writes (ZFS, Btrfs, XFS),
/// which costs nothing and leaves the source as it is when the copy is
/// written to; read through and written out where it cannot.
fn clone(source: &mut std::fs::File, target: &mut std::fs::File) -> std::io::Result<()> {
    if rustix::fs::ioctl_ficlone(&*target, &*source).is_err() {
        std::io::Seek::rewind(source)?;
        std::io::copy(source, target)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{ALONE, CONNECTIONS, DIRECTORY, ENDING, Error, Handed, Package, Pool, clone, hand};
    use crate::manifest::digest;
    use crate::upstream::Unfetched;

    fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-pool-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    fn package(name: &str, bytes: &[u8]) -> Package {
        Package {
            url: format!("http://archive/debian/pool/main/{name}_1_amd64.deb"),
            file: format!("{name}_1_amd64.deb"),
            sha256: digest(bytes),
            size: bytes.len() as u64,
        }
    }

    /// What the archive serves: each package's bytes by its address, and
    /// every address asked.
    struct Archive {
        served: Vec<(String, Vec<u8>)>,
        asked: Mutex<Vec<String>>,
    }

    impl Archive {
        fn serving(packages: &[(&Package, &[u8])]) -> Self {
            Self {
                served: packages
                    .iter()
                    .map(|(package, bytes)| (package.url.clone(), bytes.to_vec()))
                    .collect(),
                asked: Mutex::new(Vec::new()),
            }
        }

        fn download(&self, url: &str, _: u64) -> Result<Vec<u8>, Unfetched> {
            self.asked
                .lock()
                .expect("held by nobody")
                .push(url.to_owned());
            self.served
                .iter()
                .find(|(served, _)| served == url)
                .map(|(_, bytes)| bytes.clone())
                .ok_or_else(|| Unfetched::Unrecorded {
                    url: url.to_owned(),
                })
        }

        fn asked(&self) -> Vec<String> {
            let mut asked = self.asked.lock().expect("held by nobody").clone();
            asked.sort();
            asked
        }
    }

    #[test]
    fn a_package_is_fetched_once_kept_by_its_hash_and_handed_over_by_its_name() {
        let temporary = directory("once");
        let (pool, archives) = (temporary.path().join(DIRECTORY), temporary.path().join("a"));
        std::fs::create_dir(&archives).expect("apt's archives");
        let libc = package("libc6", b"a library");
        let archive = Archive::serving(&[(&libc, b"a library")]);
        let download = |url: &str, size: u64| archive.download(url, size);
        let handed = Pool::at(&pool)
            .hand_over(std::slice::from_ref(&libc), &download, &archives)
            .expect("handed over");
        assert_eq!(
            handed,
            Handed {
                fetched: 1,
                bytes: 9,
                kept: 0
            }
        );
        let kept = pool.join(format!("{}{ENDING}", libc.sha256));
        assert_eq!(std::fs::read(&kept).expect("kept"), b"a library");
        let given = archives.join("libc6_1_amd64.deb");
        assert_eq!(std::fs::read(&given).expect("handed over"), b"a library");
        // A file of the build's own: what a program writes there is not the
        // pool's, and is not what the next build is handed.
        assert!(!same_file(&kept, &given));
        std::fs::write(&given, b"a librarz").expect("written over");
        assert_eq!(std::fs::read(&kept).expect("kept"), b"a library");

        // Last used long ago, as far as its time says.
        let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&kept).expect("kept"));
        std::fs::File::open(&kept)
            .and_then(|file| file.set_modified(std::time::UNIX_EPOCH))
            .expect("its time set back");

        // Again, into the same archives and into another: nothing is fetched.
        let other = temporary.path().join("b");
        std::fs::create_dir(&other).expect("another build's archives");
        for archives in [&archives, &other] {
            let handed = Pool::at(&pool)
                .hand_over(std::slice::from_ref(&libc), &download, archives)
                .expect("handed over again");
            assert_eq!(
                handed,
                Handed {
                    fetched: 0,
                    bytes: 0,
                    kept: 1
                }
            );
        }
        assert_eq!(archive.asked(), std::slice::from_ref(&libc.url));
        // The very file the first fetch kept, not one put in its place again:
        // only its time is marked, so that what was used last goes last from
        // a full cache (Q-213).
        let used = std::fs::metadata(&kept).expect("kept");
        assert_eq!(std::os::unix::fs::MetadataExt::ino(&used), inode);
        assert!(used.modified().expect("a time") > std::time::UNIX_EPOCH);
        for archives in [&archives, &other] {
            assert_eq!(
                std::fs::read(archives.join("libc6_1_amd64.deb")).expect("handed over"),
                b"a library"
            );
        }
        // Nothing is left beside the file it was written as.
        assert_eq!(std::fs::read_dir(&pool).expect("the pool").count(), 1);
    }

    #[test]
    fn a_kept_file_that_is_not_its_package_is_fetched_again() {
        let temporary = directory("again");
        let (pool, archives) = (temporary.path().join(DIRECTORY), temporary.path().join("a"));
        std::fs::create_dir_all(&pool).expect("the pool");
        std::fs::create_dir(&archives).expect("apt's archives");
        let libc = package("libc6", b"a library");
        let kept = pool.join(format!("{}{ENDING}", libc.sha256));
        let archive = Archive::serving(&[(&libc, b"a library")]);
        let download = |url: &str, size: u64| archive.download(url, size);
        // As large and other bytes, then shorter: each fetched again.
        for wrong in [&b"a librarz"[..], b"a lib"] {
            std::fs::write(&kept, wrong).expect("a file gone bad");
            Pool::at(&pool)
                .hand_over(std::slice::from_ref(&libc), &download, &archives)
                .expect("handed over");
            assert_eq!(std::fs::read(&kept).expect("kept"), b"a library");
        }
        // A link where the file should be, even to the right bytes, is not
        // followed: fetched again, and the link replaced by the file.
        let outside = temporary.path().join("outside.deb");
        std::fs::write(&outside, b"a library").expect("the right bytes elsewhere");
        std::fs::remove_file(&kept).expect("taken away");
        std::os::unix::fs::symlink(&outside, &kept).expect("a link in its place");
        Pool::at(&pool)
            .hand_over(std::slice::from_ref(&libc), &download, &archives)
            .expect("handed over");
        assert!(
            std::fs::symlink_metadata(&kept)
                .expect("there")
                .file_type()
                .is_file()
        );
        assert!(!same_file(&kept, &outside));
        assert_eq!(archive.asked().len(), 3);
        // And what apt finds under the name is the package, not what was
        // there before.
        assert_eq!(
            std::fs::read(archives.join("libc6_1_amd64.deb")).expect("handed over"),
            b"a library"
        );
    }

    #[test]
    fn several_packages_are_fetched_at_once_and_each_handed_over() {
        let temporary = directory("several");
        let (pool, archives) = (temporary.path().join(DIRECTORY), temporary.path().join("a"));
        std::fs::create_dir(&archives).expect("apt's archives");
        let contents: Vec<Vec<u8>> = (0..CONNECTIONS * 3)
            .map(|index| vec![u8::try_from(index).expect("small"); index + 1])
            .collect();
        let packages: Vec<Package> = contents
            .iter()
            .enumerate()
            .map(|(index, bytes)| package(&format!("p{index}"), bytes))
            .collect();
        let served: Vec<(&Package, &[u8])> = packages
            .iter()
            .zip(&contents)
            .map(|(package, bytes)| (package, bytes.as_slice()))
            .collect();
        let archive = Archive::serving(&served);
        // How many are fetched at the same moment, at most: more than one,
        // and never more than the connections a build opens.
        let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let download = |url: &str, size: u64| {
            let at_once = now.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(at_once, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(5));
            now.fetch_sub(1, Ordering::SeqCst);
            archive.download(url, size)
        };
        let handed = Pool::at(&pool)
            .hand_over(&packages, &download, &archives)
            .expect("handed over");
        assert_eq!(handed.fetched, packages.len());
        assert_eq!(
            handed.bytes,
            contents.iter().map(|bytes| bytes.len() as u64).sum::<u64>()
        );
        let most = most.load(Ordering::SeqCst);
        assert!((2..=CONNECTIONS).contains(&most), "{most} at once");
        for (package, bytes) in packages.iter().zip(&contents) {
            assert_eq!(
                &std::fs::read(archives.join(&package.file)).expect("handed over"),
                bytes
            );
        }
    }

    #[test]
    fn a_large_package_is_fetched_alone_before_the_small_ones() {
        let temporary = directory("alone");
        let (pool, archives) = (temporary.path().join(DIRECTORY), temporary.path().join("a"));
        std::fs::create_dir(&archives).expect("apt's archives");
        let large = vec![7u8; usize::try_from(ALONE).expect("small enough")];
        let contents: Vec<Vec<u8>> = (0..CONNECTIONS * 2)
            .map(|index| vec![u8::try_from(index).expect("small"); 3])
            .chain(std::iter::once(large))
            .collect();
        // The large one last in the order given, so that its being fetched
        // first is the pool's doing.
        let packages: Vec<Package> = contents
            .iter()
            .enumerate()
            .map(|(index, bytes)| package(&format!("p{index}"), bytes))
            .collect();
        let served: Vec<(&Package, &[u8])> = packages
            .iter()
            .zip(&contents)
            .map(|(package, bytes)| (package, bytes.as_slice()))
            .collect();
        let archive = Archive::serving(&served);
        let now = AtomicUsize::new(0);
        // Every fetch, in the order it started, with how many ran beside it.
        let started: Mutex<Vec<(String, usize)>> = Mutex::new(Vec::new());
        let download = |url: &str, size: u64| {
            let beside = now.fetch_add(1, Ordering::SeqCst);
            started
                .lock()
                .expect("held by nobody")
                .push((url.to_owned(), beside));
            std::thread::sleep(std::time::Duration::from_millis(5));
            now.fetch_sub(1, Ordering::SeqCst);
            archive.download(url, size)
        };
        Pool::at(&pool)
            .hand_over(&packages, &download, &archives)
            .expect("handed over");
        let started = started.into_inner().expect("held by nobody");
        assert_eq!(started.len(), packages.len());
        let large = packages.last().expect("the large one");
        assert_eq!(
            started.first(),
            Some(&(large.url.clone(), 0)),
            "the large one first, and nothing beside it: {started:?}"
        );
        assert!(
            started.iter().any(|(_, beside)| *beside > 0),
            "the small ones at once: {started:?}"
        );
    }

    #[test]
    fn the_first_package_that_cannot_be_had_is_the_answer_and_nothing_wrong_is_kept() {
        let temporary = directory("refused");
        let (pool, archives) = (temporary.path().join(DIRECTORY), temporary.path().join("a"));
        std::fs::create_dir(&archives).expect("apt's archives");
        let good = package("good", b"good bytes");
        let forged = package("forged", b"what the index names");
        let missing = package("missing", b"nowhere");
        let archive = Archive::serving(&[(&good, b"good bytes"), (&forged, b"something else")]);
        let download = |url: &str, size: u64| archive.download(url, size);
        let refused = |packages: &[Package]| {
            Pool::at(&pool)
                .hand_over(packages, &download, &archives)
                .expect_err("refused")
        };
        let said = refused(&[good.clone(), forged.clone(), missing.clone()]);
        assert!(
            matches!(&said, Error::NotNamed { url } if *url == forged.url),
            "{said:?}"
        );
        assert!(said.to_string().contains("is not the file the index"));
        assert!(!pool.join(format!("{}{ENDING}", forged.sha256)).exists());
        assert!(!archives.join(&forged.file).exists());
        let said = refused(std::slice::from_ref(&missing));
        assert!(
            matches!(&said, Error::Unfetched { url, .. } if *url == missing.url),
            "{said:?}"
        );
        assert_eq!(
            said.to_string(),
            format!("{} could not be fetched", missing.url)
        );
        // As large as named, and other bytes.
        let short = Package {
            size: 4,
            ..good.clone()
        };
        assert!(matches!(refused(&[short]), Error::NotNamed { .. }));
        // Nothing asked for, nothing done.
        assert_eq!(
            Pool::at(&pool)
                .hand_over(&[], &download, &archives)
                .expect("nothing to do"),
            Handed::default()
        );
    }

    #[test]
    fn a_hash_or_a_name_that_could_leave_its_directory_is_refused_before_it_is_fetched() {
        let temporary = directory("unnameable");
        let (pool, archives) = (temporary.path().join(DIRECTORY), temporary.path().join("a"));
        std::fs::create_dir(&archives).expect("apt's archives");
        let good = package("good", b"good bytes");
        let archive = Archive::serving(&[(&good, b"good bytes")]);
        let download = |url: &str, size: u64| archive.download(url, size);
        for wrong in [
            Package {
                sha256: "../".repeat(21) + "a",
                ..good.clone()
            },
            Package {
                sha256: good.sha256.to_uppercase(),
                ..good.clone()
            },
            Package {
                sha256: good.sha256[1..].to_owned(),
                ..good.clone()
            },
            Package {
                file: "../escaped.deb".to_owned(),
                ..good.clone()
            },
            Package {
                file: ".deb".to_owned(),
                ..good.clone()
            },
            Package {
                file: ".hidden_1_amd64.deb".to_owned(),
                ..good.clone()
            },
            Package {
                file: "good_1_amd64.tar".to_owned(),
                ..good.clone()
            },
        ] {
            let said = Pool::at(&pool)
                .hand_over(std::slice::from_ref(&wrong), &download, &archives)
                .expect_err("refused");
            assert!(matches!(said, Error::Unnameable { .. }), "{wrong:?}");
            assert!(said.to_string().contains("cannot be a file of the pool"));
        }
        assert_eq!(archive.asked(), Vec::<String>::new(), "nothing fetched");
    }

    #[test]
    fn a_pool_or_archives_that_cannot_be_written_names_the_path() {
        use std::os::unix::fs::PermissionsExt as _;

        let temporary = directory("unwritable");
        let good = package("good", b"good bytes");
        let archive = Archive::serving(&[(&good, b"good bytes")]);
        let download = |url: &str, size: u64| archive.download(url, size);
        // A pool where a file is.
        let blocked = temporary.path().join("blocked");
        std::fs::write(&blocked, b"").expect("a file");
        let archives = temporary.path().join("a");
        std::fs::create_dir(&archives).expect("apt's archives");
        let said = Pool::at(&blocked)
            .hand_over(std::slice::from_ref(&good), &download, &archives)
            .expect_err("refused");
        assert!(
            matches!(&said, Error::Io { path, .. } if *path == blocked),
            "{said:?}"
        );
        // A pool nothing may be written into.
        let closed = temporary.path().join("closed");
        std::fs::create_dir(&closed).expect("the pool");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500)).expect("closed");
        let said = Pool::at(&closed)
            .hand_over(std::slice::from_ref(&good), &download, &archives)
            .expect_err("refused");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700))
            .expect("open again");
        let kept = closed.join(format!("{}{ENDING}", good.sha256));
        assert!(
            matches!(&said, Error::Io { path, .. } if *path == kept),
            "{said:?}"
        );
        assert_eq!(said.to_string(), kept.display().to_string());
        assert_eq!(std::fs::read_dir(&closed).expect("the pool").count(), 0);
        // Archives that are not there.
        let pool = temporary.path().join(DIRECTORY);
        let said = Pool::at(&pool)
            .hand_over(
                std::slice::from_ref(&good),
                &download,
                &temporary.path().join("gone"),
            )
            .expect_err("refused");
        assert!(matches!(&said, Error::Io { .. }), "{said:?}");
    }

    #[test]
    fn what_is_in_the_way_goes_and_what_is_handed_over_is_the_builds_own() {
        use std::os::unix::fs::PermissionsExt as _;

        let temporary = directory("hand");
        let kept = temporary.path().join("kept.deb");
        std::fs::write(&kept, b"the package").expect("kept");
        let copy = |handed: &Path| {
            let mut file = std::fs::File::open(&kept).expect("kept");
            hand(handed, |target| clone(&mut file, target))
        };
        // Something else under the name: replaced, by a file of its own.
        let handed = temporary.path().join("handed.deb");
        std::fs::write(&handed, b"another").expect("in the way");
        copy(&handed).expect("handed over");
        assert_eq!(std::fs::read(&handed).expect("there"), b"the package");
        assert!(!same_file(&kept, &handed));
        // A link under the name goes, and what it led to stays as it was.
        let led = temporary.path().join("led.deb");
        std::fs::write(&led, b"elsewhere").expect("elsewhere");
        std::fs::remove_file(&handed).expect("taken away");
        std::os::unix::fs::symlink(&led, &handed).expect("a link in its place");
        copy(&handed).expect("handed over");
        assert!(
            std::fs::symlink_metadata(&handed)
                .expect("there")
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read(&led).expect("there"), b"elsewhere");
        // A directory under the name is not taken away.
        let directory = temporary.path().join("directory.deb");
        std::fs::create_dir(&directory).expect("a directory");
        assert!(matches!(copy(&directory), Err(Error::Io { .. })));
        // Where it cannot be looked at, it says so.
        let closed = temporary.path().join("closed");
        std::fs::create_dir(&closed).expect("a directory");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let refused = copy(&closed.join("handed.deb"));
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700))
            .expect("open again");
        assert!(matches!(refused, Err(Error::Io { .. })), "{refused:?}");
        // What could not be written whole is not left behind.
        let failed = temporary.path().join("failed.deb");
        let said = hand(&failed, |_| Err(std::io::Error::other("the disk is full")));
        assert!(
            matches!(&said, Err(Error::Io { path, .. }) if *path == failed),
            "{said:?}"
        );
        assert!(!failed.exists());
        // From a file that cannot share its blocks -- /proc's never can -- it
        // is read through and written out.
        let mut stat = std::fs::File::open("/proc/self/stat").expect("/proc/self/stat");
        let copied = temporary.path().join("copied");
        hand(&copied, |target| clone(&mut stat, target)).expect("copied");
        // This process's own line: its id first, then its name in brackets.
        assert!(
            std::fs::read(&copied)
                .expect("copied")
                .starts_with(format!("{} (", std::process::id()).as_bytes())
        );
    }

    fn same_file(one: &Path, other: &Path) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        let (one, other) = (
            std::fs::metadata(one).expect("there"),
            std::fs::metadata(other).expect("there"),
        );
        one.dev() == other.dev() && one.ino() == other.ino()
    }
}
