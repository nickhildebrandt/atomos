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
//! change under every other build. What is not here yet is fetched into it by
//! the invocation's one fetch scheduler ([`atomos_oci::fetch`]) -- most of it
//! asked for before the first step ([`Fetcher::ahead`]), so that a step finds its
//! files there -- streamed into the pool and held to its hash on the way.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_cache::places::POOL_ENDING;
use atomos_oci::fetch::Wanted;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::upstream::Unfetched;

/// The directory, inside the package cache, the pool is.
pub const DIRECTORY: &str = "pool";

atomos_error::error! {
    /// Why a package could not be handed over.
    #[derive(Debug)]
    pub enum Error {
        /// It could not be fetched.
        #[error("{path} could not be fetched")]
        Unfetched {
            /// Its path below the archives' root.
            path: String,
            /// Why not.
            #[source]
            source: Unfetched,
        },
        /// What was fetched is not the file the verified index names.
        #[error("{path} is not the file the index this build verified names")]
        NotNamed {
            /// Its path below the archives' root.
            path: String,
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
}

/// One package a step's programs are about to install from, as the index
/// this build verified names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Where the archive has it, below the root of Debian's archives.
    pub path: String,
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

/// What has a file of the pool in its place: the invocation's fetch
/// scheduler, through where the build takes its files from
/// ([`crate::recorded::Taken`]) -- or a function that answers a file's
/// bytes, a source that is no network, as a test's archive is.
pub trait Fetcher: Sync {
    /// Start fetching `wanted` ahead of need, and return at once.
    fn ahead(&self, wanted: Vec<Wanted>);

    /// The file `wanted` names, in its place and opened: fetched first
    /// where it is not there, held to its size and its SHA-256 either way.
    ///
    /// # Errors
    ///
    /// Why it could not be had, or what came is not it.
    fn have(&self, wanted: &Wanted) -> Result<File, Unfetched>;

    /// `exchange` asked, and its answer handed to `read` as it arrives
    /// ([`atomos_oci::fetch::Fetcher::exchange`]): one object of a Git
    /// repository by Git's protocol ([`crate::git_object`]). A source that
    /// is no network asks nothing.
    ///
    /// # Errors
    ///
    /// Why it was not answered, or `read` refused what came; for a source
    /// that is no network, that it reaches no repository.
    fn exchange(
        &self,
        exchange: &atomos_oci::fetch::Exchange<'_>,
        _read: &mut dyn FnMut(&mut dyn std::io::Read) -> Result<(), std::io::Error>,
    ) -> Result<(), Unfetched> {
        Err(Unfetched::Archive(atomos_oci::fetch::Error::Unfetched {
            url: exchange.url.to_owned(),
            why: "this build's files come from no network, and it reaches no repository".to_owned(),
        }))
    }
}

impl Fetcher for atomos_oci::fetch::Fetcher {
    fn ahead(&self, wanted: Vec<Wanted>) {
        atomos_oci::fetch::Fetcher::ahead(self, wanted);
    }

    fn have(&self, wanted: &Wanted) -> Result<File, Unfetched> {
        atomos_oci::fetch::Fetcher::have(self, wanted).map_err(Unfetched::from)
    }

    fn exchange(
        &self,
        exchange: &atomos_oci::fetch::Exchange<'_>,
        read: &mut dyn FnMut(&mut dyn std::io::Read) -> Result<(), std::io::Error>,
    ) -> Result<(), Unfetched> {
        atomos_oci::fetch::Fetcher::exchange(self, exchange, read).map_err(Unfetched::from)
    }
}

/// A function answering the bytes at an address of at most a size: what is
/// asked for ahead is had when it is waited for, each of its places asked in
/// turn as the scheduler asks them, and what it answers is held to the
/// file's size and hash before it is kept.
impl<F> Fetcher for F
where
    F: Fn(&str, u64) -> Result<Vec<u8>, Unfetched> + Sync,
{
    fn ahead(&self, _: Vec<Wanted>) {}

    fn have(&self, wanted: &Wanted) -> Result<File, Unfetched> {
        if let Some(file) = held(&wanted.into, &wanted.sha256, wanted.size) {
            return Ok(file);
        }
        let (url, bytes) = answered(self, wanted)?;
        let found = crate::manifest::digest(&bytes);
        if bytes.len() as u64 != wanted.size || found != wanted.sha256 {
            return Err(Unfetched::Archive(atomos_oci::fetch::Error::NotNamed {
                url,
                why: format!("its SHA-256 is {found}, not {}", wanted.sha256),
            }));
        }
        let io = |source: std::io::Error| {
            Unfetched::Archive(atomos_oci::fetch::Error::Io {
                path: wanted.into.clone(),
                source: std::sync::Arc::new(source),
            })
        };
        wanted
            .into
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .map_err(io)?;
        replace(
            &wanted.into,
            Attributes::mode(0o644),
            Existing::Replaced,
            |mut file| file.write_all(&bytes),
        )
        .map_err(io)?;
        File::open(&wanted.into).map_err(io)
    }
}

/// The bytes the first of `wanted`'s places answers with, and that place:
/// a place that has not got it hands it to the next, and where none has, each
/// is named.
fn answered(
    answering: &(impl Fn(&str, u64) -> Result<Vec<u8>, Unfetched> + ?Sized),
    wanted: &Wanted,
) -> Result<(String, Vec<u8>), Unfetched> {
    let mut tried = Vec::new();
    for url in &wanted.sources {
        match answering(url, wanted.size) {
            Ok(bytes) => return Ok((url.clone(), bytes)),
            Err(Unfetched::Archive(missing)) if missing.absent() => tried.push(missing),
            Err(other) => return Err(other),
        }
    }
    Err(Unfetched::Archive(match tried.len() {
        1 => tried.remove(0),
        _ => atomos_oci::fetch::Error::Nowhere { tried },
    }))
}

/// What `packages` will be, wanted into the pool at `directory`, each
/// needed by `need`: what a build asks for ahead of its steps.
#[must_use]
pub fn wanted(packages: &[Package], directory: &Path, need: u32) -> Vec<Wanted> {
    packages
        .iter()
        .filter(|package| nameable(package))
        .map(|package| Wanted {
            sources: vec![package.path.clone()],
            sha256: package.sha256.clone(),
            size: package.size,
            into: directory.join(format!("{}{POOL_ENDING}", package.sha256)),
            need,
        })
        .collect()
}

/// The pool, on a directory.
#[derive(Debug, Clone)]
pub struct Pool {
    directory: PathBuf,
}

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
    /// by: had from `fetcher` -- fetched where the pool has not got it, all
    /// of them at once, and held to its hash.
    ///
    /// # Errors
    ///
    /// Of the packages that could not be had or handed over, the first in
    /// the order given -- one whose name cannot be a file's before anything
    /// is fetched.
    pub fn hand_over(
        &self,
        packages: &[Package],
        fetcher: &dyn Fetcher,
        archives: &Path,
    ) -> Result<Handed, Error> {
        if let Some(package) = packages.iter().find(|package| !nameable(package)) {
            return Err(Error::Unnameable {
                file: package.file.clone(),
                sha256: package.sha256.clone(),
            });
        }
        let wanted = wanted(packages, &self.directory, 0);
        let mut handed = Handed::default();
        for one in &wanted {
            if present(&one.into, one.size) {
                handed.kept += 1;
            } else {
                handed.fetched += 1;
                handed.bytes += one.size;
            }
        }
        fetcher.ahead(wanted.clone());
        for (package, one) in packages.iter().zip(&wanted) {
            let mut file = fetcher.have(one).map_err(|source| match source {
                Unfetched::Archive(atomos_oci::fetch::Error::NotNamed { .. }) => Error::NotNamed {
                    path: package.path.clone(),
                },
                source => Error::Unfetched {
                    path: package.path.clone(),
                    source,
                },
            })?;
            // Used now: what keeps a collection beside the build from
            // taking it, and the last of them to go under a cap. One that
            // cannot be marked is an error, never handed over unmarked --
            // never in a cache a lease was taken on, which is this
            // account's.
            atomos_cache::marked_used(&file, &one.into)?;
            // From the file that was held to the hash, not from its name
            // again: what is handed over is what was checked.
            hand(&archives.join(&package.file), |target| {
                clone(&mut file, target)
            })?;
        }
        Ok(handed)
    }
}

/// Whether a file of `size` bytes is at `path`: what a package asked for
/// ahead is not fetched for. Its hash is held when it is had.
fn present(path: &Path, size: u64) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == size)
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
        && package.file.len() > POOL_ENDING.len()
        && package.file.ends_with(POOL_ENDING)
        && !package.file.starts_with('.')
}

/// The file at `kept`, opened, if it is the file of `size` bytes and the
/// SHA-256 `sha256`: a file itself rather than a link to one -- nothing in
/// the pool is followed anywhere -- its size, then its hash, read through
/// the hash rather than into memory.
fn held(kept: &Path, sha256: &str, size: u64) -> Option<File> {
    let mut file = atomos_syscall::fs::open(
        kept,
        atomos_syscall::fs::OFlags::RDONLY | atomos_syscall::fs::OFlags::NOFOLLOW,
        atomos_syscall::fs::Mode::empty(),
    )
    .map(File::from)
    .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() != size {
        return None;
    }
    let found = crate::manifest::digest_of(&mut file).ok()?;
    std::io::Seek::rewind(&mut file).ok()?;
    (found == sha256).then_some(file)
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
    fill: impl FnOnce(&mut std::fs::File) -> Result<(), std::io::Error>,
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
/// filesystem keeps blocks shared until one side writes (Btrfs, XFS, and
/// ZFS where its block cloning is on -- an atomos machine turns it off,
/// Q-510 as amended), which costs nothing and leaves the source as it is
/// when the copy is written to; read through and written out where it
/// cannot.
fn clone(source: &mut std::fs::File, target: &mut std::fs::File) -> Result<(), std::io::Error> {
    if atomos_syscall::fs::ioctl_ficlone(&*target, &*source).is_err() {
        std::io::Seek::rewind(source)?;
        std::io::copy(source, target)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;

    use atomos_cache::places::POOL_ENDING;
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};

    use super::{DIRECTORY, Error, Handed, Package, Pool, clone, hand};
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
            path: format!("debian/pool/main/{name}_1_amd64.deb"),
            file: format!("{name}_1_amd64.deb"),
            sha256: digest(bytes),
            size: bytes.len() as u64,
        }
    }

    /// What the archive serves: each package's bytes by its path below the
    /// archives' root, and every path asked.
    struct Archive {
        served: Vec<(String, Vec<u8>)>,
        asked: Mutex<Vec<String>>,
    }

    impl Archive {
        fn serving(packages: &[(&Package, &[u8])]) -> Self {
            Self {
                served: packages
                    .iter()
                    .map(|(package, bytes)| (package.path.clone(), bytes.to_vec()))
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
                    path: url.to_owned(),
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
        let kept = pool.join(format!("{}{POOL_ENDING}", libc.sha256));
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
        assert_eq!(archive.asked(), std::slice::from_ref(&libc.path));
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
        let kept = pool.join(format!("{}{POOL_ENDING}", libc.sha256));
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
    fn a_steps_packages_are_fetched_at_once_by_the_scheduler_and_each_handed_over() {
        use atomos_testkit::hosted::{Fault, Hosted};

        let temporary = directory("several");
        let (pool, archives) = (temporary.path().join(DIRECTORY), temporary.path().join("a"));
        std::fs::create_dir(&archives).expect("apt's archives");
        let host = Hosted::start();
        let contents: Vec<Vec<u8>> = (0..12u8)
            .map(|index| vec![index; usize::from(index) * 1000 + 1])
            .collect();
        let packages: Vec<Package> = contents
            .iter()
            .enumerate()
            .map(|(index, bytes)| {
                let path = format!("/debian/pool/main/p{index}_1_amd64.deb");
                host.host(&path, bytes.clone(), Fault::default());
                package(&format!("p{index}"), bytes)
            })
            .collect();
        // Through the build machine's mirror, as a build takes them: each
        // package's path placed below its base.
        let origin = crate::recorded::Origin::Archive(
            crate::mirror::Mirrors::network().named("debian", &host.url("/debian")),
        );
        let scheduler = atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority));
        let fetcher = crate::recorded::Taken::new(None, &origin, &scheduler);
        let handed = Pool::at(&pool)
            .hand_over(&packages, &fetcher, &archives)
            .expect("handed over");
        assert_eq!(handed.fetched, packages.len());
        assert_eq!(
            handed.bytes,
            contents.iter().map(|bytes| bytes.len() as u64).sum::<u64>()
        );
        assert!(host.most_open() > 1, "one at a time");
        for (package, bytes) in packages.iter().zip(&contents) {
            assert_eq!(
                &std::fs::read(archives.join(&package.file)).expect("handed over"),
                bytes
            );
            assert_eq!(
                &std::fs::read(pool.join(format!("{}{POOL_ENDING}", package.sha256)))
                    .expect("kept"),
                bytes
            );
        }
        // Again: nothing fetched, each held to its hash where it is.
        let asked = host.heard().len();
        let handed = Pool::at(&pool)
            .hand_over(&packages, &fetcher, &archives)
            .expect("handed over again");
        assert_eq!(handed.kept, packages.len());
        assert_eq!(host.heard().len(), asked);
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
            matches!(&said, Error::NotNamed { path } if *path == forged.path),
            "{said:?}"
        );
        assert!(said.to_string().contains("is not the file the index"));
        assert!(
            !pool
                .join(format!("{}{POOL_ENDING}", forged.sha256))
                .exists()
        );
        assert!(!archives.join(&forged.file).exists());
        let said = refused(std::slice::from_ref(&missing));
        assert!(
            matches!(&said, Error::Unfetched { path, .. } if *path == missing.path),
            "{said:?}"
        );
        assert_eq!(
            said.to_string(),
            format!("{} could not be fetched", missing.path)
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
    fn a_package_no_place_has_names_every_place_asked_and_a_failure_ends_the_asking() {
        use super::Fetcher as _;

        let temporary = directory("nowhere");
        let asked = Mutex::new(Vec::new());
        let missing = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
            asked.lock().expect("held by nobody").push(url.to_owned());
            Err(Unfetched::Archive(atomos_oci::fetch::Error::Refused {
                url: url.to_owned(),
                status: if url.ends_with("/gone") { 410 } else { 404 },
            }))
        };
        let wanted = atomos_oci::fetch::Wanted {
            sources: vec![
                "http://first/gone".to_owned(),
                "http://second/missing".to_owned(),
            ],
            sha256: digest(b"nowhere"),
            size: 7,
            into: temporary.path().join("pool/nowhere.deb"),
            need: 0,
        };
        let said = missing.have(&wanted).expect_err("no place has it");
        assert!(
            matches!(&said, Unfetched::Archive(atomos_oci::fetch::Error::Nowhere { tried }) if tried.len() == 2),
            "{said:?}"
        );
        assert_eq!(
            *asked.lock().expect("held by nobody"),
            ["http://first/gone", "http://second/missing"]
        );
        assert!(!wanted.into.exists());
        // A place that fails otherwise is the answer: the next is not asked.
        let broken = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
            Err(Unfetched::Unrecorded {
                path: url.to_owned(),
            })
        };
        assert!(matches!(
            broken.have(&wanted),
            Err(Unfetched::Unrecorded { path }) if path == "http://first/gone"
        ));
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
        // A pool where a file is: the package could not be kept, named by
        // where.
        let blocked = temporary.path().join("blocked");
        std::fs::write(&blocked, b"").expect("a file");
        let archives = temporary.path().join("a");
        std::fs::create_dir(&archives).expect("apt's archives");
        let said = Pool::at(&blocked)
            .hand_over(std::slice::from_ref(&good), &download, &archives)
            .expect_err("refused");
        assert!(
            matches!(&said, Error::Unfetched { path, .. } if *path == good.path),
            "{said:?}"
        );
        assert!(
            atomos_error::said(&said).contains(&blocked.display().to_string()),
            "{said:?}"
        );
        // A pool nothing may be written into: the same, and nothing left in it.
        let closed = temporary.path().join("closed");
        std::fs::create_dir(&closed).expect("the pool");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the pool it just made"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500)).expect("closed");
        let said = Pool::at(&closed)
            .hand_over(std::slice::from_ref(&good), &download, &archives)
            .expect_err("refused");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own pool again for cleanup"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700))
            .expect("open again");
        let kept = closed.join(format!("{}{POOL_ENDING}", good.sha256));
        assert!(
            atomos_error::said(&said).contains(&kept.display().to_string()),
            "{said:?}"
        );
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
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the directory it just made"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let refused = copy(&closed.join("handed.deb"));
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own directory again for cleanup"
        )]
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
