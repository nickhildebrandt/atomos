// SPDX-License-Identifier: Apache-2.0

//! A project's dependencies, supplied to its command before it runs without
//! a network ([decision 0326] point 21 and "The network", roadmap M15.92):
//! read from the lock its ecosystem's own tool wrote, each entry fetched by
//! atomos outside the build through the one cache, and laid in the form
//! that tool reads offline.
//!
//! - **Pinned** ([`atomos_ecosystem`]): every entry of the lock a download
//!   over HTTPS from the registry or a host the project declares, held to a
//!   SHA-512 or SHA-256, or Go's `h1:` -- or the lock refused, naming every
//!   entry that is not. No lock, no build: the person lists nothing by hand.
//! - **Fetched** ([`Cache::download`]): the one way a file of a known pin
//!   comes into a build (Q-307), kept in the blob store by it and held to it
//!   on every read, fetched by its address where the store has it not -- a
//!   few at once, since a lock holds hundreds -- and each file once, however
//!   many entries of the lock name it.
//! - **Laid** in the form the ecosystem's tool reads offline, whole or not
//!   at all, never over what is there:
//!   - [`npm`]: npm's cache's content store, where npm finds a package by
//!     the hash its lock names it by (`npm ci --offline`);
//!   - [`cargo`]: Cargo's directory source and the home that names it,
//!     each crate unpacked beside the checksum Cargo holds the lock's to,
//!     shown to the command read-only (`cargo build --locked --offline`);
//!   - [`go`]: a module proxy's files, which `go` reads by `GOPROXY`, and
//!     holds what it unpacks to `go.sum`.
//! - **Said**: the environment the command runs in keeps each tool offline
//!   and npm's install scripts off ([`npm_environment`],
//!   [`cargo_environment`], [`go_environment`]), and a note names the
//!   packages whose scripts stay off ([`INSTALL_SCRIPTS_OFF`]); allowing one
//!   package's script is the command's, by the package's name.
//!
//! [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md
//! [`INSTALL_SCRIPTS_OFF`]: atomos_config::warnings::INSTALL_SCRIPTS_OFF

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
// The shares' atomics are loom's where their model runs (CONTRIBUTING §7a
// rule 13), the standard library's everywhere else.
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicBool, AtomicUsize};

use atomos_config::warnings::{INSTALL_SCRIPTS_OFF, Warning};
use atomos_ecosystem::{Admitted, Pinned, Refusals};
use atomos_syscall_process::replacement::{Attributes, Existing, Name, moved, replace};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, AtomicUsize};

use crate::run::Download;
use crate::store::{Cache, Held as _, Retention, Undownloaded};
use crate::upstream::Unfetched;

/// The largest file fetched: the largest of npm's registry are tens of
/// megabytes -- a compiler's platform binary, a browser's driver -- and a
/// Go module's zip holds up to 500 mebibytes.
pub const LARGEST: u64 = 512 << 20;

/// How many files are fetched at once.
const AT_ONCE: usize = 8;

atomos_error::error! {
    /// Why a project's dependencies could not be supplied.
    #[derive(Debug)]
    pub enum Error {
        /// The lock could not be read.
        #[error(transparent)]
        Unread(#[from] Unread),
        /// Entries of the lock that are not pinned.
        #[error(transparent)]
        Refused(#[from] Refusals),
        /// A download could not be had.
        #[error("{entry}, from {url}")]
        Unfetched {
            /// The entry, as the lock names it.
            entry: String,
            /// Its address.
            url: String,
            /// What fetching it said.
            #[source]
            source: Unfetched,
        },
        /// What came is not the file the lock pins.
        #[error(
            "{entry}, from {url}, is {length} bytes that are not the {digest} the lock pins: \
             nothing from it is used"
        )]
        Mismatched {
            /// The entry, as the lock names it.
            entry: String,
            /// Its address.
            url: String,
            /// How many bytes came.
            length: u64,
            /// The hash it is pinned by.
            digest: String,
        },
        /// A crate whose files do not lie as one tree: never one
        /// [`atomos_ecosystem::cargo::unpacked`] gave, which refuses a file
        /// twice or below a link.
        #[error("a crate's files do not lie as one tree")]
        Unplaced(#[source] atomos_modulekit::rootfs::Error),
        /// A crate that did not unpack as Cargo's directory source reads it.
        #[error("{entry}")]
        Unpacked {
            /// The crate, as the lock names it.
            entry: String,
            /// Why not.
            #[source]
            source: atomos_ecosystem::cargo::Unpacked,
        },
        /// The form the tool reads could not be laid.
        #[error("{}", path.display())]
        Unlaid {
            /// The file or directory.
            path: PathBuf,
            /// What the file system said.
            #[source]
            source: std::io::Error,
        },
    }
}

atomos_error::error! {
    /// A lock that could not be read, by its ecosystem.
    #[derive(Debug)]
    pub enum Unread {
        /// npm's.
        #[error("the project's package-lock.json")]
        Npm(#[source] atomos_ecosystem::npm::Error),
        /// Cargo's.
        #[error("the project's Cargo.lock")]
        Cargo(#[source] atomos_ecosystem::cargo::Error),
        /// Go's.
        #[error("the project's go.sum and go.mod")]
        Go(#[source] atomos_ecosystem::go::Error),
    }
}

/// What a project's command is given of its dependencies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Supplied {
    /// Every download, as it was pinned.
    pub downloads: Vec<Pinned>,
    /// The note naming the packages whose install scripts stay off, where
    /// the lock marks any.
    pub findings: Vec<Warning>,
}

impl Supplied {
    /// What `downloads` supply, with no finding: a crate's `build.rs` is no
    /// install script, and Go has none ([decision 0326] point 21).
    ///
    /// [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md
    fn plain(downloads: Vec<Pinned>) -> Self {
        Self {
            downloads,
            findings: Vec::new(),
        }
    }
}

/// An npm project's dependencies from its `package-lock.json`, `lock`, as
/// `admitted` admits them: fetched through `cache` by `download` and laid
/// as npm's cache at `into`, which the command reads offline as
/// [`npm_environment`] says. `into` comes to be whole or not at all: laid
/// beside it under its name and `.laying`, each package as it comes, and
/// moved to its name once every package is laid; never over what is there.
///
/// # Errors
///
/// [`Error`]: a lock not read or refused, a download not had or not the
/// file pinned, a file not laid; then nothing is at `into`.
pub fn npm(
    cache: &Cache,
    download: &Download<'_>,
    lock: &[u8],
    admitted: &Admitted,
    into: &Path,
) -> Result<Supplied, Error> {
    let pins = atomos_ecosystem::npm::Lock::read(lock)
        .map_err(Unread::Npm)?
        .pins(admitted)?;
    laid_whole(
        (cache, download),
        &pins.downloads,
        into,
        |laying, pinned, bytes| {
            // npm's cache's content store,
            // `_cacache/content-v2/<algorithm>/<two>/<two>/<rest>` of the
            // hash in hexadecimal, where npm's reader of the cache, cacache,
            // looks a package up by the integrity its lock names (cacache's
            // `lib/content/path.js`).
            let encoded = pinned.integrity.hexadecimal();
            written(
                &laying
                    .join("_cacache/content-v2")
                    .join(pinned.integrity.algorithm())
                    .join(&encoded[..2])
                    .join(&encoded[2..4])
                    .join(&encoded[4..]),
                bytes,
            )
        },
        |_, _: Vec<()>| Ok(()),
    )?;
    // Each name as the lock writes it, its characters made safe for a
    // terminal.
    let mut scripted: Vec<String> = pins
        .downloads
        .iter()
        .filter(|pinned| pinned.install_script)
        .map(|pinned| pinned.name.escape_debug().to_string())
        .collect();
    scripted.sort_unstable();
    scripted.dedup();
    let findings = if scripted.is_empty() {
        Vec::new()
    } else {
        vec![Warning::new(
            &INSTALL_SCRIPTS_OFF,
            format!(
                "the install scripts of {} stay off: a package that needs its own is allowed \
                 by name in the project's command",
                scripted.join(", ")
            ),
        )]
    };
    Ok(Supplied {
        downloads: pins.downloads,
        findings,
    })
}

/// The environment an npm command runs in, its cache at `cache` as the
/// command sees it: npm's own switches, read from `npm_config_*` (npm's
/// `config` documentation) -- that cache, offline, every install script
/// off ([decision 0326] point 17), and nothing asked of the registry
/// besides: no audit, no funding notice, no check for a newer npm.
///
/// [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md
#[must_use]
pub fn npm_environment(cache: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("npm_config_cache", cache.display().to_string()),
        ("npm_config_offline", "true".to_owned()),
        ("npm_config_ignore_scripts", "true".to_owned()),
        ("npm_config_audit", "false".to_owned()),
        ("npm_config_fund", "false".to_owned()),
        ("npm_config_update_notifier", "false".to_owned()),
    ]
}

/// A Rust program's crates from its `Cargo.lock`, `lock`: each crate of
/// crates.io fetched below `crates`, where crates.io serves them
/// (`atomos_oci::bases::CRATES`), through `cache` by `download`, and laid
/// at `into` as Cargo's directory source -- `crates/`, each crate unpacked
/// below its folder beside its checksum file
/// ([`atomos_ecosystem::cargo::unpacked`], the one unpacking of a crate) --
/// and the home that takes crates.io's crates from it, `home/config.toml`,
/// written by the one writer of Cargo's configuration
/// ([`atomos_cargo::configuration::Settings::written`]), which the command
/// reads as [`cargo_environment`] says. Whole or not at all, as [`npm`]
/// lays. A directory source holds no unpacked file to anything (measurement
/// 0399): whoever runs a command on it names `crates/` among the places the
/// sandbox binds read-only ([`crate::sandbox::Sandbox::run_reading`]), as a
/// recipe's runner sees its `/crates`.
///
/// # Errors
///
/// [`Error`]: a lock not read or refused, a crate not had, not the file
/// pinned or not unpacked, a file not laid; then nothing is at `into`.
pub fn cargo(
    (cache, download): (&Cache, &Download<'_>),
    lock: &[u8],
    crates: &str,
    into: &Path,
) -> Result<Supplied, Error> {
    let pins = atomos_ecosystem::cargo::Lock::read(lock)
        .map_err(Unread::Cargo)?
        .pins(crates)?;
    laid_whole(
        (cache, download),
        &pins.downloads,
        into,
        |laying, pinned, bytes| {
            let sha256 = pinned.integrity.hexadecimal();
            let members =
                atomos_ecosystem::cargo::unpacked(&pinned.name, &pinned.version, &sha256, bytes)
                    .map_err(|source| Error::Unpacked {
                        entry: pinned.entry.clone(),
                        source,
                    })?;
            // The one writer of a tree, as a recipe's crates are laid.
            let tree = crate::sandbox::crates_tree(entries(members)).map_err(Error::Unplaced)?;
            let below = laying.join(CRATES);
            crate::sandbox::tree::materialise(&tree, &below)
                .and_then(|manifest| crate::sandbox::tree::give_modes(&below, &manifest))
                .map_err(|source| Error::Unlaid {
                    path: below,
                    source,
                })?;
            Ok(())
        },
        |laying, _| {
            written(
                &laying.join("home/config.toml"),
                atomos_cargo::configuration::Settings::default()
                    .written(CRATES)
                    .as_bytes(),
            )
        },
    )?;
    Ok(Supplied::plain(pins.downloads))
}

/// Where [`cargo`] lays the crates, beside Cargo's home: named relatively
/// in its configuration, which Cargo reads against the folder above the
/// home (the Cargo Book, "Configuration", on paths) -- so that wherever a
/// command sees the two, it reads them.
const CRATES: &str = "crates";

/// The environment a Cargo command runs in, what [`cargo`] laid at `laid`
/// as the command sees it: Cargo's home there, whose configuration takes
/// crates.io's crates from the directory source beside it, and Cargo
/// offline (the Cargo Book, "Environment Variables").
#[must_use]
pub fn cargo_environment(laid: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("CARGO_HOME", laid.join("home").display().to_string()),
        ("CARGO_NET_OFFLINE", "true".to_owned()),
    ]
}

/// A Go program's modules from its `go.sum` and `go.mod`: each line of
/// `go.sum` fetched from Go's module proxy, through `cache` by `download`,
/// held to its `h1:`, and laid at `into` as a module proxy's files --
/// `<module>/@v/<version>.zip` and `.mod`, each version's `.info` and each
/// module's `list` -- which the command reads as [`go_environment`] says.
/// Whole or not at all, as [`npm`] lays.
///
/// # Errors
///
/// [`Error`]: a lock not read or refused, a module not had or not the
/// files pinned, a file not laid; then nothing is at `into`.
pub fn go(
    (cache, download): (&Cache, &Download<'_>),
    (go_sum, go_mod): (&[u8], &[u8]),
    into: &Path,
) -> Result<Supplied, Error> {
    let pins = atomos_ecosystem::go::Lock::read(go_sum, go_mod)
        .map_err(Unread::Go)?
        .pins()?;
    laid_whole(
        (cache, download),
        &pins.downloads,
        into,
        |laying, pinned, bytes| {
            let suffix = if matches!(pinned.integrity, atomos_ecosystem::Integrity::GoMod(_)) {
                "mod"
            } else {
                "zip"
            };
            written(
                &laying.join(atomos_ecosystem::go::file(
                    &pinned.name,
                    &pinned.version,
                    suffix,
                )),
                bytes,
            )?;
            Ok((pinned.name.clone(), pinned.version.clone()))
        },
        |laying, laid| {
            // What `go` asks of a version before its files, and the
            // versions of each module: a proxy's `.info` and `list`.
            let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (path, version) in laid {
                versions.entry(path).or_default().insert(version);
            }
            for (path, versions) in versions {
                let mut listed = String::new();
                for version in &versions {
                    written(
                        &laying.join(atomos_ecosystem::go::file(&path, version, "info")),
                        format!("{{\"Version\":\"{version}\"}}\n").as_bytes(),
                    )?;
                    listed.push_str(version);
                    listed.push('\n');
                }
                written(
                    &laying.join(atomos_ecosystem::go::list(&path)),
                    listed.as_bytes(),
                )?;
            }
            Ok(())
        },
    )?;
    Ok(Supplied::plain(pins.downloads))
}

/// The environment a Go command runs in, the proxy [`go`] laid at `proxy`
/// as the command sees it, an absolute path: `go`'s own switches (`go help
/// environment`) -- its modules from that proxy alone, no checksum database
/// asked, since `go.sum` holds every hash, and no other release of Go
/// fetched for a `go.mod` that asks for one.
#[must_use]
pub fn go_environment(proxy: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("GOPROXY", format!("file://{}", proxy.display())),
        ("GOSUMDB", "off".to_owned()),
        ("GOTOOLCHAIN", "local".to_owned()),
    ]
}

/// Each of `downloads` had through the one cache, once however many of them
/// pin one file, and laid at `into` whole or not at all: under its name
/// and `.laying`, each pin by `each` as its file comes -- every pin of the
/// file, since two may lay it at two places (two versions of a Go module
/// with one `go.mod`) -- and the rest by `after` once every one is laid,
/// then moved to its name, never over what is there. What an interrupted
/// supply to the same name left is removed first.
fn laid_whole<T: Send>(
    means: (&Cache, &Download<'_>),
    downloads: &[Pinned],
    into: &Path,
    each: impl Fn(&Path, &Pinned, &[u8]) -> Result<T, Error> + Sync,
    after: impl FnOnce(&Path, Vec<T>) -> Result<(), Error>,
) -> Result<(), Error> {
    // The pins of each file, by the first of them, the files in the order
    // the lock first pins them.
    let mut pinning: BTreeMap<String, (usize, &Pinned, Vec<&Pinned>)> = BTreeMap::new();
    for (order, pinned) in downloads.iter().enumerate() {
        pinning
            .entry(pinned.integrity.key())
            .or_insert_with(|| (order, pinned, Vec::new()))
            .2
            .push(pinned);
    }
    let mut files: Vec<_> = pinning.into_values().collect();
    files.sort_by_key(|(order, _, _)| *order);
    let files: Vec<(&Pinned, Vec<&Pinned>)> = files
        .into_iter()
        .map(|(_, first, pins)| (first, pins))
        .collect();
    // Its name without a trailing `/`, so that what is laid lies beside it.
    let into: PathBuf = into.components().collect();
    let mut laying = into.as_os_str().to_owned();
    laying.push(".laying");
    let laying = PathBuf::from(laying);
    begun(&laying)?;
    let whole = fetched_and_laid(means, &files, &laying, each)
        .and_then(|laid| after(&laying, laid))
        .and_then(|()| {
            moved(Name::path(&laying), Name::path(&into), Existing::Refused).map_err(|source| {
                Error::Unlaid {
                    path: into.clone(),
                    source,
                }
            })
        });
    if whole.is_err() {
        removed(&laying);
    }
    whole
}

/// `laying` made anew, empty: what an interrupted supply to the same name
/// left there removed first.
fn begun(laying: &Path) -> Result<(), Error> {
    match std::fs::remove_dir_all(laying) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(Error::Unlaid {
                path: laying.to_owned(),
                source: error,
            });
        }
        _ => {}
    }
    made(laying)
}

/// `laying`, a supply not finished, removed; where it cannot be, said, and
/// removed by the next supply to the same name.
fn removed(laying: &Path) {
    if let Err(error) = std::fs::remove_dir_all(laying) {
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::SUPPLY_LEFT_UNFINISHED,
            "{}: a supply not finished is left, and the next one removes it: {}",
            laying.display(),
            atomos_error::said(&error)
        );
    }
}

/// Every file of `files` -- its first pin, and all of them -- had through
/// the one cache ([`Cache::download`]) by its first pin and laid in `laying` by
/// `each` for every pin of it as it comes: a few at once, each thread
/// taking the next not yet taken, and none taken once one failed. What
/// each laid, in the order of `files` and of their pins; the error is the
/// first, in that order, of those taken.
fn fetched_and_laid<T: Send>(
    (cache, download): (&Cache, &Download<'_>),
    files: &[(&Pinned, Vec<&Pinned>)],
    laying: &Path,
    each: impl Fn(&Path, &Pinned, &[u8]) -> Result<T, Error> + Sync,
) -> Result<Vec<T>, Error> {
    let shares = Shares::new();
    let mut results: Vec<(usize, Result<Vec<T>, Error>)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..AT_ONCE.min(files.len()))
            .map(|_| {
                scope.spawn(crate::spent::accounted(|| {
                    shares.worked(files, |file| {
                        laid_file((cache, download), file, |pinned, bytes| {
                            each(laying, pinned, bytes)
                        })
                    })
                }))
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    });
    results.sort_by_key(|(index, _)| *index);
    let mut laid = Vec::new();
    for (_, result) in results {
        laid.extend(result?);
    }
    Ok(laid)
}

/// The file `first` pins, had by it, laid by `each` for every one of
/// `pins`: what each laid, in their order.
fn laid_file<T>(
    (cache, download): (&Cache, &Download<'_>),
    (first, pins): &(&Pinned, Vec<&Pinned>),
    each: impl Fn(&Pinned, &[u8]) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let bytes = had_one(cache, download, first)?;
    pins.iter().map(|pinned| each(pinned, &bytes)).collect()
}

/// A slice's items shared out among threads: each taken by one thread, the
/// next not yet taken, and none taken by a thread once it has seen one of
/// them fail.
///
/// An item's index is drawn by one atomic addition, which hands each index
/// to one thread whatever the order. The flag of a failure publishes
/// nothing but itself -- each thread's failures come back through its
/// join -- and its model passes with every ordering made `Relaxed`
/// (decision 0435).
#[derive(Debug)]
struct Shares {
    next: AtomicUsize,
    failed: AtomicBool,
}

impl Shares {
    /// Nothing taken and nothing failed.
    fn new() -> Self {
        Self {
            next: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
        }
    }

    /// The items of `items` this thread takes, each done by `work` in turn
    /// until none is left or a failure is seen: what each came to, with
    /// the index of its item.
    fn worked<T, R, E>(
        &self,
        items: &[T],
        mut work: impl FnMut(&T) -> Result<R, E>,
    ) -> Vec<(usize, Result<R, E>)> {
        let mut results = Vec::new();
        // Ordering: Acquire -- pairs with the Release store when an item fails; the
        // flag carries no data of its own -- seeing it, a thread only stops taking
        // items, and each thread's results return through its join.
        while !self.failed.load(Ordering::Acquire) {
            // Ordering: Relaxed -- hands out distinct indices into `items`, which is
            // read only; what each thread found returns through its join.
            let index = self.next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                break;
            };
            let result = work(item);
            if result.is_err() {
                // Ordering: Release -- pairs with the Acquire load in the loop's
                // condition; it publishes no data, the result itself returns through
                // the join.
                self.failed.store(true, Ordering::Release);
            }
            results.push((index, result));
        }
        results
    }
}

/// The bytes of `pinned`: from the blob store where they are kept and hold,
/// or fetched from its address and kept.
fn had_one(cache: &Cache, download: &Download<'_>, pinned: &Pinned) -> Result<Vec<u8>, Error> {
    match cache.download(Retention::Collected, &pinned.integrity, None, || {
        download(&pinned.url, LARGEST)
    }) {
        Ok(downloaded) => Ok(downloaded.said(&pinned.url)),
        Err(Undownloaded::Unfetched(source)) => Err(Error::Unfetched {
            entry: pinned.entry.clone(),
            url: pinned.url.clone(),
            source,
        }),
        Err(Undownloaded::Mismatched { length, .. }) => Err(Error::Mismatched {
            entry: pinned.entry.clone(),
            url: pinned.url.clone(),
            length,
            digest: pinned.integrity.digest(),
        }),
    }
}

/// `members` of an unpacked crate as entries of a tree, by their paths:
/// the one way a crate becomes a tree, a project's crates and a recipe's
/// alike.
pub(crate) fn entries(
    members: Vec<atomos_ecosystem::cargo::Member>,
) -> impl Iterator<Item = (String, atomos_modulekit::rootfs::Entry)> {
    use atomos_ecosystem::cargo::Content as Unpacked;
    use atomos_modulekit::rootfs::{Content, Entry};
    members.into_iter().map(|member| {
        let entry = match member.content {
            Unpacked::Directory => Entry::directory(member.mode),
            Unpacked::File(bytes) => Entry::file(bytes, member.mode),
            Unpacked::Symlink(target) => Entry {
                content: Content::Symlink(target),
                ..Entry::file("", 0o777)
            },
        };
        (member.path, entry)
    })
}

/// The directory `path` made, with every one above it.
fn made(path: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(path).map_err(|source| Error::Unlaid {
        path: path.to_owned(),
        source,
    })
}

/// `bytes` written at `path`, its directory made first: the one way a file
/// is written (§5d rule 52), readable by the command.
fn written(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    // Every path laid lies in a folder: none is a root.
    path.parent().map_or(Ok(()), made)?;
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(bytes),
    )
    .map_err(|source| Error::Unlaid {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    /// The downloads' shares under every interleaving loom explores of two
    /// threads working three items (CONTRIBUTING §7a rule 13): compiled
    /// with `--cfg loom` alone, and run by the `loom` jobs of the
    /// `affected` and `mechanism` stages.
    #[cfg(loom)]
    mod interleavings {
        use loom::sync::Arc;
        use loom::sync::atomic::{AtomicUsize, Ordering};

        use super::super::Shares;

        /// The items: three.
        const ITEMS: usize = 3;

        /// Two threads sharing out [`ITEMS`] items, the one at `failing`
        /// failing where one is named: each item done at most once, the
        /// items done the first ones in order, all of them where none
        /// fails, and the failing one among them, said once.
        fn shared(failing: Option<usize>) {
            loom::model(move || {
                let shares = Arc::new(Shares::new());
                let items: Arc<Vec<usize>> = Arc::new((0..ITEMS).collect());
                let done: Arc<Vec<AtomicUsize>> =
                    Arc::new((0..ITEMS).map(|_| AtomicUsize::new(0)).collect());
                let threads: Vec<_> = (0..2)
                    .map(|_| {
                        let (shares, items, done) =
                            (Arc::clone(&shares), Arc::clone(&items), Arc::clone(&done));
                        loom::thread::spawn(move || {
                            shares.worked(&items, |item| {
                                // Ordering: Relaxed -- a count read after every thread
                                // is joined, which orders it.
                                done[*item].fetch_add(1, Ordering::Relaxed);
                                if Some(*item) == failing {
                                    Err(*item)
                                } else {
                                    Ok(())
                                }
                            })
                        })
                    })
                    .collect();
                let failures: Vec<(usize, usize)> = threads
                    .into_iter()
                    .flat_map(|thread| {
                        thread
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                    .filter_map(|(index, result)| result.err().map(|failed| (index, failed)))
                    .collect();
                // Ordering: Relaxed -- read after every thread is joined, which
                // orders it.
                let times: Vec<usize> = done
                    .iter()
                    .map(|item| item.load(Ordering::Relaxed))
                    .collect();
                assert!(
                    times.iter().all(|&time| time <= 1),
                    "an item done twice: {times:?}"
                );
                let first_left = times.iter().position(|&time| time == 0).unwrap_or(ITEMS);
                assert!(
                    times[first_left..].iter().all(|&time| time == 0),
                    "the items done are not the first in order: {times:?}"
                );
                match failing {
                    None => {
                        assert_eq!(first_left, ITEMS, "an item left undone: {times:?}");
                        assert!(
                            failures.is_empty(),
                            "failures where none fails: {failures:?}"
                        );
                    }
                    Some(failing) => {
                        assert!(failing < first_left, "the failing item not done: {times:?}");
                        assert_eq!(failures, [(failing, failing)], "the failure said otherwise");
                    }
                }
            });
        }

        /// Verifies: REQ-ECOSYSTEM-6. Technique: exhaustive. Oracle: invariant.
        #[test]
        fn shares_without_a_failure_do_every_item_once() {
            shared(None);
        }

        /// Verifies: REQ-ECOSYSTEM-6. Technique: exhaustive. Oracle: invariant.
        #[test]
        fn shares_with_a_failure_do_a_first_part_once_and_say_the_failure() {
            shared(Some(1));
        }
    }
}
