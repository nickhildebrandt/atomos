// SPDX-License-Identifier: Apache-2.0

//! A project's dependencies, supplied to its command before it runs without
//! a network ([decision 0326] point 21 and "The network", roadmap M15.92):
//! read from the lock its ecosystem's own tool wrote, each entry fetched by
//! atomos outside the build through the one cache, and laid in the form
//! that tool reads offline.
//!
//! - **Pinned** ([`atomos_ecosystem`]): every entry of the lock a download
//!   over HTTPS from the registry or a host the project declares, held to a
//!   SHA-512 or SHA-256 -- or the lock refused, naming every entry that is
//!   not. No lock, no build: the person lists nothing by hand.
//! - **Fetched** ([`Cache::download`]): the one way a file of a known digest
//!   comes into a build (Q-307), kept in the blob store by its digest and
//!   held to it on every read, fetched by its address where the store has
//!   it not -- a few at once, since a page's lock holds hundreds.
//! - **Laid** ([`npm`]): npm's cache's content store, where npm finds a
//!   package by the hash its lock names it by and reads it offline
//!   (`npm ci --offline`) -- each file once, however many places of the
//!   lock name it, and the store whole or not at all.
//! - **Said**: the environment the command runs in keeps every install
//!   script off ([`npm_environment`]), and a note names the packages whose
//!   scripts stay off ([`INSTALL_SCRIPTS_OFF`]); allowing one package's
//!   script is the command's, by the package's name.
//!
//! [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md
//! [`INSTALL_SCRIPTS_OFF`]: atomos_config::warnings::INSTALL_SCRIPTS_OFF

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
// The shares' atomics are loom's where their model runs (CONTRIBUTING §7a
// rule 13), the standard library's everywhere else.
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicBool, AtomicUsize};

use atomos_config::warnings::{INSTALL_SCRIPTS_OFF, Warning};
use atomos_ecosystem::{Admitted, Integrity, Pinned, Refusals, npm as lock};
use atomos_oci::digest::Digest;
use atomos_syscall_process::replacement::{Attributes, Existing, Name, moved, replace};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, AtomicUsize};

use crate::run::Download;
use crate::store::{Cache, Retention, Undownloaded};
use crate::upstream::Unfetched;

/// The largest package fetched: the largest of npm's registry are tens of
/// megabytes -- a compiler's platform binary, a browser's driver.
pub const LARGEST: u64 = 512 << 20;

/// How many packages are fetched at once.
const AT_ONCE: usize = 8;

/// Why a project's dependencies could not be supplied.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The lock could not be read.
    #[error("the project's lock")]
    Unread(#[from] lock::Error),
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
        "{entry}, from {url}, is {length} bytes whose hash is not the {digest} the lock pins: \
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
    /// The form the tool reads could not be laid.
    #[error("{}", .path.display())]
    Unlaid {
        /// The file or directory.
        path: PathBuf,
        /// What the file system said.
        #[source]
        source: std::io::Error,
    },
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
    let pins = lock::Lock::read(lock)?.pins(admitted)?;
    let mut seen = BTreeSet::new();
    let distinct: Vec<&Pinned> = pins
        .downloads
        .iter()
        .filter(|pinned| seen.insert(pinned.integrity.digest()))
        .collect();
    // Its name without a trailing `/`, so that what is laid lies beside it.
    let into: PathBuf = into.components().collect();
    let mut laying = into.as_os_str().to_owned();
    laying.push(".laying");
    let laying = PathBuf::from(laying);
    begun(&laying)?;
    let whole = fetched_and_laid(cache, download, &distinct, &laying).and_then(|()| {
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
    whole?;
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

/// `laying` made anew, empty: what an interrupted supply to the same name
/// left there removed first.
fn begun(laying: &Path) -> Result<(), Error> {
    let unlaid = |source| Error::Unlaid {
        path: laying.to_owned(),
        source,
    };
    match std::fs::remove_dir_all(laying) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(unlaid(error)),
        _ => {}
    }
    std::fs::create_dir_all(laying).map_err(unlaid)
}

/// `laying`, a supply not finished, removed; where it cannot be, said, and
/// removed by the next supply to the same name.
fn removed(laying: &Path) {
    if let Err(error) = std::fs::remove_dir_all(laying) {
        tracing::info!(
            "{}: a supply not finished is left, and the next one removes it: {}",
            laying.display(),
            atomos_error::said(&error)
        );
    }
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

/// Every download of `downloads` had through the one cache
/// ([`Cache::download`]) and laid in `laying` as it comes: a few at once,
/// each thread taking the next not yet taken, and none taken once one
/// failed. The error is the first, in the order of `downloads`, of those
/// taken.
fn fetched_and_laid(
    cache: &Cache,
    download: &Download<'_>,
    downloads: &[&Pinned],
    laying: &Path,
) -> Result<(), Error> {
    let shares = Shares::new();
    let mut errors: Vec<(usize, Error)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..AT_ONCE.min(downloads.len()))
            .map(|_| {
                scope.spawn(crate::threads::inherited(|| {
                    shares.worked(downloads, |pinned| {
                        had_one(cache, download, pinned)
                            .and_then(|bytes| laid(laying, pinned, &bytes))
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
    errors.sort_by_key(|(index, _)| *index);
    errors
        .into_iter()
        .next()
        .map_or(Ok(()), |(_, error)| Err(error))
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
    /// until none is left or a failure is seen: its failures, each with the
    /// index of its item.
    fn worked<T, E>(
        &self,
        items: &[T],
        mut work: impl FnMut(&T) -> Result<(), E>,
    ) -> Vec<(usize, E)> {
        let mut errors = Vec::new();
        while !self.failed.load(Ordering::Acquire) {
            let index = self.next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                break;
            };
            if let Err(error) = work(item) {
                self.failed.store(true, Ordering::Release);
                errors.push((index, error));
            }
        }
        errors
    }
}

/// The bytes of `pinned`: from the blob store where they are kept and hold,
/// or fetched from its address and kept.
fn had_one(cache: &Cache, download: &Download<'_>, pinned: &Pinned) -> Result<Vec<u8>, Error> {
    let digest = match &pinned.integrity {
        Integrity::Sha256(hash) => Digest::sha256(*hash),
        Integrity::Sha512(hash) => Digest::sha512(*hash),
    };
    match cache.download(Retention::Collected, &digest, None, || {
        download(&pinned.url, LARGEST)
    }) {
        Ok(downloaded) => {
            if let Some(error) = downloaded.unkept {
                tracing::info!(
                    "{}: not kept, so fetched again next time: {}",
                    pinned.url,
                    atomos_error::said(&error)
                );
            }
            Ok(downloaded.bytes)
        }
        Err(Undownloaded::Unfetched(source)) => Err(Error::Unfetched {
            entry: pinned.entry.clone(),
            url: pinned.url.clone(),
            source,
        }),
        Err(Undownloaded::Mismatched { length, .. }) => Err(Error::Mismatched {
            entry: pinned.entry.clone(),
            url: pinned.url.clone(),
            length,
            digest: digest.to_string(),
        }),
    }
}

/// `bytes`, the package `pinned`, laid in npm's cache at `into`: its
/// content store, `_cacache/content-v2/<algorithm>/<two>/<two>/<rest>` of
/// the hash in hexadecimal, where npm's reader of the cache, cacache, looks
/// a package up by the integrity its lock names (cacache's
/// `lib/content/path.js`) -- written the one way a file is (§5d rule 52),
/// readable by the command.
fn laid(into: &Path, pinned: &Pinned, bytes: &[u8]) -> Result<(), Error> {
    let encoded = pinned.integrity.hexadecimal();
    let directory = into
        .join("_cacache/content-v2")
        .join(pinned.integrity.algorithm())
        .join(&encoded[..2])
        .join(&encoded[2..4]);
    let path = directory.join(&encoded[4..]);
    let unlaid = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Unlaid { path, source }
    };
    std::fs::create_dir_all(&directory).map_err(unlaid(&directory))?;
    replace(
        &path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(bytes),
    )
    .map_err(unlaid(&path))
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
                    .collect();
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
