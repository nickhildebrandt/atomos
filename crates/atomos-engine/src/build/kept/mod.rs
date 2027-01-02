// SPDX-License-Identifier: Apache-2.0

//! The image's own actions after its steps, keyed and kept (roadmap M15.78,
//! M15.79): its caches, the pack -- the tree compressed, held to its verity
//! partition and its parity -- and the unified kernel image's assembly.
//!
//! Each is keyed as decision 0275 point 7 keys an action
//! (`atomos_composition::key`): by the epochs of the code that makes it
//! and by what it reads -- the caches and the pack by the **content digest
//! of the tree as the build holds it then** ([`Tree`]), never by the steps'
//! keys, so that a step restored into other bytes moves them as a step
//! that ran would. A build asks the output index before it makes one
//! ([`found`]): an output recorded under the key whose bytes hold, each
//! read held to its digest, is laid, and nothing else is a hit -- a key
//! nothing is recorded under, bytes gone or damaged since, an entry of the
//! release's no base line vouches for: the action runs, as a cache never
//! fails a build. An action made is kept ([`made`]): its bytes in the
//! cache's blobs, which the build's root reaches, and its output's digest
//! recorded under its key once -- another digest under a key already
//! recorded is an irreproducible action, said.
//!
//! No signature is any action's output: a build holds no key
//! (D-20261230-0055-4), so the unified kernel image is kept before its PCR
//! policy is signed into it and before it is signed for Secure Boot, both
//! of which every build does.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use atomos_cache::content::Digest;
use atomos_cache::content::outputs::{Found, Key, Output, Recorded};
use atomos_journal::event;
use atomos_modulekit::rootfs::{Content, Mark, Rootfs};
use atomos_tree_digest::{Body, Entry};

use crate::manifest::{Action, Was};
use crate::store::{Cache, Unstored};

/// The content digest of a tree as a build holds it, kept between two
/// asks of it: every file's SHA-256, taken again only for the paths that
/// changed since it was last asked ([`Rootfs::since`]), so that the pack's
/// key, asked after the caches', reads what the caches changed and nothing
/// more.
#[derive(Debug, Default)]
pub(crate) struct Tree {
    /// Every file's SHA-256, by its path.
    files: BTreeMap<String, [u8; 32]>,
    /// Where the tree was when they were taken; none before the first.
    at: Option<Mark>,
}

impl Tree {
    /// The content digest of `tree` now (`atomos_tree_digest`): the top a
    /// directory of mode 0755, root's, and every path in its byte order
    /// with what is at it -- a file by the SHA-256 of its bytes and its
    /// length, a directory, a link by its target -- its permission bits,
    /// its owner and its extended attributes; a file under several names
    /// carries one node under each, in the order of the first name's path.
    /// No time: a tree the build holds keeps none, and the one the pack
    /// dates it with is in the pack's key.
    pub(crate) fn digest(&mut self, tree: &Rootfs) -> [u8; 32] {
        let changed = self.at.and_then(|at| tree.since(at));
        let wanted: Vec<(&str, &[u8])> = if let Some(changed) = &changed {
            for path in changed {
                self.files.remove(path);
            }
            files(tree, |path| changed.contains(path))
        } else {
            self.files.clear();
            files(tree, |_| true)
        };
        let hashed = hashed(&wanted);
        self.files.extend(
            wanted
                .iter()
                .zip(hashed)
                .map(|((path, _), digest)| ((*path).to_owned(), digest)),
        );
        self.at = Some(tree.mark());
        described(tree, &self.files).digest()
    }
}

/// The regular files of `tree` whose paths `wanted` takes, with their
/// bytes.
fn files(tree: &Rootfs, wanted: impl Fn(&str) -> bool) -> Vec<(&str, &[u8])> {
    tree.entries()
        .iter()
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(bytes) if wanted(path) => Some((path.as_str(), bytes.as_slice())),
            _ => None,
        })
        .collect()
}

/// The SHA-256 of each of `files`, in their order, taken on as many threads
/// as the machine has processors, each taking the next file as it is done
/// with one: a tree's files are of every size, and a share counted by files
/// would leave one thread hashing the kernel's modules alone.
fn hashed(files: &[(&str, &[u8])]) -> Vec<[u8; 32]> {
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(files.len());
    let next = AtomicUsize::new(0);
    let taken = Mutex::new(vec![[0; 32]; files.len()]);
    // The scope joins every thread it started, and panics where one did.
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut done = Vec::new();
                loop {
                    // Ordering: Relaxed -- an index handed out once, which
                    // publishes nothing; the digests are handed back
                    // through the mutex.
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    let Some((_, bytes)) = files.get(at) else {
                        break;
                    };
                    done.push((at, atomos_cryptography::digest::content(bytes)));
                }
                let mut digests = taken.lock().unwrap_or_else(PoisonError::into_inner);
                for (at, digest) in done {
                    digests[at] = digest;
                }
            });
        }
    });
    taken.into_inner().unwrap_or_else(PoisonError::into_inner)
}

/// `tree` as the one description of a tree of files describes it, each
/// file by its digest in `files`.
fn described(tree: &Rootfs, files: &BTreeMap<String, [u8; 32]>) -> atomos_tree_digest::Tree {
    // A file under several names: each hard link's target, numbered in the
    // order of its path.
    let targets: BTreeSet<&str> = tree
        .entries()
        .values()
        .filter_map(|entry| match &entry.content {
            Content::HardLink(target) => Some(target.as_str()),
            _ => None,
        })
        .collect();
    let linked: BTreeMap<&str, u64> = targets.into_iter().zip(0..).collect();
    let node = |path: &str| linked.get(path).copied();
    // A file by its digest taken before, or taken now where a path was
    // missed: never a file named by what it does not hold.
    let file = |path: &str, bytes: &[u8]| Body::File {
        content: files
            .get(path)
            .copied()
            .unwrap_or_else(|| atomos_cryptography::digest::content(bytes)),
        length: bytes.len() as u64,
        node: node(path),
    };
    let mut described = atomos_tree_digest::Tree::new(Entry::new(Body::Directory, 0o755));
    for (path, entry) in tree.entries() {
        let body = match &entry.content {
            Content::Directory => Body::Directory,
            Content::Symlink(target) => Body::Link {
                target: target.as_bytes().to_vec(),
            },
            Content::File(bytes) => file(path, bytes),
            Content::HardLink(target) => match tree.entries().get(target) {
                Some(atomos_modulekit::rootfs::Entry {
                    content: Content::File(bytes),
                    ..
                }) => file(target, bytes),
                // A link to a name the tree holds no file at: no file, and
                // no file's name for it.
                _ => Body::Summarised {
                    of: "hard link to no file",
                    digest: atomos_cryptography::digest::content(target.as_bytes()),
                },
            },
        };
        let mut described_entry =
            Entry::new(body, entry.mode).owned(entry.owner.uid, entry.owner.gid);
        for (name, value) in &entry.xattrs {
            described_entry = described_entry.attribute(name.as_bytes(), value.clone());
        }
        described.insert(path.as_bytes(), described_entry);
    }
    described
}

/// The key of an action of the image's held while this build looks it up
/// and makes it ([`Cache::output_making`]): dropped once it is recorded.
pub(crate) fn held(cache: &Cache, key: &Key) -> Option<atomos_cache::arriving::Lock> {
    cache.output_making(key)
}

/// What an action of the image found in the output index under `key`: the
/// output recorded and what `read` made of it -- its bytes, held to its
/// digest -- or none, and the action runs. `what` names the action where
/// the build says why an entry it had was not taken.
pub(crate) fn found<T>(
    cache: &Cache,
    (what, key): (&str, &Key),
    read: impl FnOnce(&Output) -> Option<T>,
) -> Option<(T, Output)> {
    match cache.output_found(key) {
        Found::Recorded(output, _) => {
            let Some(read) = read(&output) else {
                event!(
                    Info,
                    &atomos_journal::message::build::IMAGE_ACTION_UNKEPT,
                    "{what}: the output index names {} under {}, and its bytes are not kept \
                     whole, so it is made again",
                    output.digest,
                    atomos_hexadecimal::encode(key.0)
                );
                return None;
            };
            event!(
                Info,
                &atomos_journal::message::build::IMAGE_ACTION_FOUND,
                "{what}: found in the output index under {}, {}",
                atomos_hexadecimal::encode(key.0),
                output.digest
            );
            Some((read, output))
        }
        Found::Unvouched(output) => {
            event!(
                Notice,
                &atomos_journal::message::build::IMAGE_ACTION_UNVOUCHED,
                "{what}: the output index holds the release's {} under {}, and no base line \
                 index vouches for it, so it is made",
                output.digest,
                atomos_hexadecimal::encode(key.0)
            );
            None
        }
        Found::Unrecorded => None,
    }
}

/// An action of the image's made: each of `parts` -- its bytes, under the
/// SHA-256 of them its maker took -- kept in the cache's blobs, the last of
/// them its output, whose digest is recorded under `key`, having taken
/// `took` to make; what the record says of it. What the cache could not
/// keep goes into `unstored`, said with the build's; an output other than
/// the one the index holds under the key is the irreproducibility finding,
/// said and named in what the record says of it, the index keeping the
/// first.
pub(crate) fn made(
    cache: &Cache,
    (what, key): (&str, &Key),
    parts: &[(Digest, &[u8])],
    took: std::time::Duration,
    unstored: &mut Vec<Unstored>,
) -> Action {
    let mut unkept = |why: String| {
        unstored.push(Unstored {
            summary: what.to_owned(),
            why,
        });
    };
    let mut digest = Digest([0; 32]);
    for (named, part) in parts {
        digest = *named;
        if let Err(error) = cache.keep_output_bytes(&digest, part) {
            unkept(error.to_string());
        }
    }
    let output = Output { digest, took };
    let mut irreproducible = None;
    match cache.output_recorded(key, &output) {
        Ok(Some(Recorded::Irreproducible { recorded, offered })) => {
            event!(
                Notice,
                &atomos_journal::message::build::IMAGE_ACTION_IRREPRODUCIBLE,
                "{what}: made {} under {}, where the output index holds {} from the same \
                 inputs: irreproducible, and the index keeps what it had",
                offered.digest,
                atomos_hexadecimal::encode(key.0),
                recorded.digest
            );
            irreproducible = Some(recorded.digest.hex());
        }
        Ok(Some(Recorded::First | Recorded::Repeated) | None) => {}
        Err(error) => unkept(error.to_string()),
    }
    Action {
        irreproducible,
        ..action(key, &digest, Was::Made)
    }
}

/// The record's word for an action of `key` whose output is `digest`,
/// made or found.
pub(crate) fn action(key: &Key, digest: &Digest, was: Was) -> Action {
    Action {
        key: atomos_hexadecimal::encode(key.0),
        output: digest.hex(),
        was,
        irreproducible: None,
    }
}

/// What the pack's action is named by, where the build says it.
const PACK: &str = "the pack";

/// What the UKI's assembly is named by, where the build says it.
const ASSEMBLY: &str = "the unified kernel image's assembly";

/// The pack of `rootfs`, whose content digest `tree` takes, dated `dated`,
/// compressed by `zstd` and held to its verity partition with `salt`:
/// found in the output index
/// where a build packed the same before, its image and partition read from
/// `cache`, each held to its digest; else packed -- every block found in
/// the cache rather than compressed again where the tree holds the one
/// packed before, most of a build whose steps were served (Q-028) -- and
/// kept. What the cache could not keep goes into `unstored`.
pub(super) fn pack_kept(
    cache: &Cache,
    (rootfs, tree): (&Rootfs, &mut Tree),
    (dated, salt, zstd): (
        i64,
        [u8; atomos_image::verity::SALT],
        &atomos_image::squashfs::Zstd,
    ),
    unstored: &mut Vec<Unstored>,
) -> Result<(crate::packing::Packed, Action), super::Error> {
    let described = zstd.to_string();
    let key = kept_key(&atomos_composition::key::pack(
        &atomos_composition::key::Pack {
            packer: crate::epoch::PACK,
            tree: tree.digest(rootfs),
            dated,
            compressor: described.clone(),
            salt,
        },
    ));
    let _held = held(cache, &key);
    let found = found(cache, (PACK, &key), |output| {
        let record = cache.output_bytes(&output.digest, None)?;
        crate::packing::Packed::read(&record, |digest, length| {
            cache.output_bytes(&atomos_cache::content::Digest(*digest), Some(length))
        })
    });
    if let Some((packed, output)) = found {
        return Ok((packed, action(&key, &output.digest, Was::Found)));
    }
    let started = std::time::Instant::now();
    let (packed, unkept) = crate::packing::packed(rootfs, dated, (cache, zstd, &described), salt)?;
    unstored.extend(unkept.into_iter().map(|error| Unstored {
        summary: "the packed image".to_owned(),
        why: error.to_string(),
    }));
    // The image and its partition under the digests the record names,
    // taken once.
    let (record, named) = packed.record();
    let parts = [
        (
            atomos_cache::content::Digest(named.image),
            packed.image.as_slice(),
        ),
        (
            atomos_cache::content::Digest(named.partition),
            &packed.verity.partition,
        ),
        (atomos_cache::content::Digest::of(&record), &record),
    ];
    let action = made(cache, (PACK, &key), &parts, started.elapsed(), unstored);
    Ok((packed, action))
}

/// The UKI's assembly of `key`: found in the output index where a build
/// laid out the same ingredients before, read from `cache` and held to its
/// digest; else laid out by `laid_out` and kept. What the cache could not
/// keep goes into `unstored`.
///
/// # Errors
///
/// What `laid_out` says.
pub(super) fn assembly_kept(
    cache: &Cache,
    key: &atomos_composition::key::Key,
    laid_out: impl FnOnce() -> Result<Vec<u8>, crate::deliver::Error>,
    unstored: &mut Vec<Unstored>,
) -> Result<(Vec<u8>, Action), super::Error> {
    let key = kept_key(key);
    let _held = held(cache, &key);
    let found = found(cache, (ASSEMBLY, &key), |output| {
        cache.output_bytes(&output.digest, None)
    });
    if let Some((laid, output)) = found {
        return Ok((laid, action(&key, &output.digest, Was::Found)));
    }
    let started = std::time::Instant::now();
    let laid = laid_out()?;
    let action = made(
        cache,
        (ASSEMBLY, &key),
        &[(atomos_cache::content::Digest::of(&laid), &laid)],
        started.elapsed(),
        unstored,
    );
    Ok((laid, action))
}

/// The output index's key of an action keyed by `key`.
pub(super) fn kept_key(key: &atomos_composition::key::Key) -> atomos_cache::content::outputs::Key {
    atomos_cache::content::outputs::Key(*key.bytes())
}

#[cfg(test)]
mod tests;
