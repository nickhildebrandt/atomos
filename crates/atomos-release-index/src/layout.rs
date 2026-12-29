// SPDX-License-Identifier: Apache-2.0

//! Where a release lies: one directory form on a static server, a mirror, a
//! relay, a release medium and the artifact store (decision 0306; roadmap
//! M9.28's update layout, which this is):
//!
//! ```text
//! timestamp/<line>         the line's newest timestamp's signed note
//! index/<line>/<version>   the index's signed note
//! packs/<sha256>           a pack, under the SHA-256 of its table of contents
//! ```
//!
//! A mirror is a copy of the directory. Nothing in it is trusted for where
//! it lies: a reader takes an index only by its signature ([`crate::verify`])
//! and a pack only where its first bytes are the table its index names, and
//! every run only by the digests that table holds
//! (`atomos_image::squashfs::pack`). A pack's key is its table's digest,
//! not the digest of the file's bytes: the table names every run's stored
//! digest, so the key fixes the whole file, and a run is fetched as a
//! range of it (decision 0306 as amended 2026-12-29). Every key but the
//! timestamp's names
//! one content for ever, so the layout is written through atomos-ledger's
//! write-once [`Store`] -- the same bytes found again are no change, other
//! bytes are refused, never written over -- and an index is written only
//! after every pack it names, so that no reader finds an index whose packs
//! are not there yet.
//!
//! The timestamp is TUF's one name read for what is newest (TUF 1.0.37
//! §2.1): a reader that asks a server, a mirror or a medium what the
//! line's newest index is asks `timestamp/<line>`, which names the index by
//! its version, size and SHA-512 ([`crate::timestamp`]). It is signed again
//! every twelve hours over the same index, so it is the one key replaced,
//! whole, over the one before -- never through the write-once store, and
//! never before the index it names lies under its key; its versions rise,
//! so a reader refuses one older than it has seen ([`crate::verify`]).
//! Replacing it is the server's step of M9.28.

use std::collections::BTreeMap;
use std::io;

use atomos_cryptography::digest;
use atomos_ledger::key::Verifier;
use atomos_ledger::store::{Created, Store};

use crate::Word;
use crate::index::Index;
use crate::verify::{self, Unverified};

/// The key of a line's newest timestamp: the one key replaced.
#[must_use]
pub fn timestamp_key(line: &Word) -> String {
    format!("timestamp/{line}")
}

/// The key of a line's index at a version.
#[must_use]
pub fn index_key(line: &Word, version: u64) -> String {
    format!("index/{line}/{version}")
}

/// The key of a pack, by the SHA-256 of its table of contents.
#[must_use]
pub fn pack_key(contents: &[u8; 32]) -> String {
    format!("packs/{}", atomos_hexadecimal::encode(contents))
}

/// Why a release is not published.
#[derive(Debug, thiserror::Error)]
pub enum Unpublished {
    /// The note is no index the release key signed.
    #[error("the index is not published")]
    Unverified(#[source] Unverified),
    /// A pack the index does not name.
    #[error("a pack given under {contents} is none the index names")]
    Unnamed {
        /// The digest it was given under.
        contents: String,
    },
    /// A pack the index names, given under its digest, whose first bytes
    /// are not that table.
    #[error("the pack given under {contents} does not begin with the table the index names")]
    Unlike {
        /// Its digest.
        contents: String,
    },
    /// A pack whose table is the one the index names, and whose runs are
    /// not what that table says: written, it would hold its key for ever.
    #[error("the pack given under {contents} is not whole")]
    Broken {
        /// Its digest.
        contents: String,
        /// Why, as the pack's reader said.
        #[source]
        cause: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A pack the index names and none was given.
    #[error("the index names the pack of {name}, variant {variant}, and none was given")]
    Missing {
        /// The component's name.
        name: String,
        /// Its variant.
        variant: String,
    },
    /// Other bytes lie under a key already.
    #[error("the store holds other bytes under {key}, which it keeps")]
    Collided {
        /// The key.
        key: String,
    },
    /// The store could not be written.
    #[error("the store could not write {key}")]
    Store {
        /// The key.
        key: String,
        /// Why.
        #[source]
        cause: io::Error,
    },
}

/// The release whose index is `note` published into `store`: every pack it
/// names, from `packs` by the SHA-256 of its table, then the note itself.
/// A release published again finds its own bytes and is no change.
///
/// Each pack is held `whole` before anything is written -- its table read
/// and every run verified by both its digests, which is the pack's reader's
/// to say (`atomos_image::squashfs::pack::unpack`, which this crate does
/// not link) -- since a key once written keeps its bytes: a broken pack
/// written would hold its digest's key for ever.
///
/// # Errors
///
/// [`Unpublished`]: the note is no index a `trusted` key signed; a pack is
/// given that it does not name, or that does not begin with the table it
/// names, or that is not whole, or none is given that it names; or the
/// store holds other bytes under a key, or cannot write.
pub fn publish<E: std::error::Error + Send + Sync + 'static>(
    store: &dyn Store,
    note: &str,
    trusted: &[Verifier],
    packs: &BTreeMap<[u8; 32], &[u8]>,
    whole: impl Fn(&[u8], &[u8; 32]) -> Result<(), E>,
) -> Result<Index, Unpublished> {
    let index = verify::index(note, trusted).map_err(Unpublished::Unverified)?;
    let named: BTreeMap<[u8; 32], u64> = index
        .packs()
        .values()
        .map(|pack| (pack.contents, pack.length))
        .collect();
    if let Some(contents) = packs.keys().find(|contents| !named.contains_key(*contents)) {
        return Err(Unpublished::Unnamed {
            contents: atomos_hexadecimal::encode(contents),
        });
    }
    for (component, pack) in index.packs() {
        let Some(bytes) = packs.get(&pack.contents) else {
            return Err(Unpublished::Missing {
                name: component.name.to_string(),
                variant: component.variant.to_string(),
            });
        };
        let table = usize::try_from(pack.length)
            .ok()
            .and_then(|length| bytes.get(..length));
        if table.map(digest::content) != Some(pack.contents) {
            return Err(Unpublished::Unlike {
                contents: atomos_hexadecimal::encode(pack.contents),
            });
        }
        whole(bytes, &pack.contents).map_err(|cause| Unpublished::Broken {
            contents: atomos_hexadecimal::encode(pack.contents),
            cause: Box::new(cause),
        })?;
    }
    for (contents, bytes) in packs {
        create(store, &pack_key(contents), bytes)?;
    }
    create(
        store,
        &index_key(index.line(), index.version()),
        note.as_bytes(),
    )?;
    Ok(index)
}

/// `bytes` at `key`, where nothing or the same bytes are.
fn create(store: &dyn Store, key: &str, bytes: &[u8]) -> Result<(), Unpublished> {
    match store.create(key, bytes) {
        Ok(Created::Written | Created::Present) => Ok(()),
        Ok(Created::Collided(_)) => Err(Unpublished::Collided {
            key: key.to_owned(),
        }),
        Err(cause) => Err(Unpublished::Store {
            key: key.to_owned(),
            cause,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{index_key, pack_key, timestamp_key};
    use crate::Word;

    /// Requirement: the layout's keys are `timestamp/<line>`,
    /// `index/<line>/<version>` and `packs/<sha256>` (decision 0306, M9.28's
    /// update layout). Technique: example. Oracle: the module's layout.
    #[test]
    fn an_index_lies_under_its_line_and_version_and_a_pack_under_its_table_s_digest() {
        let line = Word::new("base").expect("a word");
        assert_eq!(timestamp_key(&line), "timestamp/base");
        assert_eq!(index_key(&line, 17), "index/base/17");
        assert_eq!(pack_key(&[0xab; 32]), format!("packs/{}", "ab".repeat(32)));
    }
}
