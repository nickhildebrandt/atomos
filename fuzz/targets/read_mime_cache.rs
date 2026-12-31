// SPDX-License-Identifier: Apache-2.0

//! Verifies: decision 0393. Technique: fuzz. Oracle: invariant.
//!
//! A shared MIME cache, `mime.cache`, read by `atomos-mime` for every
//! program of atomos that asks a file's type (§7: every parser boundary).
//! The image's build writes the cache, but every person's own database
//! under `~/.local/share/mime` holds one a program of theirs may have
//! written: the reading ends in a database or a refusal, never in a
//! panic, and a database read answers every question -- a type guessed
//! from any name and content is a type the cache names or one of the
//! specification's defaults, every type is itself and has icons to ask
//! for -- within the bytes its magic says it reads.
//!
//! Its seeds: a cache of no entries, and update-mime-database's cache of
//! `read_mime_package`'s seed, which fills every list -- aliases, parents,
//! a literal, suffixes in the tree, a full pattern, nested magic with a
//! mask and a host value, a namespace, a generic icon. Its input comes
//! from: a program of the person's writing their own database under
//! `~/.local/share/mime`.
//!
//! Checksums: none.

use std::collections::BTreeSet;

/// The types a guess gives where the cache names none: the
/// specification's defaults.
const DEFAULTS: [&str; 2] = ["application/octet-stream", "text/plain"];

/// One run: the bytes read; a database read asked the type of the bytes
/// as a name and as a content, each type's ancestry and icons.
fn exercise(data: &[u8]) {
    let Ok(database) = atomos_mime::read(data) else {
        return;
    };
    let named: BTreeSet<&str> = database
        .globs()
        .iter()
        .map(|glob| glob.mime_type.as_str())
        .chain(
            database
                .magic()
                .iter()
                .map(|magic| magic.mime_type.as_str()),
        )
        .chain(DEFAULTS)
        .collect();
    let name = String::from_utf8_lossy(&data[..data.len().min(64)]);
    let content = &data[..data.len().min(database.sniff_length())];
    for guessed in [
        database.guess(Some(&name), None),
        database.guess(None, Some(content)),
        database.guess(Some(&name), Some(content)),
    ] {
        assert!(
            named.contains(guessed),
            "a guess is a type the cache names or a default: {guessed}"
        );
    }
    for mime_type in database.types().take(64) {
        assert!(database.is_a(mime_type, mime_type), "{mime_type} is itself");
        assert!(
            !database.icon_names(mime_type).is_empty(),
            "{mime_type} has icons to ask for"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
