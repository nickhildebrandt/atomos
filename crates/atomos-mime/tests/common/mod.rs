// SPDX-License-Identifier: Apache-2.0

//! What the differential tests share: the machine's definitions, the
//! database compiled from them into a directory of a test's own, and a
//! name and a content made for every glob and every rule of magic.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_mime::{Database, Glob, Matchlet};

/// Where the machine's packages' definitions are: shared-mime-info's
/// freedesktop.org.xml and the packages beside it (ci/tools.tsv).
pub(crate) const PACKAGES: &str = "/usr/share/mime/packages";

/// The machine's definitions, each a package's file name and contents.
pub(crate) fn packages() -> Vec<(String, Vec<u8>)> {
    let mut packages: Vec<(String, Vec<u8>)> = std::fs::read_dir(PACKAGES)
        .unwrap_or_else(|error| panic!("{PACKAGES}: {}", atomos_error::said(&error)))
        .map(|entry| {
            let entry =
                entry.unwrap_or_else(|error| panic!("{PACKAGES}: {}", atomos_error::said(&error)));
            let path = entry.path();
            let contents = std::fs::read(&path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            (entry.file_name().to_string_lossy().into_owned(), contents)
        })
        .filter(|(name, _)| {
            Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "xml")
        })
        .collect();
    packages.sort();
    assert!(
        packages
            .iter()
            .any(|(name, _)| name == "freedesktop.org.xml"),
        "shared-mime-info's definitions are on the machine"
    );
    packages
}

/// A directory of the test's own below the target's.
pub(crate) fn directory(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The database compiled from `packages`, its files written below
/// `directory`'s `mime`, whose path it gives too.
pub(crate) fn compiled(
    packages: &[(String, Vec<u8>)],
    directory: &Path,
) -> (Database, BTreeMap<String, Vec<u8>>, PathBuf) {
    let borrowed: Vec<(&str, &[u8])> = packages
        .iter()
        .map(|(name, contents)| (name.as_str(), contents.as_slice()))
        .collect();
    let files = atomos_mime::compiled(&borrowed)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mime = directory.join("mime");
    for (path, contents) in &files {
        let path = mime.join(path);
        let parent = path.parent().unwrap_or(&mime);
        std::fs::create_dir_all(parent)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(&path, contents)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let database = atomos_mime::read(&files["mime.cache"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (database, files, mime)
}

/// A name `glob` matches: each `*` a word, each `?` a letter, each bracket
/// its first character -- none for a negated one -- and an escaped
/// character itself.
pub(crate) fn named(glob: &Glob) -> Option<String> {
    let mut name = String::new();
    let mut characters = glob.pattern.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '*' => name.push_str("file"),
            '?' => name.push('a'),
            '\\' => name.push(characters.next()?),
            '[' => {
                let first = characters.next()?;
                if matches!(first, '!' | '^') {
                    return None;
                }
                name.push(first);
                for rest in characters.by_ref() {
                    if rest == ']' {
                        break;
                    }
                }
            }
            other => name.push(other),
        }
    }
    Some(name)
}

/// Content `matchlets`' first matchlet matches, and its first child's,
/// and so on: each value through its mask at its offset, as this machine
/// reads a host value -- swapped on a little-endian one where `host` --
/// the rest of the bytes spaces.
pub(crate) fn content(matchlets: &[Matchlet], host: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut next = matchlets.first();
    while let Some(matchlet) = next {
        let mut value = matchlet.value.clone();
        if let Some(mask) = &matchlet.mask {
            for (byte, bits) in value.iter_mut().zip(mask) {
                *byte &= bits;
            }
        }
        let size = matchlet.word_size as usize;
        if host && cfg!(target_endian = "little") && size > 1 && value.len().is_multiple_of(size) {
            value = value
                .chunks(size)
                .flat_map(|group| group.iter().rev().copied())
                .collect();
        }
        let at = matchlet.offset as usize;
        if out.len() < at + value.len() {
            out.resize(at + value.len(), b' ');
        }
        out[at..at + value.len()].copy_from_slice(&value);
        next = matchlet.children.first();
    }
    out
}
