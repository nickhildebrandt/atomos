// SPDX-License-Identifier: Apache-2.0

//! What the names index leaves out, by fixed rules and by a standard
//! (decision 0205): nothing a person looks for, and much that changes all
//! the time.
//!
//! - **Version control's own records**: a directory named `.git`, `.hg`,
//!   `.svn`, `.bzr` or `.jj` -- the files a repository holds are held, its
//!   database of their history is not.
//! - **Packages fetched for a project**: `node_modules`, which holds no
//!   cache tag and is the largest tree of a home that has one.
//! - **The caches and the trash** of the XDG directories, at their places
//!   in a home: `.cache` and `.local/share/Trash` -- the index itself is
//!   kept in the one.
//! - **A directory tagged as a cache**, by the Cache Directory Tagging
//!   Specification (Bryan Ford, 2004): a file `CACHEDIR.TAG` in it whose
//!   first bytes are the specification's signature. Cargo's `target/`, and
//!   every tool that follows the specification, say so themselves; the
//!   directory is held, its contents are not, and a tag made or removed
//!   later is followed as it happens.
//!
//! A name left out is held without all beneath it -- a directory as a
//! closed one, for a searcher of its folder to walk (decision 0205's
//! amendment of 2026-12-29) -- and is never shown by the shell's search.
//! Files hidden by a dot are held, and ranked after the rest
//! ([`crate::names::Names::search`]); the shell's provider offers none of
//! them ([`crate::provider`]).

use crate::names::{Names, Node, ROOT};

/// The names of directories that hold a repository's own records.
const VERSION_CONTROL: [&[u8]; 5] = [b".git", b".hg", b".svn", b".bzr", b".jj"];

/// The name of a cache's tag.
pub const CACHE_TAG: &[u8] = b"CACHEDIR.TAG";

/// The bytes a cache's tag starts with: "Signature: " and the MD5 sum of
/// `.IsCacheDirectory`, as the specification writes them.
pub const CACHE_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Whether the name `name` in the directory `parent` of `names` is left
/// out: held without all beneath it.
#[must_use]
pub fn excluded(names: &Names, parent: Node, name: &[u8]) -> bool {
    if VERSION_CONTROL.contains(&name) || name == b"node_modules" {
        return true;
    }
    if parent == ROOT {
        return name == b".cache";
    }
    name == b"Trash" && names.path(parent) == b".local/share"
}

/// Whether the first bytes of a file named [`CACHE_TAG`] tag its directory
/// as a cache.
#[must_use]
pub fn is_cache_tag(first: &[u8]) -> bool {
    first.starts_with(CACHE_SIGNATURE)
}

#[cfg(test)]
mod tests {
    use super::{CACHE_SIGNATURE, excluded, is_cache_tag};
    use crate::names::{Kind, Names, ROOT};

    #[test]
    fn a_repository_s_records_packages_caches_and_the_trash_are_left_out() {
        let mut names = Names::new();
        let project = names
            .insert(ROOT, b"project", Kind::Directory)
            .expect("held");
        for name in [
            &b".git"[..],
            b".hg",
            b".svn",
            b".bzr",
            b".jj",
            b"node_modules",
        ] {
            assert!(excluded(&names, project, name), "{name:?}");
            assert!(excluded(&names, ROOT, name), "{name:?}");
        }
        assert!(!excluded(&names, project, b"src"));
        assert!(!excluded(&names, project, b".gitignore"));
        // The cache of the XDG directories, at the home's top alone.
        assert!(excluded(&names, ROOT, b".cache"));
        assert!(!excluded(&names, project, b".cache"));
        // The trash, at its place alone.
        let local = names
            .insert(ROOT, b".local", Kind::Directory)
            .expect("held");
        let share = names
            .insert(local, b"share", Kind::Directory)
            .expect("held");
        assert!(excluded(&names, share, b"Trash"));
        assert!(!excluded(&names, local, b"Trash"));
        assert!(!excluded(&names, ROOT, b"Trash"));
        assert!(!excluded(&names, share, b"applications"));
    }

    #[test]
    fn a_cache_s_tag_is_its_signature_at_its_start() {
        assert!(is_cache_tag(CACHE_SIGNATURE));
        assert!(is_cache_tag(
            b"Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag."
        ));
        assert!(!is_cache_tag(b"Signature: 8a477f597d28d172789f06886806bc5"));
        assert!(!is_cache_tag(
            b" Signature: 8a477f597d28d172789f06886806bc55"
        ));
        assert!(!is_cache_tag(b""));
    }
}
