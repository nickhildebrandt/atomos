// SPDX-License-Identifier: Apache-2.0

//! The record of what the unit builder placed in an image: each unit, drop-in
//! and link it wrote, by its path and a digest of what is there -- a file's
//! bytes, a link's target. Only this module adds to it ([`note`] is private to
//! it), so that whoever holds an image to its units can tell the builder's
//! from a unit any other code put in a directory systemd reads units from,
//! header and all (archreview-r3).
//!
//! What is noted is the whole entry as systemd reads it: a file's bytes or a
//! link's target, its mode and its owner -- a unit the builder wrote and
//! another writer made writable, or gave away, is no longer the builder's.
//!
//! Kept for the process rather than beside one image: the builder's functions
//! take a tree and nothing that names the build, and the same path with the
//! same entry is the builder's work whichever build wrote it. It grows by a
//! path and 32 bytes for each unit and link placed, a few hundred a build,
//! and is never emptied: a process that builds many images holds them all.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use atomos_cryptography::digest::{Framed, SHA256};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// Each `(path without its leading slash, digest)` the builder placed.
static PLACED: Mutex<BTreeSet<(String, [u8; SHA256])>> = Mutex::new(BTreeSet::new());

/// What is at a path, as the record keeps it: a file's bytes or a link's
/// target, each told from the other, with its mode and owner, each a field
/// of one framed digest (CONTRIBUTING.md section 13); `None` for what the
/// builder never writes -- a directory, a hard link.
fn digest(entry: &Entry) -> Option<[u8; SHA256]> {
    let (kind, bytes): (&[u8], &[u8]) = match &entry.content {
        Content::File(bytes) => (b"file", bytes),
        Content::Symlink(target) => (b"link", target.as_bytes()),
        Content::Directory | Content::HardLink(_) => return None,
    };
    let mut digest = Framed::new("atomos unit builder entry");
    digest
        .field(kind)
        .field(&entry.mode.to_be_bytes())
        .field(&entry.owner.uid.to_be_bytes())
        .field(&entry.owner.gid.to_be_bytes())
        .field(bytes);
    Some(digest.finish())
}

/// Note what the builder just placed at `path` of `rootfs`, as it is there.
pub(super) fn note(rootfs: &Rootfs, path: &str) {
    let Some(digest) = rootfs.entry(path).and_then(digest) else {
        return;
    };
    PLACED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((path.trim_start_matches('/').to_owned(), digest));
}

/// Whether `entry`, at `path` of an image, is what the unit builder placed
/// there: the same file, byte for byte, or the same link, with the same mode
/// and owner.
#[must_use]
pub fn placed_by_the_builder(path: &str, entry: &Entry) -> bool {
    digest(entry).is_some_and(|digest| {
        PLACED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(path.trim_start_matches('/').to_owned(), digest))
    })
}

#[cfg(test)]
mod tests {
    //! The record against what the builder placed and what it did not.

    use atomos_modulekit::rootfs::{Entry, Rootfs};

    use super::{note, placed_by_the_builder};

    /// Requirement: archreview-r3 -- a unit in an image is told the
    /// builder's by a record only the builder adds to, never by its header.
    /// Technique: equivalence partitioning -- a file and a link the builder
    /// noted, the same path with other bytes or another target, the same
    /// bytes with another mode or owner, a path never noted, and a
    /// directory, which the builder never places. Oracle: the record's
    /// definition: the same path and the same entry, and nothing else.
    #[test]
    fn only_what_the_builder_noted_is_the_builder_s_byte_for_byte() {
        let path = "/etc/systemd/system/record-test.service";
        let link = "/etc/systemd/system/multi-user.target.wants/record-test.service";
        let mut image = Rootfs::new();
        image
            .write(path, b"# Written by atomos: a test.\n[Service]\n", 0o644)
            .expect("written");
        image.link(link, "../record-test.service").expect("linked");
        note(&image, path);
        note(&image, link);
        let entry = |image: &Rootfs, at: &str| image.entry(at).expect("there").clone();
        assert!(placed_by_the_builder(path, &entry(&image, path)));
        assert!(placed_by_the_builder(
            link.trim_start_matches('/'),
            &entry(&image, link)
        ));
        let mut other = Rootfs::new();
        other
            .write(
                path,
                b"# Written by atomos: a test.\n[Service]\nUser=root\n",
                0o644,
            )
            .expect("written");
        other
            .link(link, "/usr/lib/atomos/record-test.service")
            .expect("linked");
        assert!(!placed_by_the_builder(path, &entry(&other, path)));
        assert!(!placed_by_the_builder(link, &entry(&other, link)));
        assert!(!placed_by_the_builder(
            "/etc/systemd/system/never-noted.service",
            &entry(&image, path)
        ));
        assert!(!placed_by_the_builder(
            "/etc/systemd/system",
            &Entry::directory(0o755)
        ));
        // The same bytes made writable by others, or given to another
        // owner: no longer the builder's.
        let mut widened = entry(&image, path);
        widened.mode = 0o666;
        assert!(!placed_by_the_builder(path, &widened));
        let given = entry(&image, path).owned_by(atomos_modulekit::rootfs::Owner {
            uid: 1000,
            gid: 1000,
        });
        assert!(!placed_by_the_builder(path, &given));
        // A directory noted is no record.
        image
            .directory(
                "/etc/systemd/system/a.service.d",
                0o755,
                atomos_modulekit::rootfs::Owner::ROOT,
            )
            .expect("made");
        note(&image, "/etc/systemd/system/a.service.d");
        assert!(!placed_by_the_builder(
            "/etc/systemd/system/a.service.d",
            &entry(&image, "/etc/systemd/system/a.service.d")
        ));
    }
}
