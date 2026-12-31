// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-712, REQ-BUILD-713. Technique: property. Oracle: invariant.
//! The phase that makes an image's caches over its finished tree (§7: every
//! parser boundary; roadmap M15.102), of what atomos reads itself there: the
//! journal's catalogue files, every unit that asks whether `/etc` or `/var`
//! needs an update with its drop-ins, and the accounts a `sysusers.d` file
//! names with the image's own users and groups -- each written by whoever
//! wrote the package that ships it. The input is the files' texts, one after
//! another, separated by a NUL byte, each given to the next place of
//! [`PLACES`]. The tree holds none of the image's seven cache builders, so
//! the phase runs none, and a sandbox that refuses every program stands in
//! for the build's. The phase ends in caches or in a message, never in a
//! panic, and what it makes holds: the stamps are laid last, every file it
//! names is in the tree, and made again from the same tree it is the same
//! bytes. Its seeds are a catalogue entry beside a unit atomos knows, a unit
//! nobody knows, and accounts all made.
//!
//! Checksums: none.

use atomos_engine::image_caches::authority::Declared;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::Refusing;

/// Where the input's files are written, in order: a catalogue file, a unit
/// and a unit's drop-in, the accounts to make and the image's users and
/// groups.
const PLACES: [&str; 6] = [
    "/usr/lib/systemd/catalog/fuzzed.de.catalog",
    "/usr/lib/systemd/system/ldconfig.service",
    "/etc/systemd/system/fuzzed.service.d/fuzzed.conf",
    "/usr/lib/sysusers.d/fuzzed.conf",
    "/etc/passwd",
    "/etc/group",
];

/// The tree the input's files make: a finished image's, its units and
/// drop-ins laid as the package manager lays a package's.
#[expect(
    clippy::disallowed_methods,
    reason = "a fuzz target lays a tree as the package manager does, systemd's directories open to it (ci/owners.tsv)"
)]
fn tree(data: &[u8]) -> Rootfs {
    let mut tree = Rootfs::payload();
    for (place, contents) in PLACES.iter().zip(data.split(|byte| *byte == 0)) {
        if tree.write(place, contents, 0o644).is_err() {
            return tree;
        }
    }
    tree
}

/// One run: the caches made over the input's tree.
fn exercise(data: &[u8]) {
    let mut tree = tree(data);
    let mut again = self::tree(data);
    let declared = Declared::default();
    match atomos_engine::image_caches::built(&mut tree, &Refusing, (None, &declared)) {
        Ok(made) => {
            assert!(made.ran.is_empty());
            let written = &made.written;
            assert_eq!(
                written[written.len() - 2..],
                ["/etc/.updated", "/var/.updated"]
            );
            assert!(written.iter().all(|path| tree.read(path).is_some()));
            atomos_engine::image_caches::built(&mut again, &Refusing, (None, &declared))
                .expect("made again");
            assert_eq!(again.entries(), tree.entries());
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
