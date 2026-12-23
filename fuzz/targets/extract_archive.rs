// SPDX-License-Identifier: GPL-3.0-or-later

//! An archive, as the Archive Manager of the atomos Desktop opens, tests and
//! extracts one (`atomos-archive-manager-model`; CONTRIBUTING.md 7: every
//! parser boundary): the file identified by its bytes, its tar, ZIP or
//! single compressed stream read, every entry tested, and everything
//! extracted.
//!
//! The engine answers or refuses, never panics, and stops; and, whatever
//! the archive's names and links say, nothing is written outside the
//! destination folder -- the property the extraction is built on, held
//! after every input: a folder beside it stays empty, and every path
//! written lies under it. A seed is a tar as GNU tar writes it, bare and
//! under each compression the engine reads, a gzip of one file, a ZIP as
//! Python's `zipfile` writes it -- folders, files and a link in each -- and
//! a tar and a ZIP cut short.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::destination::Destination;
use atomos_archive_manager_model::extraction::{self, Request};
use atomos_archive_manager_model::reading;
use atomos_archive_manager_model::time::Utc;

/// The most an input's entries may hold to be extracted: what a small
/// input expands to stays on the scratch disk, and quick.
const EXTRACTED: u64 = 16 << 20;

/// Bounds small enough that a pathological listing ends quickly.
const LIMITS: Limits = Limits {
    entries: 4096,
    name_bytes: 4096,
    depth: 64,
    link_bytes: 4096,
};

/// The folder this process works in, under the system's temporary one.
#[expect(
    clippy::disallowed_methods,
    reason = "AFL runs no test harness and so has no TempDir: one folder of this process's own (ci/owners.tsv)"
)]
fn scratch() -> PathBuf {
    std::env::temp_dir().join(format!("extract_archive-{}", std::process::id()))
}

/// Removes `folder` whole, after opening every folder under it to its
/// owner: an archive may give its folders no permissions.
fn cleared(folder: &Path) {
    fn opened(folder: &Path) {
        let _ = std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700));
        if let Ok(entries) = std::fs::read_dir(folder) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    opened(&entry.path());
                }
            }
        }
    }
    opened(folder);
    let _ = std::fs::remove_dir_all(folder);
}

/// Every path under `folder`, links not followed.
fn under(folder: &Path, found: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                under(&path, found);
            }
            found.push(path);
        }
    }
}

fn exercise(data: &[u8]) {
    let root = scratch();
    cleared(&root);
    let into = root.join("out");
    let beside = root.join("beside");
    if std::fs::create_dir_all(&into).is_err() || std::fs::create_dir(&beside).is_err() {
        return;
    }
    let input = root.join("input");
    if std::fs::write(&input, data).is_err() {
        return;
    }
    let control = Control::new();
    if let Ok(archive) = reading::open(&input, &LIMITS, &control) {
        let _ = reading::test(&archive, &control);
        if archive.listing.total_size() <= EXTRACTED {
            if let Ok(destination) = Destination::open(&into) {
                let request = Request {
                    keep_structure: true,
                    ..Request::default()
                };
                let _ = extraction::extract(&archive, &request, &destination, &Utc, &control);
            }
        }
    }
    let mut written = Vec::new();
    under(&root, &mut written);
    for path in written {
        assert!(
            path == input || path == beside || path == into || path.starts_with(&into),
            "{} was written outside the destination",
            path.display()
        );
    }
    cleared(&root);
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("extract_archive: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
