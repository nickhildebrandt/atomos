// SPDX-License-Identifier: Apache-2.0

//! A tmpfiles.d(5) file, read by `atomos-engine` as `systemd-tmpfiles`
//! reads it -- every file of a finished image, a package's, a recipe's or a
//! person's, which the image's audit judges by where each line stands
//! (§7: every parser boundary). The reading ends in lines or a refusal at a
//! line of the file, never in a panic; each line read is absolute and
//! simplified, and where it stands is judged against a persistent place
//! without a panic, by the matcher of `fnmatch(3)` patterns whatever they
//! hold.
//!
//! Checksums: none.

use atomos_engine::tmpfiles::{self, reach};

/// One run: the input read as a tmpfiles.d(5) file of the system's and of
/// a person's, and each line's path judged against two persistent places.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for manager in [tmpfiles::Manager::System, tmpfiles::Manager::User] {
        judge(text, manager);
    }
}

/// The text `text` read as a file of `manager`'s, and each line judged.
fn judge(text: &str, manager: tmpfiles::Manager) {
    let lines = match tmpfiles::read(text, manager) {
        Ok(lines) => lines,
        Err(refused) => {
            assert!(refused.line >= 1, "a refusal names a line of the file");
            return;
        }
    };
    let image = atomos_modulekit::rootfs::Rootfs::new();
    let places = [
        reach::Persistent {
            path: "/var/lib/kea".to_owned(),
            what: "a state place".to_owned(),
            dataset: None,
        },
        reach::Persistent {
            path: "/srv".to_owned(),
            what: "a dataset".to_owned(),
            dataset: None,
        },
    ];
    let mut previous = 0;
    for line in lines {
        assert!(line.number > previous, "lines are read in order");
        previous = line.number;
        assert!(line.path.starts_with('/'), "a path read is absolute");
        assert_eq!(
            tmpfiles::simplified(&line.path),
            line.path,
            "a path read is simplified"
        );
        let reached = reach::reaching(
            &image,
            &line.path,
            (line.kind.globs(), line.reaches_below()),
            &places,
        );
        assert!(reached.len() <= places.len(), "a place is reached once");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
