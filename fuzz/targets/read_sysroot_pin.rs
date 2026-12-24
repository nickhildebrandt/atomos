// SPDX-License-Identifier: Apache-2.0

//! A pin of a component of atomos's sysroot (roadmap M24.8, §7: every
//! parser boundary): the paths, modes, hashes and links a component lays,
//! which every build script that links against the sysroot reads. Whatever
//! the bytes are, the reader refuses them or reads a pin -- never a crash
//! -- and a pin read names no path out of the sysroot, and is written and
//! read back as itself.

use atomos_sysroot::pin;

/// One run: read the text, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(read) = pin::read(text) else {
        return;
    };
    for path in read.entries.keys() {
        assert!(!path.starts_with('/'), "{path}");
        assert!(
            path.split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."),
            "{path}"
        );
    }
    // Every development link followed to a file the pin names, or to none:
    // never past the pin, whatever loop its links make.
    for path in read.entries.keys() {
        let Some(name) = path
            .strip_prefix("usr/lib/x86_64-linux-gnu/lib")
            .and_then(|rest| rest.strip_suffix(".so"))
        else {
            continue;
        };
        if let Some((file, sha256)) = read.library(name) {
            assert!(
                matches!(read.entries.get(file), Some(pin::Entry::File { sha256: pinned, .. }) if pinned == sha256),
                "{file}"
            );
        }
    }
    // Written back with its header and without the input's comments: read
    // as itself where that is within the reader's bound, refused as too
    // large where not -- which `cargo xtask sysroot pin` checks before it
    // writes one.
    let written = read.text();
    if written.len() <= pin::LARGEST {
        assert_eq!(pin::read(&written), Ok(read));
    } else {
        assert!(matches!(pin::read(&written), Err(pin::Malformed::Large(_))));
    }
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
        eprintln!("read_sysroot_pin: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
