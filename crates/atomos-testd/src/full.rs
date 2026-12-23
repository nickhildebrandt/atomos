// SPDX-License-Identifier: Apache-2.0

//! A full disk (Q-265): what a machine is to come back from once a place it
//! writes to is full -- the root's writable layer, which every machine has,
//! and each pool, where it has one. Each filled in turn, as root, with what
//! does not compress, until a write is refused; held full a moment, for what
//! runs to meet it; then emptied. Told on the daemon's line, `full`, as a
//! disturbance, after which every claim that held is asked again.
//!
//! Only the file system a place is, never the ESP or anything mounted from
//! the image itself: the writable layer is the overlay the root is, a pool a
//! file system of btrfs's, each once however many subvolumes it is mounted
//! as.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_mounts::Mount;

/// What each place is filled with, a mebibyte at a time: drawn once from the
/// policy's randomness, which no compression makes smaller -- zstd's in a
/// pool, zRAM's where the writable layer is swapped out.
const CHUNK: usize = 1 << 20;

/// How long a place is held full, for what runs to meet it.
const HELD: Duration = Duration::from_secs(5);

/// How long one place may take to fill: past it, a place this large is not
/// one a test fills.
const FILLING: Duration = Duration::from_mins(5);

/// The file a place is filled with, at its root.
const FILE: &str = ".atomos-full";

/// Each place that fills, by what it is called and where it is mounted: the
/// writable layer, `upper`, at `/`, and each pool by its mount point --
/// once each, by its device.
pub(crate) fn places() -> Vec<(String, PathBuf)> {
    places_in(&atomos_mounts::table().unwrap_or_default())
}

/// [`places`], of a mount table.
fn places_in(mounts: &[Mount]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut devices: Vec<&str> = Vec::new();
    for mount in mounts {
        match mount.kind.as_str() {
            "overlay" if mount.point == Path::new("/") => {
                out.push(("upper".to_owned(), PathBuf::from("/")));
            }
            "btrfs" if !devices.contains(&mount.device.as_str()) => {
                devices.push(&mount.device);
                out.push((
                    format!("pool at {}", mount.point.display()),
                    mount.point.clone(),
                ));
            }
            _ => {}
        }
    }
    out
}

/// `at` filled until a write is refused, held full, and emptied: how many
/// bytes it took -- or why it was not.
pub(crate) fn filled(at: &Path) -> Result<u64, String> {
    let file = at.join(FILE);
    let mut chunk = vec![0_u8; CHUNK];
    atomos_cryptography::random::public(&mut chunk)
        .map_err(|error| format!("no randomness to fill it with: {}", said(&error)))?;
    let mut opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .map_err(|error| format!("{}: {}", file.display(), said(&error)))?;
    let started = Instant::now();
    let mut written: u64 = 0;
    let refused = loop {
        match opened.write(&chunk) {
            Ok(0) => break std::io::Error::other("a write wrote nothing"),
            Ok(count) => written += count as u64,
            Err(error) => break error,
        }
        if started.elapsed() > FILLING {
            let _ = std::fs::remove_file(&file);
            return Err(format!(
                "not full after {} s, {written} bytes in",
                FILLING.as_secs()
            ));
        }
    };
    let _ = opened.sync_all();
    #[expect(
        clippy::disallowed_methods,
        reason = "the place held full for HELD, the time what runs is given to meet a full \
                  disk: the duration is the disturbance itself, and no event ends it"
    )]
    std::thread::sleep(HELD);
    drop(opened);
    let removed = std::fs::remove_file(&file);
    // Full: a write refused for want of space (ENOSPC), and nothing else.
    if refused.raw_os_error() != Some(28) {
        return Err(format!(
            "{written} bytes in, a write was refused: {refused}"
        ));
    }
    removed.map_err(|error| format!("full, and not emptied again: {}", said(&error)))?;
    Ok(written)
}

/// Every place filled in turn, each said as `TESTD full <place> <bytes>` --
/// or with why after a tab -- and `TESTD full done` after the last.
pub(crate) fn fill_each() {
    for (name, at) in places() {
        match filled(&at) {
            Ok(bytes) => println!("TESTD full {name} {bytes}"),
            Err(why) => println!("TESTD full {name}\t{why}"),
        }
    }
    println!("TESTD full done");
}

#[cfg(test)]
mod tests {
    use super::{filled, places_in};

    #[test]
    fn the_places_that_fill_are_the_root_s_overlay_and_each_pool_once() {
        let mounts = atomos_mounts::read(
            b"\
22 1 0:21 / / rw,relatime - overlay overlay rw,lowerdir=/lower,upperdir=/upper/upper
28 22 0:25 / /boot/efi rw - vfat /dev/vda1 rw
30 22 0:40 /@data /srv/data rw - btrfs /dev/vdb rw
31 22 0:40 /@home /srv/home rw - btrfs /dev/vdb rw
32 22 0:41 / /srv/other rw - btrfs /dev/vdc rw
33 22 0:22 / /tmp rw - tmpfs tmpfs rw
",
        )
        .expect("a mount table");
        let names: Vec<String> = places_in(&mounts)
            .into_iter()
            .map(|(name, at)| format!("{name}={}", at.display()))
            .collect();
        assert_eq!(
            names,
            [
                "upper=/",
                "pool at /srv/data=/srv/data",
                "pool at /srv/other=/srv/other"
            ]
        );
    }

    #[test]
    fn a_place_that_is_already_filled_is_said() {
        // Its file there already: another fill of it, which is not this one.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-full-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::write(at.join(super::FILE), b"").expect("written");
        let why = filled(at).expect_err("there already");
        assert!(why.contains(".atomos-full"), "{why}");
    }
}
