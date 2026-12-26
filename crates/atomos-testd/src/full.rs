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

use std::io::Write;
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
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .map_err(|error| format!("{}: {}", file.display(), said(&error)))?;
    kept_full(&file, opened, &chunk, (FILLING, HELD))
}

/// `opened`, the file at `file`, filled with `chunk` until a write is
/// refused, for no longer than `within`; held full for `held`, and removed
/// again: how many bytes it took -- or why it was not full.
fn kept_full(
    file: &Path,
    mut opened: std::fs::File,
    chunk: &[u8],
    (within, held): (Duration, Duration),
) -> Result<u64, String> {
    let (written, refused) = match written_until_refused(&mut opened, chunk, within) {
        Filling::Refused { written, refusal } => (written, refusal),
        Filling::Overdue { written } => {
            let _ = std::fs::remove_file(file);
            return Err(format!(
                "not full after {} s, {written} bytes in",
                within.as_secs()
            ));
        }
    };
    let _ = opened.sync_all();
    std::thread::sleep(held);
    drop(opened);
    emptied(written, &refused, std::fs::remove_file(file))
}

/// How filling a place ended: a write refused, after `written` bytes went
/// in -- or the time given was over first, with `written` bytes in.
#[derive(Debug)]
enum Filling {
    Refused {
        written: u64,
        refusal: std::io::Error,
    },
    Overdue {
        written: u64,
    },
}

/// `chunk` written to `file` again and again until a write is refused, for
/// no longer than `within`: how many bytes went in, and the refusal -- or
/// how many went in by the time `within` was reached.
fn written_until_refused(mut file: impl Write, chunk: &[u8], within: Duration) -> Filling {
    let started = Instant::now();
    let mut written: u64 = 0;
    loop {
        let refusal = match file.write(chunk) {
            Ok(0) => std::io::Error::other("a write wrote nothing"),
            Ok(count) => {
                written += count as u64;
                if started.elapsed() >= within {
                    return Filling::Overdue { written };
                }
                continue;
            }
            Err(error) => error,
        };
        return Filling::Refused { written, refusal };
    }
}

/// What filling a place came to: the `written` bytes, where the write that
/// ended it was `refused` for want of space (ENOSPC) and nothing else, and
/// the file was `removed` again.
fn emptied(
    written: u64,
    refused: &std::io::Error,
    removed: std::io::Result<()>,
) -> Result<u64, String> {
    if refused.raw_os_error() != Some(28) {
        return Err(format!(
            "{written} bytes in, a write was refused: {}",
            said(refused)
        ));
    }
    removed.map_err(|error| format!("full, and not emptied again: {}", said(&error)))?;
    Ok(written)
}

/// Every place filled in turn, each said as `TESTD full <place> <bytes>` --
/// or with why after a tab -- and `TESTD full done` after the last.
pub(crate) fn fill_each() {
    fill_each_of(places(), filled, |line| println!("{line}"));
}

/// [`fill_each`], of the `places` given, each filled by `fill` and said by
/// `say` as soon as it is.
fn fill_each_of(
    places: Vec<(String, PathBuf)>,
    fill: impl Fn(&Path) -> Result<u64, String>,
    mut say: impl FnMut(&str),
) {
    for (name, at) in places {
        match fill(&at) {
            Ok(bytes) => say(&format!("TESTD full {name} {bytes}")),
            Err(why) => say(&format!("TESTD full {name}\t{why}")),
        }
    }
    say("TESTD full done");
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        Filling, emptied, fill_each_of, filled, kept_full, places_in, written_until_refused,
    };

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

    /// A place that takes `room` bytes, then refuses each write as `then`
    /// is.
    struct Place {
        room: usize,
        then: fn() -> std::io::Error,
        written: usize,
    }

    impl std::io::Write for Place {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let count = bytes.len().min(self.room - self.written);
            if count == 0 {
                return Err((self.then)());
            }
            self.written += count;
            Ok(count)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// Q-265, a place is filled until a write is refused.
    ///
    /// The cases: the last write a short one, then the refusal.
    ///
    /// Decided by: write(2), a write short of room writes what fits, and the next is refused;
    /// every byte written is counted.
    #[test]
    fn a_place_is_written_until_it_refuses_and_every_byte_is_counted() {
        let place = Place {
            room: 10,
            then: || std::io::Error::from_raw_os_error(28),
            written: 0,
        };
        let Filling::Refused { written, refusal } =
            written_until_refused(place, &[0; 4], super::FILLING)
        else {
            panic!("a place of ten bytes was not refused within its time");
        };
        assert_eq!((written, refusal.raw_os_error()), (10, Some(28)));
    }

    /// Technique: fault-injection. Oracle: specification.
    ///
    /// A write that writes nothing ends the filling as a refusal, never a loop without end.
    ///
    /// Decided by: write(2) -- zero bytes for a buffer of some is no progress.
    #[test]
    fn a_write_that_writes_nothing_is_a_refusal() {
        struct Nothing;
        impl std::io::Write for Nothing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Ok(0)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let Filling::Refused { written, refusal } =
            written_until_refused(Nothing, &[0; 4], super::FILLING)
        else {
            panic!("a write of nothing was not taken for a refusal");
        };
        assert_eq!(written, 0);
        assert_eq!(refusal.to_string(), "a write wrote nothing");
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A place too large to fill within its time is given up and said, with what went in.
    ///
    /// The cases: a time of nought, past after the first write.
    ///
    /// Decided by: the bound `within`.
    #[test]
    fn a_place_not_full_within_its_time_is_given_up() {
        let place = Place {
            room: usize::MAX,
            then: || std::io::Error::from_raw_os_error(28),
            written: 0,
        };
        let filling = written_until_refused(place, &[0; 4], Duration::ZERO);
        assert!(
            matches!(filling, Filling::Overdue { written: 4 }),
            "{filling:?}"
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-265, full is a write refused for want of space and nothing else, and the place is
    /// emptied again.
    ///
    /// The cases: of the refusal and of the removal.
    ///
    /// Decided by: errno(3), ENOSPC is 28.
    #[test]
    fn full_is_a_write_refused_for_want_of_space_and_the_place_emptied() {
        let full = std::io::Error::from_raw_os_error(28);
        assert_eq!(emptied(7, &full, Ok(())), Ok(7));
        let Err(why) = emptied(7, &full, Err(std::io::Error::from_raw_os_error(13))) else {
            panic!("a place not emptied again passed");
        };
        assert!(
            why.starts_with("full, and not emptied again: ") && why.ends_with("(os error 13)"),
            "{why}"
        );
        let Err(why) = emptied(7, &std::io::Error::from_raw_os_error(5), Ok(())) else {
            panic!("a write refused for another reason was taken for full");
        };
        assert!(
            why.starts_with("7 bytes in, a write was refused: ") && why.ends_with("(os error 5)"),
            "{why}"
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// docs/boot/testd.md, `full`: each place said as it is filled -- its bytes, or why after a
    /// tab -- and `done` after the last.
    ///
    /// The cases: a place filled and one not.
    ///
    /// Decided by: the specification's lines.
    #[test]
    fn each_place_is_said_as_it_is_filled_and_done_after_the_last() {
        let places = vec![
            ("upper".to_owned(), PathBuf::from("/")),
            ("pool at /srv".to_owned(), PathBuf::from("/srv")),
        ];
        let mut said = Vec::new();
        fill_each_of(
            places,
            |at: &Path| {
                if at == Path::new("/") {
                    Ok(1024)
                } else {
                    Err("not full after 300 s".to_owned())
                }
            },
            |line| said.push(line.to_owned()),
        );
        assert_eq!(
            said,
            [
                "TESTD full upper 1024",
                "TESTD full pool at /srv\tnot full after 300 s",
                "TESTD full done",
            ]
        );
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// Q-265, a place full is held full and emptied, and said with the bytes it took; one not
    /// full within its time is emptied and given up.
    ///
    /// The cases: a file the kernel refuses every write to, a file that takes every write.
    ///
    /// Decided by: null(4), /dev/full refuses each write with ENOSPC; and the file is gone
    /// afterwards either way.
    #[test]
    fn a_place_full_is_emptied_and_one_never_full_is_given_up_and_emptied() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-full-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join(super::FILE);
        std::fs::write(&file, b"").expect("written");
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("the kernel's full device");
        assert_eq!(
            kept_full(&file, full, &[0; 4], (super::FILLING, Duration::ZERO)),
            Ok(0)
        );
        assert!(!file.exists(), "emptied again");
        let endless = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
            .expect("made");
        assert_eq!(
            kept_full(&file, endless, &[0; 4], (Duration::ZERO, Duration::ZERO)),
            Err("not full after 0 s, 4 bytes in".to_owned())
        );
        assert!(!file.exists(), "emptied as it was given up");
    }
}
