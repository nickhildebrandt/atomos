// SPDX-License-Identifier: Apache-2.0

//! The files every 7z fixture holds, made the same at every run: what
//! 7-Zip was given to make the fixtures (`oracles.rs`, under
//! `ATOMOS_BLESS=1`), and what the reader must give back of each.

use std::path::Path;

/// One source: its name in the archive, and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    /// A file and its bytes.
    File(&'static str, Vec<u8>),
    /// An empty folder.
    Folder(&'static str),
    /// A symbolic link and its target.
    Link(&'static str, &'static str),
}

/// A text a compressor shrinks, of `length` bytes.
pub(crate) fn text(length: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog\n"
        .iter()
        .copied()
        .cycle()
        .take(length)
        .collect()
}

/// Bytes as a pseudo-random generator gives them, the same at every run.
pub(crate) fn noise(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[3]
        })
        .collect()
}

/// Machine code's shape for the branch converters: a run of instructions
/// in which calls (`E8`), jumps (`E9`) and conditional jumps (`0F 8x`) to
/// nearby targets recur, so that x86's converters and BCJ2 convert many,
/// and the others find their own patterns in the noise between.
pub(crate) fn code(length: usize) -> Vec<u8> {
    let filler = noise(length, 0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(length + 8);
    let mut place = 0_usize;
    while out.len() < length {
        let target = u32::try_from(place % 4096).unwrap_or(0);
        match place % 5 {
            0 => {
                out.push(0xe8);
                out.extend(target.to_le_bytes());
            }
            1 => {
                out.push(0xe9);
                out.extend(target.wrapping_neg().to_le_bytes());
            }
            2 => {
                out.extend([0x0f, 0x84]);
                out.extend(target.to_le_bytes());
            }
            _ => out.extend_from_slice(&filler[out.len()..(out.len() + 7).min(length)]),
        }
        place += 1;
    }
    out.truncate(length);
    out
}

/// The sources, in the order 7-Zip is given them.
pub(crate) fn sources() -> Vec<Source> {
    vec![
        Source::File("text.txt", text(20_000)),
        Source::File("noise.bin", noise(4096, 0x2545_f491_4f6c_dd1d)),
        Source::File("code.bin", code(16_384)),
        Source::File("empty", Vec::new()),
        Source::Folder("folder"),
        Source::File("nested/Gr\u{fc}\u{df}e \u{65e5}\u{672c}.txt", text(1000)),
        Source::Link("link", "text.txt"),
    ]
}

/// The sources laid out under `place`, each file's time 2026-12-28 12:00
/// UTC, and each file's mode [`FILE_MODE`] and each folder's
/// [`FOLDER_MODE`] whatever the process's umask: 7-Zip keeps the modes,
/// and the fixtures were made with these.
pub(crate) fn lay_out(place: &Path) {
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(MODIFIED);
    for source in sources() {
        match source {
            Source::File(name, bytes) => {
                let path = place.join(name);
                if let Some(parent) = path.parent().filter(|parent| *parent != place) {
                    std::fs::create_dir_all(parent)
                        .and_then(|()| moded(parent, FOLDER_MODE))
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                }
                std::fs::write(&path, bytes)
                    .and_then(|()| moded(&path, FILE_MODE))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                std::fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|file| file.set_modified(time))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            Source::Folder(name) => std::fs::create_dir_all(place.join(name))
                .and_then(|()| moded(&place.join(name), FOLDER_MODE))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            Source::Link(name, target) => std::os::unix::fs::symlink(target, place.join(name))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        }
    }
}

/// Every source's file time: 2026-12-28 12:00 UTC.
pub(crate) const MODIFIED: u64 = 1_798_459_200;

/// Every source file's mode: read and write for its owner and group, read
/// for others.
const FILE_MODE: u32 = 0o664;

/// Every source folder's mode: [`FILE_MODE`], and entered by all.
const FOLDER_MODE: u32 = 0o775;

/// The file or folder at `path` given `mode`.
fn moded(path: &Path, mode: u32) -> Result<(), std::io::Error> {
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
}
