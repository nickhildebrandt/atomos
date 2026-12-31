// SPDX-License-Identifier: Apache-2.0

//! The files every 7z fixture holds, made the same at every run: what
//! 7-Zip was given to make the fixtures (`oracles.rs`, under
//! `ATOMOS_BLESS=1`), and what the reader must give back of each.

use std::path::Path;

use atomos_syscall_process::random::Seeded;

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

/// Bytes as the workspace's one seeded generator gives them from `seed`,
/// the same at every run.
pub(crate) fn noise(length: usize, seed: u64) -> Vec<u8> {
    let mut stream = Seeded::new(seed);
    (0..length)
        .map(|_| stream.draw().to_le_bytes()[0])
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
                    installed(parent, FOLDER_MODE, None);
                }
                installed(&path, FILE_MODE, Some(bytes.as_slice()));
                std::fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|file| file.set_modified(time))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            Source::Folder(name) => installed(&place.join(name), FOLDER_MODE, None),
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

/// The file at `path` made of `bytes`, or the folder at `path` where
/// `bytes` is `None`, made with `mode` by what makes it (CONTRIBUTING.md
/// §3, "A state is set once, where it arises"): GNU coreutils' `install`,
/// in a process of its own, whose `-m` is the mode whatever the umask.
fn installed(path: &Path, mode: u32, bytes: Option<&[u8]>) {
    let mode = format!("{mode:o}");
    let mut arguments = vec![std::ffi::OsStr::new("-m"), std::ffi::OsStr::new(&mode)];
    arguments.extend(match bytes {
        Some(_) => [
            std::ffi::OsStr::new("-T"),
            std::ffi::OsStr::new("/dev/stdin"),
        ],
        None => [std::ffi::OsStr::new("-d"), std::ffi::OsStr::new("--")],
    });
    arguments.push(path.as_os_str());
    let output = atomos_testkit::run::Run::new("/usr/bin/install")
        .args(arguments)
        .env("LC_ALL", "C")
        .input(bytes.unwrap_or_default())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "{}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}
