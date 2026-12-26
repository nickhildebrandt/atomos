// SPDX-License-Identifier: Apache-2.0

//! What only a build instrumented for coverage does (`cargo llvm-cov` builds
//! with `--cfg=coverage`): keep the record of what the programs' process ran.
//!
//! That process stands in the sandbox's own `/dev` as it ends, so that its
//! record is not the image's ([`runner`](super::runner)) -- and so it was nobody's, and what
//! it does before the programs start went unmeasured. So a file system of its
//! own, nothing of the host's in it, is mounted in
//! that `/dev` for the record, and the process told to write there; once it
//! has ended, this process copies the records out to where the build keeps
//! its own. Nothing of the host is writable from inside: a program in the
//! sandbox can at most make up numbers. A binary atomos ships is never built
//! so.

use std::ffi::OsStr;
use std::path::Path;

use super::OrUnavailable as _;

/// Where in the sandbox's own `/dev` the records are written.
const PLACE: &str = ".coverage";

/// The most a record is copied out at: the instrumented build's largest
/// is tens of mebibytes.
pub(super) const LARGEST: u64 = 256 << 20;

/// A file system of its own for the records, in `dev`: a program can
/// neither run nor make devices there, and it holds nothing but them.
/// Made whether or not a record is asked for: the build is one for
/// measuring, and an empty place costs nothing.
pub(super) fn mounted_in(dev: &Path) -> Result<(), super::Error> {
    let place = dev.join(PLACE);
    std::fs::create_dir(&place).map_err(|source| super::Error::Io {
        path: place.display().to_string(),
        source,
    })?;
    atomos_syscall::mount::mount(
        "tmpfs",
        &place,
        "tmpfs",
        atomos_syscall::mount::MountFlags::NOSUID
            | atomos_syscall::mount::MountFlags::NODEV
            | atomos_syscall::mount::MountFlags::NOEXEC,
        c"mode=0700,size=512m,nr_inodes=64",
    )
    .or_unavailable("the coverage records' place could not be made in /dev")
}

/// The record's name, as the programs' process standing in `/dev` reaches
/// the place for it -- written as the process ends, not counted into as
/// it runs: LLVM's continuous mode (`%c`, decision 0139) maps the record
/// as a process starts, and this one starts where the place is not yet
/// there.
pub(super) fn as_the_runner_writes_it() -> Option<std::ffi::OsString> {
    let path = std::env::var_os(super::PROFILE)?;
    let name = Path::new(&path).file_name()?.to_str()?.replace("%c", "");
    Some(Path::new("/dev").join(PLACE).join(name).into_os_string())
}

/// The records the programs' process wrote in `dev`, copied out to where
/// the build keeps its own: beside `profile`, the path of this process's
/// record as its environment names it ([`copied`]). None where it names
/// none.
pub(super) fn copied_out(dev: &Path, profile: Option<&OsStr>) {
    if let Some(directory) = profile.and_then(|path| Path::new(path).parent()) {
        copied(&dev.join(PLACE), directory);
    }
}

/// The records in `place` copied into `directory`, each under a name of
/// its own: regular files of the record's ending only, opened without
/// following a link -- the programs could have put one there, or a pipe.
/// Never an error: a record that is not copied is a line that counts as
/// not run.
pub(super) fn copied(place: &Path, directory: &Path) {
    use std::io::Read as _;

    use atomos_syscall::fs::{Mode, OFlags};

    let Ok((place, entries)) = atomos_syscall::fs::open(
        place,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(|place| atomos_syscall::fs::Dir::read_from(&place).map(|entries| (place, entries))) else {
        return;
    };
    for (index, entry) in entries.flatten().enumerate() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".profraw") {
            continue;
        }
        let Ok(file) = atomos_syscall::fs::openat(
            &place,
            entry.file_name(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let file = std::fs::File::from(file);
        if !file
            .metadata()
            .is_ok_and(|found| found.is_file() && found.len() <= LARGEST)
        {
            continue;
        }
        // A name no other run's record has: this process's id is the
        // same in every run, being its namespace's, and so is the
        // record's own name. The clock, and the next one where two runs
        // met on it.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let Some(mut out) = (0..64).find_map(|again| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(directory.join(format!("atomos-sandbox-{now}-{index}-{again}.profraw")))
                .ok()
        }) else {
            continue;
        };
        let _ = std::io::copy(&mut file.take(LARGEST), &mut out);
    }
}

#[cfg(test)]
mod tests {
    /// Requirement: a record that is not copied is a line counted as not
    /// run, never an error (decision 0139). Technique: error guessing -- a
    /// place for the records that is not there. Oracle: nothing copied, and
    /// nothing made where they would have gone.
    #[test]
    fn a_place_that_is_not_there_copies_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let into = directory.path().join("records");
        super::copied(&directory.path().join("not-there"), &into);
        assert!(!into.exists());
    }
}
