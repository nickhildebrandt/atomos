// SPDX-License-Identifier: Apache-2.0

//! What only a build instrumented for coverage does (`cargo llvm-cov` builds
//! with `--cfg=coverage`): keep the record of what the programs' process ran.
//!
//! That process stands in the sandbox's own `/dev` as it ends, so that its
//! record is not the image's ([`runner`](super::runner)) -- and so it was
//! nobody's, and what it does before the programs start went unmeasured. So
//! a file system of its own, nothing of the host's in it, is mounted in
//! that `/dev` for the record, and the process told to write there; once it
//! has ended, this process copies the records out to where the build keeps
//! its own. Nothing of the host is writable from inside: a program in the
//! sandbox can at most make up numbers. A binary atomos ships is never built
//! so.

use std::path::Path;

use super::{At as _, OrUnavailable as _};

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
    std::fs::create_dir(&place).at(place.display())?;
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

/// The records' place in `merged`'s `/dev` seen at `/dev/.coverage` in
/// the programs' process's own mount table from before its root changes
/// as well: its record is named for where the place is once the tree is
/// the root ([`as_the_runner_writes_it`]), and a process that fails
/// before that -- refusing a link where `/proc` goes, say -- writes it
/// there as it ends too, rather than into the build machine's `/dev`,
/// where nothing is, and the lines it ran count. The sandbox's own
/// `/dev` over the machine's, and the place over its own mount point
/// there: a bind takes no mount below its source with it.
pub(super) fn reachable_before_the_root(merged: &Path) -> Result<(), super::Error> {
    let dev = merged.join("dev");
    atomos_syscall::mount::mount_bind(&dev, "/dev")
        .and_then(|()| {
            atomos_syscall::mount::mount_bind(&dev.join(PLACE), &Path::new("/dev").join(PLACE))
        })
        .or_unavailable("the coverage records' place could not be reached before the root")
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
/// the build keeps its own ([`copied`]).
pub(super) fn copied_out(dev: &Path) {
    if let Some(directory) = std::env::var_os(super::PROFILE)
        .and_then(|path| Path::new(&path).parent().map(Path::to_path_buf))
    {
        copied(&dev.join(PLACE), &directory);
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

    let Ok(place) = atomos_syscall::fs::open(
        place,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    let Ok(entries) = atomos_syscall::fs::Dir::read_from(&place) else {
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
