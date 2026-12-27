// SPDX-License-Identifier: Apache-2.0

//! A `/dev` of the sandbox's own, for every shape of the sandbox: the
//! build machine's harmless devices bound one by one, and nothing that
//! reaches its disks, its terminals or its shared memory.

use std::path::Path;

use atomos_error::said;

use super::{Error, Step};

/// The devices a `/dev` of the sandbox's own carries: the build machine's,
/// one by one, and nothing that reaches its disks, its terminals or its
/// shared memory.
const DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom", "tty"];

/// A `/dev` of the sandbox's own: an empty filesystem with [`DEVICES`] bound
/// onto it one by one, the links every program expects, and shared memory
/// that is not the build machine's.
pub(super) fn a_dev_of_its_own(dev: &Path) -> Result<(), Error> {
    atomos_syscall::mount::mount(
        "tmpfs",
        dev,
        "tmpfs",
        atomos_syscall::mount::MountFlags::NOSUID | atomos_syscall::mount::MountFlags::NOEXEC,
        // Its device files' places and a few links: a mebibyte and 256 names
        // are more than enough, and all a program can fill it with.
        c"mode=0755,size=1m,nr_inodes=256",
    )
    .map_err(|error| refused("/dev could not be made in the tree", error))?;
    for device in DEVICES {
        let target = dev.join(device);
        std::fs::File::create(&target).map_err(|source| unmade(&target, &source))?;
        let bound = format!("/dev/{device} could not be bound into the tree");
        atomos_syscall::mount::mount_bind(format!("/dev/{device}").as_str(), &target)
            .map_err(|error| refused(&bound, error))?;
    }
    // The consoles the machine the image is for will have, by name and not as
    // devices: Debian's console-setup writes a script for every
    // `/dev/tty[1-6]` it finds while it is installed, and finding the build
    // machine's made an image depend on the machine it was built on (§13),
    // while finding none ships a script that sets up no console at all.
    for console in 1..=6 {
        let target = dev.join(format!("tty{console}"));
        std::fs::File::create(&target).map_err(|source| unmade(&target, &source))?;
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let link = dev.join(name);
        std::os::unix::fs::symlink(target, &link).map_err(|source| unmade(&link, &source))?;
    }
    // Terminals of its own: a maintainer script may ask for one, and says so
    // in an error when there is none. A new instance, so none of the
    // machine's terminals is among them.
    let pts = dev.join("pts");
    std::fs::create_dir(&pts).map_err(|source| unmade(&pts, &source))?;
    atomos_syscall::mount::mount(
        "devpts",
        &pts,
        "devpts",
        atomos_syscall::mount::MountFlags::NOSUID | atomos_syscall::mount::MountFlags::NOEXEC,
        c"newinstance,ptmxmode=0666,mode=0620",
    )
    .map_err(|error| refused("/dev/pts could not be made in the tree", error))?;
    let ptmx = dev.join("ptmx");
    std::os::unix::fs::symlink("pts/ptmx", &ptmx).map_err(|source| unmade(&ptmx, &source))?;

    let shm = dev.join("shm");
    std::fs::create_dir(&shm).map_err(|source| unmade(&shm, &source))?;
    atomos_syscall::mount::mount(
        "tmpfs",
        &shm,
        "tmpfs",
        atomos_syscall::mount::MountFlags::NOSUID | atomos_syscall::mount::MountFlags::NODEV,
        // Bounded, as everything a build's programs write (M15.11, Q-303):
        // a tmpfs is otherwise half the machine's memory. What a maintainer
        // script keeps in shared memory is a lock or a semaphore.
        c"mode=1777,size=64m,nr_inodes=4096",
    )
    .map_err(|error| refused("/dev/shm could not be made in the tree", error))
}

/// The step [`Step::Devices`] failed at `path`, which could not be made:
/// `source` said with it, and its error number kept.
fn unmade(path: &Path, source: &std::io::Error) -> Error {
    Error::SetUp {
        step: Step::Devices,
        errno: source.raw_os_error(),
        why: format!("{} could not be made: {}", path.display(), said(source)),
    }
}

/// The step [`Step::Devices`] failed where the kernel refused `what` with
/// `error`: both said, and its error number kept.
fn refused(what: &str, error: atomos_syscall_process::Errno) -> Error {
    Error::SetUp {
        step: Step::Devices,
        errno: Some(error.raw_os_error()),
        why: format!("{what}: {}", said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{Error, Step, refused, unmade};

    /// Verifies: REQ-SEC-11 (a `/dev` of the sandbox's own that cannot be
    /// made is said). Technique: partition -- a file the system could not
    /// make, a call the kernel refused. Oracle: the error's own fields --
    /// the step, the error number the system gave, and the path or the act
    /// with why.
    #[test]
    fn a_dev_that_cannot_be_made_says_its_step_its_number_and_what() {
        let exists = Errno::EXIST.raw_os_error();
        let source = std::io::Error::from_raw_os_error(exists);
        match unmade(Path::new("/x/dev/null"), &source) {
            Error::SetUp { step, errno, why } => {
                assert_eq!((step, errno), (Step::Devices, Some(exists)));
                assert!(why.starts_with("/x/dev/null could not be made: "), "{why}");
            }
            other => panic!("{other:?}"),
        }
        match refused("/dev could not be made in the tree", Errno::PERM) {
            Error::SetUp { step, errno, why } => {
                assert_eq!(
                    (step, errno),
                    (Step::Devices, Some(Errno::PERM.raw_os_error()))
                );
                assert!(
                    why.starts_with("/dev could not be made in the tree: "),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
}
