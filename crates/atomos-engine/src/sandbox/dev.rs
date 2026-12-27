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
    let io = |path: &Path| {
        let path = path.display().to_string();
        move |source: std::io::Error| Error::SetUp {
            step: Step::Devices,
            errno: source.raw_os_error(),
            why: format!("{path} could not be made: {}", said(&source)),
        }
    };
    let failing = |what: String| {
        move |error: atomos_syscall_process::Errno| Error::SetUp {
            step: Step::Devices,
            errno: Some(error.raw_os_error()),
            why: format!("{what}: {}", said(&error)),
        }
    };
    atomos_syscall::mount::mount(
        "tmpfs",
        dev,
        "tmpfs",
        atomos_syscall::mount::MountFlags::NOSUID | atomos_syscall::mount::MountFlags::NOEXEC,
        // Its device files' places and a few links: a mebibyte and 256 names
        // are more than enough, and all a program can fill it with.
        c"mode=0755,size=1m,nr_inodes=256",
    )
    .map_err(failing("/dev could not be made in the tree".to_owned()))?;
    for device in DEVICES {
        let target = dev.join(device);
        std::fs::File::create(&target).map_err(io(&target))?;
        atomos_syscall::mount::mount_bind(format!("/dev/{device}").as_str(), &target).map_err(
            failing(format!("/dev/{device} could not be bound into the tree")),
        )?;
    }
    // The consoles the machine the image is for will have, by name and not as
    // devices: Debian's console-setup writes a script for every
    // `/dev/tty[1-6]` it finds while it is installed, and finding the build
    // machine's made an image depend on the machine it was built on (§13),
    // while finding none ships a script that sets up no console at all.
    for console in 1..=6 {
        let target = dev.join(format!("tty{console}"));
        std::fs::File::create(&target).map_err(io(&target))?;
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let link = dev.join(name);
        std::os::unix::fs::symlink(target, &link).map_err(io(&link))?;
    }
    // Terminals of its own: a maintainer script may ask for one, and says so
    // in an error when there is none. A new instance, so none of the
    // machine's terminals is among them.
    let pts = dev.join("pts");
    std::fs::create_dir(&pts).map_err(io(&pts))?;
    atomos_syscall::mount::mount(
        "devpts",
        &pts,
        "devpts",
        atomos_syscall::mount::MountFlags::NOSUID | atomos_syscall::mount::MountFlags::NOEXEC,
        c"newinstance,ptmxmode=0666,mode=0620",
    )
    .map_err(failing("/dev/pts could not be made in the tree".to_owned()))?;
    let ptmx = dev.join("ptmx");
    std::os::unix::fs::symlink("pts/ptmx", &ptmx).map_err(io(&ptmx))?;

    let shm = dev.join("shm");
    std::fs::create_dir(&shm).map_err(io(&shm))?;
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
    .map_err(failing("/dev/shm could not be made in the tree".to_owned()))
}
