// SPDX-License-Identifier: Apache-2.0

//! A `/dev` of the sandbox's own, for every shape of the sandbox: the
//! build machine's harmless devices bound one by one, and nothing that
//! reaches its disks, its terminals or its shared memory.

use std::path::Path;

use super::steps::InStep as _;
use super::{Error, Step};

/// The devices a `/dev` of the sandbox's own carries: the build machine's,
/// one by one, and nothing that reaches its disks, its terminals or its
/// shared memory.
const DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom", "tty"];

/// A `/dev` of the sandbox's own: an empty filesystem with [`DEVICES`] bound
/// onto it one by one, the links every program expects, and shared memory
/// that is not the build machine's.
pub(super) fn a_dev_of_its_own(dev: &Path) -> Result<(), Error> {
    let unmade = |path: &Path| format!("{} could not be made", path.display());
    atomos_syscall::mount::mount(
        "tmpfs",
        dev,
        "tmpfs",
        atomos_syscall::mount::MountFlags::NOSUID | atomos_syscall::mount::MountFlags::NOEXEC,
        // Its device files' places and a few links: a mebibyte and 256 names
        // are more than enough, and all a program can fill it with.
        c"mode=0755,size=1m,nr_inodes=256",
    )
    .in_step(Step::Devices, "/dev could not be made in the tree")?;
    for device in DEVICES {
        let target = dev.join(device);
        std::fs::File::create(&target).in_step(Step::Devices, unmade(&target))?;
        atomos_syscall::mount::mount_bind(format!("/dev/{device}").as_str(), &target).in_step(
            Step::Devices,
            format_args!("/dev/{device} could not be bound into the tree"),
        )?;
    }
    // The consoles the machine the image is for will have, by name and not as
    // devices: Debian's console-setup writes a script for every
    // `/dev/tty[1-6]` it finds while it is installed, and finding the build
    // machine's made an image depend on the machine it was built on (§13),
    // while finding none ships a script that sets up no console at all.
    for console in 1..=6 {
        let target = dev.join(format!("tty{console}"));
        std::fs::File::create(&target).in_step(Step::Devices, unmade(&target))?;
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let link = dev.join(name);
        std::os::unix::fs::symlink(target, &link).in_step(Step::Devices, unmade(&link))?;
    }
    // Terminals of its own: a maintainer script may ask for one, and says so
    // in an error when there is none. A new instance, so none of the
    // machine's terminals is among them.
    let pts = dev.join("pts");
    std::fs::create_dir(&pts).in_step(Step::Devices, unmade(&pts))?;
    atomos_syscall::mount::mount(
        "devpts",
        &pts,
        "devpts",
        atomos_syscall::mount::MountFlags::NOSUID | atomos_syscall::mount::MountFlags::NOEXEC,
        c"newinstance,ptmxmode=0666,mode=0620",
    )
    .in_step(Step::Devices, "/dev/pts could not be made in the tree")?;
    let ptmx = dev.join("ptmx");
    std::os::unix::fs::symlink("pts/ptmx", &ptmx).in_step(Step::Devices, unmade(&ptmx))?;

    let shm = dev.join("shm");
    std::fs::create_dir(&shm).in_step(Step::Devices, unmade(&shm))?;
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
    .in_step(Step::Devices, "/dev/shm could not be made in the tree")
}
