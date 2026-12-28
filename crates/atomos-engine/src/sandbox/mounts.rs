// SPDX-License-Identifier: Apache-2.0

//! The inside's file systems: the system mounted for the programs -- the
//! image as an overlay over the tree kept from run to run, a `/dev` and a
//! `/sys` of their own, the package cache bound in -- and the places made
//! for them.

use std::path::{Path, PathBuf};

use atomos_error::said;

use super::steps::{denied, memory_keeps_attributes};
use super::{
    Bound, DEVICES, Error, LAYER, MERGED, OVERLAY, OrUnavailable as _, Step, UPPER,
    bind_the_package_cache, system, unavailable,
};

/// What [`mount_the_system`] put in the tree that has to come out again.
pub(super) struct Mounted {
    /// Where the package cache is bound, in the tree, and what is bound there.
    pub(super) cached: Vec<Bound>,
    /// The mount points made for it, in the order they were made.
    pub(super) made: Vec<String>,
    /// What the sandbox itself took of the programs' tmpfs, which their
    /// room is given besides.
    pub(super) own: super::room::Own,
}

/// The overlay the programs run on, and what they need that is not part of
/// the image, mounted into it before it becomes their root: answers where it
/// is.
///
/// The tree kept on disk is the lower layer, read-only; a fresh, empty upper
/// layer takes everything the programs change (Q-117). Every place something
/// is mounted on is found through [`place`], a part at a time: the tree is the
/// image's, and a link in it -- `var/cache/atomos` pointing at a directory of the
/// build machine's, say -- would put a mount, or a new directory, wherever it
/// pointed.
pub(super) fn mount_the_system(
    work: &Path,
    root: &Path,
    handed: &str,
) -> Result<(PathBuf, Mounted), Error> {
    let given = super::room::Given::read(handed).map_err(|unhanded| Error::Unavailable {
        why: said(&unhanded),
    })?;
    let failed = |what: String| {
        move |error: atomos_syscall_process::Errno| Error::SetUp {
            step: Step::Mounts,
            errno: Some(error.raw_os_error()),
            why: format!("{what}: {}{}", said(&error), denied(error)),
        }
    };
    // Nothing mounted from here on reaches back out to the build machine's
    // mount table.
    atomos_syscall::mount::mount_change(
        "/",
        atomos_syscall::mount::MountPropagationFlags::PRIVATE
            | atomos_syscall::mount::MountPropagationFlags::REC,
    )
    .map_err(failed(
        "the sandbox's mounts could not be made its own".to_owned(),
    ))?;
    let layer = root.join(LAYER);
    let root = lay_the_overlay(root, given)?;
    let root = root.as_path();

    // An empty /sys of the sandbox's own, read-only, because a package has
    // nothing to tell the build machine's kernel, and nothing of the
    // machine's to read: no cgroups of the build's, which a script could
    // otherwise freeze, no debugfs, no tracefs, no devices.
    system::a_sys_of_its_own(&place(root, "sys")?)?;

    let dev = place(root, "dev")?;
    a_dev_of_its_own(&dev)?;
    memory_keeps_attributes(&dev)?;
    #[cfg(coverage)]
    super::coverage::mounted_in(&dev)?;

    let (cached, made) = bind_the_package_cache(work, root)?;
    // Where the programs' own process mounts their `/proc` ([`runner`]),
    // made here, so that it is the sandbox's own and not of the room.
    place(root, "proc")?;

    // Laid: what the sandbox itself holds of the programs' tmpfs -- the
    // places it mounts on, the marks overlayfs keeps -- counted, so that
    // what the programs held is said without it.
    let own = atomos_syscall::fs::statvfs(&layer)
        .map(|counted| super::room::Own::of(&counted))
        .or_unavailable("the programs' upper layer could not be counted")?;
    Ok((root.to_path_buf(), Mounted { cached, made, own }))
}

/// Lay the tree kept on disk under a fresh upper layer, and answer where the
/// two are seen as one.
///
/// The upper layer, and overlayfs's work directory beside it, on a tmpfs of
/// the run's own, held by the kernel to the bound `given` says -- the step's
/// room and the sandbox's own places (Q-308, [`room`]): what the programs
/// write past it, the kernel refuses them.
/// Its memory is the run's alone, and goes with it.
///
/// Mounted with the layers named relative to where they are, so that no path
/// of the build machine's -- a home directory with a comma or a colon in it --
/// is read as overlayfs's own punctuation. And `volatile`: taken down, an
/// overlay otherwise syncs the file system its upper layer is on, which a
/// tmpfs has nothing to sync to ([measurement 0030]).
///
/// What the upper layer is read back as is whiteouts, opaque directories and
/// what was copied up, and nothing else: so no index, which would keep a file's
/// other names pointing at its copy, no redirects, which would record a
/// directory renamed rather than copied, and no metadata-only copies -- said in
/// so many words rather than left to how the kernel was configured.
///
/// [measurement 0030]: ../../../../docs/measurements/0030-the-tree-kept-from-run-to-run.md
pub(super) fn lay_the_overlay(root: &Path, given: super::room::Given) -> Result<PathBuf, Error> {
    let io = |path: PathBuf| {
        move |source: std::io::Error| Error::SetUp {
            step: Step::Overlay,
            errno: source.raw_os_error(),
            why: format!("{} could not be made: {}", path.display(), said(&source)),
        }
    };
    for place in [LAYER, MERGED] {
        let path = root.join(place);
        match std::fs::remove_dir_all(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(io(path)(error));
            }
            _ => {}
        }
        std::fs::create_dir(&path).map_err(io(path))?;
    }
    std::env::set_current_dir(root).map_err(io(root.to_path_buf()))?;
    atomos_syscall::mount::mount(
        "tmpfs",
        LAYER,
        "tmpfs",
        atomos_syscall::mount::MountFlags::empty(),
        given.mounting().as_c_str(),
    )
    .map_err(|error| unavailable("the programs' upper layer could not be made", &error))?;
    for layer in [UPPER, OVERLAY] {
        let path = root.join(LAYER).join(layer);
        std::fs::create_dir(&path).map_err(io(path))?;
    }
    atomos_syscall::mount::mount(
        "overlay",
        MERGED,
        "overlay",
        atomos_syscall::mount::MountFlags::empty(),
        c"lowerdir=base,upperdir=layer/upper,workdir=layer/overlay,userxattr,volatile,\
           index=off,redirect_dir=nofollow,metacopy=off",
    )
    .map_err(not_overlaid)?;
    Ok(root.join(MERGED))
}

/// The overlay refused, `error`, said with what a kernel needs to mount
/// one in a user namespace: Linux 5.11, and a tmpfs that keeps `user.`
/// extended attributes, which the floor's does
/// (`atomos_syscall::seccomp::FLOOR`).
fn not_overlaid(error: atomos_syscall_process::Errno) -> Error {
    let (major, minor) = atomos_syscall::seccomp::FLOOR;
    Error::SetUp {
        step: Step::Overlay,
        errno: Some(error.raw_os_error()),
        why: format!(
            "the tree could not be laid under the programs as an overlay: {}. A user \
             namespace mounts one from Linux 5.11 on, over a tmpfs that keeps extended \
             attributes in the `user.` namespace, which Linux's does from {major}.{minor} on \
             (Q-308)",
            said(&error),
        ),
    }
}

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

/// A place in the tree to mount something on: made where it is missing, and
/// refused where any part of the way there is not a directory.
pub(super) fn place(root: &Path, relative: &str) -> Result<PathBuf, Error> {
    place_making(root, relative, &mut Vec::new())
}

/// [`place`], noting each directory it had to make, relative to the root.
pub(super) fn place_making(
    root: &Path,
    relative: &str,
    made: &mut Vec<String>,
) -> Result<PathBuf, Error> {
    let mut at = root.to_path_buf();
    for part in relative.split('/') {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(found) if found.is_dir() => {}
            Ok(_) => {
                return Err(Error::Unavailable {
                    why: format!(
                        "the image has /{relative} where the sandbox mounts something, and \
                         /{} on the way there is not a directory: a link there would put the \
                         mount wherever it pointed",
                        at.strip_prefix(root).unwrap_or(&at).display()
                    ),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&at).map_err(|source| Error::Io {
                    path: at.display().to_string(),
                    source,
                })?;
                made.push(at.strip_prefix(root).unwrap_or(&at).display().to_string());
            }
            Err(source) => {
                return Err(Error::Io {
                    path: at.display().to_string(),
                    source,
                });
            }
        }
    }
    Ok(at)
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::super::Error;
    use super::super::probe::Step;

    /// Verifies: REQ-BUILD-720. Technique: error guessing -- the overlay
    /// refused by a kernel. Oracle: Q-308: a tmpfs keeps `user.` extended
    /// attributes from Linux 6.6 on, the floor, which the refusal names with
    /// the kernel's own error.
    #[test]
    fn a_refused_overlay_names_the_floor_its_tmpfs_needs() {
        let refused = super::not_overlaid(Errno::INVAL);
        let said = atomos_error::said(&refused);
        assert!(
            matches!(
                refused,
                Error::SetUp {
                    step: Step::Overlay,
                    errno: Some(22),
                    ..
                }
            ),
            "{said}"
        );
        assert!(
            said.contains("which Linux's does from 6.6 on (Q-308)"),
            "{said}"
        );
    }
}
