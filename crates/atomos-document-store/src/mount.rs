// SPDX-License-Identifier: Apache-2.0

//! A view's file system mounted with no privilege (decision 0334): no
//! setuid `fusermount3`, no capability in the machine's namespaces.
//!
//! **The store's own namespaces.** Before it makes a thread, the store
//! enters a user namespace of its own, in which it is the person -- its
//! user and group mapped to themselves, no other -- and a mount namespace
//! of its own ([`enter`]). There it holds `CAP_SYS_ADMIN` over nothing but
//! that namespace, and FUSE is a file system a user namespace may mount;
//! every other capability it lets go, so that it reads and writes the
//! person's files as the person, never past their permission bits.
//!
//! **A mount made detached and handed over.** For each app the store makes
//! a connection ([`connected`]): the FUSE device opened, and its file
//! system made and mounted with the kernel's mount interface (`fsopen`,
//! `fsconfig`, `fsmount`) as a mount attached nowhere. The mount's
//! descriptor is what the store hands the app's sandbox helper, which
//! attaches it in the app's view at `$XDG_RUNTIME_DIR/doc`
//! (`move_mount(2)`, in the view's mount namespace, over which the helper
//! holds the capability). So nothing mounts in the machine's mount
//! namespace, the store never enters the app's, and the app mounts
//! nothing and holds no `/dev/fuse`. The file system belongs to the
//! store's user namespace and its files to the person: the kernel lets the
//! person's processes in, and no one else, not even root of the machine
//! (no `allow_other`), and it checks each file's permission bits before
//! the store is asked (`default_permissions`).

use std::os::fd::{AsRawFd as _, OwnedFd};

use atomos_syscall::fs::{AtFlags, Mode, OFlags, StatxFlags, open, statx};
use atomos_syscall::mount::{
    MountAttributes, fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen,
};
use atomos_syscall::process::set_dumpable;
use atomos_syscall::thread::{CapabilitySet, CapabilitySets, set_capabilities, set_no_new_privs};
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::{UnshareFlags, unshare};

/// The FUSE device.
pub const DEVICE: &str = "/dev/fuse";

/// What the store's mounts say they are, where the kernel lists mounts.
pub const SOURCE: &str = "atomos-document-store";

atomos_error::error! {
    /// Why a namespace or a mount could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// The user and mount namespaces could not be entered.
        #[error("the store's own user and mount namespaces could not be entered")]
        Namespaces(#[source] Errno),
        /// A map of the user namespace could not be written.
        #[error("{file} could not be written")]
        Map {
            /// The map's file.
            file: &'static str,
            /// What the kernel answered.
            #[source]
            source: std::io::Error,
        },
        /// The capabilities could not be let go.
        #[error("the store's capabilities but CAP_SYS_ADMIN could not be let go")]
        Capabilities(#[source] Errno),
        /// No new privilege, or no dump, could be asked of the kernel.
        #[error("the store could not be kept from new privileges and from being dumped")]
        Hardened(#[source] Errno),
        /// The FUSE device could not be opened.
        #[error("{DEVICE} could not be opened")]
        Device(#[source] Errno),
        /// The file system could not be made or mounted.
        #[error("a FUSE file system could not be mounted at {step}")]
        Mount {
            /// The step: `fsopen`, an option's name, `create` or `fsmount`.
            step: &'static str,
            /// Why.
            #[source]
            source: Errno,
        },
    }
}

/// The calling process, which must have no other thread, in a user
/// namespace of its own where user `uid` and group `gid` are themselves and
/// nobody else is, and a mount namespace of its own; holding of its
/// capabilities only `CAP_SYS_ADMIN` there, no new privilege from any
/// program it executes, and not dumpable: no other process of the
/// person's traces it, reads its memory or reaches, through its
/// `/proc/<pid>/fd`, the directories it holds open. That holds though the
/// person owns the namespace this makes: the kernel asks a tracer of an
/// undumpable process for `CAP_SYS_PTRACE` in the namespace its program was
/// executed in (`mm->user_ns`, set at the exec), and this one is made after
/// the exec, so its memory stays the machine's.
///
/// # Errors
///
/// [`Error`] for the step that failed: [`Errno::INVAL`] in
/// [`Error::Namespaces`] where the process has threads.
#[expect(
    clippy::disallowed_methods,
    reason = "the store's mount helper gives up every capability once its namespaces and maps stand: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
pub fn enter(uid: u32, gid: u32) -> Result<(), Error> {
    unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS).map_err(Error::Namespaces)?;
    for (file, contents) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{uid} {uid} 1")),
        ("/proc/self/gid_map", format!("{gid} {gid} 1")),
    ] {
        std::fs::write(file, contents).map_err(|source| Error::Map { file, source })?;
    }
    set_capabilities(CapabilitySets {
        effective: CapabilitySet::SYS_ADMIN,
        permitted: CapabilitySet::SYS_ADMIN,
        inheritable: CapabilitySet::empty(),
    })
    .map_err(Error::Capabilities)?;
    set_no_new_privs(true).map_err(Error::Hardened)?;
    set_dumpable(false).map_err(Error::Hardened)
}

/// A new connection, its files owned by `uid` and `gid` as the calling
/// process's user namespace maps them.
#[derive(Debug)]
pub struct Connected {
    /// The FUSE device the store serves it on.
    pub device: OwnedFd,
    /// Its file system, mounted detached.
    pub mount: OwnedFd,
    /// The number of its file system's device, which every file of it is
    /// on: what tells a descriptor of a file of it without asking it.
    pub file_system: u64,
}

/// A new [`Connected`].
///
/// # Errors
///
/// [`Error::Device`] and [`Error::Mount`]: [`Errno::PERM`] at `fsopen`
/// without `CAP_SYS_ADMIN` over the process's mount namespace.
pub fn connected(uid: u32, gid: u32) -> Result<Connected, Error> {
    // Read without waiting: the store reads every request there is, then
    // waits on all its views and its bus at once.
    let device =
        open(DEVICE, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty()).map_err(Error::Device)?;
    let failed = |step| move |source| Error::Mount { step, source };
    let context = fsopen("fuse").map_err(failed("fsopen"))?;
    let options = [
        ("source", SOURCE.to_owned()),
        ("fd", device.as_raw_fd().to_string()),
        // The root's type: a directory.
        ("rootmode", "40000".to_owned()),
        ("user_id", uid.to_string()),
        ("group_id", gid.to_string()),
    ];
    for (key, value) in options {
        fsconfig_set_string(&context, key, value.as_str()).map_err(failed(key))?;
    }
    fsconfig_set_flag(&context, "default_permissions").map_err(failed("default_permissions"))?;
    fsconfig_create(&context).map_err(failed("create"))?;
    let mount = fsmount(
        &context,
        MountAttributes::NOSUID | MountAttributes::NODEV | MountAttributes::NOEXEC,
    )
    .map_err(failed("fsmount"))?;
    // From the kernel's own copy: a question to the file system would be
    // a request to the device nobody serves yet.
    let unsynced = statx(
        &mount,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        StatxFlags::TYPE,
    )
    .map_err(failed("statx"))?;
    Ok(Connected {
        device,
        mount,
        file_system: unsynced.device(),
    })
}
