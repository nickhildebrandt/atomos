// SPDX-License-Identifier: Apache-2.0

//! Where the service may write, narrowed by the program itself (decision
//! 0310, "The unit"; archreview-r46 R46-6): a Landlock domain it lays before
//! its first round, in which it writes below the USB controllers it found,
//! the bus's `drivers_probe`, its own runtime directory and -- for `open`
//! alone -- `usbcore`'s default, and nothing else; it executes no file,
//! reaches no TCP port, and signals and reaches no abstract socket outside
//! itself.
//!
//! **Why the program, not the unit.** The kernel makes a device's
//! `authorized` switch as the device appears, below its controller's place
//! in `/sys/devices`, and systemd's paths are fixed in the unit before the
//! machine's controllers are known: the unit can make `/sys/devices`
//! writable and nothing narrower, which would leave a PCI device's `remove`,
//! `rescan`, `driver_override` and power control, a processor's `online`
//! and a disk's `delete` to a root process that needs no capability for
//! them. The domain narrows that to the controllers' own trees, found when
//! the program starts.
//!
//! **A controller that comes later** -- a dock's, or one whose driver loaded
//! after the start -- lies outside the domain, which can be narrowed and
//! never widened: [`Confined::outgrown`] finds it, and the service ends so
//! that its unit starts it again at once, around the controllers there are
//! then (`atomos-hotplug`'s program). Nothing below the new controller is
//! configured meanwhile: the kernel holds every new device until it is. So
//! does a machine's first controller on a machine that had none, which
//! brings `usbcore` and the bus's switches with it: a domain laid where
//! they are not yet there is laid without them.

use std::collections::BTreeMap;
use std::os::fd::AsFd;
use std::path::Path;

use atomos_syscall::fs::{Mode, OFlags, fstat};
use atomos_syscall::landlock::{
    AccessFs, AccessNet, Handled, Scope, landlock_add_path_beneath, landlock_create_ruleset,
    landlock_restrict_self,
};
use atomos_syscall::thread::set_no_new_privs;
use atomos_syscall_process::Errno;

use crate::bus::Bus;

/// Why the domain could not be laid.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel made no ruleset: it speaks no Landlock, or not ABI 6.
    #[error("the kernel made no Landlock ruleset")]
    Ruleset(#[source] Errno),
    /// A place the service writes could not be opened or granted.
    #[error("where it writes, {place}, could not be granted")]
    Granted {
        /// The place.
        place: String,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
    /// The process could not give up gaining privileges by `execve`, which
    /// the kernel asks before it confines one without `CAP_SYS_ADMIN`.
    #[error("it could not set no_new_privs")]
    Privileges(#[source] Errno),
    /// The kernel did not confine the process.
    #[error("the kernel did not confine it")]
    Restricted(#[source] Errno),
}

/// What the domain handles: every right of writing, making, removing and
/// executing a file, and of a device's `ioctl` -- reading stays the unit's
/// to bound -- every TCP port, and the two scopes.
fn handled() -> Handled {
    Handled {
        fs: AccessFs::all().difference(AccessFs::READ_FILE | AccessFs::READ_DIR),
        net: AccessNet::all(),
        scoped: Scope::all(),
    }
}

/// What the service does in its runtime directory: its marks and memories
/// written, made, renamed and removed.
fn keeping() -> AccessFs {
    AccessFs::WRITE_FILE
        | AccessFs::TRUNCATE
        | AccessFs::MAKE_REG
        | AccessFs::MAKE_DIR
        | AccessFs::REMOVE_FILE
        | AccessFs::REMOVE_DIR
        | AccessFs::REFER
}

/// Which way the program runs, and so what it writes beside the
/// controllers' switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `serve`: the probe, and its runtime directory.
    Serving,
    /// `open`: the probe and `usbcore`'s default; its runtime directory it
    /// only reads.
    Opening,
}

/// The process confined, and the controllers it may write below.
#[derive(Debug)]
pub struct Confined {
    /// Each controller's root hub, by its name, as the inode of its
    /// directory when the domain was laid.
    controllers: BTreeMap<String, u64>,
}

impl Confined {
    /// The calling process -- its every thread, the program being one --
    /// confined to write below the controllers of the bus under `sys` as
    /// they are now, to its probe and, as `role` says, to `runtime` or to
    /// `usbcore`'s default.
    ///
    /// # Errors
    ///
    /// [`Error`], where a step was refused; the process is then as it was
    /// before, but for `no_new_privs`, set before [`Error::Restricted`].
    pub fn lay(sys: &Path, runtime: &Path, role: Role) -> Result<Self, Error> {
        let bus = Bus::under(sys);
        let ruleset = landlock_create_ruleset(handled()).map_err(Error::Ruleset)?;
        let mut controllers = BTreeMap::new();
        for (name, directory) in bus.controllers() {
            let inode = controller(&ruleset, &name, &directory)?;
            controllers.insert(name, inode);
        }
        let switch = AccessFs::WRITE_FILE | AccessFs::TRUNCATE;
        grant_if_there(&ruleset, &bus.probe(), switch)?;
        match role {
            Role::Serving => grant(&ruleset, runtime, keeping())?,
            Role::Opening => grant_if_there(&ruleset, &bus.parameter(), switch)?,
        }
        // Its unit sets it already, as a root process without
        // `CAP_SYS_ADMIN` filtered by seccomp; set here too, so that the
        // domain does not hang on how it was started.
        set_no_new_privs(true).map_err(Error::Privileges)?;
        landlock_restrict_self(&ruleset).map_err(Error::Restricted)?;
        Ok(Self { controllers })
    }

    /// A controller on `bus` now that the domain does not reach -- one new,
    /// or one whose name another took since -- by its root hub's name.
    #[must_use]
    pub fn outgrown(&self, bus: &Bus) -> Option<String> {
        bus.controllers().into_iter().find_map(|(name, directory)| {
            let inode = fstat(&directory).ok()?.st_ino;
            (self.controllers.get(&name) != Some(&inode)).then_some(name)
        })
    }

    /// The controllers it may write below, by their root hub's name.
    pub fn controllers(&self) -> impl Iterator<Item = &str> {
        self.controllers.keys().map(String::as_str)
    }
}

/// The controller `name`, its directory held open as `directory`, granted
/// to `ruleset` for writing the switches below it: its inode, by which
/// [`Confined::outgrown`] knows it again.
fn controller(ruleset: &impl AsFd, name: &str, directory: &impl AsFd) -> Result<u64, Error> {
    fstat(directory)
        .and_then(|status| {
            landlock_add_path_beneath(ruleset, AccessFs::WRITE_FILE, directory)
                .map(|()| status.st_ino)
        })
        .map_err(|source| granted(name, source))
}

/// `access` granted to `ruleset` beneath `place`.
fn grant(ruleset: &impl AsFd, place: &Path, access: AccessFs) -> Result<(), Error> {
    atomos_syscall::fs::open(place, OFlags::PATH, Mode::empty())
        .and_then(|opened| landlock_add_path_beneath(ruleset, access, &opened))
        .map_err(|source| granted(&place.display().to_string(), source))
}

/// `access` granted to `ruleset` beneath `place`, where it is there: the
/// bus's switches are `usbcore`'s, there only once the module is loaded,
/// which a machine without a USB controller never loads. A domain laid
/// without them reaches no controller either, and the first that comes
/// brings them and ends the run ([`Confined::outgrown`]), so that the next
/// is laid around both.
fn grant_if_there(ruleset: &impl AsFd, place: &Path, access: AccessFs) -> Result<(), Error> {
    match grant(ruleset, place, access) {
        Err(Error::Granted {
            source: Errno::NOENT,
            ..
        }) => Ok(()),
        granted => granted,
    }
}

/// The error of `place` not granted, the kernel's answer `source`.
fn granted(place: &str, source: Errno) -> Error {
    Error::Granted {
        place: place.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::landlock::AccessFs;

    use super::{Error, controller, grant, grant_if_there};

    /// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique: error guessing -- a
    /// descriptor that is no Landlock ruleset given as one. Oracle: landlock(7): the kernel
    /// refuses a rule added to anything but a ruleset; the refusal names the place.
    #[test]
    fn a_grant_the_kernel_refuses_names_the_controller_or_the_place() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let directory = std::fs::File::open(temporary.path()).expect("held open");
        let not_a_ruleset = std::fs::File::open(temporary.path()).expect("held open");
        let refused = controller(&not_a_ruleset, "usb1", &directory).expect_err("refused");
        assert!(
            matches!(&refused, Error::Granted { place, .. } if place == "usb1"),
            "{refused:?}"
        );
        let refused =
            grant(&not_a_ruleset, temporary.path(), AccessFs::WRITE_FILE).expect_err("refused");
        assert!(
            matches!(&refused, Error::Granted { place, .. } if *place == temporary.path().display().to_string()),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-PERIPHERAL-20, decision 0310 ("a controller that comes later"), attack-r27's
    /// second finding. Technique: equivalence partitioning -- a bus switch that is not there, as on a
    /// machine without a USB controller, and one that is. Oracle: specification -- one not there is
    /// no refusal, the domain laid without it; one there is granted as any place, the kernel's
    /// refusal named.
    #[test]
    fn a_bus_switch_not_there_yet_is_left_out_and_one_there_is_granted() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let not_a_ruleset = std::fs::File::open(temporary.path()).expect("held open");
        let absent = temporary.path().join("bus/usb/drivers_probe");
        assert!(grant_if_there(&not_a_ruleset, &absent, AccessFs::WRITE_FILE).is_ok());
        let refused = grant_if_there(&not_a_ruleset, temporary.path(), AccessFs::WRITE_FILE)
            .expect_err("refused");
        assert!(
            matches!(&refused, Error::Granted { place, .. } if *place == temporary.path().display().to_string()),
            "{refused:?}"
        );
    }
}
