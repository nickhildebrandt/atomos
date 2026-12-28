// SPDX-License-Identifier: Apache-2.0

//! A machine's address on vsock (`vsock(7)`), its context ID
//! ([`ContextId`]), reserved on this host before the machine starts
//! ([`Reserved`]) and told QEMU with the device that holds it
//! ([`crate::machine::Vsock`]): the one channel between a build machine and
//! its supervisor (roadmap M15.42), which needs no network card.
//!
//! ## Reserved by the kernel, held by an open device
//!
//! A host's kernel keeps one table of the IDs its machines have, for every
//! program that starts one: two machines given one ID, the second is
//! refused. QEMU asks for the ID it is told as it makes the device, and
//! fails where another machine holds it -- after its start, where its
//! starter can only read its words. So the starter asks first: it opens
//! the device that carries a machine's vsock, `/dev/vhost-vsock`, and has
//! the kernel give that open device an ID no other holds
//! ([`atomos_syscall::vhost::vhost_vsock_set_guest_cid`]); the ID is the
//! device's until its last descriptor is closed. QEMU is handed the
//! descriptor (`vhostfd=`) and asks for the same ID on it, which the device
//! that holds it is always given. Two programs that start machines at once
//! and know nothing of each other -- two builds' supervisors, two runs of
//! the acceptance tests on one build machine -- never take one ID, and
//! nothing between the reservation and the machine's start can take it
//! away.
//!
//! The starter hands QEMU its own copy and closes its own after the start:
//! the ID is free again as QEMU ends, however it ends, and only then
//! (measured on atomos-build11, QEMU 10.0.13, 2026-12-28: a second QEMU
//! told the ID that a shell's open copy of the first one's device still
//! held was refused, `unable to set guest cid: Address already in use`).
//!
//! ## Drawn at random
//!
//! An ID is drawn from the kernel's randomness among the 4,294,967,292 a
//! machine may have, and drawn again where another device holds it: no
//! starter has to know which others hold, and the programs of others that
//! give their machines small IDs of their own choosing (`guest-cid=3`)
//! meet atomos's machines by a chance of one in a thousand million. Each
//! draw again has its reason, the kernel's answer that another holds the
//! ID, and [`ATTEMPTS`] bound them: so many refusals in a row say that
//! something other than chance refuses.

use std::fmt;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use atomos_syscall::vhost::{DEVICE, vhost_vsock_set_guest_cid};
use atomos_syscall_process::Errno;

/// The first ID a machine may have: 0 is the hypervisor's, 1 the local
/// one, 2 the host's (`vsock(7)`).
pub const FIRST: u32 = 3;

/// The last: `u32::MAX` is `VMADDR_CID_ANY`, the address of any.
pub const LAST: u32 = u32::MAX - 1;

/// The draws one reservation makes before it gives up. A draw is refused
/// by a chance of one in a thousand where four million machines hold IDs on
/// one host, so that sixteen refusals in a row are no chance at any number
/// of machines a host runs.
pub const ATTEMPTS: usize = 16;

/// The number QEMU holds the device that reserved its machine's ID at, as
/// its starter hands it (`atomos_syscall::spawn::pidfd_spawn`'s map): the
/// first after its standard streams, and the one descriptor it is handed.
pub const DESCRIPTOR: u32 = 3;

/// A machine's context ID on vsock: [`FIRST`] to [`LAST`], each made by a
/// draw of the kernel's randomness in this module alone, so that no other
/// can be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextId(u32);

impl ContextId {
    /// The ID a draw of the kernel's randomness, `drawn`, is: each of the
    /// IDs a machine may have, as nearly evenly as four bytes give them.
    #[must_use]
    pub(crate) const fn drawn(drawn: u32) -> Self {
        Self(FIRST + drawn % (LAST - FIRST + 1))
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ContextId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Why no ID could be reserved.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The device could not be opened.
    #[error(
        "{} could not be opened, and a machine is given its channel on vsock through it: the \
         kernel's vhost_vsock module makes it, and its group kvm, or the person at the seat, may \
         open it",
        .path.display()
    )]
    Unopened {
        /// The device.
        path: std::path::PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Every ID drawn was another device's.
    #[error(
        "{ATTEMPTS} context IDs drawn at random were each held by another machine of this host, \
         the last {last}: something other than chance holds them"
    )]
    Taken {
        /// The last ID drawn.
        last: ContextId,
    },
    /// The kernel refused an ID for another reason than another's holding
    /// it: the device is no vhost device.
    #[error("the kernel gave the vsock device opened no context ID {id}")]
    Refused {
        /// The ID.
        id: ContextId,
        /// What it answered.
        #[source]
        source: Errno,
    },
    /// The kernel's randomness, which an ID is drawn from, could not be
    /// read.
    #[error("no context ID could be drawn from the kernel's randomness")]
    Undrawn {
        /// What it answered.
        #[source]
        source: Errno,
    },
}

/// A context ID reserved on this host: an open [`DEVICE`] the kernel gave
/// it, which holds it for as long as it, or a copy of it -- QEMU's -- is
/// open.
#[derive(Debug)]
pub struct Reserved {
    /// The device.
    device: File,
    /// The ID it holds.
    id: ContextId,
}

impl Reserved {
    /// An ID drawn from the kernel's randomness, reserved on a device of
    /// its own.
    ///
    /// # Errors
    ///
    /// [`Error::Unopened`] where the device cannot be opened;
    /// [`Error::Taken`] where [`ATTEMPTS`] IDs drawn were each another
    /// device's; [`Error::Refused`] where the kernel refused one for
    /// another reason; [`Error::Undrawn`] where the kernel's randomness
    /// could not be read.
    pub fn new() -> Result<Self, Error> {
        Self::drawn_by(opened(Path::new(DEVICE))?, || {
            let mut bytes = [0; 4];
            atomos_syscall_process::random::fill(&mut bytes)?;
            Ok(u32::from_ne_bytes(bytes))
        })
    }

    /// The ID of the first draw of `draw` that no other device holds,
    /// given `device`, an open [`DEVICE`]: at most [`ATTEMPTS`] drawn.
    ///
    /// # Errors
    ///
    /// [`Error::Taken`] where every draw was another device's;
    /// [`Error::Refused`] where the kernel refused one for another reason;
    /// [`Error::Undrawn`] where a draw failed.
    fn drawn_by(device: File, mut draw: impl FnMut() -> Result<u32, Errno>) -> Result<Self, Error> {
        let mut attempt = 1;
        loop {
            let id = ContextId::drawn(draw().map_err(|source| Error::Undrawn { source })?);
            match vhost_vsock_set_guest_cid(&device, u64::from(id.get())) {
                Ok(()) => return Ok(Self { device, id }),
                Err(Errno::ADDRINUSE) if attempt < ATTEMPTS => attempt += 1,
                Err(Errno::ADDRINUSE) => return Err(Error::Taken { last: id }),
                Err(source) => return Err(Error::Refused { id, source }),
            }
        }
    }

    /// The ID.
    #[must_use]
    pub fn id(&self) -> ContextId {
        self.id
    }

    /// The vsock device a machine started with this reservation's device
    /// at [`DESCRIPTOR`] is told: the one way a machine's description
    /// names an ID, so that every ID it names is one a reservation was
    /// given. That the reservation still holds it when QEMU starts is its
    /// starter's to keep: it holds this reservation until the start, hands
    /// QEMU this device, and refuses a description whose vsock is not this
    /// one. A copy of the description, or one whose reservation was
    /// dropped, names an ID no device of its own holds, which QEMU would
    /// ask the kernel to move the device it is handed to, and which
    /// another machine might hold by then.
    #[must_use]
    pub fn vsock(&self) -> crate::machine::Vsock {
        crate::machine::Vsock { id: self.id }
    }
}

impl AsFd for Reserved {
    /// The device that holds the ID: what QEMU is handed.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

/// The device at `path` -- [`DEVICE`] -- opened for a reservation.
///
/// # Errors
///
/// [`Error::Unopened`].
fn opened(path: &Path) -> Result<File, Error> {
    File::options()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|source| Error::Unopened {
            path: path.to_owned(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::AsFd as _;

    use atomos_syscall::vhost::vhost_vsock_set_guest_cid;
    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop_assert, proptest};

    use super::{ATTEMPTS, ContextId, Error, FIRST, LAST, Reserved};

    /// Verifies: REQ-BUILD-498. Technique: boundary. Oracle: specification.
    ///
    /// The IDs a draw makes are those a machine may have, from 3 to the one
    /// below `u32::MAX`, each bound reached and the values on either side
    /// of it: `vsock(7)` -- 0, 1 and 2 the hypervisor's, the local and the
    /// host's, `u32::MAX` `VMADDR_CID_ANY` -- which atomos-syscall's tests
    /// hold the kernel to.
    #[test]
    fn a_draw_is_an_id_from_3_to_the_one_below_the_wildcard_and_wraps_past_it() {
        assert_eq!((FIRST, LAST), (3, 4_294_967_294));
        assert_eq!(ContextId::drawn(0).get(), 3);
        assert_eq!(ContextId::drawn(1).get(), 4);
        assert_eq!(ContextId::drawn(4_294_967_290).get(), 4_294_967_293);
        assert_eq!(ContextId::drawn(4_294_967_291).get(), 4_294_967_294);
        // Past the last, the first again.
        assert_eq!(ContextId::drawn(4_294_967_292).get(), 3);
        assert_eq!(ContextId::drawn(u32::MAX).get(), 6);
        assert_eq!(ContextId::drawn(u32::MAX).to_string(), "6");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUILD-498. Technique: property. Oracle: invariant.
        ///
        /// Every draw of the kernel's randomness is an ID a machine may
        /// have: never 0 to 2, never `u32::MAX`.
        #[test]
        fn every_draw_is_an_id_a_machine_may_have(drawn in any::<u32>()) {
            let id = ContextId::drawn(drawn).get();
            prop_assert!(id >= 3 && id != u32::MAX, "{}", id);
        }
    }

    /// The device opened again, as another starter of machines opens it.
    fn another() -> File {
        super::opened(std::path::Path::new(super::DEVICE))
            .expect("/dev/vhost-vsock, which ci/host-setup.sh gives the slots")
    }

    /// Verifies: REQ-BUILD-498. Technique: state-transition. Oracle: observation.
    ///
    /// An ID reserved is no other machine's for as long as the reservation,
    /// or a copy of its device, is held, and free once the last is closed:
    /// reserved, copied for QEMU, the reservation dropped, the copy closed
    /// -- each state asked of the kernel by another device.
    #[test]
    fn a_reserved_id_is_refused_to_others_until_its_device_s_last_copy_is_closed() {
        let reserved = Reserved::new().expect("an ID reserved");
        let id = u64::from(reserved.id().get());
        let other = another();
        assert_eq!(vhost_vsock_set_guest_cid(&other, id), Err(Errno::ADDRINUSE));
        // The copy QEMU is handed holds it as well, after the starter has
        // closed its own.
        let handed = reserved.as_fd().try_clone_to_owned().expect("a copy");
        drop(reserved);
        assert_eq!(vhost_vsock_set_guest_cid(&other, id), Err(Errno::ADDRINUSE));
        drop(handed);
        assert_eq!(vhost_vsock_set_guest_cid(&other, id), Ok(()));
    }

    /// Verifies: REQ-BUILD-498. Technique: partition. Oracle: observation.
    ///
    /// The device that holds an ID reaches no program but the one it is
    /// handed to: it is closed on `exec`, as `fcntl(F_GETFD)` reads it;
    /// and a machine's description names the reservation's ID.
    #[test]
    fn a_reservation_s_device_is_closed_on_exec_and_its_machine_names_its_id() {
        let reserved = Reserved::new().expect("an ID reserved");
        assert!(
            atomos_syscall::io::fcntl_getfd(&reserved)
                .expect("its flags")
                .contains(atomos_syscall::io::FdFlags::CLOEXEC)
        );
        assert_eq!(reserved.vsock().id(), reserved.id());
    }

    /// Verifies: REQ-BUILD-498. Technique: state-transition. Oracle: observation.
    ///
    /// An ID another device holds is drawn again, with the kernel's refusal
    /// as its reason, and two reservations never hold one ID: the first
    /// draw scripted to the ID another reservation holds, the second to one
    /// held by none.
    #[test]
    fn an_id_another_device_holds_is_drawn_again() {
        let held = Reserved::new().expect("an ID reserved");
        let fresh = Reserved::new().expect("another").id().get();
        // Free again: the reservation it was drawn by is dropped.
        let mut draws = vec![fresh - FIRST, held.id().get() - FIRST];
        let reserved = Reserved::drawn_by(another(), || Ok(draws.pop().expect("a draw")))
            .expect("the second draw reserved");
        assert!(draws.is_empty(), "both drawn");
        assert_eq!(reserved.id().get(), fresh);
        assert_eq!(
            vhost_vsock_set_guest_cid(another(), u64::from(fresh)),
            Err(Errno::ADDRINUSE)
        );
        assert_eq!(
            vhost_vsock_set_guest_cid(another(), u64::from(held.id().get())),
            Err(Errno::ADDRINUSE)
        );
    }

    /// Verifies: REQ-BUILD-498. Technique: boundary. Oracle: specification.
    ///
    /// So many refusals in a row are no chance, and end the draws: at most
    /// [`ATTEMPTS`], the last ID named.
    #[test]
    fn as_many_draws_as_attempts_held_by_others_reserve_nothing() {
        let held = Reserved::new().expect("an ID reserved");
        let mut drawn = 0;
        let refused = Reserved::drawn_by(another(), || {
            drawn += 1;
            Ok(held.id().get() - FIRST)
        })
        .expect_err("every draw held");
        assert_eq!(drawn, ATTEMPTS);
        assert!(
            matches!(refused, Error::Taken { last } if last == held.id()),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "16 context IDs drawn at random were each held by another machine of this \
                 host, the last {}: something other than chance holds them",
                held.id()
            )
        );
    }

    /// Verifies: REQ-BUILD-498. Technique: fault-injection. Oracle: observation.
    ///
    /// An answer that is no other's holding ends the draws at once, saying
    /// the kernel's answer -- `ENOTTY` for a descriptor that is no vhost
    /// device -- and so does a draw that failed.
    #[test]
    fn a_device_that_is_no_vhost_device_or_a_failed_draw_reserves_nothing() {
        let null = File::open("/dev/null").expect("/dev/null");
        let mut drawn = 0;
        let refused = Reserved::drawn_by(null, || {
            drawn += 1;
            Ok(0)
        })
        .expect_err("no vhost device");
        assert_eq!(drawn, 1);
        assert!(
            matches!(refused, Error::Refused { id, source: Errno::NOTTY } if id.get() == FIRST),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "the kernel gave the vsock device opened no context ID 3"
        );
        let undrawn = Reserved::drawn_by(another(), || Err(Errno::IO)).expect_err("no randomness");
        assert!(
            matches!(undrawn, Error::Undrawn { source: Errno::IO }),
            "{undrawn:?}"
        );
        assert_eq!(
            undrawn.to_string(),
            "no context ID could be drawn from the kernel's randomness"
        );
    }

    /// Verifies: REQ-BUILD-498. Technique: fault-injection. Oracle: observation.
    ///
    /// A device that cannot be opened is said with its path and who may
    /// open it: one that is not there, the kernel's `ENOENT`.
    #[test]
    fn a_device_that_cannot_be_opened_is_said_with_who_may_open_it() {
        let unopened =
            super::opened(std::path::Path::new("/dev/no-vhost-vsock")).expect_err("no such device");
        assert!(
            matches!(&unopened, Error::Unopened { source, .. }
                if source.kind() == std::io::ErrorKind::NotFound),
            "{unopened:?}"
        );
        assert_eq!(
            unopened.to_string(),
            "/dev/no-vhost-vsock could not be opened, and a machine is given its channel on vsock \
             through it: the kernel's vhost_vsock module makes it, and its group kvm, or the \
             person at the seat, may open it"
        );
    }
}
