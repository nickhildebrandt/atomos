// SPDX-License-Identifier: Apache-2.0
//
// atomos's own (decision 0125): rustix has no vhost request.

//! A virtual machine's address on vsock (`vsock(7)`), its context ID, given
//! by the host's kernel to the device that carries the machine's vsock:
//! `/dev/vhost-vsock` (`linux/vhost.h`), one open of it for each machine.
//!
//! The kernel keeps one table of the context IDs its devices hold, for the
//! whole host: [`vhost_vsock_set_guest_cid`] gives an open device an ID that
//! no other open device holds, and refuses one another holds. The ID is the
//! device's until its last descriptor is closed -- QEMU's, handed the
//! descriptor, or whoever else holds a copy -- so that an ID is reserved by
//! holding the device it was given to, and a machine started with that
//! descriptor runs at it: the one way two machines started at once by two
//! programs that know nothing of each other never take one ID.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;

/// The device: a character device of the kernel's `vhost_vsock` module,
/// which udev gives the group `kvm` (systemd's `50-udev-default.rules`) and
/// which loads the module when it is first opened.
pub const DEVICE: &str = "/dev/vhost-vsock";

/// `ioctl(VHOST_VSOCK_SET_GUEST_CID)`: `cid` the context ID of the machine
/// `device`, an open [`DEVICE`], carries the vsock of -- again where the
/// device holds it already.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ADDRINUSE`] for an ID another open
/// device holds, or that is this host's own on a transport to its own host
/// -- a host that is a machine itself; [`Errno::INVAL`] for one no machine
/// may have: 0 to 2, the hypervisor's, the local and the host's, and
/// `u32::MAX` (`VMADDR_CID_ANY`) and above; [`Errno::NOTTY`] for a
/// descriptor that is no vhost device.
pub fn vhost_vsock_set_guest_cid(device: impl AsFd, cid: u64) -> Result<(), Errno> {
    raw::vhost::vhost_vsock_set_guest_cid(device.as_fd(), cid)
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use atomos_syscall_process::Errno;

    use super::{DEVICE, vhost_vsock_set_guest_cid};
    use crate::raw::vhost::VHOST_VSOCK_SET_GUEST_CID;

    /// An open [`DEVICE`], which the build machines give the group `kvm`
    /// the tests run in (udev's default rule), and a person's machine the
    /// person at its seat (`ci/host-setup.sh`).
    fn device() -> File {
        File::options()
            .read(true)
            .write(true)
            .open(DEVICE)
            .expect("/dev/vhost-vsock, which ci/host-setup.sh gives the person and the slots")
    }

    /// An ID a machine may have, drawn from the kernel's randomness: any
    /// other device on this host, of this run or of another's, holds the
    /// same by a chance of one in four thousand million.
    fn drawn() -> u64 {
        let mut bytes = [0; 4];
        atomos_syscall_process::random::fill(&mut bytes).expect("the kernel's randomness");
        3 + u64::from(u32::from_ne_bytes(bytes)) % (u64::from(u32::MAX) - 3)
    }

    /// An ID that `device` now holds, drawn again where another device on
    /// this host holds the one drawn -- sixteen times at most.
    fn held(device: &File) -> u64 {
        (0..16)
            .map(|_| drawn())
            .find(|&cid| vhost_vsock_set_guest_cid(device, cid) != Err(Errno::ADDRINUSE))
            .filter(|&cid| vhost_vsock_set_guest_cid(device, cid).is_ok())
            .expect("an ID that no other device holds, of sixteen drawn, given the device")
    }

    /// Verifies: REQ-BUILD-498. Technique: differential. Oracle: reference.
    ///
    /// The request is `linux/vhost.h`'s, `_IOW(VHOST_VIRTIO, 0x60, __u64)`,
    /// as linux-raw-sys's `ioctl` module, generated from the header,
    /// translates it; and the value it is made with is that `__u64`, which
    /// the kernel reads -- it refuses a request whose encoded size is not
    /// its own, so the ID it then holds is read back by another device's
    /// refusal.
    ///
    /// Verifies: SC-4
    ///
    /// Verifies: SC-7
    #[test]
    fn the_request_and_its_value_are_the_kernel_s() {
        assert_eq!(
            u32::try_from(VHOST_VSOCK_SET_GUEST_CID).expect("a request of 32 bits"),
            linux_raw_sys::ioctl::VHOST_VSOCK_SET_GUEST_CID
        );
        let device = device();
        let cid = held(&device);
        assert_eq!(
            vhost_vsock_set_guest_cid(self::device(), cid),
            Err(Errno::ADDRINUSE)
        );
    }

    /// Verifies: REQ-BUILD-498. Technique: state-transition. Oracle: observation.
    ///
    /// An ID is one device's for as long as the device is open, and the
    /// device that holds it may be given it again: a second device is
    /// refused it while the first is open, and given it once the first is
    /// closed -- the reservation a machine is started with.
    ///
    /// Verifies: SC-2
    #[test]
    fn an_id_is_held_by_its_open_device_alone_and_free_once_it_is_closed() {
        let first = device();
        let cid = held(&first);
        let second = device();
        assert_eq!(
            vhost_vsock_set_guest_cid(&second, cid),
            Err(Errno::ADDRINUSE)
        );
        assert_eq!(vhost_vsock_set_guest_cid(&first, cid), Ok(()));
        drop(first);
        assert_eq!(vhost_vsock_set_guest_cid(&second, cid), Ok(()));
    }

    /// Verifies: REQ-BUILD-498. Technique: boundary. Oracle: observation.
    ///
    /// The IDs no machine may have, as the kernel refuses them: 0 to 2 --
    /// the hypervisor's, the local and the host's -- and `u32::MAX`
    /// (`VMADDR_CID_ANY`) with the IDs above it. The IDs between, 3 to the
    /// one below `u32::MAX`, are those [`held`] draws and the kernel gives.
    #[test]
    fn the_host_s_own_and_the_wildcard_are_no_machine_s_id() {
        let device = device();
        for cid in [
            0,
            1,
            2,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            u64::MAX,
        ] {
            assert_eq!(
                vhost_vsock_set_guest_cid(&device, cid),
                Err(Errno::INVAL),
                "{cid}"
            );
        }
    }

    /// Verifies: REQ-BUILD-498. Technique: partition. Oracle: observation.
    ///
    /// A descriptor that is no vhost device is given no ID: the kernel
    /// does not know the request on it.
    #[test]
    fn a_descriptor_that_is_no_vhost_device_is_given_no_id() {
        let null = File::open("/dev/null").expect("/dev/null");
        assert_eq!(vhost_vsock_set_guest_cid(&null, 3), Err(Errno::NOTTY));
    }
}
