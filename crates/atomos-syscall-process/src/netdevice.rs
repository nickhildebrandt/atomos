// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/net/netdevice.rs`; a card's flags, read and set, are
//! atomos's own.
//!
//! A network card by its name, netdevice(7): its index, its flags read
//! and set -- the loopback of a network namespace of a process's own
//! brought up among them --, and its MTU read and set -- a PPP unit's,
//! which the kernel leaves at 1500 whatever its session carries.

use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt as _;

use bitflags::bitflags;

use crate::{Errno, raw};

bitflags! {
    /// `IFF_*`: what a network card is and how it is, as `SIOCGIFFLAGS`
    /// says it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct InterfaceFlags: u32 {
        /// `IFF_UP`: the card is up, as it was set.
        const UP = libc::IFF_UP.cast_unsigned();
        /// `IFF_BROADCAST`: it has a broadcast address.
        const BROADCAST = libc::IFF_BROADCAST.cast_unsigned();
        /// `IFF_LOOPBACK`: it is a loopback, which reaches only this
        /// machine.
        const LOOPBACK = libc::IFF_LOOPBACK.cast_unsigned();
        /// `IFF_POINTOPOINT`: it is one end of a link to one peer, a
        /// tunnel's.
        const POINTOPOINT = libc::IFF_POINTOPOINT.cast_unsigned();
        /// `IFF_RUNNING`: it is up, and its RFC 2863 operational state is
        /// up or unknown -- unknown where nothing has written it, as for a
        /// loopback or a card just made (operstates.rst).
        const RUNNING = libc::IFF_RUNNING.cast_unsigned();
        /// `IFF_NOARP`: it resolves no addresses of its neighbours.
        const NOARP = libc::IFF_NOARP.cast_unsigned();
        /// `IFF_MULTICAST`: it carries multicast.
        const MULTICAST = libc::IFF_MULTICAST.cast_unsigned();

        // What the kernel answers keeps every bit it set.
        const _ = !0;
    }
}

/// `ioctl(SIOCGIFFLAGS)`: a card's flags by its name, asked through any
/// socket.
///
/// # Errors
///
/// [`Errno::NODEV`] for no such card, or a name no card can have: 16
/// bytes or more, or with a NUL.
pub fn interface_flags(
    socket: impl AsFd,
    name: impl AsRef<OsStr>,
) -> Result<InterfaceFlags, Errno> {
    raw::netdevice::interface_flags(socket.as_fd(), name.as_ref().as_bytes())
        .map(|flags| InterfaceFlags::from_bits_retain(u32::from(flags)))
}

/// `ioctl(SIOCSIFFLAGS)`: a card's flags set by its name, through any
/// socket -- the whole set, so that a caller changes one by the set
/// [`interface_flags`] read, [`InterfaceFlags::UP`] added or taken away.
///
/// # Errors
///
/// [`Errno::INVAL`] for a flag beyond the 16 bits the request carries,
/// before the kernel is asked; [`Errno::NODEV`] for a name no card can
/// have: 16 bytes or more, or with a NUL; what the kernel answered:
/// [`Errno::PERM`] without `CAP_NET_ADMIN` in the socket's network
/// namespace, [`Errno::NODEV`] for no such card.
pub fn set_interface_flags(
    socket: impl AsFd,
    name: impl AsRef<OsStr>,
    flags: InterfaceFlags,
) -> Result<(), Errno> {
    let flags = u16::try_from(flags.bits()).map_err(|_| Errno::INVAL)?;
    raw::netdevice::set_interface_flags(socket.as_fd(), name.as_ref().as_bytes(), flags)
}

/// `ioctl(SIOCGIFMTU)`: a card's MTU by its name, asked through any
/// socket.
///
/// # Errors
///
/// [`Errno::NODEV`] for no such card, or a name no card can have: 16
/// bytes or more, or with a NUL.
pub fn interface_mtu(socket: impl AsFd, name: impl AsRef<OsStr>) -> Result<u32, Errno> {
    raw::netdevice::interface_mtu(socket.as_fd(), name.as_ref().as_bytes())
}

/// `ioctl(SIOCSIFMTU)`: a card's MTU set by its name, through any socket.
///
/// # Errors
///
/// [`Errno::INVAL`] for an MTU beyond an `int`, before the kernel is
/// asked; [`Errno::NODEV`] for a name no card can have: 16 bytes or more,
/// or with a NUL; what the kernel answered: [`Errno::PERM`] without
/// `CAP_NET_ADMIN` in the socket's network namespace, [`Errno::NODEV`] for
/// no such card, [`Errno::INVAL`] for an MTU the card does not take.
pub fn set_interface_mtu(
    socket: impl AsFd,
    name: impl AsRef<OsStr>,
    mtu: u32,
) -> Result<(), Errno> {
    raw::netdevice::set_interface_mtu(socket.as_fd(), name.as_ref().as_bytes(), mtu)
}

/// `ioctl(SIOCGIFINDEX)`: a card's index by its name, asked through any
/// socket.
///
/// # Errors
///
/// [`Errno::NODEV`] for no such card, or a name no card can have: 16
/// bytes or more, or with a NUL.
pub fn name_to_index(socket: impl AsFd, name: &str) -> Result<u32, Errno> {
    raw::netdevice::interface_index(socket.as_fd(), name.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::os::unix::fs::MetadataExt as _;

    use super::InterfaceFlags;
    use crate::Errno;

    /// A socket of the machine's own loopback, which any socket answers
    /// for (netdevice(7)).
    fn socket() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").expect("a socket")
    }

    #[test]
    fn the_loopback_is_the_first_card_and_another_name_none() {
        let socket = socket();
        assert_eq!(super::name_to_index(&socket, "lo"), Ok(1));
        assert_eq!(
            super::name_to_index(&socket, "atomos-none"),
            Err(Errno::NODEV)
        );
        assert_eq!(
            super::name_to_index(&socket, "a-name-too-long-x"),
            Err(Errno::NODEV)
        );
        assert_eq!(super::name_to_index(&socket, "l\0o"), Err(Errno::NODEV));
    }

    #[test]
    fn the_loopback_s_flags_say_a_loopback_up_without_multicast_and_another_name_none() {
        let socket = socket();
        let flags = super::interface_flags(&socket, "lo").expect("its flags");
        assert!(
            flags.contains(InterfaceFlags::LOOPBACK | InterfaceFlags::UP),
            "{flags:?}"
        );
        assert!(!flags.contains(InterfaceFlags::MULTICAST), "{flags:?}");
        assert_eq!(
            super::interface_flags(&socket, "atomos-none"),
            Err(Errno::NODEV)
        );
        assert_eq!(
            super::interface_flags(&socket, "a-name-too-long-x"),
            Err(Errno::NODEV)
        );
        assert_eq!(super::interface_flags(&socket, "l\0o"), Err(Errno::NODEV));
    }

    #[test]
    fn flags_are_set_on_no_card_a_name_cannot_be_nor_beyond_the_request_s_bits() {
        // Each refused before the kernel is asked, whatever this process may
        // do: no card has such a name, and no `short` holds such a bit. The
        // machine's own loopback is never changed by a test.
        let socket = socket();
        let up = InterfaceFlags::LOOPBACK | InterfaceFlags::UP;
        for name in ["a-name-too-long-x", "l\0o"] {
            assert_eq!(
                super::set_interface_flags(&socket, name, up),
                Err(Errno::NODEV),
                "{name:?}"
            );
        }
        let beyond = InterfaceFlags::from_bits_retain(1 << 16);
        assert_eq!(
            super::set_interface_flags(&socket, "lo", up | beyond),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn flags_are_set_only_with_the_right_to_and_on_a_card_that_is() {
        // The kernel asks for `CAP_NET_ADMIN` before it looks the card up
        // (netdevice(7)): anybody but root is refused, and root is told
        // there is no such card. That the flags are set where the right is
        // held is the claim of `tests/own.rs`, in a network namespace of
        // its own.
        let socket = socket();
        let root = std::fs::metadata("/proc/self").expect("this process").uid() == 0;
        let expected = if root { Errno::NODEV } else { Errno::PERM };
        assert_eq!(
            super::set_interface_flags(&socket, "atomos-none", InterfaceFlags::UP),
            Err(expected)
        );
    }

    #[test]
    fn the_loopback_s_mtu_is_read_and_set_only_with_the_right_to_and_on_a_card_that_is() {
        // The machine's loopback answers its MTU to anybody; setting one is
        // refused before the kernel is asked for a name no card can have
        // or an MTU no `int` holds, and by the kernel without
        // `CAP_NET_ADMIN`. That it is set where the right is held is the
        // claim of `tests/own.rs`.
        let socket = socket();
        assert!(super::interface_mtu(&socket, "lo").expect("its MTU") > 0);
        assert_eq!(
            super::interface_mtu(&socket, "atomos-none"),
            Err(Errno::NODEV)
        );
        assert_eq!(
            super::interface_mtu(&socket, "a-name-too-long-x"),
            Err(Errno::NODEV)
        );
        for name in ["a-name-too-long-x", "l\0o"] {
            assert_eq!(
                super::set_interface_mtu(&socket, name, 1280),
                Err(Errno::NODEV),
                "{name:?}"
            );
        }
        assert_eq!(
            super::set_interface_mtu(&socket, "lo", u32::MAX),
            Err(Errno::INVAL)
        );
        let root = std::fs::metadata("/proc/self").expect("this process").uid() == 0;
        let expected = if root { Errno::NODEV } else { Errno::PERM };
        assert_eq!(
            super::set_interface_mtu(&socket, "atomos-none", 1280),
            Err(expected)
        );
    }

    #[test]
    fn the_flags_are_the_kernel_s() {
        use linux_raw_sys::net::net_device_flags as kernel;
        for (ours, theirs) in [
            (InterfaceFlags::UP, kernel::IFF_UP),
            (InterfaceFlags::BROADCAST, kernel::IFF_BROADCAST),
            (InterfaceFlags::LOOPBACK, kernel::IFF_LOOPBACK),
            (InterfaceFlags::POINTOPOINT, kernel::IFF_POINTOPOINT),
            (InterfaceFlags::RUNNING, kernel::IFF_RUNNING),
            (InterfaceFlags::NOARP, kernel::IFF_NOARP),
            (InterfaceFlags::MULTICAST, kernel::IFF_MULTICAST),
        ] {
            assert_eq!(ours.bits(), theirs as u32, "{ours:?}");
        }
        assert_eq!(
            libc::SIOCSIFFLAGS,
            libc::c_ulong::from(linux_raw_sys::ioctl::SIOCSIFFLAGS)
        );
    }
}
