// SPDX-License-Identifier: Apache-2.0
//
// The index by a name follows rustix 1.1.6's `net::netdevice` by Dan Gohman
// and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md); the list of every card and a card's flags are atomos's
// own.

//! A network card, netdevice(7): its index by its name, its flags, and the
//! list of every card of the caller's network namespace.

use std::ffi::{OsStr, OsString};
use std::os::fd::AsFd;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::raw;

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

/// A network card, as [`interfaces`] lists it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Interface {
    /// Its index, never nought.
    pub index: u32,
    /// Its name, the bytes the kernel holds: no NUL, and fewer than 16.
    pub name: OsString,
}

/// `if_nameindex(3)`: every network card of the caller's network
/// namespace, by index -- the C library asks the kernel over rtnetlink, so
/// that the list is the namespace's, wherever `/sys` was mounted.
///
/// # Errors
///
/// What the C library's socket or the kernel answered: [`Errno::MFILE`]
/// where the process may open no more descriptors.
pub fn interfaces() -> Result<Vec<Interface>, Errno> {
    let mut listed: Vec<Interface> = raw::net::interface_names()?
        .into_iter()
        .map(|(index, name)| Interface {
            index,
            name: OsString::from_vec(name),
        })
        .collect();
    listed.sort_unstable();
    Ok(listed)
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
    raw::net::interface_flags(socket.as_fd(), name.as_ref().as_bytes())
        .map(|flags| InterfaceFlags::from_bits_retain(u32::from(flags)))
}

/// `ioctl(SIOCGIFINDEX)`: a card's index by its name, asked through any
/// socket.
///
/// # Errors
///
/// [`Errno::NODEV`] for no such card, or a name no card can have: 16
/// bytes or more, or with a NUL.
pub fn name_to_index(socket: impl AsFd, name: &str) -> Result<u32, Errno> {
    raw::net::interface_index(socket.as_fd(), name.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use atomos_syscall_process::Errno;

    use super::InterfaceFlags;
    use crate::net::{AddressFamily, SocketType};
    use crate::process::{Resource, Rlimit};

    #[test]
    fn the_loopback_is_the_first_card_and_another_name_none() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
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

    /// Every card of the C library's list is read once, by index, up to the
    /// entry that ends it, with the name its index is found by.
    ///
    /// Verifies: SC-14
    #[test]
    fn every_card_is_listed_once_by_index_with_the_name_its_index_is_found_by() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        let listed = super::interfaces().expect("listed");
        assert_eq!(
            listed.first().map(|lo| (lo.index, lo.name.as_os_str())),
            Some((1, OsStr::new("lo"))),
            "{listed:?}"
        );
        assert!(
            listed.windows(2).all(|pair| pair[0].index < pair[1].index),
            "by index, each once: {listed:?}"
        );
        for card in &listed {
            let name = card.name.to_str().expect("a name of text");
            assert_eq!(super::name_to_index(&socket, name), Ok(card.index));
        }
    }

    #[test]
    fn a_namespace_of_its_own_lists_its_own_loopback_alone_and_down() {
        // A child in user and network namespaces of its own: its loopback is
        // the namespace's, made down, and no card of the machine's is there.
        let status = crate::raw::process::forked(|| {
            if !(crate::thread::in_namespaces()
                && crate::thread::unshare(crate::thread::UnshareFlags::NEWNET).is_ok())
            {
                return false;
            }
            let socket =
                crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
            let listed = super::interfaces().expect("listed");
            listed.len() == 1
                && listed[0].index == 1
                && super::interface_flags(&socket, &listed[0].name) == Ok(InterfaceFlags::LOOPBACK)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn no_list_is_made_where_no_descriptor_may_be_opened() {
        // The C library asks the kernel over a socket of its own, which a
        // process allowed no descriptor cannot open.
        let status = crate::raw::process::forked(|| {
            let Ok(limit) = crate::process::getrlimit(Resource::Nofile) else {
                return false;
            };
            let none = Rlimit {
                current: Some(0),
                ..limit
            };
            crate::process::setrlimit(Resource::Nofile, none).is_ok()
                && super::interfaces() == Err(Errno::MFILE)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn the_loopback_s_flags_say_a_loopback_without_multicast_and_another_name_none() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        let flags = super::interface_flags(&socket, "lo").expect("its flags");
        assert!(flags.contains(InterfaceFlags::LOOPBACK), "{flags:?}");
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
    }
}
