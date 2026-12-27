// SPDX-License-Identifier: Apache-2.0
//
// The index by a name follows rustix 1.1.6's `net::netdevice` by Dan Gohman
// and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md); the list of every card and a card's flags are atomos's
// own.

//! A network card, netdevice(7): its index by its name, its flags, the
//! list of every card of the caller's network namespace, and the loopback
//! raised.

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

/// The loopback's name: the one card [`raise`] raises.
pub const LOOPBACK: &str = "lo";

/// What [`raise`] sets on a card: `IFF_UP`, and no other flag -- the one
/// change of a card's flags atomos makes through `SIOCSIFFLAGS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Raised {
    /// `IFF_UP`: the card brought up.
    Up,
}

impl Raised {
    /// The flag as the kernel's set holds it.
    const fn flags(self) -> InterfaceFlags {
        match self {
            Self::Up => InterfaceFlags::UP,
        }
    }
}

/// Why [`raise`] raised nothing, each step by its name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotRaised {
    /// A card other than the loopback was asked for: refused before any
    /// call.
    #[error("only the loopback, {LOOPBACK}, is raised, and {0:?} was asked for")]
    NotTheLoopback(OsString),
    /// The card named [`LOOPBACK`] says no `IFF_LOOPBACK`: it is not the
    /// namespace's loopback, and nothing was set.
    #[error("the card named {LOOPBACK} is no loopback: its flags lack IFF_LOOPBACK")]
    NoLoopback,
    /// Its flags could not be read (`SIOCGIFFLAGS`), before the set or
    /// after it.
    #[error("the loopback's flags could not be read (SIOCGIFFLAGS)")]
    Reading(#[source] Errno),
    /// Its flags could not be set (`SIOCSIFFLAGS`): [`Errno::PERM`] where
    /// the caller holds no `CAP_NET_ADMIN` over the socket's network.
    #[error("the loopback's flags could not be set (SIOCSIFFLAGS)")]
    Setting(#[source] Errno),
    /// Set, and read back without the flag.
    #[error("the loopback was set up (SIOCSIFFLAGS) and read back down")]
    StillDown,
}

/// The card `name` of the network `socket` belongs to, raised: `name` must
/// be [`LOOPBACK`], and its `IFF_LOOPBACK` is read first; then `flag` is
/// set beside the flags it has, where it lacks it, and the flags are read
/// back. What they are then.
///
/// The socket may have been made in another network namespace and handed
/// over: `SIOCSIFFLAGS` asks the caller, whoever made the socket, for
/// `CAP_NET_ADMIN` over the user namespace that network belongs to -- which
/// the owner of a user namespace holds, as it holds every capability in it.
///
/// # Errors
///
/// [`NotRaised`]: a name other than [`LOOPBACK`], a card of that name that
/// is no loopback, or what the kernel answered to the read or the set.
pub fn raise(
    socket: impl AsFd,
    name: impl AsRef<OsStr>,
    flag: Raised,
) -> Result<InterfaceFlags, NotRaised> {
    let name = name.as_ref();
    if name != OsStr::new(LOOPBACK) {
        return Err(NotRaised::NotTheLoopback(name.to_owned()));
    }
    let socket = socket.as_fd();
    let flags = a_loopback(interface_flags(socket, name).map_err(NotRaised::Reading)?)?;
    if flags.contains(flag.flags()) {
        return Ok(flags);
    }
    // The kernel reads a `short`, and reported every flag here in one.
    let set = u16::try_from((flags | flag.flags()).bits()).map_err(|_| NotRaised::StillDown)?;
    raw::net::set_interface_flags(socket, name.as_bytes(), set).map_err(NotRaised::Setting)?;
    let read = interface_flags(socket, name).map_err(NotRaised::Reading)?;
    raised(read, flag)
}

/// The card's `flags` as read before anything is set: a loopback's, or
/// [`NotRaised::NoLoopback`].
fn a_loopback(flags: InterfaceFlags) -> Result<InterfaceFlags, NotRaised> {
    if flags.contains(InterfaceFlags::LOOPBACK) {
        Ok(flags)
    } else {
        Err(NotRaised::NoLoopback)
    }
}

/// The card's flags `read` back after the set: `flag` among them, or
/// [`NotRaised::StillDown`].
fn raised(read: InterfaceFlags, flag: Raised) -> Result<InterfaceFlags, NotRaised> {
    if read.contains(flag.flags()) {
        Ok(read)
    } else {
        Err(NotRaised::StillDown)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::fd::AsFd as _;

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

    /// Verifies: SC-7. Technique: state transition (the loopback down, then
    /// raised, then raised again). Oracle: the flags `SIOCGIFFLAGS` reads
    /// back, and the kernel's answer to a card the namespace lacks.
    #[test]
    fn the_owner_of_a_namespace_raises_its_loopback_and_nothing_else() {
        let status = crate::raw::process::forked(|| {
            if !(crate::thread::in_namespaces()
                && crate::thread::unshare(crate::thread::UnshareFlags::NEWNET).is_ok())
            {
                return false;
            }
            let socket =
                crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
            let down = super::interface_flags(&socket, "lo") == Ok(InterfaceFlags::LOOPBACK);
            let raised = super::raise(&socket, "lo", super::Raised::Up);
            let up = InterfaceFlags::LOOPBACK | InterfaceFlags::UP;
            down && raised.as_ref().is_ok_and(|flags| flags.contains(up))
                && super::interface_flags(&socket, "lo").is_ok_and(|flags| flags.contains(up))
                // Up already: nothing set, the same answer.
                && super::raise(&socket, "lo", super::Raised::Up) == raised
                // The raw call refuses a card the namespace lacks.
                && crate::raw::net::set_interface_flags(socket.as_fd(), b"atomos-none", 1)
                    == Err(Errno::NODEV)
        });
        assert_eq!(status, 0);
    }

    /// Verifies: SC-7. Technique: equivalence partitioning (another card's
    /// name; the machine's loopback, up, in a network the test holds no
    /// capability over). Oracle: netdevice(7) -- `SIOCSIFFLAGS` wants
    /// `CAP_NET_ADMIN` over the socket's network.
    #[test]
    fn a_card_but_the_loopback_is_refused_and_a_network_not_owned_is_not_set() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        for name in ["eth0", "atomos-none", "lo0", ""] {
            assert_eq!(
                super::raise(&socket, name, super::Raised::Up),
                Err(super::NotRaised::NotTheLoopback(name.into())),
                "{name}"
            );
        }
        // The machine's loopback, or the gate's: up, so nothing is set.
        let flags = super::interface_flags(&socket, "lo").expect("its flags");
        assert!(flags.contains(InterfaceFlags::UP), "{flags:?}");
        assert_eq!(super::raise(&socket, "lo", super::Raised::Up), Ok(flags));
        // Set all the same, by the raw call: refused, as the tests run as a
        // user with no capability over the network they run in.
        let bits = u16::try_from(flags.bits()).expect("a short");
        assert_eq!(
            crate::raw::net::set_interface_flags(socket.as_fd(), b"lo", bits),
            Err(Errno::PERM)
        );
        assert_eq!(
            crate::raw::net::set_interface_flags(socket.as_fd(), b"a-name-too-long-x", bits),
            Err(Errno::NODEV)
        );
        assert_eq!(
            super::NotRaised::Setting(Errno::PERM).to_string(),
            "the loopback's flags could not be set (SIOCSIFFLAGS)"
        );
    }

    /// Verifies: SC-7. Technique: equivalence partitioning (flags read
    /// before the set, with `IFF_LOOPBACK` and without; read back after it,
    /// with the flag and without). Oracle: netdevice(7) -- `IFF_LOOPBACK`
    /// says the card is a loopback, and what the kernel took is what it
    /// reads back.
    #[test]
    fn only_a_loopback_is_raised_and_only_a_flag_read_back_is_raised() {
        let up = InterfaceFlags::LOOPBACK | InterfaceFlags::UP;
        assert_eq!(super::a_loopback(up), Ok(up));
        assert_eq!(
            super::a_loopback(InterfaceFlags::UP),
            Err(super::NotRaised::NoLoopback)
        );
        assert_eq!(super::raised(up, super::Raised::Up), Ok(up));
        assert_eq!(
            super::raised(InterfaceFlags::LOOPBACK, super::Raised::Up),
            Err(super::NotRaised::StillDown)
        );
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
