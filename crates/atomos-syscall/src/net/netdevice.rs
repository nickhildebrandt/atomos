// SPDX-License-Identifier: Apache-2.0
//
// The list of every card is atomos's own.

//! A network card, netdevice(7): the list of every card of the caller's
//! network namespace. A card's index and flags by its name are
//! atomos-syscall-process's, beneath this crate, which the CI's driver
//! calls too (decision 0200).

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;

use atomos_syscall_process::Errno;

use crate::raw;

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

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::limit::{Resource, Rlimit};
    use atomos_syscall_process::netdevice::{InterfaceFlags, interface_flags, name_to_index};

    use crate::net::{AddressFamily, SocketType};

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
            assert_eq!(name_to_index(&socket, name), Ok(card.index));
        }
    }

    #[test]
    fn a_namespace_of_its_own_lists_its_own_loopback_alone_and_down() {
        // A child in user and network namespaces of its own: its loopback is
        // the namespace's, made down, and no card of the machine's is there.
        let status = crate::raw::process::forked(|| {
            if !(crate::thread::in_namespaces()
                && atomos_syscall_process::thread::unshare(
                    atomos_syscall_process::thread::UnshareFlags::NEWNET,
                )
                .is_ok())
            {
                return false;
            }
            let socket =
                crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
            let listed = super::interfaces().expect("listed");
            listed.len() == 1
                && listed[0].index == 1
                && interface_flags(&socket, &listed[0].name) == Ok(InterfaceFlags::LOOPBACK)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn no_list_is_made_where_no_descriptor_may_be_opened() {
        // The C library asks the kernel over a socket of its own, which a
        // process allowed no descriptor cannot open.
        let status = crate::raw::process::forked(|| {
            let Ok(limit) = atomos_syscall_process::limit::getrlimit(Resource::Nofile) else {
                return false;
            };
            let none = Rlimit {
                current: Some(0),
                ..limit
            };
            atomos_syscall_process::limit::setrlimit(Resource::Nofile, none).is_ok()
                && super::interfaces() == Err(Errno::MFILE)
        });
        assert_eq!(status, 0);
    }
}
