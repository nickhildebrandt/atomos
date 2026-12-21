// SPDX-License-Identifier: Apache-2.0
//
// The call follows rustix 1.1.6's `net::netdevice` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A network card, netdevice(7).

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;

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
    use atomos_syscall_process::Errno;

    use crate::net::{AddressFamily, SocketType};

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
}
