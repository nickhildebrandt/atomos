// SPDX-License-Identifier: Apache-2.0

//! A port with its protocol, as the configuration names one, the firewall
//! writes its rules from it and a claim asks of it: `tcp/443`.
//!
//! ## Why it is a crate of its own
//!
//! The configuration's schema, the firewall module that writes nftables'
//! rules and the claims a test image carries all hold a port; the claims are
//! read inside the image by the test daemon, which depends on nothing from
//! the build side (§5). No crate both sides may reach held the type (§5d rule
//! 28), and the test world's protocol is no place for the firewall's: so it
//! is a leaf of its own, named for what it holds, and depends on nothing.
//!
//! A port is never 0: its number is a [`NonZeroU16`], so no port can be
//! written that [`Port::read`] refuses (RFC 6335, section 6: 1 to 65535).
//!
//! ```
//! use atomos_port::{Port, Protocol};
//!
//! let https = Port::read("tcp/443").expect("a port");
//! assert_eq!(https, Port::tcp(443));
//! assert_eq!(https.protocol, Protocol::Tcp);
//! assert_eq!(https.written(), "tcp/443");
//! assert_eq!(Port::read("tcp/0"), None);
//! ```

#![forbid(unsafe_code)]

use std::num::NonZeroU16;

/// A port specification: a protocol and a port number, 1 to 65535.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port {
    /// `tcp` or `udp`. Nothing else exists here.
    pub protocol: Protocol,
    /// The port number, never 0.
    pub number: NonZeroU16,
}

/// The two protocols a route may carry -- and the only two this machine
/// answers on: §12's "everything else is forbidden in principle" is kept by
/// there being no way to write anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Protocol {
    /// Its word, as the configuration and nftables write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    /// The protocol `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        match word {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

impl Port {
    /// A TCP port numbered `number`.
    ///
    /// # Panics
    ///
    /// Where `number` is 0 -- at compile time, where it is a constant: no
    /// port is 0.
    #[must_use]
    pub const fn tcp(number: u16) -> Self {
        Self::numbered(Protocol::Tcp, number)
    }

    /// A UDP port numbered `number`.
    ///
    /// # Panics
    ///
    /// Where `number` is 0 -- at compile time, where it is a constant: no
    /// port is 0.
    #[must_use]
    pub const fn udp(number: u16) -> Self {
        Self::numbered(Protocol::Udp, number)
    }

    /// A port of `protocol` numbered `number`, which a [`NonZeroU16`] says
    /// is no 0 -- or none, where it is 0.
    #[must_use]
    pub const fn new(protocol: Protocol, number: u16) -> Option<Self> {
        match NonZeroU16::new(number) {
            Some(number) => Some(Self { protocol, number }),
            None => None,
        }
    }

    /// [`Port::new`], where `number` is not 0.
    const fn numbered(protocol: Protocol, number: u16) -> Self {
        match Self::new(protocol, number) {
            Some(port) => port,
            None => panic!("no port is 0"),
        }
    }

    /// As the configuration writes one: `tcp/443`.
    #[must_use]
    pub fn written(self) -> String {
        format!("{}/{}", self.protocol.word(), self.number)
    }

    /// The port `text` writes, `tcp/443`, where it writes one: its protocol's
    /// word, a slash, and a number from 1 to 65535 in decimal digits alone.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let (protocol, number) = text.split_once('/')?;
        let protocol = Protocol::read(protocol)?;
        // Digits alone: `parse` takes a sign as well.
        if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        Self::new(protocol, number.parse().ok()?)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use proptest::prelude::*;

    use super::{Port, Protocol};

    #[test]
    fn a_port_is_its_protocol_s_word_a_slash_and_its_number() {
        // Partition of what is written: each protocol, the least and the
        // greatest number; oracle: the written form of the configuration.
        assert_eq!(Port::read("tcp/443"), Some(Port::tcp(443)));
        assert_eq!(Port::read("udp/1"), Some(Port::udp(1)));
        assert_eq!(Port::read("udp/65535"), Some(Port::udp(65535)));
        assert_eq!(Port::tcp(443).written(), "tcp/443");
        assert_eq!(Protocol::Udp.word(), "udp");
        assert_eq!(Protocol::read("udp"), Some(Protocol::Udp));
        assert_eq!(Protocol::read("icmp"), None);
    }

    #[test]
    fn what_is_no_port_is_read_as_none() {
        // Boundary and partition: no slash, another protocol, a number out
        // of range, zero, a sign, a space, nothing; oracle: none of them is
        // a port (RFC 6335's range, 1 to 65535).
        for none in [
            "443",
            "icmp/1",
            "TCP/443",
            "tcp/0",
            "tcp/00",
            "tcp/65536",
            "tcp/+443",
            "tcp/ 443",
            "tcp/",
            "/443",
            "",
        ] {
            assert_eq!(Port::read(none), None, "{none:?}");
        }
    }

    #[test]
    fn no_port_is_0_and_every_other_number_is_one() {
        // Boundary: 0, 1 and 65535; oracle: RFC 6335's range, the number a
        // port holds being the one it was made with.
        assert_eq!(Port::new(Protocol::Tcp, 0), None);
        assert_eq!(
            Port::new(Protocol::Udp, 1).map(|port| port.number.get()),
            Some(1)
        );
        assert_eq!(Port::new(Protocol::Tcp, u16::MAX), Some(Port::tcp(65535)));
        assert!(std::panic::catch_unwind(|| Port::tcp(0)).is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_port_is_read_back_as_itself(number in 1u16.., udp in any::<bool>()) {
            // Property over every port there is; oracle: the round trip.
            let protocol = if udp { Protocol::Udp } else { Protocol::Tcp };
            let number = NonZeroU16::new(number).expect("1 or more");
            let port = Port { protocol, number };
            prop_assert_eq!(Port::read(&port.written()), Some(port));
        }
    }
}
