// SPDX-License-Identifier: Apache-2.0

//! atomos's XDP ingress program (decision 0086): what it may do on an
//! interface, and how the unit says it.
//!
//! An interface's [`Attachment`] is written
//! `<interface>[/<vlan>]=<protection>,...[@<subnet>]` --
//! `voice/30=early,dhcp,storm@10.30.0.0` -- one argument of the program's
//! command line each, which the build derives from the configuration and
//! nobody writes by hand. The VLAN is the one a network arriving tagged
//! declares, whose frames the program judges on its port ([`stacking`]);
//! `/` is in no interface's name, so it can mean nothing else. The subnet
//! is the one Kea serves there, by its first address, which is Kea's number
//! for it (atomos-modules' `kea`): given where, and only where, DHCP is
//! limited. [`read`] reads one, purely; the afl target
//! `fuzz/targets/read_xdp_attachment.rs` feeds it.
//!
//! - [`budgets`]: the rates the program holds DHCP, broadcast and
//!   multicast to, per source, per port and in total.
//! - [`layout`]: every name and number the C program and its loader share.
//! - [`leases`]: the clients that hold a lease, read from Kea's lease file.
//! - [`links`]: whether the kernel still runs a link where it was made.
//! - [`loader`]: the program loaded, configured and attached, over aya.
//! - [`stacking`]: which interface is a VLAN on which port.

pub mod budgets;
pub mod layout;
pub mod leases;
pub mod links;
pub mod loader;
pub mod stacking;

use std::collections::BTreeSet;
use std::fmt;
use std::net::Ipv4Addr;

/// What the program does on an interface, each a bit of what the loader
/// sets it to (`PROTECT_*` in `ingress.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protection {
    /// What the ruleset's early chain drops on every interface anyway --
    /// sources no packet has and TCP flags no stack sends -- dropped before
    /// the stack sees it.
    Early,
    /// A client's DHCP messages held to their budgets per source, per port
    /// and in total: the per-client limit Kea's packet socket is otherwise
    /// handed every frame before (Q-408).
    Dhcp,
    /// Broadcast and multicast held to their budgets per source, per port
    /// and in total: storm control.
    Storm,
}

impl Protection {
    /// Every protection, in the order they are written.
    pub const ALL: [Self; 3] = [Self::Early, Self::Dhcp, Self::Storm];

    /// The word an attachment writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Early => "early",
            Self::Dhcp => "dhcp",
            Self::Storm => "storm",
        }
    }

    /// Its bit in what the loader sets an interface to.
    #[must_use]
    pub const fn bit(self) -> u32 {
        match self {
            Self::Early => 1,
            Self::Dhcp => 2,
            Self::Storm => 4,
        }
    }
}

impl fmt::Display for Protection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// How the program is attached to an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// By the driver, before it makes a socket buffer of the frame.
    Native,
    /// By the kernel, before its packet taps, where the driver has no XDP
    /// of its own: what nftables costs, about, and still the one place
    /// before Kea's packet socket (decision 0086).
    Generic,
}

impl Mode {
    /// The word the journal says it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Generic => "generic",
        }
    }
}

/// An interface the program is attached to, and what it does there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Attachment {
    /// The interface, by its name: a network's (`lan`).
    pub interface: String,
    /// The VLAN the interface is, as the network declares it, where it
    /// arrives tagged: its frames are judged on its port.
    pub vlan: Option<u16>,
    /// What the program does there; never none.
    pub protections: BTreeSet<Protection>,
    /// The subnet Kea serves there, by its first address -- Kea's number
    /// for it is those 32 bits -- whose leases make a client known: where
    /// DHCP is limited, and nowhere else.
    pub subnet: Option<Ipv4Addr>,
}

impl Attachment {
    /// What the loader sets the interface to: the bits of its protections.
    #[must_use]
    pub fn bits(&self) -> u32 {
        self.protections
            .iter()
            .fold(0, |bits, protection| bits | protection.bit())
    }
}

impl fmt::Display for Attachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let words: Vec<&str> = self.protections.iter().map(|each| each.word()).collect();
        formatter.write_str(&self.interface)?;
        if let Some(vlan) = self.vlan {
            write!(formatter, "/{vlan}")?;
        }
        write!(formatter, "={}", words.join(","))?;
        match self.subnet {
            Some(subnet) => write!(formatter, "@{subnet}"),
            None => Ok(()),
        }
    }
}

/// The most bytes an interface's name has: `IFNAMSIZ` less its terminating
/// nought (netdevice(7)).
pub const NAME_MOST: usize = 15;

/// An attachment that is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No `=` between the interface and its protections.
    #[error("`{0}` is no attachment: it is written <interface>=<protection>,...")]
    Unseparated(String),
    /// A name the kernel would not give an interface.
    #[error(
        "`{0}` is no interface's name: one to {NAME_MOST} letters, digits, `-`, `_` or `.`, \
         never `.` or `..`"
    )]
    Interface(String),
    /// A protection the program does not have.
    #[error("`{0}` is no protection: early, dhcp or storm")]
    Protection(String),
    /// A protection written twice.
    #[error("`{0}` is written twice")]
    Repeated(String),
    /// A VLAN no tag can carry.
    #[error("`{0}` is no VLAN: one from 1 to 4094")]
    Vlan(String),
    /// None at all.
    #[error("the interface `{0}` is given no protection")]
    Unprotected(String),
    /// A subnet that is no IPv4 address.
    #[error("`{0}` is no subnet: it is written as its first address, `192.168.10.0`")]
    Subnet(String),
    /// DHCP limited, and no subnet to know its clients by.
    #[error("`{0}` limits DHCP and names no subnet: it is written `{0}=...,dhcp@<subnet>`")]
    Unserved(String),
    /// A subnet where DHCP is not limited.
    #[error("`{0}` names a subnet and limits no DHCP")]
    Unasked(String),
}

/// One attachment, as the unit writes it:
/// `<interface>[/<vlan>]=<protection>,...[@<subnet>]`.
///
/// # Errors
///
/// [`Error`] where it is not one: no `=`, a name no interface has, a VLAN
/// no tag carries (IEEE 802.1Q: 1 to 4094), a word
/// that is no protection, one written twice, or none; a subnet that is no
/// address, or one given where DHCP is not limited or missing where it is.
pub fn read(written: &str) -> Result<Attachment, Error> {
    let Some((named_as, rest)) = written.split_once('=') else {
        return Err(Error::Unseparated(written.to_owned()));
    };
    let (interface, vlan) = match named_as.split_once('/') {
        Some((interface, vlan)) => (
            interface,
            Some(
                vlan.parse::<u16>()
                    .ok()
                    .filter(|vlan| (1..=4094).contains(vlan))
                    .ok_or_else(|| Error::Vlan(vlan.to_owned()))?,
            ),
        ),
        None => (named_as, None),
    };
    let (words, subnet) = match rest.split_once('@') {
        Some((words, subnet)) => (
            words,
            Some(
                subnet
                    .parse::<Ipv4Addr>()
                    .map_err(|_| Error::Subnet(subnet.to_owned()))?,
            ),
        ),
        None => (rest, None),
    };
    if !named(interface) {
        return Err(Error::Interface(interface.to_owned()));
    }
    if words.is_empty() {
        return Err(Error::Unprotected(interface.to_owned()));
    }
    let mut protections = BTreeSet::new();
    for word in words.split(',') {
        let Some(protection) = Protection::ALL
            .into_iter()
            .find(|protection| protection.word() == word)
        else {
            return Err(Error::Protection(word.to_owned()));
        };
        if !protections.insert(protection) {
            return Err(Error::Repeated(word.to_owned()));
        }
    }
    match (protections.contains(&Protection::Dhcp), subnet) {
        (true, None) => Err(Error::Unserved(interface.to_owned())),
        (false, Some(_)) => Err(Error::Unasked(interface.to_owned())),
        _ => Ok(Attachment {
            interface: interface.to_owned(),
            vlan,
            protections,
            subnet,
        }),
    }
}

/// Whether `name` is one an interface can have, and one a path under
/// `/sys/class/net` can only mean that interface by: the kernel's own rule
/// (`dev_valid_name`), narrowed to the letters a network's name has.
fn named(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MOST
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Attachment, Error, Mode, Protection, read};

    /// The subnet the tests' DHCP is served on.
    const SERVED: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 168, 10, 0);

    fn attached(interface: &str, protections: &[Protection]) -> Attachment {
        Attachment {
            interface: interface.to_owned(),
            vlan: None,
            protections: protections.iter().copied().collect(),
            subnet: protections.contains(&Protection::Dhcp).then_some(SERVED),
        }
    }

    #[test]
    fn an_attachment_is_read_with_each_protection() {
        assert_eq!(
            read("lan=early,dhcp,storm@192.168.10.0"),
            Ok(attached(
                "lan",
                &[Protection::Early, Protection::Dhcp, Protection::Storm]
            ))
        );
        assert_eq!(read("wan=early"), Ok(attached("wan", &[Protection::Early])));
        // A network arriving tagged names its VLAN.
        assert_eq!(
            read("voice/30=early,storm"),
            Ok(Attachment {
                vlan: Some(30),
                ..attached("voice", &[Protection::Early, Protection::Storm])
            })
        );
        assert_eq!(
            read("guest.20=storm,early"),
            Ok(attached(
                "guest.20",
                &[Protection::Early, Protection::Storm]
            ))
        );
    }

    #[test]
    fn a_mode_is_said_by_its_word() {
        let words: Vec<&str> = [Mode::Native, Mode::Generic]
            .into_iter()
            .map(Mode::word)
            .collect();
        assert_eq!(words, ["native", "generic"]);
    }

    #[test]
    fn an_attachment_says_its_bits_and_its_written_form() {
        let all = attached(
            "lan",
            &[Protection::Storm, Protection::Early, Protection::Dhcp],
        );
        assert_eq!(all.bits(), 7);
        assert_eq!(all.to_string(), "lan=early,dhcp,storm@192.168.10.0");
        let tagged = Attachment {
            vlan: Some(4094),
            ..all
        };
        assert_eq!(tagged.to_string(), "lan/4094=early,dhcp,storm@192.168.10.0");
        assert_eq!(attached("wan", &[Protection::Dhcp]).bits(), 2);
        assert_eq!(Protection::Storm.to_string(), "storm");
    }

    #[test]
    fn what_is_no_attachment_is_refused_by_what_it_lacks() {
        assert_eq!(read("lan"), Err(Error::Unseparated("lan".to_owned())));
        assert_eq!(read("=early"), Err(Error::Interface(String::new())));
        assert_eq!(read("..=early"), Err(Error::Interface("..".to_owned())));
        assert_eq!(read(".=early"), Err(Error::Interface(".".to_owned())));
        assert_eq!(read("a b=early"), Err(Error::Interface("a b".to_owned())));
        assert_eq!(read("a/b=early"), Err(Error::Vlan("b".to_owned())));
        assert_eq!(
            read("sixteen-letters1=early"),
            Err(Error::Interface("sixteen-letters1".to_owned()))
        );
        assert_eq!(read("lan="), Err(Error::Unprotected("lan".to_owned())));
        for vlan in ["0", "4095", "thirty", "", "-1"] {
            assert_eq!(
                read(&format!("lan/{vlan}=early")),
                Err(Error::Vlan(vlan.to_owned())),
                "{vlan}"
            );
        }
        assert_eq!(read("/30=early"), Err(Error::Interface(String::new())));
        assert_eq!(read("lan=early,"), Err(Error::Protection(String::new())));
        assert_eq!(
            read("lan=flood"),
            Err(Error::Protection("flood".to_owned()))
        );
        assert_eq!(
            read("lan=dhcp,dhcp"),
            Err(Error::Repeated("dhcp".to_owned()))
        );
        assert_eq!(read("lan=dhcp"), Err(Error::Unserved("lan".to_owned())));
        assert_eq!(
            read("lan=early@192.168.10.0"),
            Err(Error::Unasked("lan".to_owned()))
        );
        assert_eq!(
            read("lan=dhcp@192.168.10"),
            Err(Error::Subnet("192.168.10".to_owned()))
        );
    }

    #[test]
    fn each_refusal_says_what_an_attachment_is() {
        assert_eq!(
            Error::Unseparated("lan".to_owned()).to_string(),
            "`lan` is no attachment: it is written <interface>=<protection>,..."
        );
        assert_eq!(
            Error::Interface("a/b".to_owned()).to_string(),
            "`a/b` is no interface's name: one to 15 letters, digits, `-`, `_` or `.`, never \
             `.` or `..`"
        );
        assert_eq!(
            Error::Protection("flood".to_owned()).to_string(),
            "`flood` is no protection: early, dhcp or storm"
        );
        assert_eq!(
            Error::Repeated("dhcp".to_owned()).to_string(),
            "`dhcp` is written twice"
        );
        assert_eq!(
            Error::Vlan("0".to_owned()).to_string(),
            "`0` is no VLAN: one from 1 to 4094"
        );
        assert_eq!(
            Error::Unprotected("lan".to_owned()).to_string(),
            "the interface `lan` is given no protection"
        );
        assert_eq!(
            Error::Subnet("x".to_owned()).to_string(),
            "`x` is no subnet: it is written as its first address, `192.168.10.0`"
        );
        assert_eq!(
            Error::Unserved("lan".to_owned()).to_string(),
            "`lan` limits DHCP and names no subnet: it is written `lan=...,dhcp@<subnet>`"
        );
        assert_eq!(
            Error::Unasked("lan".to_owned()).to_string(),
            "`lan` names a subnet and limits no DHCP"
        );
    }

    proptest! {
        #[test]
        fn the_reader_takes_any_input_without_a_panic(written in "\\PC{0,40}") {
            let _ = read(&written);
        }

        #[test]
        fn an_attachment_written_is_read_back_as_itself(
            interface in "[a-z][a-z0-9._-]{0,14}",
            chosen in proptest::collection::btree_set(0..3_usize, 1..=3),
            first in any::<u32>(),
            vlan in proptest::option::of(1..=4094_u16),
        ) {
            prop_assume!(interface != "." && interface != "..");
            let protections: BTreeSet<Protection> =
                chosen.into_iter().map(|index| Protection::ALL[index]).collect();
            let subnet = protections
                .contains(&Protection::Dhcp)
                .then_some(std::net::Ipv4Addr::from(first));
            let attachment = Attachment { interface, vlan, protections, subnet };
            prop_assert_eq!(read(&attachment.to_string()), Ok(attachment));
        }
    }
}
