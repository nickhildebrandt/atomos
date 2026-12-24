// SPDX-License-Identifier: Apache-2.0

//! atomos's XDP ingress program (decision 0086): what it may do for a
//! network, and how a unit says it.
//!
//! A network's [`Attachment`] is written
//! `<number>:<interface>[/<vlan>][+<socket>...]=<protection>,...[@<subnet>]`
//! -- `3:voice/30+52:54:00:12:34:56=early,dhcp,storm@10.30.0.0` -- one
//! argument of the program's command line, which the build derives from the
//! configuration and nobody writes by hand. The number is the network's, the build's own, which the
//! program keeps every record of the network's sources and every budget of
//! the network under: the same at every boot, and never an interface's
//! index, which a VLAN, a bond or a card made again changes. The interface
//! is the network's, which NetworkManager names after it. The VLAN is the
//! one a network arriving tagged declares, whose frames the program judges
//! on its port ([`ports`]); `/` is in no interface's name, so it can mean
//! nothing else. Each socket is a piece of the machine's hardware the
//! network arrives on, as the machine's binding names it -- a hardware
//! address, or a PCI slot as udev writes it (`pci-0000:03:00.0`): its card,
//! or each card of the bond it is on. A network on a bond is judged on the
//! bond's cards ([`ports`]), and a network whose interface is not there is a
//! fault of the hardware only where none of its sockets is (`assess`). The
//! subnet is the one Kea serves there, by its first
//! address, which is Kea's number for it (atomos-modules' `kea`): given
//! where, and only where, DHCP is limited. [`read`] reads one, purely; the
//! afl target `fuzz/targets/read_xdp_attachment.rs` feeds it.
//!
//! - [`budgets`]: the rates the program holds DHCP, broadcast and
//!   multicast to, per source, per network and in total.
//! - [`layout`]: every name and number the C program and its loader share,
//!   and where the program, its maps and its links are pinned.
//! - [`leases`]: the clients that hold a lease, read from Kea's lease file.
//! - [`links`]: which interface the kernel runs a link on.
//! - [`loader`]: the program loaded and pinned, its tables written and its
//!   links made, over aya.
//! - [`ports`]: which port a network's frames arrive on.
//! - [`runs`]: a run of the program by the kernel, made again where the
//!   kernel cut it short, and told apart from one it refused.

pub mod budgets;
pub mod layout;
pub mod leases;
pub mod links;
pub mod loader;
pub mod ports;
pub mod runs;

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

/// A network the program protects, and what it does there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Attachment {
    /// The network's number: its place among the machine's networks the
    /// program protects, from one. What the program keeps the network's
    /// records and budgets under.
    pub number: u32,
    /// The network's interface, by its name: the network's own (`lan`).
    pub interface: String,
    /// The VLAN the interface is, as the network declares it, where it
    /// arrives tagged: its frames are judged on its port.
    pub vlan: Option<u16>,
    /// The sockets it arrives on, as the machine's binding names them: its
    /// card, or the cards of the bond it is on -- none where the machine is
    /// not bound.
    pub sockets: Vec<String>,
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
        write!(formatter, "{}:{}", self.number, self.interface)?;
        if let Some(vlan) = self.vlan {
            write!(formatter, "/{vlan}")?;
        }
        for socket in &self.sockets {
            write!(formatter, "+{socket}")?;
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
    /// No `=` between the interface and its protections, or no `:` between
    /// the number and the interface.
    #[error("`{0}` is no attachment: it is written <number>:<interface>=<protection>,...")]
    Unseparated(String),
    /// A network's number that is none: one from 1.
    #[error("`{0}` is no network's number: one from 1 to 4294967295")]
    Number(String),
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
    /// A socket the machine's binding cannot name, or one named twice.
    #[error(
        "`{0}` is no socket: a hardware address as six lowercase hex pairs, \
         a4:bb:6d:00:1f:01, or a PCI slot as udev writes it, pci-0000:03:00.0 -- each once"
    )]
    Socket(String),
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
/// `<number>:<interface>[/<vlan>][+<socket>...]=<protection>,...[@<subnet>]`.
///
/// # Errors
///
/// [`Error`] where it is not one: no `:` or no `=`, a number that is none,
/// a name no interface has, a VLAN no tag carries (IEEE 802.1Q: 1 to 4094),
/// a socket no binding names or one named twice, a word that is no protection, one written twice, or none; a subnet that
/// is no address, or one given where DHCP is not limited or missing where
/// it is.
pub fn read(written: &str) -> Result<Attachment, Error> {
    let Some((numbered, rest)) = written.split_once('=') else {
        return Err(Error::Unseparated(written.to_owned()));
    };
    let Some((number, named_as)) = numbered.split_once(':') else {
        return Err(Error::Unseparated(written.to_owned()));
    };
    let number = number
        .parse::<u32>()
        .ok()
        .filter(|parsed| *parsed > 0 && parsed.to_string() == number)
        .ok_or_else(|| Error::Number(number.to_owned()))?;
    let mut parts = named_as.split('+');
    let named_as = parts.next().unwrap_or_default();
    let mut sockets: Vec<String> = Vec::new();
    for socket in parts {
        if !socket_named(socket) || sockets.iter().any(|seen| seen == socket) {
            return Err(Error::Socket(socket.to_owned()));
        }
        sockets.push(socket.to_owned());
    }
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
            number,
            interface: interface.to_owned(),
            vlan,
            sockets,
            protections,
            subnet,
        }),
    }
}

/// Whether `socket` names a socket as the machine's binding writes one: a
/// hardware address, six lowercase hex pairs, or a PCI slot as udev writes
/// its `ID_PATH` -- `pci-0000:03:00.0`, domain, bus, device below 32 and
/// function below 8. The settings file holds a machine's sockets to the same
/// forms (`atomos-settings`), and the build writes no other.
#[must_use]
pub fn socket_named(socket: &str) -> bool {
    let hex = |text: &str, digits: usize| {
        text.len() == digits
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if let Some(slot) = socket.strip_prefix("pci-") {
        let Some((slot, function)) = slot.split_once('.') else {
            return false;
        };
        let parts: Vec<&str> = slot.split(':').collect();
        let [domain, bus, device] = parts[..] else {
            return false;
        };
        return hex(domain, 4)
            && hex(bus, 2)
            && hex(device, 2)
            && u8::from_str_radix(device, 16).is_ok_and(|device| device < 32)
            && matches!(function, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7");
    }
    let pairs: Vec<&str> = socket.split(':').collect();
    pairs.len() == 6 && pairs.iter().all(|pair| hex(pair, 2))
}

/// Whether `name` is one an interface can have, and one a path under
/// `/sys/class/net` can only mean that interface by: the kernel's own rule
/// (`dev_valid_name`), narrowed to the letters a network's name has.
pub(crate) fn named(name: &str) -> bool {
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

    use super::{Attachment, Error, Mode, Protection, read, socket_named};

    /// The subnet the tests' DHCP is served on.
    const SERVED: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 168, 10, 0);

    fn attached(number: u32, interface: &str, protections: &[Protection]) -> Attachment {
        Attachment {
            number,
            interface: interface.to_owned(),
            vlan: None,
            sockets: Vec::new(),
            protections: protections.iter().copied().collect(),
            subnet: protections.contains(&Protection::Dhcp).then_some(SERVED),
        }
    }

    #[test]
    fn an_attachment_is_read_with_each_protection() {
        assert_eq!(
            read("1:lan=early,dhcp,storm@192.168.10.0"),
            Ok(attached(
                1,
                "lan",
                &[Protection::Early, Protection::Dhcp, Protection::Storm]
            ))
        );
        assert_eq!(
            read("2:wan=early"),
            Ok(attached(2, "wan", &[Protection::Early]))
        );
        // A network arriving tagged names its VLAN.
        assert_eq!(
            read("3:voice/30=early,storm"),
            Ok(Attachment {
                vlan: Some(30),
                ..attached(3, "voice", &[Protection::Early, Protection::Storm])
            })
        );
        // One on a bond names the bond's cards, by hardware address or slot.
        assert_eq!(
            read("5:guests/20+52:54:00:12:34:56+pci-0000:00:1f.7=early"),
            Ok(Attachment {
                vlan: Some(20),
                sockets: vec![
                    "52:54:00:12:34:56".to_owned(),
                    "pci-0000:00:1f.7".to_owned()
                ],
                ..attached(5, "guests", &[Protection::Early])
            })
        );
        assert_eq!(
            read("4294967295:guest.20=storm,early"),
            Ok(attached(
                u32::MAX,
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
            7,
            "lan",
            &[Protection::Storm, Protection::Early, Protection::Dhcp],
        );
        assert_eq!(all.bits(), 7);
        assert_eq!(all.to_string(), "7:lan=early,dhcp,storm@192.168.10.0");
        let tagged = Attachment {
            vlan: Some(4094),
            sockets: vec!["a4:bb:6d:00:1f:01".to_owned()],
            ..all
        };
        assert_eq!(
            tagged.to_string(),
            "7:lan/4094+a4:bb:6d:00:1f:01=early,dhcp,storm@192.168.10.0"
        );
        assert_eq!(attached(1, "wan", &[Protection::Dhcp]).bits(), 2);
        assert_eq!(Protection::Storm.to_string(), "storm");
    }

    #[test]
    fn what_is_no_attachment_is_refused_by_what_it_lacks() {
        assert_eq!(read("1:lan"), Err(Error::Unseparated("1:lan".to_owned())));
        assert_eq!(
            read("lan=early"),
            Err(Error::Unseparated("lan=early".to_owned()))
        );
        for number in ["0", "", "01", "+1", "x", "4294967296", "-1"] {
            assert_eq!(
                read(&format!("{number}:lan=early")),
                Err(Error::Number(number.to_owned())),
                "{number}"
            );
        }
        assert_eq!(read("1:=early"), Err(Error::Interface(String::new())));
        assert_eq!(read("1:..=early"), Err(Error::Interface("..".to_owned())));
        assert_eq!(read("1:.=early"), Err(Error::Interface(".".to_owned())));
        assert_eq!(read("1:a b=early"), Err(Error::Interface("a b".to_owned())));
        assert_eq!(read("1:a/b=early"), Err(Error::Vlan("b".to_owned())));
        assert_eq!(
            read("1:sixteen-letters1=early"),
            Err(Error::Interface("sixteen-letters1".to_owned()))
        );
        assert_eq!(read("1:lan="), Err(Error::Unprotected("lan".to_owned())));
        for vlan in ["0", "4095", "thirty", "", "-1"] {
            assert_eq!(
                read(&format!("1:lan/{vlan}=early")),
                Err(Error::Vlan(vlan.to_owned())),
                "{vlan}"
            );
        }
        assert_eq!(read("1:/30=early"), Err(Error::Interface(String::new())));
        for socket in [
            "",
            "52:54:00:12:34",
            "52:54:00:12:34:5G",
            "52:54:00:12:34:5",
            "52:54:00:12:34:56:78",
            "pci-0000:00:20.0",
            "pci-0000:00:1f.8",
            "pci-000:00:1f.0",
            "pci-0000:00:1f",
            "pci-0000:00.1",
            "PCI-0000:00:1f.0",
        ] {
            assert_eq!(
                read(&format!("1:lan+{socket}=early")),
                Err(Error::Socket(socket.to_owned())),
                "{socket:?}"
            );
        }
        assert_eq!(
            read("1:lan+52:54:00:12:34:56+52:54:00:12:34:56=early"),
            Err(Error::Socket("52:54:00:12:34:56".to_owned()))
        );
        assert_eq!(read("1:lan=early,"), Err(Error::Protection(String::new())));
        assert_eq!(
            read("1:lan=flood"),
            Err(Error::Protection("flood".to_owned()))
        );
        assert_eq!(
            read("1:lan=dhcp,dhcp"),
            Err(Error::Repeated("dhcp".to_owned()))
        );
        assert_eq!(read("1:lan=dhcp"), Err(Error::Unserved("lan".to_owned())));
        assert_eq!(
            read("1:lan=early@192.168.10.0"),
            Err(Error::Unasked("lan".to_owned()))
        );
        assert_eq!(
            read("1:lan=dhcp@192.168.10"),
            Err(Error::Subnet("192.168.10".to_owned()))
        );
    }

    #[test]
    fn each_refusal_says_what_an_attachment_is() {
        assert_eq!(
            Error::Unseparated("lan".to_owned()).to_string(),
            "`lan` is no attachment: it is written <number>:<interface>=<protection>,..."
        );
        assert_eq!(
            Error::Number("0".to_owned()).to_string(),
            "`0` is no network's number: one from 1 to 4294967295"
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
            Error::Socket("x".to_owned()).to_string(),
            "`x` is no socket: a hardware address as six lowercase hex pairs, a4:bb:6d:00:1f:01, \
             or a PCI slot as udev writes it, pci-0000:03:00.0 -- each once"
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

    #[test]
    fn a_socket_is_a_hardware_address_or_a_slot_as_udev_writes_them() {
        for socket in ["a4:bb:6d:00:1f:01", "pci-0000:03:00.0", "pci-ffff:ff:1f.7"] {
            assert!(socket_named(socket), "{socket}");
        }
        for socket in [
            "A4:BB:6D:00:1F:01",
            "pci-0000:03:00",
            "pci-0000:03:00.x",
            "lan",
        ] {
            assert!(!socket_named(socket), "{socket}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_reader_takes_any_input_without_a_panic(written in "\\PC{0,40}") {
            let _ = read(&written);
        }

        #[test]
        fn an_attachment_written_is_read_back_as_itself(
            number in 1..=u32::MAX,
            interface in "[a-z][a-z0-9._-]{0,14}",
            chosen in proptest::collection::btree_set(0..3_usize, 1..=3),
            first in any::<u32>(),
            vlan in proptest::option::of(1..=4094_u16),
            cards in proptest::collection::btree_set(any::<[u8; 6]>(), 0..3),
            slot in proptest::option::of((any::<u16>(), any::<u8>(), 0..32_u8, 0..8_u8)),
        ) {
            prop_assume!(interface != "." && interface != "..");
            let protections: BTreeSet<Protection> =
                chosen.into_iter().map(|index| Protection::ALL[index]).collect();
            let subnet = protections
                .contains(&Protection::Dhcp)
                .then_some(std::net::Ipv4Addr::from(first));
            let mut sockets: Vec<String> = cards
                .iter()
                .map(|card| {
                    card.iter().map(|byte| hex::encode([*byte])).collect::<Vec<_>>().join(":")
                })
                .collect();
            sockets.extend(slot.map(|(domain, bus, device, function)| {
                format!("pci-{domain:04x}:{bus:02x}:{device:02x}.{function}")
            }));
            let attachment = Attachment { number, interface, vlan, sockets, protections, subnet };
            prop_assert_eq!(read(&attachment.to_string()), Ok(attachment));
        }
    }
}
