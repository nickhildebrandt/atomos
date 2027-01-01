// SPDX-License-Identifier: Apache-2.0

//! A wireless card's hardware address, as the kernel holds it, and the
//! address it joins a network with set before it joins (decision 0137;
//! [`crate::wifi::address`]).
//!
//! The address is set over route netlink as NetworkManager sets a cloned
//! address: a link that is up taken down, its address written
//! (`IFLA_ADDRESS`), and the link brought up again -- most drivers refuse a
//! new address on a running card; a link that is down -- its radio
//! switched off, which takes it down (cfg80211), or no `wpa_supplicant`
//! holding it yet -- given its address and left down. `wpa_supplicant` sees
//! the card disabled and enabled, reads its address anew when it is
//! enabled (2.10's `EVENT_INTERFACE_ENABLED`), and keeps it: with no
//! address policy of its own (`mac_addr` 0) and no random address before
//! association it sets none itself, and so puts none back
//! ([`crate::supplicant::Supplicant::configure`]). The station is told, so
//! the card disabled for it is not taken for the radio switched off. A
//! card that refuses the address is brought up again all the same.

use std::fmt;

use atomos_netlink::attributes::{Overlong, Writer};
use atomos_netlink::route::{self, LinkMessage, RouteNetlinkMessage, link_attribute, link_flags};

use crate::netlink::{self, Socket};

atomos_error::error! {
    /// Why a card's address could not be read or set.
    #[derive(Debug)]
    pub enum Error {
        /// The kernel refused, or its socket failed.
        #[error("the card's address could not be read or set")]
        Netlink(#[from] netlink::Error),
        /// The kernel holds no link of the card's name.
        #[error("there is no link named {card}")]
        Absent {
            /// The card's name.
            card: String,
        },
    }
}

/// A card's addresses, as the kernel says them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hardware {
    /// The link's index.
    pub index: u32,
    /// The address it has now (`IFLA_ADDRESS`), where it has one of six
    /// bytes.
    pub address: Option<[u8; 6]>,
    /// The address its maker gave it (`IFLA_PERM_ADDRESS`), where the
    /// kernel says one of six bytes.
    pub permanent: Option<[u8; 6]>,
    /// Whether its link is up (`IFF_UP`).
    pub up: bool,
}

/// The card a driver joins networks with.
pub trait Card: fmt::Debug {
    /// Its addresses now.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel could not be asked, or holds no such card.
    fn hardware(&mut self) -> Result<Hardware, Error>;

    /// Its address set to `address`: the link `hardware` says taken down
    /// for it and brought up again where it is up, and left down where it
    /// is down.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel refused a step.
    fn readdress(&mut self, hardware: &Hardware, address: [u8; 6]) -> Result<(), Error>;
}

/// A card of the kernel's, over route netlink.
#[derive(Debug)]
pub struct Netlink {
    socket: Socket,
    name: String,
}

impl Netlink {
    /// The card named `name`, in the network namespace the process is in.
    ///
    /// # Errors
    ///
    /// [`Error::Netlink`] where the socket could not be opened.
    pub fn new(name: &str) -> Result<Self, Error> {
        Ok(Self {
            socket: Socket::requests()?,
            name: name.to_owned(),
        })
    }
}

impl Card for Netlink {
    fn hardware(&mut self) -> Result<Hardware, Error> {
        let links = self
            .socket
            .dump(&RouteNetlinkMessage::GetLink(LinkMessage::default()))?;
        found(&links, &self.name).ok_or_else(|| Error::Absent {
            card: self.name.clone(),
        })
    }

    fn readdress(&mut self, hardware: &Hardware, address: [u8; 6]) -> Result<(), Error> {
        let index = hardware.index;
        let readdressed = addressed(index, address).map_err(netlink::Error::from)?;
        let mut request = |message| {
            self.socket.request(
                &RouteNetlinkMessage::SetLink(message),
                0,
                "the card's address",
            )
        };
        if !hardware.up {
            return Ok(request(readdressed)?);
        }
        request(up(index, false))?;
        // Brought up again whether the address was taken or not: a card
        // left down would read as its radio switched off, for good. The
        // error is the driver's, which then leaves the card unused.
        let set = request(readdressed);
        let raised = request(up(index, true));
        set?;
        Ok(raised.or_else(switched_off)?)
    }
}

/// The number of `ERFKILL`: an operation the radio's switch forbids.
const ERFKILL: i32 = 132;

/// A link the kernel would not bring up because its radio was switched off
/// meanwhile (`ERFKILL`) is no failure: its address is set, and it stays
/// down until the radio is on, when `wpa_supplicant` brings it up. Any
/// other error is passed on.
fn switched_off(error: netlink::Error) -> Result<(), netlink::Error> {
    match &error {
        netlink::Error::Refused { source, .. } if source.raw_os_error() == Some(ERFKILL) => Ok(()),
        _ => Err(error),
    }
}

/// The addresses of the link named `name`, among what a dump of links
/// answered.
#[must_use]
pub fn found(links: &[RouteNetlinkMessage], name: &str) -> Option<Hardware> {
    links.iter().find_map(|message| match message {
        RouteNetlinkMessage::NewLink(link) => read(link, name),
        _ => None,
    })
}

/// The addresses `link` says, where it is the link named `name`, as the
/// one reader of a link every program asks reads them (`route::link`): an
/// address of another length than Ethernet's six is none; none for a link
/// whose attributes cannot be read, which a link the kernel answered with
/// never is (its reading refused it).
#[must_use]
pub fn read(link: &LinkMessage, name: &str) -> Option<Hardware> {
    let said = route::link(link).filter(|said| said.name == name)?;
    let ethernet = |address: Option<Vec<u8>>| address.and_then(|address| address.try_into().ok());
    Some(Hardware {
        index: said.index,
        address: ethernet(said.address),
        permanent: ethernet(said.permanent_address),
        up: said.up,
    })
}

/// The message that sets the link of index `index` up or down.
fn up(index: u32, up: bool) -> LinkMessage {
    LinkMessage {
        index,
        flags: if up { link_flags::UP } else { 0 },
        change: link_flags::UP,
        ..LinkMessage::default()
    }
}

/// The message that sets the address of the link of index `index`.
///
/// # Errors
///
/// None in practice: [`Overlong`] where the attribute could not be framed,
/// which six bytes never are.
fn addressed(index: u32, address: [u8; 6]) -> Result<LinkMessage, Overlong> {
    let mut writer = Writer::new();
    writer.put(link_attribute::ADDRESS, &address);
    Ok(LinkMessage {
        index,
        attributes: writer.bytes()?.into_vec(),
        ..LinkMessage::default()
    })
}

#[cfg(test)]
mod tests {
    use std::io;

    use atomos_netlink::attributes::Writer;
    use atomos_netlink::route::{
        AddressMessage, LinkMessage, RouteNetlinkMessage, link_attribute, link_flags,
    };

    use super::{Hardware, addressed, found, read, switched_off, up};
    use crate::netlink;

    fn link(index: u32, attributes: &Writer) -> LinkMessage {
        LinkMessage {
            index,
            flags: link_flags::UP | link_flags::MULTICAST,
            attributes: attributes.clone().bytes().expect("written").into_vec(),
            ..LinkMessage::default()
        }
    }

    #[test]
    fn a_card_s_addresses_are_read_by_its_name() {
        let card = link(
            3,
            Writer::new()
                .string(link_attribute::NAME, "wlan0")
                .put(link_attribute::ADDRESS, &[2, 0, 0, 0, 0, 1])
                .put(link_attribute::PERMANENT_ADDRESS, &[0, 0x1b, 0x21, 1, 2, 3]),
        );
        assert_eq!(
            read(&card, "wlan0"),
            Some(Hardware {
                index: 3,
                address: Some([2, 0, 0, 0, 0, 1]),
                permanent: Some([0, 0x1b, 0x21, 1, 2, 3]),
                up: true,
            })
        );
        assert_eq!(read(&card, "wlan1"), None);
        // Found among a dump's links, whatever else it answered.
        let dump = [
            RouteNetlinkMessage::NewAddress(AddressMessage::default()),
            RouteNetlinkMessage::NewLink(card.clone()),
        ];
        assert_eq!(
            found(&dump, "wlan0").map(|hardware| hardware.index),
            Some(3)
        );
        assert_eq!(found(&dump, "wlan1"), None);
        // An address of another length -- an InfiniBand card's -- is none;
        // a link that is down says so.
        let mut odd = link(
            4,
            Writer::new()
                .put(link_attribute::ADDRESS, &[1; 20])
                .string(link_attribute::NAME, "ib0")
                .u32(link_attribute::MTU, 2044),
        );
        odd.flags = link_flags::MULTICAST;
        assert_eq!(
            read(&odd, "ib0"),
            Some(Hardware {
                index: 4,
                address: None,
                permanent: None,
                up: false,
            })
        );
    }

    #[test]
    fn a_link_the_radio_switch_keeps_down_is_no_failure() {
        let refused = |errno| netlink::Error::Refused {
            what: "the card's address".to_owned(),
            source: io::Error::from_raw_os_error(errno),
            explanation: atomos_netlink::Explanation::default(),
        };
        assert!(switched_off(refused(132)).is_ok());
        assert!(matches!(
            switched_off(refused(16)),
            Err(netlink::Error::Refused { source, .. }) if source.raw_os_error() == Some(16)
        ));
        assert!(matches!(
            switched_off(netlink::Error::Interrupted(atomos_netlink::Interrupted)),
            Err(netlink::Error::Interrupted(atomos_netlink::Interrupted))
        ));
    }

    #[test]
    fn readdressing_is_the_link_down_its_address_and_the_link_up() {
        let down = up(5, false);
        assert_eq!(
            (down.index, down.change, down.flags),
            (5, link_flags::UP, 0)
        );
        let raised = up(5, true);
        assert_eq!(raised.flags, link_flags::UP);
        let set = addressed(5, [2, 1, 2, 3, 4, 5]).expect("written");
        assert_eq!(set.index, 5);
        let mut expected = Writer::new();
        expected.put(link_attribute::ADDRESS, &[2, 1, 2, 3, 4, 5]);
        assert_eq!(
            set.attributes,
            expected.bytes().expect("written").into_vec()
        );
    }
}
