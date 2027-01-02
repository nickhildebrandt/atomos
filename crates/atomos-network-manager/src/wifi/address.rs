// SPDX-License-Identifier: Apache-2.0

//! The hardware address a card joins a network over the air with
//! (decision 0137, RFC 7844 section 3; research atomos-network-manager,
//! protocols strand section 6.2).
//!
//! No network over the air is the project's own without 802.1X's proof
//! (the owner's rule of 2026-12-18; decision 0137, M21.13), so every
//! network Wi-Fi Personal joins -- a person's, and one the plan declares
//! alike -- is foreign, and never sees the card's permanent address. It
//! sees an address of its own instead, the same on every return -- so its
//! DHCP server knows the machine again and INIT-REBOOT may ask for the
//! address it had, which RFC 7844 section 3.3 allows only where the card's
//! address did not change -- but another on every other network, so that
//! no two networks can link their visitor: HKDF-SHA-256 (RFC 5869, the
//! policy's derivation) of the machine's secret, under a label of the
//! card's permanent address and the SSID, made a locally administered
//! unicast address (IEEE 802-2014, section 8.4). Android's and Apple's
//! private addresses are of the same idea, by network. Two networks of one
//! name -- a chain's hotspots -- see one address: what the name is to them
//! already.
//!
//! **Between networks, a random address.** Whenever the card is joined to
//! no network it holds an address of no network's: drawn at random --
//! locally administered and unicast too -- each time its driver attaches
//! to the card's `wpa_supplicant`, and anew each time a network is
//! left and each time the radio comes on again, before anything else is
//! sent ([`Custody`]). So the permanent address is never
//! sent, not even in a probe for a hidden network before the first join,
//! and no network's address follows the machine to the next place, where a
//! card whose driver cannot randomise its scans would otherwise probe under
//! the address of the network it last joined. Where the driver can, its
//! scans go out from a random address of its own making for each
//! ([`crate::supplicant::Supplicant::configure`]) as well.
//!
//! The card's driver sets each address ([`crate::wifi::card`]): a wireless
//! card's hardware address is its engine's alone, as `wpa_supplicant`
//! would hold it under an address policy of its own; the reconciler
//! writes none. A card that refuses an address twice is left unused
//! ([`crate::wifi::driver::Error::NotPrivate`]): it would otherwise scan or
//! join under its permanent address, or a network's.

use atomos_cryptography::derive::{self, Underived};
use atomos_cryptography::random::{self, Unavailable};

use crate::wifi::station::Command;

/// The label every address is derived under, before the card and the SSID.
pub const LABEL: &[u8] = b"atomos-network-manager wlan address\0";

/// The address the card of permanent address `permanent` joins the
/// network `ssid` with, given the machine's `secret`.
///
/// # Errors
///
/// [`Underived`] where OpenSSL refused the derivation.
pub fn of(secret: &[u8], permanent: [u8; 6], ssid: &[u8]) -> Result<[u8; 6], Underived> {
    let mut label = LABEL.to_vec();
    label.extend(permanent);
    label.extend(ssid);
    let mut address = [0_u8; 6];
    derive::subkey(secret, &label, &mut address)?;
    Ok(local(address))
}

/// An address of no network's, drawn at random: the card's between
/// networks.
///
/// # Errors
///
/// [`Unavailable`] where the machine produced no randomness.
pub fn random() -> Result<[u8; 6], Unavailable> {
    Ok(local(random::public_array()?))
}

/// `address` made locally administered (the second bit of the first
/// octet) and unicast (its first bit clear).
const fn local(mut address: [u8; 6]) -> [u8; 6] {
    address[0] = (address[0] | 0b10) & !0b01;
    address
}

/// The address a card is to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// One drawn at random ([`fn@random`]), anew each time it is asked.
    Random,
    /// The address of the network of this SSID ([`of`]).
    Network(Vec<u8>),
}

/// Which address a card holds, as its driver set it, and the address it
/// is to be given before what the station asks is made: a network's before
/// its join, a random one before a scan and once a network is left. A pure
/// record: the driver draws, derives and sets, and records an address held
/// only once the card took it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Custody {
    /// The address set, or none set here since the interface was attached,
    /// the network left or the radio switched off: the card's own, or the
    /// network's still.
    held: Option<Address>,
}

impl Custody {
    /// A card whose address was set by nobody here.
    #[must_use]
    pub const fn new() -> Self {
        Self { held: None }
    }

    /// The address the card is to be given before `command` is made, where
    /// it holds another: the network's before its join, a random one
    /// before a scan.
    #[must_use]
    pub fn before(&self, command: &Command) -> Option<Address> {
        let wanted = match command {
            Command::Scan(_) => Address::Random,
            Command::Join(block) => Address::Network(block.ssid().to_vec()),
            Command::Leave => return None,
        };
        (self.held.as_ref() != Some(&wanted)).then_some(wanted)
    }

    /// `command` made: a leave lets the network's address go, so that a
    /// random one is due.
    pub fn made(&mut self, command: &Command) {
        if *command == Command::Leave && matches!(self.held, Some(Address::Network(_))) {
            self.held = None;
        }
    }

    /// The address the card is to be given once what the station asked is
    /// made: a random one where it holds none set here.
    #[must_use]
    pub const fn settled(&self) -> Option<Address> {
        match self.held {
            Some(_) => None,
            None => Some(Address::Random),
        }
    }

    /// `address` taken by the card.
    pub fn held(&mut self, address: Address) {
        self.held = Some(address);
    }

    /// A fresh random address due: the interface attached anew, or the
    /// radio switched off -- its link down, nothing sent, and the address
    /// drawn anew once it is on again.
    pub fn renew(&mut self) {
        self.held = None;
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, Custody, of, random};
    use crate::supplicant::network::{Block, KeyManagement, Protection};
    use crate::supplicant::request::Scan;
    use crate::wifi::station::Command;

    const SECRET: [u8; 32] = [7; 32];
    const CARD: [u8; 6] = [0x00, 0x1b, 0x21, 0x0a, 0x0b, 0x0c];

    #[test]
    fn a_network_sees_one_address_of_its_own_every_time() {
        let first = of(&SECRET, CARD, b"cafe").unwrap();
        assert_eq!(of(&SECRET, CARD, b"cafe").unwrap(), first);
        assert_ne!(of(&SECRET, CARD, b"airport").unwrap(), first);
        let mut other_card = CARD;
        other_card[5] ^= 1;
        assert_ne!(of(&SECRET, other_card, b"cafe").unwrap(), first);
        assert_ne!(of(&[8; 32], CARD, b"cafe").unwrap(), first);
        assert_ne!(first, CARD);
    }

    #[test]
    fn every_address_is_a_local_unicast_one() {
        for ssid in 0_u16..512 {
            let [first, ..] = of(&SECRET, CARD, &ssid.to_be_bytes()).unwrap();
            assert_eq!(first & 0b11, 0b10, "{ssid}");
            let drawn = random().unwrap();
            assert_eq!(drawn[0] & 0b11, 0b10, "{drawn:?}");
            assert_ne!(drawn, random().unwrap());
        }
    }

    fn join(ssid: &[u8]) -> Command {
        Command::Join(
            Block::new(
                ssid.to_vec(),
                vec![KeyManagement::None],
                Protection::Disabled,
                None,
                false,
            )
            .unwrap(),
        )
    }

    #[test]
    fn a_card_scans_from_a_random_address_and_joins_from_its_network_s() {
        let scan = Command::Scan(Scan::default());
        let cafe = || Some(Address::Network(b"cafe".to_vec()));
        let mut custody = Custody::new();
        // Nothing set yet: a random address before anything is sent.
        assert_eq!(custody.settled(), Some(Address::Random));
        assert_eq!(custody.before(&scan), Some(Address::Random));
        // Asked, and not taken: still due.
        assert_eq!(custody.settled(), Some(Address::Random));
        custody.held(Address::Random);
        assert_eq!(custody.settled(), None);
        assert_eq!(custody.before(&scan), None);
        assert_eq!(custody.before(&Command::Leave), None);
        custody.made(&Command::Leave);
        assert_eq!(custody.settled(), None);
        // A join: the network's, once taken.
        assert_eq!(custody.before(&join(b"cafe")), cafe());
        custody.held(Address::Network(b"cafe".to_vec()));
        assert_eq!(custody.before(&join(b"cafe")), None);
        // A scan while it is held -- none the station asks -- from a random
        // address all the same.
        assert_eq!(custody.before(&scan), Some(Address::Random));
        custody.made(&scan);
        assert_eq!(custody.settled(), None);
        // Left: a fresh random address due; another network joined at
        // once takes its own.
        custody.made(&Command::Leave);
        assert_eq!(custody.settled(), Some(Address::Random));
        assert_eq!(
            custody.before(&join(b"airport")),
            Some(Address::Network(b"airport".to_vec()))
        );
        // The radio off, or the interface attached anew: a fresh one.
        custody.held(Address::Random);
        custody.renew();
        assert_eq!(custody, Custody::default());
        assert_eq!(custody.settled(), Some(Address::Random));
    }
}
