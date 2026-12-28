// SPDX-License-Identifier: Apache-2.0

//! What a machine tells a network about itself, by whose network it is
//! (the owner, 2026-12-18: no firewall profiles; the same strict firewall
//! everywhere, only privacy differs by network, and the project's own network
//! is recognised cryptographically alone).
//!
//! A network is the project's own only where a proof says so: the server
//! certificate an 802.1X authentication of the link verified against the
//! project's authority (roadmap M21.13), on any link; or, on a wired link,
//! the plan, where it declares the network the project's own and places
//! this machine on it -- the machine's address there is the plan's (the
//! coordinator's answer to Q-539, 2026-12-20, as amended 2026-12-23) -- on
//! every machine alike. Never the network's SSID, its gateway or its
//! addresses, which anyone may copy: a declared network the plan does not
//! place this machine on, and any network over the air without 802.1X, is
//! not proven, as a stranger's cable or access point may look the same.
//! Every other network is foreign, and there the machine follows
//! the anonymity profile of RFC 7844: a randomised card address (section
//! 3.4, set by the Network Manager, which owns the card), the client's
//! identifier made of that address alone (section 3.5), no host name or
//! FQDN (sections 3.7 and 3.8), the fewest options asked for, in an order
//! shuffled for every transaction (sections 3.1 and 3.6), no vendor class
//! (section 3.10) -- and no Rapid Commit, which few clients send and so
//! tells one apart (as systemd-networkd's `Anonymize=` drops it).
//!
//! On its own network the machine is who it is: a client identifier of its
//! DUID (RFC 4361, section 6.1), its host name, which the project's DHCP
//! server names its lease by (decision 0076), and Rapid Commit.
//!
//! The plan's word on a wired link is no cryptographic proof: plugged into
//! a stranger's cable, a machine the plan places on the declared network
//! tells that network its host name and its DUID. That is what the plan's
//! own lease names cost until 802.1X proves the network.

use atomos_hardware_address::HardwareAddress;

use crate::option;

/// What proves a network is the project's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// The server certificate an 802.1X authentication of the link verified
    /// against the project's authority (roadmap M21.13): the certificate's
    /// SHA-256, as the authentication saw it.
    ServerCertificate([u8; 32]),
    /// The plan declares the network of a wired link the project's own and
    /// places this machine on it, its address there the plan's (Q-539).
    Declared,
}

/// What a link is joined through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Medium {
    /// A cable.
    Wired,
    /// The air, which anyone in reach shares.
    Wireless,
}

/// What a machine knows of a network as it joins it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grounds {
    /// What the link is joined through.
    pub medium: Medium,
    /// Whether the plan declares the network the link is on the project's
    /// own and places this machine on it, the machine's address there the
    /// plan's. A network the plan declares without this machine, and one it
    /// declares not at all, are alike: neither is the plan's word for this
    /// machine.
    pub places_this_machine: bool,
    /// The server certificate an 802.1X authentication of the link verified
    /// against the project's authority, its SHA-256; none without one.
    pub certificate: Option<[u8; 32]>,
}

impl Proof {
    /// What proves the network of `grounds` the project's own: an 802.1X
    /// server certificate wherever one was verified; on a wired link, the
    /// plan's declaration that places this machine on it; nothing else --
    /// not a declaration without this machine, nor any over the air, which
    /// a stranger's cable or access point may copy.
    #[must_use]
    pub fn of(grounds: &Grounds) -> Option<Self> {
        match grounds {
            Grounds {
                certificate: Some(certificate),
                ..
            } => Some(Self::ServerCertificate(*certificate)),
            Grounds {
                medium: Medium::Wired,
                places_this_machine: true,
                certificate: None,
            } => Some(Self::Declared),
            Grounds { .. } => None,
        }
    }
}

/// Who the machine is on its own network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The identity association's number (RFC 4361, section 6.1): stable
    /// for the interface.
    pub association: u32,
    /// The machine's DUID (RFC 8415, section 11): its DUID-UUID (RFC 6355),
    /// two bytes of type 4 and the machine's UUID.
    pub duid: Vec<u8>,
    /// Its host name, one label; empty where the machine has none, which
    /// then says none (option 12 holds one byte at least, RFC 2132, section
    /// 3.14).
    pub host_name: String,
}

/// Whose network a link is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// The project's own, as `proof` shows, where the machine is `identity`.
    Own {
        /// What shows it.
        proof: Proof,
        /// Who the machine is there.
        identity: Identity,
    },
    /// Anybody's: the anonymity profile.
    Foreign,
}

/// The options a client asks for on its own network: the address's mask,
/// the routers, the name servers and the domain, the link's MTU, NTP's
/// servers (shown, never handed to the clock: atomos keeps time by NTS alone,
/// Q-243), the search domains and classless routes.
const ASKED_OF_OWN: [u8; 8] = [
    option::SUBNET_MASK,
    option::ROUTER,
    option::DOMAIN_NAME_SERVER,
    option::DOMAIN_NAME,
    option::INTERFACE_MTU,
    option::NTP_SERVERS,
    option::DOMAIN_SEARCH,
    option::CLASSLESS_STATIC_ROUTE,
];

/// The options a client asks for on a foreign network (RFC 7844, section
/// 3.6: as few as it needs): those of its own but NTP's servers, and the
/// captive portal's API (RFC 8910, section 2), which only a foreign network
/// has.
const ASKED_OF_FOREIGN: [u8; 8] = [
    option::SUBNET_MASK,
    option::ROUTER,
    option::DOMAIN_NAME_SERVER,
    option::DOMAIN_NAME,
    option::INTERFACE_MTU,
    option::DOMAIN_SEARCH,
    option::CLASSLESS_STATIC_ROUTE,
    option::CAPTIVE_PORTAL,
];

impl Standing {
    /// Whether the network is the project's own.
    #[must_use]
    pub fn is_own(&self) -> bool {
        matches!(self, Self::Own { .. })
    }

    /// The options asked for (option 55), in the order of their codes; a
    /// client on a foreign network shuffles the order.
    #[must_use]
    pub fn asked(&self) -> &'static [u8] {
        match self {
            Self::Own { .. } => &ASKED_OF_OWN,
            Self::Foreign => &ASKED_OF_FOREIGN,
        }
    }

    /// The client's identifier (option 61) through the card `hardware`: on
    /// its own network type 255, the association and the DUID (RFC 4361,
    /// section 6.1); on a foreign one type 1 and the card's address, which is
    /// randomised there (RFC 7844, section 3.5).
    #[must_use]
    pub fn client_identifier(&self, hardware: HardwareAddress) -> Vec<u8> {
        match self {
            Self::Own { identity, .. } => {
                let mut identifier = vec![255];
                identifier.extend_from_slice(&identity.association.to_be_bytes());
                identifier.extend_from_slice(&identity.duid);
                identifier
            }
            Self::Foreign => {
                let mut identifier = vec![1];
                identifier.extend_from_slice(&hardware.0);
                identifier
            }
        }
    }

    /// The host name the client says (option 12): on its own network alone,
    /// where the machine has one.
    #[must_use]
    pub fn host_name(&self) -> Option<&str> {
        match self {
            Self::Own { identity, .. } if !identity.host_name.is_empty() => {
                Some(&identity.host_name)
            }
            Self::Own { .. } | Self::Foreign => None,
        }
    }

    /// Whether the client offers Rapid Commit (RFC 4039): on its own network
    /// alone.
    #[must_use]
    pub fn rapid_commit(&self) -> bool {
        self.is_own()
    }
}
