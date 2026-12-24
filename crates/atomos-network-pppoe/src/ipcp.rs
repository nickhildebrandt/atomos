// SPDX-License-Identifier: Apache-2.0

//! IPCP's options, as a client negotiates them (RFC 1332, RFC 1877): the
//! address the concentrator hands us, asked for as 0.0.0.0, and its name
//! servers, asked for the same way -- dropped where it rejects them, or
//! Naks them to nothing (quirk Q-8). Van Jacobson compression is never
//! asked for, and Rejected where it is; so is every other option.
//!
//! An address a concentrator suggests that no host can have -- nought, a
//! broadcast, a group's, the loopback's -- is not taken: the request asks
//! for one again, and a concentrator that never suggests another runs the
//! negotiation into its bound. The IP-Address Configure-Rejected is IPv4
//! refused, which the link ends on.

use std::net::Ipv4Addr;

use atomos_pppoe::negotiation::{Options, Verdict};
use atomos_pppoe::ppp::options::{self, ConfigurationOption};

/// The options' types (RFC 1332 section 3, RFC 1877 section 1).
mod kind {
    /// IP-Address.
    pub(super) const ADDRESS: u8 = 3;
    /// Primary-DNS-Server-Address.
    pub(super) const PRIMARY_DNS: u8 = 129;
    /// Secondary-DNS-Server-Address.
    pub(super) const SECONDARY_DNS: u8 = 131;
}

/// What IPCP agreed, once it is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4 {
    /// Our address.
    pub local: Ipv4Addr,
    /// The concentrator's, where it said one.
    pub peer: Option<Ipv4Addr>,
    /// The name servers it handed out, in its order: what the resolver's
    /// policy decides about, never used unasked.
    pub name_servers: Vec<Ipv4Addr>,
}

/// IPCP's options of one session.
#[derive(Debug, Default)]
pub(crate) struct AddressOptions {
    /// Our address: unspecified until the concentrator suggests one.
    local: Option<Ipv4Addr>,
    /// The name servers, primary and secondary: `None` once rejected.
    primary: Option<Ipv4Addr>,
    secondary: Option<Ipv4Addr>,
    /// Whether each name server is still asked for.
    asking_primary: bool,
    asking_secondary: bool,
    /// The concentrator's address, as agreed.
    peer: Option<Ipv4Addr>,
    /// Whether the concentrator Configure-Rejected the IP-Address: IPv4
    /// refused.
    address_refused: bool,
}

impl AddressOptions {
    /// The options before any negotiation: everything asked for.
    pub(crate) fn new() -> Self {
        Self {
            asking_primary: true,
            asking_secondary: true,
            ..Self::default()
        }
    }

    /// Whether the concentrator Configure-Rejected the IP-Address, which
    /// IPCP cannot do without: IPv4 refused (RFC 1332 section 3.3).
    pub(crate) fn address_refused(&self) -> bool {
        self.address_refused
    }

    /// What was agreed, once our request is acknowledged with an address a
    /// host can have.
    pub(crate) fn agreed(&self) -> Option<Ipv4> {
        let local = self.local.filter(|address| usable(*address))?;
        let name_servers = [self.primary, self.secondary]
            .into_iter()
            .flatten()
            .collect();
        Some(Ipv4 {
            local,
            peer: self.peer,
            name_servers,
        })
    }
}

/// Whether `address` can be one host's: not nought, the broadcast, a
/// group's or the loopback's.
fn usable(address: Ipv4Addr) -> bool {
    !(address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_loopback())
}

/// The option of `kind` that carries `address`.
fn written(kind: u8, address: Option<Ipv4Addr>) -> Vec<u8> {
    options::write(
        kind,
        options::Value::fixed(&address.unwrap_or(Ipv4Addr::UNSPECIFIED).octets()),
    )
}

impl Options for AddressOptions {
    fn request(&mut self) -> Vec<u8> {
        let mut data = written(kind::ADDRESS, self.local);
        if self.asking_primary {
            data.extend(written(kind::PRIMARY_DNS, self.primary));
        }
        if self.asking_secondary {
            data.extend(written(kind::SECONDARY_DNS, self.secondary));
        }
        data
    }

    fn judge(&mut self, requested: &[ConfigurationOption<'_>], _refusing: bool) -> Verdict {
        let mut rejected = Vec::new();
        let mut peer = None;
        for option in requested {
            match (option.kind, option.value.slice()) {
                (kind::ADDRESS, &[a, b, c, d]) if usable(Ipv4Addr::new(a, b, c, d)) => {
                    peer = Some(Ipv4Addr::new(a, b, c, d));
                }
                // Nought asks us for an address to give it, which a client
                // has none of; everything else is not spoken.
                _ => rejected.extend(options::write(option.kind, option.value)),
            }
        }
        if !rejected.is_empty() {
            return Verdict::Reject(rejected);
        }
        self.peer = peer;
        Verdict::Ack
    }

    fn naked(&mut self, suggested: &[ConfigurationOption<'_>]) {
        for option in suggested {
            let &[a, b, c, d] = option.value.slice() else {
                continue;
            };
            let address = Ipv4Addr::new(a, b, c, d);
            match option.kind {
                kind::ADDRESS if usable(address) => self.local = Some(address),
                kind::PRIMARY_DNS if usable(address) => self.primary = Some(address),
                kind::SECONDARY_DNS if usable(address) => self.secondary = Some(address),
                // A name server Naked to one no host has: the concentrator
                // has none to give (quirk Q-8), is not asked again, and one
                // it suggested before is not agreed.
                kind::PRIMARY_DNS => {
                    self.asking_primary = false;
                    self.primary = None;
                }
                kind::SECONDARY_DNS => {
                    self.asking_secondary = false;
                    self.secondary = None;
                }
                _ => {}
            }
        }
    }

    fn rejected(&mut self, refused: &[ConfigurationOption<'_>]) {
        for option in refused {
            match option.kind {
                kind::PRIMARY_DNS => {
                    self.asking_primary = false;
                    self.primary = None;
                }
                kind::SECONDARY_DNS => {
                    self.asking_secondary = false;
                    self.secondary = None;
                }
                // The address itself refused: nothing to ask for instead.
                // The link ends on it -- IPv4 refused, as a DS-Lite line's
                // concentrator refuses it.
                kind::ADDRESS => self.address_refused = true,
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_pppoe::negotiation::Options;
    use atomos_pppoe::ppp::options::ConfigurationOption;

    use super::AddressOptions;

    #[test]
    fn a_reject_of_an_option_never_asked_for_changes_no_request() {
        // The negotiator passes on only Rejects of what was asked; an
        // option of another kind, handed here all the same, is ignored.
        let mut options = AddressOptions::new();
        let asked = options.request();
        options.rejected(&[ConfigurationOption {
            kind: 2,
            value: atomos_pppoe::ppp::options::Value::fixed(&[0x00, 0x2d, 0x0f, 0x01]),
        }]);
        assert_eq!(options.request(), asked);
        assert!(!options.address_refused());
    }
}
