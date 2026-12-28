// SPDX-License-Identifier: Apache-2.0

//! The printers the service serves, as they stand now: each printer of the
//! device directory ([`crate::directory`]) found by its UUID in a DNS-SD
//! browse, at an address of the local network ([`Discovery::admits`]), and
//! asked over IPPS by the key confirmed for it what it is and what it
//! takes.
//!
//! Its [`Standing`] says whether a job can go to it now, and if not, why --
//! in words a person reads, as the service answers them to its callers.
//! One of those is a state the service names until it rasterises
//! ([`Standing::RasterOnly`]): a printer that takes no PDF -- IPP
//! Everywhere 1.0 asks only JPEG and PWG Raster of a printer -- is refused
//! its jobs, saying why, until roadmap M12.74 renders pages for it.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use atomos_cryptography::tls;
use atomos_ipp::client::{self, Printer};
use atomos_ipp::dnssd::{self, Advertised};
use atomos_ipp::printer::Description;
use atomos_mdns::browse::{Instance, Unasked};

use crate::directory::Entry;

/// The document format the service takes and sends on.
pub const PDF: &str = "application/pdf";

/// How the service finds the printers of the local network.
pub trait Discovery: Send + Sync {
    /// The instances of `_ipps._tcp` and `_ipp._tcp` that answer now.
    ///
    /// # Errors
    ///
    /// Why nothing could be asked.
    fn found(&self) -> Result<Vec<Instance>, Unasked>;

    /// Whether a printer at `address` is one to speak to: one of the local
    /// network's, never this machine's own (roadmap M12.75).
    fn admits(&self, address: IpAddr) -> bool {
        atomos_mdns::admission::admits(address)
    }
}

/// The local network, asked by DNS-SD over multicast DNS: one browse of
/// a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    destination: SocketAddr,
    window: Duration,
}

impl Default for Network {
    /// mDNS's group, for [`atomos_mdns::browse::WINDOW`].
    fn default() -> Self {
        Self {
            destination: atomos_mdns::browse::MULTICAST,
            window: atomos_mdns::browse::WINDOW,
        }
    }
}

impl Network {
    /// The network asked at `destination` instead, for `window` -- a
    /// responder of a test.
    #[must_use]
    pub const fn at(destination: SocketAddr, window: Duration) -> Self {
        Self {
            destination,
            window,
        }
    }
}

impl Discovery for Network {
    fn found(&self) -> Result<Vec<Instance>, Unasked> {
        let services = [dnssd::SECURE, dnssd::PLAIN]
            .into_iter()
            .filter_map(|service| service.parse::<atomos_dns::name::Name>().ok())
            .collect();
        atomos_mdns::browse::Browse::new(services, self.window)
            .to(self.destination)
            .run()
            .map(|found| found.instances)
    }
}

/// Whether a job can go to a printer now, and if not, why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// It answered, and takes PDF.
    Ready(Box<Described>),
    /// It answered, and takes no PDF: only the formats it names, which the
    /// service does not render yet (roadmap M12.74).
    RasterOnly(Box<Described>),
    /// No instance of its UUID answered the browse at an address the
    /// service speaks to.
    Absent,
    /// It answered the browse under `_ipp` alone: it speaks no TLS, and
    /// printing is over IPPS alone.
    Unencrypted,
    /// It showed another key than the one confirmed for it.
    KeyChanged {
        /// The key it showed, as a person compares it.
        presented: String,
    },
    /// It could not be reached, or did not answer as a printer does.
    Unreachable(String),
}

/// A printer that answered: where, and what it said of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    /// Its address, the `ipps` URI it was asked at.
    pub uri: String,
    /// What it says of itself.
    pub description: Description,
}

impl Standing {
    /// What a person is told of a printer that cannot take a job now;
    /// none for one that can.
    #[must_use]
    pub fn hindrance(&self) -> Option<String> {
        match self {
            Self::Ready(_) => None,
            Self::RasterOnly(described) => Some(format!(
                "the printer takes no PDF, only {}, and the print service does not render pages \
                 for it yet",
                described.description.formats.join(", ")
            )),
            Self::Absent => Some(
                "the printer does not answer on the local network: it may be off, or elsewhere"
                    .to_owned(),
            ),
            Self::Unencrypted => Some(
                "the printer speaks no TLS, and the print service prints over IPPS alone"
                    .to_owned(),
            ),
            Self::KeyChanged { presented } => Some(format!(
                "the printer shows the key {presented}, not the one confirmed for it: it is not \
                 printed to until its key is confirmed again"
            )),
            Self::Unreachable(why) => Some(format!("the printer could not be asked: {why}")),
        }
    }

    /// What it said of itself, where it answered.
    #[must_use]
    pub fn described(&self) -> Option<&Described> {
        match self {
            Self::Ready(described) | Self::RasterOnly(described) => Some(described),
            _ => None,
        }
    }
}

/// The printer `entry` names among `advertised` -- the printers a browse
/// found, at the addresses admitted -- by its UUID.
#[must_use]
pub fn advertised_as<'a>(entry: &Entry, advertised: &'a [Advertised]) -> Option<&'a Advertised> {
    // As the browse writes an advertised UUID: in lower case.
    let uuid = entry.uuid.to_string();
    advertised
        .iter()
        .find(|printer| printer.uuid.as_deref() == Some(uuid.as_str()))
}

/// The client of the printer `advertised`, taking it by the key `entry`
/// confirms for it and by nothing else.
///
/// # Errors
///
/// [`client::Error`] where its address is none the client takes: it speaks
/// no TLS.
pub fn client(entry: &Entry, advertised: &Advertised) -> Result<Printer, client::Error> {
    let client =
        atomos_https::Client::for_device(atomos_http_agent::policy::PRINTER, Some(entry.key));
    Printer::new(client, &advertised.uri())
}

/// How `entry` stands, as `advertised` finds it: asked over IPPS what it
/// is, for `account`.
#[must_use]
pub fn standing(entry: &Entry, advertised: Option<&Advertised>, account: &str) -> Standing {
    let Some(advertised) = advertised else {
        return Standing::Absent;
    };
    if !advertised.secure {
        return Standing::Unencrypted;
    }
    let described = client(entry, advertised).and_then(|printer| {
        printer.describe(account).map(|description| Described {
            uri: printer.uri().to_owned(),
            description,
        })
    });
    match described {
        Ok(described) if described.description.takes(PDF) => Standing::Ready(Box::new(described)),
        Ok(described) => Standing::RasterOnly(Box::new(described)),
        Err(error) => refused(&error),
    }
}

/// The standing an error of the client of a printer says.
#[must_use]
pub fn refused(error: &client::Error) -> Standing {
    // The client is made with a key confirmed, so the device refuses only
    // as changed.
    if let client::Error::Unsent(source) | client::Error::Unreachable(source) = error
        && let Some(tls::Error::Changed { presented, .. }) = atomos_https::device_refusal(source)
    {
        return Standing::KeyChanged {
            presented: presented.key.to_string(),
        };
    }
    Standing::Unreachable(atomos_error::said(error))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::str::FromStr as _;

    use atomos_cryptography::tls::Fingerprint;
    use atomos_http_agent::Unread;
    use atomos_ipp::client::Error;
    use atomos_ipp::dnssd::Advertised;
    use atomos_uuid::Uuid;

    use super::{Discovery, Network, Standing, advertised_as, client, refused, standing};
    use crate::directory::Entry;

    /// The office printer of the directory.
    fn entry() -> Entry {
        Entry {
            name: "office".to_owned(),
            uuid: Uuid::read("4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81").expect("a UUID"),
            key: Fingerprint::from_str("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
                .expect("a key"),
            default: false,
        }
    }

    /// A printer advertised with `uuid`, over TLS where `secure`.
    fn advertised(uuid: Option<&str>, secure: bool) -> Advertised {
        Advertised {
            id: uuid.unwrap_or("office").to_owned(),
            instance: "Office".to_owned(),
            model: None,
            location: None,
            host: "printer.local".to_owned(),
            address: SocketAddr::from((Ipv4Addr::new(192, 168, 1, 20), 631)),
            resource: "ipp/print".to_owned(),
            secure,
            formats: Vec::new(),
            uuid: uuid.map(str::to_owned),
            colour: None,
            duplex: None,
            tls: None,
        }
    }

    /// Verifies: Q-487 (a printer of the directory is found by its UUID,
    /// and by nothing else). Technique: equivalence partitioning. Oracle:
    /// the UUIDs.
    #[test]
    fn a_printer_of_the_directory_is_found_by_its_uuid_alone() {
        let found = [
            advertised(None, true),
            advertised(Some("00000000-0000-1000-8000-000000000002"), true),
            advertised(Some("4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81"), true),
        ];
        assert_eq!(advertised_as(&entry(), &found), Some(&found[2]));
        assert_eq!(advertised_as(&entry(), &found[..2]), None);
    }

    /// Verifies: decision 0249 (IPPS alone: a printer found under `_ipp`
    /// alone is not asked, and a printer not found is absent). Technique:
    /// equivalence partitioning. Oracle: the standings and the client's
    /// refusal of an `ipp` address.
    #[test]
    fn a_printer_absent_or_without_tls_is_not_asked() {
        assert_eq!(standing(&entry(), None, "alice"), Standing::Absent);
        let plain = advertised(Some("4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81"), false);
        assert_eq!(
            standing(&entry(), Some(&plain), "alice"),
            Standing::Unencrypted
        );
        assert!(matches!(
            client(&entry(), &plain),
            Err(Error::Unencrypted { .. })
        ));
        // An error of no device's refusal is the printer's being out of
        // reach, said.
        let standing = refused(&Error::Unread(Unread::CutShort {
            at: "192.0.2.1:631".to_owned(),
            came: atomos_http_agent::Came {
                bytes: 2,
                of: Some(4),
            },
        }));
        assert!(
            matches!(&standing, Standing::Unreachable(_)),
            "{standing:?}"
        );
        assert_eq!(standing.described(), None);
    }

    /// Verifies: M12.75 (the network's printers spoken to at the local
    /// network's addresses alone, never this machine's own or the
    /// internet's). Technique: equivalence partitioning of addresses.
    /// Oracle: RFC 1918 and RFC 6890's special-purpose ranges.
    #[test]
    fn the_network_admits_the_local_network_alone() {
        let network = Network::default();
        assert!(network.admits(Ipv4Addr::new(192, 168, 254, 253).into()));
        assert!(!network.admits(Ipv4Addr::LOCALHOST.into()));
        assert!(!network.admits(Ipv4Addr::new(8, 8, 8, 8).into()));
    }
}
