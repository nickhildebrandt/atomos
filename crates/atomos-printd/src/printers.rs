// SPDX-License-Identifier: Apache-2.0

//! The printers the service serves, as they stand now: each printer of the
//! directory ([`crate::directory`]) reached as its [`Transport`]
//! says, and asked over IPPS by the key confirmed for it what it is and
//! what it takes.
//!
//! **Where a printer is reached.** Printers are not searched for: the
//! directory names each by its `ipps` URI (the owner, 2026-12-24). A name
//! is resolved as the printer is asked, and every address taken is one the
//! service's [`Admission`] takes -- on a machine
//! `atomos_mdns::admission::admits`, the local networks, never this
//! machine's own -- the first of them `atomos_mdns::admission::reachable`
//! chooses; a URI's address literal is judged the same way. A printer at
//! no address admitted is never connected to, and stands
//! [`Standing::Unadmitted`], which says where its address led. The address
//! taken is the one connected to, so that a name that leads elsewhere by
//! the time of the connection cannot move it; the client takes the printer
//! by its key alone, so that the address names it to nobody.
//!
//! Its [`Standing`] says whether a job can go to it now, and if not, why --
//! in words a person reads, naming the printer, as the service answers them
//! to its callers. One of those is a state the service names until it
//! rasterises ([`Standing::RasterOnly`]): a printer that takes no PDF --
//! IPP Everywhere 1.0 asks only JPEG and PWG Raster of a printer -- is
//! refused its jobs, saying why, until roadmap M12.74 renders pages for it.
//! A device whose key no person has confirmed yet is never connected to:
//! it stands [`Standing::Unconfirmed`].
//!
//! **A device is the set of abilities it states** (D-20261224-1400): it is
//! listed as a printer where its IPP description answers under its key
//! ([`Standing::prints`]), whatever formats it names -- PDF among them or
//! not -- and a scan-only device, which answers no IPP, never is. What it
//! states of the rasters atomos sends pages in, PWG Raster and Apple Raster,
//! is read as it states it, and judged by printerraster's one rule
//! (`atomos_printer_raster::choose`): one it refuses -- no raster form, or
//! raster only in types atomos does not write -- is listed with the rule's
//! keyword and its sentence ([`Described::unprintable`]).

use std::net::IpAddr;
use std::time::Duration;

use atomos_cryptography::tls;
use atomos_ipp::client::{self, Host, Printer};
use atomos_ipp::printer::Description;
use atomos_printer_raster::{Mode, Stated, Unprintable, choose};

use crate::directory::{Entry, Transport};

/// How long a printer's name is looked up at the most: as long as a
/// connection to it may take (`atomos_http_agent::policy::PRINTER`), the
/// resolver asked again within it where it says its failure is temporary.
const LOOKUP: Duration = Duration::from_secs(30);

/// The document format the service takes and sends on.
pub const PDF: &str = "application/pdf";

/// Which addresses a printer may be reached at: on a machine
/// `atomos_mdns::admission::admits`, the local networks and never this
/// machine's own; a test's own admission takes the loopback its printers
/// listen on. The one judge of every address a printer is reached at.
pub type Admission = Box<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Whether a job can go to a printer now, and if not, why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// It answered, and takes PDF.
    Ready(Box<Described>),
    /// It answered, and takes no PDF: only the formats it names, which the
    /// service does not render yet (roadmap M12.74).
    RasterOnly(Box<Described>),
    /// Its address, or every address its name led to, is none the
    /// admission takes: it was not connected to.
    Unadmitted {
        /// Its name on this machine.
        printer: String,
        /// Where its address led.
        addresses: Vec<IpAddr>,
    },
    /// No person has confirmed its key yet: it is not connected to.
    Unconfirmed {
        /// Its name on this machine.
        printer: String,
    },
    /// It showed another key than the one confirmed for it.
    KeyChanged {
        /// Its name on this machine.
        printer: String,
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
            Self::Unadmitted { printer, addresses } => Some(format!(
                "the printer {printer} is at {}, none of which the print service reaches: it \
                 reaches printers at addresses of the local networks alone -- never this \
                 machine's own, the internet's, or an IPv6 link-local one, whose card a URI \
                 cannot name",
                addresses
                    .iter()
                    .map(IpAddr::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            Self::Unconfirmed { printer } => Some(format!(
                "the printer {printer}'s key is not confirmed: nothing is sent to it until a \
                 person has compared its key with the one it shows on its own panel and the \
                 configuration names it"
            )),
            Self::KeyChanged { printer, presented } => Some(format!(
                "the printer {printer}'s identity changed: it shows the key {presented}, not the \
                 one confirmed for it, and nothing is printed to it until an administrator \
                 confirms its key again"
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

    /// Whether it stands in the way of every job until a person acts --
    /// an address of none of the local networks, a key not confirmed or
    /// one that changed -- so that a job is refused, or aborted, rather
    /// than waits.
    #[must_use]
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::Unadmitted { .. } | Self::Unconfirmed { .. } | Self::KeyChanged { .. }
        )
    }

    /// Whether it prints: its IPP description answered under its key, and
    /// states the formats it takes (D-20261224-1400).
    #[must_use]
    pub fn prints(&self) -> bool {
        self.described().is_some()
    }

    /// Whether it is listed among the printers a caller may choose: one
    /// that prints; one whose key no person has confirmed yet, listed as
    /// not confirmed; and one that showed another key than the one
    /// confirmed for it, listed stopped and not accepting with what
    /// hinders it, so that a person sees why it does not print rather than
    /// a printer gone (the coordinator's decision 3 of the review of
    /// printdevices). A device that does not answer as a printer now -- a
    /// scan-only one, one switched off -- is not: what it does is what it
    /// states.
    #[must_use]
    pub fn is_listed(&self) -> bool {
        self.prints() || matches!(self, Self::Unconfirmed { .. } | Self::KeyChanged { .. })
    }
}

impl Described {
    /// Why no page can be written for it, by printerraster's one rule
    /// (D-20261227-2100; clarity round 37, A37-7): it states neither PWG
    /// Raster nor Apple Raster, or raster only in types atomos does not
    /// write -- judged for a job in monochrome, which every type atomos
    /// writes serves, so that a printer the rule refuses is refused every
    /// job. None for one it takes.
    #[must_use]
    pub fn unprintable(&self) -> Option<Unprintable> {
        let description = &self.description;
        let stated = Stated {
            formats: &description.formats,
            apple: &description.urf,
            pwg: &description.pwg_raster.types,
        };
        choose(&stated, Mode::Monochrome).err()
    }
}

/// The address `entry` is reached at: its URI's address, or the first of
/// those its name resolves to now that `admits` takes, as
/// `atomos_mdns::admission::reachable` chooses -- or how it stands where
/// there is none.
///
/// # Errors
///
/// [`Standing::Unreachable`] where its name could not be resolved, and
/// [`Standing::Unadmitted`] where no address it led to is admitted.
pub fn reached(entry: &Entry, admits: &dyn Fn(IpAddr) -> bool) -> Result<IpAddr, Standing> {
    let Transport::Ipps(uri) = &entry.transport;
    let addresses: Vec<IpAddr> = match uri.host() {
        Host::Address(address) => vec![*address],
        Host::Name(name) => atomos_https::socket_addresses(name.as_str(), uri.port(), Some(LOOKUP))
            .map_err(|error| {
                Standing::Unreachable(format!(
                    "its name {name} could not be resolved: {}",
                    atomos_error::said(&error)
                ))
            })?
            .into_iter()
            .map(|address| address.ip())
            .collect(),
    };
    atomos_mdns::admission::reachable(&addresses, admits).ok_or(Standing::Unadmitted {
        printer: entry.name.clone(),
        addresses,
    })
}

/// The client of the printer `entry`, at the address [`reached`] took,
/// taking it by the key `entry` confirms for it and by nothing else.
///
/// # Errors
///
/// [`Standing::Unconfirmed`] where no key is confirmed for it, before any
/// name is resolved; how it stands where it is reached at no address:
/// [`reached`]'s.
pub fn client(entry: &Entry, admits: &dyn Fn(IpAddr) -> bool) -> Result<Printer, Standing> {
    let key = entry.key.ok_or_else(|| Standing::Unconfirmed {
        printer: entry.name.clone(),
    })?;
    let address = reached(entry, admits)?;
    let Transport::Ipps(uri) = &entry.transport;
    let client = atomos_https::Client::for_device(atomos_http_agent::policy::PRINTER, Some(key));
    Ok(Printer::at(client, uri, address))
}

/// How `entry` stands now: reached where `admits` takes, and asked over
/// IPPS what it is, for `account`.
#[must_use]
pub fn standing(entry: &Entry, admits: &dyn Fn(IpAddr) -> bool, account: &str) -> Standing {
    let printer = match client(entry, admits) {
        Ok(printer) => printer,
        Err(standing) => return standing,
    };
    let described = printer.describe(account).map(|description| Described {
        uri: printer.uri().to_owned(),
        description,
    });
    match described {
        Ok(described) if described.description.takes(PDF) => Standing::Ready(Box::new(described)),
        Ok(described) => Standing::RasterOnly(Box::new(described)),
        Err(error) => refused(entry, &error),
    }
}

/// The standing an error of the client of the printer `entry` says.
#[must_use]
pub fn refused(entry: &Entry, error: &client::Error) -> Standing {
    // The client is made with a key confirmed, so the device refuses only
    // as changed.
    if let client::Error::Unsent(source) | client::Error::Unreachable(source) = error
        && let Some(tls::Error::Changed { presented, .. }) = atomos_https::device_refusal(source)
    {
        return Standing::KeyChanged {
            printer: entry.name.clone(),
            presented: presented.key.to_string(),
        };
    }
    Standing::Unreachable(atomos_error::said(error))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr as _;

    use atomos_cryptography::tls::Fingerprint;
    use atomos_http_agent::Unread;
    use atomos_ipp::client::{Error, Uri};
    use atomos_mdns::admission::admits;

    use super::{Standing, client, reached, refused, standing};
    use crate::directory::{Entry, Transport};

    /// The office printer of the directory, at `uri`.
    fn entry(uri: &str) -> Entry {
        Entry {
            name: "office".to_owned(),
            transport: Transport::Ipps(Uri::read(uri).expect("a URI")),
            key: Some(
                Fingerprint::from_str("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
                    .expect("a key"),
            ),
        }
    }

    /// Verifies: M12.75 and the coordinator's condition of 2026-12-24 (a
    /// printer's address literal outside the local networks -- this
    /// machine's own, the internet's, an IPv6 link-local one -- is never
    /// connected to, and the person reads which printer and where).
    /// Technique: equivalence partitioning of addresses. Oracle: RFC 1918,
    /// RFC 6890's special-purpose ranges, and the hindrance's words.
    #[test]
    fn an_address_outside_the_local_networks_is_refused_saying_where() {
        for uri in [
            "ipps://127.0.0.1/ipp/print",
            "ipps://8.8.8.8/ipp/print",
            "ipps://[::1]/ipp/print",
            "ipps://[fe80::1]/ipp/print",
            "ipps://224.0.0.251/ipp/print",
        ] {
            let printer = entry(uri);
            let Err(refusal) = client(&printer, &admits) else {
                panic!("{uri} is refused");
            };
            assert!(
                matches!(&refusal, Standing::Unadmitted { printer, .. } if printer == "office"),
                "{uri}: {refusal:?}"
            );
            assert!(refusal.is_refusal());
            let said = refusal.hindrance().expect("a hindrance");
            assert!(said.starts_with("the printer office is at "), "{said}");
            assert!(
                said.contains("none of which the print service reaches"),
                "{said}"
            );
            // Never asked: the standing is the refusal, with nothing said
            // of the printer.
            assert_eq!(standing(&printer, &admits, "alice").described(), None);
        }
        assert_eq!(
            reached(&entry("ipps://10.231.0.20/ipp/print"), &admits),
            Ok(IpAddr::V4(Ipv4Addr::new(10, 231, 0, 20)))
        );
        assert_eq!(
            reached(&entry("ipps://[fd00::20]/ipp/print"), &admits),
            Ok(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x20)))
        );
    }

    /// Verifies: M12.75 and the coordinator's condition of 2026-12-24 (a
    /// name that leads only to this machine's own addresses is never
    /// connected to, and the person reads where it led). Technique: use
    /// case -- `localhost`, which the C library's resolver answers from
    /// the hosts file alone. Oracle: the loopback's addresses.
    #[test]
    fn a_name_that_leads_only_to_this_machine_is_refused_saying_where() {
        let printer = entry("ipps://localhost:631/ipp/print");
        let Err(Standing::Unadmitted {
            printer: named,
            addresses,
        }) = reached(&printer, &admits)
        else {
            panic!("localhost is refused");
        };
        assert_eq!(named, "office");
        let loopbacks = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
        assert!(
            addresses.iter().any(|address| loopbacks.contains(address)),
            "{addresses:?}"
        );
        assert!(addresses.iter().all(IpAddr::is_loopback), "{addresses:?}");
        // The test's own admission takes the loopback: the one seam.
        let loopback = |address: IpAddr| address.is_loopback();
        assert!(reached(&printer, &loopback).is_ok_and(|address| address.is_loopback()));
    }

    /// Verifies: decision 0249 as amended 2026-12-24 (a printer named by a
    /// name is reached at what the name resolves to when it is asked; a
    /// name that resolves to nothing is the printer's being out of reach
    /// for now, said with the name, and no refusal). Technique: use case --
    /// a name under `.invalid`, which RFC 6761 section 6.4 reserves never
    /// to resolve. Oracle: the standing and what it says.
    #[test]
    fn a_name_that_resolves_to_nothing_stands_out_of_reach_saying_the_name() {
        let printer = entry("ipps://printer.invalid/ipp/print");
        let Err(standing) = reached(&printer, &admits) else {
            panic!("printer.invalid is reached");
        };
        assert!(!standing.is_refusal(), "{standing:?}");
        let said = standing.hindrance().expect("a hindrance");
        assert!(
            said.starts_with(
                "the printer could not be asked: its name printer.invalid could not be resolved: "
            ),
            "{said}"
        );
    }

    /// Verifies: decision 0249 (a printer that shows another key is named
    /// in what the person reads; an error of no device's refusal is the
    /// printer's being out of reach, said). Technique: equivalence
    /// partitioning. Oracle: the standings.
    #[test]
    fn a_printer_out_of_reach_is_said_so_and_a_changed_key_names_it() {
        let printer = entry("ipps://10.231.0.20/ipp/print");
        let standing = refused(
            &printer,
            &Error::Unread(Unread::CutShort {
                at: "192.0.2.1:631".to_owned(),
                came: atomos_http_agent::Came {
                    bytes: 2,
                    of: Some(4),
                },
            }),
        );
        assert!(
            matches!(&standing, Standing::Unreachable(_)),
            "{standing:?}"
        );
        assert!(!standing.is_refusal());
        assert_eq!(standing.described(), None);
        let changed = Standing::KeyChanged {
            printer: "office".to_owned(),
            presented: "SHA256:other".to_owned(),
        };
        assert!(changed.is_refusal());
        assert_eq!(
            changed.hindrance().as_deref(),
            Some(
                "the printer office's identity changed: it shows the key SHA256:other, not the one \
                 confirmed for it, and nothing is printed to it until an administrator confirms \
                 its key again"
            )
        );
    }

    /// Verifies: brief printdevices item 1 (a device without its key is
    /// listed "not confirmed", and nothing is sent to it: never connected
    /// to, its name never resolved). Technique: equivalence partitioning
    /// -- a key, none. Oracle: the standing, before any name is resolved
    /// (`.invalid`, RFC 6761 section 6.4, which would stand unreachable).
    #[test]
    fn a_device_without_its_key_is_listed_unconfirmed_and_never_asked() {
        let mut printer = entry("ipps://printer.invalid/ipp/print");
        printer.key = None;
        let Err(refusal) = client(&printer, &admits) else {
            panic!("a device without its key is not connected to");
        };
        assert_eq!(
            refusal,
            Standing::Unconfirmed {
                printer: "office".to_owned()
            }
        );
        assert_eq!(standing(&printer, &admits, "alice"), refusal);
        assert!(refusal.is_refusal());
        assert!(refusal.is_listed());
        assert!(!refusal.prints());
        assert_eq!(
            refusal.hindrance().as_deref(),
            Some(
                "the printer office's key is not confirmed: nothing is sent to it until a \
                 person has compared its key with the one it shows on its own panel and the \
                 configuration names it"
            )
        );
    }
}
