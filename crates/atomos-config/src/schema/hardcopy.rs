// SPDX-License-Identifier: Apache-2.0

//! `hardcopy_devices` -- the printers, scanners and multifunction devices
//! the print service serves, each entered once: where it is, and the key
//! it is taken by (the owner, D-20261224-1340-2: "printers are not searched
//! for -- they are fixed infrastructure, the configuration says where each
//! is"; D-20261224-1400, -1431, -1431-2;
//! [decision 0249](../../../../docs/decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md)).
//!
//! ```yaml
//! hardcopy_devices:
//!   - name: second-floor
//!     address: 10.40.0.21
//!     fingerprint: SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU
//!   - name: colour
//!     hostname: colour.printers.example.org
//! ```
//!
//! **A device is the set of abilities it states** (D-20261224-1400):
//! whether it prints, scans or both is never written -- it prints where its
//! IPP description answers under its key, and the print service reads that
//! as it asks it. So an entry is three words, one optional, and nothing
//! else (decision 0282's closed shapes): its `name`, where it is -- an IPv4
//! `address`, or a `hostname` its network's own zone answers, one of the
//! two (S-SHAPE-3: the kind is the key) -- and the `fingerprint` of its
//! key, `SHA256:` and the digest of its public key's SPKI in unpadded
//! base64, as `atomos_cryptography::tls::Fingerprint` writes the pin the
//! print service takes it by. Its URI and port are IPP Everywhere's
//! (`ipps://<host>:631/ipp/print`, PWG 5100.14), its driver none, its
//! location, make and model its own to say; who may use it, its pools and
//! quotas are run-time data (D-20261224-1431-2), never written here.
//!
//! **A device without its fingerprint** is reachable -- the print service's
//! reach is derived from where it is alone -- and listed "not confirmed":
//! nothing is sent to it until a person has compared its key and written
//! it (roadmap M12.103).
//!
//! **Where it is written** is the project's to check
//! (`crate::project::hardcopy`): on the one machine of a site that provides
//! the print service, in a project with a plane, never on a class; each
//! device inside a network of the project, which the service's machine is
//! not on. This module holds each entry to its own forms.

use std::net::Ipv4Addr;
use std::str::FromStr as _;

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::registry::{Absence, Block, Described, Field, Kind};
use crate::error::{Anchor, Contradiction, Error, Invalid, Location};

/// The field the devices are written in.
pub const FIELD: &str = "hardcopy_devices";

/// The most devices one print service serves: the print service's own
/// bound (`atomos_printd::directory::MOST_PRINTERS`, which its tests
/// hold to this).
pub const MOST: usize = 256;

/// The port a device's IPP is reached at: IPP Everywhere's (PWG 5100.14
/// section 4.2.1, RFC 8011's well-known port for IPP over TLS too, RFC
/// 7472), the one the service's reach is opened for.
pub const IPP_PORT: u16 = 631;

/// One device of the print service.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardcopyDevice {
    /// What it is called: the queue a person prints to, unique in the
    /// project, and the name `atomos device` gives its certificate where
    /// it has one (Q-448).
    pub name: Spanned<String>,

    /// Where it is, by its IPv4 address: inside a network of the project.
    /// This or `hostname`.
    #[serde(default)]
    pub address: Option<Spanned<String>>,

    /// Where it is, by its name in DNS: inside the zone of a network of the
    /// project, which answers it. This or `address`.
    #[serde(default)]
    pub hostname: Option<Spanned<String>>,

    /// The fingerprint of its key, as a person compared it: `SHA256:` and
    /// the digest of the public key's SPKI in unpadded base64. Absent, the
    /// device is listed as not confirmed, and nothing is sent to it.
    #[serde(default)]
    pub fingerprint: Option<Spanned<String>>,

    /// Where it lies in the project, derived as the project is assembled
    /// (`crate::project::hardcopy`): never in a file.
    #[serde(skip)]
    pub placed: Option<Placed>,
}

impl Described for HardcopyDevice {
    const BLOCK: &'static Block = {
        let (name, address, hostname, fingerprint) = match None::<&Self> {
            Some(Self {
                name,
                address,
                hostname,
                fingerprint,
                placed: _,
            }) => (Some(name), Some(address), Some(hostname), Some(fingerprint)),
            None => (None, None, None, None),
        };
        &Block {
            name: "HardcopyDevice",
            help: "One device of the print service: where it is, and the key it is taken by \
                (D-20261224-1340-2).",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the queue a person prints to, one name a device in the project",
                    ),
                    "What it is called: the queue a person prints to, unique in the project.",
                ),
                Field::of(
                    address,
                    "address",
                    Kind::Fact,
                    Absence::Nothing(
                        "none; one of `address` and `hostname`, refused at neither and at both",
                    ),
                    "Where it is, by its IPv4 address: inside the range of a network of the \
                        project its machine is not on, a private one, which its print service \
                        reaches alone. This or `hostname`.",
                ),
                Field::of(
                    hostname,
                    "hostname",
                    Kind::Fact,
                    Absence::Nothing(
                        "none; one of `address` and `hostname`, refused at neither and at both",
                    ),
                    "Where it is, by its name inside the zone of a network of the project its \
                        machine is not on, which its print service reaches as a whole, asking \
                        the name of the machine's own resolver: refused on a machine that runs \
                        none. This or `address`.",
                ),
                Field::of(
                    fingerprint,
                    "fingerprint",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the device is listed as not confirmed, and nothing is sent to it \
                            until a person has compared its key and written it here",
                    ),
                    "The fingerprint of its key, as a person compared it with the one its \
                        panel shows: `SHA256:` and the digest of the public key's SPKI in \
                        unpadded base64.",
                ),
            ],
        }
    };
}

/// Where a device is, as its entry writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'a> {
    /// By its IPv4 address.
    Address(Ipv4Addr),
    /// By its name in DNS.
    Hostname(&'a str),
}

impl Place<'_> {
    /// Its address, where it is written by one.
    #[must_use]
    pub fn address(self) -> Option<Ipv4Addr> {
        match self {
            Self::Address(address) => Some(address),
            Self::Hostname(_) => None,
        }
    }
}

/// Where a device lies in the project: derived, said in the build's
/// decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The network of the project it lies in.
    pub network: String,
    /// What the print service's reach is opened to for it: its address
    /// alone (`/32`), or, for a device written by its name, whose address
    /// its network's zone answers as it is asked, its network's range.
    pub reach: (Ipv4Addr, u8),
}

impl Placed {
    /// The reach as systemd and nftables write a prefix: `10.40.0.21/32`.
    #[must_use]
    pub fn prefix(&self) -> String {
        format!("{}/{}", self.reach.0, self.reach.1)
    }
}

impl HardcopyDevice {
    /// Where it is, as its entry writes it: none where it writes neither of
    /// the two or both, or an address that reads as none, which the
    /// block's own check (`validate`) refuses.
    #[must_use]
    pub fn place(&self) -> Option<Place<'_>> {
        match (&self.address, &self.hostname) {
            (Some(address), None) => super::networks::parse_octets(&address.value)
                .map(|octets| Place::Address(Ipv4Addr::from(octets))),
            (None, Some(hostname)) => Some(Place::Hostname(&hostname.value)),
            _ => None,
        }
    }

    /// The text it is reached by: its address, or its name.
    #[must_use]
    pub fn host(&self) -> &str {
        self.address
            .as_ref()
            .or(self.hostname.as_ref())
            .map_or("", |written| written.value.as_str())
    }

    /// The line where it says where it is, and that field's path; its
    /// name's where it says nowhere.
    #[must_use]
    pub fn placed_at(&self) -> (Location, &'static str) {
        match (&self.address, &self.hostname) {
            (Some(address), _) => (at(address), "hardcopy_devices.address"),
            (None, Some(hostname)) => (at(hostname), "hardcopy_devices.hostname"),
            (None, None) => (at(&self.name), "hardcopy_devices.name"),
        }
    }
}

/// Each device held to its own forms, and the devices of one machine to
/// one another: a name and a place named once.
///
/// # Errors
///
/// [`Error::Invalid`] at a field that does not read, and
/// [`Error::Contradiction`] where a device writes both places, or two name
/// one name or one place, naming both lines.
pub(super) fn validate(path: &str, devices: &[HardcopyDevice]) -> Result<(), Error> {
    for (index, device) in devices.iter().enumerate() {
        if index == MOST {
            return Err(invalid(
                path,
                at(&device.name),
                "hardcopy_devices",
                "more devices than one print service serves",
                &format!("{MOST} devices at the most"),
                format!("device {}", index + 1),
                "a site's devices beyond this bound are another site's: give that site a print \
                 service of its own",
            ));
        }
        one_device(path, device)?;
        let earlier = &devices[..index];
        if let Some(first) = earlier
            .iter()
            .find(|first| first.name.value == device.name.value)
        {
            return Err(twice(
                path,
                (first, at(&first.name), "hardcopy_devices.name"),
                (device, at(&device.name), "hardcopy_devices.name"),
                "one name for two devices",
                "a name is the queue a person prints to: give each device its own",
            ));
        }
        if let Some(first) = earlier
            .iter()
            .find(|first| first.host().eq_ignore_ascii_case(device.host()))
        {
            let (first_at, first_field) = first.placed_at();
            let (at, field) = device.placed_at();
            return Err(twice(
                path,
                (first, first_at, first_field),
                (device, at, field),
                "one device written twice",
                "a device is entered once, by one name: take out the second entry",
            ));
        }
    }
    Ok(())
}

/// One device's fields, each as it can be used.
fn one_device(path: &str, device: &HardcopyDevice) -> Result<(), Error> {
    super::units::named(
        path,
        "hardcopy_devices.name",
        &device.name,
        atomos_brake::kept::NAME,
        "is the queue a person prints to and scans from; second-floor, say",
    )?;
    match (&device.address, &device.hostname) {
        (Some(address), Some(hostname)) => {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("the device {:?} written in two places", device.name.value),
                primary: Anchor {
                    file: None,
                    location: at(hostname),
                    field: "hardcopy_devices.hostname".to_owned(),
                    note: format!("hostname: {}", hostname.value),
                },
                related: vec![Anchor {
                    file: None,
                    location: at(address),
                    field: "hardcopy_devices.address".to_owned(),
                    note: format!("address: {}", address.value),
                }],
                remedy: "a device is where one of the two says: keep its address, or its name \
                         in DNS, and take the other out"
                    .to_owned(),
            }
            .at());
        }
        (None, None) => {
            return Err(invalid(
                path,
                at(&device.name),
                "hardcopy_devices",
                "a device that says nowhere where it is",
                "address: <its IPv4 address>, or hostname: <its name in its network's zone>",
                "neither".to_owned(),
                "printers are not searched for (D-20261224-1340-2): write where the device is, \
                 as it is set on its own panel",
            ));
        }
        (Some(address), None) if super::networks::parse_octets(&address.value).is_none() => {
            return Err(invalid(
                path,
                at(address),
                "hardcopy_devices.address",
                "not an IPv4 address",
                "four dotted octets, such as 10.40.0.21",
                format!("{:?}", address.value),
                "a device is reached at its one address; a name goes in `hostname`",
            ));
        }
        (None, Some(hostname))
            if atomos_dns::name::lower_case_host_labels(&hostname.value)
                .is_none_or(|labels| labels < 2) =>
        {
            return Err(invalid(
                path,
                at(hostname),
                "hardcopy_devices.hostname",
                "not a host's name in a network's zone",
                "a host name in lower case, with its network's zone: \
                 colour.printers.example.org",
                format!("{:?}", hostname.value),
                "the name the device's network answers it by; an address goes in `address`",
            ));
        }
        _ => {}
    }
    outside_the_local_network(path, device)?;
    if let Some(fingerprint) = &device.fingerprint
        && atomos_cryptography::tls::Fingerprint::from_str(&fingerprint.value).is_err()
    {
        return Err(invalid(
            path,
            at(fingerprint),
            "hardcopy_devices.fingerprint",
            "not the fingerprint of a key",
            "SHA256: and the SHA-256 digest of the key's SPKI in unpadded base64, 43 \
             characters: SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            format!("{:?}", fingerprint.value),
            "the device's key as a person compared it with its panel; leave the field out \
             until then, and the device is listed as not confirmed",
        ));
    }
    Ok(())
}

/// A device whose address lies outside the local network's ranges, refused
/// at its address ([`local`]).
fn outside_the_local_network(path: &str, device: &HardcopyDevice) -> Result<(), Error> {
    let Some(address) = &device.address else {
        return Ok(());
    };
    match super::networks::parse_octets(&address.value) {
        Some(octets) if !local(Ipv4Addr::from(octets)) => Err(invalid(
            path,
            at(address),
            "hardcopy_devices.address",
            "an address outside the local network's ranges",
            LOCAL_RANGES,
            format!("{:?}", address.value),
            "the print service reaches a device of the local network alone, and refuses any \
             other as it reaches it (decision 0249): put the device on a network of the project \
             with a private range",
        )),
        _ => Ok(()),
    }
}

/// The ranges a device may lie in, as a refusal says them.
pub(crate) const LOCAL_RANGES: &str = "an address of a private (RFC 1918), shared (RFC 6598) or \
                                       link-local (RFC 3927) range, such as 10.40.0.21";

/// Whether the print service reaches `address`: one of the local
/// network's, by the one judgement its admission of a device holds it to
/// (`atomos_mdns::admission::is_local`, decision 0249) -- the coordinator's
/// ruling of 2026-12-31 on printdevices, decision 9: a device it would
/// refuse is refused at its line, never built to be refused silently.
#[must_use]
pub fn local(address: Ipv4Addr) -> bool {
    atomos_mdns::admission::is_local(std::net::IpAddr::V4(address))
}

/// Two devices that say one thing, each at its line.
fn twice(
    path: &str,
    (first, first_at, first_field): (&HardcopyDevice, Location, &str),
    (second, second_at, second_field): (&HardcopyDevice, Location, &str),
    problem: &str,
    remedy: &str,
) -> Error {
    Contradiction {
        path: path.to_owned(),
        problem: problem.to_owned(),
        primary: Anchor {
            file: None,
            location: second_at,
            field: second_field.to_owned(),
            note: format!("{:?} at {}", second.name.value, second.host()),
        },
        related: vec![Anchor {
            file: None,
            location: first_at,
            field: first_field.to_owned(),
            note: format!("and {:?} at {}", first.name.value, first.host()),
        }],
        remedy: remedy.to_owned(),
    }
    .at()
}

/// A refusal of one field.
fn invalid(
    path: &str,
    location: Location,
    field: &str,
    problem: &str,
    expected: &str,
    found: String,
    remedy: &str,
) -> Error {
    Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}
