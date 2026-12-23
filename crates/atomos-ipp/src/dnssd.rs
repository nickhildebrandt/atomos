// SPDX-License-Identifier: Apache-2.0

//! The printers a DNS-SD browse found (decision 0249): each instance of
//! `_ipps._tcp` and `_ipp._tcp` read from its TXT record as IPP Everywhere
//! (PWG 5100.14 section 4.2) and Apple's Bonjour Printing Specification
//! write it, the instances of one device made one printer.
//!
//! - **One device, one printer.** A printer is known by its TXT record's
//!   `UUID` where it gives one that reads as a UUID, in lower case: the same
//!   device under both services, and under a new address, is one printer.
//!   One that gives none is known by its instance's name, which a device
//!   advertises alike under both.
//! - **TLS is preferred**: where a device answers under both services,
//!   `_ipps` is taken. One that answers under `_ipp` alone is listed, as
//!   not secure, so that whoever lists it can say why it is not used:
//!   printing is over IPPS alone (roadmap M12.2).
//! - **The resource path** is the TXT record's `rp`, the root where it
//!   names none, held to the characters of a path's segments: an instance
//!   whose `rp` is not one is passed over.
//! - **The address it is reached at** is the one `atomos-mdns` decides
//!   for every service that reaches what a browse found
//!   ([`atomos_mdns::admission::reachable`], roadmap M12.75): one the
//!   caller's admission takes -- the local network's and never this
//!   machine's own ([`atomos_mdns::admission::admits`]), which only a
//!   test widens --, IPv4 first, never an IPv6 link-local one. A browse
//!   is answered by anybody on the network; an instance with no such
//!   address is passed over.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use atomos_dns::name::Name;
use atomos_mdns::admission;
use atomos_mdns::browse::Instance;

/// The DNS-SD service of IPP over TLS.
pub const SECURE: &str = "_ipps._tcp.local";

/// The DNS-SD service of IPP without it.
pub const PLAIN: &str = "_ipp._tcp.local";

/// The longest TXT value kept as a printer's name, location or model, in
/// characters.
const MOST_TEXT: usize = 255;

/// A printer, as its instances advertise it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertised {
    /// What it is known by: its UUID, or its instance's name.
    pub id: String,
    /// Its instance's name, which a person chose or the device made.
    pub instance: String,
    /// Its make and model: the TXT record's `ty`, where it gives one.
    pub model: Option<String>,
    /// Where it stands: the TXT record's `note`, where it gives one.
    pub location: Option<String>,
    /// The host it is on, as its service record names it.
    pub host: String,
    /// Where it is reached: the one of its host's addresses the admission
    /// took ([`admission::reachable`]), at the port its service record
    /// names.
    pub address: SocketAddr,
    /// Its resource path, without a slash at either end: empty at the
    /// root.
    pub resource: String,
    /// Whether it speaks TLS: found under `_ipps`.
    pub secure: bool,
    /// The document formats it says it takes: the TXT record's `pdl`.
    pub formats: Vec<String>,
    /// Its UUID, in lower case, where it gives one.
    pub uuid: Option<String>,
    /// Whether it prints in colour, where it says: `Color`.
    pub colour: Option<bool>,
    /// Whether it prints on both sides, where it says: `Duplex`.
    pub duplex: Option<bool>,
    /// The highest TLS version it says it speaks: `TLS`, where it says.
    pub tls: Option<String>,
}

impl Advertised {
    /// The `ipps` URI it is reached at, by [`Advertised::address`] -- an
    /// `ipp` URI where it does not speak TLS, which a client of IPPS alone
    /// refuses.
    #[must_use]
    pub fn uri(&self) -> String {
        let scheme = if self.secure { "ipps" } else { "ipp" };
        format!("{scheme}://{}/{}", self.address, self.resource)
    }
}

/// The printers `instances` advertise at an address `admits` takes: those
/// of [`SECURE`] and [`PLAIN`], one for each device, its instance under
/// `_ipps` where it has one, in the order of their ids. A service passes
/// [`admission::admits`]; only a test widens it.
#[must_use]
pub fn printers(instances: &[Instance], admits: &dyn Fn(IpAddr) -> bool) -> Vec<Advertised> {
    let mut devices: BTreeMap<String, Advertised> = BTreeMap::new();
    for instance in instances {
        let secure = is_service(&instance.service, SECURE);
        if !secure && !is_service(&instance.service, PLAIN) {
            continue;
        }
        let Some(printer) = advertised(instance, secure, admits) else {
            continue;
        };
        let kept = devices.get(&printer.id);
        if kept.is_none_or(|kept| !kept.secure && printer.secure) {
            devices.insert(printer.id.clone(), printer);
        }
    }
    devices.into_values().collect()
}

/// The printer `instance` advertises, found under `_ipps` where `secure`;
/// none where its resource path is none, or none of its addresses is one
/// `admits` takes.
fn advertised(
    instance: &Instance,
    secure: bool,
    admits: &dyn Fn(IpAddr) -> bool,
) -> Option<Advertised> {
    let address = admission::reachable(&instance.addresses, admits)?;
    let text = &instance.text;
    let resource = text.value_text("rp").unwrap_or_default();
    let resource = resource.trim_matches('/').to_owned();
    if !is_path(&resource) {
        return None;
    }
    let uuid = text
        .value_text("UUID")
        .map(|uuid| uuid.to_ascii_lowercase())
        .filter(|uuid| is_uuid(uuid));
    let flag = |key: &str| {
        text.value_text(key).and_then(|value| match value.as_str() {
            "T" | "t" => Some(true),
            "F" | "f" => Some(false),
            _ => None,
        })
    };
    let pair_text = |key: &str| {
        text.value_text(key)
            .map(|value| value.chars().take(MOST_TEXT).collect::<String>())
            .filter(|value| !value.trim().is_empty())
    };
    Some(Advertised {
        id: uuid
            .clone()
            .unwrap_or_else(|| instance.instance.to_lowercase()),
        instance: instance.instance.clone(),
        model: pair_text("ty"),
        location: pair_text("note"),
        host: instance
            .host
            .labels()
            .map(String::from_utf8_lossy)
            .collect::<Vec<_>>()
            .join("."),
        address: SocketAddr::new(address, instance.port),
        resource,
        secure,
        formats: text.value_text("pdl").map_or_default(|pdl| {
            pdl.split(',')
                .map(str::trim)
                .filter(|format| !format.is_empty())
                .map(str::to_ascii_lowercase)
                .collect()
        }),
        uuid,
        colour: flag("Color"),
        duplex: flag("Duplex"),
        tls: pair_text("TLS"),
    })
}

/// Whether `name` is the service `service` names, whatever their case.
fn is_service(name: &Name, service: &str) -> bool {
    name.labels()
        .map(<[u8]>::to_ascii_lowercase)
        .eq(service.split('.').map(|label| label.as_bytes().to_vec()))
}

/// Whether `path` is empty or segments of a path's characters (RFC 3986
/// section 3.3), none of them -- percent-encoded or not -- empty, `.` or
/// `..`, or holding a slash or a zero byte.
fn is_path(path: &str) -> bool {
    path.is_empty()
        || path.split('/').all(|segment| {
            decoded(segment).is_some_and(|segment| {
                !segment.is_empty()
                    && segment != b"."
                    && segment != b".."
                    && !segment.contains(&b'/')
                    && !segment.contains(&0)
            })
        })
}

/// `segment`'s octets, each percent-encoded one decoded (RFC 3986 section
/// 2.1); none where a character is not a segment's or a `%` is followed by
/// no two hexadecimal digits.
fn decoded(segment: &str) -> Option<Vec<u8>> {
    let mut octets = Vec::with_capacity(segment.len());
    let mut bytes = segment.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            octets.push(u8::try_from(high * 16 + low).ok()?);
        } else if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte) {
            octets.push(byte);
        } else {
            return None;
        }
    }
    Some(octets)
}

/// Whether `uuid` reads as a UUID: 32 hexadecimal digits in groups of
/// 8, 4, 4, 4 and 12, joined by hyphens.
fn is_uuid(uuid: &str) -> bool {
    let groups: Vec<&str> = uuid.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length && group.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}
